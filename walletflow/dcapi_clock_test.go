package walletflow_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// A DC API presentation's Key Binding JWT is issued at the wallet's
// Dependencies.Clock, as the redirect flow's is, not at the process
// clock: a wallet running a deliberately corrected clock signs at the
// time it tells everywhere else. The Verifier here is the test's own,
// so it can decrypt the response and read the iat.
func TestDCAPIPresentation_KeyBindingJWTAtWalletClock(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	receive(t, f, f.w, walletflowtest.SDJWTConfigurationID)
	ctx := context.Background()

	ca, caKey := testcert.CA(t, "clock verifier CA")
	leaf, key := testcert.Leaf(t, "a verifier", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	responseURI, err := fapi.ParseEndpointURL("https://verifier.example/response")
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifier.New(verifier.Config{
		Assurance: verifier.AssuranceDevelopment, ClientCertificate: leaf, ResponseURI: responseURI,
		SigningAlg: jose.ES256, EncValuesSupported: []jwe.Enc{jwe.A128GCM},
		VPFormatsSupported: map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []string{"ES256"}}},
	}, verifier.Dependencies{Signer: key, Random: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	built, err := v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
		Query: dcql.Query{Credentials: []dcql.CredentialQuery{f.env.SDJWTQuery(t, "pid", "given_name")}}, ExpectedOrigins: []string{dcapiOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{"request": built.RequestObject})
	if err != nil {
		t.Fatal(err)
	}

	// A frozen clock, far enough behind the host's that an iat taken
	// from the process clock can't coincide with it, and within the
	// request's validity.
	at := time.Now().Add(-20 * time.Second)
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		VerifierTrust: wallet.X5CVerifierRoots{Roots: roots}, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Clock: oid4vci.ClockFunc(func() time.Time { return at })})
	if err != nil {
		t.Fatal(err)
	}
	p, err := w.StartDCAPIPresentation(ctx, wallet.DCAPIProtocolSigned, data, dcapiOrigin)
	if err != nil {
		t.Fatal(err)
	}
	sel, err := p.DefaultSelection(ctx)
	if err != nil {
		t.Fatal(err)
	}
	presented, err := p.Respond(ctx, sel)
	if err != nil {
		t.Fatal(err)
	}

	var answer struct {
		Response string `json:"response"`
	}
	if err := json.Unmarshal(presented.DCAPIResponse, &answer); err != nil || answer.Response == "" {
		t.Fatalf("DCAPIResponse = %s, %v; want {\"response\": JWE}", presented.DCAPIResponse, err)
	}
	plain, err := jwe.DecryptWith(built.ResponseDecryptionKey, answer.Response)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		VPToken map[string][]string `json:"vp_token"`
	}
	if err := json.Unmarshal(plain, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.VPToken["pid"]) != 1 {
		t.Fatalf("vp_token = %v, want one presentation for pid", body.VPToken)
	}
	pres, err := sdjwtvc.Parse(body.VPToken["pid"][0])
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := jose.DecodeUnverified(pres.KeyBindingJWT)
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Iat int64 `json:"iat"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iat != at.Unix() {
		t.Errorf("Key Binding JWT iat = %d, want the wallet's clock, %d (host %d)", claims.Iat, at.Unix(), time.Now().Unix())
	}
}
