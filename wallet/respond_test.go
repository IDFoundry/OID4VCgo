package wallet_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// TestRespond answers a real verifier.Transactions request in one call,
// and the verifier accepts it.
func TestRespond(t *testing.T) {
	ctx := context.Background()
	issuerCA, issuerCAKey := testcert.CA(t, "respond issuer CA")
	issuerCert, issuerKey := testcert.Leaf(t, "respond issuer", issuerCA, issuerCAKey)
	holderKey := testP256Key(t)
	holderJWK, err := jwk.Marshal(&holderKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := sdjwtvc.Issue(issuerKey, jose.ES256, sdjwtvc.Claims{
		VCT: "urn:respond:1", CNF: map[string]any{"jwk": holderJWK},
		Additional: map[string]any{"given_name": sdjwtvc.SD("Jean")},
	}, sdjwtvc.IssueOptions{IssuerCertificate: issuerCert})
	if err != nil {
		t.Fatal(err)
	}
	held := wallet.HeldCredential{Format: sdjwtvc.CredentialFormat, Credential: cred, HolderKey: holderKey, HolderKeyAlg: jose.ES256}

	var txs *verifier.Transactions
	// reply, once set, is what the response endpoint answers instead of
	// the Verifier: a redirect_uri the Verifier names.
	var reply atomic.Pointer[string]
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirect := reply.Load(); redirect != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"redirect_uri":"` + *redirect + `"}`))
			return
		}
		txs.ResponseHandler().ServeHTTP(w, r)
	}))
	defer srv.Close()
	responseURI, err := fapi.ParseEndpointURL(srv.URL + "/response")
	if err != nil {
		t.Fatal(err)
	}
	verifierCA, verifierCAKey := testcert.CA(t, "respond verifier CA")
	verifierCert, verifierKey := testcert.Leaf(t, "respond verifier", verifierCA, verifierCAKey)
	v, err := verifier.New(verifier.Config{
		Assurance: verifier.AssuranceDevelopment, ClientCertificate: verifierCert, ResponseURI: responseURI,
		SigningAlg: jose.ES256, EncValuesSupported: []jwe.Enc{jwe.A128GCM},
		VPFormatsSupported: verifier.SDJWTVCFormatSupport([]string{"ES256"}, []string{"ES256"}),
	}, verifier.Dependencies{Signer: verifierKey, Random: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuerCA)
	if txs, err = verifier.NewTransactions(v, storage.NewVerifierTransactionStore(), verifier.TransactionsConfig{
		RequestURIBase: "https://verifier.example.com/request-objects",
		Verify:         verifier.VerifyResponseRequest{IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}, MaxKeyBindingAge: time.Hour},
	}); err != nil {
		t.Fatal(err)
	}
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{"urn:respond:1"}})
	if err != nil {
		t.Fatal(err)
	}
	begun, err := txs.Begin(ctx, dcql.Query{Credentials: []dcql.CredentialQuery{{
		ID: "cred", Format: sdjwtvc.CredentialFormat, Meta: meta, Multiple: true,
		Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("given_name")}}},
	}}}, "holder-browser-session", false)
	if err != nil {
		t.Fatal(err)
	}
	object, err := txs.RequestObject(ctx, begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	link, _ := url.Parse(begun.Link)
	verifierRoots := x509.NewCertPool()
	verifierRoots.AddCert(verifierCA)
	req, err := wallet.ParseAuthorizationRequestContext(context.Background(), wallet.ParseAuthorizationRequestParams{
		RequestObject: object, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.X5CVerifierRoots{Roots: verifierRoots},
	})
	if err != nil {
		t.Fatalf("ParseAuthorizationRequestContext: %v", err)
	}

	for _, bad := range []wallet.AuthorizationRequest{{Origin: "https://rp.example", ResponseURI: req.ResponseURI}, {}} {
		if _, err := wallet.Respond(ctx, nil, bad, nil, nil); err == nil || !strings.Contains(err.Error(), "direct-post") {
			t.Fatalf("Respond with wrong channel: %v", err)
		}
		if _, err := wallet.RespondSelection(ctx, nil, bad, nil, nil); err == nil || !strings.Contains(err.Error(), "direct-post") {
			t.Fatalf("RespondSelection with wrong channel: %v", err)
		}
	}
	second := held
	second.Credential, _, err = sdjwtvc.Issue(issuerKey, jose.ES256, sdjwtvc.Claims{
		VCT: "urn:respond:1", CNF: map[string]any{"jwk": holderJWK}, Additional: map[string]any{"given_name": sdjwtvc.SD("Anne")},
	}, sdjwtvc.IssueOptions{IssuerCertificate: issuerCert})
	if err != nil {
		t.Fatal(err)
	}
	available := []wallet.HeldCredential{held, second}
	preview, err := wallet.PreviewPresentation(ctx, req.Query, available, nil)
	if err != nil || len(preview) != 1 {
		t.Fatalf("preview before direct post: %v, %v", preview, err)
	}
	responded, err := wallet.Respond(ctx, srv.Client(), req, available, nil)
	if err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if len(responded.VPToken["cred"]) != 1 {
		t.Errorf("VPToken = %v, want one presentation for cred", responded.VPToken)
	}
	view, err := txs.Lookup(ctx, begun.ID, "holder-browser-session")
	if err != nil || view.Status != verifier.TransactionDone || view.Result.Credentials[0].Claims["given_name"] != "Jean" {
		t.Fatalf("verifier after Respond: %+v, %v", view, err)
	}

	if _, err := wallet.Respond(ctx, srv.Client(), req, nil, nil); err == nil {
		t.Error("Respond with no credentials succeeded")
	}
	if _, err := wallet.Respond(ctx, srv.Client(), req, []wallet.HeldCredential{held}, nil); err == nil {
		t.Error("a second answer to a completed request was accepted")
	}

	// The Wallet's own forms post through its client: this one trusts
	// srv's certificate, so each reaches the Verifier, which refuses a
	// second answer to the completed request as delivered.
	deps := validDependencies()
	deps.HTTP = srv.Client()
	w, err := wallet.New(validConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Respond(ctx, req, []wallet.HeldCredential{held}, nil); !errors.Is(err, wallet.ErrResponseDelivered) {
		t.Errorf("(*Wallet).Respond to a completed request: %v, want it delivered and refused", err)
	}
	if _, err := w.RespondSelection(ctx, req, map[string][]wallet.HeldCredential{"cred": {held}}, nil); !errors.Is(err, wallet.ErrResponseDelivered) {
		t.Errorf("(*Wallet).RespondSelection to a completed request: %v, want it delivered and refused", err)
	}

	// They refuse a redirect_uri the Wallet's VerifierRedirectSchemes
	// don't allow, the presentation delivered, and follow one they do.
	cfg := validConfig()
	cfg.VerifierRedirectSchemes = []string{"com.example.verifier"}
	narrowed, err := wallet.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	for redirect, followed := range map[string]bool{"com.other.app:/done": false, "com.example.verifier:/done": true} {
		reply.Store(&redirect)
		one, errOne := narrowed.Respond(ctx, req, []wallet.HeldCredential{held}, nil)
		selected, errSelected := narrowed.RespondSelection(ctx, req, map[string][]wallet.HeldCredential{"cred": {held}}, nil)
		for method, got := range map[string]struct {
			responded wallet.Responded
			err       error
		}{"Respond": {one, errOne}, "RespondSelection": {selected, errSelected}} {
			if followed && (got.err != nil || got.responded.Reply.RedirectURI != redirect) || !followed && !errors.Is(got.err, wallet.ErrResponseDelivered) {
				t.Errorf("(*Wallet).%s, redirected to %s: %+v, %v; want followed %v, else refused as delivered", method, redirect, got.responded.Reply, got.err, followed)
			}
		}
	}
}
