package verifier_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/url"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// exampleCA/exampleLeaf are Example_VerifyResponse's own throwaway
// x509 setup — Example functions take no *testing.T, so they can't use
// this package's own ContractCA/ContractLeaf (which need one to report
// setup failures); panic stands in for t.Fatalf here instead, the
// idiomatic choice for an Example's own unrecoverable setup errors.

func exampleCA(commonName string) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: commonName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert, key
}

func exampleLeaf(commonName string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, issuerURIs ...*url.URL) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: commonName}, URIs: issuerURIs,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert, key
}

// ExampleVerifier_VerifyResponse is the complete round trip
// VerifyResponseRequest.IssuerKeys' own doc comment points to: a
// Verifier builds a signed Authorization Request, a Wallet (package
// wallet — standing in here for whatever real wallet a deployment
// actually talks to) resolves and answers it with a real presented
// credential, and the Verifier verifies the response — wired with
// X5CIssuerKeyResolver, the ready-made SDJWTVCIssuerKeyResolver this
// package ships for the common "I have a trust anchor CA pool" case.
// A deployment with a different trust policy (DID resolution, VCT
// metadata lookup) implements SDJWTVCIssuerKeyResolver itself instead
// (see TestX5CTrustContract for a contract test to run against it).
//
// It shows the lower-level API under AssuranceDevelopment, with no
// status check. A deployment uses Transactions (ExampleNewTransactions)
// instead, which binds each answer to its request and, same-device, to
// the browser that started it, and runs under AssuranceProduction with
// a Status decision and certificate revocation.
// See sqlstore.ExampleDB_productionVerifier for executable production wiring.
func ExampleVerifier_VerifyResponse() {
	// --- Issuer setup: a real (non-self-signed — HAIP §5.3's own MUST)
	// credential issuer certificate, chained to a CA this example will
	// configure as its own trust anchor below.
	issuerCA, issuerCAKey := exampleCA("example-issuer-ca")
	issuerURI := &url.URL{Scheme: "https", Host: "issuer.example.com"}
	issuerCert, issuerKey := exampleLeaf("example-issuer", issuerCA, issuerCAKey, issuerURI)
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	holderJWK, err := attestation.AttestedKey(&holderKey.PublicKey) // any P-256 public key, as a JWK
	if err != nil {
		panic(err)
	}
	sdjwt, _, err := sdjwtvc.Issue(issuerKey, oid4vci.ES256, sdjwtvc.Claims{
		Iss: issuerURI.String(), VCT: "urn:eudi:pid:1", CNF: map[string]any{"jwk": holderJWK},
		Additional: map[string]any{"given_name": sdjwtvc.SD("Jean"), "sub": sdjwtvc.SD("user-42")},
	}, sdjwtvc.IssueOptions{IssuerCertificate: issuerCert})
	if err != nil {
		panic(err)
	}
	held := wallet.HeldCredential{Format: sdjwtvc.CredentialFormat, Credential: sdjwt, HolderKey: holderKey, HolderKeyAlg: oid4vci.ES256}

	// --- Verifier setup: its own signing identity (for the Request
	// Object's own JAR signature) and query.
	verifierCA, verifierCAKey := exampleCA("example-verifier-ca")
	verifierCert, verifierKey := exampleLeaf("example-verifier", verifierCA, verifierCAKey)
	responseURI, err := fapi.ParseEndpointURL("https://verifier.example.com/response")
	if err != nil {
		panic(err)
	}
	query := dcql.Query{Credentials: []dcql.CredentialQuery{
		dcql.SDJWTVCQuery("cred1", "urn:eudi:pid:1", dcql.KeyPath("given_name"), dcql.KeyPath("sub")),
	}}

	v, err := verifier.New(verifier.Config{
		Assurance:          verifier.AssuranceDevelopment,
		ClientCertificate:  verifierCert,
		ResponseURI:        responseURI,
		SigningAlg:         oid4vci.ES256,
		EncValuesSupported: []oid4vci.JWEEnc{oid4vci.A128GCM},
		VPFormatsSupported: map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []string{"ES256"}}},
	}, verifier.Dependencies{Signer: verifierKey, Random: rand.Reader})
	if err != nil {
		panic(err)
	}

	// --- The actual OID4VP exchange: build the request, have a wallet
	// answer it, verify the answer.
	built, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: query})
	if err != nil {
		panic(err)
	}

	// The Wallet trusts Verifiers whose request-signing certificate
	// chains to the verifier CA (OID4VP §5.9.3).
	verifierRoots := x509.NewCertPool()
	verifierRoots.AddCert(verifierCA)
	authReq, err := wallet.ParseAuthorizationRequestContext(context.Background(), wallet.ParseAuthorizationRequestParams{
		RequestObject: built.RequestObject, ClientID: built.ClientID,
		VerifierTrust: wallet.X5CVerifierRoots{Roots: verifierRoots},
	})
	if err != nil {
		panic(err)
	}
	vpToken, err := wallet.PresentCredentials(context.Background(), wallet.PresentationRequest{
		Query: authReq.Query, Credentials: []wallet.HeldCredential{held},
		Audience: authReq.ClientID, Nonce: authReq.Nonce,
	})
	if err != nil {
		panic(err)
	}
	responseJWE, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
		VPToken: vpToken, State: authReq.State,
		EncryptionKey: authReq.ResponseEncryptionKey, EncryptionKeyID: authReq.ResponseEncryptionKeyID,
		EncryptionEnc: authReq.ResponseEncryptionEnc,
	})
	if err != nil {
		panic(err)
	}

	parsed, err := v.ParseDirectPostJWTResponse(responseJWE, built.ResponseDecryptionKey)
	if err != nil {
		panic(err)
	}

	// This issuer may issue PID credentials under the configured CA. During
	// rollover, assign both authorized CA keys to the same issuer name.
	roots := x509.NewCertPool()
	roots.AddCert(issuerCA)
	caID, err := verifier.IssuerCAKeyID(issuerCA.Raw)
	if err != nil {
		panic(err)
	}
	result, err := v.VerifyResponse(context.Background(), verifier.VerifyResponseRequest{
		Query: query, Response: parsed, ExpectedNonce: built.Nonce,
		// NoCheck keeps the example short: a deployment passes
		// certrevocation.CRLs with its CAs' current lists.
		IssuerKeys: &verifier.X5CIssuerKeyResolver{
			RootsByVCT:  map[string]*x509.CertPool{"urn:eudi:pid:1": roots},
			IssuersByCA: map[string][]string{caID: {issuerURI.String()}},
			Revocation:  certrevocation.NoCheck{},
		},
		MaxKeyBindingAge: 5 * time.Minute,
	})
	if err != nil {
		panic(err)
	}

	// This credential profile defines sub as a stable identifier within its
	// issuer. A second issuer can assign the same subject to a different person.
	claims := result.Credentials[0].Claims
	issuer, _ := claims["iss"].(string)
	subject, _ := claims["sub"].(string)
	if issuer == "" || subject == "" {
		panic("missing verified account identifier")
	}
	type accountKey struct{ issuer, subject string }
	accounts := map[accountKey]string{{issuerURI.String(), "user-42"}: "account-17"}
	fmt.Println(claims["given_name"], accounts[accountKey{issuer, subject}])
	// Output: Jean account-17
}
