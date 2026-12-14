package verifier_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestSDJWTEd25519IssuerIdentifiers(t *testing.T) {
	ca, caKey := testcert.CA(t, "issuer root")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := testcert.LeafFor(t, "issuer", pub, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	exp := time.Now().Add(time.Hour).Unix()
	claims := sdjwtvc.Claims{VCT: testVCT, Exp: &exp}
	for _, alg := range []oid4vci.JOSEAlg{oid4vci.Ed25519, oid4vci.EdDSA} {
		t.Run(string(alg), func(t *testing.T) {
			compact, _, err := sdjwtvc.Issue(key, alg, claims, sdjwtvc.IssueOptions{IssuerCertificate: leaf})
			if err != nil {
				t.Fatal(err)
			}
			conf := oid4vci.CredentialConfigurationMetadata{Format: sdjwtvc.CredentialFormat, VCT: testVCT}
			if _, err := wallet.VerifyIssuedCredential(t.Context(), wallet.VerifyIssuedCredentialParams{Configuration: conf, Credential: compact, IssuerRoots: roots}); err != nil {
				t.Fatal(err)
			}
			formats := wallet.VPFormats{sdjwtvc.CredentialFormat: {SDJWTAlgValues: []string{oid4vci.Ed25519}}}
			if !formats.Accepts(wallet.HeldCredential{Format: sdjwtvc.CredentialFormat, Credential: compact}) {
				t.Fatal("wallet did not select the issued credential")
			}
			result, err := newTestVerifier(t).VerifyResponse(t.Context(), verifier.VerifyResponseRequest{Query: unboundQuery(t), Response: verifier.ParsedResponse{VPToken: map[string][]string{"pid": {compact}}}, ExpectedNonce: "n", MaxKeyBindingAge: time.Hour, IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}})
			if err != nil || len(result.Credentials) != 1 {
				t.Fatalf("VerifyResponse: %v, %v", result, err)
			}
		})
	}
	if _, _, err := sdjwtvc.Issue(caKey, oid4vci.Ed25519, claims, sdjwtvc.IssueOptions{}); err == nil {
		t.Fatal("accepted a P-256 signer for Ed25519")
	}
}
