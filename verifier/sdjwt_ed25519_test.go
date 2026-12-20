package verifier_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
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

// A Key Binding JWT by an Ed25519 holder key verifies under either of
// Ed25519's identifiers in its header, EdDSA (RFC 8037) or the fully
// specified Ed25519 (RFC 9864), as the Issuer-signed JWT does; one
// whose header names another algorithm is refused as holder binding.
func TestSDJWTEd25519KeyBindingIdentifiers(t *testing.T) {
	holderPub, holderKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderJWK, err := jwk.Marshal(holderPub)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey := testP256Key(t)
	sdjwt, _, err := sdjwtvc.Issue(issuerKey, jose.ES256, sdjwtvc.Claims{
		VCT: testVCT, CNF: map[string]any{"jwk": holderJWK}, Additional: map[string]any{"given_name": "Alice"},
	}, sdjwtvc.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pres, err := sdjwtvc.Parse(sdjwt)
	if err != nil {
		t.Fatal(err)
	}
	v := newTestVerifier(t)
	query := testIdentityQuery(t)
	built, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: query})
	if err != nil {
		t.Fatal(err)
	}
	aud, nonce := v.ClientID(), built.Nonce
	verify := func(t *testing.T, kbJWT string) error {
		t.Helper()
		p := pres
		p.KeyBindingJWT = kbJWT
		compact, err := p.Compact()
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.VerifyResponse(t.Context(), verifier.VerifyResponseRequest{
			Query: query, Response: verifier.ParsedResponse{VPToken: map[string][]string{"identity_credential": {compact}}},
			ExpectedNonce: nonce, IssuerKeys: fixedSDJWTVCIssuerKeyResolver{pub: &issuerKey.PublicKey, alg: jose.ES256}, MaxKeyBindingAge: time.Hour,
		})
		return err
	}
	for _, alg := range []oid4vci.JOSEAlg{oid4vci.Ed25519, oid4vci.EdDSA} {
		t.Run(string(alg), func(t *testing.T) {
			kbJWT, err := sdjwtvc.NewKeyBindingJWT(holderKey, alg, pres, sdjwtvc.SHA256, sdjwtvc.KeyBindingClaims{Audience: aud, Nonce: nonce})
			if err != nil {
				t.Fatal(err)
			}
			if err := verify(t, kbJWT); err != nil {
				t.Fatalf("KB-JWT signed %s: %v", alg, err)
			}
		})
	}
	t.Run("ES256 header over the Ed25519 key", func(t *testing.T) {
		sdHash, err := pres.SDHash(sdjwtvc.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		header, err := json.Marshal(map[string]any{"alg": oid4vci.ES256, "typ": sdjwtvc.KeyBindingTyp})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]any{"iat": time.Now().Unix(), "aud": aud, "nonce": nonce, "sd_hash": sdHash})
		if err != nil {
			t.Fatal(err)
		}
		enc := base64.RawURLEncoding.EncodeToString
		input := enc(header) + "." + enc(payload)
		err = verify(t, input+"."+enc(ed25519.Sign(holderKey, []byte(input))))
		var verr *verifier.Error
		if !errors.As(err, &verr) || verr.Reason() != verifier.ReasonHolderBinding {
			t.Fatalf("KB-JWT with an ES256 header by an Ed25519 key: %v, want %s", err, verifier.ReasonHolderBinding)
		}
	})
}
