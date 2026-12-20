package issuer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// ed25519Identifiers are Ed25519's two JOSE identifiers, EdDSA (RFC
// 8037) and the fully specified Ed25519 (RFC 9864), either of which
// an issuer's proof_signing_alg_values_supported may list and a
// Wallet's header may spell, independently of each other.
var ed25519Identifiers = []string{oid4vci.Ed25519, oid4vci.EdDSA}

func newEd25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// ed25519JWTProof is a jwt proof signed by key under alg, conveying its
// key by jwk and, when keyAttestation is set, carrying it in its
// key_attestation header.
func ed25519JWTProof(t *testing.T, key ed25519.PrivateKey, alg, nonce, keyAttestation string) string {
	t.Helper()
	var jwkObj map[string]any
	if err := json.Unmarshal(jwkJSON(t, key.Public()), &jwkObj); err != nil {
		t.Fatal(err)
	}
	header := map[string]any{"typ": "openid4vci-proof+jwt", "jwk": jwkObj}
	if keyAttestation != "" {
		header["key_attestation"] = keyAttestation
	}
	payload, err := json.Marshal(map[string]any{"aud": testIssuer, "iat": time.Now().Unix(), "nonce": nonce})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jose.Sign(jose.Alg(alg), key, header, payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A jwt proof by an Ed25519 key is accepted under whichever of
// Ed25519's identifiers the proof type lists and whichever its header
// spells, whether the key is the proof's own or one the key
// attestation in its key_attestation header attests: both identifiers
// name one algorithm, and every path holds a key to the same list. A
// list naming neither refuses the proof.
func TestRequestCredential_Ed25519IdentifiersJWTProof(t *testing.T) {
	edPub, edPriv := newEd25519Key(t)
	for _, listed := range ed25519Identifiers {
		for _, headerAlg := range ed25519Identifiers {
			for _, attested := range []bool{false, true} {
				t.Run(fmt.Sprintf("list %s, header %s, attested %t", listed, headerAlg, attested), func(t *testing.T) {
					f := newCredentialEndpointFixture(t, withProofAlgs([]string{listed, oid4vci.ES256}, nil))
					n := f.issueNonce(t)
					var ka string
					if attested {
						ka = keyAttestationForJWT(t, f.attestationSigner, n, false, edPub)
					}
					resp, err := requestSDJWTWith(f, oid4vci.ProofTypeJWT, ed25519JWTProof(t, edPriv, headerAlg, n, ka))
					if err != nil || len(resp.Credentials) != 1 {
						t.Fatalf("issued %d credentials, %v; want 1", len(resp.Credentials), err)
					}
				})
			}
		}
	}
	for _, headerAlg := range ed25519Identifiers {
		t.Run("unlisted, header "+headerAlg, func(t *testing.T) {
			f := newCredentialEndpointFixture(t, withProofAlgs([]string{oid4vci.ES256}, nil))
			_, err := requestSDJWTWith(f, oid4vci.ProofTypeJWT, ed25519JWTProof(t, edPriv, headerAlg, f.issueNonce(t), ""))
			assertIssuerError(t, err, issuer.ErrorInvalidProof)
		})
	}
}

// A key attestation signed by an Ed25519 attester whose certificate
// X5CAttestationVerifier trusts — which reports the algorithm the
// key derives, EdDSA, whatever the header spells — is accepted under
// the attestation proof type whichever of Ed25519's identifiers that
// type lists and whichever the attestation's header spells (OpenID4VCI
// 1.0 Appendix F.3), and refused under a list naming neither.
func TestRequestCredential_Ed25519IdentifiersAttestationSigner(t *testing.T) {
	attPub, attPriv := newEd25519Key(t)
	ca, caKey := testcert.CA(t, "Wallet Provider")
	leaf := testcert.LeafFor(t, "attester", attPub, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	holder := testP256Key(t)
	trustAttester := func(_ *issuer.Config, deps *issuer.Dependencies) {
		deps.AttestationVerifier = issuer.X5CAttestationVerifier{Roots: roots, Revocation: certrevocation.NoCheck{}, SingleWalletProvider: true}
	}
	issue := func(t *testing.T, alg, nonce string) string {
		t.Helper()
		compact, err := attestation.Issue(attPriv, jose.Alg(alg), attestation.Header{X5C: []string{base64.StdEncoding.EncodeToString(leaf.Raw)}}, attestation.Claims{
			IssuedAt: time.Now().Unix(), AttestedKeys: []json.RawMessage{jwkJSON(t, &holder.PublicKey)}, Nonce: nonce,
		})
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}
	for _, listed := range ed25519Identifiers {
		for _, headerAlg := range ed25519Identifiers {
			t.Run(fmt.Sprintf("list %s, header %s", listed, headerAlg), func(t *testing.T) {
				f := newCredentialEndpointFixture(t, withProofAlgs([]string{oid4vci.ES256}, []string{listed}), trustAttester)
				resp, err := requestSDJWTWith(f, oid4vci.ProofTypeAttestation, issue(t, headerAlg, f.issueNonce(t)))
				if err != nil || len(resp.Credentials) != 1 {
					t.Fatalf("issued %d credentials, %v; want 1", len(resp.Credentials), err)
				}
			})
		}
	}
	for _, headerAlg := range ed25519Identifiers {
		t.Run("unlisted, header "+headerAlg, func(t *testing.T) {
			f := newCredentialEndpointFixture(t, withProofAlgs([]string{oid4vci.ES256}, []string{oid4vci.ES256}), trustAttester)
			_, err := requestSDJWTWith(f, oid4vci.ProofTypeAttestation, issue(t, headerAlg, f.issueNonce(t)))
			assertIssuerError(t, err, issuer.ErrorInvalidProof)
		})
	}
}
