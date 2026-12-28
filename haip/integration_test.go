package haip_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/fapigo/fapihttp"

	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// fixedAttestationVerifier is a minimal issuer.AttestationVerifier for
// this test — trusting a single fixed key, standing in for whatever
// trust policy a real deployment would apply.
type fixedAttestationVerifier struct {
	pub crypto.PublicKey
	alg jose.Alg
}

func (v fixedAttestationVerifier) ResolveAttestationKey(context.Context, attestation.KeyAttestation) (crypto.PublicKey, jose.Alg, error) {
	return v.pub, v.alg, nil
}

// TestRecommendedIssuerConfigWorksWithIssuerNew wires
// RecommendedIssuerConfig's own ProofTypesSupported into a real
// CredentialConfiguration and confirms the result both passes
// issuer.New and satisfies ValidateIssuerConfig — this package's real
// purpose, and the simplest way to keep its recommendations from
// silently drifting out of sync with what issuer actually accepts.
func TestRecommendedIssuerConfigWorksWithIssuerNew(t *testing.T) {
	cfg, deps := recommendedIssuer(t)
	if err := haip.ValidateIssuerConfig(cfg, deps); err != nil {
		t.Fatalf("ValidateIssuerConfig: %v", err)
	}
	cfg.Profile = haip.IssuerProfile{}
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("issuer.New with haip.IssuerProfile: %v", err)
	}
}

func TestIssuerProfileRequiresCertificateAttestation(t *testing.T) {
	cfg, deps := recommendedIssuer(t)
	cfg.Profile = haip.IssuerProfile{}
	deps.AttestationVerifier = fixedAttestationVerifier{}
	if _, err := issuer.New(cfg, deps); err == nil {
		t.Fatal("HAIP profile accepted a key-only attestation resolver")
	}
	ca, caKey := testcert.CA(t, "attester CA")
	leaf, _ := testcert.Leaf(t, "attester", ca, caKey)
	profile := haip.IssuerProfile{}
	if err := profile.CheckAttestationSigner(issuer.VerifiedKeyAttestation{SignerKey: leaf.PublicKey, SignerCertificates: []*x509.Certificate{leaf}}); err != nil {
		t.Fatal(err)
	}
	if err := profile.CheckAttestationSigner(issuer.VerifiedKeyAttestation{SignerKey: ca.PublicKey, SignerCertificates: []*x509.Certificate{leaf}}); err == nil {
		t.Fatal("accepted a leaf for a different signing key")
	}
	deps.AttestationVerifier = (*issuer.X5CAttestationVerifier)(nil)
	if err := haip.ValidateIssuerConfig(cfg, deps); err == nil {
		t.Fatal("accepted a nil verifier")
	}
	for _, chain := range [][]*x509.Certificate{nil, {ca}, {leaf, ca}} {
		if err := profile.CheckAttestationSigner(issuer.VerifiedKeyAttestation{SignerKey: leaf.PublicKey, SignerCertificates: chain}); err == nil {
			t.Fatal("invalid Appendix D signer chain accepted")
		}
	}
}

// recommendedIssuer is a development issuer built from RecommendedIssuerConfig.
func recommendedIssuer(t *testing.T) (issuer.Config, issuer.Dependencies) {
	t.Helper()
	issuerURL, err := fapi.ParseIssuerURL("https://issuer.example.com")
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	credentialEndpoint, err := fapi.ParseEndpointURL("https://issuer.example.com/credential")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	nonceEndpoint, err := fapi.ParseEndpointURL("https://issuer.example.com/nonce")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	// A CA-issued signing certificate, as HAIP 1.0 §6.1.1's x5c needs.
	ca, caKey := testcert.CA(t, "issuer CA")
	signerCert, signer := testcert.Leaf(t, "issuer", ca, caKey)

	rec := haip.RecommendedIssuerConfig()
	cfg := issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    issuerURL,
		Endpoints: issuer.Endpoints{
			Credential: credentialEndpoint,
			Nonce:      nonceEndpoint,
		},
		Limits: issuer.Limits{NonceLifetime: time.Minute},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"IdentityCredential": {
				Format:                               "dc+sd-jwt",
				Scope:                                "identity_credential",
				VCT:                                  "https://credentials.example.com/identity_credential",
				CryptographicBindingMethodsSupported: []string{"jwk"},
				CredentialSigningAlgValuesSupported:  []string{string(haip.RecommendedJOSEAlgorithm)},
				ProofTypesSupported:                  rec.ProofTypesSupported,
			},
		},
	}

	deps := issuer.Dependencies{
		Nonces:              storage.NewNonceStore(),
		Random:              rand.Reader,
		SDJWTSigner:         &issuer.SDJWTSigner{Signer: signer, Alg: haip.RecommendedJOSEAlgorithm, IssuerCertificate: signerCert},
		AttestationVerifier: issuer.X5CAttestationVerifier{Roots: x509.NewCertPool()},
	}
	return cfg, deps
}

// TestRecommendedWalletConfigWorksWithWalletNew wires
// RecommendedWalletConfig's own ProofSigningAlg into a real wallet.Config
// and confirms the result passes wallet.New — the simplest way to keep
// this recommendation from silently drifting out of sync with what
// wallet actually accepts.
func TestRecommendedWalletConfigWorksWithWalletNew(t *testing.T) {
	rec := haip.RecommendedWalletConfig()
	_, err := wallet.New(wallet.Config{
		Assurance:       wallet.AssuranceDevelopment,
		ProofSigningAlg: rec.ProofSigningAlg,
		Fetch:           fapihttp.FetcherConfig{MaxResponseBytes: 1 << 20, RequestTimeout: 5 * time.Second},
	}, wallet.Dependencies{
		// wallet.New never actually dials out — it only needs a non-nil
		// HTTPClient to validate Dependencies, so http.DefaultClient (a
		// real *http.Client, which trivially satisfies the interface)
		// stands in rather than a test-only fake this package has no
		// other use for.
		HTTP:  http.DefaultClient,
		Clock: wallet.ClockFunc(time.Now),
	})
	if err != nil {
		t.Fatalf("wallet.New: %v", err)
	}
}

// TestRecommendedVerifierConfigWorksWithVerifierNew wires
// RecommendedVerifierConfig's own SigningAlg/EncValuesSupported into a
// real verifier.Config and confirms the result passes verifier.New —
// the simplest way to keep this recommendation from silently drifting
// out of sync with what verifier actually accepts.
func TestRecommendedVerifierConfigWorksWithVerifierNew(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cert := testcert.SelfSigned(t, "haip verifier test", &signer.PublicKey, signer)
	responseURI, err := fapi.ParseEndpointURL("https://verifier.example.com/response")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	rec := haip.RecommendedVerifierConfig()
	_, err = verifier.New(verifier.Config{
		Assurance:          verifier.AssuranceDevelopment,
		ClientCertificate:  cert,
		ResponseURI:        responseURI,
		SigningAlg:         rec.SigningAlg,
		EncValuesSupported: rec.EncValuesSupported,
		VPFormatsSupported: map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []string{"ES256"}}},
	}, verifier.Dependencies{
		Signer: signer,
		Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}
}
