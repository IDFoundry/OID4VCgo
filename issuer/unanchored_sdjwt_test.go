package issuer_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// TestNew_AllowUnanchoredSDJWTVC: under AssuranceProduction an SD-JWT VC
// signer without a certificate is refused unless
// Config.AllowUnanchoredSDJWTVC says every Verifier trusts the key by
// JWKS or DID; with it, New takes the signer and the issuer signs
// SD-JWT VCs with no x5c header. Under AssuranceDevelopment, without a
// profile, nothing requires the certificate.
func TestNew_AllowUnanchoredSDJWTVC(t *testing.T) {
	cfg, deps := productionIssuer(t)
	deps.SDJWTSigner = &issuer.SDJWTSigner{Signer: testP256Key(t), Alg: jose.ES256}
	if _, err := issuer.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "allow_unanchored_sdjwt_vc") {
		t.Fatalf("production without a signer certificate: %v, want it refused, naming the opt-out", err)
	}
	cfg.AllowUnanchoredSDJWTVC = true
	iss, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatalf("production with AllowUnanchoredSDJWTVC: %v", err)
	}
	const nonce = "test-nonce"
	nonces := deps.Nonces.(assuredNonceStore).NonceStore.(*fakeNonceStore)
	if err := nonces.Issue(context.Background(), issuer.NonceIssuance{Owner: testIssuer, Nonce: nonce, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatalf("Issue nonce: %v", err)
	}
	resp, err := iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{
		ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}, Audience: []string{testIssuer},
	}, issuer.CredentialRequest{
		CredentialConfigurationID: "IdentityCredential",
		Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: {buildJWTProof(t, testP256Key(t), testIssuer, nonce)}},
		SDJWTClaims:               testSDJWTClaims(),
	})
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	if len(resp.Credentials) != 1 {
		t.Fatalf("got %d credentials, want 1", len(resp.Credentials))
	}
	issuerJWT, _, _ := strings.Cut(resp.Credentials[0].Credential, "~")
	header, _, err := jose.DecodeUnverified(issuerJWT)
	if err != nil {
		t.Fatalf("DecodeUnverified: %v", err)
	}
	if x5c, ok := header["x5c"]; ok {
		t.Errorf("header x5c = %v, want none: the signer has no certificate", x5c)
	}

	cfg, deps = validConfig(t), validDependencies(t)
	deps.SDJWTSigner.IssuerCertificate = nil
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Errorf("development without a signer certificate or a profile: %v", err)
	}
}
