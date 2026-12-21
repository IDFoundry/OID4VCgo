package issuer_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

const (
	testIssuer                     = "https://issuer.example.com"
	testCredentialEndpoint         = "https://issuer.example.com/credential"
	testNonceEndpoint              = "https://issuer.example.com/nonce"
	testCredentialOfferEndpoint    = "https://issuer.example.com/credential-offer"
	testDeferredCredentialEndpoint = "https://issuer.example.com/deferred_credential"
	testNotificationEndpoint       = "https://issuer.example.com/notification"
)

func mustIssuerURL(t testing.TB, raw string) fapi.URL {
	t.Helper()
	u, err := fapi.ParseIssuerURL(raw)
	if err != nil {
		t.Fatalf("ParseIssuerURL(%q): %v", raw, err)
	}
	return u
}

func mustEndpointURL(t testing.TB, raw string) fapi.URL {
	t.Helper()
	u, err := fapi.ParseEndpointURL(raw)
	if err != nil {
		t.Fatalf("ParseEndpointURL(%q): %v", raw, err)
	}
	return u
}

func validCredentialConfigurations() map[string]issuer.CredentialConfiguration {
	return map[string]issuer.CredentialConfiguration{
		"IdentityCredential": {
			Format:                               "dc+sd-jwt",
			Scope:                                "identity_credential",
			VCT:                                  "https://credentials.example.com/identity_credential",
			CryptographicBindingMethodsSupported: []string{"jwk"},
			CredentialSigningAlgValuesSupported:  []string{"ES256"},
			ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
				oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
			},
		},
	}
}

func validConfig(t testing.TB) issuer.Config {
	t.Helper()
	return issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    mustIssuerURL(t, testIssuer),
		Endpoints: issuer.Endpoints{
			Credential:         mustEndpointURL(t, testCredentialEndpoint),
			Nonce:              mustEndpointURL(t, testNonceEndpoint),
			DeferredCredential: mustEndpointURL(t, testDeferredCredentialEndpoint),
			Notification:       mustEndpointURL(t, testNotificationEndpoint),
		},
		Limits: issuer.Limits{
			NonceLifetime:                time.Minute,
			CredentialOfferLifetime:      time.Hour,
			DeferredIssuancePollInterval: 10 * time.Second,
			DeferredTransactionLifetime:  time.Hour,
			NotificationLifetime:         24 * time.Hour,
		},
		CredentialConfigurationsSupported: validCredentialConfigurations(),
		CredentialOfferEndpoint:           mustEndpointURL(t, testCredentialOfferEndpoint),
	}
}

// testSDJWTSigner is an SD-JWT VC signer with a certificate a test CA
// issued, as AssuranceProduction (without AllowUnanchoredSDJWTVC) and
// haip.IssuerProfile require (HAIP 1.0 §6.1.1).
func testSDJWTSigner(t testing.TB) *issuer.SDJWTSigner {
	t.Helper()
	ca, caKey := testcert.CA(t, "test issuer CA")
	cert, key := testcert.Leaf(t, "test issuer", ca, caKey)
	return &issuer.SDJWTSigner{Signer: key, Alg: jose.ES256, IssuerCertificate: cert}
}

func testMdocSigner(t testing.TB) *issuer.MdocSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cert := testcert.SelfSigned(t, "mdoc test issuer", &key.PublicKey, key)
	return &issuer.MdocSigner{Signer: key, Alg: cose.ES256, X5Chain: [][]byte{cert.Raw}}
}

func validDependencies(t testing.TB) issuer.Dependencies {
	t.Helper()
	return issuer.Dependencies{
		Nonces:               newFakeNonceStore(),
		Random:               rand.Reader,
		SDJWTSigner:          testSDJWTSigner(t),
		CredentialOffers:     newFakeCredentialOfferStore(),
		DeferredTransactions: newFakeDeferredTransactionStore(),
		Notifications:        newFakeNotificationStore(),
	}
}

func TestNewAcceptsValidConfig(t *testing.T) {
	if _, err := issuer.New(validConfig(t), validDependencies(t)); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewChecksSDJWTSigningAlgorithmAgainstKey(t *testing.T) {
	cfg := validConfig(t)
	cc := cfg.CredentialConfigurationsSupported[testSDJWTConfigID]
	cc.CredentialSigningAlgValuesSupported = []string{"EdDSA"}
	cfg.CredentialConfigurationsSupported[testSDJWTConfigID] = cc
	deps := validDependencies(t)
	deps.SDJWTSigner.Alg = jose.EdDSA
	if _, err := issuer.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "sdjwt_signer.alg") {
		t.Fatalf("P-256 signer with EdDSA: %v", err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deps.SDJWTSigner = &issuer.SDJWTSigner{Signer: key, Alg: jose.EdDSA}
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("Ed25519 signer with EdDSA: %v", err)
	}
}

func TestNewAcceptsFullySpecifiedMdocEd25519(t *testing.T) {
	cfg := validConfig(t)
	cfg.CredentialConfigurationsSupported = map[string]issuer.CredentialConfiguration{
		"document": {
			DocType: "org.iso.18013.5.1.mDL", Format: "mso_mdoc", CryptographicBindingMethodsSupported: []string{"cose_key"},
			ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
				oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
			},
			CredentialSigningAlgValuesSupportedCOSE: []oid4vci.COSEAlg{oid4vci.COSEEd25519},
		},
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := testcert.CA(t, "test CA")
	leaf := testcert.LeafFor(t, "document signer", pub, ca, caKey)
	deps := validDependencies(t)
	deps.MdocSigner = &issuer.MdocSigner{Signer: key, Alg: oid4vci.COSEEd25519, X5Chain: [][]byte{leaf.Raw}}
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatal(err)
	}
	deps.MdocSigner.Signer = testP256Key(t)
	if _, err := issuer.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "doesn't match the signer's key") {
		t.Fatalf("P-256 key with COSE Ed25519: %v", err)
	}
}

func TestNewAcceptsNonceEndpointDisabled(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.Nonce = fapi.URL{}
	cfg.Limits.NonceLifetime = 0
	cfg.Limits.MaxProofAge = time.Minute
	deps := validDependencies(t)
	deps.Nonces = nil
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewAcceptsCredentialOfferEndpointDisabled(t *testing.T) {
	cfg := validConfig(t)
	cfg.CredentialOfferEndpoint = fapi.URL{}
	cfg.Limits.CredentialOfferLifetime = 0
	deps := validDependencies(t)
	deps.CredentialOffers = nil
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewAcceptsDeferredCredentialEndpointDisabled(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.DeferredCredential = fapi.URL{}
	cfg.Limits.DeferredIssuancePollInterval = 0
	deps := validDependencies(t)
	deps.DeferredTransactions = nil
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewAcceptsNotificationEndpointDisabled(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.Notification = fapi.URL{}
	deps := validDependencies(t)
	deps.Notifications = nil
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewRejectsMissingNotificationsDependency(t *testing.T) {
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = nil
	if _, err := issuer.New(cfg, deps); err == nil {
		t.Fatalf("New = nil error, want error (endpoints.notification is set but dependencies.notifications is nil)")
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cases := map[string]func(*issuer.Config){
		"zero issuer":                                        func(c *issuer.Config) { c.Issuer = fapi.URL{} },
		"zero credential endpoint":                           func(c *issuer.Config) { c.Endpoints.Credential = fapi.URL{} },
		"empty credential configurations":                    func(c *issuer.Config) { c.CredentialConfigurationsSupported = nil },
		"zero nonce lifetime with endpoint":                  func(c *issuer.Config) { c.Limits.NonceLifetime = 0 },
		"zero credential offer lifetime with endpoint":       func(c *issuer.Config) { c.Limits.CredentialOfferLifetime = 0 },
		"zero deferred issuance poll interval with endpoint": func(c *issuer.Config) { c.Limits.DeferredIssuancePollInterval = 0 },
		"sub-second deferred issuance poll interval":         func(c *issuer.Config) { c.Limits.DeferredIssuancePollInterval = 500 * time.Millisecond },
		"invalid display": func(c *issuer.Config) {
			c.Display = []oid4vci.Display{{Logo: &oid4vci.Logo{}}}
		},
		"invalid batch credential issuance": func(c *issuer.Config) {
			c.BatchCredentialIssuance = &oid4vci.BatchCredentialIssuance{BatchSize: 1}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			mutate(&cfg)
			if _, err := issuer.New(cfg, validDependencies(t)); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

func TestNewRejectsInvalidCredentialConfiguration(t *testing.T) {
	cases := map[string]issuer.CredentialConfiguration{
		"empty format": {Format: "", CryptographicBindingMethodsSupported: nil},
		"binding methods without proof types": {
			Format: "dc+sd-jwt", VCT: "https://credentials.example.com/identity_credential",
			CryptographicBindingMethodsSupported: []string{"jwk"},
		},
		"proof types without binding methods": {
			Format: "dc+sd-jwt", VCT: "https://credentials.example.com/identity_credential",
			ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
				oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
			},
		},
		"proof type with no algorithms": {
			Format: "dc+sd-jwt", VCT: "https://credentials.example.com/identity_credential",
			CryptographicBindingMethodsSupported: []string{"jwk"},
			ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
				oid4vci.ProofTypeJWT: {},
			},
		},
		"both JOSE and COSE signing algs set": {
			Format:                                  "mso_mdoc",
			CredentialSigningAlgValuesSupported:     []string{"ES256"},
			CredentialSigningAlgValuesSupportedCOSE: []cose.Alg{cose.ES256},
		},
		"invalid credential_metadata": {
			Format: "dc+sd-jwt", VCT: "https://credentials.example.com/identity_credential",
			CredentialMetadata: &oid4vci.CredentialMetadata{
				Claims: []oid4vci.ClaimsDescription{{Path: nil}},
			},
		},
		"sdjwtvc format missing vct": {
			Format: "dc+sd-jwt",
		},
		"mdoc format missing doctype": {
			Format: "mso_mdoc",
		},
		"sdjwtvc format with COSE signing algs": {
			Format: "dc+sd-jwt", VCT: "https://credentials.example.com/identity_credential",
			CredentialSigningAlgValuesSupportedCOSE: []cose.Alg{cose.ES256},
		},
		"mdoc format with JOSE signing algs": {
			Format: "mso_mdoc", DocType: "org.iso.18013.5.1.mDL",
			CredentialSigningAlgValuesSupported: []string{"ES256"},
		},
	}
	for name, cc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.CredentialConfigurationsSupported = map[string]issuer.CredentialConfiguration{"x": cc}
			if _, err := issuer.New(cfg, validDependencies(t)); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

// TestNewRefusesUnservedProofType: a Credential Configuration
// advertising a proof type the Credential Endpoint doesn't serve (di_vp,
// OpenID4VCI 1.0 Appendix F.2) is refused by New, naming the two it
// does, rather than published in proof_types_supported and refused
// with invalid_proof on every Credential Request. The two it serves,
// together, pass.
func TestNewRefusesUnservedProofType(t *testing.T) {
	cfg, deps := validConfig(t), validDependencies(t)
	cc := cfg.CredentialConfigurationsSupported["IdentityCredential"]
	cc.ProofTypesSupported = map[string]oid4vci.ProofTypeConfiguration{
		oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
		"di_vp":              {ProofSigningAlgValuesSupported: []string{"eddsa-2022"}},
	}
	cfg.CredentialConfigurationsSupported["IdentityCredential"] = cc
	_, err := issuer.New(cfg, deps)
	if err == nil {
		t.Fatal("New accepted a configuration advertising the di_vp proof type")
	}
	for _, want := range []string{`proof_types_supported["di_vp"]`, `"jwt"`, `"attestation"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("New = %v, want it to name %s", err, want)
		}
	}

	cc.ProofTypesSupported = map[string]oid4vci.ProofTypeConfiguration{
		oid4vci.ProofTypeJWT:         {ProofSigningAlgValuesSupported: []string{"ES256"}},
		oid4vci.ProofTypeAttestation: {ProofSigningAlgValuesSupported: []string{"ES256"}},
	}
	cfg.CredentialConfigurationsSupported["IdentityCredential"] = cc
	deps.AttestationVerifier = fixedAttestationVerifier{pub: testP256Key(t).Public(), alg: jose.ES256}
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("New with the jwt and attestation proof types: %v", err)
	}
}

func TestNewRejectsMissingSignerDependencies(t *testing.T) {
	sdjwtConfig := issuer.CredentialConfiguration{
		Format: "dc+sd-jwt", CryptographicBindingMethodsSupported: []string{"jwk"},
		ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
			oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
		},
	}
	mdocConfig := issuer.CredentialConfiguration{
		Format: "mso_mdoc", CryptographicBindingMethodsSupported: []string{"cose_key"},
		ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
			oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
		},
	}
	attestationConfig := issuer.CredentialConfiguration{
		Format: "dc+sd-jwt", CryptographicBindingMethodsSupported: []string{"jwk"},
		ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
			oid4vci.ProofTypeAttestation: {ProofSigningAlgValuesSupported: []string{"ES256"}},
		},
	}

	cases := []struct {
		name   string
		cc     issuer.CredentialConfiguration
		mutate func(*issuer.Dependencies)
	}{
		{"missing sdjwt_signer", sdjwtConfig, func(d *issuer.Dependencies) { d.SDJWTSigner = nil }},
		{"sdjwt_signer with nil signer", sdjwtConfig, func(d *issuer.Dependencies) { d.SDJWTSigner = &issuer.SDJWTSigner{Alg: jose.ES256} }},
		{"sdjwt_signer with empty alg", sdjwtConfig, func(d *issuer.Dependencies) {
			d.SDJWTSigner = &issuer.SDJWTSigner{Signer: testP256Key(t)}
		}},
		{"sdjwt_signer with unsupported alg", sdjwtConfig, func(d *issuer.Dependencies) {
			d.SDJWTSigner = &issuer.SDJWTSigner{Signer: testP256Key(t), Alg: jose.Alg("RS256")}
		}},
		{"missing mdoc_signer", mdocConfig, func(d *issuer.Dependencies) { d.MdocSigner = nil }},
		{"mdoc_signer with nil signer", mdocConfig, func(d *issuer.Dependencies) {
			d.MdocSigner = &issuer.MdocSigner{Alg: cose.ES256, X5Chain: [][]byte{{1}}}
		}},
		{"mdoc_signer with zero alg", mdocConfig, func(d *issuer.Dependencies) {
			d.MdocSigner = &issuer.MdocSigner{Signer: testP256Key(t), X5Chain: [][]byte{{1}}}
		}},
		{"mdoc_signer with unsupported alg", mdocConfig, func(d *issuer.Dependencies) {
			d.MdocSigner = &issuer.MdocSigner{Signer: testP256Key(t), Alg: cose.Alg(-999), X5Chain: [][]byte{{1}}}
		}},
		{"mdoc_signer with empty x5chain", mdocConfig, func(d *issuer.Dependencies) {
			d.MdocSigner = &issuer.MdocSigner{Signer: testP256Key(t), Alg: cose.ES256}
		}},
		{"missing attestation_verifier", attestationConfig, func(d *issuer.Dependencies) { d.AttestationVerifier = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.CredentialConfigurationsSupported = map[string]issuer.CredentialConfiguration{"x": tc.cc}
			deps := validDependencies(t)
			deps.MdocSigner = testMdocSigner(t)
			tc.mutate(&deps)
			if _, err := issuer.New(cfg, deps); err == nil {
				t.Fatalf("New(%s) = nil error, want error", tc.name)
			}
		})
	}
}

func TestNewWithDefaultRandom(t *testing.T) {
	cfg, deps := validConfig(t), validDependencies(t)
	deps.Random = nil
	i, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if i.Assurance() != cfg.Assurance {
		t.Fatalf("assurance = %v", i.Assurance())
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	cfg := validConfig(t)
	cases := map[string]func(*issuer.Dependencies){
		"nil nonces (nonce endpoint configured)": func(d *issuer.Dependencies) { d.Nonces = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			deps := validDependencies(t)
			mutate(&deps)
			if _, err := issuer.New(cfg, deps); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

// The Credential Issuer Identifier has no query or fragment (OpenID4VCI
// §12.2.1), however the URL was built.
func TestNew_RefusesAnIssuerWithAQuery(t *testing.T) {
	for _, raw := range []string{testIssuer + "?tenant=a", testIssuer + "?"} {
		u, err := fapi.ParseEndpointURL(raw)
		if err != nil {
			continue // refused already when parsed
		}
		cfg := validConfig(t)
		cfg.Issuer = u
		if _, err := issuer.New(cfg, validDependencies(t)); err == nil || !strings.Contains(err.Error(), "query") {
			t.Errorf("%s: %v, want refused", raw, err)
		}
	}
}
