package wallet_test

import (
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// With IssuerMetadataRoots, production requires IssuerMetadataAge
// decided: MaxAge or AnyAge; an unset limit is refused naming the
// field, and a negative bound at every assurance level.
func TestProductionSignedMetadataAgeDecision(t *testing.T) {
	cfg := validConfig()
	cfg.Assurance, cfg.Fetch.AllowLoopbackHTTP = wallet.AssuranceProduction, false
	cfg.IssuerMetadataRoots, cfg.IssuerMetadataRevocation = x509.NewCertPool(), certrevocation.NoCheck{}
	for _, tc := range []struct {
		age    oid4vci.AgeLimit
		refuse string
	}{
		{oid4vci.AgeLimit{}, "issuer_metadata_roots requires issuer_metadata_age under AssuranceProduction"},
		{oid4vci.MaxAge(time.Hour), ""},
		{oid4vci.AnyAge(), ""},
		{oid4vci.MaxAge(-time.Second), "issuer_metadata_age is -1s: it must be positive"},
	} {
		cfg.IssuerMetadataAge = tc.age
		_, err := wallet.New(cfg, productionDependencies())
		switch {
		case tc.refuse == "" && err != nil:
			t.Errorf("age %s: %v, want it taken", tc.age, err)
		case tc.refuse != "" && (err == nil || !strings.Contains(err.Error(), tc.refuse)):
			t.Errorf("age %s: %v, want it refused naming %q", tc.age, err, tc.refuse)
		}
	}
	development := cfg
	development.Assurance, development.Fetch.AllowLoopbackHTTP = wallet.AssuranceDevelopment, true
	development.IssuerMetadataAge = oid4vci.MaxAge(-time.Second)
	if _, err := wallet.New(development, validDependencies()); err == nil || !strings.Contains(err.Error(), "must be positive") {
		t.Errorf("development, negative age: %v, want it refused", err)
	}
	development.IssuerMetadataAge = oid4vci.AgeLimit{}
	if _, err := wallet.New(development, validDependencies()); err != nil {
		t.Errorf("development, unset age: %v, want it taken", err)
	}
}

func TestSignedMetadataSignerRole(t *testing.T) {
	ca, caKey := testcert.CA(t, "metadata CA")
	leaf, key := testcert.Issue(t, &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	url := serveMetadata(t, func(url, _ string) (string, string) {
		token, err := issuer.SignMetadataJWS(testMetadata(t, url), key, jose.ES256, leaf)
		if err != nil {
			t.Fatal(err)
		}
		return "application/jwt", token
	})
	cfg := validConfig()
	cfg.IssuerMetadataRoots = roots
	deps := validDependencies()
	deps.HTTP = http.DefaultClient
	w, err := wallet.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.FetchCredentialIssuerMetadata(t.Context(), url); err == nil || !strings.Contains(err.Error(), "extended key usage") {
		t.Fatalf("default role: %v", err)
	}
	cfg.IssuerMetadataLeafPolicy = func(cert *x509.Certificate, _ [][]*x509.Certificate) error {
		return cert.CheckSignatureFrom(ca)
	}
	w, err = wallet.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.FetchCredentialIssuerMetadata(t.Context(), url); err != nil {
		t.Errorf("configured signer: %v", err)
	}
}
