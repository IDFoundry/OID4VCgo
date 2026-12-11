package wallet_test

import (
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestProductionSignedMetadataAgeDecision(t *testing.T) {
	cfg := validConfig()
	cfg.Assurance, cfg.Fetch.AllowLoopbackHTTP = wallet.AssuranceProduction, false
	cfg.IssuerMetadataRoots, cfg.IssuerMetadataRevocation = x509.NewCertPool(), certrevocation.NoCheck{}
	for _, tc := range []struct {
		age           time.Duration
		anyAge, valid bool
	}{{0, false, false}, {time.Hour, false, true}, {0, true, true}, {time.Hour, true, false}} {
		cfg.MaxIssuerMetadataAge, cfg.IssuerMetadataAnyAge = tc.age, tc.anyAge
		_, err := wallet.New(cfg, productionDependencies())
		if (err == nil) != tc.valid || (err != nil && !strings.Contains(err.Error(), "issuer_metadata_age")) {
			t.Errorf("age %s anyAge %t: %v", tc.age, tc.anyAge, err)
		}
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
