package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/conformancecert"
)

// suiteTestConfig mirrors the OIDF driver’s named private publisher and TLS roots.
func suiteTestConfig(t *testing.T) Config {
	t.Helper()
	caPEM, _ := testPEMCertAndKey(t)
	tlsPEM, _ := testPEMCertAndKey(t)
	cfg := baseTestConfig(t)
	cfg.CredentialIssuerJWK = nil
	cfg.CredentialIssuerTrustAnchorsPEM = caPEM
	cfg.StatusListTrustAnchorsPEM = caPEM
	cfg.StatusListTLSTrustAnchorsPEM = tlsPEM
	cfg.StatusListAllowedPrivateHosts = []string{"localhost.emobix.co.uk"}
	cfg.StatusReferenceOptional = true
	return cfg
}

func TestLoadConfig_SuiteStatusRoundTrips(t *testing.T) {
	got, err := loadConfig(conformancecert.WriteJSONConfig(t, suiteTestConfig(t)))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if got.StatusListTLSTrustAnchorsPEM == "" || len(got.StatusListAllowedPrivateHosts) != 1 || got.StatusListAllowedPrivateHosts[0] != "localhost.emobix.co.uk" || !got.StatusReferenceOptional {
		t.Fatalf("loadConfig round-trip mismatch: got %+v", got)
	}
}

func TestLoadConfig_SuiteStatusOptionsNeedTrustAnchors(t *testing.T) {
	for name, configure := range map[string]func(*Config){
		"TLS trust anchors":   func(c *Config) { c.StatusListTLSTrustAnchorsPEM = "roots" },
		"pinned certificate":  func(c *Config) { c.StatusListTLSPinnedCertificatePEM = "pin" },
		"private addresses":   func(c *Config) { c.StatusListAllowPrivate = true },
		"named private hosts": func(c *Config) { c.StatusListAllowedPrivateHosts = []string{"suite.test"} },
		"fixture origin":      func(c *Config) { c.StatusListFixtureOrigin = "https://localhost:8443" },
		"optional reference":  func(c *Config) { c.StatusReferenceOptional = true },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := baseTestConfig(t)
			configure(&cfg)
			if _, err := loadConfig(conformancecert.WriteJSONConfig(t, cfg)); err == nil {
				t.Fatalf("loadConfig = nil error, want one for %s without status_list_trust_anchors_pem", name)
			}
		})
	}
}

func TestLoadConfig_OneStatusListTLSTrust(t *testing.T) {
	cfg := suiteTestConfig(t)
	cfg.StatusListTLSPinnedCertificatePEM = cfg.StatusListTrustAnchorsPEM
	if _, err := loadConfig(conformancecert.WriteJSONConfig(t, cfg)); err == nil {
		t.Fatal("loadConfig = nil error, want one for both status_list_tls_trust_anchors_pem and status_list_tls_pinned_certificate_pem")
	}
}

func TestConfig_StatusPolicyForTheSuite(t *testing.T) {
	p, err := suiteTestConfig(t).statusPolicy()
	if err != nil {
		t.Fatalf("statusPolicy: %v", err)
	}
	if p.RequireReference || !p.Checker.Fetcher.HardenedForProduction() || p.Checker.Fetcher.AllowedPrivateHosts == nil || p.Checker.Fetcher.HTTP == nil {
		t.Fatalf("statusPolicy = %+v, want optional reference, named private hosts and verified TLS", p)
	}
	for name, cfg := range map[string]Config{"suite": suiteTestConfig(t), "interop": interopTestConfig(t)} {
		p, err := cfg.statusPolicy()
		if err != nil {
			t.Fatalf("%s: statusPolicy: %v", name, err)
		}
		if _, ok := p.Checker.Options.Revocation.(certrevocation.NoCheck); !ok || p.Checker.Cache == nil {
			t.Fatalf("%s: statusPolicy = %+v, want a Cache and an explicit NoCheck revocation decision", name, p)
		}
	}
	bad := suiteTestConfig(t)
	bad.StatusListTLSTrustAnchorsPEM = "not a certificate"
	if _, err := bad.statusPolicy(); err == nil || !strings.Contains(err.Error(), "status_list_tls_trust_anchors_pem") {
		t.Fatalf("statusPolicy error = %v, want one naming status_list_tls_trust_anchors_pem", err)
	}
}

func TestPinnedTLSConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(srv.Close)
	other, err := conformancecert.ParseCertificatePEM(suiteTestConfig(t).StatusListTLSTrustAnchorsPEM)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	for name, c := range map[string]struct {
		pin    *x509.Certificate
		wantOK bool
	}{
		"the pinned certificate": {srv.Certificate(), true},
		"another certificate":    {other, false},
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: pinnedTLSConfig(c.pin)}}
			resp, err := client.Get(srv.URL)
			if err == nil {
				_ = resp.Body.Close()
			}
			if (err == nil) != c.wantOK {
				t.Fatalf("GET with %s pinned: %v, want success %v", name, err, c.wantOK)
			}
		})
	}
}

func TestConfig_StatusPolicyPinsFromPEM(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	t.Cleanup(srv.Close)
	cfg := suiteTestConfig(t)
	cfg.StatusListTLSTrustAnchorsPEM = ""
	cfg.StatusListTLSPinnedCertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	p, err := cfg.statusPolicy()
	if err != nil {
		t.Fatalf("statusPolicy: %v", err)
	}
	resp, err := p.Checker.Fetcher.HTTP.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET through the status list client: %v", err)
	}
	_ = resp.Body.Close()
}
