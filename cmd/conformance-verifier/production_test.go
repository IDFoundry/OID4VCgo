//go:build conformance_production

package main

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// productionTxTestSetup is newTxTestSetup under Config.Production: a
// sealed SQLite store in a temporary directory.
func productionTxTestSetup(t *testing.T) txTestSetup {
	t.Helper()
	s := newTxTestSetup(t)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s.cfg.Production = &ProductionConfig{
		DatabasePath: filepath.Join(t.TempDir(), "verifier.sqlite"),
		SealingKey:   base64.StdEncoding.EncodeToString(key),
	}
	return s
}

// TestTransactionsEngine_ProductionFlow runs the flow under
// verifier.AssuranceProduction over the sealed SQLite store.
func TestTransactionsEngine_ProductionFlow(t *testing.T) {
	s := productionTxTestSetup(t)
	checkTransactionsFlow(t, s)

	root, _ := testPEMCertAndKey(t)
	s = productionTxTestSetup(t)
	s.cfg.StatusListTrustAnchorsPEM = s.cfg.CredentialIssuerTrustAnchorsPEM
	s.cfg.StatusListTLSTrustAnchorsPEM = root
	s.cfg.StatusListAllowedPrivateHosts = []string{"localhost.emobix.co.uk"}
	s.cfg.StatusReferenceOptional = true
	checkTransactionsFlow(t, s)
}

// The production engine must apply a required status policy before accepting
// an otherwise valid presentation.
func TestTransactionsEngine_ProductionRequiresStatusReference(t *testing.T) {
	s := productionTxTestSetup(t)
	s.cfg.StatusListTrustAnchorsPEM = s.cfg.CredentialIssuerTrustAnchorsPEM
	mux, _, err := newHandler(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b := txBrowser{t: t, mux: mux}
	id, req := b.begin()
	if rec := b.answer(req, s.held, req.Nonce); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /response = %d, want refusal", rec.Code)
	}
	if page := b.do(http.MethodGet, "/result/"+id, nil).Body.String(); !strings.Contains(page, "carries no status reference") {
		t.Fatalf("result page = %s, want missing status reference", page)
	}
}

func TestTransactionsEngine_ProductionRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"a sealing key that isn't base64": {func(c *Config) { c.Production.SealingKey = "%%%" }, "sealing_key"},
		"a short sealing key":             {func(c *Config) { c.Production.SealingKey = "a2V5" }, "sealing_key"},
		"an unopenable database":          {func(c *Config) { c.Production.DatabasePath = filepath.Join(t.TempDir(), "missing", "v.sqlite") }, "v.sqlite"},
		"unrestricted private status hosts": {func(c *Config) {
			c.StatusListTrustAnchorsPEM = c.CredentialIssuerTrustAnchorsPEM
			c.StatusListAllowPrivate = true
		}, "HardenedForProduction"},
		"unrestricted loopback status hosts": {func(c *Config) {
			c.StatusListTrustAnchorsPEM = c.CredentialIssuerTrustAnchorsPEM
			c.StatusListAllowLoopback = true
		}, "HardenedForProduction"},
		"TLS pin without hostname verification": {func(c *Config) {
			c.StatusListTrustAnchorsPEM = c.CredentialIssuerTrustAnchorsPEM
			c.StatusListTLSPinnedCertificatePEM = c.CredentialIssuerTrustAnchorsPEM
		}, "HardenedForProduction"},
		"invalid private status host": {func(c *Config) {
			c.StatusListTrustAnchorsPEM = c.CredentialIssuerTrustAnchorsPEM
			c.StatusListAllowedPrivateHosts = []string{"*.test"}
		}, "status_list_allowed_private_hosts"},
		"a self-signed client certificate": {func(c *Config) {
			c.ClientCertificatePEM, c.ClientPrivateKeyPEM = testPEMCertAndKey(t)
		}, "self-signed"},
		"a static issuer key": {func(c *Config) {
			c.CredentialIssuerTrustAnchorsPEM, c.CredentialIssuerJWK = "", baseTestConfig(t).CredentialIssuerJWK
		}, "KeySourceAssurance"},
	} {
		t.Run(name, func(t *testing.T) {
			s := productionTxTestSetup(t)
			c.mutate(&s.cfg)
			if _, _, err := newHandler(s.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("newHandler = %v, want an error mentioning %q", err, c.want)
			}
		})
	}
}
