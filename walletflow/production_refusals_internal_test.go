package walletflow

import (
	"crypto/x509"
	"strings"
	"testing"
)

// In production, New reports every refusal it finds in one error, as
// issuer.New does, the Config's and the Dependencies' alike, so a
// deployment fixes them in one iteration rather than one per run.
func TestProductionAssurance_ReportsEveryRefusal(t *testing.T) {
	cfg := declined(Config{ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", IssuerRoots: x509.NewCertPool()})
	cfg.StatusAge = AgeLimit{} // the Config: no status list age,
	cfg.IssuerRevocation = nil // no issuer revocation,
	cfg.StatusRevocation = nil // nor the status lists'
	deps := Dependencies{
		Keys:        NewMemoryKeyStore(), // the Dependencies: no durable custody,
		Credentials: NewMemoryCredentialStore(), Provider: attestingProvider{},
		Authorizations: NewMemoryAuthorizationStore(), // nor a Durable Authorizations
	}
	_, err := New(cfg, deps)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{
		"Config.StatusAge", "Config.IssuerRevocation", "Config.StatusRevocation",
		"durable custody", "sqlstore", "Durable Dependencies.Authorizations",
		"Durable Dependencies.Credentials", "Durable Dependencies.Deferred",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal doesn't say %q:\n%v", want, err)
		}
	}
}
