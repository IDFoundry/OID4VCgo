package verifier_test

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// Under AssuranceProduction, NewTransactions reports every refusal it
// finds in one error, as issuer.New does, so a deployment fixes them in
// one iteration rather than one per run.
func TestNewTransactions_ProductionReportsEveryRefusal(t *testing.T) {
	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	cfg.Assurance = verifier.AssuranceProduction
	prod, err := verifier.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	// An in-memory store declaring no capabilities, no status decision,
	// no IssuerAuthorized, no audit recorder and a lifetime past the
	// production cap: five independent refusals, each saying what to
	// change.
	verify := verifier.VerifyResponseRequest{MaxKeyBindingAge: time.Minute, IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: x509.NewCertPool(), Revocation: certrevocation.NoCheck{}}}
	_, err = verifier.NewTransactions(prod, storage.NewVerifierTransactionStore(), verifier.TransactionsConfig{
		RequestURIBase: txBase, Verify: verify, Lifetime: verifier.MaxProductionTransactionLifetime + time.Second,
	})
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"verifier.StoreAssurance", "sqlstore", "NoStatusCheck", "any_issuer_for_any_type", "audittrail.Recorder", "lifetime is"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal doesn't say %q:\n%v", want, err)
		}
	}
	if joined, ok := err.(interface{ Unwrap() []error }); !ok || len(joined.Unwrap()) < 5 {
		t.Errorf("not every refusal is reported as its own error:\n%v", err)
	}
}
