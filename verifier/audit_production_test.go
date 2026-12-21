package verifier_test

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// discardAudit is the audit recorder production Transactions in tests
// are built with: it records nothing.
var discardAudit = audittrail.RecorderFuncs{RecordFunc: func(context.Context, audittrail.Event) error { return nil }}

// Under AssuranceProduction, NewTransactions requires an audit
// recorder, as issuer.New and walletprovider.New do; development takes
// a Transactions without one.
func TestNewTransactions_ProductionRequiresAudit(t *testing.T) {
	prod := productionVerifier(t)
	store := assuredTransactionStore{newTxFixture(t, nil).store}
	verify := verifier.VerifyResponseRequest{MaxKeyBindingAge: time.Minute, IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: x509.NewCertPool(), Revocation: certrevocation.NoCheck{}}, AnyIssuerForAnyType: true}
	cfg := verifier.TransactionsConfig{RequestURIBase: txBase, Verify: verify, NoStatusCheck: true}
	_, err := verifier.NewTransactions(prod, store, cfg)
	if err == nil || !strings.Contains(err.Error(), "audit is required under AssuranceProduction") || !strings.Contains(err.Error(), "audittrail.Recorder") {
		t.Errorf("a production Transactions without Audit: %v, want refused naming audittrail.Recorder", err)
	}
	cfg.Audit = discardAudit
	if _, err := verifier.NewTransactions(prod, store, cfg); err != nil {
		t.Errorf("with Audit: %v", err)
	}
	cfg.Audit = nil
	if _, err := verifier.NewTransactions(newTestVerifier(t), store, cfg); err != nil {
		t.Errorf("under development without Audit: %v", err)
	}
}
