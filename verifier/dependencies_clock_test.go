package verifier_test

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// movableClock is a Clock a test moves.
type movableClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *movableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *movableClock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = at
}

// A Verifier's Dependencies.Clock alone governs every time check it
// makes — nothing per call has to repeat it: a transaction's lifetime
// runs by it, a response's Key Binding JWT freshness is judged at it,
// and a StatusPolicy's checker reads the status list's times at it.
func TestDependenciesClock_GovernsEveryCheck(t *testing.T) {
	list := teststatuslist.ServeJWT(t)
	signer := teststatuslist.NewSigner(t)
	listRoots := x509.NewCertPool()
	listRoots.AddCert(signer.CA)
	list.Publish(t, signer.Key, signer.Chain, 0) // valid, for an hour
	f := newTxFixtureWithStatus(t, list.Claim(0), nil)

	clock := &movableClock{at: time.Now()}
	deps := f.vdeps
	deps.Clock = clock
	v, err := verifier.New(f.vcfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const nonce = "clock-nonce"
	vpToken, err := wallet.PresentCredentials(ctx, wallet.PresentationRequest{
		Query: f.query, Credentials: []wallet.HeldCredential{f.held}, Audience: v.ClientID(), Nonce: nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The request names no clock of its own, and no status checker
	// clock: both fall back to the Verifier's.
	verify := f.verify
	verify.Clock = nil
	verify.Query, verify.ExpectedNonce, verify.Response = f.query, nonce, verifier.ParsedResponse{VPToken: vpToken}
	verify.MaxKeyBindingAge = time.Hour
	verify.Status = &verifier.StatusPolicy{
		Checker:       statuslist.Checker{Roots: listRoots, Fetcher: list.Fetcher, Options: statuslist.VerifyOptions{Age: oid4vci.MaxAge(30 * time.Minute)}},
		StatusIssuers: verifier.AnyStatusListSigner,
	}

	if _, err := v.VerifyResponse(ctx, verify); err != nil {
		t.Fatalf("at the present: %v", err)
	}
	// Forty minutes on, the Key Binding JWT (an hour allowed) is still
	// fresh, but the status list token, signed just now, is older than
	// the checker's thirty-minute bound — at the Verifier's clock, not
	// the host's.
	clock.set(time.Now().Add(40 * time.Minute))
	var verr *verifier.Error
	if _, err := v.VerifyResponse(ctx, verify); !errors.As(err, &verr) || verr.Reason() != verifier.ReasonStatusUnavailable {
		t.Fatalf("status list too old at the Verifier's clock: %v, want %s", err, verifier.ReasonStatusUnavailable)
	}
	withoutStatus := verify
	withoutStatus.Status = nil
	if _, err := v.VerifyResponse(ctx, withoutStatus); err != nil {
		t.Fatalf("forty minutes on, without the status check: %v", err)
	}
	// Two hours on, the Key Binding JWT is too old at that clock.
	clock.set(time.Now().Add(2 * time.Hour))
	if _, err := v.VerifyResponse(ctx, withoutStatus); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("Key Binding JWT age at the Verifier's clock: %v, want too old", err)
	}

	// A transaction's lifetime runs by the same clock.
	clock.set(time.Now())
	txVerify := f.verify
	txVerify.Clock = nil
	txs, err := verifier.NewTransactions(v, storage.NewVerifierTransactionStore(), verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: txVerify, NoStatusCheck: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	begun, err := txs.Begin(ctx, f.query, "browser-binding-clock-test", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := txs.RequestObject(ctx, begun.ID); err != nil {
		t.Fatalf("RequestObject at the present: %v", err)
	}
	clock.set(time.Now().Add(verifier.MaxProductionTransactionLifetime + time.Hour))
	if _, err := txs.RequestObject(ctx, begun.ID); !errors.Is(err, verifier.ErrTransactionExpired) {
		t.Fatalf("RequestObject once the Verifier's clock passed the lifetime: %v, want %v", err, verifier.ErrTransactionExpired)
	}
}

// Under AssuranceProduction a Dependencies.Clock is held to the host
// clock as the per-call clocks are, unless Config.AllowClockOffset
// says the deployment corrects it deliberately; one holding a nil
// implementation is refused at every level.
func TestNewProductionChecksDependenciesClock(t *testing.T) {
	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	deps.Clock = oid4vci.ClockFunc(func() time.Time { return time.Now().Add(2 * time.Minute) })
	if _, err := verifier.New(cfg, deps); err != nil {
		t.Fatalf("development, offset clock: %v", err)
	}
	cfg.Assurance = verifier.AssuranceProduction
	if _, err := verifier.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("production, offset clock: %v, want refused", err)
	}
	cfg.AllowClockOffset = true
	if _, err := verifier.New(cfg, deps); err != nil {
		t.Errorf("production, corrected clock: %v", err)
	}
	deps.Clock = oid4vci.ClockFunc(nil)
	if _, err := verifier.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "nil implementation") {
		t.Errorf("nil ClockFunc: %v, want refused", err)
	}
}
