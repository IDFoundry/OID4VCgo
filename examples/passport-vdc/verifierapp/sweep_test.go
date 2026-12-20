package verifierapp

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gmrtd/gmrtd/cms"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// sweepApp is an App whose age scenario keeps its requests in store,
// with a two-minute request lifetime; opts adjust its Config first.
func sweepApp(t *testing.T, store verifier.TransactionStore, opts ...func(*Config)) *App {
	t.Helper()
	ca, _, err := newCA(time.Now(), "test issuer", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{VerifierURL: testVerifierURL, IssuerVCT: "https://issuer.example/vct", IssuerCAs: []*x509.Certificate{ca},
		CSCAPool: &cms.GenericCertPool{}, RequestLifetime: 2 * time.Minute, StateDir: t.TempDir()}
	for _, opt := range opts {
		opt(&cfg)
	}
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := loadIdentities(app.cfg.StateDir, time.Now(), testVerifierURL)
	if err != nil {
		t.Fatal(err)
	}
	app.txs[ScenarioAge], err = app.newTransactions(ScenarioAge, ids.signers[ScenarioAge], ids.registrar, store)
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func sweepPage(t *testing.T, a *App, binding string) string {
	t.Helper()
	id, err := a.createSession(t.Context(), ScenarioAge, binding)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSweepEveryForgetsIdlePresentationResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		store := storage.NewVerifierTransactionStore()
		a := sweepApp(t, store)
		const oldBrowser, liveBrowser = "old-browser-binding-for-test", "live-browser-binding-for-test"
		old := sweepPage(t, a, oldBrowser)
		for range 2 {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.SetPathValue("id", old)
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: oldBrowser})
			w := httptest.NewRecorder()
			a.handleDCAPIRequest(w, req)
			if w.Code != http.StatusOK {
				t.Fatal(w.Code, w.Body.String())
			}
		}
		// Include completed and superseded channels. Read storage directly
		// after the sweep so a hidden result can't pass as a forgotten one.
		result := &verifier.VerifyResponseResult{Credentials: []verifier.VerifiedCredential{{
			CredentialQueryID: sdjwtQueryID, Claims: map[string]any{"given_name": "example"},
		}}}
		var oldIDs []string
		for id := range a.byTx {
			oldIDs = append(oldIDs, id)
			if err := store.Update(ctx, id, func(tx *verifier.Transaction) error {
				tx.Status, tx.Result = verifier.TransactionDone, result
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			a.outcomes[id] = map[string]*Outcome{resultKey(*result): {Scenario: ScenarioAge}}
		}
		if len(oldIDs) != 6 {
			t.Fatalf("got %d requests, want cross-device, same-device and two DC API pairs", len(oldIDs))
		}
		time.Sleep(time.Minute)
		live := sweepPage(t, a, liveBrowser)
		same := a.sessions[live].same.id
		const code = "redirect-code"
		digest := sha256.Sum256([]byte(code))
		if err := store.Update(ctx, same, func(tx *verifier.Transaction) error {
			tx.Status, tx.Result = verifier.TransactionAwaitingRedirect, result
			tx.ResponseCodeHash = base64.RawURLEncoding.EncodeToString(digest[:])
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		a.outcomes[same] = map[string]*Outcome{resultKey(*result): {Scenario: ScenarioAge}}

		run, cancel := context.WithCancel(ctx)
		defer cancel()
		go a.SweepEvery(run, time.Minute)
		synctest.Wait()
		time.Sleep(time.Minute) // no more requests, exactly the old page's expiry
		synctest.Wait()
		if a.sessions[old] != nil || a.sessions[live] == nil {
			t.Fatal("sweep did not retain only the live page")
		}
		for _, id := range oldIDs {
			tx, err := store.Get(ctx, id)
			if err != nil || tx.Status != verifier.TransactionClosed || tx.Result != nil || a.byTx[id] != "" || a.outcomes[id] != nil {
				t.Fatalf("expired transaction: status %v, result retained %t, error %v", tx.Status, tx.Result != nil, err)
			}
		}
		if _, err := a.txs[ScenarioAge].Redeem(ctx, code, liveBrowser); err != nil {
			t.Fatal(err)
		}
		if out, ok := a.Outcome(live); !ok || out.Scenario != ScenarioAge {
			t.Fatal("live page lost its same-device outcome")
		}
	})
}

// Hold the check of a page's other channel while its sweep completes.
type delayedLookup struct {
	*storage.VerifierTransactionStore
	id              string
	entered, resume chan struct{}
}

func (s *delayedLookup) Get(ctx context.Context, id string) (verifier.Transaction, error) {
	if id == s.id {
		close(s.entered)
		<-s.resume
	}
	return s.VerifierTransactionStore.Get(ctx, id)
}

func TestSweepRacingAnAcceptedPresentation(t *testing.T) {
	store := &delayedLookup{VerifierTransactionStore: storage.NewVerifierTransactionStore(), entered: make(chan struct{}), resume: make(chan struct{})}
	a := sweepApp(t, store)
	page := sweepPage(t, a, "browser-binding-for-race-test")
	s := a.sessions[page]
	store.id = s.same.id
	done := make(chan error, 1)
	go func() {
		done <- a.accept(t.Context(), ScenarioAge, s.cross.id, verifier.VerifyResponseResult{
			Credentials: []verifier.VerifiedCredential{{CredentialQueryID: sdjwtQueryID, Claims: map[string]any{"age_over_18": true}}},
		})
	}()
	<-store.entered
	a.mu.Lock()
	a.dropExpired(t.Context(), s.expiresAt)
	a.mu.Unlock()
	close(store.resume)
	if err := <-done; err == nil || a.outcomes[s.cross.id] != nil {
		t.Fatal("late acceptance restored an expired outcome")
	}
}
