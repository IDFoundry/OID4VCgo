package verifierapp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/storage"
)

// TestCreateSession_CapFreesWithExpiry: MaxRequests counts the pages
// open now — a page that expires makes room for another, and a page
// whose requests couldn't be begun takes none.
func TestCreateSession_CapFreesWithExpiry(t *testing.T) {
	ctx := t.Context()
	a := sweepApp(t, storage.NewVerifierTransactionStore(), func(cfg *Config) { cfg.MaxRequests = 3 })
	clock := time.Now()
	a.now = func() time.Time { return clock }
	for i := range 3 {
		if _, err := a.createSession(ctx, ScenarioAge, ""); err != nil {
			t.Fatalf("page %d of 3: %v", i+1, err)
		}
	}
	if _, err := a.createSession(ctx, ScenarioAge, ""); !errors.Is(err, errTooManyRequests) {
		t.Fatalf("page 4 of 3: %v, want errTooManyRequests", err)
	}
	// An unknown scenario fails before anything is counted.
	if _, err := a.createSession(ctx, "no-such-scenario", ""); err == nil || errors.Is(err, errTooManyRequests) {
		t.Fatalf("unknown scenario: %v", err)
	}
	clock = clock.Add(a.lifetime())
	if _, err := a.createSession(ctx, ScenarioAge, ""); err != nil {
		t.Fatalf("once the pages expired: %v, want a new page", err)
	}
	a.mu.Lock()
	open, reserved := len(a.sessions), a.reserved
	a.mu.Unlock()
	if open != 1 || reserved != 0 {
		t.Fatalf("%d pages open and %d reserved after the expired ones were dropped, want 1 and 0", open, reserved)
	}
}

// TestDCAPIRequest_BoundsAsksPerPage: a page may ask in the browser at
// most maxDCAPIAsks times, since each ask's pair of requests is kept
// until the page expires.
func TestDCAPIRequest_BoundsAsksPerPage(t *testing.T) {
	a := sweepApp(t, storage.NewVerifierTransactionStore())
	const browser = "browser-binding-for-test"
	page := sweepPage(t, a, browser)
	ask := func() int {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.SetPathValue("id", page)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: browser})
		w := httptest.NewRecorder()
		a.handleDCAPIRequest(w, req)
		return w.Code
	}
	for i := range maxDCAPIAsks {
		if code := ask(); code != http.StatusOK {
			t.Fatalf("ask %d of %d answered %d, want 200", i+1, maxDCAPIAsks, code)
		}
	}
	if code := ask(); code != http.StatusTooManyRequests {
		t.Fatalf("ask %d answered %d, want 429", maxDCAPIAsks+1, code)
	}
	a.mu.Lock()
	held := len(a.byTx)
	a.mu.Unlock()
	if want := 2 + 2*maxDCAPIAsks; held != want {
		t.Fatalf("the page holds %d requests, want its cross- and same-device ones and %d pairs", held, maxDCAPIAsks)
	}
}
