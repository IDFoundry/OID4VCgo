package verifierapp

import (
	"context"
	"errors"
	"log"
	"time"

	"go.idfoundry.dev/oid4vcgo/verifier"
)

// SweepEvery forgets expired pages and their presentation results every
// interval, including while the verifier is idle. It returns when ctx ends.
func (a *App) SweepEvery(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.mu.Lock()
			a.dropExpired(ctx, a.now())
			a.mu.Unlock()
		}
	}
}

// dropExpired runs with a.mu held. The in-memory transaction store's Forget
// closes the request and clears its result without calling back into the app.
func (a *App) dropExpired(ctx context.Context, now time.Time) {
	expired := make(map[string]bool)
	for id, s := range a.sessions {
		if !now.Before(s.expiresAt) {
			expired[id] = true
		}
	}
	if len(expired) == 0 {
		return
	}
	// byTx also contains earlier requests replaced by a new DC API pair.
	for tx, page := range a.byTx {
		if _, ok := expired[page]; !ok {
			continue
		}
		delete(a.outcomes, tx)
		txs := a.txs[a.sessions[page].scenario]
		if err := txs.Forget(ctx, tx); err != nil && !errors.Is(err, verifier.ErrTransactionUnknown) {
			log.Printf("verifierapp: forgetting an expired presentation: %v", err)
			expired[page] = false // retain its index for the next sweep
			continue
		}
		delete(a.byTx, tx)
	}
	for page, done := range expired {
		if done {
			delete(a.sessions, page)
		}
	}
}
