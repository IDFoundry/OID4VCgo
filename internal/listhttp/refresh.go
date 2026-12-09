package listhttp

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// Refresh controls how long a signed list can be reused. A positive
// MaxStale permits bounded reuse during a refresh and after a failure.
type Refresh struct {
	Fresh, MaxStale time.Duration
	reportLater     func() func(error)
}

// RequestRefresh retains a detached copy of the request only if a refresh
// outlives a response that must report its failure to onError.
func RequestRefresh(r *http.Request, fresh, maxStale time.Duration, onError func(*http.Request, error)) Refresh {
	p := Refresh{Fresh: fresh, MaxStale: maxStale}
	if maxStale > 0 && onError != nil {
		p.reportLater = func() func(error) {
			origin := r.Clone(context.WithoutCancel(r.Context()))
			origin.Body, origin.GetBody = http.NoBody, nil
			return func(err error) {
				// This hook runs after the HTTP handler has returned.
				defer func() {
					if recover() != nil {
						slog.Error("list publisher background error hook panicked")
					}
				}()
				onError(origin, err)
			}
		}
	}
	return p
}

func (p Refresh) deadline(signed time.Time) time.Time {
	return signed.Add(p.Fresh).Add(p.MaxStale)
}

func (p Refresh) allows(t *Token, now time.Time) bool {
	return t != nil && p.withinGrace(t.SignedAt, t.Exp, now)
}

func (p Refresh) withinGrace(signed, exp, now time.Time) bool {
	return p.Fresh > 0 && p.MaxStale > 0 && now.Sub(signed) > -p.Fresh && now.Before(exp) && now.Before(p.deadline(signed))
}

func (p Refresh) served(t *Token, now time.Time) Served {
	s := Served{Token: t, Now: now}
	if p.MaxStale > 0 {
		s.boundedUntil = p.deadline(t.SignedAt)
		s.LimitCache(s.boundedUntil)
		s.LimitCache(t.Exp)
	}
	return s
}

// LimitCache reduces the HTTP freshness deadline.
func (s *Served) LimitCache(until time.Time) {
	if s.CacheUntil.IsZero() || until.Before(s.CacheUntil) {
		s.CacheUntil = until
	}
}

// ValidAt checks the token expiry and its optional reuse deadline.
func (s Served) ValidAt(now time.Time) bool {
	return now.Before(s.Exp) && (s.boundedUntil.IsZero() || now.Before(s.boundedUntil))
}

// observeVersion drops an old token as soon as the replica learns its list
// changed. Call with the cache lock held. A lagging read cannot lower the floor.
func (c *Cache) observeVersion(version int64) bool {
	if version < c.knownVersion {
		return false
	}
	c.knownVersion = version
	if c.token != nil && c.token.version < version {
		c.token = nil
	}
	return true
}

func (c *Cache) offerDuringRefresh(ctx context.Context, b *build, p Refresh, clock func() time.Time) (Served, error) {
	c.mu.Lock()
	now := clock()
	var readErr error
	if c.building == b && b.store != nil && (now.Before(b.checkedAt) || now.Sub(b.checkedAt) >= b.check) {
		// The signer may still be busy after another replica updates the list.
		// Read with this caller's deadline, outside the cache lock.
		c.mu.Unlock()
		h, err := b.store.Head(ctx)
		c.mu.Lock()
		now = clock()
		if err == nil && c.observeVersion(h.Version) && c.building == b {
			b.checkedAt = now
		}
		readErr = err
	}
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Served{}, err
	}
	if c.building != b || !c.canServe(p, b.candidate, now) {
		return Served{}, nil
	}
	if b.report == nil && p.reportLater != nil {
		b.report = p.reportLater()
	}
	return p.served(b.candidate, now), readErr
}
