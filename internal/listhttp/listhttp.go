// Package listhttp serves the tokens statuslist's and identifierlist's
// Publishers sign: a Cache that signs a token once for many requests,
// or shares one signed by any of the replicas serving the list through
// a Store, and Write, which answers a request with one.
package listhttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SignTimeout bounds a signature a Cache makes, which doesn't end with
// the request that started it.
const SignTimeout = 30 * time.Second

// SignFunc signs a token issued at now, and returns its exp.
type SignFunc func(ctx context.Context, now time.Time) (token []byte, exp time.Time, err error)

// Token is a signed token, when it was signed, and when it expires.
type Token struct {
	Bytes         []byte
	SignedAt, Exp time.Time

	version  int64 // the list version it was signed from, when shared
	etag     string
	gzipOnce sync.Once
	gzipped  []byte // Bytes, gzip-compressed once first asked for
	gzipETag string
	gzipErr  error
}

// Served is a Token and the time it's served at.
type Served struct {
	*Token
	Now time.Time
	// CacheUntil optionally limits HTTP caching by signer validity or freshness.
	CacheUntil   time.Time
	boundedUntil time.Time
}

// Cache holds the token a Publisher serves. Its zero value is empty;
// a Cache must not be copied after first use.
type Cache struct {
	mu               sync.Mutex
	token            *Token
	checkedAt        time.Time // when token was signed, or last found current in a Store
	building         *build
	generation       uint64 // advances on Invalidate
	signedGeneration uint64 // latest generation signed by GetShared
	knownVersion     int64  // highest shared list version observed with bounded reuse
	failedAt         time.Time
	lastErr          error
}

// build is a signature under way: done is closed once token or err is
// set.
type build struct {
	done  chan struct{}
	token *Token
	err   error

	// ready closes only when a previously signed token can be served
	// during this refresh. For a shared list the store is checked first.
	ready     chan struct{}
	candidate *Token
	report    func(error) // protected by the cache lock

	// A shared candidate must continue to track list changes while signing.
	store     Store
	checkedAt time.Time
	check     time.Duration
}

func (b *build) offer(t *Token) {
	b.candidate = t
	close(b.ready)
}

// Get serves a local list according to refresh. Concurrent requests can
// cancel their own wait while one signature continues.
func (c *Cache) Get(ctx context.Context, refresh Refresh, clock func() time.Time, sign SignFunc) (Served, error) {
	return c.get(ctx, refresh, refresh.Fresh, clock, func(ctx context.Context, now time.Time, prev *Token, _ uint64, b *build) (*Token, error) {
		if refresh.allows(prev, now) {
			b.offer(prev)
		}
		return signToken(ctx, now, sign)
	})
}

type produceFunc func(ctx context.Context, now time.Time, prev *Token, generation uint64, b *build) (*Token, error)

func (c *Cache) get(ctx context.Context, refresh Refresh, check time.Duration, clock func() time.Time, produce produceFunc) (Served, error) {
	if refresh.MaxStale < 0 {
		return Served{}, errors.New("listhttp: MaxStale must be nonnegative")
	}
	if err := ctx.Err(); check > 0 && err != nil {
		return Served{}, err
	}
	c.mu.Lock()
	generation := c.generation
	if check <= 0 {
		c.mu.Unlock()
		signCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), SignTimeout)
		defer cancel()
		now := clock()
		token, err := produce(signCtx, now, nil, generation, nil)
		return Served{Token: token, Now: now}, err
	}
	now := clock()
	if c.fresh(refresh, now, check) {
		served := refresh.served(c.token, now)
		c.mu.Unlock()
		return served, nil
	}
	if c.lastErr != nil && c.canServe(refresh, c.token, now) && !now.Before(c.failedAt) && now.Sub(c.failedAt) < min(check, 5*time.Second) {
		served, err := refresh.served(c.token, now), c.lastErr
		c.mu.Unlock()
		return served, err
	}
	b := c.building
	if b == nil {
		b = &build{done: make(chan struct{})}
		if refresh.MaxStale > 0 {
			b.ready = make(chan struct{})
		}
		c.building = b
		go c.run(context.WithoutCancel(ctx), b, now, c.token, generation, produce, clock)
	}
	c.mu.Unlock()
	if refresh.MaxStale > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, SignTimeout)
		defer cancel()
	}
	ready := b.ready
	for {
		select {
		case <-ctx.Done():
			return Served{}, ctx.Err()
		case <-ready:
			ready = nil
			if served, err := c.offerDuringRefresh(ctx, b, refresh, clock); served.Token != nil || err != nil {
				return served, err
			}
		case <-b.done:
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.completed(b, refresh, generation, clock())
		}
	}
}

// All three checks run under the cache lock.
func (c *Cache) fresh(p Refresh, now time.Time, check time.Duration) bool {
	if !c.canServe(p, c.token, now) || now.Before(c.checkedAt) || now.Sub(c.checkedAt) >= check {
		return false
	}
	// A replica reusing a token under another's lease checks again at the
	// normal store interval. A newly signed token triggers work at Fresh.
	due := c.token.SignedAt.Add(p.Fresh)
	return p.MaxStale <= 0 || now.Before(due) || !c.checkedAt.Before(due) && c.lastErr == nil
}

func (c *Cache) canServe(p Refresh, t *Token, now time.Time) bool {
	if t == nil || !now.Before(t.Exp) {
		return false
	}
	return p.MaxStale <= 0 || t.version >= c.knownVersion && p.allows(t, now)
}

func (c *Cache) completed(b *build, p Refresh, generation uint64, now time.Time) (Served, error) {
	if p.MaxStale > 0 && generation != c.generation {
		return Served{}, errors.New("listhttp: list invalidated during refresh")
	}
	if b.token != nil {
		if !c.canServe(p, b.token, now) {
			return Served{}, errors.New("listhttp: signed token is no longer current")
		}
		return p.served(b.token, now), b.err
	}
	if !now.Before(c.checkedAt) && c.canServe(p, c.token, now) {
		return p.served(c.token, now), b.err
	}
	return Served{}, b.err
}

// run caches the result only for the generation that requested it.
func (c *Cache) run(ctx context.Context, b *build, now time.Time, prev *Token, generation uint64, produce produceFunc, clock func() time.Time) {
	signCtx, cancel := context.WithTimeout(ctx, SignTimeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			b.err = errors.New("listhttp: signing the token panicked")
		}
		c.mu.Lock()
		if c.building == b {
			c.building = nil
			if b.token != nil && (b.ready == nil || c.observeVersion(b.token.version)) {
				c.token, c.checkedAt = b.token, now
			}
			if b.ready != nil {
				c.lastErr = b.err
				if b.err != nil {
					c.failedAt = clock()
					if b.token == nil && b.candidate != nil && b.candidate.version >= c.knownVersion {
						c.token, c.checkedAt = b.candidate, now
					}
				}
			}
		}
		report := b.report
		close(b.done)
		c.mu.Unlock()
		if report != nil && b.err != nil {
			report(b.err)
		}
	}()
	b.token, b.err = produce(signCtx, now, prev, generation, b)
}

func signToken(ctx context.Context, now time.Time, sign SignFunc) (*Token, error) {
	token, exp, err := sign(ctx, now)
	if err != nil {
		return nil, err
	}
	return &Token{Bytes: token, SignedAt: now, Exp: exp, etag: etag(token)}, nil
}

// Invalidate drops the cached token, and any signature under way, so
// the next call signs a new one — with GetShared, whatever the Store
// holds. Until one is signed, Get has no token to fall back on.
func (c *Cache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token, c.building = nil, nil
	c.lastErr = nil
	c.generation++
}

// Write answers r with served's token, as contentType, gzip-compressed
// when gz is set. It carries a strong ETag, a hash of the bytes sent,
// and answers 304 Not Modified to an If-None-Match that names it. When
// ttl is positive, Cache-Control's max-age is the ttl left since the
// token was signed, no later than its exp, in whole seconds. It writes
// nothing when it fails.
func Write(w http.ResponseWriter, r *http.Request, served Served, contentType string, ttl time.Duration, gz bool) error {
	body, tag := served.Bytes, served.etag
	if gz {
		served.gzipOnce.Do(func() {
			served.gzipped, served.gzipErr = gzipBytes(served.Bytes)
			served.gzipETag = etag(served.gzipped)
		})
		if served.gzipErr != nil {
			return served.gzipErr
		}
		body, tag = served.gzipped, served.gzipETag
	}
	h := w.Header()
	h.Set("ETag", tag)
	if ttl > 0 {
		// To the nearest second: a token signed for this request has
		// all its ttl left, not a second less.
		// A token another replica signed may carry a SignedAt a little
		// ahead of this one's clock: it's no younger than new.
		age := max(served.Now.Sub(served.SignedAt), 0)
		maxAge := max(min(ttl-age, served.Exp.Sub(served.Now)), 0).Round(time.Second)
		if !served.CacheUntil.IsZero() {
			maxAge = min(maxAge, max(served.CacheUntil.Sub(served.Now), 0).Truncate(time.Second))
		}
		h.Set("Cache-Control", "public, max-age="+strconv.FormatInt(int64(maxAge/time.Second), 10))
	}
	if ttl <= 0 && !served.boundedUntil.IsZero() {
		h.Set("Cache-Control", "no-cache")
	}
	if matches(r.Header.Values("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	if gz {
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	// #nosec G705 -- body is a token a Publisher signed, sent as its own
	// media type with nosniff, never HTML.
	_, _ = w.Write(body)
	return nil
}

// etag is a strong entity tag for b: its SHA-256, base64url-encoded.
func etag(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:]) + `"`
}

// matches reports whether If-None-Match header lines name tag, or are
// "*", by weak comparison (RFC 9110 §13.1.2).
func matches(ifNoneMatch []string, tag string) bool {
	for _, line := range ifNoneMatch {
		for _, candidate := range strings.Split(line, ",") {
			candidate = strings.TrimPrefix(strings.TrimSpace(candidate), "W/")
			if candidate == "*" || candidate == tag {
				return true
			}
		}
	}
	return false
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
