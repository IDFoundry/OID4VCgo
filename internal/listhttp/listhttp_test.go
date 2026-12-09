package listhttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The starter and a later caller can both leave while the other callers
// get the same signed token. The signature keeps its own deadline.
func TestCache_SharesOneSignature(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		release := make(chan struct{})
		finish := sync.OnceFunc(func() { close(release) })
		defer finish()
		var calls atomic.Int32
		sign := func(ctx context.Context, now time.Time) ([]byte, time.Time, error) {
			calls.Add(1)
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(now.Add(SignTimeout)) {
				return nil, time.Time{}, errors.New("unexpected signing deadline")
			}
			<-release
			return []byte("token"), now.Add(time.Hour), ctx.Err()
		}

		starter, cancelStarter := context.WithCancel(t.Context())
		defer cancelStarter()
		waiter, cancelWaiter := context.WithCancel(t.Context())
		defer cancelWaiter()
		ctxs := []context.Context{starter, waiter, t.Context(), t.Context()}
		results := make([]Served, len(ctxs))
		errs := make([]error, len(ctxs))
		get := func(i int) {
			results[i], errs[i] = c.Get(ctxs[i], Refresh{Fresh: time.Minute}, time.Now, sign)
		}
		go get(0)
		synctest.Wait()
		for i := 1; i < len(ctxs); i++ {
			go get(i)
		}
		synctest.Wait()
		cancelStarter()
		cancelWaiter()
		synctest.Wait()
		for i := range 2 {
			if !errors.Is(errs[i], context.Canceled) || results[i].Token != nil {
				t.Errorf("canceled caller %d: token %v, error %v", i, results[i].Token, errs[i])
			}
		}

		finish()
		synctest.Wait()
		if calls.Load() != 1 || errs[2] != nil || errs[3] != nil || results[2].Token == nil || results[2].Token != results[3].Token {
			t.Fatalf("remaining callers: %d signatures, errors %v and %v, tokens %p and %p",
				calls.Load(), errs[2], errs[3], results[2].Token, results[3].Token)
		}
	})
}

// TestCache_ServesStaleOnError: a failed signature falls back on the
// cached token while it's unexpired, with the error, and not once it
// has expired or been invalidated; a panicking signature releases the
// calls waiting on it.
func TestCache_ServesStaleOnError(t *testing.T) {
	var c Cache
	now := time.Now()
	clock := func() time.Time { return now }
	var failWith error
	sign := func(_ context.Context, now time.Time) ([]byte, time.Time, error) {
		if failWith != nil {
			return nil, time.Time{}, failWith
		}
		return []byte(now.String()), now.Add(time.Hour), nil
	}
	first, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign)
	if err != nil {
		t.Fatal(err)
	}
	dbDown := errors.New("db down")
	failWith = dbDown
	now = now.Add(30 * time.Minute)
	if served, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign); !errors.Is(err, dbDown) || served.Token != first.Token {
		t.Errorf("unexpired: %v, %v; want the cached token and the error", served.Token, err)
	}
	now = now.Add(30 * time.Minute)
	if served, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign); !errors.Is(err, dbDown) || served.Token != nil {
		t.Errorf("expired: %v, %v; want no token and the error", served.Token, err)
	}

	failWith = nil
	now = now.Add(time.Minute)
	if _, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign); err != nil {
		t.Fatal(err)
	}
	c.Invalidate()
	failWith = dbDown
	if served, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign); !errors.Is(err, dbDown) || served.Token != nil {
		t.Errorf("invalidated: %v, %v; want no token and the error", served.Token, err)
	}

	if served, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, func(context.Context, time.Time) ([]byte, time.Time, error) {
		panic("boom")
	}); err == nil || served.Token != nil {
		t.Fatalf("panicking signer: token %v, error %v", served.Token, err)
	}
	failWith = nil
	if served, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign); err != nil || served.Token == nil {
		t.Errorf("after a panic: %v, %v; want a new token", served.Token, err)
	}
}

// TestCache_InvalidateDuringSigning: a signature under way when
// Invalidate is called isn't cached, so the next call signs again.
func TestCache_InvalidateDuringSigning(t *testing.T) {
	var c Cache
	now := time.Now()
	clock := func() time.Time { return now }
	calls := 0
	sign := func(_ context.Context, now time.Time) ([]byte, time.Time, error) {
		calls++
		if calls == 1 {
			c.Invalidate()
		}
		return []byte("token"), now.Add(time.Hour), nil
	}
	for range 2 {
		if _, err := c.Get(context.Background(), Refresh{Fresh: time.Minute}, clock, sign); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Errorf("%d signatures, want 2", calls)
	}
}

func TestCache_ChecksExpiryWhenServing(t *testing.T) {
	var c Cache
	now := time.Now()
	clock := func() time.Time { return now }
	sign := func(_ context.Context, at time.Time) ([]byte, time.Time, error) {
		return []byte("token"), at.Add(time.Minute), nil
	}
	first, err := c.Get(t.Context(), Refresh{Fresh: time.Hour}, clock, sign)
	if err != nil {
		t.Fatal(err)
	}
	now = first.Exp
	second, err := c.Get(t.Context(), Refresh{Fresh: time.Hour}, clock, sign)
	if err != nil || second.Token == nil || second.Token == first.Token {
		t.Fatalf("at expiry within the cache window: token %p, error %v", second.Token, err)
	}
	c.Invalidate()
	served, err := c.Get(t.Context(), Refresh{Fresh: time.Hour}, clock, func(ctx context.Context, at time.Time) ([]byte, time.Time, error) {
		now = at.Add(time.Minute)
		return sign(ctx, at)
	})
	if err == nil || served.Token != nil {
		t.Fatalf("expired while signing: token %p, error %v", served.Token, err)
	}
}

// TestWrite: a response carries a strong ETag of the bytes it sends,
// and a public Cache-Control whose max-age counts down the ttl left,
// to the nearest second; an If-None-Match naming the ETag, weakly or
// among others, or "*", is answered 304 without a body.
func TestWrite(t *testing.T) {
	signedAt := time.Now()
	token := &Token{Bytes: []byte("token"), SignedAt: signedAt, Exp: signedAt.Add(90 * time.Second), etag: etag([]byte("token"))}
	write := func(at time.Duration, gz bool, ifNoneMatch ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/l", nil)
		for _, v := range ifNoneMatch {
			r.Header.Add("If-None-Match", v)
		}
		rec := httptest.NewRecorder()
		if err := Write(rec, r, Served{Token: token, Now: signedAt.Add(at)}, "application/x", time.Minute, gz); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	for at, want := range map[time.Duration]string{
		0:                      "public, max-age=60",
		20 * time.Second:       "public, max-age=40",
		40*time.Second + 400e6: "public, max-age=20",
		59*time.Second + 999e6: "public, max-age=0",
		70 * time.Second:       "public, max-age=0", // past the ttl, before exp
		100 * time.Second:      "public, max-age=0", // past exp
	} {
		if got := write(at, false).Header().Get("Cache-Control"); got != want {
			t.Errorf("served %v after signing: Cache-Control %q, want %q", at, got, want)
		}
	}

	shortLived := &Token{Bytes: token.Bytes, SignedAt: signedAt, Exp: signedAt.Add(30 * time.Second), etag: token.etag}
	rec := httptest.NewRecorder()
	if err := Write(rec, httptest.NewRequest(http.MethodGet, "/l", nil), Served{Token: shortLived, Now: signedAt}, "application/x", time.Minute, false); err != nil || rec.Header().Get("Cache-Control") != "public, max-age=30" {
		t.Errorf("exp before the ttl ends: Cache-Control %q, %v; want max-age=30", rec.Header().Get("Cache-Control"), err)
	}

	plain := write(0, false)
	tag := plain.Header().Get("ETag")
	if plain.Code != http.StatusOK || plain.Body.String() != "token" || plain.Header().Get("Content-Type") != "application/x" ||
		len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		t.Fatalf("200: %d %q, headers %v", plain.Code, plain.Body, plain.Header())
	}
	zipped := write(0, true)
	zr, err := gzip.NewReader(zipped.Body)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(zr); err != nil || !bytes.Equal(body, token.Bytes) || zipped.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("gzip: %q, %v, headers %v", body, err, zipped.Header())
	}
	zipTag := zipped.Header().Get("ETag")
	if zipTag == tag || zipTag == "" {
		t.Errorf("gzip ETag %q, want one of its own, not %q", zipTag, tag)
	}

	for name, tc := range map[string]struct {
		gz          bool
		ifNoneMatch []string
		want        int
	}{
		"its ETag":             {false, []string{tag}, http.StatusNotModified},
		"weak":                 {false, []string{"W/" + tag}, http.StatusNotModified},
		"among others":         {false, []string{`"a", ` + tag}, http.StatusNotModified},
		"on a second line":     {false, []string{`"a"`, tag}, http.StatusNotModified},
		"any":                  {false, []string{"*"}, http.StatusNotModified},
		"the gzip ETag":        {true, []string{zipTag}, http.StatusNotModified},
		"another":              {false, []string{`"a"`}, http.StatusOK},
		"the other encoding's": {true, []string{tag}, http.StatusOK},
	} {
		rec := write(0, tc.gz, tc.ifNoneMatch...)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, tc.want)
		}
		if rec.Code == http.StatusNotModified && (rec.Body.Len() != 0 || rec.Header().Get("ETag") == "" || rec.Header().Get("Cache-Control") == "" || rec.Header().Get("Content-Type") != "") {
			t.Errorf("%s: 304 with body %q, headers %v", name, rec.Body, rec.Header())
		}
	}

	rec = httptest.NewRecorder()
	if err := Write(rec, httptest.NewRequest(http.MethodGet, "/l", nil), Served{Token: token, Now: signedAt}, "application/x", 0, false); err != nil || rec.Header().Get("Cache-Control") != "" {
		t.Errorf("no ttl: Cache-Control %q, %v; want none", rec.Header().Get("Cache-Control"), err)
	}
}

// A token another replica signed a little ahead of this one's clock is
// served with its whole ttl, not more.
func TestWrite_SignedAhead(t *testing.T) {
	now := time.Now()
	token := &Token{Bytes: []byte("token"), SignedAt: now.Add(2 * time.Second), Exp: now.Add(time.Hour), etag: etag([]byte("token"))}
	rec := httptest.NewRecorder()
	if err := Write(rec, httptest.NewRequest(http.MethodGet, "/l", nil), Served{Token: token, Now: now}, "application/x", time.Minute, false); err != nil || rec.Header().Get("Cache-Control") != "public, max-age=60" {
		t.Fatalf("Write: %v, Cache-Control %q; want max-age=60", err, rec.Header().Get("Cache-Control"))
	}
}

// current serves a token signed from the list's version or a later one,
// within fresh, unexpired, and not signed further ahead than fresh.
func TestCurrent(t *testing.T) {
	now := time.Now()
	fresh := time.Minute
	head := func(version, tokenVersion int64, signedAt, exp time.Duration) Head {
		return Head{Version: version, Stored: true, Token: Stored{Version: tokenVersion, SignedAt: now.Add(signedAt), Exp: now.Add(exp)}}
	}
	for _, c := range []struct {
		name string
		head Head
		want bool
	}{
		{"current", head(1, 1, -time.Second, time.Hour), true},
		{"later version", head(1, 2, -time.Second, time.Hour), true},
		{"older version", head(2, 1, -time.Second, time.Hour), false},
		{"not fresh", head(1, 1, -fresh, time.Hour), false},
		{"expired", head(1, 1, -time.Second, 0), false},
		{"a little ahead", head(1, 1, time.Second, time.Hour), true},
		{"too far ahead", head(1, 1, fresh, time.Hour), false},
	} {
		if got := current(c.head, now, fresh); got != c.want {
			t.Errorf("%s: current = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBoundedColdRequestTimesOutWhileSignatureContinues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		release := make(chan struct{})
		finish := sync.OnceFunc(func() { close(release) })
		defer finish()
		sign := func(_ context.Context, now time.Time) ([]byte, time.Time, error) {
			<-release
			return []byte("token"), now.Add(time.Hour), nil
		}
		p := Refresh{Fresh: time.Minute, MaxStale: time.Second}
		at := time.Now()
		s, err := c.Get(t.Context(), p, time.Now, sign)
		if s.Token != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(at) != SignTimeout {
			t.Fatalf("cold request: %v, %v after %s", s.Token, err, time.Since(at))
		}
		finish()
		synctest.Wait()
		s, err = c.Get(t.Context(), p, time.Now, sign)
		if err != nil || s.Token == nil || !s.SignedAt.Equal(at) {
			t.Fatalf("completed shared signature: %v, %v", s.Token, err)
		}
	})
}
