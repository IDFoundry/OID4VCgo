package listhttp

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fakeStore is a Store holding one token, whose every method can be
// made to fail, and whose Token can be made to return something other
// than what Head describes.
type fakeStore struct {
	mu                                  sync.Mutex
	version                             int64
	token                               *Stored
	leased                              bool
	headErr, tokenErr, claimErr, putErr error
	tokenOverride                       *Stored // Token returns this (or nothing, if Bytes is nil)
	puts                                int
}

func (s *fakeStore) Head(context.Context) (Head, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.headErr != nil {
		return Head{}, s.headErr
	}
	h := Head{Version: s.version}
	if s.token != nil {
		h.Stored, h.Token = true, *s.token
		h.Token.Bytes = nil
	}
	return h, nil
}

func (s *fakeStore) Token(context.Context) (Stored, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.tokenErr != nil:
		return Stored{}, false, s.tokenErr
	case s.tokenOverride != nil:
		return *s.tokenOverride, s.tokenOverride.Bytes != nil, nil
	case s.token == nil:
		return Stored{}, false, nil
	}
	return *s.token, true, nil
}

func (s *fakeStore) Claim(context.Context, string, time.Time, time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimErr != nil {
		return false, s.claimErr
	}
	return !s.leased, nil
}

func (s *fakeStore) Put(_ context.Context, _ string, token Stored) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	if s.putErr != nil {
		return s.putErr
	}
	s.token = &token
	return nil
}

// sharedFixture is a Cache sharing through a fakeStore on a clock it
// controls, signing "signed-N" tokens, failing while signErr is set.
type sharedFixture struct {
	t       *testing.T
	cache   Cache
	store   *fakeStore
	now     time.Time
	signs   int
	signErr error
	signer  []byte // this replica's signer (Shared.Signer)
}

func newSharedFixture(t *testing.T) *sharedFixture {
	return &sharedFixture{t: t, store: &fakeStore{}, now: time.UnixMilli(time.Now().UnixMilli())}
}

func (f *sharedFixture) get(fresh time.Duration) (Served, error) {
	sh := Shared{Store: f.store, Holder: "me", Refresh: Refresh{Fresh: fresh}, Check: time.Second, Signer: f.signer}
	return f.cache.GetShared(context.Background(), sh, func() time.Time { return f.now }, func(_ context.Context, now time.Time) ([]byte, time.Time, error) {
		if f.signErr != nil {
			return nil, time.Time{}, f.signErr
		}
		f.signs++
		return []byte("signed-" + strconv.Itoa(f.signs)), now.Add(time.Hour), nil
	})
}

// storeToken puts a token signed at signedAt, from the store's version,
// in the store.
func (f *sharedFixture) storeToken(b string, signedAt time.Time) {
	f.store.token = &Stored{Bytes: []byte(b), Version: f.store.version, SignedAt: signedAt, Exp: signedAt.Add(time.Hour)}
}

// With Fresh not positive, every call signs, and the Store isn't used.
func TestGetShared_NoWindowSignsPerCall(t *testing.T) {
	f := newSharedFixture(t)
	f.store.headErr = errors.New("not to be read")
	for range 2 {
		if served, err := f.get(0); err != nil || served.Token == nil {
			t.Fatalf("GetShared: %v", err)
		}
	}
	if f.signs != 2 {
		t.Fatalf("%d signatures, want 2", f.signs)
	}
}

// A failure to take the lease, or to sign once it's taken, serves
// nothing new: the cached token while it's unexpired, otherwise none.
func TestGetShared_ClaimAndSignErrors(t *testing.T) {
	for name, fail := range map[string]func(*sharedFixture, error){
		"claim": func(f *sharedFixture, err error) { f.store.claimErr = err },
		"sign":  func(f *sharedFixture, err error) { f.signErr = err },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedFixture(t)
			down := errors.New(name + " failed")
			fail(f, down)
			if served, err := f.get(time.Minute); !errors.Is(err, down) || served.Token != nil {
				t.Fatalf("no token yet: %v, %v; want the error and nothing served", served.Token, err)
			}
			fail(f, nil)
			first, err := f.get(time.Minute)
			if err != nil || first.Token == nil {
				t.Fatalf("recovered: %v", err)
			}
			fail(f, down)
			f.now = f.now.Add(2 * time.Minute)
			if served, err := f.get(time.Minute); !errors.Is(err, down) || served.Token != first.Token {
				t.Fatalf("failing with a cached token: %v; want the cached token and the error", err)
			}
		})
	}
}

// A token the Store won't take is served all the same, with the error.
func TestGetShared_PutErrorStillServes(t *testing.T) {
	f := newSharedFixture(t)
	f.store.putErr = errors.New("store full")
	served, err := f.get(time.Minute)
	if !errors.Is(err, f.store.putErr) || served.Token == nil || string(served.Bytes) != "signed-1" {
		t.Fatalf("GetShared = %v, %v; want the new token and the error", served.Token, err)
	}
}

// Invalidate has the next call sign, even with a current token stored;
// when that call fails before signing, the one after still signs.
func TestGetShared_InvalidateForcesSigning(t *testing.T) {
	f := newSharedFixture(t)
	f.storeToken("stored", f.now)
	if served, err := f.get(time.Minute); err != nil || string(served.Bytes) != "stored" {
		t.Fatalf("current token stored: %v; want it served", err)
	}
	f.cache.Invalidate()
	f.store.claimErr = errors.New("lease unavailable")
	if _, err := f.get(time.Minute); !errors.Is(err, f.store.claimErr) {
		t.Fatalf("after Invalidate, Claim failing: %v", err)
	}
	f.store.claimErr = nil
	f.store.leased = true // another replica's lease: signed here anyway
	served, err := f.get(time.Minute)
	if err != nil || string(served.Bytes) != "signed-1" {
		t.Fatalf("after Invalidate: %q, %v; want a token signed here", served.Bytes, err)
	}
}

func TestGetShared_InvalidationAfterCallerLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSharedFixture(t)
		f.storeToken("previous", f.now)
		f.cache.Invalidate()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		finish := sync.OnceFunc(func() { close(release) })
		defer finish()
		sh := Shared{Store: f.store, Holder: "me", Refresh: Refresh{Fresh: time.Minute}, Check: time.Second}
		var firstErr error
		go func() {
			_, firstErr = f.cache.GetShared(ctx, sh, func() time.Time { return f.now }, func(context.Context, time.Time) ([]byte, time.Time, error) {
				<-release
				return nil, time.Time{}, errors.New("old signature failed")
			})
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		if !errors.Is(firstErr, context.Canceled) {
			t.Fatalf("first caller: %v", firstErr)
		}
		f.cache.Invalidate()
		fresh, err := f.get(time.Minute)
		if err != nil || fresh.Token == nil || string(fresh.Bytes) != "signed-1" {
			t.Fatalf("after invalidation: token %v, error %v", fresh.Token, err)
		}
		finish()
		synctest.Wait()
		f.now = f.now.Add(sh.Check)
		again, err := f.get(time.Minute)
		if err != nil || again.Token != fresh.Token || f.signs != 1 {
			t.Fatalf("after the earlier build failed: token %p, error %v, signatures %d", again.Token, err, f.signs)
		}
	})
}

// A stored token that can't be read, is gone, or has expired since
// Head described it is served by nobody.
func TestGetShared_StoredTokenUnreadable(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*fakeStore, time.Time)
		want string
	}{
		"read error": {func(s *fakeStore, _ time.Time) { s.tokenErr = errors.New("read failed") }, "read failed"},
		"gone":       {func(s *fakeStore, _ time.Time) { s.tokenOverride = &Stored{} }, "gone"},
		"expired": {func(s *fakeStore, now time.Time) {
			s.tokenOverride = &Stored{Bytes: []byte("old"), SignedAt: now.Add(-2 * time.Hour), Exp: now}
		}, "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedFixture(t)
			f.storeToken("stored", f.now)
			c.set(f.store, f.now)
			served, err := f.get(time.Minute)
			if err == nil || served.Token != nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("GetShared = %v, %v; want nothing served and an error naming %q", served.Token, err, c.want)
			}
			if f.signs != 0 {
				t.Fatalf("%d signatures, want none: the stored token is current", f.signs)
			}
		})
	}
}

// While another replica holds the lease, a stale stored token is
// served, not signed here, and the same token again from the next
// check; a Head that fails serves nothing new.
func TestGetShared_LeasedAndHeadError(t *testing.T) {
	f := newSharedFixture(t)
	f.storeToken("stored", f.now.Add(-80*time.Second))
	f.store.leased = true
	first, err := f.get(time.Minute)
	if err != nil || string(first.Bytes) != "stored" || f.signs != 0 {
		t.Fatalf("leased elsewhere: %q, %v, %d signatures; want the stored token", first.Bytes, err, f.signs)
	}
	f.now = f.now.Add(2 * time.Second)
	if again, err := f.get(time.Minute); err != nil || again.Token != first.Token {
		t.Fatalf("next check: %v; want the same token", err)
	}
	f.store.headErr = errors.New("head failed")
	f.now = f.now.Add(2 * time.Second)
	if served, err := f.get(time.Minute); !errors.Is(err, f.store.headErr) || served.Token != first.Token {
		t.Fatalf("Head failing: %v; want the cached token and the error", err)
	}
}

// A stored token another signer signed is never served: current or
// not, and whether or not another replica holds the lease, this
// replica signs its own and stores it, its signer with it.
func TestGetShared_AnotherSignersToken(t *testing.T) {
	for name, leased := range map[string]bool{"lease free": false, "lease held": true} {
		t.Run(name, func(t *testing.T) {
			f := newSharedFixture(t)
			f.signer = SignerOf([]byte("new certificate"))
			f.storeToken("old signer's", f.now.Add(-time.Second))
			f.store.token.Signer = SignerOf([]byte("old certificate"))
			f.store.leased = leased
			served, err := f.get(time.Minute)
			if err != nil || served.Token == nil || string(served.Bytes) != "signed-1" {
				t.Fatalf("GetShared = %v, %v; want this replica's own token", served.Token, err)
			}
			if f.store.puts != 1 || string(f.store.token.Bytes) != "signed-1" || string(f.store.token.Signer) != string(f.signer) {
				t.Fatalf("stored %q by %x after %d puts; want this replica's, by %x", f.store.token.Bytes, f.store.token.Signer, f.store.puts, f.signer)
			}
		})
	}
}

// A token stored with no signer, as before signers were kept, is
// signed anew by a replica that has one.
func TestGetShared_UnsignedStoredToken(t *testing.T) {
	f := newSharedFixture(t)
	f.signer = SignerOf([]byte("certificate"))
	f.storeToken("from before signers", f.now.Add(-time.Second))
	if served, err := f.get(time.Minute); err != nil || served.Token == nil || string(served.Bytes) != "signed-1" {
		t.Fatalf("GetShared = %v, %v; want a token signed here", served.Token, err)
	}
}

// A replica serves a stored token its own signer signed, and refuses
// one another signer stored after Head was read.
func TestGetShared_SignerChecks(t *testing.T) {
	f := newSharedFixture(t)
	f.signer = SignerOf([]byte("certificate"))
	f.storeToken("mine", f.now.Add(-time.Second))
	f.store.token.Signer = f.signer
	if served, err := f.get(time.Minute); err != nil || served.Token == nil || string(served.Bytes) != "mine" || f.signs != 0 {
		t.Fatalf("GetShared = %v, %v after %d signatures; want the stored token", served.Token, err, f.signs)
	}

	g := newSharedFixture(t)
	g.signer = f.signer
	g.storeToken("mine", g.now.Add(-time.Second))
	g.store.token.Signer = g.signer
	g.store.tokenOverride = &Stored{Bytes: []byte("theirs"), Version: g.store.token.Version, SignedAt: g.store.token.SignedAt, Exp: g.store.token.Exp, Signer: SignerOf([]byte("other"))}
	if served, err := g.get(time.Minute); err == nil || !strings.Contains(err.Error(), "another signer") || served.Token != nil {
		t.Fatalf("GetShared = %v, %v; want the replaced token refused", served.Token, err)
	}
}

// While another replica holds the lease, a stored token is served only
// as long as that replica could be signing its successor: one from the
// list's version until a lease past fresh, one from an earlier version
// until fresh. After that this replica signs its own, so a holder that
// can't sign, and keeps its lease, holds nobody to a stale token.
func TestGetShared_LeasedWaitIsBounded(t *testing.T) {
	const fresh = time.Minute
	lease := SignTimeout + LeaseSlack
	for _, tc := range []struct {
		name   string
		behind bool
		age    time.Duration
		served bool
	}{
		{"current, within a lease past fresh", false, fresh + lease - time.Second, true},
		{"current, a lease past fresh", false, fresh + lease, false},
		{"behind, within fresh", true, fresh - time.Second, true},
		{"behind, at fresh", true, fresh, false},
		{"behind, a long while", true, 50 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSharedFixture(t)
			f.storeToken("stored", f.now.Add(-tc.age))
			if tc.behind {
				f.store.version++
			}
			f.store.leased = true
			served, err := f.get(fresh)
			if err != nil {
				t.Fatal(err)
			}
			if (string(served.Bytes) == "stored") != tc.served {
				t.Errorf("served %q, %d signatures; want the stored token: %v", served.Bytes, f.signs, tc.served)
			}
		})
	}
}

func TestBoundedSharedRefreshTracksVersionsDuringSigning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		store := &fakeStore{version: 1}
		start := time.Now()
		store.token = &Stored{Bytes: []byte("first"), Version: 1, SignedAt: start, Exp: start.Add(time.Minute)}
		sh := Shared{Store: store, Holder: "replica", Refresh: Refresh{Fresh: 10 * time.Second, MaxStale: 8 * time.Second}, Check: time.Second}
		release := make(chan struct{})
		finish := sync.OnceFunc(func() { close(release) })
		defer finish()
		sign := func(_ context.Context, at time.Time) ([]byte, time.Time, error) {
			<-release
			return []byte("refreshed"), at.Add(time.Minute), nil
		}
		get := func() (Served, error) { return c.GetShared(t.Context(), sh, time.Now, sign) }
		time.Sleep(9 * time.Second)
		if s, err := get(); err != nil || s.Token == nil || string(s.Bytes) != "first" {
			t.Fatalf("adopt shared token: %v, %v", s.Token, err)
		}
		time.Sleep(time.Second)
		if s, err := get(); err != nil || s.Token == nil || string(s.Bytes) != "first" || !s.CacheUntil.Equal(start.Add(18*time.Second)) {
			t.Fatalf("during refresh: %v, %v", s, err)
		}
		time.Sleep(time.Second)
		store.mu.Lock()
		store.version++
		store.mu.Unlock()
		result := make(chan Served, 1)
		go func() { s, _ := get(); result <- s }()
		synctest.Wait()
		select {
		case s := <-result:
			if s.Token != nil {
				t.Fatalf("served version %d after observing the next version", s.version)
			}
		default:
			finish()
			if s := <-result; s.Token != nil {
				t.Fatalf("completed an obsolete signature: version %d", s.version)
			}
		}
		finish()
		synctest.Wait()
		if s, err := get(); err != nil || s.Token == nil || s.version != 2 {
			t.Fatalf("new version: %v, %v", s.Token, err)
		}
	})
}

func TestBoundedSharedLeaseUsesSigningTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		store := &fakeStore{leased: true, token: &Stored{Bytes: []byte("shared"), SignedAt: start, Exp: start.Add(time.Hour)}}
		sh := Shared{Store: store, Holder: "other", Refresh: Refresh{Fresh: 10 * time.Second, MaxStale: 3 * time.Second}, Check: time.Second}
		sign := func(context.Context, time.Time) ([]byte, time.Time, error) {
			return nil, time.Time{}, errors.New("unexpected local signature")
		}
		var c Cache
		time.Sleep(12 * time.Second)
		s, err := c.GetShared(t.Context(), sh, time.Now, sign)
		if err != nil || s.Token == nil || !s.CacheUntil.Equal(start.Add(13*time.Second)) {
			t.Fatalf("stored candidate: %v, %v", s, err)
		}
		time.Sleep(time.Second)
		s, err = c.GetShared(t.Context(), sh, time.Now, sign)
		if s.Token != nil || err == nil || err.Error() == "unexpected local signature" {
			t.Fatalf("lease at grace deadline: %v, %v", s.Token, err)
		}
	})
}

func TestBoundedRefreshStopsAtSignedExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Cache
		p := Refresh{Fresh: time.Second, MaxStale: time.Minute}
		validThrough := time.Now().Add(3 * time.Second)
		s, err := c.Get(t.Context(), p, time.Now, func(context.Context, time.Time) ([]byte, time.Time, error) { return []byte("short"), validThrough, nil })
		if err != nil || !s.CacheUntil.Equal(validThrough) {
			t.Fatalf("signed expiry: %v, %v", s, err)
		}
		time.Sleep(3 * time.Second)
		s, err = c.Get(t.Context(), p, time.Now, func(context.Context, time.Time) ([]byte, time.Time, error) {
			return nil, time.Time{}, errors.New("unavailable")
		})
		if err == nil || s.Token != nil {
			t.Fatalf("expired fallback: %v, %v", s.Token, err)
		}
	})
}
