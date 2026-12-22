package statuscache

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

func ptr(v int64) *int64 { return &v }

func TestExpiry(t *testing.T) {
	at := time.Unix(1_000_000, 0)
	c := New(Options{MaxAge: time.Hour})
	for name, tc := range map[string]struct {
		v    Verified
		want time.Time
	}{
		"MaxAge alone":    {Verified{Iat: at.Unix()}, at.Add(time.Hour)},
		"exp first":       {Verified{Iat: at.Unix(), Exp: ptr(at.Unix() + 60)}, at.Add(time.Minute)},
		"ttl first":       {Verified{Iat: at.Unix() - 30, TTL: ptr(60), Exp: ptr(at.Unix() + 600)}, at.Add(30 * time.Second)},
		"ttl overflowing": {Verified{Iat: at.Unix(), TTL: ptr(math.MaxInt64)}, at.Add(time.Hour)},
	} {
		if got := c.expiry(tc.v, at, nil); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestSubsecondTTLWithFutureIat(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	v := Verified{Iat: now.Add(time.Second).Unix(), TTL: ptr(0)}
	if c.expiry(v, now, nil).After(now) || c.storedUsable(v) {
		t.Error("a subsecond ttl allowed reuse without a fresh token")
	}
}

// A token already expired when its fetch finished isn't stored, and a
// failed verification returns its error.
func TestCheck_NotStored(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	fetch := func(context.Context) ([]byte, error) { return []byte("token"), nil }
	expired := func([]byte) (Verified, error) { return Verified{Iat: now.Unix() - 120, TTL: ptr(60)}, nil }
	if err := c.Check(context.Background(), "u", "m", "", plain(fetch), expired, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := c.Len(); n != 0 {
		t.Errorf("an expired token was stored")
	}
	refused := errors.New("refused")
	if err := c.Check(context.Background(), "u", "m", "", plain(fetch), func([]byte) (Verified, error) { return Verified{}, refused }, nil); !errors.Is(err, refused) {
		t.Errorf("Check = %v, want the verification's error", err)
	}
	if n, _ := c.Len(); n != 0 {
		t.Errorf("a refused token was stored")
	}
}

// counter counts a check's calls to its Verify and Recheck.
type counter struct {
	mu                sync.Mutex
	verifies, recheck int
}

func (n *counter) verify(v Verified, err error) Verify {
	return func([]byte) (Verified, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.verifies++
		return v, err
	}
}

func (n *counter) rechecks(err error) Recheck {
	return func(any) error {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.recheck++
		return err
	}
}

func (n *counter) want(t *testing.T, verifies, rechecks int, when string) {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.verifies != verifies || n.recheck != rechecks {
		t.Errorf("%s: %d verifications and %d rechecks, want %d and %d", when, n.verifies, n.recheck, verifies, rechecks)
	}
}

// A hit is rechecked, not verified, and a hit its recheck refuses is
// fetched and verified afresh.
func TestCheck_HitRechecked(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	var fetches atomic.Int32
	fetch := func(context.Context) ([]byte, error) { fetches.Add(1); return []byte("token"), nil }
	ctx := context.Background()
	var n counter
	v := Verified{Iat: now.Unix(), Memo: "memo", MemoBytes: 4}
	for range 3 {
		if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(v, nil), n.rechecks(nil)); err != nil {
			t.Fatal(err)
		}
	}
	n.want(t, 1, 2, "three checks")
	refused := errors.New("refused")
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(v, nil), n.rechecks(refused)); err != nil {
		t.Errorf("a refused hit, verified afresh: %v", err)
	}
	n.want(t, 2, 3, "a refused hit")
	if got := fetches.Load(); got != 2 {
		t.Errorf("%d fetches, want 2", got)
	}
}

// Concurrent misses share one fetch, which the first of them verifies
// and the others recheck; a caller whose verification fails leaves the
// next to verify it itself.
func TestCheck_Stampede(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for name, refusing := range map[string]bool{"all pass": false, "one refuses": true} {
		c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
		gate := make(chan struct{})
		var fetches, joined, failed atomic.Int32
		fetch := func(context.Context) ([]byte, error) { fetches.Add(1); <-gate; return []byte("token"), nil }
		var n counter
		v := Verified{Iat: now.Unix(), Memo: "memo"}
		const callers = 16
		var wg sync.WaitGroup
		for i := range callers {
			verify, recheck := n.verify(v, nil), n.rechecks(nil)
			if refusing && i == 0 {
				refused := errors.New("refused")
				verify, recheck = n.verify(Verified{}, refused), n.rechecks(refused)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				joined.Add(1)
				if err := c.Check(context.Background(), "u", "m", "", plain(fetch), verify, recheck); err != nil {
					failed.Add(1)
				}
			}()
		}
		for joined.Load() < callers {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond) // let the last join the fetch
		close(gate)
		wg.Wait()
		if got := fetches.Load(); got != 1 {
			t.Errorf("%s: %d fetches, want 1", name, got)
		}
		n.mu.Lock()
		// Verified once, or twice when the refusing caller went first.
		if most := 1 + int(failed.Load()); n.verifies < 1 || n.verifies > most || n.verifies+n.recheck != callers {
			t.Errorf("%s: %d verifications and %d rechecks", name, n.verifies, n.recheck)
		}
		n.mu.Unlock()
		if got, want := failed.Load(), map[bool]int32{false: 0, true: 1}[refusing]; got != want {
			t.Errorf("%s: %d checks failed, want %d", name, got, want)
		}
	}
}

// A failed fetch fails every check with its policy for MaxFailureAge,
// then is fetched again; another policy fetches on its own.
func TestCheck_FetchFailureKept(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{MaxFailureAge: 10 * time.Second, Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	down := errors.New("down")
	var fetches atomic.Int32
	failing := true
	fetch := func(context.Context) ([]byte, error) {
		fetches.Add(1)
		if failing {
			return nil, down
		}
		return []byte("token"), nil
	}
	var n counter
	v := Verified{Iat: now.Unix(), Memo: "memo"}
	ctx := context.Background()
	for range 2 {
		if err := c.Check(ctx, "u", "m", "p", plain(fetch), n.verify(v, nil), n.rechecks(nil)); !errors.Is(err, down) {
			t.Errorf("Check = %v, want the fetch's error", err)
		}
	}
	if got := fetches.Load(); got != 1 {
		t.Errorf("%d fetches, want 1", got)
	}
	failing = false
	if err := c.Check(ctx, "u", "m", "other", plain(fetch), n.verify(v, nil), n.rechecks(nil)); err != nil {
		t.Errorf("another policy: %v", err)
	}
	now = now.Add(10 * time.Second)
	if err := c.Check(ctx, "u", "m", "p", plain(fetch), n.verify(v, nil), n.rechecks(nil)); err != nil {
		t.Errorf("after MaxFailureAge: %v", err)
	}
	if got := fetches.Load(); got != 2 {
		t.Errorf("%d fetches, want 2", got)
	}
}

// Bytes a check refused are kept for MaxFailureAge and verified again
// rather than fetched, unless they're the verified entry's, whose
// recheck's error then stands; and they're not used past what their
// ttl allows.
func TestCheck_RefusedTokenKept(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	var fetches atomic.Int32
	fetch := func(context.Context) ([]byte, error) { fetches.Add(1); return []byte("token"), nil }
	refused := errors.New("refused")
	ctx := context.Background()
	var n counter
	v := Verified{Iat: now.Unix(), Memo: "memo", MemoBytes: 4}
	for range 2 {
		if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(Verified{}, refused), n.rechecks(nil)); !errors.Is(err, refused) {
			t.Fatalf("Check = %v", err)
		}
	}
	n.want(t, 2, 0, "a refused token, checked twice")
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(v, nil), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if got := fetches.Load(); got != 1 {
		t.Errorf("%d fetches, want 1", got)
	}
	if entries, _ := c.Len(); entries != 1 {
		t.Errorf("the kept token, once verified: %d entries, want 1", entries)
	}
	// The entry's own bytes, refetched and refused: its recheck stands.
	now = now.Add(time.Second)
	c.Purge()
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(v, nil), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(Verified{}, refused), n.rechecks(refused)); !errors.Is(err, refused) {
		t.Fatalf("Check = %v", err)
	}
	before := fetches.Load()
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(Verified{}, refused), n.rechecks(refused)); !errors.Is(err, refused) {
		t.Errorf("Check = %v, want the recheck's error", err)
	}
	if fetches.Load() != before {
		t.Errorf("the entry's refused bytes were fetched again")
	}

	// Kept bytes whose ttl has passed are fetched afresh.
	c.Purge()
	short := Verified{Iat: now.Unix(), TTL: ptr(5), Memo: "memo"}
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(Verified{}, refused), nil); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	before = fetches.Load()
	if err := c.Check(ctx, "u", "m", "", plain(fetch), n.verify(short, nil), nil); err != nil {
		t.Fatal(err)
	}
	if fetches.Load() != before+1 {
		t.Errorf("kept bytes past their ttl weren't fetched afresh")
	}
}

// The memos and failures held stay within MaxEntries and MaxBytes, the
// least recently used dropped first, and a memo larger than MaxBytes
// isn't kept.
func TestCheck_Bounds(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{MaxEntries: 3, MaxBytes: 100, Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	fetch := func(context.Context) ([]byte, error) { return []byte("token"), nil }
	ctx := context.Background()
	check := func(uri string, size int) {
		t.Helper()
		v := Verified{Iat: now.Unix(), Memo: uri, MemoBytes: size}
		if err := c.Check(ctx, uri, "m", "", plain(fetch), func([]byte) (Verified, error) { return v, nil }, func(any) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 10 {
		check(string(rune('a'+i)), 40)
		if n, size := c.Len(); n > 2 || size > 100 {
			t.Fatalf("%d entries, %d bytes, over MaxBytes", n, size)
		}
	}
	check("big", 101)
	if n, size := c.Len(); n != 2 || size != 80 {
		t.Errorf("after a memo over MaxBytes: %d entries, %d bytes", n, size)
	}
	for i := range 10 {
		check(string(rune('k'+i)), 1)
	}
	if n, size := c.Len(); n != 3 || size != 3 {
		t.Errorf("%d entries, %d bytes, want MaxEntries", n, size)
	}
}

// plain is fetch as a Fetch that never revalidates: what a server
// without validators answers.
func plain(fetch func(context.Context) ([]byte, error)) Fetch {
	return func(ctx context.Context, _ Validators) (Fetched, error) {
		token, err := fetch(ctx)
		return Fetched{Token: token}, err
	}
}

// A token older than the newest one verified for its uri, by more than
// RollbackTolerance and either token's ttl, is refused with
// ErrRolledBack while the newer one hasn't expired, cached or not, and
// the refusal is kept as a failed fetch; one older by less is accepted.
// The floor outlives the entry, isn't lowered by what it accepts, and
// stays through Purge; it ends with the newer token's exp.
func TestCheck_OlderTokenRefused(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{MaxAge: time.Minute, Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	ctx := context.Background()
	var fetches atomic.Int32
	fetch := func(context.Context) ([]byte, error) { fetches.Add(1); return []byte(time.Now().String()), nil }
	t1 := now.Unix()
	check := func(uri string, iat int64, ttl *int64, exp *int64) error {
		t.Helper()
		var n counter
		v := Verified{Iat: iat, TTL: ttl, Exp: exp, Memo: "memo"}
		return c.Check(ctx, uri, "m", "p", plain(fetch), n.verify(v, nil), n.rechecks(nil))
	}
	// The newest list, kept for MaxAge, then past it (no validators:
	// the entry is dropped).
	if err := check("u", t1, ptr(300), ptr(t1+7200)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if entries, _ := c.Len(); entries != 1 {
		t.Fatalf("%d entries", entries)
	}

	// The list from an hour before it, past its own ttl: refused, not
	// accepted uncached as it would be without the floor.
	err := check("u", t1-3600, ptr(300), ptr(t1+3600))
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("an hour-older list: %v, want ErrRolledBack", err)
	}
	if entries, _ := c.Len(); entries != 0 {
		t.Errorf("%d entries after the refusal, want none", entries)
	}
	// Kept as a failed fetch for MaxFailureAge.
	before := fetches.Load()
	if err := check("u", t1-3600, ptr(300), ptr(t1+3600)); !errors.Is(err, ErrRolledBack) || fetches.Load() != before {
		t.Errorf("within MaxFailureAge: %v after %d fetches, want ErrRolledBack without a fetch", err, fetches.Load()-before)
	}
	now = now.Add(DefaultMaxFailureAge)

	// Older by less than RollbackTolerance: accepted and cached (a
	// replica's, say). The floor stays where it was.
	if err := check("u", t1-240, ptr(1800), ptr(t1+3600)); err != nil {
		t.Fatalf("a list 4 minutes older: %v", err)
	}
	if entries, _ := c.Len(); entries != 1 {
		t.Errorf("%d entries after accepting the older list, want 1", entries)
	}
	c.Purge()
	if err := check("u", t1-360, ptr(300), ptr(t1+3600)); !errors.Is(err, ErrRolledBack) {
		t.Errorf("a list 6 minutes older, after an accepted older one and Purge: %v, want ErrRolledBack", err)
	}
	now = now.Add(DefaultMaxFailureAge)
	// Older by more than RollbackTolerance but within its ttl.
	if err := check("u", t1-360, ptr(600), ptr(t1+3600)); err != nil {
		t.Errorf("a list 6 minutes older with a 10-minute ttl: %v", err)
	}
	// A newer list raises the floor (each accepted list is kept for
	// MaxAge, past which the next check fetches again).
	now = now.Add(2 * time.Minute)
	if err := check("u", t1+600, ptr(300), ptr(t1+7200)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := check("u", t1+180, ptr(300), ptr(t1+7200)); !errors.Is(err, ErrRolledBack) {
		t.Errorf("a list 7 minutes older than the newest: %v, want ErrRolledBack", err)
	}

	// The floor ends with the newer token's exp.
	if err := check("v", t1, nil, ptr(t1+600)); err != nil {
		t.Fatal(err)
	}
	now = time.Unix(t1+601, 0)
	if err := check("v", t1-3600, nil, ptr(t1+7200)); err != nil {
		t.Errorf("an older list once the newer one expired: %v", err)
	}

	// Bytes a check refused that another check verifies are held to
	// the floor too.
	now = time.Unix(t1, 0)
	if err := check("w", t1, ptr(300), ptr(t1+7200)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	refused := errors.New("refused")
	var n counter
	if err := c.Check(ctx, "w", "m", "p", plain(fetch), n.verify(Verified{}, refused), nil); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	before = fetches.Load()
	if err := check("w", t1-3600, nil, ptr(t1+3600)); !errors.Is(err, ErrRolledBack) || fetches.Load() != before {
		t.Errorf("kept bytes verified as an older list: %v after %d fetches, want ErrRolledBack without a fetch", err, fetches.Load()-before)
	}
}

// Failures are bounded apart from the verified entries: however many
// uris fail to fetch, or serve tokens every check refuses, the entries
// stay, within MaxEntries of their own and before the failures within
// MaxBytes; and the failures are bounded too.
func TestCheck_FailuresDontEvictEntries(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	ctx := context.Background()
	var fetches atomic.Int32
	good := func(context.Context) ([]byte, error) { fetches.Add(1); return []byte("token"), nil }
	v := Verified{Iat: now.Unix(), Memo: "memo", MemoBytes: 4}
	if err := c.Check(ctx, "good", "m", "p", plain(good), func([]byte) (Verified, error) { return v, nil }, nil); err != nil {
		t.Fatal(err)
	}
	down := errors.New("down")
	failing := func(context.Context) ([]byte, error) { return nil, down }
	for i := range 300 {
		uri := fmt.Sprintf("https://attacker.example/%d", i)
		if err := c.Check(ctx, uri, "m", "p", plain(failing), nil, nil); !errors.Is(err, down) {
			t.Fatalf("%s: %v", uri, err)
		}
	}
	if entries, _ := c.Len(); entries != 1 {
		t.Errorf("%d entries after 300 failed fetches, want the verified one", entries)
	}
	if err := c.Check(ctx, "good", "m", "p", plain(good), nil, func(any) error { return nil }); err != nil || fetches.Load() != 1 {
		t.Errorf("the verified entry: %v after %d fetches, want it served from the cache", err, fetches.Load())
	}
	c.mu.Lock()
	failures := len(c.failures)
	c.mu.Unlock()
	if failures != DefaultMaxEntries {
		t.Errorf("%d failures kept, want MaxEntries", failures)
	}

	// Refused tokens are bounded by MaxBytes after the entries: they
	// give way to one another, and to an entry, not the other way
	// round.
	small := New(Options{MaxBytes: 100, Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	big := Verified{Iat: now.Unix(), Memo: "memo", MemoBytes: 60}
	if err := small.Check(ctx, "good", "m", "p", plain(good), func([]byte) (Verified, error) { return big, nil }, nil); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	junk := func(context.Context) ([]byte, error) { return make([]byte, 30), nil }
	for i := range 5 {
		uri := fmt.Sprintf("https://attacker.example/%d", i)
		if err := small.Check(ctx, uri, "m", "p", plain(junk), func([]byte) (Verified, error) { return Verified{}, refused }, nil); !errors.Is(err, refused) {
			t.Fatalf("%s: %v", uri, err)
		}
		if entries, size := small.Len(); entries != 1 || size > 100 {
			t.Fatalf("after %d refused tokens: %d entries, %d bytes", i+1, entries, size)
		}
	}
	if err := small.Check(ctx, "good", "m", "p", plain(good), nil, func(any) error { return nil }); err != nil {
		t.Errorf("the verified entry after refused tokens: %v", err)
	}
	// A refused token larger than what's left beside the entries isn't
	// kept, and the entries aren't touched.
	huge := func(context.Context) ([]byte, error) { return make([]byte, 50), nil }
	if err := small.Check(ctx, "https://attacker.example/huge", "m", "p", plain(huge), func([]byte) (Verified, error) { return Verified{}, refused }, nil); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if entries, size := small.Len(); entries != 1 || size > 100 {
		t.Errorf("after a refused token that doesn't fit: %d entries, %d bytes", entries, size)
	}
	// An entry evicts refused tokens before other entries.
	if err := small.Check(ctx, "good2", "m", "p", plain(good), func([]byte) (Verified, error) { return Verified{Iat: now.Unix(), Memo: "memo", MemoBytes: 40}, nil }, nil); err != nil {
		t.Fatal(err)
	}
	if entries, size := small.Len(); entries != 2 || size != 100 {
		t.Errorf("a second entry beside refused tokens: %d entries, %d bytes, want 2 and 100", entries, size)
	}
}
