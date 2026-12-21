package statuscache

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// A fetch that panics fails its checks with an error, rather than end
// the process from the flight's goroutine.
func TestCheck_FetchPanicFails(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	fetch := func(context.Context) ([]byte, error) { panic("a wrapped transport") }
	var n counter
	err := c.Check(context.Background(), "u", "m", "", plain(fetch), n.verify(Verified{Iat: now.Unix()}, nil), n.rechecks(nil))
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("Check whose fetch panics = %v, want an error saying so", err)
	}
	n.want(t, 0, 0, "a fetch that panicked")
}

// A Verify that panics, for one of two checks sharing a fetch, reaches
// its own caller, and passes the turn on: the other check verifies the
// token itself, rather than wait for a turn never given back.
func TestCheck_VerifyPanicPassesTurn(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
	gate := make(chan struct{})
	fetch := func(context.Context) ([]byte, error) { <-gate; return []byte("token"), nil }
	var panicked atomic.Bool
	verify := func([]byte) (Verified, error) {
		if panicked.CompareAndSwap(false, true) {
			panic("a verifier's bug")
		}
		return Verified{Iat: now.Unix(), Memo: "memo"}, nil
	}
	recheck := func(any) error { return nil }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := make(chan any, 2)
	var joined atomic.Int32
	for range 2 {
		go func() {
			defer func() {
				if r := recover(); r != nil {
					results <- r
				}
			}()
			joined.Add(1)
			results <- c.Check(ctx, "u", "m", "", plain(fetch), verify, recheck)
		}()
	}
	for joined.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let both join the fetch
	close(gate)
	panics := 0
	for range 2 {
		switch r := (<-results).(type) {
		case nil:
		case error:
			t.Errorf("the check sharing the fetch = %v, want it to verify the token", r)
		default:
			panics++
		}
	}
	if panics != 1 {
		t.Errorf("%d checks panicked, want 1: the panic reaches its caller", panics)
	}
}

type failingLoad struct {
	*memStore
	started, release chan struct{}
	first            atomic.Bool
}

func (s *failingLoad) Load(name string) ([]byte, error) {
	if s.first.CompareAndSwap(false, true) {
		close(s.started)
		<-s.release
		panic("private callback detail")
	}
	return s.memStore.Load(name)
}

func TestStoreFailureSettlesFlight(t *testing.T) {
	s := &failingLoad{memStore: newMemStore(), started: make(chan struct{}), release: make(chan struct{})}
	now := time.Now()
	c := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now }), Store: s})
	var n counter
	check := func(ctx context.Context) error {
		return c.Check(ctx, "u", "m", "", plain(func(context.Context) ([]byte, error) { return []byte("token"), nil }), n.verify(Verified{Iat: now.Unix()}, nil), n.rechecks(nil))
	}
	joined := make(chan error, 2)
	go func() { joined <- check(t.Context()) }()
	<-s.started
	go func() { joined <- check(t.Context()) }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := check(ctx); err == nil {
		t.Fatal("cancelled check succeeded")
	}
	// Observe both live callers in the same flight before releasing the store.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		users := 0
		for _, f := range c.flights {
			users += f.users
		}
		c.mu.Unlock()
		if users == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second caller did not join")
		}
		time.Sleep(time.Millisecond)
	}
	close(s.release)
	for range 2 {
		err := <-joined
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("failure = %v", err)
		}
	}
	if err := check(t.Context()); err != nil {
		t.Fatalf("retry: %v", err)
	}
}
