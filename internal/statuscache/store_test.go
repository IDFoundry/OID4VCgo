package statuscache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// memStore is a Store in memory, standing for one that outlives a
// process.
type memStore struct {
	mu      sync.Mutex
	records map[string][]byte
	failing bool
}

func newMemStore() *memStore { return &memStore{records: map[string][]byte{}} }

func (s *memStore) Load(_ context.Context, name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failing {
		return nil, errors.New("store down")
	}
	return s.records[name], nil
}

func (s *memStore) Save(_ context.Context, name string, record []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failing {
		return errors.New("store down")
	}
	s.records[name] = record
	return nil
}

func (s *memStore) Remove(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, name)
	return nil
}

func (s *memStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

type storeContextKey struct{}

type cancelableStore struct {
	*memStore
	reading  chan struct{}
	canceled chan struct{}
}

func (s *cancelableStore) Load(ctx context.Context, name string) ([]byte, error) {
	if ctx.Value(storeContextKey{}) == "first" {
		close(s.reading)
		<-ctx.Done()
		close(s.canceled)
		return nil, ctx.Err()
	}
	return s.memStore.Load(ctx, name)
}

func (s *cancelableStore) Save(ctx context.Context, name string, record []byte) error {
	if ctx.Value(storeContextKey{}) != "retry" {
		return errors.New("missing request context")
	}
	return s.memStore.Save(ctx, name, record)
}

func (s *cancelableStore) Remove(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.memStore.Remove(ctx, name)
}

func TestRemoteStoreReleasesCanceledReadAndAcceptsRetry(t *testing.T) {
	store := &cancelableStore{newMemStore(), make(chan struct{}), make(chan struct{})}
	now := time.Unix(1_000_000, 0)
	cache := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now }), Store: store})
	server := &server{token: "v1"}
	var count counter
	check := func(ctx context.Context) error {
		return cache.Check(ctx, "u", "m", "", server.fetch, tokenVerify(&count, "v1", Verified{Iat: now.Unix(), Exp: ptr(now.Unix() + 3600)}), count.rechecks(nil))
	}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), storeContextKey{}, "first"))
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- check(ctx) }()
	select {
	case <-store.reading:
	case <-time.After(3 * time.Second):
		t.Fatal("store did not receive the caller context")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled check returned %v", err)
	}
	select {
	case <-store.canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("store read did not stop after its caller canceled")
	}
	if err := check(context.WithValue(t.Context(), storeContextKey{}, "retry")); err != nil {
		t.Fatal(err)
	}
	if store.len() != 1 {
		t.Fatal("retry did not save the verified token with its caller context")
	}
}

// A check that gives up during the download leaves it running, with a
// Store as without one, so that a check soon after joins it: a wallet
// on a slow network whose checks each time out before the download ends
// would otherwise start it again every time.
func TestDownloadOutlivesItsCaller(t *testing.T) {
	for name, store := range map[string]Store{"no store": nil, "a store": newMemStore()} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1_000_000, 0)
			cache := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now }), Store: store})
			downloading, release := make(chan struct{}), make(chan struct{})
			downloads := 0
			fetch := func(ctx context.Context, _ Validators) (Fetched, error) {
				downloads++
				close(downloading)
				select {
				case <-release:
				case <-ctx.Done():
					return Fetched{}, ctx.Err()
				}
				return Fetched{Token: []byte("v1")}, nil
			}
			var n counter
			check := func(ctx context.Context) error {
				return cache.Check(ctx, "u", "m", "", fetch, tokenVerify(&n, "v1", Verified{Iat: now.Unix()}), n.rechecks(nil))
			}
			ctx, cancel := context.WithCancel(t.Context())
			first, second := make(chan error, 1), make(chan error, 1)
			go func() { first <- check(ctx) }()
			<-downloading
			cancel()
			if err := <-first; !errors.Is(err, context.Canceled) {
				t.Fatalf("the check that gave up = %v", err)
			}
			go func() { second <- check(t.Context()) }()
			waitForUsers(t, cache, 1)
			close(release)
			if err := <-second; err != nil {
				t.Fatalf("the check that joined the download = %v", err)
			}
			if downloads != 1 {
				t.Errorf("%d downloads, want 1", downloads)
			}
		})
	}
}

// uninterruptedStore is a memStore whose Load doesn't end with its
// context: it waits for release.
type uninterruptedStore struct {
	*memStore
	reading, release chan struct{}
}

func (s *uninterruptedStore) Load(ctx context.Context, name string) ([]byte, error) {
	close(s.reading)
	<-s.release
	return s.memStore.Load(ctx, name)
}

// A store read every caller has given up on isn't followed by a
// download, nor kept as a failure, even when the store finishes the
// read anyway.
func TestAbandonedStoreReadFetchesNothing(t *testing.T) {
	store := &uninterruptedStore{newMemStore(), make(chan struct{}), make(chan struct{})}
	now := time.Unix(1_000_000, 0)
	cache := New(Options{Clock: oid4vci.ClockFunc(func() time.Time { return now }), Store: store})
	server := &server{token: "v1"}
	var n counter
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		result <- cache.Check(ctx, "u", "m", "", server.fetch, tokenVerify(&n, "v1", Verified{Iat: now.Unix()}), n.rechecks(nil))
	}()
	<-store.reading
	cache.mu.Lock()
	var abandoned *flight
	for _, abandoned = range cache.flights {
	}
	cache.mu.Unlock()
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("the check that gave up = %v", err)
	}
	close(store.release)
	<-abandoned.done
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(server.fetches) != 0 || len(cache.failures) != 0 || len(cache.flights) != 0 {
		t.Errorf("%d fetches, %d failures and %d flights after the read; want none", len(server.fetches), len(cache.failures), len(cache.flights))
	}
}

// waitForUsers waits until want callers share cache's flights.
func waitForUsers(t *testing.T, cache *Cache, want int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		cache.mu.Lock()
		users := 0
		for _, f := range cache.flights {
			users += f.users
		}
		cache.mu.Unlock()
		if users == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d callers share a flight, want %d", users, want)
		}
	}
}

// tokenVerify is a Verify that passes only the token want.
func tokenVerify(n *counter, want string, v Verified) Verify {
	return func(token []byte) (Verified, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.verifies++
		if string(token) != want {
			return Verified{}, errors.New("refused")
		}
		return v, nil
	}
}

// A Cache over a Store another process filled revalidates the token it
// kept rather than downloading it, and verifies it in full on the 304.
func TestStore_RevalidatedAcrossProcesses(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time { return now }
	store := newMemStore()
	s := &server{token: "v1"}
	ctx := context.Background()
	v := Verified{Iat: now.Unix(), Exp: ptr(now.Unix() + 3600)}
	var n counter
	first := New(Options{Clock: oid4vci.ClockFunc(clock), Store: store})
	if err := first.Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if store.len() != 1 {
		t.Fatalf("%d records kept, want the verified token", store.len())
	}

	second := New(Options{Clock: oid4vci.ClockFunc(clock), Store: store})
	if err := second.Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if len(s.fetches) != 2 || s.fetches[1].ETag != `"v1"` {
		t.Fatalf("fetches %v, want the kept token revalidated", s.fetches)
	}
	n.want(t, 2, 0, "after a 304 for a kept token")
	// Kept in memory now, as a fetched token.
	if err := second.Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil || len(s.fetches) != 2 {
		t.Errorf("Check = %v after %d fetches, want the revalidated token used", err, len(s.fetches))
	}

	// A changed list is downloaded, and kept in its place.
	s.token = "v2"
	third := New(Options{Clock: oid4vci.ClockFunc(clock), Store: store})
	if err := third.Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v2", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	r := third.load(t.Context(), key{"u", "m"})
	if r == nil || string(r.Token) != "v2" || r.ETag != `"v2"` {
		t.Errorf("record %+v, want v2's", r)
	}
}

// A kept token is never used without its server: a fetch that fails
// fails the check, as without a Store.
func TestStore_NotTrustedOffline(t *testing.T) {
	store := newMemStore()
	s := &server{token: "v1"}
	ctx := context.Background()
	var n counter
	v := Verified{Iat: time.Now().Unix()}
	if err := New(Options{Store: store}).Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	down := errors.New("offline")
	fail := func(context.Context, Validators) (Fetched, error) { return Fetched{}, down }
	if err := New(Options{Store: store}).Check(ctx, "u", "m", "", fail, tokenVerify(&n, "v1", v), n.rechecks(nil)); !errors.Is(err, down) {
		t.Errorf("Check = %v offline, want the fetch's error", err)
	}
}

// Kept bytes a check refuses on a 304 — damaged on disk, say — are
// removed, and the next check downloads the token.
func TestStore_RefusedRecordRemoved(t *testing.T) {
	store := newMemStore()
	s := &server{token: "v1"}
	ctx := context.Background()
	var n counter
	v := Verified{Iat: time.Now().Unix()}
	if err := New(Options{Store: store}).Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	name := recordName(key{"u", "m"})
	store.records[name] = []byte(`{"uri":"u","media_type":"m","etag":"\"v1\"","token":"ZGFtYWdlZA=="}`) // "damaged"
	c := New(Options{Store: store})
	if err := c.Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err == nil {
		t.Fatal("damaged kept bytes passed")
	}
	if store.len() != 0 {
		t.Fatal("the refused record was kept")
	}
	if err := c.Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if got := s.fetches[len(s.fetches)-1]; got != (Validators{}) {
		t.Errorf("fetch after a refused record revalidated %v, want a download", got)
	}
}

// Only a token whose response gave validators is kept; a record for
// another key, or one that doesn't parse, isn't used; and a failing
// store costs a download, not the check.
func TestStore_WhatIsKept(t *testing.T) {
	ctx := context.Background()
	var n counter
	v := Verified{Iat: time.Now().Unix()}
	plainFetch := func(context.Context, Validators) (Fetched, error) { return Fetched{Token: []byte("v1")}, nil }
	store := newMemStore()
	if err := New(Options{Store: store}).Check(ctx, "u", "m", "", plainFetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if store.len() != 0 {
		t.Errorf("a token without validators was kept")
	}

	s := &server{token: "v1"}
	store.records[recordName(key{"u", "m"})] = []byte(`{"uri":"other","media_type":"m","etag":"\"v1\"","token":"djE="}`)
	if err := New(Options{Store: store}).Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if s.fetches[0] != (Validators{}) {
		t.Errorf("another key's record was revalidated: %v", s.fetches[0])
	}

	store.failing = true
	s.fetches = nil
	if err := New(Options{Store: store}).Check(ctx, "u", "m", "", s.fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Errorf("Check = %v over a failing store", err)
	}
}

// A 304 to an entry in memory that gives new validators updates the
// kept record's.
func TestStore_NewValidatorsKept(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	store := newMemStore()
	c := New(Options{MaxAge: time.Minute, Clock: oid4vci.ClockFunc(func() time.Time { return now }), Store: store})
	ctx := context.Background()
	var n counter
	v := Verified{Iat: now.Unix()}
	etag := `"a"`
	fetch := func(_ context.Context, held Validators) (Fetched, error) {
		if held.ETag != "" {
			etag = `"b"`
			return Fetched{NotModified: true, Validators: Validators{ETag: etag}}, nil
		}
		return Fetched{Token: []byte("v1"), Validators: Validators{ETag: etag}}, nil
	}
	if err := c.Check(ctx, "u", "m", "", fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := c.Check(ctx, "u", "m", "", fetch, tokenVerify(&n, "v1", v), n.rechecks(nil)); err != nil {
		t.Fatal(err)
	}
	if r := c.load(t.Context(), key{"u", "m"}); r == nil || r.ETag != `"b"` || string(r.Token) != "v1" {
		t.Errorf("record %+v, want v1 under the 304's ETag", r)
	}
}
