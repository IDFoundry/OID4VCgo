package walletflow

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
)

// blockingDeferredStore pauses the first ListDeferred, once it has read
// the store, until proceed is closed.
type blockingDeferredStore struct {
	*MemoryDeferredStore
	listed, proceed chan struct{}
	once            sync.Once
}

func (s *blockingDeferredStore) ListDeferred(ctx context.Context) ([]PendingDeferred, error) {
	out, err := s.MemoryDeferredStore.ListDeferred(ctx)
	s.once.Do(func() {
		close(s.listed)
		<-s.proceed
	})
	return out, err
}

// A Deferred settled while Wallet.Deferred was listing the store isn't
// handed out again as a pending one: abandoning that would delete the
// holder key the stored credential is bound to.
func TestDeferred_SkipsOneSettledWhileListing(t *testing.T) {
	ctx := context.Background()
	keys := NewMemoryKeyStore()
	holder, err := keys.NewKey(ctx, KeyPurposeHolder)
	if err != nil {
		t.Fatal(err)
	}
	mem := NewMemoryDeferredStore()
	creds := NewMemoryCredentialStore()
	w := &Wallet{deps: Dependencies{Deferred: mem, Keys: keys, Credentials: creds, Clock: oid4vci.ClockFunc(time.Now)},
		deferred: map[string]*Deferred{}, liveKeys: map[string]int{}}
	if err := mem.PutDeferred(ctx, PendingDeferred{ID: "d1", HolderKeyIDs: []string{holder.ID()}}); err != nil {
		t.Fatal(err)
	}
	list, err := w.Deferred(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("Deferred = %v, %v", list, err)
	}
	d1 := list[0]

	blocking := &blockingDeferredStore{MemoryDeferredStore: mem, listed: make(chan struct{}), proceed: make(chan struct{})}
	w.deps.Deferred = blocking
	got := make(chan []*Deferred)
	go func() {
		l, _ := w.Deferred(ctx)
		got <- l
	}()
	<-blocking.listed
	// Meanwhile d1's Poll succeeds: the credential is stored, d1 settled.
	if err := creds.Put(ctx, StoredCredential{ID: "c1", HolderKeyID: holder.ID()}); err != nil {
		t.Fatal(err)
	}
	d1.mu.Lock()
	_ = d1.settle(ctx, false)
	d1.mu.Unlock()
	close(blocking.proceed)
	for _, d := range <-got {
		t.Errorf("Deferred returned %q (done %v), settled while listing", d.ID(), d.Done())
		_ = d.Abandon(ctx)
	}
	if _, err := keys.Key(ctx, holder.ID()); err != nil {
		t.Errorf("the stored credential's holder key: %v", err)
	}
}

// Abandoning a Deferred never deletes a holder key a stored credential's
// copy is bound to; its other holder keys go.
func TestDeferredAbandon_KeepsHolderKeysInUse(t *testing.T) {
	ctx := context.Background()
	keys := NewMemoryKeyStore()
	used, err := keys.NewKey(ctx, KeyPurposeHolder)
	if err != nil {
		t.Fatal(err)
	}
	unused, err := keys.NewKey(ctx, KeyPurposeHolder)
	if err != nil {
		t.Fatal(err)
	}
	ds := NewMemoryDeferredStore()
	creds := NewMemoryCredentialStore()
	w := &Wallet{deps: Dependencies{Deferred: ds, Keys: keys, Credentials: creds, Grants: NewMemoryGrantStore(), Clock: oid4vci.ClockFunc(time.Now)},
		deferred: map[string]*Deferred{}, liveKeys: map[string]int{}}
	if err := creds.Put(ctx, StoredCredential{ID: "c1", Copies: []CredentialCopy{{Credential: "x", HolderKeyID: used.ID()}}}); err != nil {
		t.Fatal(err)
	}
	if err := ds.PutDeferred(ctx, PendingDeferred{ID: "d1", HolderKeyIDs: []string{used.ID(), unused.ID()}}); err != nil {
		t.Fatal(err)
	}
	list, err := w.Deferred(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("Deferred = %v, %v", list, err)
	}
	if err := list[0].Abandon(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Key(ctx, used.ID()); err != nil {
		t.Errorf("the stored credential's holder key: %v", err)
	}
	if _, err := keys.Key(ctx, unused.ID()); err == nil {
		t.Error("the unused holder key was kept")
	}
}

func TestDeferredReservations(t *testing.T) {
	ctx := t.Context()
	store := NewMemoryDeferredStore()
	w := &Wallet{cfg: Config{MaxPendingDeferred: 1}, deps: Dependencies{Deferred: store}, deferredRequests: make(map[*Issuance]string)}
	first, second := &Issuance{}, &Issuance{}
	if err := w.checkPendingDeferred(ctx, "issuer-a", first); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- w.checkPendingDeferred(ctx, "issuer-b", second) }()
	if err := <-result; !errors.Is(err, ErrTooManyDeferred) {
		t.Fatalf("overlapping request = %v", err)
	}
	w.releaseDeferredRequest(first)
	if err := w.checkPendingDeferred(ctx, "issuer-b", second); err != nil {
		t.Fatal(err)
	}
	w.releaseDeferredRequest(second)
}

type unavailableDeferredDelete struct {
	*MemoryDeferredStore
	failure error
}

func (s *unavailableDeferredDelete) DeleteDeferred(ctx context.Context, id string) error {
	if s.failure != nil {
		return s.failure
	}
	return s.MemoryDeferredStore.DeleteDeferred(ctx, id)
}

func TestDeferredCapacityAfterDeleteRetry(t *testing.T) {
	ctx := t.Context()
	store := &unavailableDeferredDelete{MemoryDeferredStore: NewMemoryDeferredStore(), failure: errors.New("store unavailable")}
	keys := NewMemoryKeyStore()
	key, err := keys.NewKey(ctx, KeyPurposeHolder)
	if err != nil {
		t.Fatal(err)
	}
	w := &Wallet{cfg: Config{MaxPendingDeferredPerIssuer: 1}, deps: Dependencies{Deferred: store, Keys: keys, Credentials: NewMemoryCredentialStore(), Grants: NewMemoryGrantStore()}, deferred: map[string]*Deferred{}}
	record := PendingDeferred{ID: "previous-session", CredentialIssuer: "issuer", HolderKeyIDs: []string{key.ID()}, AccessTokenExpiresAt: time.Unix(10, 0)}
	if err := store.PutDeferred(ctx, record); err != nil {
		t.Fatal(err)
	}
	other := PendingDeferred{ID: "other-session", CredentialIssuer: "other", HolderKeyIDs: []string{key.ID()}}
	if err := store.PutDeferred(ctx, other); err != nil {
		t.Fatal(err)
	}
	rows, err := w.Deferred(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("resume: %v %v", rows, err)
	}
	find := func(rows []*Deferred) *Deferred {
		for _, d := range rows {
			if d.ID() == record.ID {
				return d
			}
		}
		t.Fatal("retained record missing")
		return nil
	}
	d := find(rows)
	if err := d.Abandon(ctx); !errors.Is(err, store.failure) {
		t.Fatalf("delete failure: %v", err)
	}
	if err := w.checkPendingDeferred(ctx, "issuer", nil); !errors.Is(err, ErrTooManyDeferred) {
		t.Fatalf("retained quota: %v", err)
	}
	rows, err = w.Deferred(ctx)
	if err != nil || find(rows) != d {
		t.Fatalf("retry handle: %v", err)
	}
	if _, err := keys.Key(ctx, key.ID()); err != nil {
		t.Fatal(err)
	}
	store.failure = nil
	if err := d.Abandon(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.checkPendingDeferred(ctx, "issuer", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Key(ctx, key.ID()); err != nil {
		t.Fatal("key still held by another deferred credential:", err)
	}
}

type publishingDeferredStore struct {
	*MemoryDeferredStore
	saved, finish chan struct{}
}

func (s *publishingDeferredStore) PutDeferred(ctx context.Context, p PendingDeferred) error {
	if err := s.MemoryDeferredStore.PutDeferred(ctx, p); err != nil {
		return err
	}
	close(s.saved)
	<-s.finish
	return nil
}

func TestConcurrentDeferredListingReturnsIssuedHandle(t *testing.T) {
	ctx := t.Context()
	store := &publishingDeferredStore{NewMemoryDeferredStore(), make(chan struct{}), make(chan struct{})}
	w := &Wallet{deps: Dependencies{Deferred: store}, deferred: map[string]*Deferred{}}
	session := &Issuance{w: w}
	done := make(chan *Deferred, 1)
	go func() {
		d, err := session.keepDeferred(ctx, PendingDeferred{ID: "saved", CredentialIssuer: "issuer"}, oid4vci.Metadata{}, nil, nil, nil)
		if err != nil {
			t.Error(err)
		}
		done <- d
	}()
	<-store.saved
	rows, err := w.Deferred(ctx)
	close(store.finish)
	d := <-done
	if err != nil || len(rows) != 1 || rows[0] != d {
		t.Fatal("listing and issuance did not share the pending handle", err)
	}
}
