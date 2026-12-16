//go:build conformance_production

package main

import (
	"context"
	"log"
	"sync"
	"time"

	fapisqlstore "go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
)

// parTimingStore observes the production conformance server's real SQL store.
// A refused lookup can no longer return the row, so keep a bounded window of
// committed deadlines. Only times and the lookup outcome reach the log.
type parTimingStore struct {
	*fapisqlstore.TransactionStore
	lookup storage.PushedRequestLookup

	mu     sync.Mutex
	next   int
	recent [128]struct {
		reference string
		expiry    time.Time
	}
}

func (s *parTimingStore) CreatePAR(ctx context.Context, record storage.NewPARRecord) error {
	if err := s.TransactionStore.CreatePAR(ctx, record); err != nil {
		return err
	}
	pending, err := s.lookup.LookupPushedRequest(ctx, storage.LookupPushedRequestTransaction{
		Reference: record.Reference, Now: time.Now(),
	})
	if err != nil {
		log.Print("PAR timing: committed expiry unavailable")
		return nil
	}
	s.mu.Lock()
	s.recent[s.next].reference = record.Reference
	s.recent[s.next].expiry = pending.ExpiresAt
	s.next = (s.next + 1) % len(s.recent)
	s.mu.Unlock()
	return nil
}

func (s *parTimingStore) LookupPushedRequest(ctx context.Context, txn storage.LookupPushedRequestTransaction) (storage.PendingPushedRequest, error) {
	pending, err := s.lookup.LookupPushedRequest(ctx, txn)
	expiry, outcome := pending.ExpiresAt, "found"
	if err != nil {
		expiry, outcome = s.recentExpiry(txn.Reference), "refused-or-unavailable"
	}
	stored := "unavailable"
	if !expiry.IsZero() {
		stored = expiry.UTC().Format(time.RFC3339Nano)
	}
	log.Printf("PAR timing: decision_time=%s stored_expiry=%s lookup=%s", txn.Now.UTC().Format(time.RFC3339Nano), stored, outcome)
	return pending, err
}

func (s *parTimingStore) recentExpiry(reference string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.recent {
		if entry.reference == reference {
			return entry.expiry
		}
	}
	return time.Time{}
}
