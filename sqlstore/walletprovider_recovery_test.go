package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// Pause the sweep after it finds a retired list and before it deletes
// that list. The recovery worker can then commit through its own pool.
type pausedListDeletion struct {
	*sqlstore.StatusIndexStore
	deleting chan string
	resume   chan struct{}
}

func (s pausedListDeletion) Delete(ctx context.Context, uri string) error {
	select {
	case s.deleting <- uri:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-s.resume:
		return s.StatusIndexStore.Delete(ctx, uri)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestProviderRecoveryDuringStatusListSweep(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		open := e.storage()
		one, two := open(), open()
		slow := newRevocationFleet(t)
		fast := *slow
		fast.now = slow.now.Add(2 * time.Second)
		recovery := slow.start(t, one)
		deletion := pausedListDeletion{two.StatusIndices(), make(chan string), make(chan struct{})}
		deps := fast.stores(two)
		deps.StatusIndices = deletion
		sweeper, err := walletprovider.NewContext(ctx, fast.cfg, deps)
		if err != nil {
			t.Fatal(err)
		}

		in, refs := registerProviderKeys(t, ctx, recovery, one, 1)
		live := refs[0]
		slow.checkPublishedStatus(t, recovery, live, statuslist.StatusValid)
		// Restart point after the instance state is durable and before the
		// worker has finished updating the key's status.
		store := one.WalletProviderInstances()
		in, err = store.Get(ctx, in.ID)
		if err != nil {
			t.Fatal(err)
		}
		in.State = walletprovider.StateRevoked
		if err := store.Update(ctx, in); err != nil {
			t.Fatal(err)
		}

		period := int64(fast.cfg.StatusListPeriod / time.Second)
		retired := fmt.Sprintf("%s/%d/0", fast.cfg.StatusListBaseURI, (fast.now.Unix()/period-4)*period)
		if err := two.StatusIndices().Reserve(ctx, retired, 0); err != nil {
			t.Fatal(err)
		}

		var swept int
		var sweepErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			swept, sweepErr = sweeper.SweepStatusLists(ctx)
		}()
		defer func() { cancel(); <-done }()
		select {
		case uri := <-deletion.deleting:
			if uri != retired {
				t.Fatalf("sweeping %q, want %q", uri, retired)
			}
		case <-done:
			t.Fatalf("sweep ended before deleting the retired list: %d, %v", swept, sweepErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if n, err := recovery.FinishTransitions(ctx); err != nil || n != 1 {
			t.Fatalf("recovered %d transitions: %v", n, err)
		}
		close(deletion.resume)
		<-done
		if sweepErr != nil || swept != 1 {
			t.Fatalf("swept %d lists: %v", swept, sweepErr)
		}
		if n, err := one.StatusIndices().Reserved(ctx, retired); err != nil || n != 0 {
			t.Fatalf("retired list reservations = %d, %v", n, err)
		}
		slow.checkPublishedStatus(t, recovery, live, statuslist.StatusInvalid)
		fast.checkPublishedStatus(t, sweeper, live, statuslist.StatusInvalid)
	})
}

// registerProviderKeys issues an attestation for each key and returns their
// live status references in the order the provider visits them in Revoke.
func registerProviderKeys(t *testing.T, ctx context.Context, p *walletprovider.Provider, db *sqlstore.DB, count int) (walletprovider.Instance, []statuslist.StatusListRef) {
	t.Helper()
	in, err := registerWithProvider(t, p)
	if err != nil {
		t.Fatal(err)
	}
	for range count {
		key := providerTestKey(t)
		ch, ev := providerEvidence(t, p, walletprovider.PurposeInstance, key)
		_, err := p.WalletAttestation(ctx, walletprovider.WalletAttestationRequest{
			InstanceID: in.ID, ClientID: "wallet", InstanceKey: key, Challenge: ch, Evidence: ev,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	keys, err := db.WalletProviderInstanceKeys().List(ctx, in.ID, "", count+1)
	if err != nil || len(keys) != count {
		t.Fatalf("issued keys = %d, %v, want %d", len(keys), err, count)
	}
	var refs []statuslist.StatusListRef
	for _, k := range keys {
		refs = append(refs, k.Status)
	}
	return in, refs
}

func checkStoredStatus(t *testing.T, db *sqlstore.DB, ref statuslist.StatusListRef, want statuslist.StatusType) {
	t.Helper()
	got, err := db.StatusIndices().Status(t.Context(), ref.URI, ref.Idx)
	if err != nil || got != want {
		t.Fatalf("stored status at %v = %v, %v, want %v", ref, got, err, want)
	}
}

func (f *revocationFleet) checkRecoveredRevocation(t *testing.T, db *sqlstore.DB, p *walletprovider.Provider, id string, refs []statuslist.StatusListRef) {
	t.Helper()
	in, err := db.WalletProviderInstances().Get(t.Context(), id)
	if err != nil || in.State != walletprovider.StateRevoked || in.KeyStatusesFor != walletprovider.StateRevoked {
		t.Fatalf("recovered state = %q, key statuses for %q, %v", in.State, in.KeyStatusesFor, err)
	}
	for _, ref := range refs {
		checkStoredStatus(t, db, ref, statuslist.StatusInvalid)
		f.checkPublishedStatus(t, p, ref, statuslist.StatusInvalid)
	}
}

// pendingStatusCommit leaves the specified key's update in a real transaction
// and ends the caller's context. The test resolves the database outcome after
// Revoke returns. All earlier keys are updated through the regular store.
type pendingStatusCommit struct {
	*sqlstore.StatusIndexStore
	pool   *sql.DB
	ref    statuslist.StatusListRef
	cancel context.CancelFunc
	tx     *sql.Tx
}

func (s *pendingStatusCommit) SetStatus(ctx context.Context, uri string, idx uint64, status statuslist.StatusType) error {
	if uri != s.ref.URI || idx != s.ref.Idx {
		return s.StatusIndexStore.SetStatus(ctx, uri, idx, status)
	}
	tx, err := s.pool.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return err
	}
	var updated uint64
	if err := tx.QueryRowContext(ctx, "UPDATE oid4vc_status_indices SET status = $1 WHERE uri = $2 AND idx = $3 RETURNING idx", int(status), uri, idx).Scan(&updated); err != nil {
		_ = tx.Rollback()
		return err
	}
	s.tx = tx
	s.cancel()
	return ctx.Err()
}

func TestProviderRecoversCanceledRevocation(t *testing.T) {
	for _, outcome := range []string{"commit", "rollback"} {
		t.Run(outcome, func(t *testing.T) {
			forEachDialect(t, func(t *testing.T, e *env) {
				open, pool := e.storageWithPool()
				writer, reader := open(), open()
				f := newRevocationFleet(t)
				in, refs := registerProviderKeys(t, t.Context(), f.start(t, writer), writer, 2)

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				pending := &pendingStatusCommit{StatusIndexStore: writer.StatusIndices(), pool: pool(), ref: refs[1], cancel: cancel}
				defer func() {
					if pending.tx != nil {
						_ = pending.tx.Rollback()
					}
				}()
				deps := f.stores(writer)
				deps.StatusIndices = pending
				p, err := walletprovider.NewContext(ctx, f.cfg, deps)
				if err != nil {
					t.Fatal(err)
				}
				if err := p.Revoke(ctx, in.ID, "retired"); !errors.Is(err, context.Canceled) || pending.tx == nil {
					t.Fatalf("expected cancellation during the second status write, got %v", err)
				}
				stored, err := reader.WalletProviderInstances().Get(t.Context(), in.ID)
				if err != nil || stored.State != walletprovider.StateRevoked || stored.KeyStatusesFor == walletprovider.StateRevoked {
					t.Fatalf("interrupted state = %q, key statuses for %q, %v", stored.State, stored.KeyStatusesFor, err)
				}
				checkStoredStatus(t, reader, refs[0], statuslist.StatusInvalid)
				checkStoredStatus(t, reader, refs[1], statuslist.StatusValid)
				want := statuslist.StatusValid
				if outcome == "commit" {
					err = pending.tx.Commit()
					want = statuslist.StatusInvalid
				} else {
					err = pending.tx.Rollback()
				}
				if err != nil {
					t.Fatal(err)
				}
				checkStoredStatus(t, reader, refs[1], want)

				e.closeAll()
				one, two := open(), open()
				peer := *f
				peer.now = f.now.Add(2 * time.Second)
				first, second := f.start(t, one), peer.start(t, two)
				if n, err := second.FinishTransitions(t.Context()); err != nil || n != 1 {
					t.Fatalf("recovered transitions = %d, %v, want one", n, err)
				}
				f.checkRecoveredRevocation(t, one, first, in.ID, refs)
				peer.checkRecoveredRevocation(t, two, second, in.ID, refs)
				if n, err := first.FinishTransitions(t.Context()); err != nil || n != 0 {
					t.Fatalf("repeated recovery = %d, %v, want zero", n, err)
				}
			})
		})
	}
}
