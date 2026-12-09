package sqlstore_test

import (
	"context"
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

		in, err := registerWithProvider(t, recovery)
		if err != nil {
			t.Fatal(err)
		}
		key := providerTestKey(t)
		ch, ev := providerEvidence(t, recovery, walletprovider.PurposeInstance, key)
		_, err = recovery.WalletAttestation(ctx, walletprovider.WalletAttestationRequest{
			InstanceID: in.ID, ClientID: "wallet", InstanceKey: key, Challenge: ch, Evidence: ev,
		})
		if err != nil {
			t.Fatal(err)
		}
		keys, err := one.WalletProviderInstanceKeys().List(ctx, in.ID, "", 2)
		if err != nil || len(keys) != 1 {
			t.Fatalf("issued keys = %d, %v", len(keys), err)
		}
		live := keys[0].Status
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
