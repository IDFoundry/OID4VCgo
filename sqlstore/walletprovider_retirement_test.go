package sqlstore_test

import (
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/sqlstore"
	"github.com/idfoundry/oid4vcgo/walletprovider"
)

func TestProviderRetirementAcrossReplicasAndRestart(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		open := e.storage()
		f := newRevocationFleet(t)
		first, second := f.start(t, open()), f.start(t, open())
		register := func(p *walletprovider.Provider, key crypto.PublicKey) (walletprovider.Instance, error) {
			ch, ev := providerEvidence(t, p, walletprovider.PurposeRegistration, key)
			return p.Register(ctx, walletprovider.RegisterRequest{RegistrationKey: key, Challenge: ch, Evidence: ev})
		}
		ordinaryKey, revokedKey := providerTestKey(t), providerTestKey(t)
		ordinary, err := register(first, ordinaryKey)
		if err != nil {
			t.Fatal(err)
		}
		revoked, err := register(second, revokedKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Revoke(ctx, revoked.ID, "device retired"); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(2 * time.Hour)
		if err := second.RetireInstance(ctx, ordinary.ID); err != nil {
			t.Fatal(err)
		}
		// A registration on another pool can complete on either side of retirement.
		// Its key is reserved by the instance before, and by a digest afterwards.
		ch, ev := providerEvidence(t, first, walletprovider.PurposeRegistration, revokedKey)
		registered := make(chan error, 1)
		go func() {
			_, err := first.Register(ctx, walletprovider.RegisterRequest{RegistrationKey: revokedKey, Challenge: ch, Evidence: ev})
			registered <- err
		}()
		if err := second.RetireInstance(ctx, revoked.ID); err != nil {
			t.Fatal(err)
		}
		if err := <-registered; !errors.Is(err, walletprovider.ErrInstanceKeyRegistered) {
			t.Fatalf("registration overlapping revoked retirement: %v", err)
		}
		e.closeAll()
		reopened := open()
		for _, id := range []string{ordinary.ID, revoked.ID} {
			if _, err := reopened.WalletProviderInstances().Get(ctx, id); !errors.Is(err, walletprovider.ErrNotFound) {
				t.Fatalf("read retired instance %s: %v", id, err)
			}
		}
		restarted := f.start(t, reopened)
		if _, err := register(restarted, ordinaryKey); err != nil {
			t.Fatalf("fresh enrollment after ordinary retirement: %v", err)
		}
		if _, err := register(restarted, revokedKey); !errors.Is(err, walletprovider.ErrInstanceKeyRegistered) {
			t.Fatalf("reuse of revoked credential after restart: %v", err)
		}
	})
}

func TestRetirementMigratesExistingRegistrations(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		raw := e.location()()
		db, err := sqlstore.New(raw, e.dialect, sqlstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlstore.MigrateTo(ctx, db, 16); err != nil {
			t.Fatal(err)
		}
		insertOlderInstance(t, e.dialect, raw, "before")
		if err := db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		insertOlderInstance(t, e.dialect, raw, "during-rollout")
		s := db.WalletProviderInstances()
		for _, id := range []string{"before", "during-rollout"} {
			in, err := s.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			in.State, in.KeyStatusesFor = walletprovider.StateRevoked, walletprovider.StateRevoked
			if err := s.Update(ctx, in); err != nil {
				t.Fatal(err)
			}
			if err := s.Retire(ctx, id, in.Revision+1); err != nil {
				t.Fatal(err)
			}
			reuse := testInstance("next-" + id)
			reuse.KeyThumbprint = in.KeyThumbprint
			if err := s.Create(ctx, reuse); !errors.Is(err, walletprovider.ErrExists) {
				t.Fatalf("reuse of migrated key: %v", err)
			}
		}
	})
}

func TestRegistrationRequiresItsStoredKeyAfterRestore(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		db, raw := e.raw()
		s := db.WalletProviderInstances()
		in := testInstance("retired")
		in.State = walletprovider.StateRevoked
		if err := s.Create(ctx, in); err != nil {
			t.Fatal(err)
		}
		if err := s.Retire(ctx, in.ID, 1); err != nil {
			t.Fatal(err)
		}
		// Model an incomplete restore that omitted the registration secret.
		if _, err := raw.ExecContext(ctx, "DELETE FROM oid4vc_walletprovider_registration_secret"); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(ctx, testInstance("new")); !errors.Is(err, sqlstore.ErrRecordFormat) {
			t.Fatalf("registration after an incomplete restore: %v", err)
		}
	})
}
