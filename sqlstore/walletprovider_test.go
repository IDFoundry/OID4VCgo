package sqlstore_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/walletprovidertest"
)

func TestWalletProviderInstanceStoreContract(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		walletprovidertest.TestInstanceStoreContract(t, func(*testing.T) walletprovider.InstanceStore {
			return e.db().WalletProviderInstances()
		})
	})
}

// The Wallet Provider's and walletflow's stores say they seal their
// records (sealing.Store) when the DB has a Sealer, and only then.
func TestWalletStoresSayTheySeal(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		db, want := e.db(), e.opts.Sealer != nil
		for name, s := range map[string]sealing.Store{
			"Instances": db.WalletProviderInstances(), "InstanceKeys": db.WalletProviderInstanceKeys(), "Challenges": db.WalletProviderChallenges(),
			"Credentials": db.Credentials(), "Authorizations": db.Authorizations(), "Grants": db.Grants(), "Deferred": db.Deferred(),
		} {
			if got := s.SealsRecords(); got != want {
				t.Errorf("%s.SealsRecords() = %t, want %t", name, got, want)
			}
		}
	})
}

func TestWalletProviderInstanceKeyStoreContract(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		walletprovidertest.TestInstanceKeyStoreContract(t, func(*testing.T) walletprovider.InstanceKeyStore {
			return e.db().WalletProviderInstanceKeys()
		})
	})
}

func TestWalletProviderChallengeStoreContract(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		walletprovidertest.TestChallengeStoreContract(t, func(*testing.T) walletprovider.ChallengeStore {
			return e.db().WalletProviderChallenges()
		})
	})
}

func testInstanceKey(thumbprint, instanceID string) walletprovider.InstanceKey {
	return walletprovider.InstanceKey{
		Thumbprint: thumbprint, Key: []byte(`{"kty":"EC"}`), InstanceID: instanceID,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
}

func testInstance(id string) walletprovider.Instance {
	return walletprovider.Instance{
		ID: id, KeyThumbprint: "tp-" + id, Key: []byte(`{"kty":"EC"}`),
		State: walletprovider.StateActive, CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
}

// Across separate handles, as across processes: of concurrent Creates
// of one instance key, one registers it, and concurrent Updates of one
// instance, each retried on ErrConflict, lose none of their changes.
func TestWalletProviderInstancesAcrossHandles(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		open := e.storage()
		const n = 8
		stores := make([]*sqlstore.InstanceStore, n)
		for i := range stores {
			stores[i] = open().WalletProviderInstances()
		}

		errs := make([]error, n)
		var wg sync.WaitGroup
		for i, s := range stores {
			in := testInstance(fmt.Sprintf("id-%d", i))
			in.KeyThumbprint = "one-key"
			wg.Go(func() { errs[i] = s.Create(ctx, in) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, walletprovider.ErrExists):
				t.Errorf("concurrent Create: %v", err)
			}
		}
		if won != 1 {
			t.Fatalf("%d concurrent Creates with one key thumbprint succeeded, want 1", won)
		}

		if err := stores[0].Create(ctx, testInstance("counted")); err != nil {
			t.Fatal(err)
		}
		for i, s := range stores {
			wg.Go(func() {
				for {
					cur, err := s.Get(ctx, "counted")
					if err != nil {
						errs[i] = err
						return
					}
					cur.Counter++
					if err = s.Update(ctx, cur); !errors.Is(err, walletprovider.ErrConflict) {
						errs[i] = err
						return
					}
				}
			})
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("concurrent Update: %v", err)
		}
		got, err := stores[n-1].Get(ctx, "counted")
		if err != nil || got.Counter != n || got.Revision != n+1 {
			t.Errorf("after %d concurrent increments: Counter %d, Revision %d, %v; want %d, %d", n, got.Counter, got.Revision, err, n, n+1)
		}
	})
}

// Across separate handles, as across processes: of concurrent Creates
// of one instance key, for different instances, one records it.
func TestWalletProviderInstanceKeysAcrossHandles(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		open := e.storage()
		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			s := open().WalletProviderInstanceKeys()
			wg.Go(func() { errs[i] = s.Create(ctx, testInstanceKey("one-key", fmt.Sprintf("id-%d", i))) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, walletprovider.ErrExists):
				t.Errorf("concurrent Create: %v", err)
			}
		}
		if won != 1 {
			t.Fatalf("%d concurrent Creates of one instance key succeeded, want 1", won)
		}
	})
}

// An instance key's Key is kept byte for byte, not re-encoded.
func TestWalletProviderInstanceKeyKeepsItsKey(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		s := e.db().WalletProviderInstanceKeys()
		k := testInstanceKey("tp", "a")
		k.Key = []byte("{ \"kty\": \"EC\",\n  \"crv\": \"P-256\" }")
		if err := s.Create(ctx, k); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, "tp")
		if err != nil || !bytes.Equal(got.Key, k.Key) {
			t.Fatalf("Get = %q, %v; want the key as stored, %q", got.Key, err, k.Key)
		}
		listed, err := s.List(ctx, "a", "", 10)
		if err != nil || len(listed) != 1 || !bytes.Equal(listed[0].Key, k.Key) {
			t.Fatalf("List = %+v, %v; want the key as stored, %q", listed, err, k.Key)
		}
	})
}

// A thumbprint, instance ID or List cursor no row can hold is no
// instance key, or refused, rather than a database error.
func TestWalletProviderInstanceKeyUnstorableKeys(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		s := e.db().WalletProviderInstanceKeys()
		bad := "a\x00b"
		if _, err := s.Get(ctx, bad); !errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("Get(unstorable) = %v, want ErrNotFound", err)
		}
		for _, k := range []walletprovider.InstanceKey{testInstanceKey(bad, "a"), testInstanceKey("tp", bad)} {
			if err := s.Create(ctx, k); err == nil || errors.Is(err, walletprovider.ErrExists) {
				t.Errorf("Create(%q, %q) = %v, want it refused", k.Thumbprint, k.InstanceID, err)
			}
		}
		if err := s.Update(ctx, testInstanceKey(bad, "a")); !errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("Update(unstorable thumbprint) = %v, want ErrNotFound", err)
		}
		if err := s.Create(ctx, testInstanceKey("tp", "a")); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(ctx, testInstanceKey("tp", bad)); err == nil || errors.Is(err, walletprovider.ErrConflict) || errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("Update(unstorable instance ID) = %v, want it refused", err)
		}
		if _, err := s.List(ctx, bad, "", 10); err == nil {
			t.Error("List(unstorable instance ID) = nil error")
		}
		if _, err := s.List(ctx, "a", bad, 10); err == nil {
			t.Error("List(unstorable cursor) = nil error")
		}
	})
}

// The instance key is kept byte for byte, not re-encoded, and an Update
// can't change the key thumbprint an instance was registered with.
func TestWalletProviderInstanceKeepsItsKey(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		s := e.db().WalletProviderInstances()
		in := testInstance("a")
		in.Key = []byte("{ \"kty\": \"EC\",\n  \"crv\": \"P-256\" }")
		if err := s.Create(ctx, in); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, "a")
		if err != nil || !bytes.Equal(got.Key, in.Key) {
			t.Fatalf("Get = %q, %v; want the key as stored, %q", got.Key, err, in.Key)
		}

		changed := got
		changed.KeyThumbprint = "another"
		err = s.Update(ctx, changed)
		if err == nil || errors.Is(err, walletprovider.ErrConflict) || errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("Update changing the key thumbprint = %v, want it refused", err)
		}
		if after, err := s.Get(ctx, "a"); err != nil || after.Revision != 1 || after.KeyThumbprint != in.KeyThumbprint {
			t.Errorf("after a refused Update: %+v, %v", after, err)
		}
	})
}

// An Update keeps the CredentialID its Create stored, an empty one
// included: the compare-and-swap matches the row's credential_id, NULL
// for an empty ID, so an Update with the stored ID — or with none, of
// a row with none — is stored, and one setting, changing or dropping
// the ID is refused with the row unchanged.
func TestWalletProviderInstanceUpdateKeepsItsCredentialID(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		s := e.db().WalletProviderInstances()
		withCredential := testInstance("with")
		withCredential.CredentialID = "cred"
		for _, in := range []walletprovider.Instance{testInstance("without"), withCredential} {
			if err := s.Create(ctx, in); err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			name, id, credentialID string
			stored                 bool
		}{
			{"none stays none", "without", "", true},
			{"none can't be set", "without", "cred-new", false},
			{"one stays itself", "with", "cred", true},
			{"one can't change", "with", "other", false},
			{"one can't be dropped", "with", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before, err := s.Get(ctx, tc.id)
				if err != nil {
					t.Fatal(err)
				}
				next := before
				next.Counter++
				next.CredentialID = tc.credentialID
				err = s.Update(ctx, next)
				after, getErr := s.Get(ctx, tc.id)
				if getErr != nil {
					t.Fatal(getErr)
				}
				if tc.stored {
					if err != nil {
						t.Fatalf("Update = %v, want it stored", err)
					}
					if after.Revision != before.Revision+1 || after.Counter != next.Counter || after.CredentialID != before.CredentialID {
						t.Fatalf("after Update: %+v, want revision %d, counter %d, credential ID %q", after, before.Revision+1, next.Counter, before.CredentialID)
					}
					return
				}
				if err == nil || errors.Is(err, walletprovider.ErrNotFound) {
					t.Fatalf("Update changing the credential ID = %v, want it refused", err)
				}
				if after.Revision != before.Revision || after.Counter != before.Counter || after.CredentialID != before.CredentialID {
					t.Fatalf("after a refused Update: %+v, want %+v", after, before)
				}
			})
		}
	})
}

// A store that couldn't answer never reports an instance or challenge
// as unknown, nor one as already stored.
func TestWalletProviderStoreOutageIsNotUnknown(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d := e.db()
		instances, challenges := d.WalletProviderInstances(), d.WalletProviderChallenges()
		instanceKeys := d.WalletProviderInstanceKeys()
		e.closeAll()
		_, err := instances.Get(ctx, "a")
		requireOutage(t, "Instances.Get", err, walletprovider.ErrNotFound)
		in := testInstance("a")
		in.Revision = 1
		requireOutage(t, "Instances.Update", instances.Update(ctx, in), walletprovider.ErrNotFound)
		requireOutage(t, "Instances.Create", instances.Create(ctx, in), walletprovider.ErrExists)
		if _, err := instances.List(ctx, "", 10); err == nil {
			t.Error("Instances.List on a closed database = nil error")
		}
		_, err = instanceKeys.Get(ctx, "tp")
		requireOutage(t, "InstanceKeys.Get", err, walletprovider.ErrNotFound)
		requireOutage(t, "InstanceKeys.Create", instanceKeys.Create(ctx, testInstanceKey("tp", "a")), walletprovider.ErrExists)
		k := testInstanceKey("tp", "a")
		k.Revision = 1
		requireOutage(t, "InstanceKeys.Update", instanceKeys.Update(ctx, k), walletprovider.ErrNotFound)
		if _, err := instanceKeys.List(ctx, "a", "", 10); err == nil {
			t.Error("InstanceKeys.List on a closed database = nil error")
		}
		_, err = challenges.Consume(ctx, "c")
		requireOutage(t, "Challenges.Consume", err, walletprovider.ErrNotFound)
		err = challenges.Create(ctx, walletprovider.ChallengeRecord{Value: "c"})
		requireOutage(t, "Challenges.Create", err, walletprovider.ErrExists)
	})
}

// Sweep deletes the challenges past their ExpiresAt and the instance
// keys past their RetainUntil, and never an instance, or an instance
// key without a RetainUntil until an Update sets one.
func TestSweepWalletProvider(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d := e.db()
		now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
		challenges := d.WalletProviderChallenges()
		for value, expires := range map[string]time.Time{"old": now.Add(-time.Minute), "new": now.Add(time.Minute)} {
			if err := challenges.Create(ctx, walletprovider.ChallengeRecord{Value: value, Purpose: walletprovider.PurposeHolder, CreatedAt: expires.Add(-5 * time.Minute), ExpiresAt: expires}); err != nil {
				t.Fatal(err)
			}
		}
		in := testInstance("a")
		in.CreatedAt = now.Add(-24 * time.Hour)
		if err := d.WalletProviderInstances().Create(ctx, in); err != nil {
			t.Fatal(err)
		}
		keys := d.WalletProviderInstanceKeys()
		for tp, retain := range map[string]time.Time{"expired": now.Add(-time.Second), "live": now.Add(time.Second), "unset": {}} {
			k := testInstanceKey(tp, "a")
			k.CreatedAt, k.RetainUntil = in.CreatedAt, retain
			if err := keys.Create(ctx, k); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := d.Sweep(ctx, now); err != nil || n != 2 {
			t.Errorf("Sweep = %d, %v; want 2 deleted", n, err)
		}
		if _, err := challenges.Consume(ctx, "old"); !errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("an expired challenge survived the sweep: %v", err)
		}
		if _, err := challenges.Consume(ctx, "new"); err != nil {
			t.Errorf("an unexpired challenge was swept: %v", err)
		}
		if _, err := d.WalletProviderInstances().Get(ctx, "a"); err != nil {
			t.Errorf("an instance was swept: %v", err)
		}
		if _, err := keys.Get(ctx, "expired"); !errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("an instance key past its RetainUntil survived the sweep: %v", err)
		}
		for _, tp := range []string{"live", "unset"} {
			if _, err := keys.Get(ctx, tp); err != nil {
				t.Errorf("instance key %q was swept: %v", tp, err)
			}
		}

		// An Update sets the row's RetainUntil too.
		k, err := keys.Get(ctx, "unset")
		if err != nil {
			t.Fatal(err)
		}
		k.RetainUntil = now.Add(-time.Second)
		if err := keys.Update(ctx, k); err != nil {
			t.Fatal(err)
		}
		if n, err := d.Sweep(ctx, now); err != nil || n != 1 {
			t.Errorf("Sweep after an Update = %d, %v; want 1 deleted", n, err)
		}
		if _, err := keys.Get(ctx, "unset"); !errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("an instance key an Update expired survived the sweep: %v", err)
		}
		// Updating a swept key finds it unknown.
		if err := keys.Update(ctx, k); !errors.Is(err, walletprovider.ErrNotFound) {
			t.Errorf("Update of a swept key = %v, want ErrNotFound", err)
		}
	})
}

// A record moved to another key is refused, sealed or not: an unsealed
// one names its own key. An instance key moved to another instance is
// refused by List, which finds it under that instance.
func TestWalletProviderRecordsAreBoundToTheirKey(t *testing.T) {
	for name, opts := range map[string]sqlstore.Options{"Unsealed": {}, "Sealed": {Sealer: testSealer(t)}} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			d, raw := openSQLite(t, filepath.Join(t.TempDir(), "store.db"), opts)
			if err := d.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			if err := d.WalletProviderInstances().Create(ctx, testInstance("a")); err != nil {
				t.Fatal(err)
			}
			if err := d.WalletProviderChallenges().Create(ctx, walletprovider.ChallengeRecord{Value: "a"}); err != nil {
				t.Fatal(err)
			}
			keys := d.WalletProviderInstanceKeys()
			for _, k := range []walletprovider.InstanceKey{testInstanceKey("a", "i"), testInstanceKey("c", "i")} {
				if err := keys.Create(ctx, k); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := raw.ExecContext(ctx, "UPDATE oid4vc_walletprovider_instance_keys SET instance_id = 'j' WHERE id = 'c'"); err != nil {
				t.Fatal(err)
			}
			if _, err := keys.List(ctx, "j", "", 10); !errors.Is(err, sqlstore.ErrRecordFormat) {
				t.Errorf("List of an instance key moved to another instance = %v, want ErrRecordFormat", err)
			}
			for _, table := range []string{"instances", "instance_keys", "challenges"} {
				if _, err := raw.ExecContext(ctx, "UPDATE oid4vc_walletprovider_"+table+" SET id = 'b' WHERE id = 'a'"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := d.WalletProviderInstances().Get(ctx, "b"); !errors.Is(err, sqlstore.ErrRecordFormat) {
				t.Errorf("Get of an instance moved to another ID = %v, want ErrRecordFormat", err)
			}
			if _, err := keys.Get(ctx, "b"); !errors.Is(err, sqlstore.ErrRecordFormat) {
				t.Errorf("Get of an instance key moved to another thumbprint = %v, want ErrRecordFormat", err)
			}
			if _, err := d.WalletProviderChallenges().Consume(ctx, "b"); !errors.Is(err, sqlstore.ErrRecordFormat) {
				t.Errorf("Consume of a challenge moved to another value = %v, want ErrRecordFormat", err)
			}
		})
	}
}

// A database migrated by an earlier release, to version 4, migrates to
// the Wallet Provider tables with its records kept; until then,
// CheckSchema fails and the stores report an error, never an unknown
// instance or challenge.
func TestMigrateAddsWalletProviderTables(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d, err := sqlstore.New(e.location()(), e.dialect, sqlstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlstore.MigrateTo(ctx, d, 4); err != nil {
			t.Fatal(err)
		}
		if err := d.StatusIndices().Reserve(ctx, statusListA, 0); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err == nil || !strings.Contains(err.Error(), "0005_walletprovider.sql") {
			t.Errorf("CheckSchema at version 4 = %v, want migration 0005 missing", err)
		}
		_, err = d.WalletProviderInstances().Get(ctx, "a")
		requireOutage(t, "Instances.Get before migration 0005", err, walletprovider.ErrNotFound)
		_, err = d.WalletProviderChallenges().Consume(ctx, "c")
		requireOutage(t, "Challenges.Consume before migration 0005", err, walletprovider.ErrNotFound)

		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Errorf("CheckSchema after Migrate: %v", err)
		}
		if _, err := d.StatusIndices().Status(ctx, statusListA, 0); err != nil {
			t.Errorf("a record from before the migration: %v", err)
		}
		if err := d.WalletProviderInstances().Create(ctx, testInstance("a")); err != nil {
			t.Errorf("Create after migration: %v", err)
		}
	})
}

// A database migrated by an earlier release, to version 5, migrates to
// the instance key table with its records kept; until then,
// CheckSchema fails and the store reports an error, never an unknown
// instance key.
func TestMigrateAddsWalletProviderInstanceKeys(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		raw := e.location()()
		d, err := sqlstore.New(raw, e.dialect, sqlstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlstore.MigrateTo(ctx, d, 5); err != nil {
			t.Fatal(err)
		}
		insertOlderInstance(t, e.dialect, raw, "a")
		if err := d.CheckSchema(ctx); err == nil || !strings.Contains(err.Error(), "0006_walletprovider_instance_keys.sql") {
			t.Errorf("CheckSchema at version 5 = %v, want migration 0006 missing", err)
		}
		_, err = d.WalletProviderInstanceKeys().Get(ctx, "tp")
		requireOutage(t, "InstanceKeys.Get before migration 0006", err, walletprovider.ErrNotFound)

		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Errorf("CheckSchema after Migrate: %v", err)
		}
		if _, err := d.WalletProviderInstances().Get(ctx, "a"); err != nil {
			t.Errorf("a record from before the migration: %v", err)
		}
		if err := d.WalletProviderInstanceKeys().Create(ctx, testInstanceKey("tp", "a")); err != nil {
			t.Errorf("Create after migration: %v", err)
		}
	})
}

// A database migrated by an earlier release, to version 7, migrates to
// instance key revisions with its records kept: a record from before,
// which has no Revision, reads as at 1, and Update moves it from there.
// Until then, CheckSchema fails.
func TestMigrateAddsWalletProviderInstanceKeyRevisions(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		raw := e.location()()
		d, err := sqlstore.New(raw, e.dialect, sqlstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlstore.MigrateTo(ctx, d, 7); err != nil {
			t.Fatal(err)
		}
		// A record as v0.67.0 wrote it, unsealed: no PreviousStatus, no
		// Revision.
		record := append([]byte{1}, `{"Thumbprint":"tp","Key":"e30=","InstanceID":"a","Status":{"Idx":5,"URI":"https://provider.example/status"},"SecurityLevel":"tee","Binding":"attested","CreatedAt":"2026-11-05T12:00:00Z"}`...)
		insert := "INSERT INTO oid4vc_walletprovider_instance_keys (id, owner, sweep_after, record, instance_id) VALUES ('tp', '', NULL, ?, 'a')"
		if e.dialect == sqlstore.Postgres {
			insert = strings.Replace(insert, "?", "$1", 1)
		}
		if _, err := raw.ExecContext(ctx, insert, record); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err == nil || !strings.Contains(err.Error(), "0008_walletprovider_instance_key_revisions.sql") {
			t.Errorf("CheckSchema at version 7 = %v, want migration 0008 missing", err)
		}

		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Errorf("CheckSchema after Migrate: %v", err)
		}
		keys := d.WalletProviderInstanceKeys()
		k, err := keys.Get(ctx, "tp")
		if err != nil || k.Revision != 1 || k.Status.Idx != 5 || string(k.Key) != "{}" {
			t.Fatalf("a record from before the migration: %+v, %v; want it at Revision 1", k, err)
		}
		k.PreviousStatus, k.Status = k.Status, statuslist.StatusListRef{Idx: 6, URI: "https://provider.example/status/1762300800/0"}
		if err := keys.Update(ctx, k); err != nil {
			t.Fatalf("Update of a record from before the migration: %v", err)
		}
		if got, err := keys.Get(ctx, "tp"); err != nil || got.Revision != 2 || got.Status != k.Status || got.PreviousStatus.Idx != 5 {
			t.Fatalf("after Update: %+v, %v", got, err)
		}
		stale := k // still at Revision 1
		if err := keys.Update(ctx, stale); !errors.Is(err, walletprovider.ErrConflict) {
			t.Fatalf("a stale Update = %v, want ErrConflict", err)
		}
	})
}

// A database migrated by an earlier release, to version 8, migrates to
// the instance keys' sweep index: a row from before, its sweep_after
// NULL, is never swept until an Update sets its RetainUntil, and is
// listed by ListUnretained, for walletprovider's SweepStatusLists to
// give it one. Until then, CheckSchema fails.
func TestMigrateAddsWalletProviderInstanceKeySweep(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d, err := sqlstore.New(e.location()(), e.dialect, sqlstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlstore.MigrateTo(ctx, d, 8); err != nil {
			t.Fatal(err)
		}
		keys := d.WalletProviderInstanceKeys()
		if err := keys.Create(ctx, testInstanceKey("tp", "a")); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err == nil || !strings.Contains(err.Error(), "0009_walletprovider_instance_key_sweep.sql") {
			t.Errorf("CheckSchema at version 8 = %v, want migration 0009 missing", err)
		}

		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Errorf("CheckSchema after Migrate: %v", err)
		}
		far := time.Now().Add(100 * 365 * 24 * time.Hour)
		if n, err := d.Sweep(ctx, far); err != nil || n != 0 {
			t.Fatalf("Sweep of a row from before = %d, %v; want none deleted", n, err)
		}
		unretained, err := keys.ListUnretained(ctx, "", 10)
		if err != nil || len(unretained) != 1 || unretained[0].Thumbprint != "tp" {
			t.Fatalf("ListUnretained = %+v, %v; want the row from before", unretained, err)
		}
		k := unretained[0]
		k.RetainUntil = time.Now().UTC().Truncate(time.Second)
		if err := keys.Update(ctx, k); err != nil {
			t.Fatal(err)
		}
		if unretained, err := keys.ListUnretained(ctx, "", 10); err != nil || len(unretained) != 0 {
			t.Fatalf("ListUnretained after an Update = %+v, %v; want none", unretained, err)
		}
		if n, err := d.Sweep(ctx, far); err != nil || n != 1 {
			t.Fatalf("Sweep after an Update = %d, %v; want 1 deleted", n, err)
		}
	})
}

// insertOlderInstance inserts instance id as a release from before
// migration 0014 did: an unsealed record without a CredentialID, and
// no credential_id column named.
func insertOlderInstance(t *testing.T, dialect sqlstore.Dialect, raw *sql.DB, id string) {
	t.Helper()
	record := append([]byte{1}, fmt.Sprintf(`{"ID":%q,"KeyThumbprint":"tp-%s","Key":"e30=","State":"active","CreatedAt":"2026-11-05T12:00:00Z","LastSeenAt":"2026-11-05T12:00:00Z","Revision":1}`, id, id)...)
	insert := inDialect(dialect, "INSERT INTO oid4vc_walletprovider_instances (id, owner, sweep_after, record, key_thumbprint, revision) VALUES (?, '', NULL, ?, ?, 1)")
	if _, err := raw.ExecContext(context.Background(), insert, id, record, "tp-"+id); err != nil {
		t.Fatal(err)
	}
}

// A database migrated by an earlier release, to version 13, migrates to
// the instances' credential IDs with its records kept: the rows from
// before have none, and conflict with no other, as rows an older
// release inserts beside this one don't; a credential ID registers one
// instance. Until then, CheckSchema fails.
func TestMigrateAddsWalletProviderInstanceCredentialIDs(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		raw := e.location()()
		d, err := sqlstore.New(raw, e.dialect, sqlstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sqlstore.MigrateTo(ctx, d, 13); err != nil {
			t.Fatal(err)
		}
		insertOlderInstance(t, e.dialect, raw, "a")
		if err := d.CheckSchema(ctx); err == nil || !strings.Contains(err.Error(), "0014_walletprovider_instance_credential_ids.sql") {
			t.Errorf("CheckSchema at version 13 = %v, want migration 0014 missing", err)
		}

		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := d.CheckSchema(ctx); err != nil {
			t.Errorf("CheckSchema after Migrate: %v", err)
		}
		insertOlderInstance(t, e.dialect, raw, "b") // an older release, beside this one
		s := d.WalletProviderInstances()
		for _, id := range []string{"a", "b"} {
			if in, err := s.Get(ctx, id); err != nil || in.CredentialID != "" {
				t.Fatalf("a record from before: %+v, %v", in, err)
			}
		}
		in := testInstance("c")
		in.CredentialID = "key-id"
		if err := s.Create(ctx, in); err != nil {
			t.Fatalf("Create after migration: %v", err)
		}
		other := testInstance("d")
		other.CredentialID = "key-id"
		if err := s.Create(ctx, other); !errors.Is(err, walletprovider.ErrExists) {
			t.Fatalf("Create of another instance with the credential ID = %v, want ErrExists", err)
		}
		if err := s.Create(ctx, testInstance("e")); err != nil {
			t.Fatalf("Create without a credential ID: %v", err)
		}
		var stored sql.NullString
		if err := raw.QueryRowContext(ctx, inDialect(e.dialect, "SELECT credential_id FROM oid4vc_walletprovider_instances WHERE id = ?"), "e").Scan(&stored); err != nil || stored.Valid {
			t.Fatalf("credential_id of an instance without one = %v, %v; want NULL", stored, err)
		}
	})
}

// ListUnretained refuses a key whose record has a RetainUntil its row
// doesn't.
func TestWalletProviderListUnretainedChecksTheRecord(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d, raw := e.raw()
		k := testInstanceKey("a", "i")
		k.RetainUntil = time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		if err := d.WalletProviderInstanceKeys().Create(ctx, k); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, "UPDATE oid4vc_walletprovider_instance_keys SET sweep_after = NULL WHERE id = 'a'"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.WalletProviderInstanceKeys().ListUnretained(ctx, "", 10); !errors.Is(err, sqlstore.ErrRecordFormat) {
			t.Errorf("ListUnretained of a key with a RetainUntil = %v, want ErrRecordFormat", err)
		}
	})
}

// An Update of a record at the greatest revision a row holds is a
// conflict, writing nothing: there's no next revision.
func TestWalletProviderUpdateAtTheLastRevision(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d, raw := e.raw()
		s := d.WalletProviderInstances()
		if err := s.Create(ctx, testInstance("a")); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, fmt.Sprintf("UPDATE oid4vc_walletprovider_instances SET revision = %d WHERE id = 'a'", int64(math.MaxInt64))); err != nil {
			t.Fatal(err)
		}
		in, err := s.Get(ctx, "a")
		if err != nil {
			t.Fatal(err)
		}
		in.Revision, in.State = math.MaxInt64, walletprovider.StateRevoked
		if err := s.Update(ctx, in); !errors.Is(err, walletprovider.ErrConflict) {
			t.Errorf("Update at revision MaxInt64 = %v, want ErrConflict", err)
		}
		if got, err := s.Get(ctx, "a"); err != nil || got.State != walletprovider.StateActive {
			t.Errorf("Get after a refused Update = %v, %v; want it unchanged", got.State, err)
		}
	})
}

func TestConcurrentWalletKeyRoles(t *testing.T) {
	forEachSealing(t, func(t *testing.T, e *env) {
		open := e.storage()
		instances, keys := open().WalletProviderInstances(), open().WalletProviderInstanceKeys()
		in := testInstance("registrant")
		ik := testInstanceKey(in.KeyThumbprint, "owner")
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() { <-start; results <- instances.Create(t.Context(), in) }()
		go func() { <-start; results <- keys.Create(t.Context(), ik) }()
		close(start)
		a, b := <-results, <-results
		if a != nil {
			a, b = b, a
		}
		if a != nil || !errors.Is(b, walletprovider.ErrInstanceKeyRegistered) {
			t.Fatalf("competing roles: %v / %v", a, b)
		}
		registered, err := instances.HasRegistrationKey(t.Context(), in.KeyThumbprint)
		if err != nil {
			t.Fatal(err)
		}
		_, err = keys.Get(t.Context(), ik.Thumbprint)
		if registered && !errors.Is(err, walletprovider.ErrNotFound) || !registered && err != nil {
			t.Fatalf("registration %v, instance lookup %v", registered, err)
		}
	})
}
