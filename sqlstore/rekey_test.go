package sqlstore_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	fapistore "go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

func rotateKeys(t *testing.T, primary, previous sqlstore.Sealer) sqlstore.Sealer {
	t.Helper()
	rotation, err := fapistore.RotatingSealer(primary, previous)
	if err != nil {
		t.Fatal(err)
	}
	return rotation
}

func TestRekeyRecords(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		old, active := testSealer(t), testSealer(t)
		open := e.location()
		handle := func(sealer sqlstore.Sealer) *sqlstore.DB {
			t.Helper()
			d, err := sqlstore.New(open(), e.dialect, sqlstore.Options{Sealer: sealer, SealContext: "tenant-one"})
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		before := handle(old)
		if err := before.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		// Every table sealed by DB, including the registration secret created
		// when a Wallet Provider registers an instance.
		must(before.Nonces().Issue(ctx, issuer.NonceIssuance{Nonce: "nonce"}))
		must(before.PreAuthorizedCodes().Issue(ctx, "code", issuer.PreAuthorizedCodeRecord{}))
		must(before.DeferredTransactions().Create(ctx, "transaction", issuer.DeferredTransactionRecord{}))
		must(before.Notifications().Issue(ctx, "", issuer.NotificationRecord{}))
		must(before.CredentialOffers().Store(ctx, issuer.CredentialOfferRecord{Reference: "offer"}))
		must(before.Credentials().Put(ctx, walletflow.StoredCredential{ID: "credential", Credential: "original"}))
		must(before.Authorizations().PutAuthorization(ctx, walletflow.PendingAuthorization{State: "state"}))
		must(before.Grants().PutGrant(ctx, walletflow.RefreshGrant{ID: "grant", RefreshToken: fapi.NewSecret("refresh")}))
		must(before.Deferred().PutDeferred(ctx, walletflow.PendingDeferred{ID: "deferred", AccessToken: fapi.NewSecret("poll")}))
		keys, err := before.Keys()
		must(err)
		holder, err := keys.NewKey(ctx, walletflow.KeyPurposeHolder)
		must(err)
		must(before.WalletProviderInstances().Create(ctx, testInstance("instance")))
		must(before.WalletProviderInstanceKeys().Create(ctx, testInstanceKey("thumbprint", "instance")))
		must(before.WalletProviderChallenges().Create(ctx, walletprovider.ChallengeRecord{Value: "challenge"}))

		oldPrimary := handle(rotateKeys(t, old, active))
		newPrimary := handle(rotateKeys(t, active, old))
		maint := handle(active)
		if _, err := maint.RekeyRecords(ctx, old, nil, 3); !errors.Is(err, sqlstore.ErrRecordFormat) {
			t.Fatalf("stale tenant marker: %v", err)
		}
		must(newPrimary.Migrate(ctx))
		must(newPrimary.Notifications().Issue(ctx, "current", issuer.NotificationRecord{Owner: "new"}))
		_, err = oldPrimary.Notifications().Get(ctx, "current")
		must(err)
		// Active and older writers can both read during deployment.
		must(oldPrimary.Notifications().Issue(ctx, "old-writer", issuer.NotificationRecord{Owner: "old"}))
		_, err = newPrimary.Notifications().Get(ctx, "old-writer")
		must(err)

		pass := func(previous sqlstore.Sealer) (current, rewritten, left int) {
			t.Helper()
			var cursor *sqlstore.RekeyCursor
			for {
				page, err := maint.RekeyRecords(ctx, previous, cursor, 3)
				must(err)
				if page.Current+page.Rekeyed+page.Remaining > 3 {
					t.Fatal("page exceeded its limit")
				}
				current += page.Current
				rewritten += page.Rekeyed
				left += page.Remaining
				if page.Next == nil {
					return current, rewritten, left
				}
				// Persist the returned cursor and reopen as a restarted job would.
				data, err := json.Marshal(page.Next)
				must(err)
				cursor = new(sqlstore.RekeyCursor)
				must(json.Unmarshal(data, cursor))
				maint = handle(active)
			}
		}
		if c, n, left := pass(nil); c != 1 || n != 0 || left != 15 {
			t.Fatalf("inventory=(%d,%d,%d)", c, n, left)
		}
		if c, n, left := pass(old); c != 1 || n != 15 || left != 0 {
			t.Fatalf("rekey=(%d,%d,%d)", c, n, left)
		}
		if c, n, left := pass(nil); c != 16 || n != 0 || left != 0 {
			t.Fatalf("final inventory=(%d,%d,%d)", c, n, left)
		}
		if c, n, left := pass(old); c != 16 || n != 0 || left != 0 {
			t.Fatalf("repeat=(%d,%d,%d)", c, n, left)
		}

		only := handle(active)
		counts, err := only.CheckRecords(ctx)
		must(err)
		if len(counts) != 14 {
			t.Fatalf("expected all sealed tables, got %v", counts)
		}
		for table, remaining := range counts {
			if remaining != 0 {
				t.Errorf("%s: %d remaining", table, remaining)
			}
		}
		after, err := only.Keys()
		must(err)
		recovered, err := after.Key(ctx, holder.ID())
		must(err)
		if !holder.Public().(*ecdsa.PublicKey).Equal(recovered.Public()) {
			t.Error("holder key changed")
		}
		credential, err := only.Credentials().Get(ctx, "credential")
		must(err)
		grant, err := only.Grants().GetGrant(ctx, "grant")
		must(err)
		if credential.Credential != "original" || grant.RefreshToken.Reveal() != "refresh" {
			t.Error("credential or refresh grant changed")
		}
	})
}

func TestRekeyPageRollsBackAndPreservesBinding(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		old, active := testSealer(t), testSealer(t)
		e.opts.Sealer = old
		before, raw := e.raw()
		for _, id := range []string{"a", "b"} {
			if err := before.Notifications().Issue(ctx, id, issuer.NotificationRecord{Owner: id}); err != nil {
				t.Fatal(err)
			}
		}
		key := &requestSealer{Sealer: active, ctx: ctx}
		opens := 0
		key.interrupt = func(op string, _ []byte) error {
			if op == "seal" {
				opens++
				if opens == 2 {
					return context.DeadlineExceeded
				}
			}
			return nil
		}
		maint, err := sqlstore.New(raw, e.dialect, sqlstore.Options{Sealer: key})
		if err != nil {
			t.Fatal(err)
		}
		p, err := maint.RekeyRecords(ctx, old, nil, 10)
		requireInterruptedKeyOperation(t, err, context.DeadlineExceeded)
		if p != (sqlstore.RekeyPage{}) {
			t.Fatalf("uncommitted progress: %+v", p)
		}
		key.interrupt = nil
		p, err = maint.RekeyRecords(ctx, nil, nil, 10)
		if err != nil || p.Remaining != 2 || p.Current != 0 {
			t.Fatalf("inventory after interruption: %+v %v", p, err)
		}
		p, err = maint.RekeyRecords(ctx, old, nil, 10)
		if err != nil || p.Rekeyed != 2 || p.Remaining != 0 {
			t.Fatalf("contextless retry: %+v %v", p, err)
		}
		// Introducing a context is an independent, verified tenant migration.
		tenant, err := sqlstore.New(raw, e.dialect, sqlstore.Options{Sealer: active, SealContext: "tenant", ReadWithoutSealContext: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := tenant.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := tenant.RekeyRecords(ctx, old, nil, 10); !errors.Is(err, sqlstore.ErrRecordFormat) {
			t.Fatalf("rebound contextless row: %v", err)
		}
		for _, limit := range []int{0, 101} {
			if _, err := maint.RekeyRecords(ctx, nil, nil, limit); err == nil {
				t.Errorf("accepted limit %d", limit)
			}
		}
		if _, err := maint.RekeyRecords(ctx, nil, &sqlstore.RekeyCursor{Table: "unknown"}, 2); err == nil {
			t.Error("accepted unknown cursor table")
		}
	})
}

// An ordinary writer can win between the PostgreSQL read and its conditional
// update. SQLite serializes the same writer after the rotation transaction.
func TestRekeyConcurrentCredentialUpdate(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		old, active := testSealer(t), testSealer(t)
		e.opts.Sealer = old
		writer, raw := e.raw()
		if err := writer.Credentials().Put(ctx, walletflow.StoredCredential{ID: "kept", Credential: "first"}); err != nil {
			t.Fatal(err)
		}
		started, written := make(chan struct{}), make(chan error, 1)
		backend := &requestSealer{Sealer: active, ctx: ctx}
		backend.interrupt = func(op string, _ []byte) error {
			if op == "seal" {
				close(started)
				if e.dialect == sqlstore.Postgres {
					return <-written
				}
			}
			return nil
		}
		maint, err := sqlstore.New(raw, e.dialect, sqlstore.Options{Sealer: backend})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			select {
			case <-started:
				written <- writer.Credentials().Put(ctx, walletflow.StoredCredential{ID: "kept", Credential: "updated"})
			case <-ctx.Done():
			}
		}()
		page, err := maint.RekeyRecords(ctx, old, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		if e.dialect == sqlstore.SQLite {
			if err := <-written; err != nil {
				t.Fatal(err)
			}
		} else if page.Remaining != 1 || page.Rekeyed != 0 {
			t.Fatalf("concurrent CAS: %+v", page)
		}
		backend.interrupt = nil
		page, err = maint.RekeyRecords(ctx, nil, nil, 10)
		if err != nil || page.Remaining != 1 {
			t.Fatalf("post-writer inventory: %+v %v", page, err)
		}
		page, err = maint.RekeyRecords(ctx, old, nil, 10)
		if err != nil || page.Rekeyed != 1 {
			t.Fatalf("post-writer rekey: %+v %v", page, err)
		}
		got, err := maint.Credentials().Get(ctx, "kept")
		if err != nil || got.Credential != "updated" {
			t.Fatalf("concurrent credential update: %q %v", got.Credential, err)
		}
	})
}
