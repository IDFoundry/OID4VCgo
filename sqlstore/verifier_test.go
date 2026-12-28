package sqlstore_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/verifier/verifiertest"
)

func TestTransactionStoreContract(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		t.Run("Unsealed", func(t *testing.T) {
			verifiertest.TestTransactionStoreContract(t, func() verifier.TransactionStore {
				return e.db().Transactions(verifier.TransactionCodec{})
			})
		})
		t.Run("Sealed", func(t *testing.T) {
			codec := verifier.TransactionCodec{Sealer: testSealer(t)}
			verifiertest.TestTransactionStoreContract(t, func() verifier.TransactionStore {
				return e.db().Transactions(codec)
			})
		})
	})
}

func TestTransactionStoreDeclaresProductionCapabilities(t *testing.T) {
	c := newSQLiteDB(t, sqlstore.Options{}).Transactions(verifier.TransactionCodec{}).Capabilities()
	if !c.Durable || !c.AtomicUpdate {
		t.Errorf("Capabilities() = %+v, want Durable and AtomicUpdate", c)
	}
}

// The store reports the codec it keeps transactions with: the one
// given, with the DB's Sealer where that had none, so that a production
// verifier.Transactions checks the codec seals rather than take the
// store's word.
func TestTransactionStoreReportsItsCodec(t *testing.T) {
	ctx := t.Context()
	var reporter interface {
		TransactionCodec() verifier.TransactionCodec
	} = newSQLiteDB(t, sqlstore.Options{}).Transactions(verifier.TransactionCodec{})
	if c := reporter.TransactionCodec(); c.Sealer != nil {
		t.Errorf("a DB and codec without a Sealer: TransactionCodec().Sealer = %T, want none", c.Sealer)
	}
	dbSealer := &requestSealer{Sealer: testSealer(t), ctx: ctx}
	store := newSQLiteDB(t, sqlstore.Options{Sealer: dbSealer}).Transactions(verifier.TransactionCodec{})
	if c := store.TransactionCodec(); c.Sealer != dbSealer {
		t.Errorf("a codec without a Sealer: TransactionCodec().Sealer = %T, want the DB's", c.Sealer)
	}
	given := &requestSealer{Sealer: testSealer(t), ctx: ctx}
	store = newSQLiteDB(t, sqlstore.Options{Sealer: dbSealer}).Transactions(verifier.TransactionCodec{Sealer: given})
	if c := store.TransactionCodec(); c.Sealer != given || !store.SealsTransactions() {
		t.Errorf("a codec with its own Sealer: TransactionCodec().Sealer = %T, SealsTransactions() = %t, want the codec's and true", c.Sealer, store.SealsTransactions())
	}
}

// A codec without a Sealer takes the DB's, and the store says whether
// it seals.
func TestTransactionStoreSealsWithTheDBsSealer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if newSQLiteDB(t, sqlstore.Options{}).Transactions(verifier.TransactionCodec{}).SealsTransactions() {
		t.Error("a DB and codec without a Sealer: SealsTransactions() = true")
	}
	sealer := &requestSealer{Sealer: testSealer(t), ctx: ctx}
	path := filepath.Join(t.TempDir(), "store.db")
	d, _ := openSQLite(t, path, sqlstore.Options{Sealer: sealer})
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	store := d.Transactions(verifier.TransactionCodec{})
	if !store.SealsTransactions() {
		t.Error("a DB with a Sealer: SealsTransactions() = false")
	}
	tx := verifier.Transaction{
		ID: "tx-1", KeyID: "kid-1", Owner: "o",
		ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending,
	}
	setResponseKey(t, &tx)
	if err := store.Create(ctx, tx); err != nil {
		t.Fatal(err)
	}
	// Sealed with the DB's Sealer: a codec naming it reads the record.
	if _, err := d.Transactions(verifier.TransactionCodec{Sealer: sealer}).Get(ctx, "tx-1"); err != nil {
		t.Errorf("Get with the DB's Sealer: %v", err)
	}
	if sealer.seals == 0 || sealer.opens == 0 {
		t.Fatalf("remote sealer calls: seal=%d open=%d", sealer.seals, sealer.opens)
	}
	sealer.interrupt = func(string, []byte) error { return context.DeadlineExceeded }
	_, err := store.Get(ctx, tx.ID)
	requireInterruptedKeyOperation(t, err, context.DeadlineExceeded)
	sealer.interrupt = nil
	if _, err := store.Get(ctx, tx.ID); err != nil {
		t.Fatalf("retry Get: %v", err)
	}
	unsealed, _ := openSQLite(t, path, sqlstore.Options{})
	if _, err := unsealed.Transactions(verifier.TransactionCodec{}).Get(ctx, "tx-1"); !errors.Is(err, sqlstore.ErrRecordFormat) {
		t.Errorf("Get without a Sealer = %v, want ErrRecordFormat: the record is sealed", err)
	}
}

// A transaction sealed under one key isn't read with another, or
// without one.
func TestTransactionStoreRefusesAnotherSealer(t *testing.T) {
	ctx := context.Background()
	d := newSQLiteDB(t, sqlstore.Options{})
	tx := verifier.Transaction{
		ID: "tx-1", KeyID: "kid-1", Owner: "o",
		ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending,
	}
	setResponseKey(t, &tx)
	if err := d.Transactions(verifier.TransactionCodec{Sealer: testSealer(t)}).Create(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for name, codec := range map[string]verifier.TransactionCodec{"another key": {Sealer: testSealer(t)}, "no sealer": {}} {
		_, err := d.Transactions(codec).Get(ctx, "tx-1")
		if !errors.Is(err, sqlstore.ErrRecordFormat) || errors.Is(err, verifier.ErrTransactionUnknown) {
			t.Errorf("Get with %s = %v, want ErrRecordFormat", name, err)
		}
	}
}

// An update that leaves the transaction as it was writes nothing: the
// sealed record, sealed afresh by every write, stays byte for byte.
func TestTransactionUpdateSkipsUnchanged(t *testing.T) {
	ctx := context.Background()
	d, db := openSQLite(t, filepath.Join(t.TempDir(), "store.db"), sqlstore.Options{Sealer: testSealer(t)})
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	store := d.Transactions(verifier.TransactionCodec{})
	tx := verifier.Transaction{
		ID: "tx-1", KeyID: "kid-1", Owner: "o", BrowserBindingHash: []byte{1, 2},
		ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending,
	}
	setResponseKey(t, &tx)
	if err := store.Create(ctx, tx); err != nil {
		t.Fatal(err)
	}
	record := func() string {
		t.Helper()
		var data []byte
		if err := db.QueryRowContext(ctx, "SELECT record FROM oid4vc_verifier_transactions WHERE id = ?", "tx-1").Scan(&data); err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := record()
	if err := store.Update(ctx, "tx-1", func(*verifier.Transaction) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if record() != before {
		t.Error("an update changing nothing rewrote the record")
	}
	if err := store.Update(ctx, "tx-1", func(tx *verifier.Transaction) error {
		tx.BrowserBindingHash[0] = 9 // in place: the comparison mustn't share it
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if record() == before {
		t.Error("an update changing the record in place didn't write it")
	}
	got, err := store.Get(ctx, "tx-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.BrowserBindingHash[0] != 9 {
		t.Errorf("BrowserBindingHash = %v, want the update's", got.BrowserBindingHash)
	}
}

// A transaction moved to another ID is refused, unsealed too: its
// record names its own ID.
func TestTransactionIsBoundToItsID(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		d, raw := e.raw()
		store := d.Transactions(verifier.TransactionCodec{})
		if err := store.Create(ctx, verifier.Transaction{ID: "a", ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending}); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, "UPDATE oid4vc_verifier_transactions SET id = 'b' WHERE id = 'a'"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Get(ctx, "b"); !errors.Is(err, sqlstore.ErrRecordFormat) {
			t.Errorf("Get of a transaction moved to another ID = %v, want ErrRecordFormat", err)
		}
	})
}

// An Update can't change a transaction's ID: it fails, writing nothing.
func TestTransactionUpdateKeepsTheID(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		store := e.db().Transactions(verifier.TransactionCodec{})
		if err := store.Create(ctx, verifier.Transaction{ID: "a", ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending}); err != nil {
			t.Fatal(err)
		}
		if err := store.Update(ctx, "a", func(tx *verifier.Transaction) error {
			tx.ID, tx.Status = "b", verifier.TransactionDone
			return nil
		}); err == nil {
			t.Error("Update changing the ID = nil error, want it refused")
		}
		got, err := store.Get(ctx, "a")
		if err != nil || got.ID != "a" || got.Status != verifier.TransactionPending {
			t.Errorf("Get after a refused Update = %+v, %v; want it unchanged", got, err)
		}
	})
}

// Transactions without a KeyID or ResponseCodeHash, several of them,
// are found by neither: an empty one is none.
func TestTransactionLookupsIgnoreEmptyKeys(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		store := e.db().Transactions(verifier.TransactionCodec{})
		for _, id := range []string{"a", "b"} {
			if err := store.Create(ctx, verifier.Transaction{ID: id, ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending}); err != nil {
				t.Fatalf("Create %s: %v", id, err)
			}
		}
		if id, err := store.IDByKeyID(ctx, ""); !errors.Is(err, verifier.ErrTransactionUnknown) {
			t.Errorf(`IDByKeyID("") = %q, %v; want ErrTransactionUnknown`, id, err)
		}
		if id, err := store.IDByResponseCode(ctx, ""); !errors.Is(err, verifier.ErrTransactionUnknown) {
			t.Errorf(`IDByResponseCode("") = %q, %v; want ErrTransactionUnknown`, id, err)
		}
	})
}

// No two transactions share a KeyID, or a ResponseCodeHash: the second
// is refused by the database.
func TestTransactionLookupKeysAreUnique(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		store := e.db().Transactions(verifier.TransactionCodec{})
		tx := func(id, kid, codeHash string) verifier.Transaction {
			return verifier.Transaction{ID: id, KeyID: kid, ResponseCodeHash: codeHash, ExpiresAt: time.Now().Add(time.Hour), Status: verifier.TransactionPending}
		}
		if err := store.Create(ctx, tx("a", "kid", "hash")); err != nil {
			t.Fatal(err)
		}
		if err := store.Create(ctx, tx("b", "kid", "")); err == nil {
			t.Error("Create of a second transaction with the same KeyID = nil error")
		}
		if err := store.Create(ctx, tx("c", "", "hash")); err == nil {
			t.Error("Create of a second transaction with the same ResponseCodeHash = nil error")
		}
		if id, err := store.IDByKeyID(ctx, "kid"); err != nil || id != "a" {
			t.Errorf("IDByKeyID = %q, %v; want the first transaction", id, err)
		}
		if id, err := store.IDByResponseCode(ctx, "hash"); err != nil || id != "a" {
			t.Errorf("IDByResponseCode = %q, %v; want the first transaction", id, err)
		}
	})
}

// setResponseKey gives tx a new P-256 response decryption key. The root
// module holds that key as an *ecdsa.PrivateKey up to v0.111.0 and as
// an *ecdh.PrivateKey after it, and these tests build against both, so
// the key is set in whichever type the field has.
func setResponseKey(t *testing.T, tx *verifier.Transaction) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	switch field := any(&tx.ResponseDecryptionKey).(type) {
	case **ecdsa.PrivateKey:
		*field = key
	case **ecdh.PrivateKey:
		if *field, err = key.ECDH(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("a transaction's response decryption key is a %T", tx.ResponseDecryptionKey)
	}
}
