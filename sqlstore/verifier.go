package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"go.idfoundry.dev/oid4vcgo/verifier"
)

// TransactionStore is a verifier.TransactionStore, for
// verifier.NewTransactions. Each transaction is kept as its
// TransactionCodec encodes it — sealed by the codec's Sealer, if it has
// one — beside the columns its lookups and Sweep go by: KeyID,
// ResponseCodeHash, Owner and RetainUntil.
type TransactionStore struct {
	t     *table[verifier.Transaction]
	codec verifier.TransactionCodec
}

// Transactions returns d's verifier.TransactionStore, encoding
// transactions with codec. The codec's Sealer (sealing.AESGCMSealer,
// with a key kept outside the database) seals each transaction's
// response decryption key and the claims the holder disclosed: set one
// wherever the database is shared, backed up or readable by more than
// the Verifier. A codec without one takes the DB's Options.Sealer, if
// it has one, so a DB that seals its other records seals these too.
// Under production assurance, verifier.NewTransactions refuses the
// store when neither gives it a Sealer, unless its
// TransactionsConfig.UnsealedStore says the database is as protected
// as the Verifier's keys.
func (d *DB) Transactions(codec verifier.TransactionCodec) *TransactionStore {
	if codec.Sealer == nil && d.sealer != nil {
		codec.Sealer = d.sealer
	}
	return &TransactionStore{codec: codec, t: &table[verifier.Transaction]{
		d: d, name: "verifier_transactions", sql: tableSQL{
			insert: d.sql.txInsert, get: d.sql.txGet, getForUpdate: d.sql.txGetForUpdate, update: d.sql.txUpdate,
		},
		encode: func(ctx context.Context, _ string, tx verifier.Transaction) ([]byte, error) {
			return codec.MarshalContext(ctx, tx)
		},
		decode: func(ctx context.Context, id string, data []byte) (verifier.Transaction, error) {
			tx, err := codec.UnmarshalContext(ctx, data)
			if err != nil {
				if canceled := openCancellation(ctx, err); canceled != nil {
					return tx, canceled
				}
				return tx, fmt.Errorf("%w: %v", ErrRecordFormat, err)
			}
			if tx.ID != id {
				return verifier.Transaction{}, fmt.Errorf("%w: transaction %q is stored as %q", ErrRecordFormat, tx.ID, id)
			}
			return tx, nil
		},
		rowOf: func(tx verifier.Transaction) row {
			return row{owner: tx.Owner, sweepAfter: tx.RetainUntil, extra: []any{tx.KeyID, tx.ResponseCodeHash}}
		},
	}}
}

// txUnknown turns errNoRow into verifier.ErrTransactionUnknown.
func txUnknown(op string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errNoRow):
		return fmt.Errorf("sqlstore: %s transaction: %w", op, verifier.ErrTransactionUnknown)
	}
	return fmt.Errorf("sqlstore: %s transaction: %w", op, err)
}

// Create implements verifier.TransactionStore.
func (s *TransactionStore) Create(ctx context.Context, tx verifier.Transaction) error {
	return txUnknown("create", s.t.insert(ctx, tx.ID, tx))
}

// Get implements verifier.TransactionStore.
func (s *TransactionStore) Get(ctx context.Context, id string) (verifier.Transaction, error) {
	tx, err := s.t.get(ctx, id)
	return tx, txUnknown("get", err)
}

// Update implements verifier.TransactionStore, in one transaction
// holding the transaction's row. fn is called once.
func (s *TransactionStore) Update(ctx context.Context, id string, fn func(*verifier.Transaction) error) error {
	var fnErr error
	err := s.t.update(ctx, id, func(tx *verifier.Transaction) error {
		fnErr = fn(tx)
		return fnErr
	}, func(tx verifier.Transaction) string { return tx.ID })
	if fnErr != nil {
		return fnErr
	}
	return txUnknown("update", err)
}

// IDByKeyID implements verifier.TransactionStore.
func (s *TransactionStore) IDByKeyID(ctx context.Context, kid string) (string, error) {
	if kid == "" || !storableKeys(kid) {
		return "", txUnknown("find", errNoRow)
	}
	return s.scanID(s.t.d.db.QueryRowContext(ctx, s.t.d.sql.txIDByKeyID, kid))
}

// IDByResponseCode implements verifier.TransactionStore.
func (s *TransactionStore) IDByResponseCode(ctx context.Context, codeHash string) (string, error) {
	if codeHash == "" || !storableKeys(codeHash) {
		return "", txUnknown("find", errNoRow)
	}
	return s.scanID(s.t.d.db.QueryRowContext(ctx, s.t.d.sql.txIDByResponseCode, codeHash))
}

// scanID is the transaction ID r holds, or ErrTransactionUnknown.
func (s *TransactionStore) scanID(r *sql.Row) (string, error) {
	var id string
	err := r.Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = errNoRow
	}
	return id, txUnknown("find", err)
}

// Capabilities implements verifier.StoreAssurance: Durable, and
// AtomicUpdate across every process sharing the database.
func (s *TransactionStore) Capabilities() verifier.StoreCapabilities {
	return verifier.StoreCapabilities{Durable: true, AtomicUpdate: true}
}

// SealsTransactions implements verifier.SealingStore: whether the
// store's codec has a Sealer, its own or the DB's.
func (s *TransactionStore) SealsTransactions() bool {
	return s.codec.Sealer != nil
}

// A TransactionStore reports its codec to verifier.NewTransactions.
var _ verifier.CodecStore = (*TransactionStore)(nil)

// TransactionCodec reports the codec the store keeps each transaction
// with: the one given to DB.Transactions, with the DB's Options.Sealer
// where that had none. verifier.NewTransactions reads it, as a
// verifier.CodecStore, to check under production assurance that the
// codec seals, rather than take SealsTransactions's word.
func (s *TransactionStore) TransactionCodec() verifier.TransactionCodec {
	return s.codec
}
