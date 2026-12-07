package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"

	"go.idfoundry.dev/oid4vcgo/sealing"
)

// MaxSealsPerKey is the lifetime invocation limit for AES-GCM with random
// 96-bit nonces. A key's usage includes every replica and every purpose.
const MaxSealsPerKey int64 = 1 << 32

// ErrSealBudgetExhausted means the requested allocation would exceed the
// key's lifetime limit or the calling sealer has spent its allocation.
var ErrSealBudgetExhausted = errors.New("sqlstore: sealing key budget exhausted")

// ReserveSealBudget durably allocates count sealing attempts to a new wrapper
// around a single key. Opening requires no allocation. Each seal charges the
// wrapper before invoking the key, even if the key service or a later SQL
// transaction fails. A crash abandons any unused allocation. Reopen by
// reserving a fresh one. Allocate outside transactions before installing the
// wrapper on writers, including transactions and stores outside this module.
//
// Use the same ledger and stable keyID (a KMS key version, for example)
// everywhere that physical key seals. Wrap each individual key before
// assembling a rotation ring. Start metering a fresh key, or account for
// prior usage conservatively. A backup of application data must never roll
// this ledger back while its keys are in use. See ReservedSeals.
func (d *DB) ReserveSealBudget(ctx context.Context, keyID string, key Sealer, count int64) (sealing.SealerContext, error) {
	if key == nil || keyID == "" || !storableKeys(keyID) || count < 1 || count > MaxSealsPerKey {
		return nil, errors.New("sqlstore: reserve seal budget requires a key, a valid key ID and a count from 1 to 2^32")
	}
	err := d.write(ctx, func(q querier) error {
		result, err := q.ExecContext(ctx, d.sql.sealBudgetReserve, keyID, count, MaxSealsPerKey-count)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err == nil && n == 0 {
			return ErrSealBudgetExhausted
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	b := &budgetedSealer{key: key}
	b.remaining.Store(count)
	return b, nil
}

// ReservedSeals returns the lifetime total allocated to keyID, zero before
// its first reservation. It is a durable upper bound on the attempts made
// through all its wrappers. Alert at an operational threshold below
// MaxSealsPerKey so every writer has time to rotate.
func (d *DB) ReservedSeals(ctx context.Context, keyID string) (int64, error) {
	if keyID == "" || !storableKeys(keyID) {
		return 0, errors.New("sqlstore: reserved seals requires a valid key ID")
	}
	var n int64
	err := d.db.QueryRowContext(ctx, d.sql.sealBudgetGet, keyID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

type budgetedSealer struct {
	key       Sealer
	remaining atomic.Int64
}

func (b *budgetedSealer) Seal(plain, ad []byte) ([]byte, error) {
	return b.SealContext(context.Background(), plain, ad)
}

func (b *budgetedSealer) Open(data, ad []byte) ([]byte, error) {
	return b.OpenContext(context.Background(), data, ad)
}

func (b *budgetedSealer) SealContext(ctx context.Context, plain, ad []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for {
		n := b.remaining.Load()
		if n == 0 {
			return nil, ErrSealBudgetExhausted
		}
		if b.remaining.CompareAndSwap(n, n-1) {
			return sealing.SealContext(ctx, b.key, plain, ad)
		}
	}
}

func (b *budgetedSealer) OpenContext(ctx context.Context, data, ad []byte) ([]byte, error) {
	return sealing.OpenContext(ctx, b.key, data, ad)
}
