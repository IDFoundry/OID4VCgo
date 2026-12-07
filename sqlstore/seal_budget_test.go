package sqlstore_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/oid4vcgo/sealing/sealingtest"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
)

func TestSealBudgetAcrossReplicasAndRestart(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		open := e.storage()
		a, b := open(), open()
		key := testSealer(t)
		const id = "kms/key/version-2"
		if n, err := a.ReservedSeals(ctx, id); err != nil || n != 0 {
			t.Fatalf("initial usage=%d, %v", n, err)
		}
		// Leave nine invocations in the shared lifetime budget and lose the
		// first allocation to a restart. Unused slots stay charged.
		if _, err := a.ReserveSealBudget(ctx, id, key, sqlstore.MaxSealsPerKey-9); err != nil {
			t.Fatal(err)
		}
		var granted atomic.Int64
		var wg sync.WaitGroup
		for _, d := range []*sqlstore.DB{a, b} {
			wg.Go(func() {
				for range 9 {
					one, err := d.ReserveSealBudget(ctx, id, key, 1)
					if errors.Is(err, sqlstore.ErrSealBudgetExhausted) {
						continue
					}
					if err != nil {
						t.Error(err)
						return
					}
					out, err := one.Seal([]byte("wallet"), []byte("record"))
					if err != nil {
						t.Error(err)
						return
					}
					if _, err := one.SealContext(ctx, nil, nil); !errors.Is(err, sqlstore.ErrSealBudgetExhausted) {
						t.Errorf("second seal: %v", err)
					}
					if _, err := one.OpenContext(ctx, out, []byte("record")); err != nil {
						t.Error(err)
					}
					granted.Add(1)
				}
			})
		}
		wg.Wait()
		if granted.Load() != 9 {
			t.Fatalf("reservations granted: %d", granted.Load())
		}
		if n, err := open().ReservedSeals(ctx, id); n != sqlstore.MaxSealsPerKey || err != nil {
			t.Fatalf("restored usage=%d, %v", n, err)
		}
		fresh, err := b.ReserveSealBudget(ctx, "key-3", testSealer(t), 100)
		if err != nil {
			t.Fatal(err)
		}
		sealingtest.TestSealerContract(t, fresh)
	})
}

func TestSealBudgetChargesFailedSeals(t *testing.T) {
	db := newSQLiteDB(t, sqlstore.Options{})
	ctx := t.Context()
	backend := &requestSealer{Sealer: testSealer(t), ctx: ctx, interrupt: func(string, []byte) error { return context.DeadlineExceeded }}
	s, err := db.ReserveSealBudget(ctx, "key", backend, 1)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.SealContext(cancelled, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled before use: %v", err)
	}
	if _, err = s.SealContext(ctx, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("key service deadline: %v", err)
	}
	if _, err = s.SealContext(ctx, nil, nil); !errors.Is(err, sqlstore.ErrSealBudgetExhausted) {
		t.Fatalf("failed backend call reused its slot: %v", err)
	}
}

func TestSealBudgetSharesOneAllocation(t *testing.T) {
	d := newSQLiteDB(t, sqlstore.Options{})
	ctx := t.Context()
	const count = 8
	s, err := d.ReserveSealBudget(ctx, "key", testSealer(t), count)
	if err != nil {
		t.Fatal(err)
	}
	var success atomic.Int64
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if _, err := s.Seal(nil, nil); err == nil {
				success.Add(1)
			} else if !errors.Is(err, sqlstore.ErrSealBudgetExhausted) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if success.Load() != count {
		t.Fatalf("%d successful seals from %d slots", success.Load(), count)
	}
}
