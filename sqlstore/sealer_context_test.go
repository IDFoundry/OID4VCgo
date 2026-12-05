package sqlstore_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/issuer"
	"github.com/idfoundry/oid4vcgo/sealing"
	"github.com/idfoundry/oid4vcgo/sqlstore"
)

type requestSealer struct {
	sealing.Sealer
	ctx          context.Context
	seals, opens int
	interrupt    func(operation string, aad []byte) error
}

func (s *requestSealer) check(ctx context.Context, op string, aad []byte) error {
	if ctx != s.ctx {
		return errors.New("the sealer received a different request context")
	}
	if s.interrupt != nil {
		return s.interrupt(op, aad)
	}
	return nil
}

func (s *requestSealer) SealContext(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	if err := s.check(ctx, "seal", aad); err != nil {
		return nil, err
	}
	s.seals++
	return s.Seal(plaintext, aad)
}

func (s *requestSealer) OpenContext(ctx context.Context, ciphertext, aad []byte) ([]byte, error) {
	if err := s.check(ctx, "open", aad); err != nil {
		return nil, err
	}
	s.opens++
	return s.Open(ciphertext, aad)
}

func requireInterruptedKeyOperation(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || errors.Is(err, sqlstore.ErrRecordFormat) {
		t.Fatalf("key operation returned %v, want %v and a readable record", err, want)
	}
}

// Cancellation happens inside the key service after DELETE has returned its
// row. The issuer must still be able to consume the same nonce on retry.
func TestSealerContextConsumeRetry(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		s := &requestSealer{Sealer: testSealer(t), ctx: ctx}
		e.opts.Sealer = s
		store := e.db().Nonces()
		n := issuer.NonceIssuance{Nonce: "nonce", Owner: "issuer", ExpiresAt: time.Now().Add(time.Hour)}
		s.interrupt = func(string, []byte) error { return context.DeadlineExceeded }
		requireInterruptedKeyOperation(t, store.Issue(ctx, n), context.DeadlineExceeded)
		s.interrupt = nil
		if err := store.Issue(ctx, n); err != nil {
			t.Fatal(err)
		}
		attempt, cancel := context.WithCancel(ctx)
		defer cancel()
		s.ctx = attempt
		s.interrupt = func(string, []byte) error {
			cancel()
			return attempt.Err()
		}
		consume := issuer.NonceConsumption{Nonce: n.Nonce, Owner: n.Owner}
		_, err := store.Consume(attempt, consume)
		requireInterruptedKeyOperation(t, err, context.Canceled)
		s.ctx, s.interrupt = ctx, nil
		got, err := store.Consume(ctx, consume)
		if err != nil || got.Owner != n.Owner || !got.ExpiresAt.Equal(n.ExpiresAt) {
			t.Fatalf("retry Consume = %+v, %v", got, err)
		}
	})
}

// Old sealed rows remain readable during tenant migration. A key-service
// deadline stops the current batch or diagnostic scan without changing rows
// or reporting a healthy row as unreadable.
func TestSealerContextTenantMigration(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		e.opts.Sealer = testSealer(t)
		legacy, raw := e.raw()
		record := issuer.NotificationRecord{Owner: "issuer", Subject: "holder"}
		if err := legacy.Notifications().Issue(ctx, "id", record); err != nil {
			t.Fatal(err)
		}
		s := &requestSealer{Sealer: e.opts.Sealer, ctx: ctx}
		d, err := sqlstore.New(raw, e.dialect, sqlstore.Options{Sealer: s, SealContext: "tenant", ReadWithoutSealContext: true})
		if err != nil {
			t.Fatal(err)
		}
		stopAt := func(op, table string) {
			s.interrupt = func(operation string, aad []byte) error {
				if operation == op && bytes.Contains(aad, []byte(table)) {
					return context.DeadlineExceeded
				}
				return nil
			}
		}
		stopAt("seal", "tenant_binding")
		requireInterruptedKeyOperation(t, d.Migrate(ctx), context.DeadlineExceeded)
		s.interrupt = nil
		if err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		stopAt("open", "tenant_binding")
		_, err = d.CheckRecords(ctx)
		requireInterruptedKeyOperation(t, err, context.DeadlineExceeded)
		const table = "issuer_notifications"
		for _, op := range []string{"open", "seal"} {
			stopAt(op, table)
			n, err := d.BindRecords(ctx)
			requireInterruptedKeyOperation(t, err, context.DeadlineExceeded)
			if n != 0 {
				t.Fatalf("%s interrupted, but bound %d rows", op, n)
			}
			if _, err := legacy.Notifications().Get(ctx, "id"); err != nil {
				t.Fatalf("legacy record after interrupted %s: %v", op, err)
			}
		}
		s.interrupt = nil
		if n, err := d.BindRecords(ctx); err != nil || n != 1 {
			t.Fatalf("retry BindRecords = %d, %v", n, err)
		}
		stopAt("open", table)
		_, err = d.Notifications().Get(ctx, "id")
		requireInterruptedKeyOperation(t, err, context.DeadlineExceeded)
		_, err = d.CheckRecordIDs(ctx, func(table, id string) error {
			t.Errorf("interrupted check reported %s/%s as unreadable", table, id)
			return nil
		})
		requireInterruptedKeyOperation(t, err, context.DeadlineExceeded)
		s.interrupt = nil
		if counts, err := d.CheckRecords(ctx); err != nil || counts[table] != 0 {
			t.Fatalf("retry CheckRecords = %v, %v", counts, err)
		}
		got, err := d.Notifications().Get(ctx, "id")
		if err != nil || got.Owner != record.Owner || got.Subject != record.Subject {
			t.Fatalf("bound record = %+v, %v", got, err)
		}
	})
}
