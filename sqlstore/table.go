package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

// errNoRow is what a table's methods return, wrapped, for a key with no
// row: each store turns it into its interface's own not-found error.
var errNoRow = errors.New("no such record")

// errUnstorableKey is what a table's insert and put return for a key
// storableKeys refuses.
var errUnstorableKey = errors.New("sqlstore: a key must be valid UTF-8 with no NUL byte")

// storableKeys reports whether a key column can hold each of keys:
// PostgreSQL's text columns refuse invalid UTF-8 and NUL bytes, failing
// the statement (SQLSTATE 22021). The keys a Wallet or Verifier sends
// — a JWE kid, a request_uri or Credential Offer reference, a c_nonce —
// are the sender's to choose, so a table answers a lookup by such a key
// as no row before it reaches the database, rather than as the
// database's error, which the issuer and verifier answer as their own
// fault. It does so on SQLite too, which would store such keys, so the
// two dialects hold, and find, the same keys.
func storableKeys(keys ...string) bool {
	for _, k := range keys {
		if !utf8.ValidString(k) || strings.IndexByte(k, 0) >= 0 {
			return false
		}
	}
	return true
}

// storableArgs is storableKeys for a statement's arguments: each string
// among them.
func storableArgs(args []any) bool {
	for _, a := range args {
		if s, ok := a.(string); ok && !storableKeys(s) {
			return false
		}
	}
	return true
}

// row is what a table keeps of a record beside its encoding: the
// columns a store looks it up or sweeps it by.
type row struct {
	owner      string
	sweepAfter time.Time
	// extra are the values of the table's extra columns, in the order
	// its insert and update statements name them.
	extra []any
}

// tableSQL are a table's statements, from the DB's queries: those the
// table's store doesn't use are empty. Each writing statement names the
// columns id, owner, sweep_after and record, then the table's extra
// columns, in that order: insert and upsert from id, update from owner,
// with id last.
type tableSQL struct {
	insert, upsert        string
	get, getForUpdate     string
	update, list, consume string
	delete                string
}

// table is one of a DB's record tables: each row is a record of type T,
// keyed by id, with the owner, sweep_after and record columns every
// table has, and the table's own extra columns.
type table[T any] struct {
	d *DB
	// name is the table's name without its oid4vc_ prefix, which a
	// sealed record is bound to.
	name string
	sql  tableSQL
	// encode and decode turn a record into its record column and back;
	// nil means the DB's own (encodeRecord, decodeRecord).
	encode func(ctx context.Context, id string, v T) ([]byte, error)
	decode func(ctx context.Context, id string, data []byte) (T, error)
	// rowOf is what the table keeps of v beside its encoding.
	rowOf func(v T) row
}

func (t *table[T]) encodeOf(ctx context.Context, id string, v T) ([]byte, error) {
	if t.encode != nil {
		return t.encode(ctx, id, v)
	}
	return t.d.encodeRecord(ctx, t.name, id, v)
}

func (t *table[T]) decodeOf(ctx context.Context, id string, data []byte) (T, error) {
	if t.decode != nil {
		return t.decode(ctx, id, data)
	}
	var v T
	err := t.d.decodeRecord(ctx, t.name, id, data, &v)
	return v, err
}

// values are the column values for v, from owner on, in the order the
// table's statements name them.
func (t *table[T]) values(ctx context.Context, id string, v T) ([]any, error) {
	data, err := t.encodeOf(ctx, id, v)
	if err != nil {
		return nil, err
	}
	r := t.rowOf(v)
	return append([]any{r.owner, unixSeconds(r.sweepAfter), data}, r.extra...), nil
}

// insert saves v under id, which must be unused.
func (t *table[T]) insert(ctx context.Context, id string, v T) error {
	if !storableKeys(id) {
		return errUnstorableKey
	}
	vals, err := t.values(ctx, id, v)
	if err != nil {
		return err
	}
	return t.d.writeOne(ctx, func(q querier) error {
		_, err := q.ExecContext(ctx, t.sql.insert, append([]any{id}, vals...)...)
		return err
	})
}

// insertNew saves v under id with statement, an INSERT … ON CONFLICT
// DO NOTHING, and reports whether it did: false when id was in use.
func (t *table[T]) insertNew(ctx context.Context, statement, id string, v T) (bool, error) {
	if !storableKeys(id) {
		return false, errUnstorableKey
	}
	vals, err := t.values(ctx, id, v)
	if err != nil {
		return false, err
	}
	var inserted bool
	err = t.d.writeOne(ctx, func(q querier) error {
		res, err := q.ExecContext(ctx, statement, append([]any{id}, vals...)...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		inserted = n == 1
		return err
	})
	return inserted, err
}

// put saves v under id, replacing any row there.
func (t *table[T]) put(ctx context.Context, id string, v T) error {
	if !storableKeys(id) {
		return errUnstorableKey
	}
	vals, err := t.values(ctx, id, v)
	if err != nil {
		return err
	}
	return t.d.writeOne(ctx, func(q querier) error {
		_, err := q.ExecContext(ctx, t.sql.upsert, append([]any{id}, vals...)...)
		return err
	})
}

// get returns the record keyed by id, or errNoRow.
func (t *table[T]) get(ctx context.Context, id string) (T, error) {
	if !storableKeys(id) {
		var zero T
		return zero, errNoRow
	}
	return t.scanRecord(ctx, id, t.d.db.QueryRowContext(ctx, t.sql.get, id))
}

// scanRecord is the record r, a row of one record column, holds for id,
// or errNoRow.
func (t *table[T]) scanRecord(ctx context.Context, id string, r *sql.Row) (T, error) {
	data, err := scanData(r)
	if err != nil {
		var zero T
		return zero, err
	}
	return t.decodeOf(ctx, id, data)
}

// scanData is the record column r holds, or errNoRow.
func scanData(r *sql.Row) ([]byte, error) {
	var data []byte
	if err := r.Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errNoRow
		}
		return nil, err
	}
	return data, nil
}

// list returns every record, ordered by id.
func (t *table[T]) list(ctx context.Context) ([]T, error) {
	rows, err := t.d.db.QueryContext(ctx, t.sql.list)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []T{}
	for rows.Next() {
		var id string
		var data []byte
		if err := rows.Scan(&id, &data); err != nil {
			return nil, err
		}
		v, err := t.decodeOf(ctx, id, data)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// remove deletes the row keyed by id, reporting whether there was one.
func (t *table[T]) remove(ctx context.Context, id string) (bool, error) {
	if !storableKeys(id) {
		return false, nil
	}
	var n int64
	err := t.d.writeOne(ctx, func(q querier) error {
		res, err := q.ExecContext(ctx, t.sql.delete, id)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n > 0, err
}

// consume deletes the row keyed by id (and by more, where the table's
// consume statement takes more), returning its record: of concurrent
// calls, one gets it, and the others errNoRow.
func (t *table[T]) consume(ctx context.Context, id string, more ...any) (T, error) {
	var v T
	if !storableKeys(id) || !storableArgs(more) {
		return v, errNoRow
	}
	// Commit the deletion only after the record opens. A canceled key
	// operation must leave the record available to the next consumer.
	err := t.d.write(ctx, func(q querier) error {
		var err error
		v, err = t.scanRecord(ctx, id, q.QueryRowContext(ctx, t.sql.consume, append([]any{id}, more...)...))
		return err
	})
	return v, err
}

// update loads the record keyed by id, locked, calls fn on it and saves
// the result, in one transaction: concurrent updates of one record run
// one after another. fn's error aborts it, saving nothing. A record fn
// leaves as it was isn't written again. idOf, if set, is the record's
// own ID, which fn mustn't change.
func (t *table[T]) update(ctx context.Context, id string, fn func(*T) error, idOf func(T) string) error {
	if !storableKeys(id) {
		return errNoRow
	}
	return t.d.write(ctx, func(q querier) error {
		data, err := scanData(q.QueryRowContext(ctx, t.sql.getForUpdate, id))
		if err != nil {
			return err
		}
		cur, err := t.decodeOf(ctx, id, data)
		if err != nil {
			return err
		}
		// fn changes cur in place, maps and slices too: the record as
		// it was is decoded again to compare. Equal values encode the
		// same, with the same row columns, so the write is skipped;
		// values that differ only where DeepEqual can't tell (a func,
		// nil against empty) are written, as before.
		was, err := t.decodeOf(ctx, id, data)
		if err != nil {
			return err
		}
		if err := fn(&cur); err != nil {
			return err
		}
		if idOf != nil && idOf(cur) != id {
			return fmt.Errorf("sqlstore: an update changed %s record %q's ID", t.name, id)
		}
		if reflect.DeepEqual(was, cur) {
			return nil
		}
		vals, err := t.values(ctx, id, cur)
		if err != nil {
			return err
		}
		_, err = q.ExecContext(ctx, t.sql.update, append(vals, id)...)
		return err
	})
}
