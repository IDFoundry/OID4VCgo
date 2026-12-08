package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"go.idfoundry.dev/oid4vcgo/sealing"
)

// bindingSchema resolves a legacy PostgreSQL handle's schema on the same
// transaction that verifies its marker and reads or changes its records.
func (d *DB) bindingSchema(ctx context.Context, q querier) (string, error) {
	if d.dialect != Postgres || d.schema != "" {
		return d.schema, nil
	}
	var schema string
	if err := q.QueryRowContext(ctx, "SELECT pg_catalog.current_schema()").Scan(&schema); err != nil {
		return "", fmt.Errorf("sqlstore: identify the tenant schema: %w", err)
	}
	return schema, nil
}

const markerPlaintext = "OID4VCgo sqlstore tenant binding v1"

// enrollMarker is called only by Migrate on an operator-verified connection.
// Concurrent enrollments can create one marker; both must authenticate it.
func (d *DB) enrollMarker(ctx context.Context, q querier) error {
	schema, err := d.bindingSchema(ctx, q)
	if err != nil {
		return err
	}
	old, err := d.readMarker(ctx, q, schema)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	sealed, err := sealing.SealContext(ctx, d.sealer, []byte(markerPlaintext), recordAD(d.sealContext, "tenant_binding", "1"))
	if err != nil {
		return fmt.Errorf("seal tenant marker: %w", err)
	}
	table := tableName(schema, "tenant_binding")
	if old == nil {
		mark := "?"
		if d.dialect == Postgres {
			mark = "$1"
		}
		_, err = q.ExecContext(ctx, "INSERT INTO "+table+" (id, marker) VALUES (1, "+mark+") ON CONFLICT (id) DO NOTHING", sealed)
	} else {
		// Refresh an authenticated marker under the active sealing key.
		// A completed key rotation can then retire the old key.
		query := "UPDATE " + table + " SET marker = ? WHERE id = 1 AND marker = ?"
		if d.dialect == Postgres {
			query = "UPDATE " + table + " SET marker = $1 WHERE id = 1 AND marker = $2"
		}
		_, err = q.ExecContext(ctx, query, sealed, old)
	}
	if err != nil {
		return err
	}
	_, err = d.readMarker(ctx, q, schema)
	return err
}

func (d *DB) readMarker(ctx context.Context, q querier, schema string) ([]byte, error) {
	var sealed []byte
	if err := q.QueryRowContext(ctx, "SELECT marker FROM "+tableName(schema, "tenant_binding")+" WHERE id = 1").Scan(&sealed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("tenant marker missing: run Migrate with this tenant's SealContext on a verified connection: %w", err)
		}
		return nil, err
	}
	plain, err := sealing.OpenContext(ctx, d.sealer, sealed, recordAD(d.sealContext, "tenant_binding", "1"))
	if canceled := openCancellation(ctx, err); canceled != nil {
		return nil, canceled
	}
	if err != nil || !bytes.Equal(plain, []byte(markerPlaintext)) {
		return nil, fmt.Errorf("%w: tenant marker does not open in this SealContext", ErrRecordFormat)
	}
	return sealed, nil
}

// CheckRecords returns, for each store table sealed by the DB, the number
// of rows that do not open in its SealContext. Counts include records still
// sealed without a context even when ReadWithoutSealContext is enabled.
// It checks wallet holder keys as well as credentials. It authenticates the
// tenant marker, reads one consistent snapshot, and makes no changes.
func (d *DB) CheckRecords(ctx context.Context) (map[string]int64, error) {
	return d.CheckRecordIDs(ctx, nil)
}

// CheckRecordIDs performs CheckRecords and calls visit once for each row
// counted, with its store table and record ID. A nil visit collects only
// counts. It streams the IDs within the same read-only snapshot. An error
// from visit stops the scan and is returned to the caller. A callback may
// have received some IDs before an error occurs.
//
// Use it on an authorized tenant administrator's connection. IDs can
// identify a holder or contain a protocol handle. Keep them with the
// tenant's restricted recovery inventory. The check cannot establish the
// owner of an unreadable record. Keep the callback short and avoid querying
// the same connection pool from within it.
func (d *DB) CheckRecordIDs(ctx context.Context, visit func(table, id string) error) (map[string]int64, error) {
	if d.sealContext == "" {
		return nil, errors.New("sqlstore: check records: the DB has no SealContext")
	}
	counts := make(map[string]int64, len(sealedTables))
	err := d.readSnapshot(ctx, func(q querier) error {
		schema, err := d.bindingSchema(ctx, q)
		if err != nil {
			return err
		}
		if _, err := d.readMarker(ctx, q, schema); err != nil {
			return err
		}
		for _, table := range sealedTables {
			n, err := d.checkTableRecords(ctx, q, schema, table, visit)
			if err != nil {
				return fmt.Errorf("sqlstore: check records in %s: %w", table, err)
			}
			counts[table] = n
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

// readSnapshot keeps the marker and the rows it authorizes in one read view.
func (d *DB) readSnapshot(ctx context.Context, read func(querier) error) error {
	opts := &sql.TxOptions{ReadOnly: true}
	if d.dialect == Postgres {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := d.db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := read(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) checkTableRecords(ctx context.Context, q querier, schema, table string, visit func(table, id string) error) (int64, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, record FROM "+tableName(schema, table))
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	var unreadable int64
	for rows.Next() {
		var id string
		var stored []byte
		if err := rows.Scan(&id, &stored); err != nil {
			return 0, err
		}
		if len(stored) > 0 && stored[0] == recordSealedInContext {
			_, err := sealing.OpenContext(ctx, d.sealer, stored[1:], recordAD(d.sealContext, table, id))
			if canceled := openCancellation(ctx, err); canceled != nil {
				return 0, canceled
			}
			if err == nil {
				continue
			}
		}
		unreadable++
		if visit != nil {
			if err := visit(table, id); err != nil {
				return 0, err
			}
		}
	}
	return unreadable, rows.Err()
}
