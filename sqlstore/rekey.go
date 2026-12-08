package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"go.idfoundry.dev/oid4vcgo/sealing"
)

// RekeyCursor resumes a scan immediately after the given store table and ID.
// Save Next only after RekeyRecords returns successfully. A cursor belongs to
// one tenant, key rotation and pass. Its ID can be a sensitive protocol handle.
type RekeyCursor struct {
	Table string
	ID    string
}

// RekeyPage counts the rows examined in one committed page. Current already
// opened with the active key. Rekeyed were rewritten. Remaining could not
// be opened by the active key during inventory or changed during a rewrite.
// Sum each count across the pass. Next is nil when the scan is complete.
type RekeyPage struct {
	Current, Rekeyed, Remaining int
	Next                        *RekeyCursor
}

// RekeyRecords processes up to limit (1–100) rows, starting at the first
// table when after is nil. Use a maintenance DB whose Sealer opens with the
// new key alone. With previous nil it inventories without writing. Otherwise
// it opens noncurrent rows with previous and seals with the active key. A
// read or write error rolls back this page. Retry from the last saved cursor.
//
// It preserves each record's format and original table, ID and tenant binding.
// A DB with a SealContext requires records bound in that context and a
// tenant marker that opens under the active key. Run Migrate with the
// new-primary rotation ring to refresh that marker first. For a database
// without a SealContext, use its dedicated tenant key. Plaintext and
// context mismatches are errors during a rewrite. Verifier transaction
// fields and FAPIgo's tables are managed by their respective codecs.
//
// Deploy readers for both keys before switching writers. After the last old
// writer has drained, finish rekeying and run a fresh inventory from nil.
// A complete inventory with zero Remaining confirms all DB-sealed rows
// open under the active key. See the sqlstore README for backup retirement.
func (d *DB) RekeyRecords(ctx context.Context, previous Sealer, after *RekeyCursor, limit int) (RekeyPage, error) {
	if d.sealer == nil || limit < 1 || limit > bindBatchSize {
		return RekeyPage{}, errors.New("sqlstore: rekey requires an active sealer and a page size from 1 to 100")
	}
	start := 0
	if after != nil {
		start = slices.Index(sealedTables, after.Table)
		if start < 0 {
			return RekeyPage{}, errors.New("sqlstore: unknown rekey cursor table")
		}
	}

	transact := d.write
	if previous == nil {
		transact = d.readSnapshot
	}
	var page RekeyPage
	err := transact(ctx, func(q querier) error {
		schema, err := d.bindingSchema(ctx, q)
		if err != nil {
			return err
		}
		if d.sealContext != "" {
			if _, err := d.readMarker(ctx, q, schema); err != nil {
				return err
			}
		}
		for _, table := range sealedTables[start:] {
			name := tableName(schema, table)
			rows, err := d.rekeyRows(ctx, q, name, after, limit)
			if err != nil {
				return err
			}
			for _, row := range rows {
				if err := d.rekeyRow(ctx, q, table, name, row, previous, &page); err != nil {
					return fmt.Errorf("sqlstore: rekey %s record %q: %w", table, row.id, err)
				}
			}
			limit -= len(rows)
			if limit == 0 {
				page.Next = &RekeyCursor{Table: table, ID: rows[len(rows)-1].id}
				break
			}
			after = nil
		}
		return nil
	})
	if err != nil {
		return RekeyPage{}, err
	}
	return page, nil
}

// Separate first and subsequent page queries let both dialects seek on the
// primary key, including when the last processed key was an empty string.
func (d *DB) rekeyRows(ctx context.Context, q querier, name string, after *RekeyCursor, limit int) ([]sealedRow, error) {
	column, mark := "record", "$1"
	if d.dialect == SQLite {
		column, mark = "CAST(record AS BLOB)", "?"
	}
	query := "SELECT id, " + column + " FROM " + name
	var args []any
	if after != nil {
		query += " WHERE id > " + mark
		args = append(args, after.ID)
	}
	return readSealedRows(ctx, q, query+" ORDER BY id LIMIT "+strconv.Itoa(limit), args...)
}

func (d *DB) rekeyRow(ctx context.Context, q querier, table, name string, row sealedRow, previous Sealer, page *RekeyPage) error {
	format := recordSealed
	if d.sealContext != "" {
		format = recordSealedInContext
	}
	if len(row.stored) == 0 || row.stored[0] != format {
		if previous == nil {
			page.Remaining++
			return nil
		}
		return fmt.Errorf("%w: unexpected record format for this tenant", ErrRecordFormat)
	}
	ad := recordAD(d.sealContext, table, row.id)
	data := row.stored[1:]
	_, err := sealing.OpenContext(ctx, d.sealer, data, ad)
	if canceled := openCancellation(ctx, err); canceled != nil {
		return canceled
	}
	if err == nil {
		page.Current++
		return nil
	}
	if previous == nil {
		page.Remaining++
		return nil
	}
	plain, err := sealing.OpenContext(ctx, previous, data, ad)
	if err != nil {
		if canceled := openCancellation(ctx, err); canceled != nil {
			return canceled
		}
		return fmt.Errorf("%w: open with previous sealer: %w", ErrRecordFormat, err)
	}
	sealed, err := sealing.SealContext(ctx, d.sealer, plain, ad)
	if err != nil {
		return err
	}
	result, err := q.ExecContext(ctx, d.recordCAS(name), append([]byte{format}, sealed...), row.id, row.stored)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		page.Remaining++
	} else {
		page.Rekeyed++
	}
	return nil
}
