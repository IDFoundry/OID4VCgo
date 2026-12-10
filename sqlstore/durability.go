package sqlstore

import (
	"context"
	"fmt"
)

// CheckDurability reads the local commit durability settings on one connection.
// Run it at startup with the same DSN and role as the writers. Configure every
// pooled connection identically. Replication and the storage hardware's flush
// guarantees must be checked separately.
func (d *DB) CheckDurability(ctx context.Context) error {
	if d.dialect == SQLite {
		var mode int
		if err := d.db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&mode); err != nil {
			return fmt.Errorf("sqlstore: read SQLite synchronous: %w", err)
		}
		if mode != 2 && mode != 3 {
			return fmt.Errorf("sqlstore: SQLite synchronous=%d; configure FULL (2) or EXTRA (3) on each connection", mode)
		}
		return nil
	}
	var fsync, commit string
	if err := d.db.QueryRowContext(ctx, "SELECT current_setting('fsync'), current_setting('synchronous_commit')").Scan(&fsync, &commit); err != nil {
		return fmt.Errorf("sqlstore: read PostgreSQL durability settings: %w", err)
	}
	if fsync != "on" || commit == "off" {
		return fmt.Errorf("sqlstore: PostgreSQL fsync=%s and synchronous_commit=%s; local durable commits require fsync=on and synchronous_commit above off", fsync, commit)
	}
	return nil
}
