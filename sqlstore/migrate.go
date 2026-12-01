package sqlstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// migrationFiles are the schema's migrations, each NNNN_name.sql, in
// order, written out once for each dialect: migrations/sqlite and
// migrations/postgres hold the same names. Each is written once its
// version has shipped and never edited: a change is a new migration.
//
//go:embed migrations/sqlite/*.sql migrations/postgres/*.sql
var migrationFiles embed.FS

// migration is one schema version: its statements for each dialect,
// each run as one Exec.
type migration struct {
	version  int
	name     string
	sqlite   string
	postgres string
}

// migrations are migrationFiles, parsed, in version order.
var migrations = mustParseMigrations()

func mustParseMigrations() []migration {
	read := func(dialect string) map[string]string {
		entries, err := fs.ReadDir(migrationFiles, path.Join("migrations", dialect))
		if err != nil {
			panic(err)
		}
		out := map[string]string{}
		for _, e := range entries {
			data, err := migrationFiles.ReadFile(path.Join("migrations", dialect, e.Name()))
			if err != nil {
				panic(err)
			}
			out[e.Name()] = string(data)
		}
		return out
	}
	sqlite, postgres := read("sqlite"), read("postgres")
	var out []migration
	for name, sqliteSQL := range sqlite {
		postgresSQL, ok := postgres[name]
		if !ok {
			panic(fmt.Sprintf("sqlstore: migration %s has no postgres version", name))
		}
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			panic(fmt.Sprintf("sqlstore: migration %s: %v", name, err))
		}
		out = append(out, migration{version: version, name: name, sqlite: sqliteSQL, postgres: postgresSQL})
	}
	if len(postgres) != len(sqlite) {
		panic("sqlstore: the postgres migrations aren't the sqlite ones")
	}
	slices.SortFunc(out, func(a, b migration) int { return a.version - b.version })
	for i, m := range out {
		if m.version != i+1 {
			panic(fmt.Sprintf("sqlstore: migration %s: want version %d", m.name, i+1))
		}
	}
	return out
}

// SchemaVersion is the schema version this package's stores need: the
// latest migration.
func SchemaVersion() int { return len(migrations) }

// Migrate brings the database's tables up to SchemaVersion, applying
// each migration it hasn't yet in a transaction of its own. It's safe
// to run from several processes at once: they apply each migration
// once between them. It leaves alone versions newer than this package
// knows, so an older release still starts against a schema a newer one
// migrated.
//
// Nothing migrates implicitly: run it from a deployment step, or at
// startup before serving, as the database's schema owner. On
// PostgreSQL the tables are created in Options.Schema when set, or in
// the connection’s current schema. With a SealContext, Migrate enrolls
// or authenticates the tenant marker and seals it under the active key.
// Verify the target tenant and its inventory before initial enrollment.
// On SQLite, it refuses a database
// that isn't in WAL mode, as CheckSchema does: open it with
// journal_mode(WAL) in its DSN (see the package documentation). On
// PostgreSQL, it reads the database's default isolation level: where
// that isn't READ COMMITTED, d runs each of its writes in a READ
// COMMITTED transaction from then on, as CheckSchema has it do.
func (d *DB) Migrate(ctx context.Context) error {
	if err := d.checkJournalMode(ctx); err != nil {
		return fmt.Errorf("sqlstore: migrate: %w", err)
	}
	if err := d.checkIsolation(ctx); err != nil {
		return fmt.Errorf("sqlstore: migrate: %w", err)
	}
	for _, m := range migrations {
		if err := d.write(ctx, func(q querier) error { return d.migrate(ctx, q, m) }); err != nil {
			return fmt.Errorf("sqlstore: migrate: %w", err)
		}
	}
	if d.sealContext != "" {
		if err := d.write(ctx, func(q querier) error { return d.enrollMarker(ctx, q) }); err != nil {
			return fmt.Errorf("sqlstore: migrate tenant marker: %w", err)
		}
	}
	return nil
}

// pinSchema sets the namespace for historical migration DDL and schema-based
// locks for this transaction only. PostgreSQL skips a missing or inaccessible
// search_path entry, so verify the effective schema before issuing any DDL.
func (d *DB) pinSchema(ctx context.Context, q querier) error {
	if d.schema == "" {
		return nil
	}
	const setPath = "SELECT pg_catalog.set_config('search_path', pg_catalog.quote_ident($1) || ', pg_temp', true)"
	if _, err := q.ExecContext(ctx, setPath, d.schema); err != nil {
		return err
	}
	var valid bool
	if err := q.QueryRowContext(ctx, "SELECT pg_catalog.current_schema()::text IS NOT DISTINCT FROM $1", d.schema).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("sqlstore: schema %q is unavailable", d.schema)
	}
	return nil
}

// migrate applies m on q, a transaction, unless it has been already.
func (d *DB) migrate(ctx context.Context, q querier, m migration) error {
	statements := m.sqlite
	if d.dialect == Postgres {
		statements = m.postgres
		if err := d.pinSchema(ctx, q); err != nil {
			return err
		}
		// Serializes concurrent Migrates of the schema, before either
		// creates a table, always taking the two locks in this order so
		// none deadlocks.
		for _, lock := range []string{postgresLegacyMigrationLock, postgresMigrationLock} {
			if _, err := q.ExecContext(ctx, lock); err != nil {
				return err
			}
		}
	}
	if _, err := q.ExecContext(ctx, d.sql.migrationsCreate); err != nil {
		return err
	}
	var one int
	switch err := q.QueryRowContext(ctx, d.sql.migrationApplied, m.version).Scan(&one); {
	case err == nil:
		return nil // already applied
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err := q.ExecContext(ctx, statements); err != nil {
		return fmt.Errorf("%s: %w", m.name, err)
	}
	_, err := q.ExecContext(ctx, d.sql.migrationRecord, m.version, m.name, time.Now().Unix())
	return err
}

// checkJournalMode refuses a SQLite database that isn't in WAL mode, as
// fapigo/sqlstore does. Without it, a read made while a write commits
// fails at once with SQLITE_BUSY unless its connection has a busy
// timeout, which only the DSN gives the connections reads use: under
// concurrent requests, most of them fail. WAL mode is a property of the
// file, which every connection then reports. Postgres needs no check.
func (d *DB) checkJournalMode(ctx context.Context) error {
	if d.dialect != SQLite {
		return nil
	}
	var mode string
	if err := d.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("read the SQLite journal mode: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("the SQLite database's journal mode is %q, not WAL, so a read made while a write commits fails rather than waits: open it with both pragmas in its DSN, busy_timeout first, such as file:oid4vc.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)", mode)
	}
	return nil
}

// CheckSchema returns an error unless every migration this package's
// stores need has been applied, and, on SQLite, the database is in WAL
// mode: call it at startup, where Migrate is run separately, to fail
// fast rather than on the first request. On PostgreSQL, it reads the
// database's default isolation level: where that isn't READ COMMITTED,
// d runs each of its writes in a READ COMMITTED transaction from then
// on, rather than run a write again after a serialization error.
func (d *DB) CheckSchema(ctx context.Context) error {
	if err := d.checkJournalMode(ctx); err != nil {
		return fmt.Errorf("sqlstore: check schema: %w", err)
	}
	if err := d.checkIsolation(ctx); err != nil {
		return fmt.Errorf("sqlstore: check schema: %w", err)
	}
	rows, err := d.db.QueryContext(ctx, d.sql.migrationVersions)
	if err != nil {
		return fmt.Errorf("sqlstore: check schema (has Migrate run?): %w", err)
	}
	defer func() { _ = rows.Close() }()
	applied := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return fmt.Errorf("sqlstore: check schema: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlstore: check schema: %w", err)
	}
	for _, m := range migrations {
		if !applied[m.version] {
			return fmt.Errorf("sqlstore: check schema: migration %s hasn't been applied: run Migrate", m.name)
		}
	}
	return nil
}
