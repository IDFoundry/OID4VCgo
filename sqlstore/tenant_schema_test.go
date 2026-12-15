package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

func TestTenantSchemaOption(t *testing.T) {
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, name := range []string{"tenant.one", "pg_temp", "pg_catalog", "information_schema", "A", "0schema", strings.Repeat("a", 64)} {
		if _, err := sqlstore.New(raw, sqlstore.Postgres, sqlstore.Options{Schema: name}); err == nil {
			t.Errorf("accepted schema %q", name)
		}
	}
	for _, name := range []string{"tenant_1", "select", strings.Repeat("a", 63)} {
		if _, err := sqlstore.New(raw, sqlstore.Postgres, sqlstore.Options{Schema: name}); err != nil {
			t.Errorf("valid schema %q: %v", name, err)
		}
	}
	if _, err := sqlstore.New(raw, sqlstore.SQLite, sqlstore.Options{Schema: "tenant"}); err == nil {
		t.Fatal("SQLite accepted a schema")
	}
}

// Both stores share the same login and connection handle. The administrative
// connection creates disposable schemas and validates the stored identities.
func TestPostgresTenantSchema(t *testing.T) {
	if postgres == nil {
		t.Skip("set SQLSTORE_POSTGRES_DSN for the PostgreSQL integration test")
	}
	t.Run("direct", func(t *testing.T) { checkTenantSchemas(t, postgres) })
	if dsn := os.Getenv("SQLSTORE_PGBOUNCER_DSN"); dsn != "" {
		t.Run("transaction_pool", func(t *testing.T) {
			raw, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			raw.SetMaxOpenConns(1)
			checkTenantSchemas(t, raw)
		})
	}
}

func checkTenantSchemas(t *testing.T, raw *sql.DB) {
	t.Helper()
	ctx := t.Context()
	sealer := testSealer(t)
	open := func(schema, tenant string, migrating bool) *sqlstore.DB {
		t.Helper()
		d, err := sqlstore.New(raw, sqlstore.Postgres, sqlstore.Options{Schema: schema, Sealer: sealer, SealContext: tenant, ReadWithoutSealContext: migrating})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	schemas := []string{postgresRun + randomHex(4), postgresRun + randomHex(4)}
	var stores []*sqlstore.DB
	for _, schema := range schemas {
		if _, err := postgres.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		before := open(schema, "", false)
		// Replicas may check a new schema repeatedly before the migrator runs.
		// Each check must report the missing table on the same pooled connection.
		for attempt := 1; attempt <= 2; attempt++ {
			err := before.CheckSchema(ctx)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
				t.Fatalf("CheckSchema before migration, attempt %d: got %v, want undefined_table (42P01)", attempt, err)
			}
		}
		// Upgrade existing tables, triggers and legacy records.
		if err := sqlstore.MigrateTo(ctx, before, 14); err != nil {
			t.Fatal(err)
		}
		if err := before.Notifications().Issue(ctx, "same-id", issuer.NotificationRecord{Owner: schema}); err != nil {
			t.Fatal(err)
		}
		bound := open(schema, "tenant-"+schema, true)
		if err := bound.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := bound.CheckSchema(ctx); err != nil {
			t.Fatal(err)
		}
		stores = append(stores, bound)
	}
	if err := open(postgresRun+"missing", "", false).Migrate(ctx); err == nil {
		t.Fatal("Migrate accepted an absent tenant schema")
	}
	mismatched := open(schemas[1], "tenant-"+schemas[0], true)
	if n, err := mismatched.BindRecords(ctx); n != 0 || !errors.Is(err, sqlstore.ErrRecordFormat) {
		t.Fatalf("mismatched tenant marker: %d, %v", n, err)
	}
	if err := mismatched.Migrate(ctx); !errors.Is(err, sqlstore.ErrRecordFormat) {
		t.Fatalf("changed an existing marker: %v", err)
	}
	for i, d := range stores {
		before, err := d.CheckRecords(ctx)
		if err != nil || before["issuer_notifications"] != 1 {
			t.Fatalf("%s legacy inventory: %v, %v", schemas[i], before, err)
		}
		if n, err := d.BindRecords(ctx); err != nil || n != 1 {
			t.Fatalf("%s binding: %d, %v", schemas[i], n, err)
		}
		stores[i] = open(schemas[i], "tenant-"+schemas[i], false)
	}
	a, b := stores[0], stores[1]
	for i, d := range stores {
		got, err := d.Notifications().Get(ctx, "same-id")
		if err != nil || got.Owner != schemas[i] {
			t.Fatalf("%s notification: %v, %v", schemas[i], got, err)
		}
		counts, err := d.CheckRecords(ctx)
		if err != nil || counts["issuer_notifications"] != 0 {
			t.Fatalf("%s verified inventory: %v, %v", schemas[i], counts, err)
		}
	}
	directA, err := sqlstore.New(postgres, sqlstore.Postgres, sqlstore.Options{Schema: schemas[0]})
	if err != nil {
		t.Fatal(err)
	}
	checkFAPITenantRevocations(t, raw, schemas)
	checkTenantStatuses(t, directA, a, b)
	checkTenantKeyRoleLock(t, schemas[0], b)
	checkTenantSweep(t, schemas[0], a, b)
}

func checkTenantStatuses(t *testing.T, directA, a, b *sqlstore.DB) {
	t.Helper()
	ctx := t.Context()
	const list = "https://issuer.example/status"
	if got, err := a.StatusIndices().ReserveEach(ctx, list, []uint64{1, 2}); err != nil || !slices.Equal(got, []uint64{1, 2}) {
		t.Fatalf("tenant A reservations: %v, %v", got, err)
	}
	if err := b.StatusIndices().Reserve(ctx, list, 1); err != nil {
		t.Fatal(err)
	}
	if err := directA.StatusIndices().Reserve(ctx, list, 1); !errors.Is(err, statuslist.ErrIndexTaken) {
		t.Fatalf("second reservation in tenant A: %v", err)
	}
	if err := directA.StatusIndices().SetStatus(ctx, list, 1, statuslist.StatusInvalid); err != nil {
		t.Fatal(err)
	}
	key, chain := statusListSigner(t)
	cases := []struct {
		name    string
		store   *sqlstore.DB
		count   int
		version int64
		status  statuslist.StatusType
	}{
		{"A", a, 2, 1, statuslist.StatusInvalid},
		{"B", b, 1, 0, statuslist.StatusValid},
		{"A again", a, 2, 1, statuslist.StatusInvalid},
	}
	for _, tc := range cases {
		d := tc.store
		if n, err := d.StatusIndices().Reserved(ctx, list); err != nil || n != tc.count {
			t.Fatalf("tenant %s reserved %d, %v", tc.name, n, err)
		}
		if head, err := d.StatusListTokens().Head(ctx, list, statuslist.FormJWT); err != nil || head.Version != tc.version {
			t.Fatalf("tenant %s list version: %v, %v", tc.name, head, err)
		}
		pub := &statuslist.Publisher{
			URI: list, Signer: key, Chain: chain, Tokens: d.StatusListTokens(), Bits: statuslist.Bits2,
			Statuses: func(ctx context.Context) ([]uint8, error) { return d.StatusIndices().Statuses(ctx, list, 64) },
		}
		response := httptest.NewRecorder()
		pub.ServeHTTP(response, httptest.NewRequest(http.MethodGet, list, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("tenant %s publisher returned HTTP %d", tc.name, response.Code)
		}
		ref := statuslist.StatusListRef{URI: list, Idx: 1}
		got, _, err := statuslist.Check(response.Body.String(), &key.PublicKey, oid4vci.ES256, ref, statuslist.VerifyOptions{UnboundSigner: statuslist.AnyListSigner})
		if err != nil || got != tc.status {
			t.Fatalf("tenant %s signed list: %v, %v, want %v", tc.name, got, err, tc.status)
		}
	}
}

// Holding a role lock for A allows B to register the same thumbprint.
func checkTenantKeyRoleLock(t *testing.T, schema string, b *sqlstore.DB) {
	t.Helper()
	ctx := t.Context()
	tx, err := postgres.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	in := testInstance("cross-tenant-role")
	if _, err := tx.ExecContext(ctx, sqlstore.PostgresKeyRoleLock, in.KeyThumbprint, schema+".oid4vc_walletprovider_instances"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := b.WalletProviderInstances().Create(ctx, in); err != nil {
		t.Fatalf("tenant B registering a key while tenant A holds its role lock: %v", err)
	}
}

// Holding A's maintenance lock prevents its sweep and allows B's sweep.
func checkTenantSweep(t *testing.T, schema string, a, b *sqlstore.DB) {
	t.Helper()
	ctx := t.Context()
	now := time.Now()
	for _, d := range []*sqlstore.DB{a, b} {
		if err := d.Notifications().Issue(ctx, "expired", issuer.NotificationRecord{ExpiresAt: now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := postgres.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.pg_advisory_xact_lock(1937204581, pg_catalog.hashtext($1))", schema); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Sweep(ctx, now); n != 0 || err != nil {
		t.Fatalf("tenant A with its sweep lock held: %d, %v", n, err)
	}
	if n, err := b.Sweep(ctx, now); n != 1 || err != nil {
		t.Fatalf("tenant B sweep: %d, %v", n, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Sweep(ctx, now); n != 1 || err != nil {
		t.Fatalf("tenant A after releasing its lock: %d, %v", n, err)
	}
}
