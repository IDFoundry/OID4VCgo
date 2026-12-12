package sqlstore_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/sqlstore"
)

// A recently filled list can retire before PostgreSQL has refreshed its URI
// statistics. Exercise the normal store operation while the statistics still
// describe only its neighbours. Bound the delete independently of setup.
func TestStatusIndexStoreDeleteAfterAnalyze(t *testing.T) {
	if postgres == nil {
		t.Skip("set SQLSTORE_POSTGRES_DSN for the PostgreSQL integration test")
	}
	e := &env{t: t, dialect: sqlstore.Postgres}
	t.Cleanup(e.closeAll)
	d, raw := e.raw()
	ctx := t.Context()
	// Use only this test schema's table. Keep the recorded peer statistics
	// in place while a newly populated list goes through normal retirement.
	if _, err := raw.ExecContext(ctx, "ALTER TABLE oid4vc_status_indices SET (autovacuum_enabled = false)"); err != nil {
		t.Fatal(err)
	}
	add := func(uri string, rows int) {
		t.Helper()
		for first := 0; first < rows; first += 500 {
			_, err := raw.ExecContext(ctx, "INSERT INTO oid4vc_status_indices (uri, idx) SELECT $1, i FROM generate_series($2::bigint, $3::bigint) AS i", uri, first, min(first+500, rows)-1)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	peer := func(i int) string { return fmt.Sprintf("https://lists.example/peer/%d", i) }
	const peerCount, peerSize = 4, 12500
	for i := range peerCount {
		add(peer(i), peerSize)
	}
	if _, err := raw.ExecContext(ctx, "ANALYZE oid4vc_status_indices"); err != nil {
		t.Fatal(err)
	}
	const target, size = "https://lists.example/retired", 50000
	add(target, size)
	var stats string
	err := raw.QueryRowContext(ctx, "SELECT most_common_vals::text FROM pg_stats WHERE schemaname = current_schema() AND tablename = 'oid4vc_status_indices' AND attname = 'uri'").Scan(&stats)
	if err != nil || strings.Contains(stats, target) {
		t.Fatalf("unexpected list statistics %q, error %v", stats, err)
	}
	for i := range peerCount {
		if !strings.Contains(stats, peer(i)) {
			t.Fatalf("missing peer %d in sampled statistics %q", i, stats)
		}
	}
	store := d.StatusIndices()
	check := func(uri string, want int) {
		t.Helper()
		var rows int
		if err := raw.QueryRowContext(ctx, "SELECT COUNT(*) FROM oid4vc_status_indices WHERE uri = $1", uri).Scan(&rows); err != nil || rows != want {
			t.Fatalf("%s physical rows = %d, %v, want %d", uri, rows, err, want)
		}
		if reserved, err := store.Reserved(ctx, uri); err != nil || reserved != want {
			t.Fatalf("%s reserved = %d, %v, want %d", uri, reserved, err, want)
		}
	}
	check(target, size)
	retirement, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := store.Delete(retirement, target); err != nil {
		t.Fatal(err)
	}
	check(target, 0)
	if n := countShards(t, e.dialect, raw, target); n != 0 {
		t.Fatalf("retired list left %d count shards", n)
	}
	for i := range peerCount {
		check(peer(i), peerSize)
	}
}
