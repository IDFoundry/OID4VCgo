package issuerapp

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/storage"
)

func TestHostedAuthorizationSweep(t *testing.T) {
	dir := t.TempDir()
	db, sealer, err := OpenDatabase(filepath.Join(dir, "as.db"), filepath.Join(dir, "as.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	s := memoryStores()
	ctx := t.Context()
	if err := s.useAuthorizationDatabase(ctx, db, sealer); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, record := range []struct {
		id     string
		expiry time.Time
	}{{"old", now.Add(-time.Minute)}, {"live", now.Add(time.Hour)}} {
		if err := s.transactions.CreatePAR(ctx, storage.NewPARRecord{Reference: record.id, ClientID: "wallet", Request: []byte("{}"), ExpiresAt: record.expiry}); err != nil {
			t.Fatal(err)
		}
		if err := s.replay.UseOnce(ctx, storage.ReplayUse{Namespace: "test", Digest: sha256.Sum256([]byte(record.id)), ExpiresAt: record.expiry}); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int{2, 1} {
		if want == 1 {
			if err := s.sweep(ctx, now); err != nil {
				t.Fatal(err)
			}
		}
		for _, query := range []string{"SELECT count(*) FROM fapigo_par_requests", "SELECT count(*) FROM fapigo_replay"} {
			var got int
			if err := db.QueryRowContext(ctx, query).Scan(&got); err != nil || got != want {
				t.Fatalf("%s: got %d, want %d, error %v", query, got, want, err)
			}
		}
	}
}
