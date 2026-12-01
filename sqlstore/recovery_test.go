package sqlstore_test

import (
	"errors"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/issuer"
	"github.com/idfoundry/oid4vcgo/statuslist"
)

// Exercise the logical restore in DEPLOYING.md on a separate database.
// All writes are stopped while taking the backup and during reconciliation.
func TestRestoreAndReconcileIssuance(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		e.opts.Sealer, e.opts.SealContext = testSealer(t), "issuer-one"
		live, source := e.raw()
		restored, target := e.raw()
		const code = "issued-before-backup"
		if err := live.PreAuthorizedCodes().Issue(ctx, code, issuer.PreAuthorizedCodeRecord{
			Owner: "issuer-one", ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if err := live.StatusIndices().Reserve(ctx, statusListA, 7); err != nil {
			t.Fatal(err)
		}

		// Copy the application rows at the backup point. Each schema's
		// own triggers maintain its reservation counts.
		copyRow(t, e.dialect, source, target, "oid4vc_issuer_pre_authorized_codes", code)
		var uri string
		var index, value int64
		if err := source.QueryRowContext(ctx, "SELECT uri, idx, status FROM oid4vc_status_indices").Scan(&uri, &index, &value); err != nil {
			t.Fatal(err)
		}
		if _, err := target.ExecContext(ctx, "INSERT INTO oid4vc_status_indices (uri, idx, status) VALUES ($1, $2, $3)", uri, index, value); err != nil {
			t.Fatal(err)
		}

		// Independent issuance records include a reservation and both
		// status changes committed after the backup.
		type entry struct {
			idx    uint64
			status statuslist.StatusType
		}
		var journal []entry
		if err := live.StatusIndices().Reserve(ctx, statusListA, 12); err != nil {
			t.Fatal(err)
		}
		for _, change := range []entry{{7, statuslist.StatusInvalid}, {12, statuslist.StatusSuspended}} {
			if err := live.StatusIndices().SetStatus(ctx, statusListA, change.idx, change.status); err != nil {
				t.Fatal(err)
			}
			journal = append(journal, change)
		}
		if _, _, err := live.PreAuthorizedCodes().Consume(ctx, code, "", 0, nil); err != nil {
			t.Fatal(err)
		}

		// Replay twice to exercise a restart during recovery.
		for range 2 {
			for _, change := range journal {
				if err := restored.StatusIndices().Reserve(ctx, statusListA, change.idx); err != nil && !errors.Is(err, statuslist.ErrIndexTaken) {
					t.Fatal(err)
				}
				if err := restored.StatusIndices().SetStatus(ctx, statusListA, change.idx, change.status); err != nil {
					t.Fatal(err)
				}
			}
			if err := restored.PreAuthorizedCodes().Invalidate(ctx, code); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := restored.PreAuthorizedCodes().Consume(ctx, code, "", 0, nil); !errors.Is(err, issuer.ErrPreAuthorizedCodeUnknown) {
			t.Fatalf("outstanding code after restore and reconciliation: %v", err)
		}
		if count, err := restored.StatusIndices().Reserved(ctx, statusListA); err != nil || count != 2 {
			t.Fatalf("restored reservations: %d, %v", count, err)
		}
		for _, change := range journal {
			if got, err := restored.StatusIndices().Status(ctx, statusListA, change.idx); err != nil || got != change.status {
				t.Fatalf("restored status for %d: %v, %v", change.idx, got, err)
			}
		}
		allocator := statuslist.Allocator{Store: restored.StatusIndices(), Lists: []statuslist.AllocatorList{{URI: statusListB, Size: 128}}}
		ref, err := allocator.Allocate(ctx)
		if err != nil || ref.URI != statusListB {
			t.Fatalf("first allocation after restore: %+v, %v", ref, err)
		}
	})
}
