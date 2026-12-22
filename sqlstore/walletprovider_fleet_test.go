package sqlstore_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/walletprovidertest"
)

// TestLargeProviderRevocation is an opt-in operational measurement using
// synthetic instances and live status-list publishers on independent pools.
func TestLargeProviderRevocation(t *testing.T) {
	if os.Getenv("OID4VCGO_FLEET_TEST") != "1" {
		t.Skip("set OID4VCGO_FLEET_TEST=1 to run the 50,000-instance drill")
	}
	forEachDialect(t, func(t *testing.T, e *env) { exerciseProviderFleet(t, e, 50, 1000) })
}

func TestProviderFleetVisibility(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) { exerciseProviderFleet(t, e, 2, 4) })
}

func exerciseProviderFleet(t *testing.T, e *env, pages, perPage int) {
	t.Helper()
	ctx := t.Context()
	open := e.storage()
	db, servingDB := open(), open()
	f := newRevocationFleet(t)
	f.now = f.now.Truncate(time.Minute).Add(2*time.Minute + time.Second)
	f.cfg.StatusListTTL = 2 * time.Second
	startedClock := time.Now()
	replicaClock := func(offset time.Duration) func() time.Time {
		return func() time.Time { return f.now.Add(time.Since(startedClock)).Add(offset) }
	}
	startReplica := func(storage *sqlstore.DB, clock func() time.Time) *walletprovider.Provider {
		deps := f.stores(storage)
		deps.Clock = oid4vci.ClockFunc(clock)
		p, err := walletprovider.NewContext(ctx, f.cfg, deps)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	servingTime := replicaClock(-time.Second)
	job, server := startReplica(db, replicaClock(0)), startReplica(servingDB, servingTime)
	version := uint64(7)
	rule := walletprovider.RevocationRule{EvidenceKind: walletprovidertest.FakeKind, AppID: "fleet.test", AppVersion: &version}
	uris := make([]string, pages)
	for page := range pages {
		uris[page] = fmt.Sprintf("%s/%d/%d", f.cfg.StatusListBaseURI, f.now.Truncate(f.cfg.StatusListPeriod).Unix(), page)
		seedFleetPage(t, db, f.now, uris[page], page*perPage, perPage, rule)
	}
	started := time.Now()
	if err := db.WalletProviderInstances().SetRevocationRule(ctx, f.cfg.Identifier, rule, true); err != nil {
		t.Fatal(err)
	}
	var after string
	var done int
	var slowestPage, slowestPublication time.Duration
	for page, uri := range uris {
		// Exercise a warm publisher on the serving replica for each page.
		before := readFleetPage(t, server, f, uri, servingTime)
		if value, err := before.Status(0); err != nil || statuslist.StatusType(value) != statuslist.StatusValid {
			t.Fatalf("before revocation, %s index 0: %d, %v", uri, value, err)
		}
		pageStart := time.Now()
		result, err := job.RevokeWherePage(ctx, walletprovider.RevocationBatch{After: after, Limit: perPage, Workers: 8}, rule.Matches, "retired test build")
		if err != nil || result.Revoked != perPage || result.After <= after {
			t.Fatalf("page %d after %q: %+v, %v", page, after, result, err)
		}
		after = result.After
		done += result.Revoked
		committed := time.Now()
		for !fleetPageInvalid(t, readFleetPage(t, server, f, uri, servingTime), perPage) {
			if time.Since(committed) > f.cfg.StatusListTTL+5*time.Second {
				t.Fatalf("%s still served old statuses after the publication bound", uri)
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		}
		slowestPublication = max(slowestPublication, time.Since(committed))
		slowestPage = max(slowestPage, time.Since(pageStart))
		if page == 0 {
			job = startReplica(open(), replicaClock(0))
		}
		if (page+1)%10 == 0 {
			t.Logf("revoked=%d remaining=%d elapsed=%s", done, pages*perPage-done, time.Since(started))
		}
	}
	visible := time.Since(started)
	last, err := job.RevokeWherePage(ctx, walletprovider.RevocationBatch{After: after, Limit: perPage}, rule.Matches, "")
	if err != nil || !last.Done || last.Revoked != 0 {
		t.Fatalf("end of incident: %+v, %v", last, err)
	}
	repaired, err := job.FinishTransitions(ctx)
	if err != nil || repaired != 0 {
		t.Fatalf("unfinished transitions after the wave: %d, %v", repaired, err)
	}
	t.Logf("instances=%d throughput=%.1f/s backlog=0 incident_to_last_signed_check=%s max_page_to_signed_check=%s max_commit_to_signed_check=%s", done, float64(done)/visible.Seconds(), visible, slowestPage, slowestPublication)
}

func seedFleetPage(t *testing.T, db *sqlstore.DB, now time.Time, uri string, first, count int, rule walletprovider.RevocationRule) {
	t.Helper()
	ctx := t.Context()
	idxs := make([]uint64, count)
	for i := range idxs {
		idxs[i] = uint64(i)
	}
	reserved, err := db.StatusIndices().ReserveEach(ctx, uri, idxs)
	if err != nil || len(reserved) != count {
		t.Fatalf("reserve %s: %d, %v", uri, len(reserved), err)
	}
	for i := range count {
		in := testInstance(fmt.Sprintf("fleet-%05d", first+i))
		in.Evidence = walletprovider.EvidenceSummary{Kind: rule.EvidenceKind, AppID: rule.AppID, AppVersion: *rule.AppVersion}
		in.KeyStatusesFor, in.LastSeenAt = in.State, now
		in.WalletAttestations, in.AttestationExpiryBound = 1, now.Add(time.Hour)
		if err := db.WalletProviderInstances().Create(ctx, in); err != nil {
			t.Fatal(err)
		}
		key := testInstanceKey("device-"+in.ID, in.ID)
		key.Status = statuslist.StatusListRef{URI: uri, Idx: uint64(i)}
		key.RetainUntil = now.Add(48 * time.Hour)
		if err := db.WalletProviderInstanceKeys().Create(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
}

func readFleetPage(t *testing.T, server *walletprovider.Provider, f *revocationFleet, uri string, now func() time.Time) statuslist.Decoded {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, strings.TrimPrefix(uri, f.cfg.StatusListBaseURI), nil)
	req.Header.Set("Accept", statuslist.TokenMediaType)
	rec := httptest.NewRecorder()
	server.StatusLists().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("published page %s: HTTP %d", uri, rec.Code)
	}
	_, claims, err := statuslist.Check(rec.Body.String(), f.deps.Signer.Public(), oid4vci.ES256, statuslist.StatusListRef{URI: uri}, statuslist.VerifyOptions{Clock: oid4vci.ClockFunc(now)})
	if err != nil {
		t.Fatal(err)
	}
	list, err := claims.StatusList.Decode()
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func fleetPageInvalid(t *testing.T, list statuslist.Decoded, count int) bool {
	t.Helper()
	for i := range count {
		got, err := list.Status(i)
		if err != nil {
			t.Fatal(err)
		}
		if statuslist.StatusType(got) != statuslist.StatusInvalid {
			return false
		}
	}
	return true
}
