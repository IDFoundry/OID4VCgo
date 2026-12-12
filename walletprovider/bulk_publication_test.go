package walletprovider

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

func TestBulkPublicationGroupsListWrites(t *testing.T) {
	synctest.Test(t, testBulkPublicationGroupsListWrites)
}

func testBulkPublicationGroupsListWrites(t *testing.T) {
	ca, caKey := testcert.CA(t, "status CA")
	cert, key := testcert.Leaf(t, "status signer", ca, caKey)
	const uri = "https://provider.example/list"
	var builds int
	pub := &statuslist.Publisher{URI: uri, Signer: key, Chain: []*x509.Certificate{cert}, Statuses: func(context.Context) ([]uint8, error) { builds++; return []uint8{0}, nil }}
	l := &statusLists{publishers: map[string]servedList{uri: {pub: pub}}}
	fetch := func() {
		t.Helper()
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/list", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
	}
	fetch()
	ctx, finish := l.batchInvalidations(t.Context())
	for range 8 {
		l.statusChanged(ctx, uri)
		fetch()
	}
	if builds != 1 {
		t.Fatalf("signed %d times while batching", builds)
	}
	l.statusChanged(t.Context(), uri)
	fetch()
	if builds != 2 {
		t.Fatal("ordinary revocation did not invalidate immediately")
	}
	time.Sleep(statuslist.DefaultTokensCheck)
	synctest.Wait()
	fetch()
	if builds != 3 {
		t.Fatalf("signed %d times at the bulk publication deadline", builds)
	}
	l.statusChanged(ctx, uri)
	finish()
	fetch()
	if builds != 4 {
		t.Fatalf("signed %d times after flush", builds)
	}
}
