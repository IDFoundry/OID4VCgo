package listhttp_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.idfoundry.dev/oid4vcgo/identifierlist"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

type listPublisher interface {
	http.Handler
	Invalidate()
}

func publisherFor(t *testing.T, media string, end time.Time, ttl time.Duration, load func() error, report func(*http.Request, error)) listPublisher {
	t.Helper()
	ca, caKey := testcert.CA(t, "list root")
	mid, midKey := testcert.Issue(t, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotAfter: end}, ca, caKey)
	leaf, key := testcert.Leaf(t, "list signer", mid, midKey)
	chain := []*x509.Certificate{leaf, mid}
	const uri = "https://issuer.example/list"
	if media == identifierlist.MediaType {
		return &identifierlist.Publisher{URI: uri, Signer: key, Chain: chain, CacheFor: 10 * time.Second, MaxStale: 4 * time.Second, TTL: ttl,
			Identifiers: func(context.Context) ([][]byte, error) { return nil, load() }, OnError: report}
	}
	return &statuslist.Publisher{URI: uri, Signer: key, Chain: chain, CacheFor: 10 * time.Second, MaxStale: 4 * time.Second, TTL: ttl,
		Statuses: func(context.Context) ([]uint8, error) { return []uint8{0, 1}, load() }, OnError: report}
}

func requestList(p listPublisher, media, tag string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/list", nil)
	r.Header.Set("Accept", media)
	if tag != "" {
		r.Header.Set("If-None-Match", tag)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

func TestPublishersBoundRefresh(t *testing.T) {
	for _, media := range []string{statuslist.TokenMediaType, statuslist.CWTTokenMediaType, identifierlist.MediaType} {
		t.Run(media, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				unblock := make(chan struct{})
				finish := sync.OnceFunc(func() { close(unblock) })
				defer finish()
				var calls atomic.Int32
				var offline atomic.Bool
				offline.Store(true)
				unavailable := errors.New("signer offline")
				failures := make(chan error, 8)
				p := publisherFor(t, media, time.Now().Add(time.Hour), time.Minute, func() error {
					if calls.Add(1) == 2 {
						<-unblock
					}
					if calls.Load() > 1 && offline.Load() {
						return unavailable
					}
					return nil
				}, func(r *http.Request, err error) {
					if r.URL.Path != "/list" {
						t.Errorf("refresh request path %q", r.URL.Path)
					}
					failures <- err
				})
				first := requestList(p, media, "")
				if first.Code != http.StatusOK || first.Header().Get("Cache-Control") != "public, max-age=14" {
					t.Fatalf("first response: %d, %v", first.Code, first.Header())
				}
				tag := first.Header().Get("ETag")
				time.Sleep(10 * time.Second)
				if next := requestList(p, media, tag); next.Code != http.StatusNotModified || next.Header().Get("Cache-Control") != "public, max-age=4" {
					t.Fatalf("refreshing: %d, %v", next.Code, next.Header())
				}
				time.Sleep(3500 * time.Millisecond)
				if next := requestList(p, media, ""); next.Code != http.StatusOK || next.Body.String() != first.Body.String() || next.Header().Get("Cache-Control") != "public, max-age=0" {
					t.Fatalf("before deadline: %d, %v", next.Code, next.Header())
				}
				if n := calls.Load(); n != 2 {
					t.Fatalf("signing calls with refresh in flight = %d", n)
				}
				finish()
				synctest.Wait()
				select {
				case err := <-failures:
					if !errors.Is(err, unavailable) {
						t.Fatal(err)
					}
				default:
					t.Fatal("background error was not reported")
				}
				if next := requestList(p, media, tag); next.Code != http.StatusNotModified || calls.Load() != 2 {
					t.Fatalf("after failed refresh: %d, calls %d", next.Code, calls.Load())
				}
				time.Sleep(500 * time.Millisecond)
				if next := requestList(p, media, tag); next.Code != http.StatusInternalServerError {
					t.Fatalf("at deadline: %d", next.Code)
				}
				offline.Store(false)
				if next := requestList(p, media, tag); next.Code != http.StatusOK || next.Header().Get("ETag") == tag {
					t.Fatalf("after signer recovery: %d, %v", next.Code, next.Header())
				}
				p.Invalidate()
				offline.Store(true)
				if next := requestList(p, media, ""); next.Code != http.StatusInternalServerError {
					t.Fatalf("after invalidation: %d", next.Code)
				}
			})
		})
	}
}

func TestPublisherGraceStopsAtCertificateExpiry(t *testing.T) {
	for _, media := range []string{statuslist.TokenMediaType, statuslist.CWTTokenMediaType, identifierlist.MediaType} {
		t.Run(media, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := publisherFor(t, media, time.Now().Add(12*time.Second), time.Minute, func() error { return nil }, nil)
				first := requestList(p, media, "")
				if first.Code != http.StatusOK || first.Header().Get("Cache-Control") != "public, max-age=12" {
					t.Fatalf("response: %d, %v", first.Code, first.Header())
				}
				time.Sleep(12*time.Second + time.Nanosecond)
				if w := requestList(p, media, first.Header().Get("ETag")); w.Code != http.StatusInternalServerError {
					t.Fatalf("past intermediate expiry: %d", w.Code)
				}
			})
		})
	}
}

func TestPublisherBoundedRefreshWithoutTTL(t *testing.T) {
	p := publisherFor(t, identifierlist.MediaType, time.Now().Add(time.Hour), 0, func() error { return nil }, nil)
	fresh := requestList(p, identifierlist.MediaType, "")
	conditional := requestList(p, identifierlist.MediaType, fresh.Header().Get("ETag"))
	if fresh.Code != http.StatusOK || conditional.Code != http.StatusNotModified {
		t.Fatalf("responses %d, %d", fresh.Code, conditional.Code)
	}
	for _, r := range []*httptest.ResponseRecorder{fresh, conditional} {
		if v := r.Header().Get("Cache-Control"); v != "no-cache" {
			t.Errorf("Cache-Control = %q", v)
		}
	}
}
