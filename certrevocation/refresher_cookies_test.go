package certrevocation_test

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"testing"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
)

// A cookie a distribution point sets on one fetch isn't sent back on
// the next, whatever jar the client given has: the point can't
// recognise this process across its fetches by one.
func TestRefresher_DropsCookieJar(t *testing.T) {
	p := newPKI(t)
	list := numbered(t, p.inter, p.interKey, 1, 0)
	var mu sync.Mutex
	var cookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "track", Value: "rp-42"})
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(list.Raw)
	}))
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	r := newRefresher(t, certrevocation.RefresherConfig{
		URLs: []string{srv.URL + "/inter.crl"}, Issuers: []*x509.Certificate{p.inter}, HTTPClient: client,
	})
	for range 2 {
		if err := r.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cookies) != 2 || cookies[0] != "" || cookies[1] != "" {
		t.Errorf("Cookie headers sent: %q, want none", cookies)
	}
	if client.Jar == nil {
		t.Error("the caller's client lost its jar")
	}
}
