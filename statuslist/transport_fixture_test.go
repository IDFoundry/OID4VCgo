//go:build conformance_fixture

package statuslist

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func TestLoopbackFixture(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		otherHits.Add(1)
	}))
	defer other.Close()
	publisher := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL+"/list", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", TokenMediaType)
		_, _ = io.WriteString(w, "fixture list")
	}))
	defer publisher.Close()
	base := Fetcher{HTTP: publisher.Client()}
	f, err := base.WithLoopbackFixture(publisher.URL)
	if err != nil || !f.HardenedForProduction() {
		t.Fatalf("fixture configuration = %v, hardened = %t", err, f.HardenedForProduction())
	}
	if body, err := f.Fetch(t.Context(), publisher.URL+"/list", TokenMediaType); err != nil || string(body) != "fixture list" {
		t.Fatalf("fixture list = %q, %v", body, err)
	}
	for _, uri := range []string{other.URL + "/list", publisher.URL + "/redirect"} {
		if _, err := f.Fetch(t.Context(), uri, TokenMediaType); err == nil || !strings.Contains(err.Error(), "not a public address") {
			t.Errorf("fetch %s = %v, want address refusal", uri, err)
		}
	}
	if otherHits.Load() != 0 {
		t.Error("the unconfigured listener received a request")
	}
	if _, err := base.Fetch(t.Context(), publisher.URL, TokenMediaType); err == nil {
		t.Error("configuring a fixture changed the original fetcher")
	}
	for _, origin := range []string{"http://localhost:443", "https://localhost", "https://localhost:0", "https://localhost:65536", "https://remote.test:443", "https://user@localhost:443", publisher.URL + "/list"} {
		if _, err := base.WithLoopbackFixture(origin); err == nil {
			t.Errorf("accepted fixture origin %q", origin)
		}
	}
	for _, cfg := range []Fetcher{{}, {HTTP: publisher.Client(), AllowLoopback: true}, {HTTP: publisher.Client(), AllowProxy: true}} {
		if _, err := cfg.WithLoopbackFixture(publisher.URL); err == nil {
			t.Error("accepted a fixture without verified TLS roots and address restrictions")
		}
	}
	wrongTrust := Fetcher{HTTP: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}}}}
	untrusted, err := wrongTrust.WithLoopbackFixture(publisher.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Fetch(t.Context(), publisher.URL, TokenMediaType); err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("untrusted fixture = %v, want TLS refusal", err)
	}
}

// Even the exact configured origin must present a certificate for its hostname.
func TestLoopbackFixtureChecksTLSName(t *testing.T) {
	cert, key := testcert.SelfSignedLeaf(t, "different.test")
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}}}
	srv.StartTLS()
	defer srv.Close()
	f, err := (Fetcher{HTTP: srv.Client()}).WithLoopbackFixture(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Fetch(t.Context(), srv.URL, TokenMediaType)
	var nameError x509.HostnameError
	if !errors.As(err, &nameError) {
		t.Fatalf("fetch = %v, want a TLS hostname error", err)
	}
}
