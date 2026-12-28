package wallet_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/fapihttp"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

// A client from fapihttp.NewHTTPClient, as Dependencies.HTTP documents, has
// no Timeout of its own. The requests the Wallet sends through it
// directly, not through its fetcher (an Authorization Response), still end
// after Config.Fetch.RequestTimeout when the server stalls, not only
// when ctx does.
func TestNew_GivenClientTimesOutAfterRequestTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// Never finish the body, even after the Wallet has given up and
		// closed its connection. A handler that returned then would have
		// the server end the body, and a Wallet that reads that ending
		// before its connection has gone has a whole, empty reply: no
		// error, about once in 500 requests.
		<-release
	}))
	defer srv.Close()
	defer close(release)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	hc, err := fapihttp.NewHTTPClient(fapihttp.TransportConfig{DialTimeout: time.Second, TLSHandshakeTimeout: time.Second, RootCAs: roots, AllowLoopbackHosts: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(wallet.Config{
		Assurance: wallet.AssuranceDevelopment, ProofSigningAlg: "ES256",
		Fetch: fapihttp.FetcherConfig{MaxResponseBytes: 1 << 20, RequestTimeout: 200 * time.Millisecond, AllowLoopbackHosts: true},
	}, wallet.Dependencies{HTTP: hc, Clock: wallet.ClockFunc(time.Now), Random: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	if hc.Timeout != 0 {
		t.Fatalf("the given client's Timeout was changed to %v", hc.Timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err = w.SubmitDirectPostResponse(ctx, srv.URL+"/response", "the-jwe")
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("SubmitDirectPostResponse = %v, want a timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("returned after %v, want about Fetch.RequestTimeout", elapsed)
	}
}
