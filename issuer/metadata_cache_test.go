package issuer_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

type metadataTestSigner struct {
	crypto.Signer
	calls  atomic.Int32
	before func() error
}

func (s *metadataTestSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls.Add(1)
	if s.before != nil {
		if err := s.before(); err != nil {
			return nil, err
		}
	}
	return s.Signer.Sign(r, digest, opts)
}

func refreshHandler(t *testing.T, cfg issuer.MetadataSigner) http.Handler {
	t.Helper()
	deps := validDependencies(t)
	deps.Clock = issuer.ClockFunc(time.Now)
	h, err := issuer.NewMetadataHandler(newTestIssuer(t, validConfig(t), deps), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func fetchSignedMetadata(ctx context.Context, h http.Handler) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/.well-known/openid-credential-issuer", nil)
	r.Header.Set("Accept", "application/jwt")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMetadataRefreshBackoffAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, cert := testSignerAndCert(t)
		s := &metadataTestSigner{Signer: key}
		unavailable := errors.New("test signer unavailable")
		type requestID struct{}
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), requestID{}, "first"))
		var reported []error
		var origin *http.Request
		h := refreshHandler(t, issuer.MetadataSigner{Signer: s, Alg: oid4vci.ES256, Certificate: cert,
			Refresh: time.Minute, MaxStale: 2 * time.Second, OnError: func(r *http.Request, err error) {
				origin, reported = r, append(reported, err)
			}})
		original := fetchSignedMetadata(t.Context(), h).Body.String()
		initial := s.calls.Load()
		gate := make(chan struct{})
		s.before = func() error { <-gate; return unavailable }
		time.Sleep(time.Minute)
		if w := fetchSignedMetadata(ctx, h); w.Body.String() != original {
			t.Fatal("lost the cached copy on the request that started the refresh")
		}
		cancel()
		for range 6 {
			w := fetchSignedMetadata(t.Context(), h)
			if w.Code != http.StatusOK || w.Body.String() != original {
				t.Fatal("lost the usable signed copy during refresh")
			}
		}
		synctest.Wait()
		if got := s.calls.Load() - initial; got != 1 {
			t.Fatalf("concurrent refreshes = %d, want 1", got)
		}
		close(gate)
		synctest.Wait()
		if len(reported) != 1 || !errors.Is(reported[0], unavailable) {
			t.Fatalf("reported %v, want one signer failure", reported)
		}
		if origin.Context().Err() != nil || origin.Context().Value(requestID{}) != "first" || origin.Body != http.NoBody {
			t.Fatal("signer failure lost the originating request context or retained its body")
		}
		if got := fetchSignedMetadata(t.Context(), h).Body.String(); got != original {
			t.Fatal("failed refresh replaced the usable signed copy")
		}
		time.Sleep(2 * time.Second)
		if w := fetchSignedMetadata(t.Context(), h); w.Code != http.StatusInternalServerError || w.Body.String() != "server_error\n" {
			t.Fatalf("freshness limit: HTTP %d, body %q", w.Code, w.Body.String())
		}
		if s.calls.Load() != initial+1 || len(reported) != 1 {
			t.Fatal("retried or reported the failure again during backoff")
		}
		s.before = nil
		time.Sleep(3 * time.Second)
		w := fetchSignedMetadata(t.Context(), h)
		if w.Code != http.StatusOK || w.Body.String() == original || s.calls.Load() != initial+2 {
			t.Fatalf("recovery: HTTP %d, refresh attempts %d", w.Code, s.calls.Load()-initial)
		}
	})
}

func TestMetadataRefreshWaitersCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, cert := testSignerAndCert(t)
		s := &metadataTestSigner{Signer: key}
		h := refreshHandler(t, issuer.MetadataSigner{Signer: s, Alg: oid4vci.ES256, Certificate: cert, Refresh: time.Minute})
		original := fetchSignedMetadata(t.Context(), h).Body.String()
		initial := s.calls.Load()
		gate := make(chan struct{})
		s.before = func() error { <-gate; return nil }
		time.Sleep(time.Minute)
		request := func(ctx context.Context) <-chan *httptest.ResponseRecorder {
			result := make(chan *httptest.ResponseRecorder, 1)
			go func() { result <- fetchSignedMetadata(ctx, h) }()
			return result
		}
		first, cancelFirst := context.WithCancel(t.Context())
		starter := request(first)
		synctest.Wait()
		second, cancelSecond := context.WithCancel(t.Context())
		follower, remaining := request(second), request(t.Context())
		synctest.Wait()
		cancelFirst()
		cancelSecond()
		for _, ch := range []<-chan *httptest.ResponseRecorder{starter, follower} {
			if w := <-ch; w.Body.String() == original {
				t.Fatal("served an over-age copy to a canceled waiter")
			}
		}
		select {
		case <-remaining:
			t.Fatal("remaining request returned before the signer completed")
		default:
		}
		close(gate)
		w := <-remaining
		if w.Code != http.StatusOK || w.Body.String() == original || s.calls.Load() != initial+1 {
			t.Fatalf("shared refresh: HTTP %d, attempts %d", w.Code, s.calls.Load()-initial)
		}
	})
}

func TestMetadataFallbackValidity(t *testing.T) {
	for _, limit := range []string{"JWT exp", "freshness", "leaf", "intermediate"} {
		t.Run(limit, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(750 * time.Millisecond)
				now := time.Now()
				cutoff := now.Truncate(time.Second).Add(3 * time.Second)
				root, rootKey := testcert.CA(t, "root")
				caEnd, leafEnd := now.Add(time.Hour), now.Add(time.Hour)
				lifetime, maxStale := time.Minute, time.Minute
				switch limit {
				case "JWT exp":
					lifetime = 3 * time.Second
				case "freshness":
					maxStale = 2 * time.Second
				case "leaf":
					leafEnd = cutoff
				case "intermediate":
					caEnd = cutoff
				}
				mid, midKey := testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "intermediate"},
					IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotAfter: caEnd}, root, rootKey)
				leaf, key := testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "metadata"},
					KeyUsage: x509.KeyUsageDigitalSignature, NotAfter: leafEnd}, mid, midKey)
				s := &metadataTestSigner{Signer: key}
				h := refreshHandler(t, issuer.MetadataSigner{Signer: s, Alg: oid4vci.ES256, Certificate: leaf,
					Intermediates: []*x509.Certificate{mid}, Refresh: time.Second, Lifetime: lifetime, MaxStale: maxStale})
				original := fetchSignedMetadata(t.Context(), h).Body.String()
				s.before = func() error { return errors.New("offline") }
				time.Sleep(time.Second)
				_ = fetchSignedMetadata(t.Context(), h)
				synctest.Wait()
				time.Sleep(time.Until(cutoff) - time.Nanosecond)
				if w := fetchSignedMetadata(t.Context(), h); w.Code != http.StatusOK || w.Body.String() != original {
					t.Fatal("lost the cached copy before its validity boundary")
				}
				time.Sleep(time.Nanosecond)
				if limit == "leaf" || limit == "intermediate" {
					if w := fetchSignedMetadata(t.Context(), h); w.Code != http.StatusOK || w.Body.String() != original {
						t.Fatal("certificate NotAfter is inclusive")
					}
					time.Sleep(time.Nanosecond)
				}
				if w := fetchSignedMetadata(t.Context(), h); w.Code != http.StatusInternalServerError || w.Body.String() != "server_error\n" {
					t.Fatalf("after validity boundary: HTTP %d, body %q", w.Code, w.Body.String())
				}
			})
		})
	}
}

func TestMetadataRefreshDiscardsUnusableSignature(t *testing.T) {
	for _, failure := range []string{"JWT expires during signing", "signer panics"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key, cert := testSignerAndCert(t)
				s := &metadataTestSigner{Signer: key}
				h := refreshHandler(t, issuer.MetadataSigner{Signer: s, Alg: oid4vci.ES256, Certificate: cert,
					Refresh: time.Second, Lifetime: 3 * time.Second})
				initial := fetchSignedMetadata(t.Context(), h).Body.String()
				time.Sleep(3 * time.Second)
				s.before = func() error {
					if failure == "signer panics" {
						panic("test signer offline")
					}
					time.Sleep(3 * time.Second)
					return nil
				}
				if w := fetchSignedMetadata(t.Context(), h); w.Code != http.StatusInternalServerError || w.Body.String() != "server_error\n" {
					t.Fatalf("unusable signature: HTTP %d, body %q", w.Code, w.Body.String())
				}
				s.before = nil
				time.Sleep(time.Second)
				if w := fetchSignedMetadata(t.Context(), h); w.Code != http.StatusOK || w.Body.String() == initial {
					t.Fatal("failed refresh prevented recovery")
				}
			})
		})
	}
}
