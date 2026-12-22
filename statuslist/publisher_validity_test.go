package statuslist_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist/statuslisttest"
)

type observedListSigner struct {
	crypto.Signer
	calls int
}

func TestPublisherCertificateBoundExpiryAcrossReplicas(t *testing.T) {
	root, rootKey := testcert.CA(t, "root")
	leaf, key := testcert.Leaf(t, "list", root, rootKey)
	now := leaf.NotAfter.Add(-15 * time.Second)
	store := statuslisttest.NewMemoryTokenStore()
	newPublisher := func(bounded bool) *statuslist.Publisher {
		return &statuslist.Publisher{
			URI: sharedListURI, Chain: []*x509.Certificate{leaf}, Signer: key,
			Statuses: func(context.Context) ([]uint8, error) { return []uint8{0}, nil },
			Clock:    oid4vci.ClockFunc(func() time.Time { return now }), Tokens: store, TTL: time.Minute,
			Lifetime: time.Hour, BoundExpiryToCertificate: bounded,
		}
	}
	serve := func(p *statuslist.Publisher, want int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != want {
			t.Fatalf("HTTP %d, want %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	for _, bounded := range []bool{false, true, true} {
		token := serve(newPublisher(bounded), http.StatusOK)
		claims, err := statuslist.VerifyToken(string(token), key.Public(), oid4vci.ES256, statuslist.VerifyOptions{Clock: oid4vci.ClockFunc(func() time.Time { return now })})
		if err != nil {
			t.Fatal(err)
		}
		wantExp, wantTTL := now.Add(time.Hour).Unix(), int64(60)
		if bounded {
			wantExp, wantTTL = leaf.NotAfter.Unix(), 15
		}
		if claims.Exp == nil || *claims.Exp != wantExp || claims.TTL == nil || *claims.TTL != wantTTL {
			t.Fatalf("bounded=%v claims %+v, want exp=%d ttl=%d", bounded, claims, wantExp, wantTTL)
		}
	}
	now = leaf.NotAfter
	serve(newPublisher(true), http.StatusInternalServerError)
	if _, err := newPublisher(true).Token(t.Context(), true); err == nil {
		t.Fatal("signed a CWT with no remaining lifetime")
	}
}

func (s *observedListSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls++
	return s.Signer.Sign(random, digest, opts)
}

func TestPublisherCertificateExpiresWhileReadingStatuses(t *testing.T) {
	root, rootKey := testcert.CA(t, "root")
	leaf, key := testcert.Leaf(t, "status", root, rootKey)
	for _, cwt := range []bool{false, true} {
		now := leaf.NotAfter.Add(-time.Second)
		signer := &observedListSigner{Signer: key}
		p := &statuslist.Publisher{
			URI: sharedListURI, Signer: signer, Chain: []*x509.Certificate{leaf},
			Clock: oid4vci.ClockFunc(func() time.Time { return now }),
			Statuses: func(context.Context) ([]uint8, error) {
				now = leaf.NotAfter.Add(time.Nanosecond)
				return []uint8{0}, nil
			},
		}
		if _, err := p.Token(t.Context(), cwt); err == nil || signer.calls != 0 {
			t.Fatalf("cwt=%t after expiry: error %v, signature calls %d", cwt, err, signer.calls)
		}
	}
}

func TestPublisherSigningChainRenewal(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	root, rootKey := testcert.CA(t, "root")
	mid, midKey := testcert.Issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "status CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: start.Add(10 * time.Second),
	}, root, rootKey)
	leaf, key := testcert.Leaf(t, "status", mid, midKey)
	// Renew only the intermediate. Both chains carry the same leaf.
	template := *mid
	template.NotAfter = start.Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &template, root, mid.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{statuslist.TokenMediaType, statuslist.CWTTokenMediaType} {
		t.Run(form, func(t *testing.T) {
			now := start
			store := statuslisttest.NewMemoryTokenStore()
			publisher := func(intermediate *x509.Certificate) *statuslist.Publisher {
				return &statuslist.Publisher{
					URI: sharedListURI, Signer: key, Chain: []*x509.Certificate{leaf, intermediate},
					Statuses: func(context.Context) ([]uint8, error) { return []uint8{0}, nil },
					Clock:    oid4vci.ClockFunc(func() time.Time { return now }), Tokens: store, TokensCheck: time.Minute, TTL: time.Minute,
				}
			}
			get := func(p *statuslist.Publisher, etag string, want int) http.Header {
				t.Helper()
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("Accept", form)
				req.Header.Set("If-None-Match", etag)
				w := httptest.NewRecorder()
				p.ServeHTTP(w, req)
				if w.Code != want {
					t.Fatalf("at %s: HTTP %d, want %d", now, w.Code, want)
				}
				return w.Header()
			}
			old := publisher(mid)
			headers := get(old, "", http.StatusOK)
			tag := headers.Get("ETag")
			if tag == "" || headers.Get("Cache-Control") != "public, max-age=10" {
				t.Fatalf("initial response headers: %v", headers)
			}
			// A fresh replica must not reuse this still-fresh token after
			// the intermediate changes, even before either chain expires.
			next := publisher(renewed)
			get(next, tag, http.StatusOK)
			now = mid.NotAfter
			get(old, tag, http.StatusNotModified)
			now = now.Add(time.Nanosecond)
			get(old, tag, http.StatusInternalServerError)
			get(publisher(mid), tag, http.StatusInternalServerError)
			if _, err := old.Token(t.Context(), form == statuslist.CWTTokenMediaType); err == nil {
				t.Fatal("Token accepted an expired intermediate")
			}
			get(next, "", http.StatusOK)
		})
	}
}
