package statuslist

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func TestPublisherConsumerFreshness(t *testing.T) {
	ca, caKey := testcert.CA(t, "status CA")
	cert, key := testcert.Leaf(t, "status signer", ca, caKey)
	for _, tc := range []struct {
		name          string
		lifetime, ttl time.Duration
		want          int64
		window        time.Duration
	}{{"default", time.Hour, 0, 300, 30 * time.Second}, {"short lifetime", time.Minute, 0, 60, 30 * time.Second}, {"omitted", time.Hour, -1, 0, 30 * time.Second}, {"explicit", time.Hour, time.Minute, 60, time.Minute}} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Publisher{URI: "https://issuer.example/list", Signer: key, Chain: []*x509.Certificate{cert}, Lifetime: tc.lifetime, TTL: tc.ttl, Statuses: func(context.Context) ([]uint8, error) { return []uint8{0}, nil }}
			if p.cacheWindow() != tc.window {
				t.Fatalf("signing window %v", p.cacheWindow())
			}
			for _, form := range []string{TokenMediaType, CWTTokenMediaType} {
				r := httptest.NewRequest(http.MethodGet, "/list", nil)
				r.Header.Set("Accept", form)
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, r)
				if rec.Code != http.StatusOK {
					t.Fatalf("status %d", rec.Code)
				}
				var c TokenClaims
				var err error
				if form == CWTTokenMediaType {
					c, err = VerifyTokenCWT(rec.Body.Bytes(), &key.PublicKey, -7, VerifyOptions{})
				} else {
					c, err = VerifyToken(rec.Body.String(), &key.PublicKey, "ES256", VerifyOptions{})
				}
				if err != nil {
					t.Fatal(err)
				}
				if tc.want == 0 {
					if c.TTL != nil || rec.Header().Get("Cache-Control") != "" {
						t.Fatal("unexpected cache lifetime")
					}
				} else if c.TTL == nil || *c.TTL != tc.want || rec.Header().Get("Cache-Control") == "" {
					t.Fatalf("ttl=%v, cache policy %q", c.TTL, rec.Header().Get("Cache-Control"))
				}
			}
		})
	}
}

// Token refuses a TTL or Lifetime a token can't carry, and a TTL longer
// than the token lives, rather than failing every request later.
func TestPublisher_RefusesTimesATokenCantCarry(t *testing.T) {
	ca, caKey := testcert.CA(t, "status CA")
	cert, key := testcert.Leaf(t, "status signer", ca, caKey)
	for name, tc := range map[string]struct {
		lifetime, ttl time.Duration
		want          string
	}{
		"sub-second TTL":      {time.Hour, 500 * time.Millisecond, "TTL"},
		"sub-second Lifetime": {500 * time.Millisecond, 0, "Lifetime"},
		"TTL over Lifetime":   {time.Minute, time.Hour, "longer than its Lifetime"},
		"TTL of the Lifetime": {time.Hour, time.Hour, ""},
	} {
		p := &Publisher{
			URI: "https://issuer.example/statuslists/1", Signer: key, Chain: []*x509.Certificate{cert},
			Lifetime: tc.lifetime, TTL: tc.ttl,
			Statuses: func(context.Context) ([]uint8, error) { return []uint8{0}, nil },
		}
		_, err := p.Token(context.Background(), false)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want an error containing %q", name, err, tc.want)
		}
	}
}

// Token refuses a token over MaxTokenBytes, which a Checker would
// refuse as too large.
func TestPublisher_RefusesATokenOverMaxTokenBytes(t *testing.T) {
	ca, caKey := testcert.CA(t, "status CA")
	cert, key := testcert.Leaf(t, "status signer", ca, caKey)
	p := &Publisher{
		URI: "https://issuer.example/statuslists/1", Signer: key, Chain: []*x509.Certificate{cert},
		MaxTokenBytes: 600,
		Statuses:      func(context.Context) ([]uint8, error) { return make([]uint8, 16), nil },
	}
	if _, err := p.Token(context.Background(), false); err == nil || !strings.Contains(err.Error(), "MaxTokenBytes") {
		t.Errorf("a token over 600 bytes: %v, want it refused", err)
	}
	p.MaxTokenBytes = 0
	if _, err := p.Token(context.Background(), false); err != nil {
		t.Errorf("the default limit: %v", err)
	}
}

// servesCWT chooses by q, ignoring a media type the Accept header
// excludes with q=0 (RFC 9110 §12.5.1).
func TestPublisher_ServesCWTByQ(t *testing.T) {
	for _, tc := range []struct {
		accept      string
		defaultForm Form
		cwt         bool
	}{
		{CWTTokenMediaType, FormJWT, true},
		{TokenMediaType, FormCWT, false},
		{CWTTokenMediaType + ";q=0, " + TokenMediaType, FormCWT, false},
		{CWTTokenMediaType + "; q=0", FormJWT, false},
		{CWTTokenMediaType + "; q=0", FormCWT, true},
		{TokenMediaType + ";q=0.5, " + CWTTokenMediaType + ";q=0.9", FormJWT, true},
		{TokenMediaType + ";q=1, " + CWTTokenMediaType + ";q=0.9", FormCWT, false},
		{"APPLICATION/STATUSLIST+CWT", FormJWT, true},
		{"", FormCWT, true},
		{"*/*", FormJWT, false},
	} {
		p := &Publisher{DefaultForm: tc.defaultForm}
		if got := p.servesCWT(tc.accept); got != tc.cwt {
			t.Errorf("Accept %q, default %v: cwt = %v, want %v", tc.accept, tc.defaultForm, got, tc.cwt)
		}
	}
}
