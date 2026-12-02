package statuslist

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"testing"
	"time"
)

// A Fetcher is hardened for production only with none of its address
// policy relaxations set.
func TestFetcher_HardenedForProduction(t *testing.T) {
	for name, tc := range map[string]struct {
		f  Fetcher
		ok bool
	}{
		"default":            {Fetcher{MaxBytes: 1 << 10}, true},
		"AllowLoopback":      {Fetcher{AllowLoopback: true}, false},
		"AllowPrivate":       {Fetcher{AllowPrivate: true}, false},
		"AllowProxy":         {Fetcher{AllowProxy: true}, false},
		"UncheckedTransport": {Fetcher{UncheckedTransport: true}, false},
	} {
		if got := tc.f.HardenedForProduction(); got != tc.ok {
			t.Errorf("%s: HardenedForProduction = %v, want %v", name, got, tc.ok)
		}
	}
}

func TestProductionFetcherChecksEffectiveTLS(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config *tls.Config
		want   bool
	}{
		{"system roots", nil, true},
		{"private roots", &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}, true},
		{"additional verification", &tls.Config{MinVersion: tls.VersionTLS13, VerifyConnection: func(tls.ConnectionState) error { return nil }}, true},
		{"skip verification", &tls.Config{InsecureSkipVerify: true}, false}, //nolint:gosec // This fixture must be rejected.
		{"old minimum", &tls.Config{MinVersion: tls.VersionTLS11}, false},   //nolint:gosec // This fixture must be rejected.
		{"old maximum", &tls.Config{MaxVersion: tls.VersionTLS11}, false},   //nolint:gosec // This fixture must be rejected.
		{"fixed server name", &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "fixture.example"}, false},
		{"override certificate time", &tls.Config{MinVersion: tls.VersionTLS12, Time: time.Now}, false},
		{"key logging", &tls.Config{MinVersion: tls.VersionTLS12, KeyLogWriter: io.Discard}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Fetcher{HTTP: &http.Client{Transport: &http.Transport{TLSClientConfig: tc.config}}}
			if got := f.HardenedForProduction(); got != tc.want {
				t.Fatalf("HardenedForProduction = %v, want %v", got, tc.want)
			}
		})
	}
	var missing *http.Transport
	if (Fetcher{HTTP: &http.Client{Transport: missing}}).HardenedForProduction() {
		t.Fatal("accepted a typed nil transport")
	}
}
