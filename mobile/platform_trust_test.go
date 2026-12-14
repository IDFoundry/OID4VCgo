package mobile

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

type platformTrustFunc func(string, []byte, []byte, []byte) error

func (f platformTrustFunc) Verify(host string, chain, ocsp, scts []byte) error {
	return f(host, chain, ocsp, scts)
}

func TestWalletPlatformTrust(t *testing.T) {
	var received atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { received.Add(1); w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	base := server.Client()
	base.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	leaf := server.Certificate()
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	goodPin := base64.StdEncoding.EncodeToString(sum[:])
	badPin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	deny := errors.New("app declined the certificate")
	for _, tc := range []struct {
		name, pin      string
		decision, want error
		consulted      bool
	}{
		{"permitted", goodPin, nil, nil, true}, {"app-declined", goodPin, deny, deny, true},
		{"SDK-pin-declined", badPin, nil, walletflow.ErrTLSPinMismatch, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var consulted atomic.Bool
			trust := platformTrustFunc(func(host string, encoded, _, _ []byte) error {
				consulted.Store(true)
				chain, err := x509.ParseCertificates(encoded)
				if err != nil || len(chain) != 1 || !chain[0].Equal(leaf) || host != "example.com" {
					t.Errorf("platform received host %q and %d certificates: %v", host, len(chain), err)
				}
				return tc.decision
			})
			client, err := walletHTTP(config{Development: true, TLSPins: map[string][]string{"example.com": {tc.pin}}, platformTrust: trust}, &walletflow.Config{}, base)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			before := received.Load()
			resp, err := client.Get(server.URL)
			if resp != nil {
				defer resp.Body.Close()
			}
			if !errors.Is(err, tc.want) || consulted.Load() != tc.consulted {
				t.Fatalf("get: %v, app consulted: %t", err, consulted.Load())
			}
			if got := received.Load() - before; (tc.want == nil && got != 1) || (tc.want != nil && got != 0) {
				t.Errorf("server received %d requests", got)
			}
		})
	}
}

func TestPlatformTrustEvidence(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte{1, 2}}
	state := tls.ConnectionState{ServerName: "wallet.example", VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert},
		OCSPResponse: []byte{3, 4}, SignedCertificateTimestamps: [][]byte{{5, 6}, {7}}}
	calls := 0
	verify := platformVerify(platformTrustFunc(func(host string, chain, ocsp, scts []byte) error {
		calls++
		if host != state.ServerName || !bytes.Equal(chain, cert.Raw) || !bytes.Equal(ocsp, state.OCSPResponse) || !bytes.Equal(scts, []byte{0, 7, 0, 2, 5, 6, 0, 1, 7}) {
			t.Errorf("platform evidence %q %x %x %x", host, chain, ocsp, scts)
		}
		return nil
	}), nil)
	if err := verify(state); err != nil {
		t.Fatal(err)
	}
	state.VerifiedChains = nil
	if err := verify(state); err == nil || calls != 1 {
		t.Fatal("platform policy must follow Go verification")
	}
	client, err := platformClient(platformTrustFunc(func(string, []byte, []byte, []byte) error { return nil }), nil, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fapihttp.HardeningOf(client); !ok {
		t.Fatal("production platform client lost transport hardening")
	}
}
