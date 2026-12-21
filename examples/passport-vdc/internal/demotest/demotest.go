// Package demotest starts the passport-vdc demo's issuer and verifier on
// loopback TLS listeners for tests, and supplies synthetic passport
// evidence so tests run without a real (personal-data) passport file.
package demotest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmrtd/gmrtd/cms"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotls"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/issuerapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/passport"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/verifierapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletprovider"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/webwallet"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// httpsURL prefixes a test server's address to make its URL.
const httpsURL = "https://"

// Demo wallet registration shared by the issuer and wallet in tests.
const (
	WalletClientID = "passport-vdc-wallet"
	RedirectURI    = "http://127.0.0.1/callback"
	ProviderIssuer = "https://wallet-provider.demo.example"
)

// Clock is the issuer's clock in an Env: real time plus whatever
// Advance added, so a test can pass an interval the issuer measures
// without waiting it out.
type Clock struct{ offset atomic.Int64 }

// Now is the time, as the issuer sees it.
func (c *Clock) Now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// Advance moves the issuer's clock d ahead of where it was.
func (c *Clock) Advance(d time.Duration) { c.offset.Add(int64(d)) }

// Env is a running demo: the Wallet Provider's service, the issuer, an
// optional verifier, and an HTTP client trusting every server's TLS
// certificate.
type Env struct {
	Issuer    *issuerapp.App
	IssuerURL string
	// Clock is the issuer's clock (issuerapp.Config.Now), unless an
	// option to New replaced it.
	Clock       *Clock
	Verifier    *verifierapp.App
	VerifierURL string
	// WebWalletURL is reserved (and registered with the issuer as a
	// redirect URI) up front; StartWebWallet starts it.
	WebWalletURL string
	// Provider is the Wallet Provider; ProviderService is its service,
	// which runs at ProviderURL and serves the status lists its
	// attestations name under it.
	Provider        *walletprovider.Provider
	ProviderService *walletprovider.Service
	ProviderURL     string
	HTTP            *http.Client
	roots           *x509.CertPool
	verifierCAs     *x509.CertPool // the wallets' trusted verifier CAs; StartVerifier adds its own
	webSrv          *httptest.Server
	// verifier is Verifier, for the issuer's OnRevoke, which runs on
	// its server's goroutines.
	verifier atomic.Pointer[verifierapp.App]
}

// New starts an issuer (trusting cscaPool for uploads; nil means an
// empty pool) and returns the Env; opts can adjust the issuer's Config
// before it starts.
func New(t *testing.T, cscaPool cms.CertPool, opts ...func(*issuerapp.Config)) *Env {
	t.Helper()
	if cscaPool == nil {
		cscaPool = &cms.GenericCertPool{}
	}
	provider, err := walletprovider.New(ProviderIssuer)
	if err != nil {
		t.Fatalf("walletprovider.New: %v", err)
	}
	e := &Env{Provider: provider, Clock: &Clock{}, roots: x509.NewCertPool(), verifierCAs: x509.NewCertPool()}
	providerSrv := httptest.NewUnstartedServer(nil)
	e.ProviderURL = httpsURL + providerSrv.Listener.Addr().String()
	if e.ProviderService, err = provider.NewService(walletprovider.ServiceConfig{ClientID: WalletClientID, URL: e.ProviderURL}); err != nil {
		t.Fatalf("walletprovider.NewService: %v", err)
	}
	e.start(t, providerSrv, e.ProviderService)
	e.webSrv = httptest.NewUnstartedServer(nil)
	e.WebWalletURL = httpsURL + e.webSrv.Listener.Addr().String()
	t.Cleanup(func() {
		if e.webSrv.URL == "" { // never started
			_ = e.webSrv.Listener.Close()
		}
	})

	srv := httptest.NewUnstartedServer(nil)
	e.IssuerURL = httpsURL + srv.Listener.Addr().String()
	cfg := issuerapp.Config{
		IssuerURL: e.IssuerURL, CSCAPool: cscaPool, AllowSampleDocument: true,
		Wallet: issuerapp.WalletClient{
			ClientID: WalletClientID, RedirectURIs: []string{RedirectURI, e.WebWalletURL + "/callback"},
			ProviderIssuer: ProviderIssuer, ProviderCA: provider.CACertificatePEM(),
		},
		// Trusts the provider's TLS certificate, to fetch its status lists.
		HTTP: e.HTTP,
		Now:  e.Clock.Now,
		// As cmd/demo does: the verifier, once started, sees a
		// revocation at once.
		OnRevoke: func() {
			if v := e.verifier.Load(); v != nil {
				v.DropKeptStatusLists()
			}
		},
		// And fetches the CA's CRL once the document signer is revoked.
		OnSignerRevoked: func() {
			if v := e.verifier.Load(); v != nil {
				_ = v.RefreshIssuerCRLs(context.Background()) // a failure shows when a check fetches again
			}
		},
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	e.Issuer, err = issuerapp.New(cfg)
	if err != nil {
		t.Fatalf("issuerapp.New: %v", err)
	}
	e.start(t, srv, e.Issuer)
	return e
}

// PassPollInterval advances the issuer's Clock by
// issuerapp.DeferredPollInterval: a wallet's next poll of a deferred
// transaction then carries out the operator's decision, as a poll
// sooner than that after the previous one is answered as still pending.
func (e *Env) PassPollInterval() { e.Clock.Advance(issuerapp.DeferredPollInterval) }

// StartVerifier adds a verifier trusting the issuer's CA and cscaPool;
// opts can adjust its Config before it starts.
func (e *Env) StartVerifier(t *testing.T, cscaPool cms.CertPool, opts ...func(*verifierapp.Config)) {
	t.Helper()
	if cscaPool == nil {
		cscaPool = &cms.GenericCertPool{}
	}
	srv := httptest.NewUnstartedServer(nil)
	e.VerifierURL = httpsURL + srv.Listener.Addr().String()
	var err error
	cfg := verifierapp.Config{
		VerifierURL: e.VerifierURL, IssuerVCT: e.IssuerURL + issuerapp.VCTPath,
		IssuerCAs: []*x509.Certificate{e.Issuer.IssuerCACertificate()}, CSCAPool: cscaPool,
		WebWalletURL: e.WebWalletURL,
		// Trusts the issuer's TLS certificate, to fetch its status list.
		HTTP: e.HTTP,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	e.Verifier, err = verifierapp.New(cfg)
	if err != nil {
		t.Fatalf("verifierapp.New: %v", err)
	}
	e.verifier.Store(e.Verifier)
	e.verifierCAs.AddCert(e.Verifier.VerifierCACertificate())
	e.start(t, srv, e.Verifier)
}

// VerifierTrust is the wallets' verifier trust: the CA of the verifier
// StartVerifier started, if any.
func (e *Env) VerifierTrust() wallet.VerifierTrust {
	return wallet.X5CVerifierRoots{Roots: e.verifierCAs}
}

// StartWebWallet starts the web wallet at WebWalletURL, keeping
// credentials in store.
func (e *Env) StartWebWallet(t *testing.T, store walletapp.Store) {
	t.Helper()
	app, err := webwallet.New(webwallet.Config{WalletURL: e.WebWalletURL, Wallet: e.WalletConfig(), Store: store, VerifierTrust: e.VerifierTrust()})
	if err != nil {
		t.Fatalf("webwallet.New: %v", err)
	}
	e.start(t, e.webSrv, app)
	// The web wallet calls the issuer and verifier with e.HTTP, which
	// now trusts every started server.
}

func (e *Env) start(t *testing.T, srv *httptest.Server, h http.Handler) {
	t.Helper()
	srv.Config.Handler = demotls.Guarded(h, srv.Listener.Addr().String()) // as demotls.Server does
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.roots.AddCert(srv.Certificate())
	e.HTTP = &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS12}},
	}
}

// Post posts body, of contentType, to rawURL with c as a page of
// rawURL's own origin does, with that Origin: the pages under /demo/
// refuse a state-changing request with none (demoaccess.Guard).
func Post(c *http.Client, rawURL, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, rawURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
	return c.Do(req)
}

// PostForm is Post with form, URL-encoded.
func PostForm(c *http.Client, rawURL string, form url.Values) (*http.Response, error) {
	return Post(c, rawURL, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

// WalletConfig is the demo wallet's configuration for this Env.
func (e *Env) WalletConfig() walletapp.Config {
	issuerRoots := x509.NewCertPool()
	issuerRoots.AddCert(e.Issuer.IssuerCACertificate())
	return walletapp.Config{
		ClientID: WalletClientID, RedirectURI: RedirectURI, IssuerRoots: issuerRoots, HTTP: e.HTTP,
		CredentialIssuers: []string{e.IssuerURL},
		Provider:          walletprovider.Client{URL: e.ProviderURL, HTTP: e.HTTP},
	}
}

// Date parses a YYYY-MM-DD date, panicking on malformed input.
func Date(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return d
}

// SyntheticEvidence stands in for a verified passport. Its File is not
// a real gmrtd passport file, so it passes nothing that re-verifies it.
func SyntheticEvidence() passport.Evidence {
	return passport.Evidence{
		Identity: passport.Identity{
			FamilyName: "DOE", GivenNames: "JANE", NamesFromMRZ: true,
			BirthDate: passport.BirthDate{
				Resolution: passport.BirthDateInferred, Date: Date("1980-01-01"), Youngest: Date("1980-01-01"),
			},
			Sex: "F", Nationality: "SGP", IssuingCountry: "SGP", DocumentNumber: "K0000000A",
			ExpiryDate: time.Now().AddDate(5, 0, 0),
		},
		File:     bytes.Repeat([]byte{0xAB}, 20<<10),
		Portrait: SyntheticPortrait(),
		Checks:   passport.Checks{PassiveAuthentication: true, ChipAuthenticity: "n/a"},
	}
}

// SyntheticPortrait is a small JPEG standing in for a passport photo.
func SyntheticPortrait() []byte {
	img := image.NewGray(image.Rect(0, 0, 90, 120))
	for y := range 120 {
		for x := range 90 {
			img.SetGray(x, y, color.Gray{Y: uint8(x + y)})
		}
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, nil); err != nil {
		panic(err)
	}
	return b.Bytes()
}
