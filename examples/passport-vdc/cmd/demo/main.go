// Command demo runs the whole passport-vdc demo — issuer, verifier, web
// wallet and the Wallet Provider's service — in one process, on
// loopback:
//
//	go run ./cmd/demo
//
// It keeps what should survive a restart in a state directory
// (-state, default .demo-state): the TLS certificate the servers share,
// so a browser's warning is accepted once; the stand-in Wallet
// Provider's key, which only its service uses; the issuer's CA, signing
// keys, status list and CRL, so issued credentials keep verifying and
// revocations hold; the verifier's CAs, with their keys and CRLs, and
// request-signing keys, so wallets that trust them (the iOS and Android
// demo apps, configured once) still do; and the wallet's credential
// store.
//
// The issuer's and verifier's CAs serve their CRLs at their URLs.
//
// With -db the issuer keeps its Authorization Server's and Credential
// Issuer's stores in a SQLite database in the state directory
// (issuer/stores.db, sealed under issuer/stores.key) rather than in
// memory: fapigo/sqlstore and oid4vcgo/sqlstore side by side.
//
// With -open it also starts Chrome on the three URLs, in a separate
// profile (state/chrome-profile) that accepts the demo's certificate —
// and only that one — without a warning.
//
// The issuer's upload page offers gmrtd's sample passport, issued
// without checking, while every service URL is this machine's, and not
// once one is public (-issuer-url and the others); -allow-sample-document
// decides either way.
//
// The state directory holds credentials made from a real passport, if
// you upload one: delete it (or pass -reset) when you're done.
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gmrtd/gmrtd/cms"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demoaccess"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotls"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/issuerapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/verifierapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletprovider"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/webwallet"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// Where each service listens. It's known by its URL — this machine's by
// default, or a public one (-issuer-url and so on) a tunnel forwards to
// it here.
const (
	issuerAddr, localIssuerURL     = "127.0.0.1:8543", "https://127.0.0.1:8543"
	verifierAddr, localVerifierURL = "127.0.0.1:9443", "https://127.0.0.1:9443"
	walletAddr, walletURL          = "127.0.0.1:7443", "https://127.0.0.1:7443"
	providerAddr, localProviderURL = "127.0.0.1:6443", "https://127.0.0.1:6443"
	cliRedirectURI                 = "http://127.0.0.1/callback"
	iosRedirectURI                 = "dev.idfoundry.oid4vcgo.demowallet:/callback"
	providerIssuer                 = "https://wallet-provider.passport-vdc.demo"
	walletClientID                 = "passport-vdc-wallet"
)

func main() {
	state := flag.String("state", ".demo-state", "directory the demo keeps its keys, certificates, status list and wallet store in")
	reset := flag.Bool("reset", false, "delete the state directory first, starting over")
	open := flag.Bool("open", false, "open the demo in Chrome, in a separate profile that trusts the demo's certificate (no warnings)")
	chrome := flag.String("chrome", "", "with -open: the Chrome or Chromium executable (default: look in the usual places)")
	issuerURL := flag.String("issuer-url", localIssuerURL, "the issuer's public https URL, when a tunnel forwards it to "+issuerAddr+" (for a phone)")
	verifierURL := flag.String("verifier-url", localVerifierURL, "the verifier's public https URL, when a tunnel forwards it to "+verifierAddr)
	providerURL := flag.String("provider-url", localProviderURL, "the Wallet Provider's public https URL, when a tunnel forwards it to "+providerAddr)
	var androidApps walletprovider.AndroidAppsFlag
	flag.Var(&androidApps, "android-app", walletprovider.AndroidAppsUsage)
	var iosApps walletprovider.IOSAppsFlag
	flag.Var(&iosApps, "ios-app", walletprovider.IOSAppsUsage)
	db := flag.Bool("db", false, "keep all issuer stores in issuer/stores.db (public demos already persist authorization state)")
	access := demoaccess.RegisterFlags(flag.CommandLine)
	requireHardware := flag.Bool("require-hardware-key-attestation", false, "have the Wallet Provider refuse an Android key whose attestation chain isn't from hardware Google vouches for (an emulator's, say), rather than only log it; a key sent without a chain (iOS, the CLI and web wallets) is still attested")
	allowSample := flag.Bool(allowSampleFlag, false, "offer to issue gmrtd's sample passport without checking it, simulating an issuer that skipped Passive Authentication (default: on while every service URL is this machine's, off once one is public)")
	flag.Parse()
	urls := serviceURLs{issuer: *issuerURL, verifier: *verifierURL, provider: *providerURL}
	if err := urls.check(); err != nil {
		log.Fatal(err)
	}
	allowSampleDocument := sampleDocumentAllowed(flag.CommandLine, *allowSample, urls)

	if *reset {
		if err := resetState(*state); err != nil {
			log.Fatal(err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, options{state: *state, open: *open, chrome: *chrome, urls: urls, requireHardware: *requireHardware, db: *db, androidApps: androidApps, iosApps: iosApps, access: *access, allowSampleDocument: allowSampleDocument}); err != nil {
		log.Fatal(err)
	}
}

// stateMarker is written into every state directory, so -reset deletes
// only a directory this demo made.
const stateMarker = ".passport-vdc-demo-state"

// resetState deletes the state directory dir — but only one this demo
// made, so a mistyped -state can't delete anything else. A directory
// that doesn't exist yet is fine.
func resetState(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("reset %s: %w", dir, err)
	}
	if len(entries) > 0 && !isDemoState(dir) {
		return fmt.Errorf("reset %s: refusing — it isn't a passport-vdc demo state directory (no %s); delete it yourself if you mean to", dir, stateMarker)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("reset %s: %w", dir, err)
	}
	return nil
}

// isDemoState reports whether dir was made by this demo: it has the
// marker, or — made before the marker existed — the demo's TLS
// certificate and issuer state.
func isDemoState(dir string) bool {
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	return exists(stateMarker) || (exists("tls-cert.pem") && exists("issuer"))
}

// options are the command-line choices run acts on.
type options struct {
	state  string
	open   bool   // open Chrome on the demo once it's listening
	chrome string // Chrome's path, when not in the usual places
	urls   serviceURLs
	// allowSampleDocument: the issuer's upload page offers gmrtd's
	// sample passport, issued unchecked (sampleDocumentAllowed).
	allowSampleDocument bool
	// requireHardware: the Wallet Provider refuses Android keys whose
	// attestation isn't hardware Google vouches for.
	requireHardware bool
	db              bool // the issuer's stores in a SQLite database in state
	// androidApps: the Android apps whose keys the Wallet Provider's
	// own /v1/ protocol attests.
	androidApps walletprovider.AndroidAppsFlag
	// iosApps: the iOS apps whose keys it attests with App Attest.
	iosApps walletprovider.IOSAppsFlag
	// access: the Cloudflare Access application guarding the issuer's
	// and verifier's pages under /demo/, if any.
	access demoaccess.Settings
}

// serviceURLs are the URLs the issuer, verifier and Wallet Provider are
// known by: in credentials, metadata and requests. The web wallet stays
// on this machine: it has no login.
type serviceURLs struct{ issuer, verifier, provider string }

// check refuses a URL that isn't an https origin: a wallet must reach it,
// and an issuer's identifier has no query or fragment.
func (u serviceURLs) check() error {
	for name, raw := range map[string]string{"-issuer-url": u.issuer, "-verifier-url": u.verifier, "-provider-url": u.provider} {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(raw, "#") || strings.TrimSuffix(parsed.Path, "/") != "" {
			return fmt.Errorf("%s %q: want an https origin, such as https://issuer.example.com", name, raw)
		}
	}
	return nil
}

// public reports whether any service is known by a URL other than this
// machine's: a tunnel serves it.
func (u serviceURLs) public() bool {
	return u.issuer != localIssuerURL || u.verifier != localVerifierURL || u.provider != localProviderURL
}

// allowSampleFlag names the flag that decides whether the issuer offers
// the sample passport.
const allowSampleFlag = "allow-sample-document"

// sampleDocumentAllowed is whether the issuer offers gmrtd's sample
// passport: what -allow-sample-document says when it was given, and
// otherwise only while every service is known by its URL on this
// machine. The sample's credentials are signed like a real passport's
// and nothing in them says otherwise, so an issuer anyone else can
// reach doesn't offer it unasked.
func sampleDocumentAllowed(flags *flag.FlagSet, given bool, urls serviceURLs) bool {
	set := false
	flags.Visit(func(f *flag.Flag) { set = set || f.Name == allowSampleFlag })
	if set {
		return given
	}
	return !urls.public()
}

func (o options) databaseName() string {
	if o.db {
		return "stores"
	}
	if o.urls.public() {
		return "authorization"
	}
	return ""
}

func run(ctx context.Context, opts options) error {
	state := opts.state
	issuerURL, verifierURL := strings.TrimSuffix(opts.urls.issuer, "/"), strings.TrimSuffix(opts.urls.verifier, "/")
	issuerState, verifierState := filepath.Join(state, "issuer"), filepath.Join(state, "verifier")
	for _, dir := range []string{issuerState, verifierState} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(state, stateMarker), []byte("passport-vdc demo state: delete with `go run ./cmd/demo -reset`\n"), 0o600); err != nil { // #nosec G703 -- operator-supplied state directory
		return fmt.Errorf("mark %s: %w", state, err)
	}
	cert, leaf, err := demotls.PersistentCertificate(state, "passport-vdc demo (TLS)")
	if err != nil {
		return fmt.Errorf("TLS certificate: %w", err)
	}
	provider, _, err := walletprovider.LoadOrCreate(providerIssuer, filepath.Join(state, "wallet-provider.pem"))
	if err != nil {
		return err
	}
	csca, err := cms.DefaultMasterList()
	if err != nil {
		return fmt.Errorf("load CSCA master list: %w", err)
	}
	providerService, err := provider.NewService(walletprovider.ServiceConfig{
		ClientID: walletClientID, RequireHardwareKeyAttestation: opts.requireHardware,
		VerifiedKeysPath: filepath.Join(state, "wallet-provider-keys.json"), URL: opts.urls.provider,
		InstancesPath:     filepath.Join(state, "wallet-provider-instances.json"),
		StatusIndicesPath: filepath.Join(state, "wallet-provider-status-indices.json"),
		AndroidApps:       opts.androidApps,
		IOSApps:           opts.iosApps,
	})
	if err != nil {
		return err
	}
	httpClient := demotls.ClientTrusting(leaf)
	// The web wallet asks the provider over its TLS server, or, with
	// -ios-app, which turns off the demo protocol there, in process.
	providerClient := walletprovider.Client{URL: localProviderURL, HTTP: httpClient}
	if len(opts.iosApps) > 0 {
		providerClient.HTTP = providerService.InProcessClient()
	}

	// The verifier, started below, sees a revocation at once rather
	// than within the status list's ttl, or, for the document signer,
	// when it next fetches the CA's CRL.
	var verifierStarted atomic.Pointer[verifierapp.App]
	issuerCfg := issuerapp.Config{
		OnRevoke: func() {
			if v := verifierStarted.Load(); v != nil {
				v.DropKeptStatusLists()
			}
		},
		OnSignerRevoked: func() {
			if v := verifierStarted.Load(); v != nil {
				if err := v.RefreshIssuerCRLs(ctx); err != nil {
					log.Printf("verifier: fetching the issuer's CRL: %v", err)
				}
			}
		},
		IssuerURL: issuerURL, CSCAPool: csca, StateDir: issuerState, WebWalletURL: walletURL,
		AllowSampleDocument: opts.allowSampleDocument, // run the demo without a passport, and show the trust paths' difference
		Access:              opts.access,
		Wallet: issuerapp.WalletClient{
			ClientID: walletClientID, RedirectURIs: []string{cliRedirectURI, iosRedirectURI, walletURL + "/callback"},
			ProviderIssuer: providerIssuer, ProviderCA: provider.CACertificatePEM(),
		},
		// Fetches the Wallet Provider's status lists, which its
		// attestations name, over its TLS server (also with -ios-app).
		HTTP: httpClient,
	}
	if name := opts.databaseName(); name != "" {
		db, sealer, err := issuerapp.OpenDatabase(filepath.Join(issuerState, name+".db"), filepath.Join(issuerState, name+".key"))
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		issuerCfg.DatabaseSealer = sealer
		if opts.db {
			issuerCfg.Database = db
		} else {
			issuerCfg.AuthorizationDatabase = db
		}
	}
	issuer, err := issuerapp.New(issuerCfg)
	if err != nil {
		return err
	}
	go issuer.SweepEvery(ctx, time.Minute)        // passport data goes when it expires
	go providerService.SweepEvery(ctx, time.Hour) // and the provider's past status lists
	verifier, err := verifierapp.New(verifierapp.Config{
		VerifierURL: verifierURL, IssuerVCT: issuerURL + issuerapp.VCTPath,
		IssuerCAs: []*x509.Certificate{issuer.IssuerCACertificate()}, CSCAPool: csca,
		WebWalletURL: walletURL, HTTP: httpClient, StateDir: verifierState, Access: opts.access,
	})
	if err != nil {
		return err
	}
	verifierStarted.Store(verifier)
	go verifier.SweepEvery(ctx, time.Minute)
	go verifier.RunIssuerCRLRefresh(ctx) // keeps the issuer CA's CRL current
	webWallet, err := webwallet.New(webwallet.Config{
		WalletURL: walletURL,
		Wallet: walletapp.Config{
			ClientID: walletClientID, HTTP: httpClient,
			Provider:    providerClient,
			IssuerRoots: pool(issuer.IssuerCACertificate()),
			// The demo's own issuer, the only one whose offers it takes.
			CredentialIssuers: []string{issuerURL},
		},
		Store:         walletapp.Store{Dir: filepath.Join(state, "wallet-store")},
		VerifierTrust: wallet.X5CVerifierRoots{Roots: pool(verifier.VerifierCACertificate())},
	})
	if err != nil {
		return err
	}
	// For the CLI wallet (cmd/wallet -state) and the iOS demo app: the
	// trust anchors of this run, and the registrar's, whose
	// registrations of the verifier's relying parties the app checks.
	if err := writeCertificates(state, map[string]*x509.Certificate{
		"issuer-ca.pem": issuer.IssuerCACertificate(), "verifier-ca.pem": verifier.VerifierCACertificate(),
		"registrar-ca.pem": verifier.RegistrarCACertificate(), "mdoc-reader-ca.pem": verifier.ReaderCACertificate(),
	}); err != nil {
		return err
	}
	// For the CLI wallet and the demo apps: the issuer whose offers they
	// take (their credential_issuers), as this run names it.
	if err := writeCredentialIssuers(state, issuerURL); err != nil {
		return err
	}
	// For the demo apps' reader mode: the verifier's in-person reader,
	// its key and chain. A demo shortcut: a real reader's key never
	// leaves its device.
	if err := writeReader(filepath.Join(state, "mdoc-reader.pem"), verifier); err != nil {
		return err
	}

	servers := []*http.Server{
		// The wallets ask it for attestations; they never hold its key.
		demotls.Server(providerAddr, providerService, cert, 30*time.Second, opts.urls.provider),
		demotls.Server(issuerAddr, issuer, cert, 30*time.Second, issuerURL),
		demotls.Server(verifierAddr, verifier, cert, 30*time.Second, verifierURL),
		// Long enough for the callback to finish the token and
		// credential requests.
		demotls.Server(walletAddr, webWallet, cert, 2*time.Minute, walletURL),
	}
	return serve(ctx, servers, opts, leaf)
}

// serve runs servers until ctx is done or one of them fails. Each
// listens before anything else happens, so a port in use fails at once
// and a browser opened with -open never races the servers.
func serve(ctx context.Context, servers []*http.Server, opts options, cert *x509.Certificate) error {
	listeners := make([]net.Listener, 0, len(servers))
	for _, srv := range servers {
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return fmt.Errorf("listen on %s: %w", srv.Addr, err)
		}
		listeners = append(listeners, ln)
	}
	failed := make(chan error, len(servers))
	for i, srv := range servers {
		go func() {
			if err := srv.ServeTLS(listeners[i], "", ""); !errors.Is(err, http.ErrServerClosed) {
				failed <- fmt.Errorf("%s: %w", srv.Addr, err)
			}
		}()
	}
	printBanner(opts)
	if opts.open {
		if err := openChrome(opts.chrome, opts.state, cert, opts.urls.issuer, opts.urls.verifier, walletURL); err != nil {
			log.Printf("couldn't open Chrome (%v); open the URLs above yourself", err)
		}
	}

	var err error
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	// ctx is done by now: shut down within a time of its own.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdownCtx)
	}
	return err
}

func printBanner(opts options) {
	state, open := opts.state, opts.open
	browser := fmt.Sprintf(`First time in this browser: open each URL once and accept the
self-signed certificate warning (or run with -open). The certificate is
kept in %s, so you won't be asked again.`, state)
	if opts.urls.public() {
		browser += `

The issuer, verifier and Wallet Provider are known by public URLs: a
tunnel must forward each to its address here (issuer ` + issuerAddr + `,
verifier ` + verifierAddr + `, provider ` + providerAddr + `), trusting
` + state + `/tls-cert.pem. Run the tunnel only while you test, and stop it
after.`
		if opts.access == (demoaccess.Settings{}) {
			browser += `

The issuer's and verifier's pages under /demo/ have no login: guard them
with a Cloudflare Access application, and pass -cf-access-team-domain and
-cf-access-aud so these servers check its token too (see
mobile/ios/DemoWallet/README.md, "Restricting the pages with Cloudflare
Access").`
		} else {
			browser += `

The pages under /demo/ need a Cloudflare Access token for ` + opts.access.TeamDomain + `.`
		}
	}
	if open {
		browser = `Opening them in Chrome, in a separate demo profile that trusts the
demo's certificate — use that window for the whole demo.`
	}
	fmt.Printf(`
passport-vdc demo is running (Ctrl-C to stop)

  issuer    %s   upload a gmrtd passport file here
  verifier  %s   ask for the credential
  wallet    %s   holds it
  provider  %s   attests the wallets (no page; they call it)

%s

CLI wallet, sharing the web wallet's credentials:
  go run ./cmd/wallet receive -state %s '<offer link>'

%s holds credentials made from any passport you upload: delete it,
or run with -reset, when you're done.

`, opts.urls.issuer, opts.urls.verifier, walletURL, opts.urls.provider, browser, state, state)
}

func writeCertificates(dir string, certs map[string]*x509.Certificate) error {
	for name, c := range certs {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600); err != nil { // #nosec G703 -- operator-supplied state directory
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}

// credentialIssuersFile is the state directory's list of the Credential
// Issuer Identifiers whose offers the demo's wallets take, one per line:
// the demo issuer's, local or behind a tunnel.
const credentialIssuersFile = "credential-issuers" // #nosec G101 -- a file name, not a credential

// writeCredentialIssuers writes issuers to dir's credentialIssuersFile.
func writeCredentialIssuers(dir string, issuers ...string) error {
	path := filepath.Join(dir, credentialIssuersFile)
	if err := os.WriteFile(path, []byte(strings.Join(issuers, "\n")+"\n"), 0o600); err != nil { // #nosec G703 -- operator-supplied state directory
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// writeReader writes verifier's in-person reader to path: its PKCS #8
// key, then its certificate chain, leaf first.
func writeReader(path string, verifier *verifierapp.App) error {
	key, chain, err := verifier.InPersonReader()
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil { // #nosec G703 -- operator-supplied state directory
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func pool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}
