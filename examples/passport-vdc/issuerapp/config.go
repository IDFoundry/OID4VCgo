// Package issuerapp is the passport-vdc demo's Credential Issuer: a
// fapigo/server Authorization Server (FAPI 2.0, Wallet Attestation
// client authentication, DPoP) paired with an oid4vcgo/issuer Issuer,
// serving a passport upload page and issuing each verified passport as
// both mso_mdoc and dc+sd-jwt.
//
// # Linking a credential to its passport
//
// Uploading a passport creates a transaction T holding the verified
// passport.Evidence, and a Credential Offer carrying T as its
// issuer_state. The Wallet echoes issuer_state in its Pushed
// Authorization Request; fapigo/server hands it back at the
// interaction step, where this app shows the approval page for T's
// passport and authorizes with subject T. The access
// token's sub is therefore T, which the Credential Endpoint reads back
// to find the Evidence to encode.
//
// An offer is redeemed once, by one wallet: the approval page asks for
// the six-digit confirmation code shown with the offer, and the first
// approval with the right code claims the transaction, so no other
// authorization can reach it. That authorization's DPoP-bound access
// token can fetch each offered credential once; the transaction, and
// its passport data, is dropped once all are issued. Three wrong codes
// end an approval page, and ten, on any pages, void the transaction:
// the offer link alone opens approval pages, so it can void an offer,
// though not redeem it. A deny shows on the offer page only when it
// came with the code. The holder still isn't authenticated — whoever
// sees the offer page can redeem it first; a production issuer would
// authenticate the holder at the approval step.
//
// # One process
//
// The app runs as one process and isn't a template for a service that
// scales out: it has one status list of 65,536 entries (about 32,000
// credentials ever), allocates under one mutex held across store calls
// and a rewrite of its whole entries file, keeps a revoked signer in an
// in-memory map, invalidates only its own status list Publisher (with a
// Database it shares the list's token through sqlstore's
// StatusListTokens, as replicas would), and keeps passports awaiting
// issuance in memory. The demo's README
// ("One process each, not a deployment template") lists what a
// deployment does instead.
package issuerapp

import (
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/gmrtd/gmrtd/cms"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demoaccess"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
)

// Config configures an App.
type Config struct {
	// IssuerURL is this issuer's identifier and the base of every
	// endpoint, e.g. "http://127.0.0.1:8080" for local development
	// (loopback http is accepted; anything else must be https).
	IssuerURL string

	// CSCAPool verifies uploaded passports — cms.DefaultMasterList for
	// real passports.
	CSCAPool cms.CertPool

	// Wallet is the one Wallet client this demo registers.
	Wallet WalletClient

	// HTTP fetches the Wallet Provider's Token Status Lists, which its
	// Wallet and Key Attestations name, to check the attesting wallet
	// instance hasn't been revoked or suspended; it must trust the
	// provider's TLS certificate. Nil uses a client trusting the system
	// roots.
	HTTP *http.Client

	// TransactionLifetime bounds how long a verified passport stays
	// redeemable; zero means 10 minutes.
	TransactionLifetime time.Duration

	// MaxTransactions caps how many verified passports are held at once,
	// since uploading is unauthenticated; zero means 100.
	MaxTransactions int

	// WebWalletURL, if set, adds an "Open in web wallet" button to the
	// offer page, linking to the demo web wallet's /receive.
	WebWalletURL string

	// AllowSampleDocument adds a button to the upload page that issues
	// passport.SampleDocument without checking it, simulating an issuer
	// that skipped Passive Authentication: its credentials look like any
	// passport's, and only a verifier that re-verifies the passport file
	// finds out. The issuer's own pages mark them. For the demo only:
	// never on a deployment anyone else relies on.
	AllowSampleDocument bool

	// OnRevoke, if set, is called once a credential is revoked, or the
	// document signer, which revokes its credentials too: the demo's
	// own verifier drops the status lists it kept
	// (verifierapp.App.DropKeptStatusLists), so the revocation shows at
	// once rather than within the list's ttl.
	OnRevoke func()

	// OnSignerRevoked, if set, is called once the document signer is
	// revoked (RevokeDocumentSigner): the demo's own verifier fetches
	// the CA's CRL at once (verifierapp.App.RefreshIssuerCRLs), rather
	// than when its schedule next does.
	OnSignerRevoked func()

	// Now is the clock; nil means time.Now. A test sets it to pass an
	// interval the issuer measures, such as DeferredPollInterval, without
	// waiting it out.
	Now func() time.Time

	// StateDir, if set, is an existing directory this issuer keeps its
	// CA and signing keys, its status list and its CA's CRL in, so
	// credentials it issued keep verifying, and revocations hold, across
	// restarts.
	// Empty keeps everything in memory: a restart starts over.
	StateDir string

	// Database, if set, is a SQLite database (OpenDatabase) holding the
	// Authorization Server's stores (fapigo/sqlstore) and the Credential
	// Issuer's (oid4vcgo/sqlstore) in place of memory, side by side, as
	// a deployment would: pushed requests, authorization codes and
	// refresh tokens, replayed proofs, revocations, DPoP nonces,
	// c_nonces, pre-authorized codes, deferred issuances,
	// notifications, and the status list's index reservations and
	// statuses (in place of StateDir's file). New migrates it. The
	// status page's record of each credential stays in StateDir, when
	// set, and in memory otherwise. The passports themselves, and the
	// Authorization Server's signing keys, stay in memory, so a restart
	// still ends the offers and grants in progress.
	Database *sql.DB

	// AuthorizationDatabase gives the hosted demo durable, swept authorization
	// and resource-server stores while preserving its file-backed status indices.
	// Use Database for a full SQL deployment.
	AuthorizationDatabase *sql.DB

	// DatabaseSealer seals Database's records, which carry passport
	// data (a deferred issuance's credentials): required with Database.
	DatabaseSealer sqlstore.Sealer

	// Access, if set, is the Cloudflare Access application guarding the
	// pages under /demo/ at the edge: each request for one must then
	// carry a token Access signed for it (demoaccess.Guard). Leave it
	// zero for a local run.
	Access demoaccess.Settings

	// extraResources are resources the Authorization Server accepts
	// besides the Credential Issuer, as one serving other Credential
	// Issuers too would: set by this package's tests only, to check
	// that the approval step grants the Credential Issuer alone.
	extraResources []string
}

// WalletClient registers the demo Wallet: a client authenticated by
// Wallet Attestation from one custom Wallet Provider key (a demo
// stand-in for a real platform-backed Wallet Provider).
type WalletClient struct {
	// ClientID is the Wallet's client_id — the "sub" of its Wallet
	// Attestation.
	ClientID string

	// RedirectURIs are the Wallet's registered redirect URIs (loopback
	// http is accepted outside production).
	RedirectURIs []string

	// ProviderIssuer is the Wallet Provider's identifier — the "iss" of
	// the Wallet Attestations this issuer accepts.
	ProviderIssuer string

	// ProviderCA is the Wallet Provider CA certificate (PEM), the trust
	// anchor for both of the provider's attestations, each verified by
	// its x5c certificate chain:
	//   - Wallet Attestations, which authenticate the wallet at PAR and
	//     the token endpoint (HAIP 1.0 §4.4.1; fapigo/server's
	//     X5CAttesterChain), from a certificate naming ProviderIssuer as
	//     a URI SAN, with this CA bound to ProviderIssuer alone
	//     (AttesterIssuerBoundToAnchor);
	//   - Key Attestations, which every credential request must prove
	//     its holder key with (in jwt proofs' key_attestation header,
	//     OID4VCI 1.0 Appendix D.1 and F.1, or the attestation proof
	//     type, Appendix F.3), held to the same binding: their iss is
	//     ProviderIssuer, which the signing certificate names, and the
	//     chain ends at this CA (issuer.AttestationIssuerBoundToAnchor).
	// It's also the trust anchor for the provider's Token Status Lists,
	// which every attestation names its wallet instance's entry in
	// (its status claim), fetched with HTTP: an attestation whose entry
	// isn't VALID, or that has no status claim, is refused.
	ProviderCA []byte
}

func (c Config) transactionLifetime() time.Duration {
	if c.TransactionLifetime == 0 {
		return 10 * time.Minute
	}
	return c.TransactionLifetime
}

func (c Config) maxTransactions() int {
	if c.MaxTransactions == 0 {
		return 100
	}
	return c.MaxTransactions
}

func (c Config) validate() error {
	switch {
	case c.IssuerURL == "":
		return fmt.Errorf("issuerapp: IssuerURL is required")
	case c.CSCAPool == nil:
		return fmt.Errorf("issuerapp: CSCAPool is required")
	case c.Wallet.ClientID == "":
		return fmt.Errorf("issuerapp: Wallet.ClientID is required")
	case len(c.Wallet.RedirectURIs) == 0:
		return fmt.Errorf("issuerapp: Wallet.RedirectURIs is required")
	case c.Wallet.ProviderIssuer == "":
		return fmt.Errorf("issuerapp: Wallet.ProviderIssuer is required")
	case len(c.Wallet.ProviderCA) == 0:
		return fmt.Errorf("issuerapp: Wallet.ProviderCA is required")
	case c.Database != nil && c.AuthorizationDatabase != nil:
		return fmt.Errorf("issuerapp: choose Database or AuthorizationDatabase")
	case (c.Database != nil || c.AuthorizationDatabase != nil) && c.DatabaseSealer == nil:
		return fmt.Errorf("issuerapp: DatabaseSealer is required with Database")
	}
	return nil
}
