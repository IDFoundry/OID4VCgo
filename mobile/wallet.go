package mobile

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/defaulttransport"
	"go.idfoundry.dev/oid4vcgo/mdocdcapi"
	"go.idfoundry.dev/oid4vcgo/svglogo"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// config is NewWallet's JSON configuration.
type config struct {
	platformTrust PlatformTrust
	// ClientID and RedirectURI: the wallet's registration with
	// Authorization Servers. RedirectURI is a private-use URI scheme in
	// reverse.domain:/path or reverse.domain://name/path form or loopback
	// http
	// (walletflow.Config.RedirectURI).
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	// IssuerRoots and VerifierRoots are PEM certificates: the trust
	// anchors for issuers' credentials and Verifiers' requests.
	IssuerRoots   string `json:"issuer_roots"`
	VerifierRoots string `json:"verifier_roots"`
	// RegistrarRoots are PEM certificates: the registrars whose
	// registrations of Verifiers the wallet checks
	// (walletflow.Config.RegistrarRoots). Unset, they're ignored.
	RegistrarRoots string `json:"registrar_roots,omitempty"`
	// MdocReaderRoots are PEM certificates: the mdoc readers recognized
	// when one signs an org-iso-mdoc request
	// (walletflow.Config.MdocReaderRoots). Unset, every request is shown
	// by its origin.
	MdocReaderRoots string `json:"mdoc_reader_roots,omitempty"`
	// MdocReaderRequireEKU recognizes only reader certificates with the
	// ISO/IEC 18013-5 reader authentication extended key usage
	// (mdocdcapi.RequireReaderAuthenticationEKU), and
	// RequireTrustedMdocReader refuses a request no recognized reader
	// signed (walletflow.Config.RequireTrustedMdocReader).
	MdocReaderRequireEKU bool `json:"mdoc_reader_require_eku,omitempty"`
	// VerifierRequireEKU, RegistrarRequireEKU and IssuerRequireEKU,
	// dotted object identifiers, recognize only certificates under
	// VerifierRoots, RegistrarRoots and IssuerRoots with that extended
	// key usage, the one an ecosystem marks its verifiers', registrars'
	// or issuers' certificates with. Outside development, each is
	// required (MdocReaderRequireEKU for MdocReaderRoots) when its roots
	// share a trust anchor with another role's, which would otherwise
	// take that role's certificates for its own. Without
	// IssuerRequireEKU, a received SD-JWT VC's issuer certificate gets
	// the verifier's default issuer check
	// (verifier.DefaultSDJWTIssuerLeafPolicy), which refuses one whose
	// key usage clearly denotes another role, a TLS server's say;
	// IssuerRequireEKU replaces it, as a set
	// walletflow.Config.IssuerLeafPolicy does.
	VerifierRequireEKU  string `json:"verifier_require_eku,omitempty"`
	RegistrarRequireEKU string `json:"registrar_require_eku,omitempty"`
	IssuerRequireEKU    string `json:"issuer_require_eku,omitempty"`
	// IssuerRootsByVCT are each SD-JWT VC type's own trust anchors, PEM
	// certificates by vct: a credential of a type it names must chain to
	// them, not to IssuerRoots, and, with it set, to the roots of each
	// type its aka_vcts name too (walletflow.Config.IssuerRootsByVCT). A
	// type named with an empty string is refused. IssuerRequireEKU
	// applies under them.
	IssuerRootsByVCT map[string]string `json:"issuer_roots_by_vct,omitempty"`
	// MdocIssuerRoots are PEM certificates: the IACAs whose mdocs the
	// wallet receives, in place of IssuerRoots
	// (walletflow.Config.MdocIssuerRoots), and MdocIssuerRootsByDocType
	// each document type's own (walletflow.Config.MdocIssuerRootsByDocType).
	// MdocIssuerRequireEKU, a dotted object identifier, recognizes only
	// document signer certificates with that extended key usage, in
	// place of IssuerRequireEKU (walletflow.Config.MdocIssuerLeafPolicy).
	MdocIssuerRoots          string            `json:"mdoc_issuer_roots,omitempty"`
	MdocIssuerRootsByDocType map[string]string `json:"mdoc_issuer_roots_by_doctype,omitempty"`
	MdocIssuerRequireEKU     string            `json:"mdoc_issuer_require_eku,omitempty"`
	// AcceptMDLSignerWithoutEKU also accepts a document signer
	// certificate with no extended key usage extension, which the
	// default check refuses for lacking the mDL document signer's
	// (mdoc.LenientDocumentSignerPolicy), for issuers whose document
	// signers have none. It can't be set with MdocIssuerRequireEKU, or
	// with IssuerRequireEKU unless MdocIssuerRoots is set, as either
	// already decides which document signers are accepted.
	AcceptMDLSignerWithoutEKU bool `json:"accept_mdl_signer_without_eku,omitempty"`
	// IssuerMetadataRequireEKU recognizes only issuer metadata signed
	// by a certificate under IssuerMetadataRoots with this extended key
	// usage (walletflow.Config.IssuerMetadataLeafPolicy).
	IssuerMetadataRequireEKU string `json:"issuer_metadata_require_eku,omitempty"`
	RequireTrustedMdocReader bool   `json:"require_trusted_mdoc_reader,omitempty"`
	// RequireSignedDCAPIRequests refuses an unsigned OpenID4VP request
	// over the Digital Credentials API, as untrusted_verifier
	// (walletflow.Config.RequireSignedDCAPIRequests).
	RequireSignedDCAPIRequests bool `json:"require_signed_dcapi_requests,omitempty"`
	// AcceptX509SANDNS also answers Verifiers whose client_id has the
	// x509_san_dns prefix, besides x509_hash; it needs VerifierRoots
	// (walletflow.Config.AcceptX509SANDNS).
	AcceptX509SANDNS bool `json:"accept_x509_san_dns,omitempty"`
	// VerifierEndpointDNSNames requires exact DNS names from the trusted verifier certificate.
	VerifierEndpointDNSNames bool `json:"verifier_endpoint_dns_names,omitempty"`
	// VerifierRedirectSchemes, if set, are the only URI schemes besides
	// https a Verifier's redirect_uri may have: the schemes of the
	// Verifier apps the wallet returns holders to, or "https" alone
	// (walletflow.Config.VerifierRedirectSchemes).
	VerifierRedirectSchemes []string `json:"verifier_redirect_schemes,omitempty"`
	// RequireIssuerName refuses a received SD-JWT VC whose iss its
	// signing certificate doesn't name (walletflow.Config.RequireIssuerName).
	RequireIssuerName bool `json:"require_issuer_name,omitempty"`
	// AllowForeignIss receives an SD-JWT VC whose iss isn't the
	// credential_issuer it was requested from, which is refused by
	// default (walletflow.Config.AllowForeignIss).
	AllowForeignIss bool `json:"allow_foreign_iss,omitempty"`
	// CredentialIssuers are the only Credential Issuer Identifiers the
	// wallet takes offers from, each compared exactly: StartIssuance
	// refuses another's offer with CodeUntrustedIssuer before fetching
	// its metadata, so the holder is never asked for a transaction code
	// it would send there (walletflow.Config.CredentialIssuers).
	// AllowAnyCredentialIssuer takes any issuer's offer instead
	// (walletflow.Config.AllowAnyCredentialIssuer). A wallet receiving
	// credentials (issuer_roots, issuer_roots_by_vct or the mdoc ones)
	// decides which issuers' offers it takes, in development too:
	// CredentialIssuers; IssuerMetadataRoots with
	// RequireSignedIssuerMetadata and RequireIssuerMetadataName; or
	// AllowAnyCredentialIssuer, alone (checkCredentialIssuerTrust).
	CredentialIssuers        []string `json:"credential_issuers,omitempty"`
	AllowAnyCredentialIssuer bool     `json:"allow_any_credential_issuer,omitempty"`
	// IssuerMetadataRoots are PEM certificates: the trust anchors for
	// signed Credential Issuer Metadata. With them, signed metadata is
	// asked for and verified; RequireSignedIssuerMetadata refuses an
	// issuer without it, RequireIssuerMetadataName one whose metadata's
	// certificate doesn't name it, and MaxIssuerMetadataAgeSeconds
	// metadata signed longer ago; IssuerMetadataAnyAge accepts metadata
	// of any age instead, and can't be set with it. The two set
	// walletflow.Config.IssuerMetadataAge, which production requires
	// with the roots.
	IssuerMetadataRoots         string `json:"issuer_metadata_roots,omitempty"`
	RequireSignedIssuerMetadata bool   `json:"require_signed_issuer_metadata,omitempty"`
	RequireIssuerMetadataName   bool   `json:"require_issuer_metadata_name,omitempty"`
	MaxIssuerMetadataAgeSeconds int64  `json:"max_issuer_metadata_age_seconds,omitempty"`
	IssuerMetadataAnyAge        bool   `json:"issuer_metadata_any_age,omitempty"`
	// Development relaxes what production requires, for a wallet talking to
	// services on a development machine. Never ship an app with it set. It
	// lets issuers, Authorization Servers and Verifiers be on loopback
	// addresses, over http there too, and status lists on loopback
	// addresses over https (a status list is fetched over https alone);
	// makes requests through an
	// ordinary HTTPS client, which reaches private network addresses,
	// instead of the hardened one (trusting development_roots too, when
	// set); requires no revocation choice for a trust role, so a role in
	// neither revocation nor no_revocation_check is checked for nothing;
	// skips the check that different roles' roots share no anchor; and
	// skips the production checks on receiving credentials: durable stores
	// and keys, and the random source (walletflow.Config.Development).
	Development bool `json:"development"`
	// IssuanceProfile is "openid4vci" (the default) or "haip"
	// (walletflow.Config.IssuanceProfile).
	IssuanceProfile string `json:"issuance_profile,omitempty"`
	// AllowBearerAccessTokens takes an access token an Authorization
	// Server issues as a Bearer token in place of a DPoP-bound one
	// (walletflow.Config.AllowBearerAccessTokens). Without it, such a
	// token fails with bearer_access_token. It can't be set with
	// "issuance_profile": "haip".
	AllowBearerAccessTokens bool `json:"allow_bearer_access_tokens,omitempty"`
	// ProofKeyByJWK names the key of a jwt proof carrying a Key
	// Attestation in jwk, rather than by its index in the attestation
	// (kid "0"), the default, which issuers following ETSI TS 119 472-3
	// require (walletflow.Config.ProofKeyByJWK).
	ProofKeyByJWK bool `json:"proof_key_by_jwk,omitempty"`
	// DevelopmentRoots are PEM certificates the wallet's HTTPS requests
	// trust besides the system's: a development service's own CA, where
	// the platform's trust store can't be given it (Go on Android reads
	// only the system's CA files). RefreshCRLs's fetches trust them too.
	// Only with Development.
	DevelopmentRoots string `json:"development_roots,omitempty"`
	// TLSPins pins hosts' certificates for the wallet's HTTPS requests:
	// host (a name, or "*." and one, matching a label below it) → base64
	// SHA-256 digests of a certificate's SubjectPublicKeyInfo, one of
	// which a certificate in the verified chain must have
	// (walletflow.TLSPins). A mismatch fails the request as tls_pin.
	TLSPins map[string][]string `json:"tls_pins,omitempty"`
	// AllowedPrivateHosts names hosts the wallet may reach at a private
	// address outside development: issuers, Verifiers, status lists and
	// CRL distribution points inside the deployment's own network. Each
	// is a host name, matched exactly and without case: no wildcard, IP
	// address, port or loopback name (walletflow.Config.AllowedPrivateHosts).
	AllowedPrivateHosts []string `json:"allowed_private_hosts,omitempty"`
	// StatusIssuers are the Status Issuers that may sign a credential
	// issuer's status lists on its behalf: issuer → Status Issuer
	// identifiers (walletflow.Config.StatusIssuers).
	StatusIssuers map[string][]string `json:"status_issuers,omitempty"`
	// StatusMaxBytes and IdentifierListMaxBytes are the largest status
	// list and identifier list CheckStatus reads; zero keeps 1 MiB and
	// 4 MiB (walletflow.Config.StatusMaxBytes, IdentifierListMaxBytes).
	StatusMaxBytes         int `json:"status_max_bytes,omitempty"`
	IdentifierListMaxBytes int `json:"identifier_list_max_bytes,omitempty"`
	// StatusMaxAgeSeconds bounds how long ago a status or identifier
	// list CheckStatus accepts may have been signed, at most a year: a
	// list older, fetched or kept, fails the check, so one served from
	// before a revocation isn't accepted until its exp. StatusAnyAge
	// accepts a list of any age instead; it can't be set with
	// StatusMaxAgeSeconds. The two set walletflow.Config.StatusAge
	// (oid4vci.MaxAge or oid4vci.AnyAge). Outside development, a wallet
	// receiving credentials needs one of them.
	StatusMaxAgeSeconds int64  `json:"status_max_age_seconds,omitempty"`
	StatusAudience      string `json:"status_audience,omitempty"`
	StatusAnyAge        bool   `json:"status_any_age,omitempty"`
	// StatusCacheMaxAgeSeconds is how long CheckStatus uses a status or
	// identifier list it fetched before revalidating it: zero means
	// statuslist.DefaultCacheMaxAge, at most a day; never past the
	// list's own ttl or exp. Unlike StatusMaxAgeSeconds, it bounds
	// nothing a server answers with: a list fetched again may be as old
	// as its server makes it.
	StatusCacheMaxAgeSeconds int64 `json:"status_cache_max_age_seconds,omitempty"`
	// StatusCacheDir, an absolute path, keeps the lists CheckStatus
	// verified across launches (statuslist.DirCacheStore): the app's
	// cache directory, say. A launch then revalidates each list it kept
	// with its server, a round trip, rather than downloading it. Empty
	// keeps them in memory only.
	StatusCacheDir string `json:"status_cache_dir,omitempty"`
	// StatusCacheKey, base64 of at least 32 random bytes, authenticates
	// what StatusCacheDir keeps (statuslist.CacheOptions.StoreKey): a
	// list anyone else wrote there is dropped. Keep it in the Keychain
	// or Keystore, the same across launches; the Swift and Kotlin
	// libraries make one and pass it with statusCacheDir. Without it, a
	// kept list is used only within the cache's max age of its iat.
	StatusCacheKey string `json:"status_cache_key,omitempty"`
	// Locales are the holder's preferred languages (BCP 47, most
	// preferred first), for issuers' display metadata.
	Locales []string `json:"locales,omitempty"`
	// BatchSize is how many copies of each credential to request when an
	// issuer offers batches; 0 means walletflow.DefaultBatchSize.
	BatchSize int `json:"batch_size,omitempty"`
	// RequestRefresh asks Authorization Servers for a refresh token
	// (walletflow.Config.RequestRefresh), so RefreshCredential can
	// replace a credential's copies later without the holder signing in.
	RequestRefresh bool `json:"request_refresh,omitempty"`
	// CopyPolicy is which copy of a credential a presentation uses:
	// "per_presentation" (the default) or "per_verifier"
	// (walletflow.Config.CopyPolicy).
	CopyPolicy string `json:"copy_policy,omitempty"`
	// ProximityDeviceAuth is how an in-person response authenticates the
	// mdoc: "signature" (the default) or "mac_preferred", deviceMac
	// where the KeyAgreement (SetKeyAgreement) can agree with the holder
	// key (walletflow.Config.ProximityDeviceAuth).
	ProximityDeviceAuth string `json:"proximity_device_auth,omitempty"`
	// CRLs are PEM "X509 CRL" blocks: the Certificate Revocation Lists
	// the roles Revocation names are checked against, replaced later by
	// SetCRLs. Revocation names the trust roles whose certificate chains
	// must pass a CRL check ("issuer", "issuer_metadata", "registrar",
	// "mdoc_reader", "verifier", "status"; walletflow.Config's
	// *Revocation fields and wallet.X5CVerifierRoots.Revocation). A
	// role named fails closed for any CA it has no current CRL from,
	// until SetCRLs supplies one. NoRevocationCheck names the roles that
	// decline checking revocation (certrevocation.NoCheck). Outside
	// development, each role whose roots are set must be named in one
	// of the two; a role can't be in both. In development, a role in
	// neither checks no revocation.
	CRLs              string   `json:"crls,omitempty"`
	Revocation        []string `json:"revocation,omitempty"`
	NoRevocationCheck []string `json:"no_revocation_check,omitempty"`
	// CRLIssuers are PEM certificates of the CAs that issued
	// certificates pinned in the roots (a leaf in verifier_roots, say),
	// for a role Revocation names: a pinned certificate is checked
	// against its CA's CRL, verified with the CA's certificate from here
	// (certrevocation.CRLs.Issuers). They aren't trust anchors. Without
	// its CA here, a pinned certificate that isn't self-signed is
	// refused, failing closed.
	CRLIssuers string `json:"crl_issuers,omitempty"`
	// CRLDistributionPoints are where RefreshCRLs fetches lists from,
	// each bound to the CA certificate whose list it serves, and
	// CRLDistributionPointsFromRoots adds the distribution points each
	// self-signed CA certificate among the roots of the roles Revocation
	// names, and CRLIssuers, names for its own list. CRLRequireHTTPS
	// refuses plain http ones.
	CRLDistributionPoints          []crlDistributionPoint `json:"crl_distribution_points,omitempty"`
	CRLDistributionPointsFromRoots bool                   `json:"crl_distribution_points_from_roots,omitempty"`
	CRLRequireHTTPS                bool                   `json:"crl_require_https,omitempty"`
}

// proximityDeviceAuth is the walletflow.ProximityDeviceAuth name names.
func proximityDeviceAuth(name string) (walletflow.ProximityDeviceAuth, error) {
	switch name {
	case "", "signature":
		return walletflow.ProximityDeviceSignature, nil
	case "mac_preferred":
		return walletflow.ProximityDeviceMACPreferred, nil
	}
	return 0, fmt.Errorf("proximity_device_auth %q: want signature or mac_preferred", name)
}

// copyPolicy is the walletflow.CopyPolicy name names.
func copyPolicy(name string) (walletflow.CopyPolicy, error) {
	switch name {
	case "", "per_presentation":
		return walletflow.CopyPerPresentation, nil
	case "per_verifier":
		return walletflow.CopyPerVerifier, nil
	}
	return 0, fmt.Errorf("copy_policy %q: want per_presentation or per_verifier", name)
}

// testHTTP, when set (by the mobiletest build), is the HTTP client every
// Wallet made afterwards uses: one trusting the in-process test issuer's
// certificate.
var testHTTP atomic.Pointer[http.Client]

// testKeyBatches, when positive (the mobiletest build counts the
// TestEnvs running), has every Wallet take a WalletProvider that doesn't
// say otherwise to attest key batches, as a TestEnv's does: the Swift
// and Kotlin tests hand Go the TestEnv's provider wrapped in their own,
// which Go can't ask.
var testKeyBatches atomic.Int32

// Wallet is a holder's wallet: walletflow over the app's KeyStore,
// CredentialStore and WalletProvider.
type Wallet struct {
	w    *walletflow.Wallet
	keys KeyStore
	// creds are the wallet's credentials, in the platform's store, for
	// Credential to read one without listing them all.
	creds credentialStore
	ka    *agreement
	cc    *canceller
	// crls are the lists the "revocation" roles check against.
	crls *crlSet

	// refusalRedirect is the redirect_uri the Verifier answered the
	// latest refused request with (TakeRefusalRedirect).
	refusalMu       sync.Mutex
	refusalRedirect string
}

// SetKeyAgreement gives the wallet ka, to agree keys with its holder
// keys for deviceMac when "proximity_device_auth" is "mac_preferred";
// nil removes it, and the wallet signs. It's separate from the KeyStore
// so a KeyStore stays as it was, and a platform that can't agree keys
// needn't implement it.
func (w *Wallet) SetKeyAgreement(ka KeyAgreement) {
	defer recoverOnly(nil)
	if ka == nil {
		w.ka.ka.Store(nil)
		return
	}
	w.ka.ka.Store(&ka)
}

// SetCallbackCanceller gives the wallet c, to end a wait in the
// KeyStore, KeyAgreement or WalletProvider when the call waiting on it
// is cancelled: a holder key's prompt, say, is dismissed, and the call
// returns cancelled at once rather than when the holder answers. nil
// removes it. It's separate from the KeyStore so a KeyStore stays as it
// was.
func (w *Wallet) SetCallbackCanceller(c CallbackCanceller) {
	defer recoverOnly(nil)
	if c == nil {
		w.cc.c.Store(nil)
		return
	}
	w.cc.c.Store(&c)
}

// NewWallet returns a Wallet configured by configJSON:
//
//	{"client_id": "…", "redirect_uri": "…",
//	 "issuer_roots": "<PEM>", "verifier_roots": "<PEM>",
//	 "development": false, "request_refresh": false,
//	 "copy_policy": "per_presentation", "issuance_profile": "openid4vci"}
//
// issuer_roots is needed to receive credentials, and verifier_roots to
// present them. provider may be nil: the wallet then receives
// credentials only from issuers that ask for no attestation, and needs
// no client_id or, for pre-authorized codes, redirect_uri.
// issuance_profile is "openid4vci", the default, following the issuer's
// metadata, or "haip", also refusing issuers outside HAIP 1.0, which
// needs a provider and client_id. allow_bearer_access_tokens takes a
// Bearer access token where an Authorization Server issues one, outside
// "haip".
func NewWallet(configJSON string, keys KeyStore, credentials CredentialStore, provider WalletProvider) (boundResult *Wallet, boundErr error) {
	defer recoverMobileError(&boundErr)
	return NewWalletWithPlatformTrust(configJSON, keys, credentials, provider, nil)
}

// NewWalletWithPlatformTrust constructs a wallet with an additional TLS trust
// policy. The Kotlin wrapper supplies the app's system trust manager.
func NewWalletWithPlatformTrust(configJSON string, keys KeyStore, credentials CredentialStore, provider WalletProvider, trust PlatformTrust) (boundResult *Wallet, boundErr error) {
	defer recoverMobileError(&boundErr)
	var cfg config
	// A misspelled key, a require_* option say, is refused rather than
	// silently left at its default.
	if err := decodeConfig(configJSON, &cfg); err != nil {
		return nil, newError(CodeInvalidInput, fmt.Errorf("configuration: %w", err))
	}
	var err error
	if cfg.platformTrust, err = platformTrustFor(trust, cfg.Development); err != nil {
		return nil, err
	}
	if keys == nil || credentials == nil {
		return nil, newError(CodeInvalidInput, errors.New("a KeyStore and a CredentialStore are required"))
	}
	wcfg, err := walletConfig(cfg)
	if err != nil {
		return nil, err
	}
	crls, err := walletRevocation(cfg, &wcfg)
	if err != nil {
		return nil, err
	}
	ka := &agreement{}
	cc := &canceller{}
	deps := walletflow.Dependencies{
		Keys: keyStore{ks: keys, ka: ka, cc: cc}, Credentials: credentialStore{credentials},
		// crypto/rand.Reader itself, which production assurance requires.
		Random: rand.Reader,
		// Pending deferred credentials, authorizations in progress and
		// refresh grants, kept beside the credentials.
		Deferred: deferredStore{credentials}, Authorizations: authorizationStore{credentials}, Grants: grantStore{credentials},
		HTTP: testHTTP.Load(), // nil: walletflow's own client
		// An issuer's SVG logos reach the app as PNGs, as LogoImage's do.
		SVGRenderer: svglogo.Render,
	}
	// Every record goes to the app's CredentialStore, which keeps them
	// under the platform's data protection (the libraries' own
	// FileCredentialStore: iOS's file protection, or encryption under an
	// Android Keystore key). That protection is the platform's, not a
	// Sealer's, and an app's own store can't declare it across the ABI,
	// so walletflow's check that the stores seal (sealing.Store) is
	// declined rather than claimed for them.
	wcfg.UnsealedStores = true
	// The process's, which readers share too.
	if deps.StatusCache, err = statusCacheFor(cfg.StatusCacheMaxAgeSeconds, cfg.StatusCacheDir, cfg.StatusCacheKey); err != nil {
		return nil, err
	}
	if deps.HTTP, err = walletHTTP(cfg, &wcfg, deps.HTTP); err != nil {
		return nil, err
	}
	if provider != nil {
		deps.Provider = walletProvider{provider, cc}
	}
	w, err := walletflow.New(wcfg, deps)
	if err != nil {
		return nil, newError(CodeInvalidInput, err)
	}
	return &Wallet{w: w, keys: keys, creds: credentialStore{credentials}, ka: ka, cc: cc, crls: crls}, nil
}

// walletRevocation sets the revocation check of each role cfg's
// "revocation" names on wcfg, over a crlSet holding cfg's "crls", which
// it returns for SetCRLs, and certrevocation.NoCheck for each role its
// "no_revocation_check" names. Outside development, it refuses a role
// whose roots are set that neither names. It runs after walletConfig,
// whose VerifierTrust it extends.
func walletRevocation(cfg config, wcfg *walletflow.Config) (*crlSet, error) {
	known := []string{revocationIssuer, revocationIssuerMetadata, revocationRegistrar,
		revocationMdocReader, revocationVerifier, revocationStatus}
	named, err := revocationRoles("revocation", cfg.Revocation, known...)
	if err != nil {
		return nil, err
	}
	declined, err := revocationRoles("no_revocation_check", cfg.NoRevocationCheck, known...)
	if err != nil {
		return nil, err
	}
	client, err := crlHTTP(cfg.Development, cfg.DevelopmentRoots)
	if err != nil {
		return nil, err
	}
	if cfg.platformTrust != nil {
		client, err = platformClient(cfg.platformTrust, walletflow.TLSPins(cfg.TLSPins), cfg.AllowedPrivateHosts, cfg.Development, client)
		if err != nil {
			return nil, err
		}
	}
	crls, err := newCRLSet(cfg.CRLs, cfg.CRLIssuers, crlRefreshConfig{
		points: cfg.CRLDistributionPoints, fromRoots: cfg.CRLDistributionPointsFromRoots,
		roots: walletRevocationRoots(cfg, named), requireHTTPS: cfg.CRLRequireHTTPS, development: cfg.Development,
		http: client, privateHosts: cfg.AllowedPrivateHosts,
	})
	if err != nil {
		return nil, err
	}
	vt, isX5C := wcfg.VerifierTrust.(wallet.X5CVerifierRoots)
	issuerKeys := "issuer_roots, issuer_roots_by_vct, mdoc_issuer_roots or mdoc_issuer_roots_by_doctype"
	receives := receivesCredentials(*wcfg)
	for _, r := range []struct {
		role  string
		keys  string
		inUse bool
		field *certrevocation.Checker
	}{
		{revocationIssuer, issuerKeys, receives, &wcfg.IssuerRevocation},
		{revocationStatus, issuerKeys, receives, &wcfg.StatusRevocation},
		{revocationIssuerMetadata, "issuer_metadata_roots", wcfg.IssuerMetadataRoots != nil, &wcfg.IssuerMetadataRevocation},
		{revocationRegistrar, "registrar_roots", wcfg.RegistrarRoots != nil, &wcfg.RegistrarRevocation},
		{revocationMdocReader, "mdoc_reader_roots", wcfg.MdocReaderRoots != nil, &wcfg.MdocReaderRevocation},
		{revocationVerifier, "verifier_roots", isX5C, &vt.Revocation},
	} {
		when := "outside development"
		if cfg.Development {
			when = ""
		}
		checker, err := revocationChoice(r.role, r.keys, r.inUse, named, declined, when, crls)
		if err != nil {
			return nil, err
		}
		if checker != nil {
			*r.field = checker
		}
	}
	if isX5C {
		wcfg.VerifierTrust = vt
	}
	return crls, nil
}

// walletRevocationRoots is the PEM roots of the roles named, and cfg's
// "crl_issuers", whose CAs' own distribution points
// "crl_distribution_points_from_roots" fetches.
func walletRevocationRoots(cfg config, named map[string]bool) []string {
	roots := []string{cfg.CRLIssuers}
	if named[revocationIssuer] || named[revocationStatus] {
		roots = append(roots, cfg.IssuerRoots, cfg.MdocIssuerRoots)
		for _, vct := range slices.Sorted(maps.Keys(cfg.IssuerRootsByVCT)) {
			roots = append(roots, cfg.IssuerRootsByVCT[vct])
		}
		for _, docType := range slices.Sorted(maps.Keys(cfg.MdocIssuerRootsByDocType)) {
			roots = append(roots, cfg.MdocIssuerRootsByDocType[docType])
		}
	}
	for role, pemText := range map[string]string{
		revocationIssuerMetadata: cfg.IssuerMetadataRoots, revocationRegistrar: cfg.RegistrarRoots,
		revocationMdocReader: cfg.MdocReaderRoots, revocationVerifier: cfg.VerifierRoots,
	} {
		if named[role] {
			roots = append(roots, pemText)
		}
	}
	return roots
}

// RefreshCRLs fetches the Certificate Revocation Lists of the
// configuration's "crl_distribution_points", and with
// "crl_distribution_points_from_roots" those its roots name, and
// returns {"abi", "results": [{"url", "outcome", "error"}], "crls",
// "next_refresh"}. Each list replaces the one held for its CA, for
// every check from then on, only when the CA its distribution point is
// bound to signed it, it's current, complete and not older than the one
// held (as SetCRLs refuses); outcome is "updated", "unchanged" (the
// list held already) or "failed", with error, a "[code] message" text.
// A failure keeps the list held. crls is every list now held, as PEM,
// for the app to persist and pass back as "crls" or to SetCRLs at its
// next launch; next_refresh, RFC 3339, is when to call it again: halfway
// from now to the earliest nextUpdate, at most an hour away, or within
// minutes after a failure. Fetches go over http or https (https only
// with "crl_require_https": the lists are signed) to public addresses
// only, outside development, at most 1 MiB each, following redirects
// only on the same host (certrevocation.Refresher). With no
// distribution points configured it's invalid_input with detail
// not_configured; cancelling op is cancelled. Safe to call while
// presentations run.
func (w *Wallet) RefreshCRLs(op *Operation) (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	return w.crls.refresh(op.context())
}

// SetCRLs replaces the Certificate Revocation Lists the configuration's
// "revocation" roles are checked against with pemText's "X509 CRL"
// blocks, for every check from now on: call it whenever fresh lists are
// fetched, before the current ones' nextUpdate passes. Text holding
// anything else, or a list that doesn't parse, is invalid_input, and the
// lists are left as they were; so is a CA's list older than the one
// held for it (a lower CRL number, or an earlier thisUpdate where either
// has none), so a list replayed from a plain-http distribution point
// can't un-revoke a certificate, and a list naming a CA the
// configuration has (crl_issuers, a distribution point's issuer, a CA
// certificate in the roots of a role "revocation" names) that the CA
// didn't sign, so a forged one can't hold the genuine ones to it (only
// lists such a CA signed are held to the older-list rule). Empty text
// removes them all, and a role checked then fails closed.
func (w *Wallet) SetCRLs(pemText string) (boundErr error) {
	defer recoverMobileError(&boundErr)
	if err := w.crls.set(pemText); err != nil {
		return newError(CodeInvalidInput, fmt.Errorf("crls: %w", err))
	}
	return nil
}

// walletConfig is cfg as walletflow's Config, its HTTP settings aside
// (walletHTTP).
func walletConfig(cfg config) (walletflow.Config, error) {
	wcfg := walletflow.Config{
		ClientID: cfg.ClientID, RedirectURI: cfg.RedirectURI, Development: cfg.Development, Locales: cfg.Locales,
		BatchSize: cfg.BatchSize, RequestRefresh: cfg.RequestRefresh, AllowBearerAccessTokens: cfg.AllowBearerAccessTokens,
		ProofKeyByJWK: cfg.ProofKeyByJWK, RequireTrustedMdocReader: cfg.RequireTrustedMdocReader,
		RequireSignedDCAPIRequests: cfg.RequireSignedDCAPIRequests, AcceptX509SANDNS: cfg.AcceptX509SANDNS,
		VerifierRedirectSchemes: cfg.VerifierRedirectSchemes, AllowedPrivateHosts: cfg.AllowedPrivateHosts,
	}
	if cfg.VerifierEndpointDNSNames {
		if cfg.VerifierRoots == "" {
			return walletflow.Config{}, newError(CodeInvalidInput, errors.New("verifier_endpoint_dns_names needs verifier_roots"))
		}
		wcfg.VerifierEndpointPolicy = wallet.VerifierDNSNames
	}
	if cfg.AcceptX509SANDNS && cfg.VerifierRoots == "" {
		return walletflow.Config{}, newError(CodeInvalidInput, errors.New("accept_x509_san_dns needs verifier_roots: an x509_san_dns name is the Verifier's only through a chain to them"))
	}
	switch cfg.IssuanceProfile {
	case "", "openid4vci":
	case "haip":
		wcfg.IssuanceProfile = walletflow.ProfileHAIP
	default:
		return walletflow.Config{}, newError(CodeInvalidInput, fmt.Errorf("issuance_profile %q: want \"openid4vci\" or \"haip\"", cfg.IssuanceProfile))
	}
	if cfg.AllowBearerAccessTokens && wcfg.IssuanceProfile == walletflow.ProfileHAIP {
		return walletflow.Config{}, newError(CodeInvalidInput, errors.New(`allow_bearer_access_tokens can't be set with "issuance_profile": "haip", which takes only DPoP-bound access tokens`))
	}
	policy, err := copyPolicy(cfg.CopyPolicy)
	if err != nil {
		return walletflow.Config{}, newError(CodeInvalidInput, err)
	}
	wcfg.CopyPolicy = policy
	if wcfg.IssuerRoots, err = optionalCertPool("issuer_roots", cfg.IssuerRoots); err != nil {
		return walletflow.Config{}, err
	}
	if wcfg.IssuerRootsByVCT, err = optionalCertPoolsByType("issuer_roots_by_vct", cfg.IssuerRootsByVCT); err != nil {
		return walletflow.Config{}, err
	}
	wcfg.StatusIssuers = cfg.StatusIssuers
	wcfg.StatusMaxBytes, wcfg.IdentifierListMaxBytes = cfg.StatusMaxBytes, cfg.IdentifierListMaxBytes
	wcfg.RequireIssuerName, wcfg.AllowForeignIss = cfg.RequireIssuerName, cfg.AllowForeignIss
	if slices.Contains(cfg.CredentialIssuers, "") {
		return walletflow.Config{}, newError(CodeInvalidInput, errors.New("credential_issuers names an empty issuer"))
	}
	wcfg.CredentialIssuers, wcfg.AllowAnyCredentialIssuer = cfg.CredentialIssuers, cfg.AllowAnyCredentialIssuer
	if wcfg.IssuerMetadataRoots, err = optionalCertPool("issuer_metadata_roots", cfg.IssuerMetadataRoots); err != nil {
		return walletflow.Config{}, err
	}
	if (cfg.RequireSignedIssuerMetadata || cfg.RequireIssuerMetadataName) && wcfg.IssuerMetadataRoots == nil {
		return walletflow.Config{}, newError(CodeInvalidInput, errors.New("require_signed_issuer_metadata and require_issuer_metadata_name need issuer_metadata_roots"))
	}
	if wcfg.IssuerMetadataAge, err = issuerMetadataAge(cfg.MaxIssuerMetadataAgeSeconds, cfg.IssuerMetadataAnyAge); err != nil {
		return walletflow.Config{}, err
	}
	wcfg.RequireSignedIssuerMetadata, wcfg.RequireIssuerMetadataName = cfg.RequireSignedIssuerMetadata, cfg.RequireIssuerMetadataName
	verifierRoots, err := optionalCertPool("verifier_roots", cfg.VerifierRoots)
	if err != nil {
		return walletflow.Config{}, err
	}
	if err := checkRoleRoots(cfg); err != nil {
		return walletflow.Config{}, err
	}
	verifierPolicy, err := roleEKU("verifier_require_eku", cfg.VerifierRequireEKU)
	if err != nil {
		return walletflow.Config{}, err
	}
	wcfg.RoleSeparation = walletflow.RoleSeparation{
		Issuer: cfg.IssuerRequireEKU != "", MdocIssuer: cfg.MdocIssuerRequireEKU != "",
		IssuerMetadata: cfg.IssuerMetadataRequireEKU != "", Registrar: cfg.RegistrarRequireEKU != "",
		Verifier: cfg.VerifierRequireEKU != "",
	}
	if verifierRoots != nil {
		wcfg.VerifierTrust = wallet.X5CVerifierRoots{Roots: verifierRoots, LeafPolicy: verifierPolicy}
	}
	if wcfg.IssuerMetadataLeafPolicy, err = roleEKU("issuer_metadata_require_eku", cfg.IssuerMetadataRequireEKU); err != nil {
		return walletflow.Config{}, err
	}
	if wcfg.IssuerLeafPolicy, err = roleEKU("issuer_require_eku", cfg.IssuerRequireEKU); err != nil {
		return walletflow.Config{}, err
	}
	if err := mdocIssuerTrust(cfg, &wcfg); err != nil {
		return walletflow.Config{}, err
	}
	if wcfg.RegistrarRoots, err = optionalCertPool("registrar_roots", cfg.RegistrarRoots); err != nil {
		return walletflow.Config{}, err
	}
	if wcfg.RegistrarLeafPolicy, err = roleEKU("registrar_require_eku", cfg.RegistrarRequireEKU); err != nil {
		return walletflow.Config{}, err
	}
	if wcfg.MdocReaderRoots, err = optionalCertPool("mdoc_reader_roots", cfg.MdocReaderRoots); err != nil {
		return walletflow.Config{}, err
	}
	if cfg.MdocReaderRequireEKU {
		wcfg.MdocReaderLeafPolicy = mdocdcapi.RequireReaderAuthenticationEKU
	}
	if wcfg.ProximityDeviceAuth, err = proximityDeviceAuth(cfg.ProximityDeviceAuth); err != nil {
		return walletflow.Config{}, newError(CodeInvalidInput, err)
	}
	if err := checkCredentialIssuerTrust(wcfg); err != nil {
		return walletflow.Config{}, err
	}
	// As walletflow requires them, with the configuration's own keys in
	// its errors.
	if wcfg.StatusAge, err = statusMaxAge(cfg.StatusMaxAgeSeconds, cfg.StatusAnyAge, !cfg.Development && receivesCredentials(wcfg)); err != nil {
		return walletflow.Config{}, err
	}
	wcfg.StatusAudience = cfg.StatusAudience
	return wcfg, nil
}

// checkCredentialIssuerTrust is walletflow.New's check that a wallet
// receiving credentials decides which issuers' offers it takes, and
// decides it once, with the configuration's own keys in its errors:
// credential_issuers; issuer_metadata_roots with
// require_signed_issuer_metadata and require_issuer_metadata_name; or
// allow_any_credential_issuer, which can't be set with either.
func checkCredentialIssuerTrust(wcfg walletflow.Config) error {
	listed := len(wcfg.CredentialIssuers) > 0
	named := wcfg.RequireSignedIssuerMetadata && wcfg.RequireIssuerMetadataName &&
		wcfg.IssuerMetadataRoots != nil && !wcfg.IssuerMetadataRoots.Equal(x509.NewCertPool())
	receives := receivesCredentials(wcfg)
	switch {
	case wcfg.AllowAnyCredentialIssuer && (listed || named):
		return newError(CodeInvalidInput, errors.New("allow_any_credential_issuer takes any issuer's offer, but credential_issuers "+
			"or require_signed_issuer_metadata with require_issuer_metadata_name limit them; set one"))
	case receives && !listed && !named && !wcfg.AllowAnyCredentialIssuer:
		return newError(CodeInvalidInput, errors.New("a wallet receiving credentials must decide which issuers' offers it takes: "+
			"credential_issuers; or issuer_metadata_roots with require_signed_issuer_metadata and require_issuer_metadata_name; "+
			"or allow_any_credential_issuer to take any issuer's"))
	}
	return nil
}

// receivesCredentials reports whether wcfg trusts any credential
// issuer, as walletflow decides it: issuer_roots, issuer_roots_by_vct,
// mdoc_issuer_roots or mdoc_issuer_roots_by_doctype.
func receivesCredentials(wcfg walletflow.Config) bool {
	return wcfg.IssuerRoots != nil || len(wcfg.IssuerRootsByVCT) > 0 || wcfg.MdocIssuerRoots != nil || len(wcfg.MdocIssuerRootsByDocType) > 0
}

// mdocIssuerTrust sets wcfg's mdoc-specific issuer trust from cfg's
// mdoc_issuer_roots, mdoc_issuer_roots_by_doctype and
// mdoc_issuer_require_eku.
func mdocIssuerTrust(cfg config, wcfg *walletflow.Config) error {
	var err error
	if wcfg.MdocIssuerRoots, err = optionalCertPool("mdoc_issuer_roots", cfg.MdocIssuerRoots); err != nil {
		return err
	}
	if wcfg.MdocIssuerRootsByDocType, err = optionalCertPoolsByType("mdoc_issuer_roots_by_doctype", cfg.MdocIssuerRootsByDocType); err != nil {
		return err
	}
	if !cfg.AcceptMDLSignerWithoutEKU {
		wcfg.MdocIssuerLeafPolicy, err = roleEKU("mdoc_issuer_require_eku", cfg.MdocIssuerRequireEKU)
		return err
	}
	switch {
	case cfg.MdocIssuerRequireEKU != "":
		return newError(CodeInvalidInput, errors.New("accept_mdl_signer_without_eku can't be set with mdoc_issuer_require_eku, which already decides which document signers are accepted"))
	case cfg.IssuerRequireEKU != "" && cfg.MdocIssuerRoots == "":
		// Some mdocs would then chain to issuer_roots, held to
		// issuer_require_eku, which the lenient check would replace.
		return newError(CodeInvalidInput, errors.New("accept_mdl_signer_without_eku needs mdoc_issuer_roots when issuer_require_eku is set"))
	}
	wcfg.MdocIssuerLeafPolicy = mdoc.LenientDocumentSignerPolicy
	return nil
}

// optionalCertPoolsByType is the PEM certificates of each type the
// config key name gives roots, as a pool, by type; nil when it names
// none. Unlike an unset key, an empty entry names its type with no
// roots: none of its credentials are accepted.
func optionalCertPoolsByType(name string, pems map[string]string) (map[string]*x509.CertPool, error) {
	if len(pems) == 0 {
		return nil, nil
	}
	pools := make(map[string]*x509.CertPool, len(pems))
	for typ, pemText := range pems {
		pool, err := optionalCertPool(fmt.Sprintf("%s[%q]", name, typ), pemText)
		if err != nil {
			return nil, err
		}
		pools[typ] = pool
	}
	return pools, nil
}

// optionalCertPool is the PEM certificates of the config key name as a
// pool, or nil when there are none.
func optionalCertPool(name, pemText string) (*x509.CertPool, error) {
	if pemText == "" {
		return nil, nil
	}
	pool, err := certPool(pemText)
	if err != nil {
		return nil, newError(CodeInvalidInput, fmt.Errorf("%s: %w", name, err))
	}
	return pool, nil
}

// walletHTTP is the HTTP client the wallet uses: client (a test one) or,
// for development_roots, a development client, pinned to cfg's
// tls_pins. nil leaves walletflow its own client, which it pins itself
// (wcfg.TLSPins).
func walletHTTP(cfg config, wcfg *walletflow.Config, client *http.Client) (*http.Client, error) {
	var err error
	if cfg.DevelopmentRoots != "" {
		if !cfg.Development {
			return nil, newError(CodeInvalidInput, errors.New("development_roots needs development"))
		}
		if client == nil {
			if client, err = developmentClient(cfg.DevelopmentRoots); err != nil {
				return nil, newError(CodeInvalidInput, fmt.Errorf("development_roots: %w", err))
			}
		}
	}
	pins := walletflow.TLSPins(cfg.TLSPins)
	if cfg.platformTrust != nil {
		return platformClient(cfg.platformTrust, pins, cfg.AllowedPrivateHosts, cfg.Development, client)
	}
	if len(pins) == 0 {
		return client, nil
	}
	if err := pins.Validate(); err != nil {
		return nil, newError(CodeInvalidInput, fmt.Errorf("tls_pins: %w", err))
	}
	// walletflow pins its own client; a development or test one is this
	// package's to pin.
	if client == nil {
		wcfg.TLSPins = pins
		return nil, nil
	}
	if client, err = withTLSCheck(client, pins.VerifyConnection); err != nil {
		return nil, newError(CodeInternal, err)
	}
	return client, nil
}

// developmentClient is an HTTP client trusting the system's CAs and
// those of pemText, as walletflow's own in development: no address
// restrictions, its timeout.
func developmentClient(pemText string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(pemText)) {
		return nil, errors.New("no PEM certificates")
	}
	transport := defaulttransport.Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport, Timeout: developmentTimeout}, nil
}

// withTLSCheck composes the check with any verification on a development transport.
func withTLSCheck(c *http.Client, verify func(tls.ConnectionState) error) (*http.Client, error) {
	base, ok := c.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("tls_pins: the HTTP client's transport isn't an *http.Transport")
	}
	transport := base.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	// After any check the client already makes, not instead of it.
	if prev := transport.TLSClientConfig.VerifyConnection; prev != nil {
		transport.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if err := prev(cs); err != nil {
				return err
			}
			return verify(cs)
		}
	} else {
		transport.TLSClientConfig.VerifyConnection = verify
	}
	pinned := *c
	pinned.Transport = transport
	return &pinned, nil
}

// developmentTimeout bounds each request of developmentClient's, as
// walletflow's own client's are.
const developmentTimeout = 10 * time.Second

func certPool(pemText string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pemText)) {
		return nil, errors.New("no PEM certificates")
	}
	return pool, nil
}

// Credentials returns {"abi", "credentials": [{"id",
// "credential_issuer", "configuration_id", "format", "vct", "doctype",
// "received_at", "holder_key_present"}]}: every credential the wallet
// holds.
func (w *Wallet) Credentials() (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	creds, err := w.w.Credentials(context.Background())
	if err != nil {
		return "", classify(err)
	}
	summaries := make([]credentialSummary, 0, len(creds))
	for _, c := range creds {
		s, err := w.summary(c)
		if err != nil {
			return "", err
		}
		summaries = append(summaries, s)
	}
	return marshal(struct {
		result
		Credentials []credentialSummary `json:"credentials"`
	}{result{ABIVersion}, summaries})
}

// Credential returns one credential for display: its summary with
// "claims" — an SD-JWT VC's claims, or an mdoc's namespace → element →
// value, byte strings in base64 — or not_found.
func (w *Wallet) Credential(id string) (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	// One record read, not the whole store listed (and on Android each
	// record's key unwrapped).
	c, err := w.creds.Get(context.Background(), id)
	if errors.Is(err, walletflow.ErrNotFound) {
		return "", newError(CodeNotFound, fmt.Errorf("no credential %q", id))
	}
	if err != nil {
		return "", classify(err)
	}
	s, err := w.summary(c)
	if err != nil {
		return "", err
	}
	return marshal(struct {
		result
		credentialSummary
		Claims any `json:"claims"`
	}{result{ABIVersion}, s, jsonClaims(c.Claims)})
}

// summary is c's summary, with whether its holder key is still present.
func (w *Wallet) summary(c walletflow.StoredCredential) (credentialSummary, error) {
	s := summaryOf(c)
	pub, err := w.keys.PublicKey(c.HolderKeyID)
	if err != nil {
		return credentialSummary{}, newError(CodePlatform, fmt.Errorf("credential %q's holder key: %w", c.ID, err))
	}
	present := len(pub) > 0
	s.HolderKeyPresent = &present
	return s, nil
}

// HolderKeyIDs returns {"abi", "key_ids": [...]}: the IDs of the keys
// the wallet still needs — its credentials' holder keys, each pending
// deferred credential's holder and DPoP keys, and each refresh grant
// in use's wallet instance key (a grant no credential uses is forgotten,
// with its key). Every other key in the KeyStore belongs to an issuance
// or refresh in progress — or to none, left by one that never finished —
// so an app sweeping orphaned keys at launch, before any issuance or
// refresh, keeps these and may delete the rest.
func (w *Wallet) HolderKeyIDs() (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	ids, err := w.w.KeysInUse(context.Background())
	if err != nil {
		return "", classify(err)
	}
	if ids == nil {
		ids = []string{}
	}
	return marshal(struct {
		result
		KeyIDs []string `json:"key_ids"`
	}{result{ABIVersion}, ids})
}

// CheckStatus checks the credential credentialID names, records its
// revocation status, and returns the credential's summary with it
// ("status": {"value": "valid" | "invalid" | "suspended" | "0x…" |
// "unknown", "reason", "checked_at"}). It verifies each live copy's
// issuer certificate chain again under the roots configured now and,
// with "issuer" in "revocation", the CRLs held now: a signer revoked
// since makes the credential "invalid" ("reason":
// "issuer_certificate_revoked") until a CRL no longer names it, and no
// current CRL "unknown" ("no_current_crl"), not an error
// (walletflow.Wallet.CheckStatus). It fetches the issuer's status list
// for the credential and checks its signature. A credential with
// neither a status or identifier list nor an issuer chain to check is
// returned as it is, as is an expired one, whose lists aren't fetched.
// An mdoc's identifier list (ISO/IEC 18013-5 §12.3.6.4) is checked
// too, under the certificate its MSO names, if any, and otherwise the
// configured mdoc roots: on it, the mdoc is "invalid". A list's revocation is
// final: a copy found revoked keeps the credential "invalid" until it
// expires, its lists not fetched again. A status naming no mechanism
// the wallet knows is "unknown" unless a list it names too says
// otherwise than valid. Each list covers many credentials, so fetching
// it doesn't tell the issuer which one is checked.
func (w *Wallet) CheckStatus(op *Operation, credentialID string) (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	c, err := w.w.CheckStatus(op.context(), credentialID)
	if err != nil {
		return "", classify(err)
	}
	s, err := w.summary(c)
	if err != nil {
		return "", err
	}
	return marshal(struct {
		result
		credentialSummary
	}{result{ABIVersion}, s})
}

// DeleteCredential deletes the credential id names, and its holder
// keys, and its refresh grant once no other credential uses it, first
// revoking the refresh token at the Authorization Server (RFC 7009),
// best effort: a network request.
func (w *Wallet) DeleteCredential(id string) (boundErr error) {
	defer recoverMobileError(&boundErr)
	return classify(w.w.DeleteCredential(context.Background(), id))
}

// marshal returns v as JSON text.
func marshal(v any) (string, error) {
	out, err := json.Marshal(v)
	if err != nil {
		return "", newError(CodeInternal, err)
	}
	return string(out), nil
}

// issuerMetadataAge is a Wallet's "max_issuer_metadata_age_seconds" and
// "issuer_metadata_any_age" as walletflow.Config.IssuerMetadataAge, the
// one limit both set: refused negative, over what a duration holds, or
// set together. Unset, the limit is left to walletflow, which requires
// it with issuer_metadata_roots outside development.
func issuerMetadataAge(seconds int64, anyAge bool) (oid4vci.AgeLimit, error) {
	switch {
	case seconds > math.MaxInt64/int64(time.Second):
		return oid4vci.AgeLimit{}, newError(CodeInvalidInput, errors.New("max_issuer_metadata_age_seconds exceeds the supported duration"))
	case seconds < 0:
		return oid4vci.AgeLimit{}, newError(CodeInvalidInput, errors.New("max_issuer_metadata_age_seconds must not be negative"))
	case seconds > 0 && anyAge:
		return oid4vci.AgeLimit{}, newError(CodeInvalidInput, errors.New("set max_issuer_metadata_age_seconds or issuer_metadata_any_age, not both"))
	case anyAge:
		return oid4vci.AnyAge(), nil
	}
	return oid4vci.MaxAge(time.Duration(seconds) * time.Second), nil
}
