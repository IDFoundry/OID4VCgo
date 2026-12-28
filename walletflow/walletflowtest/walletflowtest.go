// Package walletflowtest runs a complete HAIP 1.0 Credential Issuer in
// process — or, with Options, one outside HAIP that OpenID4VCI 1.0
// allows (Anonymous) — for tests that drive a wallet built on walletflow end to end
// (walletflow's own, and the mobile module's): a fapigo/server
// Authorization Server authenticating wallets by Wallet Attestation, an
// issuer.Issuer taking Key Attestations (the attestation proof type),
// with the authorization code grant (consent approved automatically),
// the pre-authorized code grant with a PIN, deferred issuance and
// notifications, plus the Wallet Provider that attests the wallet and
// its keys, and an OpenID4VP Verifier (StartVerifier). Each Env serves
// over TLS on a loopback address until Close.
//
// It is test infrastructure: every key and certificate is generated at
// New, the Wallet Provider attests anything, and the issuer approves
// every authorization request at once.
//
// Experimental: this package may change in any minor release, after v1
// too. See COMPATIBILITY.md.
package walletflowtest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/issuer/fapiresource"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	oid4vcgostorage "go.idfoundry.dev/oid4vcgo/storage"
)

// The credential configurations the issuer offers.
const (
	SDJWTConfigurationID = "test_sdjwt"
	MdocConfigurationID  = "test_mdoc"
	DocType              = "org.example.test.1"
	NameSpace            = "org.example.test.1"
	// MdocConfigurationID2 and MdocConfigurationID3 issue mdocs of two
	// more document types, each with the same elements in its own
	// namespace, for a request asking for several documents at once.
	MdocConfigurationID2 = "test_mdoc_2"
	DocType2             = "org.example.test.2"
	NameSpace2           = "org.example.test.2"
	MdocConfigurationID3 = "test_mdoc_3"
	DocType3             = "org.example.test.3"
	NameSpace3           = "org.example.test.3"

	// DeferredPollInterval is how long the issuer asks the wallet to
	// wait between polls of a deferred credential
	// (issuer.Limits.DeferredIssuancePollInterval), and so the least
	// time between two polls of one transaction that run its Resolve:
	// a sooner poll is answered as still pending. Decide moves the
	// issuer's Clock this far ahead.
	DeferredPollInterval = time.Second
)

// mdocDocTypes are the mdoc configurations' document types, which are
// their namespaces too.
var mdocDocTypes = map[string]string{
	MdocConfigurationID: DocType, MdocConfigurationID2: DocType2, MdocConfigurationID3: DocType3,
}

// The wallet's registration with the Authorization Server.
const (
	ClientID       = "https://wallet.example/client"
	RedirectURI    = "https://wallet.example/callback"
	ProviderIssuer = "https://wallet-provider.example"
)

// The credentials' claims: family_name and given_name, selectively
// disclosable in the SD-JWT VC, and elements of NameSpace in the mdoc;
// and a portrait, Portrait: the SD-JWT VC's picture, as a data: URL, and
// the mdoc's portrait element.
const (
	FamilyName = "Doe"
	GivenName  = "Jane"
)

// The issuer's display metadata (OID4VCI 1.0 §12.2.4): its name, and
// each credential's name, description and colours, in English, with a
// German name too; and a logo, given as a data: URI and also served at
// LogoPath.
const (
	IssuerName      = "Test Issuer"
	SDJWTName       = "Test PID"
	SDJWTNameDE     = "Test-Personalausweis"
	MdocName        = "Test mdoc"
	Description     = "A test credential"
	BackgroundColor = "#12107c"
	TextColor       = "#ffffff"
	LogoPath        = "/logo.png"
	LogoAltText     = "Test Issuer logo"
)

// StatusListPath is where the issuer serves its Token Status List: every
// credential references it.
const StatusListPath = "/status-list"

const preAuthorizedCodeGrantType = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

// Options configures an Env.
type Options struct {
	// Defer has the Credential Endpoint defer every credential: the
	// wallet polls until Env.Decide approves or denies them.
	Defer bool
	// BatchSize, when 2 or more, has the issuer offer batch issuance of
	// up to that many copies of a credential, each bound to its own key.
	BatchSize int
	// RedirectURIs are registered for the wallet as well as
	// RedirectURI: an app's private-use URI scheme redirect, say. The
	// wallet is registered as a native app, so each must be a form RFC
	// 8252 allows one.
	RedirectURIs []string
	// JWTKeyAttestation has the issuer take the jwt proof type with a
	// key attestation in each proof's key_attestation header (HAIP 1.0
	// §4.5.1, haip.RecommendedJWTKeyAttestationProofType) instead of the
	// attestation proof type.
	JWTKeyAttestation bool
	// AttestationChallenges has the Authorization Server offer a
	// challenge endpoint, and refuse a Client Attestation PoP at its
	// pushed authorization request and token endpoints without a
	// challenge from it, each used once
	// (draft-ietf-oauth-attestation-based-client-auth-07 §8).
	AttestationChallenges bool
	// Anonymous makes the issuer one outside HAIP, as OpenID4VCI 1.0
	// allows: it serves only the pre-authorized code grant
	// (PreAuthorizedCodeOnly), redeemed with no client authentication
	// (pre-authorized_grant_anonymous_access_supported, §12.3; the
	// token request's DPoP proof checked by the Authorization Server
	// without a client, VerifyTokenRequestDPoP), and
	// takes jwt proofs (Appendix F.1) with no key attestation, or with
	// JWTKeyAttestation one in each. An authorization code offer can't be
	// redeemed at it.
	Anonymous bool
	// BearerTokens has the Authorization Server issue Bearer access
	// tokens, not DPoP-bound ones, to the pre-authorized code grant
	// under Anonymous, as RFC 9449 §5 lets it.
	BearerTokens bool
	// AnonymousRefresh (with Anonymous) has the issuer issue refresh tokens to
	// public clients, bound to the token request's DPoP key (RFC 9449
	// §5), under BearerTokens too.
	AnonymousRefresh bool
	// PlainClaims are SD-JWT VC claims issued in plaintext, not
	// selectively disclosable: every presentation sends them.
	PlainClaims map[string]any
	// SDJWTIss is the SD-JWT VC's iss, none when "". The issuer's
	// certificate names no one, so a credential with one has the shape
	// of the EU reference PID: an iss its certificate doesn't name, and
	// a status list signed with the same key.
	SDJWTIss string
	// IssuerSignerExtKeyUsage, if set, is the extended key usage of the
	// certificate the credentials are signed with, in place of the mDL
	// document signer's: x509.ExtKeyUsageServerAuth alone makes it a TLS
	// server's, which a wallet refuses by default for an SD-JWT VC
	// (verifier.DefaultSDJWTIssuerLeafPolicy).
	IssuerSignerExtKeyUsage []x509.ExtKeyUsage

	// MdocUnscoped publishes the mdoc configuration without a scope, as
	// OpenID4VCI allows one only issued through a pre-authorized code or
	// authorization_details to be.
	MdocUnscoped bool
	// NoNonceEndpoint has the issuer publish no nonce endpoint: its
	// proofs then carry no c_nonce, and iat dates them (OpenID4VCI 1.0
	// §7, Appendix F.4).
	NoNonceEndpoint bool
	// PreAuthorizedCodeOnly has the Authorization Server's metadata
	// publish no authorization or pushed authorization request endpoint,
	// as a server serving only the pre-authorized code grant does: its
	// offers, refresh and revocation then work from the token and
	// revocation endpoints alone.
	PreAuthorizedCodeOnly bool
	// CredentialAuthorizationDetails has the Authorization Server take
	// openid_credential authorization_details at its pushed
	// authorization request (issuer.AuthorizationDetailRARDefinition),
	// and its consent grant each one requested with a
	// credential_identifier it mints (OpenID4VCI 1.0 §6.2). With
	// MdocUnscoped, a wallet requests the mdoc configuration that way.
	CredentialAuthorizationDetails bool
	// AlterBatch, if set, changes each batch's credentials once they have
	// their status list entries, before they're signed: to issue copies
	// that differ, which a wallet must refuse.
	AlterBatch func(batch []*issuer.CredentialInstance)
	// SignMetadata, if set, has the issuer sign its Credential Issuer
	// Metadata (OpenID4VCI 1.0 §12.2.3) for a wallet that asks for it,
	// with the signer it returns given the issuer's identifier.
	SignMetadata func(issuerURL string) *issuer.MetadataSigner
	// LogoURI, if set, is the URI of the issuer's logo and of every
	// credential's, in place of an inline PNG: an SVG data: URI, say,
	// for a wallet's SVGRenderer to draw.
	LogoURI string

	// extraResources are resources the Authorization Server accepts
	// besides the Credential Issuer, as one serving other Credential
	// Issuers too would: set by this package's tests only, to check
	// that the consent step grants the Credential Issuer alone.
	extraResources []string
}

// Clock is the issuer's clock in an Env: real time plus whatever
// Advance added, so a test can pass an interval the issuer measures
// without waiting it out.
type Clock struct{ offset atomic.Int64 }

// Now is the time, as the issuer sees it.
func (c *Clock) Now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// Advance moves the issuer's clock d ahead of where it was.
func (c *Clock) Advance(d time.Duration) { c.offset.Add(int64(d)) }

// Env is a running issuer and Wallet Provider.
type Env struct {
	// IssuerURL is the Credential Issuer and Authorization Server.
	IssuerURL string
	// HTTP trusts the issuer's TLS certificate, TLSCertificate: the
	// same self-signed certificate serves the Verifier too.
	HTTP           *http.Client
	TLSCertificate *x509.Certificate
	// IssuerRoots holds IssuerCA, the trust anchor of the credentials'
	// signer.
	IssuerRoots  *x509.CertPool
	IssuerCA     *x509.Certificate
	issuerCAKey  *ecdsa.PrivateKey
	issuerSigner *x509.Certificate
	// RegistrarRoots holds the trust anchor of the registrar that
	// registers Verifiers started with StartRegisteredVerifier.
	RegistrarRoots *x509.CertPool
	RegistrarCA    *x509.Certificate
	registrarCert  *x509.Certificate
	registrarKey   *ecdsa.PrivateKey
	// Provider attests the wallet and its keys.
	Provider *Provider
	// Clock is the issuer's clock: real time, moved ahead by Decide,
	// and by Advance, to pass an interval the issuer measures.
	Clock *Clock

	iss          *issuer.Issuer
	srv          *server.Server
	accessTokens server.AccessTokenIssuer
	preAuthCodes issuer.PreAuthorizedCodeStore
	plainClaims  map[string]any
	sdjwtIss     string
	vct          string
	alterBatch   func([]*issuer.CredentialInstance)

	mu            sync.Mutex
	grantIDs      []string // every authorization code grant's, for RevokeGrants
	revocations   int      // refresh tokens the Authorization Server revoked
	nonceRetries  int      // Credential Requests refused for a DPoP nonce
	revoked       []uint8  // the status list, one entry per credential issued
	publisher     *statuslist.Publisher
	closers       []func()
	deferAll      bool
	decision      *bool
	notifications []oid4vci.NotificationEvent
	// minted are the credential_identifiers the consent minted, by
	// subject, and presented those Credential Requests named, under
	// Options.CredentialAuthorizationDetails.
	minted    map[string][]string
	presented []string

	// Set once in New, before the server starts, and only read after:
	// mu guards challenges' entries, not the map itself.
	//
	// challenges are the attestation challenges issued and not yet
	// used, under Options.AttestationChallenges.
	challenges map[string]bool
	// anonymous is Options.Anonymous.
	anonymous bool
	// public mints and checks the anonymous grant's own tokens, under
	// Options.BearerTokens or AnonymousRefresh; nil otherwise.
	public *publicTokens
}

// New starts an Env. Close stops it.
func New(opts Options) (env *Env, err error) {
	defer recoverInto(&err)
	if (opts.BearerTokens || opts.AnonymousRefresh) && !opts.Anonymous {
		return nil, errors.New("walletflowtest: BearerTokens and AnonymousRefresh need Anonymous")
	}
	ts := httptest.NewUnstartedServer(nil)
	e := &Env{IssuerURL: "https://" + ts.Listener.Addr().String(), Clock: &Clock{}, preAuthCodes: oid4vcgostorage.NewPreAuthorizedCodeStore(), plainClaims: opts.PlainClaims, sdjwtIss: opts.SDJWTIss, alterBatch: opts.AlterBatch}
	e.vct = e.IssuerURL + "/vct/test"
	e.deferAll = opts.Defer
	e.Provider = newProvider()

	tokenEndpoint := e.endpoint("/token")
	accessKeys, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.AccessTokenSigning: fapi.ES256})
	must(err)
	e.accessTokens, err = server.NewJWTAccessTokens(accessKeys, fapi.ES256)
	must(err)
	asCfg, err := haip.RecommendedAuthorizationServerConfig()
	must(err)
	asCfg.Issuer = e.issuerURL()
	asCfg.Endpoints = server.Endpoints{
		Authorization: e.endpoint("/authorize"), Token: tokenEndpoint,
		PushedAuthorizationRequest: e.endpoint("/par"), JWKS: e.endpoint("/jwks"),
		Revocation: e.endpoint("/revoke"),
	}
	asCfg.Assurance = server.AssuranceDevelopment
	asCfg.Limits.MaxClientAttestationLifetime = time.Hour
	// A wallet asking for offline_access gets a refresh token, to refresh
	// its credentials (OpenID4VCI 1.0 §14.5).
	asCfg.Limits.RefreshTokenLifetime = time.Hour
	asCfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrantType}
	// The Credential Issuer is the one resource its tokens may be
	// restricted to (RFC 8707).
	asCfg.Resources = append([]string{e.issuerURL().String()}, opts.extraResources...)
	clientCfg := haip.RecommendedWalletClient(fapi.ClientID(ClientID), ProviderIssuer)
	// A wallet is a native app: its redirect URIs may be private-use
	// schemes and loopback http too (RFC 8252), in production as well.
	clientCfg.ApplicationType = storage.ApplicationTypeNative
	clientCfg.RedirectURIs = []fapi.RegisteredRedirectURI{RedirectURI}
	for _, u := range opts.RedirectURIs {
		clientCfg.RedirectURIs = append(clientCfg.RedirectURIs, fapi.RegisteredRedirectURI(u))
	}
	clientCfg.AllowedScopes = []string{SDJWTConfigurationID, MdocConfigurationID, MdocConfigurationID2, MdocConfigurationID3, "offline_access"}
	if opts.CredentialAuthorizationDetails {
		asCfg.RAR, err = extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: credentialAuthorizationDetailsBytes, MaxDepth: credentialAuthorizationDetailsDepth},
			issuer.AuthorizationDetailRARDefinition(e.configurationScopes(opts), 2, 4<<10))
		must(err)
		clientCfg.AuthorizationDetailsTypes = []string{oid4vci.AuthorizationDetailsTypeOpenIDCredential}
		e.minted = map[string][]string{}
	}
	client, err := storage.NewRegisteredClient(clientCfg)
	must(err)
	clientKeys, err := ephemeral.NewClientKeySource(nil, nil)
	must(err)
	deps := server.Dependencies{
		Clients: memstore.NewClientRepository([]storage.RegisteredClient{client}), Transactions: memstore.NewTransactionStore(),
		Grants: memstore.NewGrantStore(), Replay: memstore.NewReplayStore(), ClientKeys: clientKeys, Keys: accessKeys,
		AccessTokens: e.accessTokens, Revocation: memstore.NewRevocationStore(), Clock: server.SystemClock{}, Random: rand.Reader,
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		// The Wallet Provider CA may vouch for the Wallet Provider alone,
		// and publishes no CRL.
		AttesterTrust: server.X5CAttesterChain{
			Anchors:       server.StaticAttesterAnchors{{Certificate: e.Provider.CA, Issuers: []string{ProviderIssuer}}},
			IssuerBinding: server.AttesterIssuerBoundToAnchor,
			Revocation:    server.NoClientCertificateRevocationCheck{},
		},
	}
	if opts.CredentialAuthorizationDetails {
		deps.AuthorizationCodeRARPolicy = server.AllowRequestedAuthorizationDetails{}
	}
	e.srv, err = server.New(asCfg, deps)
	must(err)
	resourceVerifier, err := serverresource.NewVerifier(asCfg, deps, serverresource.Options{
		// The Credential Endpoint and the rest are under the issuer.
		ResourceURLs: []fapi.URL{asCfg.Issuer},
		// Only tokens issued for this Credential Issuer: the AS's own
		// identifier is the same, so tokens issued without a resource
		// are too.
		Resource: e.issuerURL().String(),
		Nonces:   memstore.NewNonceStore(), NonceLifetime: 5 * time.Minute,
	})
	must(err)
	dpopTokens, err := fapiresource.New(resourceVerifier)
	must(err)
	var tokens issuer.AccessTokenVerifier = dpopTokens
	if opts.Anonymous && (opts.BearerTokens || opts.AnonymousRefresh) {
		e.public = &publicTokens{dpop: dpopTokens, bearer: opts.BearerTokens, grants: map[string]publicGrant{}}
		tokens = e.public
	}

	caCert, caKey := newCA("walletflowtest issuer CA")
	signerCert, signerKey := newLeaf("walletflowtest document signer", caCert, caKey, mdoc.MDLDocumentSignerEKU)
	if len(opts.IssuerSignerExtKeyUsage) > 0 {
		signerCert, signerKey = newLeafWithExtKeyUsage("walletflowtest issuer", caCert, caKey, opts.IssuerSignerExtKeyUsage)
	}
	e.IssuerCA, e.IssuerRoots = caCert, x509.NewCertPool()
	e.issuerCAKey, e.issuerSigner = caKey, signerCert
	e.IssuerRoots.AddCert(caCert)
	registrarCA, registrarCAKey := newCA("walletflowtest registrar CA")
	e.registrarKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	e.registrarCert = newCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "walletflowtest registrar"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{{Scheme: "https", Host: RegistrarHost}},
	}, registrarCA, &e.registrarKey.PublicKey, registrarCAKey)
	e.RegistrarRoots, e.RegistrarCA = x509.NewCertPool(), registrarCA
	e.RegistrarRoots.AddCert(registrarCA)
	proofTypes := map[string]oid4vci.ProofTypeConfiguration{oid4vci.ProofTypeAttestation: haip.RecommendedAttestationProofType()}
	if opts.JWTKeyAttestation {
		proofTypes = map[string]oid4vci.ProofTypeConfiguration{oid4vci.ProofTypeJWT: haip.RecommendedJWTKeyAttestationProofType()}
	}
	var preAuthClientAuth issuer.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	if opts.Anonymous {
		if !opts.JWTKeyAttestation {
			proofTypes = map[string]oid4vci.ProofTypeConfiguration{
				oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{oid4vci.ES256}},
			}
		}
		preAuthClientAuth = issuer.AnonymousPreAuthorizedCode{}
		opts.PreAuthorizedCodeOnly = true
	}
	issuerEndpoints := issuer.Endpoints{
		Credential: e.endpoint("/credential"), Nonce: e.endpoint("/nonce"),
		DeferredCredential: e.endpoint("/deferred_credential"), Notification: e.endpoint("/notification"),
	}
	if opts.NoNonceEndpoint {
		issuerEndpoints.Nonce = fapi.URL{}
	}
	// Inline: a wallet drops a logo URI on an IP address, which
	// IssuerURL is.
	logo := &oid4vci.Logo{URI: "data:image/png;base64," + base64.StdEncoding.EncodeToString(logoPNG), AltText: LogoAltText}
	if opts.LogoURI != "" {
		logo.URI = opts.LogoURI
	}
	credentialDisplay := func(names ...string) *oid4vci.CredentialMetadata {
		md := &oid4vci.CredentialMetadata{}
		for i, name := range names {
			locale := []string{"en", "de"}[i]
			md.Display = append(md.Display, oid4vci.CredentialDisplay{
				Name: name, Locale: locale, Logo: logo, Description: Description,
				BackgroundColor: BackgroundColor, TextColor: TextColor,
			})
		}
		return md
	}
	e.iss, err = issuer.New(issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    e.issuerURL(),
		Endpoints: issuerEndpoints,
		Limits: issuer.Limits{
			NonceLifetime: 5 * time.Minute, DeferredIssuancePollInterval: DeferredPollInterval, DeferredTransactionLifetime: time.Hour,
			AccessTokenLifetime: asCfg.Limits.AccessTokenLifetime, MaxTxCodeAttempts: 3,
			MaxProofAge: time.Minute,
		},
		PreAuthorizedCodeClientAuthentication: preAuthClientAuth,
		Display:                               []oid4vci.Display{{Name: IssuerName, Locale: "en", Logo: logo}},
		BatchCredentialIssuance:               batchIssuance(opts.BatchSize),
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			SDJWTConfigurationID: {
				Format: sdjwtvc.CredentialFormat, VCT: e.vct, Scope: SDJWTConfigurationID,
				CryptographicBindingMethodsSupported: []string{"jwk"}, ProofTypesSupported: proofTypes,
				CredentialMetadata: credentialDisplay(SDJWTName, SDJWTNameDE),
			},
			MdocConfigurationID: {
				Format: mdoc.CredentialFormat, DocType: DocType, Scope: mdocScope(opts),
				CryptographicBindingMethodsSupported: []string{"cose_key"}, ProofTypesSupported: proofTypes,
				CredentialMetadata: credentialDisplay(MdocName),
			},
			MdocConfigurationID2: {
				Format: mdoc.CredentialFormat, DocType: DocType2, Scope: MdocConfigurationID2,
				CryptographicBindingMethodsSupported: []string{"cose_key"}, ProofTypesSupported: proofTypes,
				CredentialMetadata: credentialDisplay(MdocName + " 2"),
			},
			MdocConfigurationID3: {
				Format: mdoc.CredentialFormat, DocType: DocType3, Scope: MdocConfigurationID3,
				CryptographicBindingMethodsSupported: []string{"cose_key"}, ProofTypesSupported: proofTypes,
				CredentialMetadata: credentialDisplay(MdocName + " 3"),
			},
		},
	}, issuer.Dependencies{
		Nonces: oid4vcgostorage.NewNonceStore(), DeferredTransactions: oid4vcgostorage.NewDeferredTransactionStore(),
		// The Nonce Response carries a DPoP nonce for the Credential Endpoint
		// (OpenID4VCI §7.2), so the first Credential Request isn't challenged.
		CredentialDPoPNonces: resourceVerifier,
		PreAuthorizedCodes:   e.preAuthCodes, AccessTokens: accessTokenAdapter{inner: e.accessTokens},
		Notifications: oid4vcgostorage.NewNotificationStore(), NotificationHandler: notificationRecorder{e},
		Clock: issuer.ClockFunc(e.Clock.Now), Random: rand.Reader,
		// The Wallet Provider CA may vouch for the Wallet Provider's Key
		// Attestations alone, as for its Wallet Attestations.
		AttestationVerifier: issuer.X5CAttestationVerifier{
			IssuerBinding: issuer.AttestationIssuerBoundToAnchor,
			Anchors:       []issuer.AttestationAnchor{{Certificate: e.Provider.CA, Issuers: []string{ProviderIssuer}}},
		},
		SDJWTSigner: &issuer.SDJWTSigner{Signer: signerKey, Alg: oid4vci.ES256, IssuerCertificate: signerCert},
		MdocSigner:  &issuer.MdocSigner{Signer: signerKey, Alg: haip.RecommendedCOSEAlgorithm, X5Chain: [][]byte{signerCert.Raw}},
	})
	must(err)

	credentialURL, deferredURL, notificationURL := e.endpoint("/credential").URL(), e.endpoint("/deferred_credential").URL(), e.endpoint("/notification").URL()
	credentialHandler, err := e.iss.CredentialHandler(issuer.CredentialHandlerConfig{
		URL: &credentialURL, Tokens: tokens,
		Prepare: func(_ context.Context, grant issuer.Grant, req *issuer.CredentialRequest) (func(bool), error) {
			if err := e.checkCredentialIdentifier(grant, req); err != nil {
				return nil, err
			}
			if e.deferring() {
				req.Defer = &issuer.Deferral{}
				return nil, nil
			}
			req.SDJWTClaims, req.MdocClaims = e.claims(req.ResolvedConfigurationID)
			req.PerBatch = e.withStatus
			return nil, nil
		},
	})
	must(err)
	deferredHandler, err := e.iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{
		ProtectedEndpointConfig: issuer.ProtectedEndpointConfig{URL: &deferredURL, Tokens: tokens},
		Resolve:                 e.resolveDeferred,
	})
	must(err)
	notificationHandler, err := e.iss.NotificationEndpointHandler(issuer.ProtectedEndpointConfig{URL: &notificationURL, Tokens: tokens})
	must(err)

	mux := http.NewServeMux()
	asMetadata := e.srv.Metadata(context.Background())
	var asMetadataJSON map[string]any
	raw, err := json.Marshal(asMetadata)
	must(err)
	must(json.Unmarshal(raw, &asMetadataJSON))
	if opts.AttestationChallenges {
		asMetadataJSON["challenge_endpoint"] = e.endpoint("/challenge").String()
		e.challenges = map[string]bool{}
	}
	if opts.Anonymous {
		// The in-house issuer's own metadata: anonymous access, and no
		// client authentication to advertise.
		asMetadataJSON["pre-authorized_grant_anonymous_access_supported"] = true
		asMetadataJSON["token_endpoint_auth_methods_supported"] = []string{"none"}
		asMetadataJSON["grant_types_supported"] = []string{preAuthorizedCodeGrantType}
		for _, k := range []string{"client_attestation_signing_alg_values_supported", "client_attestation_pop_signing_alg_values_supported"} {
			delete(asMetadataJSON, k)
		}
		if opts.AnonymousRefresh {
			asMetadataJSON["grant_types_supported"] = []string{preAuthorizedCodeGrantType, "refresh_token"}
		} else {
			delete(asMetadataJSON, "revocation_endpoint")
		}
		e.anonymous = true
	}
	if opts.PreAuthorizedCodeOnly {
		delete(asMetadataJSON, "authorization_endpoint")
		delete(asMetadataJSON, "pushed_authorization_request_endpoint")
		delete(asMetadataJSON, "require_pushed_authorization_requests")
	}
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(asMetadataJSON)
	})
	var metadataSigner *issuer.MetadataSigner
	if opts.SignMetadata != nil {
		metadataSigner = opts.SignMetadata(e.IssuerURL)
	}
	metadata, err := issuer.NewMetadataHandler(e.iss, metadataSigner)
	if err != nil {
		return nil, err
	}
	mux.Handle("GET /.well-known/openid-credential-issuer", metadata)
	mux.HandleFunc("POST /par", e.challenged(e.handlePAR))
	mux.HandleFunc("GET /authorize", e.handleAuthorize)
	mux.HandleFunc("POST /token", e.challenged(e.handleToken))
	if opts.AttestationChallenges {
		mux.HandleFunc("POST /challenge", e.handleChallenge)
	}
	mux.HandleFunc("POST /revoke", e.handleRevoke)
	mux.HandleFunc("POST /nonce", func(w http.ResponseWriter, r *http.Request) {
		result, err := e.iss.RequestNonce(r.Context())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		result.WriteJSON(w)
	})
	mux.Handle("POST /credential", e.countNonceRetries(credentialHandler))
	mux.Handle("POST /deferred_credential", deferredHandler)
	mux.Handle("POST /notification", notificationHandler)
	e.publisher = &statuslist.Publisher{
		URI: e.IssuerURL + StatusListPath, Signer: signerKey, Chain: []*x509.Certificate{signerCert},
		Statuses: func(context.Context) ([]uint8, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return append([]uint8(nil), e.revoked...), nil
		},
		Lifetime: time.Hour,
	}
	mux.Handle("GET "+StatusListPath, e.publisher)
	mux.HandleFunc("GET "+LogoPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(logoPNG)
	})
	ts.Config.Handler = mux
	ts.StartTLS()
	e.closers = append(e.closers, ts.Close)
	e.HTTP, e.TLSCertificate = ts.Client(), ts.Certificate()
	return e, nil
}

// VCT is the vct of the SD-JWT VCs the issuer issues
// (SDJWTConfigurationID's): it begins with IssuerURL.
func (e *Env) VCT() string { return e.vct }

// Close stops the issuer and every Verifier StartVerifier started.
func (e *Env) Close() {
	e.mu.Lock()
	closers := e.closers
	e.closers = nil
	e.mu.Unlock()
	for _, c := range closers {
		c()
	}
}

// AuthorizationCodeOffer returns a Credential Offer URI for configIDs
// redeemed with the authorization code grant.
func (e *Env) AuthorizationCodeOffer(configIDs ...string) (uri string, err error) {
	defer recoverInto(&err)
	return e.offer(configIDs, &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{}}), nil
}

// PreAuthorizedOffer returns a Credential Offer URI for configIDs
// redeemed with the pre-authorized code grant and pin; with pin "", the
// offer asks for no PIN (no tx_code).
func (e *Env) PreAuthorizedOffer(pin string, configIDs ...string) (uri string, err error) {
	defer recoverInto(&err)
	var b [32]byte
	_, _ = rand.Read(b[:])
	code := base64.RawURLEncoding.EncodeToString(b[:])
	must(e.iss.IssuePreAuthorizedCode(context.Background(), code, pin, issuer.PreAuthorizedCodeRecord{
		Scopes: configIDs, CredentialConfigurationIDs: configIDs, ExpiresAt: time.Now().Add(time.Hour), Subject: "holder",
	}))
	grant := &oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: code}
	if pin != "" {
		grant.TxCode = &oid4vci.TxCode{InputMode: "numeric", Length: len(pin)}
	}
	return e.offer(configIDs, &oid4vci.Grants{PreAuthorizedCode: grant}), nil
}

func (e *Env) offer(configIDs []string, grants *oid4vci.Grants) string {
	result, err := e.iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: configIDs, Grants: grants,
	})
	must(err)
	return result.URI
}

// Approve opens authorizationURL as the holder's browser would; the
// issuer approves at once, and Approve returns the redirect back to
// RedirectURI.
func (e *Env) Approve(ctx context.Context, authorizationURL string) (string, error) {
	hc := *e.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authorizationURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		return "", errors.New("testhaip: the authorization endpoint didn't redirect")
	}
	return loc.String(), nil
}

// SetDefer turns deferral of every credential (Options.Defer) on or off
// while the Env runs, and makes the deferred credentials still to come
// wait for a new Decide.
func (e *Env) SetDefer(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.deferAll, e.decision = on, nil
}

func (e *Env) deferring() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.deferAll
}

// Decide approves or denies every deferred credential, issued or refused
// on the wallet's next poll, however soon: it also moves the issuer's
// Clock DeferredPollInterval ahead, since the issuer carries out a
// decision at most once per interval per transaction, and a poll
// sooner than that after the one before it is answered as still
// pending.
func (e *Env) Decide(approve bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.decision = &approve
	e.Clock.Advance(DeferredPollInterval)
}

// withStatus gives each credential of a batch the next entry of the
// status list, in batch order, valid until Revoke: the batch's entries
// are taken at once, as a statuslist.Allocator.AllocateN would.
func (e *Env) withStatus(_ context.Context, batch []*issuer.CredentialInstance) error {
	e.mu.Lock()
	first := len(e.revoked)
	e.revoked = append(e.revoked, make([]uint8, len(batch))...)
	e.mu.Unlock()
	for i, c := range batch {
		ref := statuslist.StatusListRef{Idx: uint64(first + i), URI: e.IssuerURL + StatusListPath} // #nosec G115 -- a slice length
		if c.SDJWTClaims != nil {
			c.SDJWTClaims.Status = ref.Claim()
		}
		if c.MdocClaims != nil {
			c.MdocClaims.Status = &mdoc.StatusListRef{Idx: ref.Idx, URI: ref.URI}
		}
	}
	if e.alterBatch != nil {
		e.alterBatch(batch)
	}
	return nil
}

// Revoke revokes every credential issued so far: the status list then
// says so.
// handleRevoke is the token revocation endpoint (RFC 7009).
func (e *Env) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if e.public != nil {
		if e.public.revoke(r) {
			e.mu.Lock()
			e.revocations++
			e.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	req, err := server.TokenRevocationRequestFromHTTP(r)
	if err != nil {
		server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, err.Error()).WriteJSON(w)
		return
	}
	result, err := e.srv.RevokeToken(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	// The client gets the same 200 either way (RFC 7009 §2.2); only a
	// token actually revoked counts.
	if result.Revoked {
		e.mu.Lock()
		e.revocations++
		e.mu.Unlock()
	}
	w.WriteHeader(http.StatusOK)
}

// Revocations is how many refresh tokens the Authorization Server has
// revoked: not counting requests it answered without revoking anything
// (an unknown token, or another client's or installation's).
func (e *Env) Revocations() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.revocations
}

// NonceRetries is how many Credential Requests the Credential Endpoint
// has refused for a missing or stale DPoP nonce (RFC 9449 §9's
// use_dpop_nonce): none when the Wallet takes its first nonce from the
// Nonce Response's DPoP-Nonce header (OpenID4VCI §7.2).
func (e *Env) NonceRetries() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nonceRetries
}

func (e *Env) countNonceRetries(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if strings.Contains(w.Header().Get("WWW-Authenticate"), `error="use_dpop_nonce"`) {
			e.mu.Lock()
			e.nonceRetries++
			e.mu.Unlock()
		}
	})
}

// RevokeGrants revokes every grant so far, authorization code and
// pre-authorized code: their refresh tokens are then refused
// (invalid_grant).
func (e *Env) RevokeGrants() {
	e.mu.Lock()
	ids := slices.Clone(e.grantIDs)
	e.mu.Unlock()
	for _, id := range ids {
		must(e.srv.RevokeGrant(context.Background(), id))
	}
	if e.public != nil {
		e.public.revokeAll()
	}
}

// UnbindGrants binds every public client's refresh token issued so far
// (Options.AnonymousRefresh) to no DPoP key, as an Authorization Server
// that issued it to a token request carrying no proof would have: a
// refresh then redeems it with a proof from any key, or none, where one
// bound to the key of the token request that obtained it (RFC 9449 §5)
// takes only that key's.
func (e *Env) UnbindGrants() {
	if e.public != nil {
		e.public.unbind()
	}
}

func (e *Env) Revoke() {
	e.mu.Lock()
	for i := range e.revoked {
		e.revoked[i] = uint8(statuslist.StatusInvalid)
	}
	e.mu.Unlock()
	e.publisher.Invalidate()
}

// RevokeEntry revokes the one credential whose status list entry is
// idx, as the issuer revoking a single copy of a batch would.
func (e *Env) RevokeEntry(idx uint64) {
	e.mu.Lock()
	e.revoked[idx] = uint8(statuslist.StatusInvalid)
	e.mu.Unlock()
	e.publisher.Invalidate()
}

// Notifications returns the events wallets have reported, in order.
func (e *Env) Notifications() []oid4vci.NotificationEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]oid4vci.NotificationEvent(nil), e.notifications...)
}

// claims are the SD-JWT VC's claims, and the mdoc's for the mdoc
// configuration configurationID: DocType's for any other.
func (e *Env) claims(configurationID string) (*sdjwtvc.Claims, *mdoc.Claims) {
	docType, ok := mdocDocTypes[configurationID]
	if !ok {
		docType = DocType
	}
	// Rounded to the start of the day, so 48 hours: with 24, one issued
	// just before midnight UTC expires minutes later.
	exp := sdjwtvc.RoundedExp(time.Now(), 48*time.Hour)
	sdjwtClaims := &sdjwtvc.Claims{VCT: e.vct, Iss: e.sdjwtIss, Exp: &exp, Additional: map[string]any{
		"family_name": sdjwtvc.SD(FamilyName), "given_name": sdjwtvc.SD(GivenName),
		"picture": sdjwtvc.SD("data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(Portrait)),
	}}
	for k, v := range e.plainClaims {
		sdjwtClaims.Additional[k] = v
	}
	// Rounded to the day, as exp is, so a batch's copies don't share a
	// timestamp to the second; within the document signer certificate's
	// validity (newLeaf: a day and an hour back, three days ahead).
	signed, validFrom, validUntil := mdoc.RoundedValidity(time.Now(), 48*time.Hour)
	mdocClaims := &mdoc.Claims{
		DocType: docType, Signed: signed, ValidFrom: validFrom, ValidUntil: validUntil,
		NameSpaces: map[string]map[string]any{docType: {"family_name": FamilyName, "given_name": GivenName, "portrait": Portrait}},
	}
	return sdjwtClaims, mdocClaims
}

func (e *Env) resolveDeferred(ctx context.Context, _ issuer.Grant, transactionID string, _ issuer.DeferredTransactionRecord) error {
	e.mu.Lock()
	decision := e.decision
	e.mu.Unlock()
	switch {
	case decision == nil:
		return nil
	case !*decision:
		return e.iss.DenyDeferredCredential(ctx, transactionID)
	}
	sdjwtClaims, mdocClaims := e.claims(MdocConfigurationID)
	return e.iss.IssueDeferredCredential(ctx, transactionID, issuer.DeferredIssuance{
		SDJWTClaims: sdjwtClaims, MdocClaims: mdocClaims, PerBatch: e.withStatus,
	})
}

type notificationRecorder struct{ e *Env }

func (n notificationRecorder) HandleNotification(_ context.Context, _ string, event oid4vci.NotificationEvent, _ string) error {
	n.e.mu.Lock()
	defer n.e.mu.Unlock()
	n.e.notifications = append(n.e.notifications, event)
	return nil
}

func (e *Env) handlePAR(w http.ResponseWriter, r *http.Request) {
	req, err := server.PushAuthorizationRequestFromHTTP(r)
	if err != nil {
		server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, err.Error()).WriteJSON(w)
		return
	}
	result, err := e.srv.PushAuthorizationRequest(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	result.WriteJSON(w)
}

// handleChallenge issues an attestation challenge (draft-07 §8).
func (e *Env) handleChallenge(w http.ResponseWriter, _ *http.Request) {
	challenge := rand.Text()
	e.mu.Lock()
	e.challenges[challenge] = true
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"attestation_challenge": challenge})
}

// challenged, under Options.AttestationChallenges, refuses a request
// whose Client Attestation PoP carries no challenge this server issued
// and hasn't seen used, before next sees it. fapigo/server checks the
// PoP's signature; this only reads its challenge claim. A refresh,
// token revocation or request without a PoP passes through.
func (e *Env) challenged(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pop := r.Header.Get("OAuth-Client-Attestation-PoP")
		if e.challenges == nil || pop == "" {
			next(w, r)
			return
		}
		challenge, ok := popChallenge(pop)
		e.mu.Lock()
		ok = ok && e.challenges[challenge]
		delete(e.challenges, challenge)
		e.mu.Unlock()
		if !ok {
			server.NewError(server.ErrorInvalidClient, http.StatusUnauthorized, "the Client Attestation PoP carries no fresh attestation challenge").WriteJSON(w)
			return
		}
		next(w, r)
	}
}

// popChallenge is the challenge claim of a Client Attestation PoP JWT,
// unverified.
func popChallenge(pop string) (string, bool) {
	parts := strings.Split(pop, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Challenge == "" {
		return "", false
	}
	return claims.Challenge, true
}

// handleAuthorize approves every request at once, for subject "holder".
func (e *Env) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		http.Error(w, "malformed authorization request", http.StatusBadRequest)
		return
	}
	action, err := e.srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		http.Error(w, "failed to begin authorization", http.StatusInternalServerError)
		return
	}
	interaction, ok := action.(server.InteractionRequired)
	if !ok {
		http.Error(w, "unexpected authorization action", http.StatusBadRequest)
		return
	}
	subjectID, err := server.NewSubjectID("holder")
	if err != nil {
		http.Error(w, "invalid subject", http.StatusInternalServerError)
		return
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		http.Error(w, "invalid subject", http.StatusInternalServerError)
		return
	}
	authCtx, err := server.NewAuthenticationContext(time.Now(), "urn:example:walletflowtest", nil)
	if err != nil {
		http.Error(w, "invalid authentication context", http.StatusInternalServerError)
		return
	}
	grantID := rand.Text()
	e.mu.Lock()
	e.grantIDs = append(e.grantIDs, grantID)
	e.mu.Unlock()
	details, err := e.grantCredentialAuthorizationDetails(interaction.Interaction, "holder")
	if err != nil {
		http.Error(w, "invalid authorization_details", http.StatusBadRequest)
		return
	}
	// The token is for this Credential Issuer alone: a request naming
	// another resource is denied.
	result := server.Deny("the request names a resource other than this Credential Issuer")
	if resources, err := e.iss.AuthorizationResources(interaction.Interaction.Resources); err == nil {
		result = server.Authorize(subject, authCtx, server.GrantedAuthorization{
			Scope: e.iss.UndetailedScopes(interaction.Interaction.Scope, details), GrantID: grantID, AuthorizationDetails: details, Resources: resources,
		})
	}
	done, err := e.srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: interaction.Handle, Result: result})
	if err != nil {
		http.Error(w, "failed to complete authorization", http.StatusInternalServerError)
		return
	}
	redirect, ok := done.(server.AuthorizationRedirect)
	if !ok {
		http.Error(w, "authorization failed", http.StatusBadRequest)
		return
	}
	// 303, not 302 or 307, after the consent form's POST (RFC 9700 §4.12).
	http.Redirect(w, r, redirect.Destination().String(), http.StatusSeeOther)
}

// handleToken serves both grants, as the passport-vdc demo does.
func (e *Env) handleToken(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, err.Error()).WriteJSON(w)
		return
	}
	ctx := r.Context()
	switch req.GrantType() {
	case "authorization_code":
		result, err := e.srv.ExchangeAuthorizationCode(ctx, req.AuthorizationCodeExchange())
		if err != nil {
			server.WriteError(w, err)
			return
		}
		result.WriteJSON(w)
	case "refresh_token":
		if e.public != nil {
			params, err := req.Parameters()
			if err != nil {
				server.WriteError(w, err)
				return
			}
			e.public.refresh(w, r, e, req, params["refresh_token"])
			return
		}
		result, err := e.srv.RefreshAccessToken(ctx, req.RefreshToken())
		if err != nil {
			server.WriteError(w, err)
			return
		}
		result.WriteJSON(w)
	case preAuthorizedCodeGrantType:
		params, err := req.Parameters()
		if err != nil {
			server.WriteError(w, err)
			return
		}
		if e.anonymous {
			e.redeemAnonymously(w, r, req, params)
			return
		}
		attested, err := e.srv.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
		if err != nil {
			server.WriteError(w, err)
			return
		}
		binding, err := e.srv.VerifyTokenRequestBinding(ctx, attested.Client(), req)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		details, err := issuer.ParseAuthorizationDetails(params["authorization_details"])
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			issuer.WriteError(w, err)
			return
		}
		result, err := e.iss.ExchangePreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{
			PreAuthorizedCode: params["pre-authorized_code"], TxCode: params["tx_code"], AuthorizationDetails: details,
			Resources: req.Resources(),
			Verified: &issuer.VerifiedTokenRequest{
				ClientID: attested.Client().ID().String(), DPoPThumbprint: binding.Thumbprint(), NextDPoPNonce: binding.NextDPoPNonce(),
			},
		})
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			issuer.WriteError(w, err)
			return
		}
		// A refresh token for this grant too, bound to the client's
		// instance key, so the credentials can be refreshed.
		// Optional: without one, the credentials just can't be refreshed.
		if refreshToken, err := e.issuePreAuthorizedRefreshToken(ctx, attested, binding, result); err == nil {
			result.RefreshToken = refreshToken
		}
		w.Header().Set("Cache-Control", "no-store")
		result.WriteJSON(w)
	default:
		server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "unsupported grant_type").WriteJSON(w)
	}
}

// redeemAnonymously redeems a pre-authorized code with no client
// authentication, under Options.Anonymous: the Authorization Server
// verifies the request's DPoP proof without a client, and the issuer
// issues the access token bound to its key. A request that
// authenticates a client is refused: this grant expects none.
func (e *Env) redeemAnonymously(w http.ResponseWriter, r *http.Request, req server.TokenEndpointRequest, params map[string]string) {
	if refuseClientAuthentication(w, r, req) {
		return
	}
	binding, err := e.srv.VerifyTokenRequestDPoP(r.Context(), req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	details, err := issuer.ParseAuthorizationDetails(params["authorization_details"])
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		issuer.WriteError(w, err)
		return
	}
	result, err := e.iss.ExchangePreAuthorizedCode(r.Context(), issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: params["pre-authorized_code"], TxCode: params["tx_code"], AuthorizationDetails: details,
		Resources: req.Resources(),
		Verified:  &issuer.VerifiedTokenRequest{DPoPThumbprint: binding.Thumbprint, NextDPoPNonce: binding.NextDPoPNonce},
	})
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		issuer.WriteError(w, err)
		return
	}
	if e.public != nil {
		e.public.issue(w, binding.Thumbprint, result)
		return
	}
	result.WriteJSON(w)
}

// refuseClientAuthentication answers a token request that
// authenticates a client, at a grant that takes none, with
// invalid_request, and reports whether it did: a Client Attestation, a
// client assertion or secret, or a TLS client certificate.
func refuseClientAuthentication(w http.ResponseWriter, r *http.Request, req server.TokenEndpointRequest) bool {
	params, err := req.Parameters()
	if err != nil {
		server.WriteError(w, err)
		return true
	}
	auth := req.AttestedClientAuthentication()
	if len(auth.ClientAttestations) == 0 && len(auth.ClientAttestationPoPs) == 0 &&
		params["client_assertion"] == "" && params["client_assertion_type"] == "" && params["client_secret"] == "" &&
		(r.TLS == nil || len(r.TLS.PeerCertificates) == 0) {
		return false
	}
	server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, "this grant takes no client authentication").WriteJSON(w)
	return true
}

// issuePreAuthorizedRefreshToken issues a refresh token for a redeemed
// pre-authorized code, with an ID RevokeGrants revokes. The
// Authorization Server issues one only with an access token of its
// own, which is left unused here: the response carries the one
// ExchangePreAuthorizedCode minted, which names no grant.
func (e *Env) issuePreAuthorizedRefreshToken(ctx context.Context, attested server.AuthenticatedClient, binding server.TokenBinding, result issuer.ExchangePreAuthorizedCodeResult) (fapi.Secret, error) {
	subject, err := server.NewSubjectID(result.Subject)
	if err != nil {
		return fapi.Secret{}, err
	}
	grantID := rand.Text()
	e.mu.Lock()
	e.grantIDs = append(e.grantIDs, grantID)
	e.mu.Unlock()
	issued, err := e.srv.IssueAccessToken(ctx, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrantType, Client: attested, Binding: binding, Subject: subject, IssueRefreshToken: true,
		// The grant's scope alone: the server has no openid_credential
		// authorization details type registered, so a refreshed access
		// token grants the configurations by scope, and the wallet then
		// requests them by credential_configuration_id.
		Scope: result.Scope, GrantID: grantID,
		// As ExchangePreAuthorizedCode restricts the access token.
		Resources: []string{e.issuerURL().String()},
	})
	if err != nil {
		return fapi.Secret{}, err
	}
	return issued.RefreshToken, nil
}

func (e *Env) issuerURL() fapi.URL {
	u, err := fapi.ParseIssuerURL(e.IssuerURL)
	must(err)
	return u
}

func (e *Env) endpoint(path string) fapi.URL {
	u, err := fapi.ParseEndpointURL(e.IssuerURL + path)
	must(err)
	return u
}

// anonymousClientID stands in for the client of an anonymous
// pre-authorized code redemption in its access token.
const anonymousClientID = "anonymous"

// accessTokenAdapter mints the pre-authorized code grant's access tokens
// with the Authorization Server's keys.
type accessTokenAdapter struct{ inner server.AccessTokenIssuer }

func (a accessTokenAdapter) IssueAccessToken(ctx context.Context, p issuer.AccessTokenParams) (string, string, error) {
	clientID := p.ClientID
	if clientID == "" {
		// An anonymous redemption has no client; fapigo's JWT access
		// tokens need one. Nothing checks it: the resource server only
		// compares a proof's iss to it, and a wallet redeeming
		// anonymously leaves iss out (OpenID4VCI 1.0 Appendix F.1).
		clientID = anonymousClientID
	}
	return a.inner.IssueAccessToken(ctx, server.AccessTokenParams{
		Scope: p.Scope, Thumbprint: p.Thumbprint, Claims: p.Claims, Subject: p.Subject,
		ClientID: fapi.ClientID(clientID), Issuer: p.Issuer, Audience: p.Audience,
		Now: p.Now, Lifetime: p.Lifetime, Random: p.Random,
	})
}

// Provider is the Wallet Provider: it attests any wallet instance and
// key it's asked to, in process, and all of an issuance's holder keys
// in one Key Attestation (walletflow.BatchKeyAttester), as a provider
// whose evidence shows they share one storage component does, so a
// test receives the issuer's batch. A test of the one-copy path a real
// provider with Android Key Attestation or App Attest evidence takes
// wraps it in a type embedding walletflow.WalletProvider, which hides
// AttestsKeyBatches.
type Provider struct {
	// Roots is the Wallet Provider's CA, as a pool.
	Roots *x509.CertPool
	// CA is the Wallet Provider's CA certificate.
	CA *x509.Certificate

	key  *ecdsa.PrivateKey
	cert *x509.Certificate

	mu sync.Mutex
	// KeyAttestations counts the Key Attestations issued.
	keyAttestations int
	// instanceKeys are the instance keys it has given a Wallet
	// Attestation for, as JWKs: the only ones it gives Key Attestations
	// for, as a provider recording its instance keys does.
	instanceKeys map[string]bool
}

func newProvider() *Provider {
	caCert, caKey := newCA("walletflowtest Wallet Provider CA")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	issuerURI, err := url.Parse(ProviderIssuer)
	must(err)
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "walletflowtest Wallet Provider"},
		NotBefore: now.Add(-25 * time.Hour), NotAfter: now.Add(72 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{issuerURI},
	}, caCert, &key.PublicKey, caKey)
	must(err)
	cert, err := x509.ParseCertificate(der)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return &Provider{Roots: roots, CA: caCert, key: key, cert: cert}
}

func (p *Provider) header() attestation.Header {
	return attestation.Header{X5C: []string{base64.StdEncoding.EncodeToString(p.cert.Raw)}}
}

// WalletAttestation attests instanceKey as an instance of clientID, and
// records it for KeyAttestation.
func (p *Provider) WalletAttestation(_ context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	jwk, err := attestation.AttestedKey(instanceKey)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	if p.instanceKeys == nil {
		p.instanceKeys = map[string]bool{}
	}
	p.instanceKeys[string(jwk)] = true
	p.mu.Unlock()
	now := time.Now()
	return attestation.IssueWalletAttestation(p.key, oid4vci.ES256, p.header(), attestation.WalletAttestationClaims{
		Issuer: ProviderIssuer, Subject: clientID, InstanceKey: instanceKey,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	})
}

// KeyAttestation attests keys, carrying nonce, for instanceKey, which
// must be one WalletAttestation attested.
func (p *Provider) KeyAttestation(_ context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	jwk, err := attestation.AttestedKey(instanceKey)
	if err != nil {
		return "", fmt.Errorf("the instance key: %w", err)
	}
	p.mu.Lock()
	known := p.instanceKeys[string(jwk)]
	p.mu.Unlock()
	if !known {
		return "", errors.New("the instance key isn't one a Wallet Attestation attested")
	}
	attested := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		raw, err := attestation.AttestedKey(k)
		if err != nil {
			return "", err
		}
		attested = append(attested, raw)
	}
	now := time.Now()
	exp := now.Add(time.Hour).Unix()
	p.mu.Lock()
	p.keyAttestations++
	p.mu.Unlock()
	return attestation.Issue(p.key, oid4vci.ES256, p.header(), attestation.Claims{
		Issuer: ProviderIssuer, IssuedAt: now.Unix(), ExpiresAt: &exp, Nonce: nonce, AttestedKeys: attested,
	})
}

// KeyAttestations returns how many Key Attestations p has issued.
func (p *Provider) KeyAttestations() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keyAttestations
}

// AttestsKeyBatches implements walletflow.BatchKeyAttester: p attests
// all of an issuance's holder keys in one Key Attestation.
func (p *Provider) AttestsKeyBatches() bool { return true }

// SignerChain is the key and certificate p signs its attestations with,
// as walletprovider.Dependencies.Signer and Chain: a test standing up a
// walletprovider.Provider in p's place, with Config.Identifier
// ProviderIssuer, gets attestations the Env's Authorization Server and
// issuer trust as they trust p's.
func (p *Provider) SignerChain() (crypto.Signer, []*x509.Certificate) {
	return p.key, []*x509.Certificate{p.cert}
}

// failure carries an error out of setup code to recoverInto.
type failure struct{ err error }

// must stops setup at err, for the exported function's recoverInto.
func must(err error) {
	if err != nil {
		panic(failure{err})
	}
}

// recoverInto returns a must failure as the function's error.
func recoverInto(err *error) {
	switch r := recover().(type) {
	case nil:
	case failure:
		*err = fmt.Errorf("walletflowtest: %w", r.err)
	default:
		panic(r)
	}
}

// newCA returns a self-signed P-256 CA certificate and key. Its subject
// and newLeaf's name a country, as an IACA and a document signer's must
// for an ISO/IEC 18013-5 reader (§9.3.3).
func newCA(commonName string) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Now()
	return newCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: commonName, Country: []string{"US"}},
		NotBefore: now.Add(-25 * time.Hour), NotAfter: now.Add(72 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}, nil, &key.PublicKey, key), key
}

// IssuerCRL is a Certificate Revocation List from IssuerCA, current from
// an hour ago to an hour from now, listing the credentials' signing
// certificate when revokeSigner is set: for a wallet's issuer
// revocation check (walletflow.Config.IssuerRevocation) to accept or
// refuse what the issuer sends.
func (e *Env) IssuerCRL(revokeSigner bool) (*x509.RevocationList, error) {
	now := time.Now()
	tmpl := &x509.RevocationList{Number: big.NewInt(now.UnixNano()), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}
	if revokeSigner {
		tmpl.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: e.issuerSigner.SerialNumber, RevocationTime: now.Add(-time.Minute)}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, e.IssuerCA, e.issuerCAKey)
	if err != nil {
		return nil, fmt.Errorf("walletflowtest: issuer CRL: %w", err)
	}
	return x509.ParseRevocationList(der)
}

// newLeaf returns a P-256 certificate and key issued by ca, valid from
// an hour ago for a day, with the extended key usages ekus, if any.
func newLeaf(commonName string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, ekus ...asn1.ObjectIdentifier) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Now()
	return newCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: commonName, Country: []string{"US"}},
		NotBefore: now.Add(-25 * time.Hour), NotAfter: now.Add(72 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: ekus,
	}, ca, &key.PublicKey, caKey), key
}

// newLeafWithExtKeyUsage is newLeaf, with the extended key usages
// crypto/x509 names, ekus, in place of object identifiers.
func newLeafWithExtKeyUsage(commonName string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, ekus []x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Now()
	return newCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: commonName, Country: []string{"US"}},
		NotBefore: now.Add(-25 * time.Hour), NotAfter: now.Add(72 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: ekus,
	}, ca, &key.PublicKey, caKey), key
}

func newCertificate(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	must(err)
	cert, err := x509.ParseCertificate(der)
	must(err)
	return cert
}

// RegistrarHost names the Env's registrar: its registrations' iss is
// "https://" + RegistrarHost, a URI in the registrar's certificate.
const RegistrarHost = "registrar.walletflowtest.example"

// Portrait is the credentials' portrait: a small JPEG.
var Portrait = func() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 32, 40))
	for y := range 40 {
		for x := range 32 {
			img.Set(x, y, color.RGBA{R: uint8(x * 8), G: uint8(y * 6), B: 160, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		panic(err)
	}
	return buf.Bytes()
}()

// logoPNG is a 1×1 PNG: the issuer's logo.
var logoPNG = func() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.NRGBA{R: 0x12, G: 0x10, B: 0x7c, A: 0xff})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		panic(err)
	}
	return b.Bytes()
}()

// batchIssuance is the issuer's batch_credential_issuance for size: nil,
// no batches, below 2.
func batchIssuance(size int) *oid4vci.BatchCredentialIssuance {
	if size < 2 {
		return nil
	}
	return &oid4vci.BatchCredentialIssuance{BatchSize: size}
}

// Bounds on the openid_credential authorization_details the
// Authorization Server takes under Options.CredentialAuthorizationDetails.
const (
	credentialAuthorizationDetailsBytes = 8 << 10
	credentialAuthorizationDetailsDepth = 6
)

// credentialAuthorizationDetail is the openid_credential type, under
// Options.CredentialAuthorizationDetails, for reading objects. The
// Authorization Server registers issuer.AuthorizationDetailRARDefinition,
// over configurationScopes.
var credentialAuthorizationDetail = oid4vci.AuthorizationDetailRARDefinition(2, 4<<10)

// configurationScopes is the Credential Issuer's identifier and its
// configurations' scopes, as New configures them, for
// issuer.AuthorizationDetailRARDefinition.
func (e *Env) configurationScopes(opts Options) issuer.Config {
	return issuer.Config{Issuer: e.issuerURL(), CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
		SDJWTConfigurationID: {Scope: SDJWTConfigurationID}, MdocConfigurationID: {Scope: mdocScope(opts)},
		MdocConfigurationID2: {Scope: MdocConfigurationID2}, MdocConfigurationID3: {Scope: MdocConfigurationID3},
	}}
}

// grantCredentialAuthorizationDetails grants each openid_credential
// object the interaction requested, with a credential_identifier minted
// for it and recorded for subject — the consent's own addition, which
// the type's ValidateGrant allows and its ValidateRequest refuses from
// the wallet. None without Options.CredentialAuthorizationDetails.
func (e *Env) grantCredentialAuthorizationDetails(interaction server.InteractionRequest, subject string) ([]json.RawMessage, error) {
	if e.minted == nil {
		return nil, nil
	}
	requested, err := extension.RARGet(interaction.AuthorizationDetails, credentialAuthorizationDetail)
	if err != nil {
		return nil, err
	}
	granted := make([]json.RawMessage, 0, len(requested))
	for _, d := range requested {
		detail := d.Fields
		detail.Type = oid4vci.AuthorizationDetailsTypeOpenIDCredential
		detail.CredentialIdentifiers = []string{rand.Text()}
		raw, err := json.Marshal(detail)
		if err != nil {
			return nil, err
		}
		e.mu.Lock()
		e.minted[subject] = append(e.minted[subject], detail.CredentialIdentifiers...)
		e.mu.Unlock()
		granted = append(granted, raw)
	}
	return granted, nil
}

// checkCredentialIdentifier applies the binding rule
// oid4vci.AuthorizationDetailRARDefinition documents for Prepare: a
// credential_identifier names a dataset only together with the grant's
// subject, among those minted for it. It records each one presented.
// Only under Options.CredentialAuthorizationDetails: the identifiers a
// pre-authorized code's redemption mints map to a configuration alone.
func (e *Env) checkCredentialIdentifier(grant issuer.Grant, req *issuer.CredentialRequest) error {
	if e.minted == nil || req.CredentialIdentifier == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.presented = append(e.presented, req.CredentialIdentifier)
	if !slices.Contains(e.minted[grant.Subject], req.CredentialIdentifier) {
		return issuer.NewError(issuer.ErrorCredentialRequestDenied, "the credential_identifier wasn't minted for this holder")
	}
	return nil
}

// CredentialIdentifiers returns the credential_identifiers the
// Authorization Server minted at consent, and those Credential Requests
// presented, under Options.CredentialAuthorizationDetails.
func (e *Env) CredentialIdentifiers() (minted, presented []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ids := range e.minted {
		minted = append(minted, ids...)
	}
	return minted, slices.Clone(e.presented)
}

func mdocScope(opts Options) string {
	if opts.MdocUnscoped {
		return ""
	}
	return MdocConfigurationID
}
