package walletflow

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/identifierlist"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/defaulttransport"
	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// RoleSeparation declares which custom leaf policies distinguish their
// certificate role under a shared trust anchor. Set a field only when its
// configured callback enforces a role-specific EKU or certificate policy.
// Built-in role-specific policies are recognized automatically.
type RoleSeparation struct {
	Issuer, MdocIssuer, IssuerMetadata, Registrar, MdocReader, Verifier bool
}

// Config configures a Wallet. [GroupedConfig] groups the same settings by role.
// New takes a snapshot of its trust pools,
// maps and slices. Construct a new wallet to apply a change of trust.
// Callbacks, custom VerifierTrust implementations and revocation checkers
// remain live and must support concurrent calls.
type Config struct {
	// RoleSeparation describes custom leaf policies on shared trust anchors.
	// Each field applies to the corresponding role's LeafPolicy.
	RoleSeparation RoleSeparation

	// ClientID and RedirectURI are the wallet's registration with
	// Authorization Servers: the client_id its Wallet Attestations
	// name, and where the authorization code grant redirects back to.
	// ClientID is REQUIRED to authenticate with a Wallet Attestation,
	// and RedirectURI for the authorization code grant; a wallet
	// receiving credentials only from pre-authorized codes redeemed
	// with no client authentication needs neither. Outside Development,
	// RedirectURI must be a native app's: a private-use URI scheme
	// (com.example.wallet:/callback) or loopback http to 127.0.0.1 or
	// [::1] (RFC 8252 §7.1, §7.3), not an https link, which
	// ResumeIssuance can't complete (see AuthorizationStore). At every
	// assurance level, New refuses a RedirectURI fapigo/client wouldn't
	// take: a private-use scheme is a reverse-order domain name, then
	// either a single slash, reverse.domain:/path
	// (com.example.wallet:/callback, RFC 8252 §7.1's form), or an
	// authority, reverse.domain://name[/path]
	// (com.example.wallet://callback), the name of letters, digits, "-",
	// ".", "_" and "~", with no port, userinfo or IP address — not
	// myapp:/callback — and no redirect URI carries a fragment or
	// credentials.
	ClientID    string
	RedirectURI string

	// IssuerRoots are the trust anchors for issuers: every received
	// credential must be signed by a certificate chaining to one of
	// them, or it's refused — an SD-JWT VC only when IssuerRootsByVCT
	// doesn't name its type, and an mdoc only when MdocIssuerRoots and
	// MdocIssuerRootsByDocType don't apply to it. REQUIRED for
	// StartIssuance, unless the wallet receives only credentials those
	// apply to and they're set.
	//
	// Use the issuers' own CAs, never x509.SystemCertPool or a pool
	// built from it: that anchors every public CA, a TLS server's
	// certificate among them. New doesn't refuse one (the verifier's
	// resolvers do under production), and on macOS, iOS and Windows a
	// system pool with certificates appended to it can't be told from
	// any other pool. The same goes for IssuerRootsByVCT,
	// MdocIssuerRoots, MdocIssuerRootsByDocType, IssuerMetadataRoots and
	// RegistrarRoots.
	IssuerRoots *x509.CertPool
	// IssuerRootsByVCT, if set, are each SD-JWT VC type's own trust
	// anchors, as verifier.X5CIssuerKeyResolver's RootsByVCT: an SD-JWT
	// VC whose vct it names must chain to that type's anchors, not to
	// IssuerRoots, so where IssuerRoots are an ecosystem's providers of
	// every kind, an attestation provider's CA can't sign a PID, say. A
	// type named with a nil pool is refused. A credential's aka_vcts are
	// types it says it is of too, and can answer a presentation's query
	// through, but they're its issuer's own claim (SD-JWT VC draft-19
	// §7.7): so with IssuerRootsByVCT set, its chain must verify under
	// each of their types' anchors as well, IssuerRootsByVCT's for a
	// type it names, else IssuerRoots, else it's refused. CheckStatus
	// checks a held credential against the anchors configured then, and
	// its status list's signer against its vct's.
	IssuerRootsByVCT map[string]*x509.CertPool
	// IssuerLeafPolicy, if set, decides whether a certificate under
	// IssuerRoots, or IssuerRootsByVCT's, may sign credentials
	// (wallet.VerifyIssuedCredentialParams.IssuerLeafPolicy): set it
	// where IssuerRoots also anchor another role, such as Verifiers.
	// It applies to an mdoc too unless MdocIssuerLeafPolicy is set or
	// the mdoc's roots are mdoc-specific. Unset, an SD-JWT VC's issuer
	// certificate gets the verifier's default check
	// (verifier.DefaultSDJWTIssuerLeafPolicy), refusing one whose key
	// usage clearly denotes another role, a TLS server's say, and an
	// mdoc's mdoc.DefaultDocumentSignerPolicy. A policy that's set
	// replaces those; verifier.AnyIssuerLeaf opts out of them. With shared anchors,
	// declare a custom role-specific check in RoleSeparation.Issuer.
	IssuerLeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error

	// MdocIssuerRoots, if set, are the trust anchors for mdoc document
	// signers (the IACAs, ISO/IEC 18013-5 Annex B) in place of
	// IssuerRoots: a received mdoc ("mso_mdoc") must chain to one of
	// them, and an anchor in IssuerRoots alone, an SD-JWT VC issuer's
	// CA say, can't sign one. Unset, mdocs chain to IssuerRoots.
	MdocIssuerRoots *x509.CertPool
	// MdocIssuerRootsByDocType, if set, are each document type's own
	// IACAs, as verifier.X5ChainIssuerKeyResolver's RootsByDocType: an
	// mdoc of a type it names must chain to that type's anchors, not to
	// MdocIssuerRoots or IssuerRoots, so a PID issuer's IACA can't sign
	// an mDL, say. A type named with a nil pool is refused.
	MdocIssuerRootsByDocType map[string]*x509.CertPool
	// MdocIssuerLeafPolicy, if set, decides whether a certificate under
	// an mdoc's roots may sign mdocs, in place of IssuerLeafPolicy:
	// document signers carry another extended key usage than SD-JWT VC
	// issuers (mdoc.MDLDocumentSignerEKU), so a wallet receiving both
	// sets each its own. Unset, an mdoc under IssuerRoots gets
	// IssuerLeafPolicy, and one under MdocIssuerRoots or
	// MdocIssuerRootsByDocType mdoc.DefaultDocumentSignerPolicy.
	MdocIssuerLeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	// IssuerRevocation checks a received credential's issuer
	// certificate chain for revocation, under IssuerRoots,
	// IssuerRootsByVCT's and the mdoc roots alike
	// (wallet.VerifyIssuedCredentialParams.IssuerRevocation):
	// a credential whose signer, or a CA above it, is revoked is refused
	// on receipt, deferred or refreshed alike, with an error wrapping
	// certrevocation.ErrRevoked. CheckStatus checks a held credential's
	// chain against it again, with the lists held then: one revoked
	// since is StatusInvalid, ReasonIssuerCertificateRevoked, until a
	// list no longer names it, and one with no current CRL
	// StatusUnknown, ReasonNoCurrentCRL. A certrevocation.CRLs fails closed for
	// a CA it has no current list from, so use one only where the
	// issuers' CAs publish CRLs; each role has its own field for that
	// reason. Outside Development, New requires it, and StatusRevocation,
	// whenever IssuerRoots, IssuerRootsByVCT, MdocIssuerRoots or
	// MdocIssuerRootsByDocType is set: certrevocation.NoCheck{}
	// declines. In Development, nil checks no revocation; see
	// certrevocation.
	IssuerRevocation certrevocation.Checker

	// StatusRevocation checks the certificate chain of a status list's
	// signer for revocation in CheckStatus
	// (statuslist.VerifyOptions.Revocation): a list signed under a
	// revoked certificate is refused. An mdoc's list may chain to the
	// Certificate its MSO names, whose CRL is then needed too. Outside
	// Development, New requires it whenever the wallet receives
	// credentials, as IssuerRevocation: any credential may name a status
	// list. certrevocation.NoCheck{} declines; in Development, nil checks
	// no revocation.
	StatusRevocation certrevocation.Checker

	// StatusIssuers are the Status Issuers that may sign a credential
	// issuer's status lists on its behalf (draft-ietf-oauth-status-list):
	// credential issuer (an SD-JWT VC's iss) → the identifiers of its
	// Status Issuers, each recognized by a certificate under IssuerRoots,
	// or the credential's type's IssuerRootsByVCT, naming it (a
	// uniformResourceIdentifier, or for a "dns:" one a dNSName).
	// CheckStatus otherwise accepts only a status list the credential's
	// issuer signed itself, with the credential's own key or a
	// certificate naming its iss, so another issuer under the same roots
	// can't decide its status. An mdoc's is bound as ISO/IEC
	// 18013-5 §12.3.6 says instead: under the Certificate its MSO's
	// status names, or else the CA that signed its document signer;
	// StatusIssuers, keyed by iss, doesn't apply to it.
	StatusIssuers map[string][]string

	// StatusAudience identifies this wallet to an audience-restricted Token
	// Status List. Empty uses ClientID, which also identifies the wallet as a
	// recipient of signed issuer metadata.
	StatusAudience string

	// StatusMaxBytes is the largest Status List Token CheckStatus
	// fetches and reads; zero means statuslist.DefaultMaxTokenBytes (1
	// MiB). IdentifierListMaxBytes is the largest mdoc identifier list;
	// zero means identifierlist.DefaultMaxTokenBytes (4 MiB). A list
	// larger fails the check, so raise them for issuers whose lists are
	// larger, up to each package's MaxTokenBytesLimit.
	StatusMaxBytes         int
	IdentifierListMaxBytes int

	// StatusAge bounds how long ago a status list or identifier list
	// CheckStatus accepts may have been signed (its iat;
	// statuslist.VerifyOptions.Age). A list signed before a
	// revocation verifies until its exp, which an issuer may put months
	// ahead, so anyone who can serve bytes at the list's uri — a CDN, a
	// mirror, a former owner of the domain — could replay it until then;
	// with MaxAge(d), only for d after the revocation. A list older,
	// fetched or kept, fails the check, an error rather than a status:
	// set it above the longest interval the issuers sign their lists
	// at, MaxAge(24 * time.Hour) for issuers that sign them at least
	// daily. It isn't how long a list fetched is kept before it's
	// fetched again (Dependencies.StatusCache's CacheOptions.MaxAge). A
	// negative bound is refused.
	//
	// Outside Development, New requires it whenever the wallet receives
	// credentials, as StatusRevocation. AnyAge() accepts a list of any
	// age, until its exp: it declines the bound as a visible choice,
	// never a limit left unset by mistake, for issuers whose lists
	// expire soon after they're signed.
	StatusAge AgeLimit

	// RequireIssuerName refuses a received SD-JWT VC whose iss its
	// signing certificate doesn't name
	// (wallet.VerifyIssuedCredentialParams.RequireIssuerName). SD-JWT VC
	// doesn't require them to correspond, so it's off by default: set
	// it where IssuerRoots certify several issuers, so none can issue in
	// another's name. That holds only where none of their CAs can
	// certify another's name: a URI iss is confined by
	// uniformResourceIdentifier name constraints, not by dNSName ones.
	RequireIssuerName bool

	// AllowForeignIss receives an SD-JWT VC whose iss isn't the
	// Credential Issuer Identifier it was requested from (the offer's
	// credential_issuer). By default one is refused, received, deferred
	// or refreshed (wallet.VerifyIssuedCredentialParams.CredentialIssuer):
	// IssuerRoots may certify several issuers, and an issuer the holder
	// was sent to could otherwise hand over another's credential, issued
	// for the holder's keys, as its own. A credential with no iss names
	// none to check. OpenID4VCI 1.0 §14.4 lets an issued credential name
	// its issuer differently from the Credential Issuer Identifier: set
	// it only for issuers that do, where IssuerRoots certify them alone.
	AllowForeignIss bool

	// IssuerMetadataRoots, IssuerMetadataLeafPolicy,
	// IssuerMetadataRevocation, RequireSignedIssuerMetadata,
	// RequireIssuerMetadataName and IssuerMetadataAge are the
	// Credential Issuer Metadata trust settings of wallet.Config: with
	// IssuerMetadataRoots set, signed metadata (OpenID4VCI §12.2.3, HAIP
	// 1.0 §4.1) is asked for and verified, and RequireSignedIssuerMetadata
	// refuses an issuer without it, before the holder authenticates or
	// enters a transaction code. See wallet.Config for each. Outside
	// Development, New requires IssuerMetadataRevocation with
	// IssuerMetadataRoots: certrevocation.NoCheck{} declines. It
	// requires IssuerMetadataAge too (wallet.Config.IssuerMetadataAge):
	// MaxAge(d) refuses metadata signed longer ago than d, AnyAge()
	// accepts metadata of any age.
	IssuerMetadataRoots         *x509.CertPool
	IssuerMetadataLeafPolicy    func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	IssuerMetadataRevocation    certrevocation.Checker
	RequireSignedIssuerMetadata bool
	RequireIssuerMetadataName   bool
	IssuerMetadataAge           AgeLimit

	// CredentialIssuers are the only Credential Issuer Identifiers the
	// wallet takes offers from, each compared exactly with an offer's
	// credential_issuer: StartIssuance refuses an offer naming another
	// with ErrUntrustedIssuer, before fetching its metadata, so the
	// holder is never asked for a transaction code it would send there
	// (OpenID4VCI 1.0's Security Considerations, "Transaction Code
	// Phishing"). An empty identifier is refused.
	//
	// The list applies on every path that talks to an issuer but
	// CheckStatus, not only to offers. Under a Config that no longer
	// lists an issuer, after an app update drops it, ResumeIssuance,
	// RefreshCredential and a resumed Deferred's Poll refuse, wrapping
	// ErrUntrustedIssuer, before sending it anything, and deleting a
	// credential forgets its refresh grant without revoking it there.
	// Nothing held is forgotten for it: a pending authorization stays
	// until it expires, a credential and its refresh grant stay,
	// presentable, until deleted, and a Deferred stays pending until
	// Abandon. Listing the issuer again resumes them.
	//
	// CheckStatus is exempt, deliberately: it still fetches the status
	// and identifier lists a held credential names, from an issuer the
	// list no longer has, since whether that credential was revoked
	// matters to the holder still presenting it. Each fetch tells the
	// list's host only that some credential on it is being checked.
	//
	// A wallet that receives credentials (IssuerRoots, IssuerRootsByVCT,
	// MdocIssuerRoots or MdocIssuerRootsByDocType set) must decide which
	// issuers' offers it takes, in development too, in one of three
	// ways, or New refuses it:
	//   - CredentialIssuers;
	//   - signed issuer metadata naming its issuer: IssuerMetadataRoots,
	//     holding a certificate, with RequireSignedIssuerMetadata and
	//     RequireIssuerMetadataName, all three; StartIssuance then
	//     refuses an issuer without such metadata before the holder
	//     enters a code. Both this and CredentialIssuers may be set, and
	//     both then apply;
	//   - AllowAnyCredentialIssuer, which can't be set with either.
	CredentialIssuers []string

	// AllowAnyCredentialIssuer takes offers from any Credential Issuer:
	// the explicit choice, in place of CredentialIssuers or signed and
	// named issuer metadata (see CredentialIssuers), for a wallet whose
	// issuers can't be told apart in advance. IssuerRoots then decide
	// only when a credential arrives, so a transaction code the holder
	// enters reaches whichever issuer an offer names, and an attacker's
	// offer sent beside a genuine service's PIN phishes it (SECURITY.md,
	// "Transaction code phishing"). Guarding against that is then the
	// application's: at least lead the PIN prompt with
	// Offer.CredentialIssuer, not IssuerName.
	AllowAnyCredentialIssuer bool

	// IssuanceProfile is the profile issuance follows. The zero value,
	// ProfileOpenID4VCI, follows the issuer's and Authorization Server's
	// metadata; ProfileHAIP also refuses issuers outside HAIP 1.0.
	IssuanceProfile IssuanceProfile

	// AllowBearerAccessTokens takes an access token the Authorization
	// Server issues as a Bearer token though the wallet sent a DPoP proof
	// (RFC 9449 §5), for an issuer whose Authorization Server doesn't
	// support DPoP: OpenID4VCI 1.0 §13.2 recommends sender-constrained
	// tokens without requiring them. It applies to a pre-authorized code
	// redeemed with no client authentication, and to refreshing its
	// grant; a wallet authenticating with a Wallet Attestation always
	// takes only DPoP-bound tokens (ErrBearerAccessToken). Without it,
	// such a token is refused with ErrBearerAccessToken, as are a refresh
	// grant and a deferred credential kept with one. New refuses it
	// under ProfileHAIP, which takes only DPoP-bound tokens.
	//
	// A Bearer token works for whoever holds it. The wallet asks for one
	// for the offer's Credential Issuer (RFC 8707's resource), but only
	// the Authorization Server can restrict it to that issuer: if it
	// doesn't, an issuer sharing that Authorization Server with another
	// can redeem the token the wallet sends it at the other, for a
	// credential about the End-User.
	AllowBearerAccessTokens bool

	// VerifierTrust decides which Verifiers the wallet answers
	// (OpenID4VP 1.0 §5.9.3). REQUIRED for StartPresentation, and for a
	// signed request to StartDCAPIPresentation. A
	// wallet.X5CVerifierRoots checks its Verifiers' certificates for
	// revocation with its own Revocation, which New requires outside
	// Development: certrevocation.NoCheck{} declines. Decorators expose their
	// delegate through wallet.VerifierTrustWrapper. A custom production policy
	// implements wallet.VerifierTrustPolicy and enforces the policy it declares.
	VerifierTrust wallet.VerifierTrust

	// VerifierEndpointPolicy authorizes endpoints of certificate-authenticated presentations.
	VerifierEndpointPolicy wallet.VerifierEndpointPolicy

	// AcceptX509SANDNS also answers Verifiers whose client_id has the
	// x509_san_dns Client Identifier Prefix (OpenID4VP 1.0 §5.9.3), as
	// some deployments' Verifiers use, besides x509_hash, which HAIP 1.0
	// §5 has Verifiers use: the client_id's DNS name must be a dNSName
	// of the certificate the request is signed with, and, outside the
	// Digital Credentials API, the host of its response_uri (see
	// wallet.Config.AcceptX509SANDNS). The wallet metadata a request_uri
	// POST sends then lists it in client_id_prefixes_supported. The name
	// is the Verifier's only through VerifierTrust's chain, so New
	// refuses it without a VerifierTrust that verifies one
	// (wallet.NoVerifierTrust, or none). Off by default.
	AcceptX509SANDNS bool

	// VerifierRedirectSchemes, if set, are the only URI schemes besides
	// https a Verifier's redirect_uri may have (OpenID4VP 1.0 §8.2): the
	// schemes of the Verifier apps the wallet returns holders to, or
	// "https" alone to allow no other (wallet.Config.VerifierRedirectSchemes).
	// A redirect with another scheme is dropped as one the wallet never
	// follows is: Respond and Decline return an error wrapping
	// wallet.ErrResponseDelivered, the presentation answered, and a
	// refused request's RequestRefusedError has no RedirectURI. Unset,
	// a trusted Verifier can send the holder to whichever app handles
	// the scheme it names, but for those the wallet never follows:
	// the fixed list documented on wallet.DirectPostResult.RedirectURI,
	// and RedirectURI's scheme. New refuses one that isn't a URI
	// scheme (RFC 3986 §3.1), and one the wallet never follows.
	VerifierRedirectSchemes []string

	// RegistrarRoots, if set, are the registrars whose registrations of
	// Verifiers the wallet checks (the registration package): a
	// request's registration, from its verifier_info, is reported with
	// what the request asks beyond it (Presentation.Registration).
	// Unset, registrations are ignored. They must anchor only
	// registrars: any end-entity certificate under them can register a
	// Verifier, so roots shared with Verifiers or Issuers would let them
	// register themselves. A registration signed with the Verifier's own
	// key is never accepted.
	RegistrarRoots *x509.CertPool
	// RegistrarLeafPolicy, if set, decides whether a certificate under
	// RegistrarRoots may sign registrations: an extended key usage or
	// certificate policy the ecosystem defines for registrars, say.
	// Unset, registration.DefaultRegistrarLeafPolicy refuses the
	// certificates whose key usage clearly denotes another role.
	RegistrarLeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	// RegistrarRevocation checks a registrar's certificate chain for
	// revocation (registration.Registrars.Revocation): a registration
	// signed under a revoked certificate isn't verified. Outside
	// Development, New requires it with RegistrarRoots:
	// certrevocation.NoCheck{} declines. In Development, nil checks no
	// revocation.
	RegistrarRevocation certrevocation.Checker

	// MdocReaderRoots, if set, are the mdoc readers the wallet
	// recognizes when one signs an org-iso-mdoc request
	// (MdocPresentation.Reader) or an in-person one
	// (ProximityPresentation's reader). An unsigned or unrecognized
	// request is still answered if the holder agrees, shown by its
	// origin or as an unknown reader — unless RequireTrustedMdocReader.
	MdocReaderRoots *x509.CertPool
	// MdocReaderLeafPolicy, if set, decides whether a certificate under
	// MdocReaderRoots is a reader's: mdocdcapi.RequireReaderAuthenticationEKU
	// requires the ISO/IEC 18013-5 reader authentication extended key
	// usage, so a certificate issued under the same roots for another
	// role isn't taken for a reader.
	MdocReaderLeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	// MdocReaderRevocation checks a reader's certificate chain for
	// revocation, for org-iso-mdoc and in-person requests alike: a
	// reader whose certificate is revoked isn't recognized, so it's
	// shown as untrusted, or refused under RequireTrustedMdocReader.
	// Outside Development, New requires it with MdocReaderRoots:
	// certrevocation.NoCheck{} declines. In Development, nil checks no
	// revocation.
	MdocReaderRevocation certrevocation.Checker
	// RequireTrustedMdocReader refuses an org-iso-mdoc or in-person
	// request no reader under MdocReaderRoots signed, and nothing is
	// shown to the holder: StartMdocPresentation returns an error
	// wrapping ErrUntrustedVerifier, and an in-person session ends with
	// a ProximityEvent whose Err wraps it, sending the reader a
	// termination. It needs MdocReaderRoots. Without it, an in-person
	// request is still refused that way when it carries a reader
	// signature that doesn't verify; an unsigned one, or one an
	// unrecognized reader signed, is shown.
	RequireTrustedMdocReader bool
	// ProximityDeviceAuth is how an in-person response authenticates the
	// mdoc (ISO/IEC 18013-5 §9.1.3). The zero value,
	// ProximityDeviceSignature, signs with the holder key.
	ProximityDeviceAuth ProximityDeviceAuth

	// RequireSignedDCAPIRequests refuses an unsigned OpenID4VP request
	// over the Digital Credentials API (StartDCAPIPresentation) with an
	// error wrapping ErrUntrustedVerifier, before the holder sees it: its
	// only identity is the origin the platform reports, which
	// VerifierTrust can't judge. HAIP 1.0 §5.2 requires a Wallet to
	// support unsigned requests, so set it only where every Verifier must
	// be one VerifierTrust accepts.
	RequireSignedDCAPIRequests bool

	// Locales are the holder's preferred languages (BCP 47 tags, most
	// preferred first), for the issuer's display metadata: sent as
	// Accept-Language when fetching it (OpenID4VCI 1.0 §12.2.2), and
	// used to pick among its entries. None means the issuer's entry
	// without a locale, else its first.
	Locales []string

	// RequestRefresh asks the Authorization Server, in the authorization
	// code flow, for a refresh token (the offline_access scope), so
	// Wallet.RefreshCredential can later replace a credential's copies
	// without the holder signing in (OpenID4VCI 1.0 §14.5). The server
	// must allow the wallet that scope, or the authorization fails with
	// invalid_scope. In the pre-authorized code flow there's no scope to
	// ask with: a refresh token the server issues anyway is kept. The
	// refresh token and the wallet instance key are then kept in
	// Dependencies.Grants; without RequestRefresh, a refresh token is
	// discarded.
	RequestRefresh bool

	// CopyPolicy decides which copy of a credential a presentation uses
	// (OpenID4VCI 1.0: "a unique Credential per presentation or per
	// Verifier"). The zero value is CopyPerPresentation.
	CopyPolicy CopyPolicy

	// BatchSize is how many copies of each credential to request when
	// the issuer offers batch issuance, each bound to its own key, so
	// each presentation can use one no Verifier has seen. It's capped at
	// the issuer's batch_size. Zero means DefaultBatchSize; 1 requests
	// one copy. Where the issuer takes a key attestation, the copies'
	// keys are attested together in one Key Attestation by
	// Dependencies.Provider, sent alone or in one jwt proof; a provider
	// that can't attest several keys together — one that isn't a
	// BatchKeyAttester reporting true, as the mobile module's native
	// providers aren't — attests one, and the issuance requests one copy.
	BatchSize int

	// MaxPendingDeferredPerIssuer and MaxPendingDeferred bound the
	// deferred credentials (OpenID4VCI 1.0 §9) pending in
	// Dependencies.Deferred, each with its holder keys and an access
	// token: from one Credential Issuer, and in all. While an issuer has
	// MaxPendingDeferredPerIssuer pending, or the wallet
	// MaxPendingDeferred, StartIssuance refuses that issuer's offer, and
	// RefreshCredential a refresh of one of its credentials, with an
	// error wrapping ErrTooManyDeferred, before anything is sent there:
	// nothing pending or held is lost. Poll the pending ones
	// (Wallet.Deferred), or Abandon those the issuer won't issue, then
	// try again. All retained records count until collected or abandoned,
	// including those past their issuer-reported token expiry. Each
	// in-flight credential request reserves one place. Zero means
	// DefaultMaxPendingDeferredPerIssuer and DefaultMaxPendingDeferred;
	// New refuses a negative one.
	MaxPendingDeferredPerIssuer int
	MaxPendingDeferred          int

	// ProofKeyByIndex names the key of a jwt proof carrying a Key
	// Attestation by its index in the attestation's attested_keys, as
	// kid "0" with no jwk (wallet.Wallet's
	// GenerateProofWithAttestedKeyIndex). By default the proof's jwk
	// header carries the key itself (GenerateProofWithKeyAttestation).
	// OpenID4VCI 1.0 Appendix F.1 lets a proof name its key by kid, jwk
	// or x5c, but gives a kid that is an index no meaning, so most
	// issuers refuse one. Set it only for an issuer that requires it, as
	// the EUDI reference PID issuer does. It applies to every issuer the
	// Wallet uses, and changes no other proof.
	ProofKeyByIndex bool

	// Development relaxes what production requires, for a wallet
	// talking to services on this machine. Never set it in a wallet
	// that holders use, nor just to use memory stores: it also drops
	// the network protections below. It:
	//   - lets issuers, Authorization Servers and Verifiers be on
	//     loopback addresses, over http there too, and status and
	//     identifier lists on loopback addresses over https: a list
	//     is fetched over https alone (statuslist.Fetcher);
	//   - permits wallet.NoVerifierTrust as VerifierTrust;
	//   - makes requests through an ordinary HTTP client, which reaches
	//     private networks, instead of the hardened one (outside
	//     Development, AllowedPrivateHosts names the private hosts it
	//     may reach);
	//   - skips the checks New makes at production assurance: Durable
	//     Credentials and Deferred, Authorizations with a redirect,
	//     Grants with RequestRefresh, Keys
	//     declaring durable custody, stores that seal their records
	//     (UnsealedStores), Random crypto/rand, roles' pools sharing no
	//     anchor (or leaf policies), a revocation Checker for each role
	//     in use, a bound on a status list's age (StatusAge) — and
	//     fapigo/client's own production checks.
	Development bool

	// AllowClockOffset permits a deliberately corrected production clock to
	// differ from host time by more than one minute.
	AllowClockOffset bool

	// UnsealedStores accepts, outside Development, a
	// Dependencies.Credentials, Deferred, Grants or Authorizations store
	// that doesn't declare it seals its records (sealing.Store), which
	// New otherwise refuses. They hold the holder's credentials and
	// their claims, the access tokens of pending deferred credentials,
	// refresh tokens, and the Credential Offers (with any pre-authorized
	// code) and PKCE verifiers of authorizations in progress: whoever can
	// read such a store, or its backups, reads the credentials, and can
	// use a token that isn't bound to a key outside it, a Bearer access
	// token say. Set it only where something else protects the records
	// at rest as sealing would: on a phone, the platform's data
	// protection, under which the mobile package's CredentialStore keeps
	// them. Otherwise give the stores a Sealer
	// (go.idfoundry.dev/oid4vcgo/sqlstore's Options.Sealer, from
	// sealing.AESGCMSealer). Memory stores keep nothing at rest.
	// UnsealedStores leaves every durability requirement in force.
	UnsealedStores bool

	// TLSPins, if set, pins hosts' certificates (see TLSPins) on the
	// HTTP client New builds when Dependencies.HTTP is nil, in
	// Development too. With Dependencies.HTTP set, New refuses them:
	// set TLSPins.VerifyConnection on that client's TLS configuration
	// instead.
	TLSPins TLSPins

	// AllowedPrivateHosts names hosts the wallet may reach at a private
	// address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)
	// outside Development: an issuer, Authorization Server, Verifier or
	// status list inside the deployment's own network, an enterprise's
	// or a test environment's. Each is a host name, matched exactly and
	// without case: no wildcard, IP address, port or loopback name, which
	// New refuses. It is fapihttp.FetcherConfig.AllowedPrivateHosts, as
	// wallet.Config.Fetch takes it, held to by every request the wallet
	// makes: Credential Offers, issuer metadata (signed or not),
	// Authorization Server metadata, pushed authorization, token, nonce,
	// Credential, deferred and notification requests, request_uri
	// Request Objects, direct_post responses, and status and identifier
	// lists. Nothing else is lifted: a listed host is still refused at a
	// loopback, link-local, shared (100.64.0.0/10) or other non-public
	// address, every request is still https with its certificate
	// verified, and each address is checked as it's dialled, so a listed
	// name resolving elsewhere then is refused too.
	//
	// List only hosts the deployment runs: anyone who can hand the
	// wallet an offer or a request can have it send a GET or POST to any
	// path on them. With Dependencies.HTTP set, outside Development, New
	// requires that client to allow exactly these hosts
	// (fapihttp.TransportConfig.AllowedPrivateHosts). In Development,
	// whose client reaches private networks anyway, status and
	// identifier lists may then be on any private address too.
	AllowedPrivateHosts []string
}

// Dependencies are what the app supplies.
type Dependencies struct {
	// Keys holds the wallet's keys. REQUIRED. Production assurance
	// checks only that it declares durable custody
	// (keys.KeyCustodyAssurance) — it can't check where the keys are.
	// A wallet's holder keys belong in secure hardware that won't
	// export them (the Secure Enclave, StrongBox), needing the holder's
	// presence to present; that's the KeyStore's to provide.
	Keys KeyStore
	// Credentials holds the wallet's credentials. REQUIRED. Outside
	// Development it must declare it seals its records (sealing.Store),
	// as Deferred, Grants and Authorizations must, unless
	// Config.UnsealedStores accepts them; walletflow's memory stores
	// needn't. To receive credentials outside Development, Credentials
	// and Deferred must also implement DurableStore and return true.
	Credentials CredentialStore
	// Provider attests the wallet (Wallet Attestations) and its keys
	// (Key Attestations), for issuers that require them: HAIP 1.0's,
	// and any whose Authorization Server takes only a Wallet Attestation
	// or that sets key_attestations_required. nil means the wallet gives
	// neither, and receives credentials only from issuers that need
	// neither (OpenID4VCI 1.0 allows both to be left out). REQUIRED
	// under ProfileHAIP. One that isn't a BatchKeyAttester reporting true
	// attests one holder key per issuance, which then requests one copy
	// (Config.BatchSize).
	Provider WalletProvider
	// Deferred keeps pending deferred credentials, so they can be polled
	// after a restart. nil means a MemoryDeferredStore, suitable only
	// for Development or a wallet that does not receive credentials.
	Deferred DeferredStore
	// Authorizations keeps the authorizations in progress, so the
	// redirect can complete one after a restart (ResumeIssuance). nil
	// means a MemoryAuthorizationStore. Receiving with a RedirectURI at
	// production assurance (Config.Development false) needs a Durable
	// one.
	Authorizations AuthorizationStore
	// Grants keeps refresh grants (Config.RequestRefresh). nil means a
	// MemoryGrantStore. Receiving credentials at production assurance
	// with RequestRefresh set needs a Durable one.
	Grants GrantStore

	// HTTP makes every request. nil means a client with a 10 s timeout
	// that, outside Development, is fapihttp's hardened one: it dials
	// only public addresses, and Config.AllowedPrivateHosts' private
	// ones, and follows no redirect. One set here should
	// be as careful: issuers' and Verifiers' endpoints come from offers
	// and requests anyone can make. One without a Timeout is used
	// through a copy with the 10 s one, its Transport and CheckRedirect
	// kept, so a server that never answers can't hold a request until
	// its context ends.
	HTTP *http.Client
	// Clock supplies the current time. nil means the system clock, the
	// only clock receiving credentials accepts outside Development: every
	// expiry the issuance's OAuth client enforces rests on it. It is the
	// clock of every check the Wallet makes: the core wallet's, the
	// status and identifier list checks', the reader trust's and the
	// Cache's it builds when StatusCache is nil.
	Clock oid4vci.Clock
	// Random is the source of identifiers and protocol randomness. nil
	// means crypto/rand, the only one receiving credentials accepts
	// outside Development.
	Random io.Reader
	// StatusCache keeps the status and identifier lists CheckStatus
	// fetches (statuslist.Cache), and may be shared with other Wallets
	// and with readers: each check verifies a kept list again with its
	// own trust. nil means a Cache of the Wallet's own, with
	// statuslist's defaults, expiring entries by Clock.
	StatusCache *statuslist.Cache
	// SVGRenderer draws the SVG logos an issuer's metadata holds as
	// data: URIs, which then reach the app as PNG ones (Logo). nil
	// means such a logo is dropped, as one in an unsupported format
	// is. svglogo.Render is one (go.idfoundry.dev/oid4vcgo/svglogo).
	SVGRenderer SVGRenderer
}

// Wallet is a holder's wallet. Its methods are safe for concurrent use;
// each session they start is used by one goroutine at a time.
type Wallet struct {
	cfg  Config
	deps Dependencies
	core *wallet.Wallet

	// deferredMu orders admission and transfer to the durable store.
	deferredMu       sync.Mutex
	deferredRequests map[*Issuance]string // one possible deferral per in-flight credential request

	mu       sync.Mutex
	deferred map[string]*Deferred // the pending ones handed out, by ID
	// settled are the IDs of the deferred credentials settling:
	// Wallet.Deferred skips one a listing that raced its settling still
	// returned. Each is true once it has left the DeferredStore, and is
	// dropped once no listing that may have started before then is in
	// flight (listings counts those in flight).
	settled  map[string]bool
	listings int
	// liveKeys are the instance and DPoP keys open issuances hold, by
	// ID: how many hold each. Two issuances can hold one key (a resumed
	// authorization and the issuance that began it, or two resumes of
	// one redirect), and the first to close mustn't delete it.
	liveKeys map[string]int
	// systemClock is whether deps.Clock is the system's (Dependencies.Clock
	// was nil), which fapigo/client requires under production assurance.
	systemClock bool
	// nonces are the DPoP nonces authorization servers and Credential
	// Issuers' protected endpoints handed the wallet's public clients
	// (publicClient) and those that present a stored token
	// (resourceClient): fapigo/client keeps a server's apart from each
	// resource origin's, and they're kept across issuances.
	nonces client.DPoPNonceCache
	// resuming are the authorizations ResumeIssuance is completing, by
	// state: a second resume of one redirect waits for none.
	resuming map[string]bool
	// openGrants are the refresh grants open issuances hold, by ID: in
	// use until the issuance closes, however many credentials are stored
	// yet.
	openGrants map[string]bool
	// grantMu serializes refreshes per refresh grant (grantLocks, by
	// grant ID), held across the refresh's requests, so one here waits
	// for another rather than find the grant claimed
	// (ErrRefreshInProgress), as one in another Wallet sharing the
	// GrantStore does. The stores' own atomic operations — consuming an
	// authorization, updating a credential or a grant — keep every other
	// read-modify-write safe across Wallets.
	grantMu    sync.Mutex
	grantLocks map[string]*grantLock
	// statusCache is deps.StatusCache, or the Wallet's own.
	statusCache *statuslist.Cache
	// statusHTTP fetches status and identifier lists when
	// Config.AllowedPrivateHosts names hosts (statusHTTP), nil otherwise.
	statusHTTP *http.Client
}

// CopyPolicy is which copy of a credential a presentation uses.
type CopyPolicy int

const (
	// CopyPerPresentation presents a copy no Verifier has seen, every
	// time: not even the same Verifier can link two presentations by the
	// credential. Copies run out fastest. It's the default.
	CopyPerPresentation CopyPolicy = iota
	// CopyPerVerifier presents a Verifier the copy it has seen before, if
	// any, else one no Verifier has seen: Verifiers can't link
	// presentations to each other, but one Verifier can recognise a
	// returning holder. Copies last as long as there are new Verifiers.
	CopyPerVerifier
)

// DefaultBatchSize is how many copies of a credential a wallet requests
// when Config.BatchSize is zero and the issuer offers batch issuance:
// with a Wallet Provider, only from one attesting several keys together
// (BatchKeyAttester); from any other, one copy.
const DefaultBatchSize = 5

const (
	httpTimeout      = 10 * time.Second
	maxResponseBytes = 1 << 20
)

// snapshot takes ownership of the configuration data used by this wallet.
func (c Config) snapshot() Config {
	owned := make(map[*x509.CertPool]*x509.CertPool)
	pool := func(p *x509.CertPool) *x509.CertPool {
		if p == nil {
			return nil
		}
		if owned[p] == nil {
			owned[p] = p.Clone()
		}
		return owned[p]
	}
	pools := func(src map[string]*x509.CertPool) map[string]*x509.CertPool {
		out := maps.Clone(src)
		for name, p := range out {
			out[name] = pool(p)
		}
		return out
	}
	stringLists := func(src map[string][]string) map[string][]string {
		out := maps.Clone(src)
		for name, v := range out {
			out[name] = slices.Clone(v)
		}
		return out
	}
	c.IssuerRoots = pool(c.IssuerRoots)
	c.MdocIssuerRoots = pool(c.MdocIssuerRoots)
	c.IssuerMetadataRoots = pool(c.IssuerMetadataRoots)
	c.RegistrarRoots = pool(c.RegistrarRoots)
	c.MdocReaderRoots = pool(c.MdocReaderRoots)
	c.IssuerRootsByVCT = pools(c.IssuerRootsByVCT)
	c.MdocIssuerRootsByDocType = pools(c.MdocIssuerRootsByDocType)
	if verifier, ok := x5cVerifierRoots(c.VerifierTrust); ok {
		verifier.Roots = pool(verifier.Roots)
		c.VerifierTrust = verifier
	}
	c.TLSPins = stringLists(c.TLSPins)
	c.StatusIssuers = stringLists(c.StatusIssuers)
	c.Locales = slices.Clone(c.Locales)
	c.AllowedPrivateHosts = slices.Clone(c.AllowedPrivateHosts)
	c.CredentialIssuers = slices.Clone(c.CredentialIssuers)
	c.VerifierRedirectSchemes = slices.Clone(c.VerifierRedirectSchemes)
	return c
}

// Assurance reports the effective assurance level chosen at construction.
func (x *Wallet) Assurance() wallet.AssuranceLevel { return x.cfg.assurance() }

// New returns a Wallet. Make one per set of stores and share it: a
// Wallet serializes its own use of them (choosing the copies a
// presentation uses, consuming an authorization, refreshing a grant), so
// two over the same Keys and Credentials don't coordinate, and could
// present the same copy twice, linking the presentations, or redeem the
// same refresh token twice, which an authorization server rotating
// refresh tokens answers by revoking the grant.
//
// It reports every problem it finds in cfg and deps, joined
// (errors.Join), not just the first.
func New(cfg Config, deps Dependencies) (*Wallet, error) {
	if deps.Keys == nil || deps.Credentials == nil {
		return nil, errors.New("walletflow: Dependencies.Keys and Credentials are required")
	}
	cfg = cfg.snapshot()
	var errs []error
	if cfg.RequireTrustedMdocReader && cfg.MdocReaderRoots == nil {
		errs = append(errs, errors.New("walletflow: Config.RequireTrustedMdocReader needs MdocReaderRoots"))
	}
	errs = append(errs, cfg.validateChoices(), cfg.checkRedirectURIForm(), cfg.checkVerifierRedirectSchemes(),
		cfg.validateRevocation(), cfg.validateStatusMaxBytes(), cfg.validateStatusAge())
	if !cfg.Development {
		verifier, err := wallet.ProductionVerifierTrust(cfg.VerifierTrust)
		if err != nil {
			errs = append(errs, fmt.Errorf("walletflow: %w", err))
		}
		errs = append(errs, cfg.checkRevocationChosen()...)
		// A nil verifier, for a trust that isn't X5CVerifierRoots or
		// one refused above, leaves the other roles checked among
		// themselves.
		errs = append(errs, cfg.checkStatusAgeChosen(), checkRoleSeparation(cfg, verifier))
	}
	errs = append(errs, cfg.TLSPins.Validate(), cfg.validateAllowedPrivateHosts(), checkCallersPrivateHosts(cfg, deps.HTTP))
	systemClock := deps.Clock == nil
	deps, err := withDefaultDependencies(cfg, deps)
	if err != nil {
		// Without the wallet's own HTTP client and default stores,
		// nothing below can be checked.
		return nil, errors.Join(append(errs, err)...)
	}
	core, err := wallet.New(wallet.Config{
		Assurance: cfg.assurance(), AllowClockOffset: cfg.AllowClockOffset, ProofSigningAlg: oid4vci.ES256, VerifierTrust: cfg.VerifierTrust, VerifierEndpointPolicy: cfg.VerifierEndpointPolicy,
		AcceptX509SANDNS: cfg.AcceptX509SANDNS, RequireSignedDCAPIRequests: cfg.RequireSignedDCAPIRequests,
		VerifierRedirectSchemes: cfg.VerifierRedirectSchemes, IssuerMetadataRoots: cfg.IssuerMetadataRoots, IssuerMetadataAudience: cfg.ClientID, IssuerMetadataLeafPolicy: cfg.IssuerMetadataLeafPolicy,
		IssuerMetadataRevocation:    cfg.IssuerMetadataRevocation,
		RequireSignedIssuerMetadata: cfg.RequireSignedIssuerMetadata,
		RequireIssuerMetadataName:   cfg.RequireIssuerMetadataName, IssuerMetadataAge: cfg.IssuerMetadataAge,
		Locales: cfg.Locales,
		Fetch: fapihttp.FetcherConfig{
			MaxResponseBytes: maxResponseBytes, RequestTimeout: httpTimeout, MaxRedirects: 2,
			// Development's loopback services may be plain http: the
			// fetcher's allowance, which the core applies to decoding
			// metadata and to a response_uri too, beside urlOptions'
			// for the Authorization Server's endpoints.
			AllowLoopbackHosts: cfg.Development, AllowLoopbackHTTP: cfg.Development,
			AllowedPrivateHosts: cfg.AllowedPrivateHosts,
		},
	}, wallet.Dependencies{HTTP: deps.HTTP, Clock: deps.Clock, Random: deps.Random})
	if err != nil {
		errs = append(errs, fmt.Errorf("walletflow: %w", err))
	}
	// The checks below read the Config and Dependencies alone, so a
	// core the wallet package refused doesn't stop them; the Wallet is
	// returned only when everything passed.
	w := &Wallet{
		deferredRequests: make(map[*Issuance]string),
		cfg:              cfg, deps: deps, core: core, deferred: map[string]*Deferred{}, settled: map[string]bool{}, liveKeys: map[string]int{}, resuming: map[string]bool{},
		openGrants: map[string]bool{}, grantLocks: map[string]*grantLock{}, systemClock: systemClock,
		statusCache: deps.StatusCache, statusHTTP: statusHTTP(cfg, deps.HTTP),
		nonces: client.NewInMemoryDPoPNonceCache(),
	}
	if w.statusCache == nil {
		w.statusCache = statuslist.NewCache(statuslist.CacheOptions{Clock: deps.Clock})
	}
	if !cfg.Development {
		if err := w.statusCache.ValidateForProduction(cfg.AllowClockOffset); err != nil {
			errs = append(errs, fmt.Errorf("walletflow: StatusCache: %w", err))
		}
	}
	errs = append(errs, w.checkReceivingAtNew()...)
	errs = append(errs, w.checkSealedStores()...)
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return w, nil
}

// withDefaultDependencies is deps with the wallet's own HTTP client,
// pinned to cfg.TLSPins, and in-memory stores and the system clock and
// randomness for those deps leaves nil, and a caller's HTTP client
// without a Timeout as a copy with httpTimeout. It refuses TLSPins
// alongside a caller's HTTP client, which they wouldn't apply to.
func withDefaultDependencies(cfg Config, deps Dependencies) (Dependencies, error) {
	switch {
	case deps.HTTP == nil:
		client, err := defaultHTTPClient(cfg.Development, cfg.TLSPins, cfg.AllowedPrivateHosts)
		if err != nil {
			return deps, err
		}
		deps.HTTP = client
	case len(cfg.TLSPins) > 0:
		return deps, errors.New("walletflow: Config.TLSPins applies to the wallet's own HTTP client, not Dependencies.HTTP: set TLSPins.VerifyConnection on that client's TLS configuration instead")
	case deps.HTTP.Timeout <= 0:
		// The direct_post responses and refusals, and fapigo/client's
		// token and Credential Requests, go through this client
		// directly: without a Timeout, a stalled server holds them
		// until ctx ends.
		timed := *deps.HTTP
		timed.Timeout = httpTimeout
		deps.HTTP = &timed
	}
	if deps.Clock == nil {
		deps.Clock = oid4vci.ClockFunc(time.Now)
	}
	deps.Random = assurancecheck.Random(deps.Random)
	if deps.Deferred == nil {
		deps.Deferred = NewMemoryDeferredStore()
	}
	if deps.Authorizations == nil {
		deps.Authorizations = NewMemoryAuthorizationStore()
	}
	if deps.Grants == nil {
		deps.Grants = NewMemoryGrantStore()
	}
	return deps, nil
}

// checkReceivingAtNew reports what receiving credentials needs in
// production, now rather than when a holder first tries to receive one:
// checkProductionReceiving's checks, and a Durable Authorizations store
// when issuance redirects.
func (w *Wallet) checkReceivingAtNew() []error {
	if w.cfg.Development || !w.cfg.receivesCredentials() {
		return nil
	}
	errs := []error{w.checkProductionReceiving(w.cfg.RedirectURI != "")}
	if w.cfg.RedirectURI != "" && !nativeRedirectURI(w.cfg.RedirectURI) {
		errs = append(errs, errors.New("walletflow: in production, Config.RedirectURI must be a private-use URI scheme, such as com.example.wallet:/callback, or loopback http to 127.0.0.1 or [::1] (RFC 8252 §7.1, §7.3): ResumeIssuance can't complete an authorization that redirects anywhere else once the app is relaunched"))
	}
	return errs
}

// errDurableAuthorizations refuses, in production, the authorization
// code grant over an Authorizations store a restart loses.
var errDurableAuthorizations = errors.New("walletflow: receiving credentials in production needs a Durable Dependencies.Authorizations, so an authorization survives the app being suspended: go.idfoundry.dev/oid4vcgo/sqlstore provides such stores (DB.Authorizations)")

// checkSealedStores refuses, outside Development, a store holding the
// holder's credentials or tokens that doesn't declare it seals its
// records, unless Config.UnsealedStores accepts it. Each is checked
// whatever the Config, as each may hold records an earlier one stored:
// Wallet.Deferred, RefreshCredential, DeleteCredential and KeysInUse
// read them all the same. Keys isn't one: what a KeyStore holds is its
// custody's to protect (keys.KeyCustodyAssurance), and a hardware one
// holds nothing it could seal.
func (w *Wallet) checkSealedStores() []error {
	if w.cfg.Development || w.cfg.UnsealedStores {
		return nil
	}
	var errs []error
	for _, s := range []struct {
		name, holds string
		store       any
	}{
		{"Credentials", "the holder's credentials", w.deps.Credentials},
		{"Deferred", "the access tokens of pending deferred credentials", w.deps.Deferred},
		{"Grants", "refresh tokens", w.deps.Grants},
		{"Authorizations", "the Credential Offers and PKCE verifiers of authorizations in progress", w.deps.Authorizations},
	} {
		if !sealsRecords(s.store) {
			errs = append(errs, fmt.Errorf("walletflow: Dependencies.%s holds %s: outside Development it must seal its records (implement sealing.Store and declare SealsRecords: sqlstore's stores do when their DB has Options.Sealer, such as sealing.AESGCMSealer), or set Config.UnsealedStores where something else protects them at rest, as a phone's data protection does", s.name, s.holds))
		}
	}
	return errs
}

// sealsRecords reports whether store declares it seals its records
// (sealing.Store), or is one of walletflow's memory stores, which keep
// their records only in the process's memory: nothing at rest to seal.
// A type wrapping one is a store of its own, which declares for itself.
func sealsRecords(store any) bool {
	switch s := store.(type) {
	case *MemoryCredentialStore, *MemoryDeferredStore, *MemoryGrantStore, *MemoryAuthorizationStore:
		return true
	case sealing.Store:
		return s.SealsRecords()
	}
	return false
}

// checkRedirectURIForm refuses, at every assurance level, a
// Config.RedirectURI fapigo/client wouldn't build an issuance's client
// with: New would otherwise take it, and every issuance that
// authenticates would fail once the Wallet Provider had been asked for
// an attestation. It's client.Config's own redirect_uri check:
// fapi.ParseRedirectURL admitting loopback http and a private-use
// scheme, which must be a reverse-order domain name followed by a single
// slash and the path, com.example.wallet:/callback (RFC 8252 §7.1), or
// by an authority, com.example.wallet://callback — not myapp:/callback,
// com.example.wallet:callback, com.example.wallet:///callback or an
// authority with a port, userinfo or IP address — with no fragment or
// credentials; and,
// under production assurance, a loopback one naming the IP literal
// 127.0.0.1 or [::1] (§8.3).
func (c Config) checkRedirectURIForm() error {
	if c.RedirectURI == "" {
		return nil
	}
	if _, err := fapi.ParseRedirectURL(c.RedirectURI, fapi.AllowLoopbackHTTP(), fapi.AllowPrivateUseScheme()); err != nil {
		return fmt.Errorf("walletflow: Config.RedirectURI must be a private-use URI scheme in reverse.domain:/path or reverse.domain://name/path form, such as com.example.wallet:/callback, or loopback http, with no fragment or credentials (RFC 8252 §7.1, §7.3): %w", err)
	}
	if u, err := url.Parse(c.RedirectURI); err == nil && !c.Development && u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return errors.New("walletflow: outside Development, a loopback Config.RedirectURI names the IP literal 127.0.0.1 or [::1], not a host name (RFC 8252 §8.3)")
	}
	return nil
}

// checkVerifierRedirectSchemes refuses a VerifierRedirectSchemes entry
// naming RedirectURI's private-use scheme, a redirect with which
// checkRedirect never follows; wallet.New refuses the other schemes
// never followed.
func (c Config) checkVerifierRedirectSchemes() error {
	own, err := url.Parse(c.RedirectURI)
	if c.RedirectURI == "" || err != nil || own.Scheme == "http" || own.Scheme == "https" {
		return nil
	}
	for _, scheme := range c.VerifierRedirectSchemes {
		if strings.EqualFold(scheme, own.Scheme) {
			return fmt.Errorf("walletflow: Config.VerifierRedirectSchemes names %q, Config.RedirectURI's scheme, which a Verifier's redirect is never followed with", scheme)
		}
	}
	return nil
}

// nativeRedirectURI reports whether uri is one only a native app
// receives, the only kind fapigo/client lets a resumed issuance complete
// under production assurance (client.CallbackBindingDeviceLocalStore):
// loopback http to an IP literal, or a private-use URI scheme.
func nativeRedirectURI(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "":
		return false
	case "https":
		return false
	case "http":
		return u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	}
	return true
}

// validateChoices refuses a Config field set to a value it has no
// meaning for, which would otherwise act as its default: an
// IssuanceProfile(9) as the less strict ProfileOpenID4VCI, say.
func (c Config) validateChoices() error {
	switch {
	case c.IssuanceProfile != ProfileOpenID4VCI && c.IssuanceProfile != ProfileHAIP:
		return fmt.Errorf("walletflow: Config.IssuanceProfile %d isn't a profile", c.IssuanceProfile)
	case c.AllowBearerAccessTokens && c.IssuanceProfile == ProfileHAIP:
		return errors.New("walletflow: Config.AllowBearerAccessTokens can't be set under ProfileHAIP, which takes only DPoP-bound access tokens (HAIP 1.0 §4)")
	case c.CopyPolicy != CopyPerPresentation && c.CopyPolicy != CopyPerVerifier:
		return fmt.Errorf("walletflow: Config.CopyPolicy %d isn't a policy", c.CopyPolicy)
	case c.BatchSize < 0:
		return fmt.Errorf("walletflow: Config.BatchSize %d is negative", c.BatchSize)
	case c.MaxPendingDeferredPerIssuer < 0:
		return fmt.Errorf("walletflow: Config.MaxPendingDeferredPerIssuer %d is negative", c.MaxPendingDeferredPerIssuer)
	case c.MaxPendingDeferred < 0:
		return fmt.Errorf("walletflow: Config.MaxPendingDeferred %d is negative", c.MaxPendingDeferred)
	case slices.Contains(c.CredentialIssuers, ""):
		return errors.New("walletflow: Config.CredentialIssuers names an empty issuer")
	}
	return c.checkCredentialIssuerTrust()
}

// checkCredentialIssuerTrust refuses a Config that receives credentials
// without deciding which issuers' offers it takes, and one that decides
// it twice over: CredentialIssuers, signed and named issuer metadata
// (requiresNamedIssuerMetadata), or AllowAnyCredentialIssuer, which
// can't be set with either of the others.
func (c Config) checkCredentialIssuerTrust() error {
	listed, named := len(c.CredentialIssuers) > 0, c.requiresNamedIssuerMetadata()
	switch {
	case c.AllowAnyCredentialIssuer && (listed || named):
		return errors.New("walletflow: Config.AllowAnyCredentialIssuer takes any issuer's offer, " +
			"but CredentialIssuers or RequireSignedIssuerMetadata with RequireIssuerMetadataName limit them; set one")
	case c.receivesCredentials() && !listed && !named && !c.AllowAnyCredentialIssuer:
		return errors.New("walletflow: a wallet receiving credentials must decide which issuers' offers it takes: " +
			"Config.CredentialIssuers; or IssuerMetadataRoots with RequireSignedIssuerMetadata and RequireIssuerMetadataName; " +
			"or AllowAnyCredentialIssuer to take any issuer's (see its doc on transaction code phishing)")
	}
	return nil
}

// requiresNamedIssuerMetadata reports whether only issuers whose
// metadata is signed under IssuerMetadataRoots by a certificate naming
// them are shown: RequireSignedIssuerMetadata and
// RequireIssuerMetadataName, with IssuerMetadataRoots holding a
// certificate.
func (c Config) requiresNamedIssuerMetadata() bool {
	return c.RequireSignedIssuerMetadata && c.RequireIssuerMetadataName &&
		c.IssuerMetadataRoots != nil && !c.IssuerMetadataRoots.Equal(x509.NewCertPool())
}

// validateRevocation refuses a role's revocation Checker that reports
// itself incomplete (certrevocation.CRLs.Validate), so New refuses it
// rather than every credential or request afterwards. VerifierTrust's
// is wallet.New's to check.
func (c Config) validateRevocation() error {
	for _, r := range []struct {
		name    string
		checker certrevocation.Checker
	}{
		{"IssuerRevocation", c.IssuerRevocation},
		{"StatusRevocation", c.StatusRevocation},
		{"IssuerMetadataRevocation", c.IssuerMetadataRevocation},
		{"RegistrarRevocation", c.RegistrarRevocation},
		{"MdocReaderRevocation", c.MdocReaderRevocation},
	} {
		if err := certchain.ValidateRevocation(r.checker); err != nil {
			return fmt.Errorf("walletflow: Config.%s: %w", r.name, err)
		}
	}
	return nil
}

// validateStatusMaxBytes refuses a StatusMaxBytes or
// IdentifierListMaxBytes the status checks would refuse, so New
// refuses it rather than every CheckStatus afterwards.
func (c Config) validateStatusMaxBytes() error {
	switch {
	case c.StatusMaxBytes < 0 || c.StatusMaxBytes > statuslist.MaxTokenBytesLimit:
		return fmt.Errorf("walletflow: Config.StatusMaxBytes is %d, not between 0 and %d", c.StatusMaxBytes, statuslist.MaxTokenBytesLimit)
	case c.IdentifierListMaxBytes < 0 || c.IdentifierListMaxBytes > identifierlist.MaxTokenBytesLimit:
		return fmt.Errorf("walletflow: Config.IdentifierListMaxBytes is %d, not between 0 and %d", c.IdentifierListMaxBytes, identifierlist.MaxTokenBytesLimit)
	}
	return nil
}

// validateStatusAge refuses a negative StatusAge bound, which every
// status check would refuse.
func (c Config) validateStatusAge() error {
	if c.StatusAge.Duration() < 0 {
		return fmt.Errorf("walletflow: Config.StatusAge is %s: it must be positive", c.StatusAge)
	}
	return nil
}

// checkStatusAgeChosen refuses, in production, a wallet receiving
// credentials that leaves a status list's age undecided: any
// credential received may name a list, which CheckStatus would
// otherwise accept until its exp, however long before a revocation it
// was signed, unless AnyAge() says so.
func (c Config) checkStatusAgeChosen() error {
	if c.receivesCredentials() && c.StatusAge.IsZero() {
		return errors.New("walletflow: Config.StatusAge is required outside Development when the wallet receives credentials: " +
			"MaxAge, how long ago a status or identifier list may have been signed, so a list from before a revocation isn't accepted until its exp " +
			"(24 hours where issuers sign their lists daily); or AnyAge() to accept a list of any age")
	}
	return nil
}

// checkRevocationChosen reports each trust role that's in use, in
// production, without a revocation Checker, so a role's certificates go
// unchecked only where the configuration says so with
// certrevocation.NoCheck{}, as verifier's and issuer's production
// configurations must: each role whose roots are set needs its own
// Checker. Receiving credentials needs StatusRevocation as well as
// IssuerRevocation, since any credential received may name a status
// list, signed under the same roots, that CheckStatus fetches.
func (c Config) checkRevocationChosen() []error {
	var errs []error
	const issuerRoots = "IssuerRoots, IssuerRootsByVCT, MdocIssuerRoots or MdocIssuerRootsByDocType"
	receives := c.receivesCredentials()
	for _, r := range []struct {
		inUse   bool
		field   string
		roots   string
		checker certrevocation.Checker
	}{
		{receives, "IssuerRevocation", issuerRoots, c.IssuerRevocation},
		{receives, "StatusRevocation", issuerRoots, c.StatusRevocation},
		{c.IssuerMetadataRoots != nil, "IssuerMetadataRevocation", "IssuerMetadataRoots", c.IssuerMetadataRevocation},
		{c.RegistrarRoots != nil, "RegistrarRevocation", "RegistrarRoots", c.RegistrarRevocation},
		{c.MdocReaderRoots != nil, "MdocReaderRevocation", "MdocReaderRoots", c.MdocReaderRevocation},
	} {
		if r.inUse && r.checker == nil {
			errs = append(errs, fmt.Errorf("walletflow: Config.%s is required outside Development when Config.%s is set: %s", r.field, r.roots, certchain.RevocationChoices))
		}
	}
	return errs
}

// checkRoleSeparation refuses, in production, two roles whose
// certificate pools may share an anchor unless both narrow their
// certificates by a leaf policy (an extended key usage, say): otherwise
// a Verifier's certificate under the shared anchor could sign
// credentials the wallet accepts or an issuer's metadata, an issuer's
// pass for a trusted Verifier or mdoc reader, or a Verifier register
// itself. certchain.PoolsMayShareAnchor says what it can see of a pool.
//
// Custom leaf policies are declared per role. The library recognizes its
// own role-specific policies and its permissive defaults.
//
// When MdocIssuerRoots is nil and there is a separate
// MdocIssuerLeafPolicy set, mdocs are received under IssuerRoots with
// MdocIssuerLeafPolicy, so that pair is checked against the other
// roles as well as IssuerRoots with IssuerLeafPolicy.
func checkRoleSeparation(c Config, verifier *wallet.X5CVerifierRoots) error {
	roles := []trustRole{
		{"IssuerRoots", c.IssuerRoots, certchain.SeparatesRoles(c.IssuerLeafPolicy, c.RoleSeparation.Issuer), roleIssuer},
		{"MdocIssuerRoots", c.MdocIssuerRoots, certchain.SeparatesRoles(c.MdocIssuerLeafPolicy, c.RoleSeparation.MdocIssuer), roleIssuer},
		{"IssuerMetadataRoots", c.IssuerMetadataRoots, certchain.SeparatesRoles(c.IssuerMetadataLeafPolicy, c.RoleSeparation.IssuerMetadata), ""},
		{"RegistrarRoots", c.RegistrarRoots, certchain.SeparatesRoles(c.RegistrarLeafPolicy, c.RoleSeparation.Registrar), ""},
		{"MdocReaderRoots", c.MdocReaderRoots, certchain.SeparatesRoles(c.MdocReaderLeafPolicy, c.RoleSeparation.MdocReader), ""},
	}
	if c.MdocIssuerRoots == nil && c.MdocIssuerLeafPolicy != nil {
		// Then mdocs are received under IssuerRoots, checked with
		// MdocIssuerLeafPolicy (issuerTrust): that pair must be told
		// apart from the other roles too, beside IssuerRoots' own.
		roles = append(roles, trustRole{"IssuerRoots for mdocs (MdocIssuerLeafPolicy)", c.IssuerRoots, certchain.SeparatesRoles(c.MdocIssuerLeafPolicy, c.RoleSeparation.MdocIssuer), roleIssuer})
	}
	for _, vct := range slices.Sorted(maps.Keys(c.IssuerRootsByVCT)) {
		roles = append(roles, trustRole{fmt.Sprintf("IssuerRootsByVCT[%q]", vct), c.IssuerRootsByVCT[vct], certchain.SeparatesRoles(c.IssuerLeafPolicy, c.RoleSeparation.Issuer), roleIssuer})
	}
	for _, docType := range slices.Sorted(maps.Keys(c.MdocIssuerRootsByDocType)) {
		roles = append(roles, trustRole{fmt.Sprintf("MdocIssuerRootsByDocType[%q]", docType), c.MdocIssuerRootsByDocType[docType], certchain.SeparatesRoles(c.MdocIssuerLeafPolicy, c.RoleSeparation.MdocIssuer), roleIssuer})
	}
	if verifier != nil {
		roles = append(roles, trustRole{"VerifierTrust", verifier.Roots, certchain.SeparatesRoles(verifier.LeafPolicy, c.RoleSeparation.Verifier), ""})
	}
	for i, a := range roles {
		for _, b := range roles[i+1:] {
			if a.family != "" && a.family == b.family {
				continue
			}
			if err := separated(a, b); err != nil {
				return err
			}
		}
	}
	return nil
}

// roleIssuer is the family of the credential issuers' pools.
const roleIssuer = "issuer"

// trustRole is one of the certificate pools checkRoleSeparation
// compares, whether a leaf policy tells its certificates apart, and
// the family of roles, if any, whose pools may share anchors.
type trustRole struct {
	name      string
	pool      *x509.CertPool
	hasPolicy bool
	family    string
}

// x5cVerifierRoots is t as a wallet.X5CVerifierRoots, by value or by
// pointer; false for any other VerifierTrust, or a nil pointer.
func x5cVerifierRoots(t wallet.VerifierTrust) (wallet.X5CVerifierRoots, bool) {
	switch v := t.(type) {
	case wallet.X5CVerifierRoots:
		return v, true
	case *wallet.X5CVerifierRoots:
		if v != nil {
			return *v, true
		}
	}
	return wallet.X5CVerifierRoots{}, false
}

// separated refuses a's and b's pools when they may share an anchor,
// unless both have a leaf policy.
func separated(a, b trustRole) error {
	if !certchain.PoolsMayShareAnchor(a.pool, b.pool) {
		return nil
	}
	for _, r := range []trustRole{a, b} {
		if !r.hasPolicy {
			return fmt.Errorf("walletflow: %s and %s may share a trust anchor: configure a role-specific leaf policy for %s and declare custom policies in RoleSeparation, or use pools with no certificate subject in common", a.name, b.name, r.name)
		}
	}
	return nil
}

func (c Config) assurance() wallet.AssuranceLevel {
	if c.Development {
		return wallet.AssuranceDevelopment
	}
	return wallet.AssuranceProduction
}

func (c Config) clientAssurance() client.AssuranceLevel {
	if c.Development {
		return client.AssuranceDevelopment
	}
	return client.AssuranceProduction
}

// Credentials returns every credential the wallet holds.
func (w *Wallet) Credentials(ctx context.Context) ([]StoredCredential, error) {
	creds, err := w.deps.Credentials.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("walletflow: list credentials: %w", err)
	}
	return creds, nil
}

// DeleteCredential deletes the credential id names, and every copy's
// holder key. Once no other credential uses its refresh grant, the
// refresh token is revoked at the Authorization Server (RFC 7009), best
// effort and only when it has a revocation endpoint, so the issuer's
// standing grant ends with it; then the grant and its instance key are
// deleted.
func (w *Wallet) DeleteCredential(ctx context.Context, id string) error {
	c, err := w.deleteCredential(ctx, id)
	if err != nil {
		return err
	}
	if err := w.releaseUnusedGrant(ctx, c.GrantID, c.ConfigurationID); err != nil {
		return fmt.Errorf("walletflow: delete credential's refresh grant: %w", err)
	}
	return nil
}

// deleteCredential deletes the credential id names and its copies'
// keys, and returns it. A copy a refresh in another Wallet sharing the
// store gave it between the two leaves its key behind, for a key sweep
// (KeysInUse).
func (w *Wallet) deleteCredential(ctx context.Context, id string) (StoredCredential, error) {
	c, err := w.deps.Credentials.Get(ctx, id)
	if err != nil {
		return StoredCredential{}, fmt.Errorf("walletflow: delete credential: %w", err)
	}
	if err := w.deps.Credentials.Delete(ctx, id); err != nil {
		return StoredCredential{}, fmt.Errorf("walletflow: delete credential: %w", err)
	}
	for _, cp := range c.AllCopies() {
		if err := w.deps.Keys.DeleteKey(ctx, cp.HolderKeyID); err != nil {
			return StoredCredential{}, fmt.Errorf("walletflow: delete credential's holder key: %w", err)
		}
	}
	return c, nil
}

// receivesCredentials reports whether c trusts any credential issuer.
func (c Config) receivesCredentials() bool {
	return c.IssuerRoots != nil || len(c.IssuerRootsByVCT) > 0 || c.MdocIssuerRoots != nil || len(c.MdocIssuerRootsByDocType) > 0
}

// issuerTrust is the trust anchors and leaf policy a received
// credential of format, and for an SD-JWT VC vct or for an mdoc
// docType, is checked against: for an SD-JWT VC, IssuerRootsByVCT's for
// a type it names, else IssuerRoots, with IssuerLeafPolicy; for an mdoc,
// MdocIssuerRootsByDocType's for a type it names, else MdocIssuerRoots,
// else IssuerRoots, with MdocIssuerLeafPolicy, else IssuerLeafPolicy
// under IssuerRoots alone. A nil pool is refused by
// wallet.VerifyIssuedCredential. With no policy set, the policy is the
// format's default (wallet.IssuerLeafPolicyFor): never nil, so receipt
// and every later re-check of a held credential's chain (checkIssuers)
// apply the same one. An SD-JWT VC's aka_vcts add anchors of their own
// (akaRoots).
func (c Config) issuerTrust(format, vct, docType string) (*x509.CertPool, func(*x509.Certificate, [][]*x509.Certificate) error) {
	if format != mdoc.CredentialFormat {
		roots := c.IssuerRoots
		if byType, ok := c.IssuerRootsByVCT[vct]; ok {
			roots = byType
		}
		return roots, wallet.IssuerLeafPolicyFor(format, c.IssuerLeafPolicy)
	}
	roots, policy := c.IssuerRoots, c.IssuerLeafPolicy
	if byType, ok := c.MdocIssuerRootsByDocType[docType]; ok {
		roots, policy = byType, nil
	} else if c.MdocIssuerRoots != nil {
		roots, policy = c.MdocIssuerRoots, nil
	}
	if c.MdocIssuerLeafPolicy != nil {
		policy = c.MdocIssuerLeafPolicy
	}
	return roots, wallet.IssuerLeafPolicyFor(format, policy)
}

// akaRoots are the trust anchors, beside its vct's (issuerTrust), an
// SD-JWT VC of type vct whose aka_vcts are aka must chain to: with
// IssuerRootsByVCT set, each pool its aka_vcts' types have, once each,
// IssuerRootsByVCT's for a type it names, else IssuerRoots. A type with
// no anchors, named with a nil pool or under no IssuerRoots, is an
// error. Without IssuerRootsByVCT, every type has IssuerRoots: none.
func (c Config) akaRoots(vct string, aka []string) ([]*x509.CertPool, error) {
	if len(c.IssuerRootsByVCT) == 0 {
		return nil, nil
	}
	own, _ := c.issuerTrust(sdjwtvc.CredentialFormat, vct, "")
	var pools []*x509.CertPool
	for _, t := range aka {
		roots, _ := c.issuerTrust(sdjwtvc.CredentialFormat, t, "")
		switch {
		case roots == nil:
			return nil, fmt.Errorf("aka_vcts: no trust anchors for credential type %q", t)
		case roots != own && !slices.Contains(pools, roots):
			pools = append(pools, roots)
		}
	}
	return pools, nil
}

// checkIssuance reports what StartIssuance needs that w lacks, whatever
// the offer: what the grant an offer has needs is checked once it's
// known (checkAuthorizationCode, chooseClientAuth).
func (w *Wallet) checkIssuance() error {
	switch {
	case !w.cfg.receivesCredentials():
		return fmt.Errorf("walletflow: Config.IssuerRoots is required to receive credentials: %w", ErrNotConfigured)
	case w.cfg.IssuanceProfile == ProfileHAIP && (w.deps.Provider == nil || w.cfg.ClientID == ""):
		return fmt.Errorf("walletflow: Dependencies.Provider and Config.ClientID are required to receive credentials under ProfileHAIP: %w", ErrNotConfigured)
	}
	if w.cfg.Development {
		return nil
	}
	return w.checkProductionReceiving(false)
}

// checkProductionReceiving is what receiving credentials needs in
// production, including persistent storage and fapigo/client's production
// assurance. New checks redirect storage up front. During issuance
// checkAuthorizationCode checks it once the grant is known.
func (w *Wallet) checkProductionReceiving(redirect bool) error {
	var errs []error
	// Name everything missing first, and what provides it last, so a
	// mobile error, cut at 300 runes, still names each store and Keys.
	var missing []string
	if !declaresDurability(w.deps.Credentials) {
		missing = append(missing, "Durable Dependencies.Credentials")
	}
	if !declaresDurability(w.deps.Deferred) {
		missing = append(missing, "Durable Dependencies.Deferred")
	}
	if w.cfg.RequestRefresh && !w.deps.Grants.Durable() {
		missing = append(missing, "Durable Dependencies.Grants")
	}
	if redirect && !w.deps.Authorizations.Durable() {
		missing = append(missing, "Durable Dependencies.Authorizations")
	}
	if len(missing) > 0 {
		errs = append(errs, fmt.Errorf("walletflow: production issuance needs %s", strings.Join(missing, ", ")))
	}
	keysDurable := durableKeys(w.deps.Keys)
	if !keysDurable {
		errs = append(errs, errors.New("walletflow: production issuance needs Dependencies.Keys to declare durable custody"))
	}
	if w.deps.Random != rand.Reader {
		errs = append(errs, errors.New("walletflow: receiving credentials in production needs Dependencies.Random to be nil or crypto/rand.Reader"))
	}
	if !w.systemClock {
		errs = append(errs, errors.New("walletflow: receiving credentials in production needs Dependencies.Clock to be nil, the system clock"))
	}
	if len(missing) > 0 || !keysDurable {
		errs = append(errs, errors.New("walletflow: records and keys must survive a restart: a store declares it with walletflow.DurableStore, a KeyStore with keys.KeyCustodyAssurance, as go.idfoundry.dev/oid4vcgo/sqlstore's do once upgraded along with this module"))
	}
	return errors.Join(errs...)
}

// checkAuthorizationCode reports what the authorization code grant needs
// that w lacks, beyond checkIssuance: a redirect URI, and in production
// a Durable Authorizations store, so an authorization survives the app
// being suspended.
func (w *Wallet) checkAuthorizationCode() error {
	switch {
	case w.cfg.RedirectURI == "":
		return fmt.Errorf("walletflow: Config.RedirectURI is required to receive credentials with the authorization code grant: %w", ErrNotConfigured)
	case !w.cfg.Development && !w.deps.Authorizations.Durable():
		return errDurableAuthorizations
	}
	return nil
}

func declaresDurability(store any) bool {
	d, ok := store.(DurableStore)
	return ok && d.Durable()
}

// durableKeys reports whether ks declares it keeps its keys durably.
func durableKeys(ks KeyStore) bool {
	c, ok := ks.(keys.KeyCustodyAssurance)
	return ok && c.KeyCustody().Durable
}

// defaultHTTPClient is the client New uses when Dependencies.HTTP is
// nil. Outside Development it dials only public addresses, and the
// private ones of privateHosts, resolved once and checked at dial time,
// and follows no redirect: an offer's or a Verifier's endpoints can't
// point the wallet's requests into its own network. In Development,
// services on the machine or the local network are the point. Either
// checks pins, when there are any.
func defaultHTTPClient(development bool, pins TLSPins, privateHosts []string) (*http.Client, error) {
	var verify func(tls.ConnectionState) error
	if len(pins) > 0 {
		verify = pins.VerifyConnection
	}
	if development {
		if verify == nil {
			return &http.Client{Timeout: httpTimeout}, nil
		}
		transport := defaulttransport.Clone()
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, VerifyConnection: verify}
		return &http.Client{Transport: transport, Timeout: httpTimeout}, nil
	}
	client, err := fapihttp.NewHTTPClient(fapihttp.TransportConfig{
		DialTimeout: httpTimeout, TLSHandshakeTimeout: httpTimeout, VerifyConnection: verify,
		AllowedPrivateHosts: privateHosts,
	})
	if err != nil {
		return nil, fmt.Errorf("walletflow: http client: %w", err)
	}
	client.Timeout = httpTimeout
	return client, nil
}

// holdKey records that an open issuance holds key id.
func (w *Wallet) holdKey(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.liveKeys[id]++
}

// unholdKey records that an issuance no longer holds key id.
func (w *Wallet) unholdKey(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.liveKeys[id] <= 1 {
		delete(w.liveKeys, id)
	} else {
		w.liveKeys[id]--
	}
}

// keyHeld reports whether an open issuance holds key id.
func (w *Wallet) keyHeld(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.liveKeys[id] > 0
}
