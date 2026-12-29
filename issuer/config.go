package issuer

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
)

// Endpoints are this Credential Issuer's own endpoint URLs — what
// Metadata advertises. Credential is required: §12.2.4 requires
// credential_endpoint in every Credential Issuer's metadata. Mount
// CredentialHandler at it.
type Endpoints struct {
	// Credential is this issuer's Credential Endpoint (§8). Required.
	Credential fapi.URL

	// Nonce is this issuer's Nonce Endpoint (§7). Zero means this
	// issuer has no Nonce Endpoint at all — Metadata then omits
	// nonce_endpoint, and RequestNonce always fails.
	Nonce fapi.URL

	// DeferredCredential is this issuer's Deferred Credential Endpoint
	// (§9). Zero means this issuer never defers issuance — Metadata
	// then omits deferred_credential_endpoint, and
	// RequestDeferredCredential always fails.
	DeferredCredential fapi.URL

	// Notification is this issuer's Notification Endpoint (§11). Zero
	// means this issuer never accepts notifications — Metadata then
	// omits notification_endpoint, RequestCredential never sets
	// oid4vci.CredentialResponse.NotificationID, and RequestNotification
	// always fails.
	Notification fapi.URL
}

// Limits bounds durations this issuer enforces. None have an implicit
// default — New rejects a zero value, the same "no implicit defaults"
// stance FAPIgo's own server.Limits takes.
type Limits struct {
	// NonceLifetime bounds how long an issued c_nonce remains valid.
	// Required only when Endpoints.Nonce is set; at most an hour under
	// AssuranceProduction, since a c_nonce is a proof's only freshness.
	NonceLifetime time.Duration

	// CredentialOfferLifetime bounds how long a by-reference Credential
	// Offer (§4.1.3) remains fetchable. Required only when
	// CredentialOfferEndpoint is set; at most
	// MaxProductionCredentialOfferLifetime (a week) under
	// AssuranceProduction.
	CredentialOfferLifetime time.Duration

	// MaxNoTxCodeLifetime limits newly created pre-authorized offers without
	// a Transaction Code, including the lifetime of their published reference.
	// Zero uses the ordinary offer and code lifetime limits.
	MaxNoTxCodeLifetime time.Duration

	// DeferredIssuancePollInterval is the minimum time this issuer asks
	// a Wallet to wait before polling the Deferred Credential Endpoint
	// again (§8.3's "interval" member, which §9.2's Deferred Credential
	// Response reuses, in whole seconds: a fraction is rounded up). A
	// DeferredCredentialHandler also runs its Resolve at most once per
	// this interval per transaction (DeferredCredentialHandlerConfig.Resolve).
	// At least one second, and required only when
	// Endpoints.DeferredCredential is set.
	DeferredIssuancePollInterval time.Duration

	// DeferredTransactionLifetime bounds how long a transaction
	// RequestCredential defers stays answerable (§9). Required only
	// when Endpoints.DeferredCredential is set; at most
	// MaxProductionDeferredTransactionLifetime (30 days) under
	// AssuranceProduction.
	DeferredTransactionLifetime time.Duration

	// AccessTokenLifetime bounds how long an access token
	// ExchangePreAuthorizedCode issues remains valid. Required only
	// when Dependencies.PreAuthorizedCodes is set. Such a token names no
	// grant, so revoking the grant doesn't end it: with
	// Dependencies.AccessTokens set, AssuranceProduction takes at most
	// MaxProductionAccessTokenLifetime (10 minutes), with no opt-out.
	// The Wallet also polls the Deferred Credential Endpoint (§9) and
	// notifies (§11) with it. Under AnonymousPreAuthorizedCode no client
	// is authenticated for fapigo/server to bind a refresh token to, so
	// a deferred transaction has to be issued and collected before the
	// token expires.
	AccessTokenLifetime time.Duration

	// MaxTxCodeAttempts bounds how many consecutive incorrect tx_code
	// guesses ExchangePreAuthorizedCode tolerates against one
	// pre-authorized_code before permanently invalidating it (via
	// PreAuthorizedCodeStore.Invalidate) rather than leaving it
	// retryable forever — see PreAuthorizedCodeStore.Consume's own
	// wrongAttempts for why an unbounded retry window is a real
	// tx_code-guessing risk for a low-entropy PIN. Required only when
	// Dependencies.PreAuthorizedCodes is set — REQUIRED (must be
	// positive) in that case, the same "no implicit weakening" pattern
	// this package's own AuthorizedRequest.ClientIdentity uses. Under
	// AssuranceProduction it must be at most MaxProductionTxCodeAttempts:
	// MinProductionTxCodeLength only keeps a Transaction Code hard to
	// guess while the number of guesses is small too.
	MaxTxCodeAttempts int

	// MaxProofAge bounds how far a jwt proof's "iat" may be from Now,
	// in either direction, when there is no Nonce Endpoint to date the
	// proof instead (OID4VCI 1.0 Appendix F.4: the key proof's creation
	// time, "as determined by either the issuance time, or a server
	// managed timestamp via the nonce claim, is within an acceptable
	// window"). Required only when Endpoints.Nonce is not set; with one,
	// the consumed c_nonce's own lifetime (NonceLifetime) is that window.
	// Without one, nothing records that a proof was used, so a proof is
	// good for any number of Credentials within this window: under
	// AssuranceProduction it must be at most MaxProductionProofAge (5
	// minutes).
	MaxProofAge time.Duration

	// NotificationLifetime, if positive, bounds how long a
	// notification_id IssueNotificationID hands out is accepted by
	// RequestNotification (NotificationRecord.ExpiresAt), so a store
	// can drop its record afterwards. Zero means a notification_id
	// never expires, and its record, naming the client and subject,
	// is kept for ever: AssuranceProduction refuses zero when
	// Endpoints.Notification is set. A Wallet notifies once it has stored or discarded
	// the Credential (§11), so a lifetime of days is ample. It runs from
	// when the notification_id is issued, which for a deferred issuance
	// is when the transaction is resolved (IssueDeferredCredential), so
	// keep it longer than DeferredTransactionLifetime.
	NotificationLifetime time.Duration
}

// Config is this issuer's immutable configuration.
type Config struct {
	// Assurance gates how strict New's own validation is — see
	// AssuranceLevel's own doc comment. REQUIRED: New rejects the Go
	// zero value, forcing every caller to make an explicit choice
	// rather than silently getting AssuranceDevelopment's weaker
	// checks by omission.
	Assurance AssuranceLevel

	// RequireCertificateBoundExpiry requires an SD-JWT VC exp or mdoc
	// validUntil no later than the earliest expiry in its signing chain.
	// SD-JWT VCs then require an issuer certificate under either assurance
	// level. The deployment supplies the expiry, including its rounding.
	RequireCertificateBoundExpiry bool

	// Profile, if set, holds this issuer to a profile of OpenID4VCI,
	// whose requirements New checks along with its own:
	// haip.IssuerProfile{} for HAIP 1.0. Nil is plain OpenID4VCI.
	// Production assurance enforces what binds every deployment; a
	// profile adds what binds only the deployments that adopt it (HAIP's
	// Nonce Endpoint, scopes, client authentication at the Token
	// Endpoint, ES256 proofs and SD-JWT VC signing certificate, say),
	// under either assurance level. Where the two overlap, production's
	// requirement is the one with an opt-out: it requires the SD-JWT VC
	// signing certificate too, unless AllowUnanchoredSDJWTVC, which a
	// profile that requires the certificate doesn't read.
	Profile Profile

	// PreAuthorizedCodeClientAuthentication is how ExchangePreAuthorizedCode
	// authenticates the client redeeming a pre-authorized_code:
	// VerifiedPreAuthorizedCode, by its Wallet Attestation, verified with
	// the DPoP proof by the Authorization Server sharing the Token
	// Endpoint, as HAIP 1.0 §4.4.1 requires ("Issuers MUST require an
	// OAuth2 Client authentication mechanism at ... Token Endpoints"), or
	// AnonymousPreAuthorizedCode{}, no client authentication, which
	// OID4VCI §6.1 allows but HAIP doesn't. REQUIRED under
	// AssuranceProduction when Dependencies.PreAuthorizedCodes is set,
	// so a production issuer chooses explicitly; nil means anonymous
	// under AssuranceDevelopment.
	PreAuthorizedCodeClientAuthentication PreAuthorizedCodeClientAuthentication

	// RequireExactPreAuthorizedGrants restricts scopes on newly created
	// pre-authorized offers to those belonging exclusively to the offered
	// configurations. Use CredentialIdentifiers and omit shared scopes when
	// offering only some of the configurations that share a scope.
	RequireExactPreAuthorizedGrants bool

	// Issuer is this Credential Issuer's identifier (§12.2.1) — the
	// value Metadata's own credential_issuer member echoes, and an SD-JWT
	// VC's iss where Prepare sets none.
	Issuer fapi.URL

	// AllowAttestationProofType lets a Credential Configuration take the
	// attestation proof type (oid4vci.ProofTypeAttestation, Appendix
	// F.3) under AssuranceProduction, which otherwise refuses it. A key
	// attestation names no audience, and its nonce is a c_nonce anyone
	// can fetch from this issuer's Nonce Endpoint: another issuer the
	// same Wallets use can fetch one, hand it to a Wallet as its own,
	// and redeem here the key attestation the Wallet returns, in a jwt
	// proof's key_attestation header or as this proof type alike, for a
	// Credential about whoever that issuer's access token names, bound
	// to the Wallet's keys. A jwt proof names this issuer in its aud,
	// so taking only jwt proofs, with a key attestation in their
	// key_attestation header where one is required
	// (haip.RecommendedJWTKeyAttestationProofType), rules that out.
	AllowAttestationProofType bool

	// RequireKeyAttestationNonce refuses, with invalid_nonce, a key
	// attestation without a nonce in a jwt proof's key_attestation
	// header. By default one is accepted, since OpenID4VCI 1.0 leaves
	// the nonce there to the Wallet (Appendix D.1, F.1; SPECIFICATIONS.md
	// has the reading): the jwt proof already carries the c_nonce, names
	// this issuer in its aud and is signed by a key the attestation
	// attests, and a Wallet can then obtain key attestations in advance
	// (HAIP 1.0 §9.2). A nonce the attestation does have must be the
	// proof's own c_nonce either way.
	//
	// Set it where what an attestation says of a key's storage must be
	// as recent as the request, rather than up to its exp (which this
	// proof type requires) old. It refuses Wallets that obtain theirs in
	// advance, and needs Endpoints.Nonce. The attestation proof type
	// isn't affected: with a Nonce Endpoint it always requires the nonce
	// (Appendix F.3).
	RequireKeyAttestationNonce bool

	// AllowUnanchoredSDJWTVC lets this issuer sign SD-JWT VCs without a
	// certificate (Dependencies.SDJWTSigner.IssuerCertificate unset, so
	// no x5c header) under AssuranceProduction, which otherwise requires
	// one: a Verifier that trusts issuers by a certificate chain to its
	// roots (verifier.X5CIssuerKeyResolver) has nothing to verify such
	// a credential against. Set it only where every Verifier of these
	// credentials trusts this issuer's key another way — by keys from
	// its metadata (a JWKS) or a DID, say — the counterpart of
	// verifier.Config.AllowUnanchoredSDJWTVCIssuers. It lifts
	// production's own requirement alone: a profile that requires the
	// certificate, as haip.IssuerProfile{} does under either assurance
	// level (HAIP 1.0 §6.1.1), doesn't read it. Under
	// AssuranceDevelopment nothing requires the certificate, so it
	// changes nothing there.
	AllowUnanchoredSDJWTVC bool

	// UnsealedStores accepts, under AssuranceProduction, stores holding
	// holders' data that don't declare they seal it (sealing.Store):
	// PreAuthorizedCodes (the subject and what it may be issued),
	// CredentialOffers (an offer's pre-authorized_code), Notifications
	// (the client and subject of each issuance) and DeferredTransactions
	// (the Credentials issued, with their claims). Whoever can read such
	// a store, or its backups, then reads those, and can redeem the
	// offers. Even with sealing, the lookup reference for a stored offer can
	// retrieve it from the Credential Offer Endpoint. Protect backups and limit
	// read access. Set UnsealedStores only where the stores are as protected as the
	// issuer's own signing keys; otherwise give them a Sealer
	// (go.idfoundry.dev/oid4vcgo/sqlstore's Options.Sealer, from
	// sealing.AESGCMSealer).
	UnsealedStores bool

	// AuthorizationServers are the OAuth 2.0 Authorization Servers
	// (their issuer identifiers) this Credential Issuer relies on,
	// advertised as Metadata's authorization_servers (§12.2.4).
	// OPTIONAL: leave empty when this Credential Issuer is its own
	// Authorization Server (for example, paired with a fapigo/server at
	// the same identifier — see authorization_server.go), which must
	// then serve no other Credential Issuer unless it confines its
	// wallet clients to them (fapigo's AllowedResources). With more
	// than one, a Credential Offer grant may name which to use via its
	// authorization_server, which must then be one of these (§4.1.1);
	// otherwise a grant must not set it.
	AuthorizationServers []fapi.URL

	// AcceptedAccessTokenAudiences are audiences, besides Issuer, an
	// access token may name to be accepted here (AuthorizedRequest.Audience).
	// By default only a token issued for Issuer itself is: one whose
	// "aud" names it, as an Authorization Server sets it when the token
	// was requested with Issuer as its RFC 8707 resource (or when the
	// Authorization Server's own identifier is Issuer: then every token
	// it issues without a resource is accepted here, whoever's grant it
	// came from). List an
	// Authorization Server's issuer identifier here only when it issues
	// access tokens for this Credential Issuer alone and doesn't
	// restrict them to it: its tokens' audience is then the
	// Authorization Server itself. Never list it for an Authorization
	// Server that serves other Credential Issuers too: each would then
	// accept a token issued for another, and look up its own holder by
	// the other issuer's subject.
	//
	// Each must be one of AuthorizationServers: New refuses any other
	// (a co-tenant Credential Issuer's identifier, say). New can't tell
	// whether an Authorization Server serves others, though, nor
	// whether a co-tenant shares its identifier, being its own
	// Authorization Server: listing such an Authorization Server takes
	// that co-tenant's tokens too. A Credential Issuer must not share
	// its identifier with an Authorization Server serving others (see
	// "Restricting access tokens to this Credential Issuer" in
	// authorization_server.go).
	AcceptedAccessTokenAudiences []fapi.URL

	Endpoints Endpoints
	Limits    Limits

	// CredentialConfigurationsSupported describes every Credential this
	// issuer supports issuing (§12.2.4's credential_configurations_supported),
	// keyed by its Credential Configuration ID. Required — Metadata has
	// no meaningful default for this.
	CredentialConfigurationsSupported map[string]CredentialConfiguration

	// CredentialOfferEndpoint is the base URL this issuer hosts
	// by-reference Credential Offers under (§4.1.3): GetCredentialOffer's
	// caller serves each offer at this URL plus "/" plus the reference
	// CreateCredentialOffer returned. Unlike Endpoints, this is never
	// advertised in Credential Issuer Metadata — §12.2.4 defines no such
	// member, since the Wallet learns a specific offer's URL only from
	// the credential_offer_uri value itself, never from discovery. Zero
	// means this issuer never issues Credential Offers by reference;
	// CreateCredentialOffer then only supports embedding the offer by
	// value.
	CredentialOfferEndpoint fapi.URL

	// NoAttestationStatusCheck declares that this issuer deliberately
	// checks no key attestation's revocation status (its Wallet
	// Providers publish none, say). Under AssuranceProduction, New needs
	// either it or Dependencies.AttestationStatus whenever
	// Dependencies.AttestationVerifier is set.
	NoAttestationStatusCheck bool

	// RequestEncryption declares this issuer's own support for
	// encrypted Credential/Deferred Credential Requests (§10, published
	// as Metadata's own credential_request_encryption). Nil means this
	// issuer never accepts one — DecryptRequestBody then rejects any
	// request claiming to be encrypted.
	RequestEncryption *RequestEncryptionSupport

	// ResponseEncryption declares this issuer's own support for
	// encrypting Credential/Deferred Credential Responses (§10,
	// published as Metadata's own credential_response_encryption). Nil
	// means this issuer never encrypts a Response, even if a Wallet
	// asks — EncryptResponseBody then rejects the request.
	ResponseEncryption *ResponseEncryptionSupport

	// Display is this Credential Issuer's own OPTIONAL display metadata
	// (§12.2.4's top-level "display"), one entry per locale. Empty means
	// Metadata omits display entirely.
	Display []oid4vci.Display

	// BatchCredentialIssuance declares this issuer's own OPTIONAL
	// support for batch issuance (§12.2.4's "batch_credential_issuance")
	// — see oid4vci.BatchCredentialIssuance's own doc comment for what
	// setting this does and doesn't change. Nil means Metadata omits
	// batch_credential_issuance entirely.
	BatchCredentialIssuance *oid4vci.BatchCredentialIssuance
}

// Profile is a profile of OpenID4VCI an issuer is held to
// (Config.Profile). haip.IssuerProfile is HAIP 1.0's.
type Profile interface {
	// CheckIssuer reports every way cfg and deps fall short of the
	// profile, nil if none. New calls it with cfg and deps as the Issuer
	// will use them: a pointer PreAuthorizedCodeClientAuthentication
	// taken as its value, and a nil Dependencies.Clock as the system
	// clock.
	CheckIssuer(cfg Config, deps Dependencies) error
}

// AttestationSignerProfile optionally checks a verified Appendix D signer in
// immediate and deferred issuance after resolution and signature verification.
type AttestationSignerProfile interface {
	CheckAttestationSigner(VerifiedKeyAttestation) error
}

// Clock is oid4vci.Clock, the module's one clock type: a plain
// function value satisfies it (e.g. ClockFunc(time.Now)), or a
// fixed-time fake in tests. Dependencies.Clock left nil is the system
// clock.
type Clock = oid4vci.Clock

// ClockAssurance is implemented by a Clock to declare, under
// AssuranceProduction, that Now reads the system's current time: every
// c_nonce, code, token, transaction and proof window this issuer
// enforces is only as sound as that reading, and a fixed or offset
// clock meant for tests would stop them from expiring. New refuses any
// other Clock under AssuranceProduction. A nil Dependencies.Clock is the
// system clock and needs no declaration; fapigo/server.SystemClock
// declares it, as fapigo/server.ClockAssurance is the same method. A
// clock of the application's own (one adding tracing, say) declares it
// only if Now does return the current time.
type ClockAssurance interface {
	ReadsSystemTime() bool
}

// ClockFunc is oid4vci.ClockFunc: it adapts a function to Clock.
type ClockFunc = oid4vci.ClockFunc

// systemClock is the Clock a nil Dependencies.Clock means.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// ReadsSystemTime implements ClockAssurance.
func (systemClock) ReadsSystemTime() bool { return true }

// readsSystemTime reports whether clock declares ClockAssurance.
func readsSystemTime(clock Clock) bool {
	declared, ok := clock.(ClockAssurance)
	return ok && declared.ReadsSystemTime()
}

// SDJWTSigner configures how this issuer signs
// credential/sdjwtvc.CredentialFormat ("dc+sd-jwt") credentials.
type SDJWTSigner struct {
	Signer crypto.Signer

	// Alg is the JOSE algorithm Signer signs with. Set it from the
	// root oid4vci package's own ES256/EdDSA constants rather than a
	// bare string literal — jose.Alg itself lives in an unexported
	// internal package, so those are the only named, typo-checked
	// values an external caller has to reference.
	Alg oid4vci.JOSEAlg

	// KeyID optionally sets the JOSE "kid" header on issued credentials.
	KeyID string

	// IssuerCertificate, if set, becomes the issued credential's own
	// "x5c" header entry — see
	// credential/sdjwtvc.IssueOptions.IssuerCertificate's own doc
	// comment for why HAIP's SD-JWT VC trust model needs this (a CA-
	// signed leaf, not a self-signed one — confirmed live against the
	// OpenID Foundation conformance suite's own two checks on this
	// exact requirement). Required under AssuranceProduction unless
	// Config.AllowUnanchoredSDJWTVC, and by haip.IssuerProfile{} under
	// either assurance level (HAIP 1.0 §6.1.1), which also refuses a
	// self-signed one; optional under plain development, as
	// MdocSigner's own X5Chain never was for "mso_mdoc". New checks its
	// key is Signer's, and under AssuranceProduction that it isn't
	// self-signed.
	IssuerCertificate *x509.Certificate

	// IssuerIntermediates are the CA certificates between
	// IssuerCertificate and the trust anchor, in order, the anchor left
	// out: they follow it in x5c (credential/sdjwtvc.IssueOptions.
	// IssuerIntermediates), so a Verifier holding only the anchor can
	// build the path. No two certificates of the chain may share a
	// subject name or public key (as a CA key rollover's two would).
	// Requires IssuerCertificate.
	IssuerIntermediates []*x509.Certificate

	// Decoys, if set, adds decoy digests to each issued credential's
	// top-level _sd array (RFC 9901 §4.2.5: they hide how many claims
	// are selectively disclosable), as credential/sdjwtvc.IssueOptions.
	// Decoys does. Nil adds none.
	Decoys *DecoyRange

	// NestedDecoys, if set, adds decoy digests to every _sd array below
	// the top level — of an object in the claims (address, say) or in
	// a disclosed value — with a count drawn afresh for each array, as
	// credential/sdjwtvc.IssueOptions.NestedDecoys does: it hides how
	// many of each such object's claims are selectively disclosable,
	// as Decoys does for the top level's. Nil adds none, beyond any
	// credential/sdjwtvc.WithDecoys in the claims.
	NestedDecoys *DecoyRange
}

// DecoyRange is how many decoy digests SDJWTSigner.Decoys adds: a
// number from Min to Max, inclusive, drawn afresh for each credential
// from Dependencies.Random (for SDJWTSigner.NestedDecoys, for each
// nested _sd array; for MdocSigner.Decoys, for each namespace). A fixed count would let a Verifier
// subtract it from the _sd array's length and learn the real number of
// selectively disclosable claims after all. 0 <= Min <= Max, and Max
// is at least 1 and at most credential/sdjwtvc.MaxDecoys
// (credential/mdoc.MaxDecoys for MdocSigner.Decoys).
type DecoyRange struct {
	Min, Max int
}

// validate checks d, the field named field, against most, the most
// decoys its format allows.
func (d *DecoyRange) validate(field string, most int) error {
	if d == nil {
		return nil
	}
	if d.Min < 0 || d.Max < 1 || d.Min > d.Max || d.Max > most {
		return fmt.Errorf("%s must have 0 <= min <= max, 1 <= max <= %d; got min %d, max %d", field, most, d.Min, d.Max)
	}
	return nil
}

// count draws how many decoys one credential gets.
func (d *DecoyRange) count(random io.Reader) (int, error) {
	if d == nil {
		return 0, nil
	}
	n, err := rand.Int(random, big.NewInt(int64(d.Max-d.Min+1)))
	if err != nil {
		return 0, fmt.Errorf("draw decoy count: %w", err)
	}
	return d.Min + int(n.Int64()), nil
}

// validate checks s for an issuer at assurance; allowUnanchored
// (Config.AllowUnanchoredSDJWTVC) lets production take it without a
// certificate.
func (s *SDJWTSigner) validate(assurance AssuranceLevel, allowUnanchored bool) error {
	if s == nil {
		return fmt.Errorf("sdjwt_signer is required when a credential_configurations_supported entry uses format %q", sdjwtvc.CredentialFormat)
	}
	if s.Signer == nil {
		return fmt.Errorf("sdjwt_signer.signer is required")
	}
	if s.Alg == "" {
		return fmt.Errorf("sdjwt_signer.alg is required")
	}
	if !jose.IsSupported(s.Alg) {
		return fmt.Errorf("sdjwt_signer.alg %q is not supported", s.Alg)
	}
	keyAlg, err := jose.AlgForKey(s.Signer.Public())
	if err != nil {
		return fmt.Errorf("sdjwt_signer.signer: %w", err)
	}
	explicitEd25519 := keyAlg == jose.EdDSA && s.Alg == jose.Ed25519
	if keyAlg != s.Alg && !explicitEd25519 {
		return fmt.Errorf("sdjwt_signer.alg %q doesn't match the signer's key, which signs with %q", s.Alg, keyAlg)
	}
	if err := s.Decoys.validate("sdjwt_signer.decoys", sdjwtvc.MaxDecoys); err != nil {
		return err
	}
	if err := s.NestedDecoys.validate("sdjwt_signer.nested_decoys", sdjwtvc.MaxDecoys); err != nil {
		return err
	}
	if s.IssuerCertificate == nil {
		if len(s.IssuerIntermediates) > 0 {
			return fmt.Errorf("sdjwt_signer.issuer_intermediates needs issuer_certificate")
		}
		if assurance == AssuranceProduction && !allowUnanchored {
			// Without x5c, a Verifier that trusts issuers by certificate
			// chain can't verify the credential; one that trusts the key
			// by JWKS or DID can, and Config.AllowUnanchoredSDJWTVC says
			// every Verifier does. HAIP's own requirement of the
			// certificate (§6.1.1) is haip.IssuerProfile's to make, at
			// either assurance level.
			return fmt.Errorf("sdjwt_signer.issuer_certificate is required under AssuranceProduction: a Verifier that trusts issuers by certificate chain reads it from x5c; set config.allow_unanchored_sdjwt_vc where every Verifier trusts this issuer's key by JWKS or DID instead")
		}
		return nil
	}
	if err := checkSignerCertificate("sdjwt_signer", s.Signer, s.IssuerCertificate, s.IssuerIntermediates, assurance); err != nil {
		return err
	}
	return nil
}

// checkSignerCertificate checks a signer's certificate before any
// credential is issued with it: its key is signer's, the chain after it
// is in order without the trust anchor and repeats no subject name or
// key (certchain.CheckPresentedChain), and, under AssuranceProduction,
// it isn't self-signed (a Verifier builds a path from it to a CA it
// trusts; HAIP 1.0 §6.1.1 and ISO/IEC 18013-5 §9.3.1 have it CA-issued).
// A mismatch would otherwise surface as a failed Credential Request.
func checkSignerCertificate(field string, signer crypto.Signer, leaf *x509.Certificate, intermediates []*x509.Certificate, assurance AssuranceLevel) error {
	comparableKey, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return fmt.Errorf("%s.signer's public key type %T can't be compared with the certificate's", field, signer.Public())
	}
	if !comparableKey.Equal(leaf.PublicKey) {
		return fmt.Errorf("%s: the certificate's public key isn't the signer's", field)
	}
	if len(intermediates) > 0 {
		if err := certchain.CheckPresentedChain(leaf, intermediates); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	}
	if assurance == AssuranceProduction && certchain.IsSelfSigned(leaf) {
		return fmt.Errorf("%s: the certificate is self-signed, which AssuranceProduction refuses: verifiers need it issued by a CA they trust", field)
	}
	return nil
}

// MdocSigner configures how this issuer signs
// credential/mdoc.CredentialFormat ("mso_mdoc") credentials.
type MdocSigner struct {
	Signer crypto.Signer
	Alg    oid4vci.COSEAlg

	// X5Chain is the issuer's certificate (DER), followed by any
	// intermediates, leaf first — see credential/mdoc.IssueOptions.X5Chain.
	X5Chain [][]byte

	// KeyID optionally sets the COSE "kid" header on issued credentials.
	KeyID []byte

	// Decoys, if set, adds decoy digests to each namespace's
	// valueDigests in each issued credential's MSO, a count drawn
	// afresh for each namespace, on top of any the claims' own
	// credential/mdoc.Claims.Decoys asks for: the MSO goes to every
	// reader in full, and they hide how many data elements each
	// namespace really holds. Max is at most credential/mdoc.MaxDecoys,
	// which also bounds the two counts together. Nil adds none.
	Decoys *DecoyRange
}

func (s *MdocSigner) validate(assurance AssuranceLevel) error {
	if s == nil {
		return fmt.Errorf("mdoc_signer is required when a credential_configurations_supported entry uses format %q", mdoc.CredentialFormat)
	}
	if s.Signer == nil {
		return fmt.Errorf("mdoc_signer.signer is required")
	}
	if s.Alg == 0 {
		return fmt.Errorf("mdoc_signer.alg is required")
	}
	if !cose.IsSupportedSigningAlg(s.Alg) {
		return fmt.Errorf("mdoc_signer.alg %d is not supported", s.Alg)
	}
	// Each algorithm signs with one curve: ES384 needs a P-384 key.
	if keyAlg, err := cose.AlgForKey(s.Signer.Public()); err != nil {
		return fmt.Errorf("mdoc_signer.signer: %w", err)
	} else if !cose.MatchesAlgorithm(s.Alg, keyAlg) {
		return fmt.Errorf("mdoc_signer.alg %d doesn't match the signer's key, which signs with %d", s.Alg, keyAlg)
	}
	if err := s.Decoys.validate("mdoc_signer.decoys", mdoc.MaxDecoys); err != nil {
		return err
	}
	chain, err := s.certificateChain()
	if err != nil {
		return err
	}
	return checkSignerCertificate("mdoc_signer", s.Signer, chain[0], chain[1:], assurance)
}

func (s *MdocSigner) certificateChain() ([]*x509.Certificate, error) {
	if len(s.X5Chain) == 0 {
		return nil, fmt.Errorf("mdoc_signer.x5chain must include at least one certificate")
	}
	chain := make([]*x509.Certificate, len(s.X5Chain))
	for i, der := range s.X5Chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("mdoc_signer.x5chain[%d]: %w", i, err)
		}
		chain[i] = c
	}
	return chain, nil
}

// AttestationVerifier resolves the trusted public key (and its JOSE
// algorithm) to verify a parsed Key Attestation JWT's signature with —
// entirely this issuer's own trust policy for which attestation
// providers it accepts, the same "resolving trust is the caller's job"
// split attestation.Verify itself draws. For an Ed25519 key, either of
// its identifiers may be returned, EdDSA or Ed25519: the attestation
// verifies under whichever of the two its own header spells, as both
// name one algorithm.
//
// An error refuses the attestation as untrusted (invalid_proof, and a
// deferred transaction's re-check denies the transaction), unless it
// says trust couldn't be decided now: it wraps
// certrevocation.ErrNoCurrentCRL, ErrProofKeyTrustUndecided (for a
// verifier of your own whose trust source is unreachable), or
// context.Canceled or context.DeadlineExceeded, and not
// certrevocation.ErrRevoked. That
// is answered with a server error (500) instead, and leaves a deferred
// transaction pending (ErrDeferredAttestationStatusUnknown).
// X5CAttestationVerifier reports any error from its Revocation other
// than certrevocation.ErrRevoked that way.
type AttestationVerifier interface {
	ResolveAttestationKey(ctx context.Context, a attestation.KeyAttestation) (crypto.PublicKey, oid4vci.JOSEAlg, error)
}

// ProofBindingKeyResolver resolves a jwt-type key proof's own "kid" or
// "x5c" JOSE header (Appendix F.1) to the public key it identifies,
// and the JOSE algorithm that key is trusted to sign with — entirely
// this issuer's own trust policy for what either one means (a DID URL
// into a DID Document for kid; an x5c chain's own trust anchor for
// x5c; a private key registry; ...), the same "resolving trust is the
// caller's job" split AttestationVerifier already draws for a Key
// Attestation's own kid/x5c/trust_chain. header is the proof JWT's raw
// decoded JOSE header (jose.DecodeUnverified's own return shape) —
// exactly one of its "kid"/"x5c" entries is present, whichever this
// proof actually conveys.
//
// The algorithm is returned by this resolver, not read back out of
// header's own "alg" member by the caller, matching every sibling
// resolver in this repo (AttestationVerifier, verifier's own
// SDJWTVCIssuerKeyResolver/MdocIssuerKeyResolver): an algorithm must
// travel with the key it was actually vetted for, never be picked
// from the same untrusted header a resolver only just finished
// inspecting. Before this returned an algorithm, callers had no
// choice but to trust header's own "alg" outright (bounded only by the
// configured ProofSigningAlgValuesSupported allow-list) — harmless
// today only because internal/jose's own type-safe per-algorithm
// dispatch happens to reject any key whose type doesn't match the
// claimed algorithm, not because the resolver contract made it safe.
// For an Ed25519 key, either of its identifiers may be returned, EdDSA
// or Ed25519: the proof verifies under whichever of the two its own
// header spells, as both name one algorithm.
//
// An error refuses the key as untrusted (invalid_proof, and a deferred
// transaction's re-check denies the transaction, ErrDeferredProofKey),
// unless it says trust couldn't be decided now: it wraps
// ErrProofKeyTrustUndecided (a DID Document's host answering 503, say),
// certrevocation.ErrNoCurrentCRL, or context.Canceled or
// context.DeadlineExceeded, and not certrevocation.ErrRevoked. That is
// answered with a server error (500) instead, and leaves a deferred
// transaction pending (ErrDeferredProofKeyTrustUnknown).
type ProofBindingKeyResolver interface {
	ResolveProofBindingKey(ctx context.Context, header map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error)
}

// ErrProofKeyTrustUndecided is wrapped by a ProofBindingKeyResolver's
// or an AttestationVerifier's error to say a key's trust couldn't be
// decided now, rather than that it isn't trusted: see
// ProofBindingKeyResolver and AttestationVerifier.
var ErrProofKeyTrustUndecided = errors.New("issuer: the proof key's trust can't be decided now")

// ConfigurationCheck is implemented by a dependency that checks its own
// configuration, as X5CAttestationVerifier, X5CProofBindingKeyResolver
// and StatusListAttestationStatus do. New calls CheckConfiguration, with
// the issuer's assurance level, on Dependencies.AttestationVerifier,
// Dependencies.ProofBindingKeys and Dependencies.AttestationStatus when
// they implement it, and refuses
// what it reports. A type of your own that embeds one of them (to count
// its calls, say) has its method promoted, so it keeps its checks; one
// that holds it in a named field implements CheckConfiguration by
// calling the field's.
type ConfigurationCheck interface {
	CheckConfiguration(assurance AssuranceLevel) error
}

// checkConfiguration runs dep's ConfigurationCheck, if it has one.
func checkConfiguration(dep any, assurance AssuranceLevel) error {
	checked, ok := dep.(ConfigurationCheck)
	if !ok {
		return nil
	}
	if isNilPointer(dep) {
		return fmt.Errorf("is a nil %T", dep)
	}
	return checked.CheckConfiguration(assurance)
}

// isNilPointer reports whether dep is a nil pointer, whose value
// methods can't be called.
func isNilPointer(dep any) bool {
	v := reflect.ValueOf(dep)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// CredentialDPoPNonceIssuer issues a DPoP nonce the Credential Endpoint
// will accept. fapigo/resource's *Verifier implements it
// (IssueDPoPNonce, FAPIgo v0.60.0 or later), returning "" when it
// doesn't use DPoP nonces.
type CredentialDPoPNonceIssuer interface {
	IssueDPoPNonce(ctx context.Context) (string, error)
}

// Dependencies are this issuer's external collaborators.
//
// Credential Issuers may share a backend for Nonces, PreAuthorizedCodes,
// DeferredTransactions and Notifications: every record an Issuer saves
// there carries its Config.Issuer as its Owner, and each honours only
// its own, so none redeems another's pre-authorized code or c_nonce, or
// answers another's transaction_id or notification_id. A store must
// persist Owner for that to hold. CredentialOffers aren't scoped that
// way: an offer's reference is an unguessable lookup key whose offer
// names its Credential Issuer.
type Dependencies struct {
	// Nonces persists issued c_nonce values. Required when
	// Config.Endpoints.Nonce is set.
	Nonces NonceStore

	// NonceKeys, if set, makes the Nonce Endpoint's c_nonces stateless:
	// each carries its expiry and randomness, with an HMAC-SHA256 tag
	// under NonceKeys[0] binding them to Config.Issuer, so issuing one
	// writes nothing. The Nonce Endpoint is unauthenticated (§7.1), and
	// otherwise every request to it writes a record to Nonces. A
	// Credential Request's nonce is checked against every key, then
	// recorded as spent with Nonces, which must be a NonceSpender, so
	// each is still used once; that write is made only for a request its
	// access token authorized. Nonces the store holds, issued before
	// NonceKeys was set, are still consumed. Set it whenever a store
	// seals its records (sqlstore's Sealer): without it, every request
	// to the Nonce Endpoint also spends one of the sealing key's seals.
	//
	// Each key is a secret of at least MinNonceKeyBytes random bytes, the
	// same in every process serving this Credential Issuer; at most
	// MaxNonceKeys. MinNonceKeyBytes says how to make one, and which keys
	// AssuranceProduction refuses as not random. Setting or removing
	// NonceKeys across replicas one at a time is safe: a replica without
	// NonceKeys refuses another's stateless nonce with invalid_nonce, and
	// the Wallet fetches a new one. To rotate a key under a rolling
	// deploy, in two steps, so no replica meets a nonce tagged with a key
	// it doesn't hold: first deploy the new key after the old one
	// ([old, new]) everywhere, then put it first ([new, old]), and drop
	// the old key once NonceLifetime has passed since the last replica
	// took the second step. When NonceKeys also supplies OfferStorageKeys,
	// retain old keys through the last pre-authorized code's expiry as well.
	//
	// A spent c_nonce's record outlives the nonce by 5 minutes, and a
	// store may forget it then. That margin is how far the clock that
	// expires records may run ahead of any replica's Clock: the now each
	// sqlstore.DB.Sweep is given, on every host that runs it, or a
	// store's own expiry. One further ahead deletes the record while a
	// replica still takes the nonce as unexpired, and that replica
	// accepts it again. Keep the hosts' clocks synchronized (NTP), and
	// alert on their offset.
	NonceKeys [][]byte

	// NonceMACs uses non-exportable HMAC-SHA256 keys for stateless nonces. The
	// first handle issues and every handle verifies during rotation. Supply
	// either NonceKeys or NonceMACs, and explicit OfferStorageKeys for protected
	// pre-authorized offers when using non-exportable keys.
	NonceMACs []NonceMAC

	// CredentialDPoPNonces, if set, issues the DPoP nonce RequestNonce
	// returns alongside the c_nonce, for the Nonce Response's DPoP-Nonce
	// header (§7.2: "The Credential Issuer MAY provide a DPoP nonce"),
	// which the Wallet then uses at the Credential Endpoint. Pass the
	// Credential Endpoint's own fapigo/resource.Verifier: the nonce has
	// to come from the store that Verifier checks, or the Credential
	// Request carrying it is challenged anyway. Nil sends no DPoP nonce.
	CredentialDPoPNonces CredentialDPoPNonceIssuer

	// Clock supplies the current time. nil is the system clock, the
	// only one AssuranceProduction takes besides a Clock declaring
	// ClockAssurance: a fixed or offset test clock left in production
	// would stop every lifetime this issuer enforces from running.
	Clock Clock

	// Random is the source of cryptographically secure randomness for
	// generating c_nonce values, offer references and Transaction Codes.
	// Nil selects crypto/rand.Reader. Production requires this source.
	Random io.Reader

	// SDJWTSigner signs issued dc+sd-jwt credentials. Required when any
	// Config.CredentialConfigurationsSupported entry uses
	// credential/sdjwtvc.CredentialFormat.
	SDJWTSigner *SDJWTSigner

	// MdocSigner signs issued mso_mdoc credentials. Required when any
	// Config.CredentialConfigurationsSupported entry uses
	// credential/mdoc.CredentialFormat.
	MdocSigner *MdocSigner

	// AttestationVerifier resolves the trust key for a Key Attestation
	// JWT's signature. Required when any
	// Config.CredentialConfigurationsSupported entry supports the
	// "attestation" proof type. X5CAttestationVerifier verifies HAIP's
	// x5c; with anchors that certify more than one Wallet Provider, set
	// its IssuerBinding, or any of them can attest in another's name.
	// Keep its anchors apart from those of an X5CProofBindingKeyResolver
	// as ProofBindingKeys, which certify keys Wallets hold: New refuses
	// anchors they may share unless the verifier's LeafPolicy tells a
	// Wallet Provider's certificates apart.
	//
	// An attestation-type proof is signed by the attester, not by the
	// keys it attests, and carries no audience: its only freshness is
	// the c_nonce it contains, which anyone can fetch, so it isn't bound
	// to this issuer either (see Config.AllowAttestationProofType).
	// Without a Nonce Endpoint there's no c_nonce, so a key attestation
	// a Wallet sent to one issuer can be replayed to another until it
	// expires. Under AssuranceProduction, New therefore requires
	// Config.AllowAttestationProofType and Config.Endpoints.Nonce
	// whenever the attestation proof type is supported.
	AttestationVerifier AttestationVerifier

	// AttestationStatus, if set, checks each key attestation — an
	// attestation-type proof's, or a jwt proof's key_attestation header —
	// for revocation (its "status" claim, OID4VCI Appendix D.1, or an EUDI
	// Wallet's "key_storage_status", TS3 §2.3.2) after its
	// signature verifies, and refuses the proof when it returns an
	// error; IssueDeferredCredential checks a deferred request's again.
	// It's given the attestation's signer, to bind the Status List
	// Token's signer to (see AttestationStatusChecker).
	// StatusListAttestationStatus checks a Token Status List reference,
	// with that binding. Without it, a key attestation its Wallet
	// Provider has since revoked is accepted until it expires: under
	// AssuranceProduction, New requires it whenever AttestationVerifier
	// is set, unless Config.NoAttestationStatusCheck says the issuer
	// deliberately checks none.
	AttestationStatus AttestationStatusChecker

	// ProofBindingKeys resolves a jwt-type key proof's own "kid" or
	// "x5c" header to a public key (Appendix F.1). Optional: a jwt-type
	// proof conveying "jwk" (the common case) never needs it; required
	// only when a Credential Request actually presents a kid- or
	// x5c-conveyed proof, which is otherwise rejected as unsupported.
	ProofBindingKeys ProofBindingKeyResolver

	// CredentialOffers persists Credential Offers issued by reference
	// (§4.1.3). Required when Config.CredentialOfferEndpoint is set.
	CredentialOffers CredentialOfferStore

	// OfferStorageKeys protect Transaction Code verifiers and the lookup keys
	// of pre-authorized codes. Use 32 or more random bytes per key, shared by
	// all replicas and kept outside the store and its backups. The first key
	// writes records and every configured key reads them. When omitted, New
	// derives dedicated keys from NonceKeys. Pre-authorized flows require
	// one of these sources in production. To rotate, first add the new key
	// after the current one on every replica, then make it the first, and
	// remove the old one once what it wrote has expired.
	OfferStorageKeys [][]byte

	// DeferredTransactions persists Deferred Issuance transactions
	// (§9). Required when Config.Endpoints.DeferredCredential is set.
	DeferredTransactions DeferredTransactionStore

	// Notifications persists notification_id values issued to Wallets
	// (§11). Required when Config.Endpoints.Notification is set.
	Notifications NotificationStore

	// NotificationHandler reacts to a validated Notification Request's
	// event — entirely this deployment's own business logic; this
	// package has none of its own (§11: "These events enable the
	// Credential Issuer to take subsequent actions after issuance").
	// OPTIONAL even when Config.Endpoints.Notification is set:
	// RequestNotification still succeeds with a nil NotificationHandler,
	// since a Wallet is never guaranteed to send a notification at all.
	NotificationHandler NotificationHandler

	// PreAuthorizedCodes persists pre-authorized_code values issued as
	// part of a Credential Offer and lets ExchangePreAuthorizedCode
	// redeem one exactly once. Setting this is what opts an Issuer into
	// the Pre-Authorized Code Flow's own Token Request/Response
	// (§6.1/§6.2) at all — there's no Config.Endpoints field for it,
	// since (unlike the Credential/Nonce/Deferred Credential/Notification
	// Endpoints) the Token Endpoint itself belongs to whichever
	// Authorization Server this issuer is paired with, not to this
	// package. Required, along with AccessTokens below unless the
	// Authorization Server issues the access token
	// (RedeemPreAuthorizedCode), exactly when a caller wants to redeem
	// pre-authorized codes. The Authorization Server serving the Token
	// Endpoint verifies the Token Request's DPoP proof either way
	// (ExchangePreAuthorizedCodeRequest.Verified).
	PreAuthorizedCodes PreAuthorizedCodeStore

	// AccessTokens mints the access token ExchangePreAuthorizedCode
	// returns on success. Required when PreAuthorizedCodes is set,
	// unless PreAuthorizedCodeClientAuthentication is
	// VerifiedPreAuthorizedCode: an Authorization Server that issues the
	// token itself redeems codes with RedeemPreAuthorizedCode instead.
	AccessTokens AccessTokenIssuer

	// Audit records issuer operations, the Credential, Deferred Credential
	// and Notification Endpoints' early HTTP refusals included, as
	// audittrail.Events — one per AuditEventType, whose Operation names
	// it, with the client's client_id, whether it succeeded and, on
	// failure, the ErrorCode as Detail — through the same
	// audittrail.Recorder the Verifier and the Wallet Provider take.
	// AssuranceProduction requires it, as FAPIgo's own
	// server.AssuranceProduction requires server.Dependencies.Audit. A
	// delivery failure reaches the Recorder's own audittrail.ErrorHandler,
	// or is logged with the operation alone (audittrail.Emit).
	Audit audittrail.Recorder
}

// Issuer is this Credential Issuer's own role implementation — the
// OID4VCgo analog of fapigo/server.Server, built on top of it.
//
// An Issuer can serve concurrent requests. Configure it before serving and
// provide stores, signers, clocks and callbacks that support concurrent use.
type Issuer struct {
	cfg  Config
	deps Dependencies

	// preAuthorizedOwner, deferredOwner and notificationOwner record
	// the ownership, binding and expiry fields verified on a newly saved
	// record in each production store.
	preAuthorizedOwner, deferredOwner, notificationOwner ownerReadBack
}

// Assurance reports the effective assurance level chosen at construction.
func (x *Issuer) Assurance() AssuranceLevel { return x.cfg.Assurance }

// New validates cfg and deps and returns a ready-to-use Issuer.
//
// It reports every problem it finds in cfg and deps, joined
// (errors.Join), not just the first.
func New(cfg Config, deps Dependencies) (*Issuer, error) {
	// Validated and kept as a copy: the caller's Config, a template
	// shared between issuers say, can change afterwards.
	cfg = cloneConfig(cfg)
	var errs []error
	var err error
	cfg.PreAuthorizedCodeClientAuthentication, err = normalizeClientAuthentication(cfg.PreAuthorizedCodeClientAuthentication)
	errs = append(errs, err)
	if deps.Clock == nil {
		deps.Clock = systemClock{}
	}
	errs = append(errs, validateConfig(cfg)...)
	errs = append(errs, configureOfferStorage(cfg, &deps))
	errs = append(errs,
		validateOptionalEndpointDependencies(cfg, deps),
		validatePreAuthorizedCodeDependencies(cfg, deps),
		validateEncryption(cfg),
		prefixError(dependenciesPrefix, validateSignerDependencies(cfg, deps)),
		prefixError(dependenciesPrefix+"attestation_verifier: ", checkConfiguration(deps.AttestationVerifier, cfg.Assurance)),
		prefixError(dependenciesPrefix+"proof_binding_keys: ", checkConfiguration(deps.ProofBindingKeys, cfg.Assurance)),
		prefixError(dependenciesPrefix+"attestation_status: ", checkConfiguration(deps.AttestationStatus, cfg.Assurance)),
		prefixError(dependenciesPrefix, checkAttestationRolesSeparate(deps)),
	)
	deps.Random = assurancecheck.Random(deps.Random)
	if cfg.Assurance == AssuranceProduction {
		for _, err := range checkProductionAssurance(cfg, deps) {
			errs = append(errs, prefixError("issuer: ", err))
		}
	}
	if cfg.Profile != nil {
		err := cfg.Profile.CheckIssuer(cfg, deps)
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			for _, err := range joined.Unwrap() {
				errs = append(errs, prefixError("issuer: profile: ", err))
			}
		} else {
			errs = append(errs, prefixError("issuer: profile: ", err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &Issuer{cfg: cfg, deps: deps}, nil
}

// prefixError is err with prefix before its message, nil for nil.
func prefixError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s%w", prefix, err)
}

// validateEncryption checks cfg's request and response encryption.
func validateEncryption(cfg Config) error {
	if err := cfg.RequestEncryption.validate(); err != nil {
		return fmt.Errorf("issuer: config: request_encryption: %w", err)
	}
	if err := cfg.ResponseEncryption.validate(); err != nil {
		return fmt.Errorf("issuer: config: response_encryption: %w", err)
	}
	// §8.2: "Credential Request encryption MUST be used if the
	// credential_response_encryption parameter is included", so an
	// issuer offering encrypted responses must take encrypted requests.
	if cfg.ResponseEncryption != nil && cfg.RequestEncryption == nil {
		return fmt.Errorf("issuer: config: response_encryption needs request_encryption (OpenID4VCI §8.2: an encrypted response is asked for in an encrypted request)")
	}
	return nil
}

// validateConfig checks cfg's own self-contained fields — no
// Dependencies involved — and returns every problem it finds. Split out
// of New purely to keep it under the linter's own cognitive complexity
// ceiling.
func validateConfig(cfg Config) []error {
	var errs []error
	if cfg.Assurance != AssuranceDevelopment && cfg.Assurance != AssuranceProduction {
		errs = append(errs, fmt.Errorf("issuer: config: assurance level is invalid"))
	}
	if cfg.Issuer.IsZero() {
		errs = append(errs, fmt.Errorf("issuer: config: issuer is required"))
	} else if u := cfg.Issuer.URL(); u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		// OpenID4VCI §12.2.1: an identifier with "no query or fragment
		// components". Wallets build the metadata URL from it (§12.2.2),
		// which a query would land in the middle of.
		errs = append(errs, fmt.Errorf("issuer: config: issuer must have no query or fragment (OpenID4VCI §12.2.1)"))
	}
	if cfg.Endpoints.Credential.IsZero() {
		errs = append(errs, fmt.Errorf("issuer: config: endpoints.credential is required"))
	}
	if len(cfg.CredentialConfigurationsSupported) == 0 {
		errs = append(errs, fmt.Errorf("issuer: config: credential_configurations_supported must not be empty"))
	}
	for _, id := range slices.Sorted(maps.Keys(cfg.CredentialConfigurationsSupported)) {
		if err := cfg.CredentialConfigurationsSupported[id].validate(); err != nil {
			errs = append(errs, fmt.Errorf("issuer: config: credential_configurations_supported[%q]: %w", id, err))
		}
	}
	errs = append(errs, validateAuthorizationServers(cfg.AuthorizationServers), validateAcceptedAudiences(cfg.AcceptedAccessTokenAudiences, cfg.AuthorizationServers),
		prefixError("issuer: config: ", oid4vci.ValidateDisplays(cfg.Display)))
	if cfg.BatchCredentialIssuance != nil {
		errs = append(errs, prefixError("issuer: config: batch_credential_issuance: ", cfg.BatchCredentialIssuance.Validate()))
	}
	return errs
}

// dependenciesPrefix starts each error about Dependencies.
const dependenciesPrefix = "issuer: dependencies: "

// validateOptionalEndpointDependencies checks that Dependencies carries
// whichever store each optional endpoint (Nonce/CredentialOffer/
// DeferredCredential/Notification) needs once cfg actually enables it
// — split out of New purely to keep it under the linter's own
// cognitive complexity ceiling. Each endpoint's own pair of checks is
// further split into its own helper for the same reason: three
// same-shaped "if enabled { check limit; check dependency }" blocks
// side by side were still enough nesting to trip the same ceiling.
func validateOptionalEndpointDependencies(cfg Config, deps Dependencies) error {
	errs := []error{
		validateNonceEndpointDependencies(cfg, deps),
		validateCredentialOfferEndpointDependencies(cfg, deps),
		validateDeferredCredentialEndpointDependencies(cfg, deps),
	}
	if !cfg.Endpoints.Notification.IsZero() && deps.Notifications == nil {
		errs = append(errs, fmt.Errorf("issuer: dependencies: notifications is required when endpoints.notification is set"))
	}
	if cfg.Limits.NotificationLifetime < 0 {
		errs = append(errs, fmt.Errorf("issuer: config: limits.notification_lifetime must not be negative"))
	}
	return errors.Join(errs...)
}

func validateNonceEndpointDependencies(cfg Config, deps Dependencies) error {
	if cfg.Endpoints.Nonce.IsZero() {
		if cfg.Limits.MaxProofAge <= 0 {
			return fmt.Errorf("issuer: config: limits.max_proof_age must be positive when endpoints.nonce is not set")
		}
		if cfg.RequireKeyAttestationNonce {
			return fmt.Errorf("issuer: config: require_key_attestation_nonce needs endpoints.nonce, where a wallet gets the nonce")
		}
		return nil
	}
	if cfg.Limits.NonceLifetime <= 0 {
		return fmt.Errorf("issuer: config: limits.nonce_lifetime must be positive when endpoints.nonce is set")
	}
	if deps.Nonces == nil {
		return fmt.Errorf("issuer: dependencies: nonces is required when endpoints.nonce is set")
	}
	return validateNonceKeys(deps)
}

func validateCredentialOfferEndpointDependencies(cfg Config, deps Dependencies) error {
	if cfg.CredentialOfferEndpoint.IsZero() {
		return nil
	}
	if cfg.Limits.CredentialOfferLifetime <= 0 {
		return fmt.Errorf("issuer: config: limits.credential_offer_lifetime must be positive when credential_offer_endpoint is set")
	}
	if deps.CredentialOffers == nil {
		return fmt.Errorf("issuer: dependencies: credential_offers is required when credential_offer_endpoint is set")
	}
	return nil
}

func validateDeferredCredentialEndpointDependencies(cfg Config, deps Dependencies) error {
	if cfg.Endpoints.DeferredCredential.IsZero() {
		return nil
	}
	if cfg.Limits.DeferredIssuancePollInterval < time.Second {
		return fmt.Errorf("issuer: config: limits.deferred_issuance_poll_interval must be at least one second when endpoints.deferred_credential is set")
	}
	if cfg.Limits.DeferredTransactionLifetime <= 0 {
		return fmt.Errorf("issuer: config: limits.deferred_transaction_lifetime must be positive when endpoints.deferred_credential is set")
	}
	if deps.DeferredTransactions == nil {
		return fmt.Errorf("issuer: dependencies: deferred_transactions is required when endpoints.deferred_credential is set")
	}
	return nil
}

// validatePreAuthorizedCodeDependencies checks the group of
// Config/Dependencies fields the pre-authorized_code grant needs once
// deps.PreAuthorizedCodes is set — split out of New purely to keep it
// under the linter's own cognitive complexity ceiling.
func validatePreAuthorizedCodeDependencies(cfg Config, deps Dependencies) error {
	if deps.PreAuthorizedCodes == nil {
		return nil
	}
	var errs []error
	if cfg.Limits.AccessTokenLifetime <= 0 {
		errs = append(errs, fmt.Errorf("issuer: config: limits.access_token_lifetime must be positive when dependencies.pre_authorized_codes is set"))
	}
	if cfg.Limits.MaxNoTxCodeLifetime < 0 {
		errs = append(errs, errors.New("issuer: config: limits.max_no_tx_code_lifetime must be non-negative"))
	}
	if cfg.Limits.MaxTxCodeAttempts <= 0 {
		errs = append(errs, fmt.Errorf("issuer: config: limits.max_tx_code_attempts must be positive when dependencies.pre_authorized_codes is set"))
	}
	// Under VerifiedPreAuthorizedCode the Authorization Server may issue
	// the access token itself (RedeemPreAuthorizedCode); an anonymous
	// redemption's is this issuer's to issue.
	if issuesAnonymousAccessTokens(cfg, deps) && deps.AccessTokens == nil {
		errs = append(errs, fmt.Errorf("issuer: dependencies: access_tokens is required when dependencies.pre_authorized_codes is set"))
	}
	return errors.Join(errs...)
}

// validateSignerDependencies checks that Dependencies carries whichever
// of SDJWTSigner/MdocSigner/AttestationVerifier the configured
// credentials actually need — each is otherwise optional, so an issuer
// that only issues one format doesn't have to configure the other.
func validateSignerDependencies(cfg Config, deps Dependencies) error {
	for id, c := range cfg.CredentialConfigurationsSupported {
		switch c.Format {
		case sdjwtvc.CredentialFormat:
			if err := deps.SDJWTSigner.validate(cfg.Assurance, cfg.AllowUnanchoredSDJWTVC); err != nil {
				return fmt.Errorf("credential_configurations_supported[%q]: %w", id, err)
			}
			if cfg.RequireCertificateBoundExpiry && deps.SDJWTSigner.IssuerCertificate == nil {
				return fmt.Errorf("credential_configurations_supported[%q]: RequireCertificateBoundExpiry requires sdjwt_signer.issuer_certificate", id)
			}
		case mdoc.CredentialFormat:
			if err := deps.MdocSigner.validate(cfg.Assurance); err != nil {
				return fmt.Errorf("credential_configurations_supported[%q]: %w", id, err)
			}
		default:
			return fmt.Errorf("credential_configurations_supported[%q]: format %q isn't one this issuer issues (%q, %q)", id, c.Format, sdjwtvc.CredentialFormat, mdoc.CredentialFormat)
		}
		if err := checkIssuable(c, deps); err != nil {
			return fmt.Errorf("credential_configurations_supported[%q]: %w", id, err)
		}
		if jwt, ok := c.ProofTypesSupported[oid4vci.ProofTypeJWT]; ok && jwt.KeyAttestationsRequired != nil && deps.AttestationVerifier == nil {
			// A jwt proof's key_attestation header (Appendix F.1) is
			// verified by AttestationVerifier.
			return fmt.Errorf("credential_configurations_supported[%q]: attestation_verifier is required when the %q proof type has key_attestations_required", id, oid4vci.ProofTypeJWT)
		}
		if _, ok := c.ProofTypesSupported[oid4vci.ProofTypeAttestation]; ok && deps.AttestationVerifier == nil {
			return fmt.Errorf("credential_configurations_supported[%q]: attestation_verifier is required when proof_types_supported includes %q", id, oid4vci.ProofTypeAttestation)
		}
	}
	return nil
}

// validateAuthorizationServers rejects an unset or repeated
// authorization_servers entry.
func validateAuthorizationServers(servers []fapi.URL) error {
	seen := make(map[string]bool, len(servers))
	for i, u := range servers {
		if u.IsZero() {
			return fmt.Errorf("issuer: config: authorization_servers[%d] is unset", i)
		}
		if seen[u.String()] {
			return fmt.Errorf("issuer: config: authorization_servers lists %s more than once", u)
		}
		seen[u.String()] = true
	}
	return nil
}

// validateAcceptedAudiences rejects an unset
// accepted_access_token_audiences entry, and one that isn't among
// servers (authorization_servers): only an Authorization Server this
// Credential Issuer relies on can be the audience of its tokens.
func validateAcceptedAudiences(audiences, servers []fapi.URL) error {
	for i, u := range audiences {
		if u.IsZero() {
			return fmt.Errorf("issuer: config: accepted_access_token_audiences[%d] is unset", i)
		}
		if !slices.ContainsFunc(servers, func(s fapi.URL) bool { return s.String() == u.String() }) {
			return fmt.Errorf("issuer: config: accepted_access_token_audiences[%d] (%s) isn't one of authorization_servers", i, u)
		}
	}
	return nil
}

// normalizeClientAuthentication is a, a pointer to either choice taken
// as the choice itself: every check of it (redemption, production
// assurance, haip.ValidateIssuerConfig) asks for the value type, and
// &VerifiedPreAuthorizedCode{} would otherwise redeem codes with no
// client authentication while passing them all.
func normalizeClientAuthentication(a PreAuthorizedCodeClientAuthentication) (PreAuthorizedCodeClientAuthentication, error) {
	switch v := a.(type) {
	case *VerifiedPreAuthorizedCode:
		if v == nil {
			return nil, fmt.Errorf("issuer: config: pre_authorized_code_client_authentication is a nil *VerifiedPreAuthorizedCode")
		}
		return VerifiedPreAuthorizedCode{}, nil
	case *AnonymousPreAuthorizedCode:
		if v == nil {
			return nil, fmt.Errorf("issuer: config: pre_authorized_code_client_authentication is a nil *AnonymousPreAuthorizedCode")
		}
		return AnonymousPreAuthorizedCode{}, nil
	}
	return a, nil
}

// checkIssuable refuses a configuration this issuer advertises but can
// never issue, or would issue as something other than it says:
//   - one binding no key (every request for it is refused: credentials
//     here are always bound), or by a method its format doesn't use
//     (§12.2.4: jwk for an SD-JWT VC, cose_key for an mdoc);
//   - credential_signing_alg_values_supported not listing the signer's
//     algorithm, so Wallets would expect another;
//   - a signer certificate not valid now, whose credentials every
//     Verifier would refuse.
func checkIssuable(c CredentialConfiguration, deps Dependencies) error {
	if err := checkBindingMethods(c); err != nil {
		return err
	}
	var now time.Time
	if deps.Clock != nil {
		now = deps.Clock.Now()
	}
	if err := checkSigningAlgorithm(c, deps); err != nil {
		return err
	}
	if now.IsZero() {
		return nil
	}
	return deps.checkCredentialCertificate(c.Format, now)
}

// checkBindingMethods refuses a configuration binding no key, or by a
// method its format doesn't use.
func checkBindingMethods(c CredentialConfiguration) error {
	if len(c.CryptographicBindingMethodsSupported) == 0 {
		return errors.New("cryptographic_binding_methods_supported is empty: this issuer issues only key-bound credentials")
	}
	for _, m := range c.CryptographicBindingMethodsSupported {
		switch {
		case c.Format == sdjwtvc.CredentialFormat && (m == "jwk" || strings.HasPrefix(m, "did:")):
		case c.Format == mdoc.CredentialFormat && m == "cose_key":
		default:
			return fmt.Errorf("cryptographic_binding_methods_supported %q isn't a binding method for %q", m, c.Format)
		}
	}
	return nil
}

// checkSigningAlgorithm checks the advertised algorithms against the signer.
func checkSigningAlgorithm(c CredentialConfiguration, deps Dependencies) error {
	switch c.Format {
	case sdjwtvc.CredentialFormat:
		if algs := c.CredentialSigningAlgValuesSupported; len(algs) > 0 && !slices.Contains(algs, string(deps.SDJWTSigner.Alg)) {
			return fmt.Errorf("credential_signing_alg_values_supported %v doesn't list the signer's %q", algs, deps.SDJWTSigner.Alg)
		}
	case mdoc.CredentialFormat:
		if algs := c.CredentialSigningAlgValuesSupportedCOSE; len(algs) > 0 && !slices.Contains(algs, deps.MdocSigner.Alg) {
			return fmt.Errorf("credential_signing_alg_values_supported %v doesn't list the signer's %d", algs, deps.MdocSigner.Alg)
		}
	}
	return nil
}
