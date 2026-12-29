package verifier

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/b64url"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/jwtdate"
	"go.idfoundry.dev/oid4vcgo/internal/mdocage"
	"go.idfoundry.dev/oid4vcgo/internal/mdocauth"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
	"go.idfoundry.dev/oid4vcgo/internal/weborigin"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
)

// errCategoryTrustedAuthorities labels every newError this file raises
// while checking a Presentation's own credential against
// dcql.CredentialQuery.TrustedAuthorities (both sd_jwt_vc's x5c chain
// and mdoc's own unprotected X5Chain).
const errCategoryTrustedAuthorities = "trusted authorities"

// SDJWTVCIssuerKeyResolver resolves which public key/algorithm
// verifies a presented "dc+sd-jwt" Presentation's own Issuer-signed
// JWT — determining trust (validating the credential's own x5c chain,
// HAIP §5.3's own MUST, against a trust anchor; DID resolution; VCT
// metadata lookup) is a deployment/Ecosystem policy decision, not this
// package's — the same split credential/sdjwtvc's own doc comment
// draws for Verify's own issuerPub parameter, and
// issuer.AttestationVerifier/ProofBindingKeyResolver already draw on
// the issuance side. X5CIssuerKeyResolver implements the x5c-chain
// half of that policy for a deployment that just needs a trust anchor
// set, rather than DID resolution or VCT metadata lookup.
type SDJWTVCIssuerKeyResolver interface {
	// ResolveIssuerKey inspects header/payload — the Issuer-signed
	// JWT's own JOSE header and (not yet cryptographically verified)
	// claims, e.g. its "x5c"/"vct" — and returns the key/algorithm to
	// verify its signature with.
	ResolveIssuerKey(ctx context.Context, header, payload map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error)
}

// MdocIssuerKeyResolver resolves which public key/algorithm verifies a
// presented "mso_mdoc" Presentation's own IssuerAuth (COSE_Sign1) —
// the same trust-resolution split SDJWTVCIssuerKeyResolver draws for
// "dc+sd-jwt", applied to the x5chain COSE header parameter (RFC 9360
// §2) instead of a JOSE x5c. X5ChainIssuerKeyResolver implements the
// x5chain-validating half of that policy, mirroring X5CIssuerKeyResolver.
type MdocIssuerKeyResolver interface {
	// ResolveMdocIssuerKey inspects x5chain — the credential's own
	// (not yet cryptographically verified) IssuerAuth x5chain header
	// — and docType, returning the key/algorithm to verify IssuerAuth
	// with.
	ResolveMdocIssuerKey(ctx context.Context, x5chain [][]byte, docType string) (crypto.PublicKey, oid4vci.COSEAlg, error)
}

// VerifyResponseRequest is the input to VerifyResponse.
type VerifyResponseRequest struct {
	// Query is REQUIRED: the same dcql.Query BuildAuthorizationRequest
	// was called with — VerifyResponse checks the response actually
	// satisfies it (§8.6 point 3).
	Query dcql.Query

	// Response is REQUIRED: a parsed direct_post.jwt response, e.g.
	// from ParseDirectPostJWTResponse.
	Response ParsedResponse

	// ExpectedState, when set, must match Response.State. Pass the state from
	// BuildAuthorizationRequest for redirect flows. Consume it with the nonce
	// when the presentation succeeds.
	ExpectedState string

	// ExpectedNonce is REQUIRED: the Nonce a prior
	// BuildAuthorizationRequest call returned — checked against every
	// Presentation's own Holder Binding proof (§14.1.2). This only
	// proves the response was bound to that nonce, not that this is
	// the FIRST time it's been presented: VerifyResponse itself does
	// not track or consume nonces. Mark the underlying nonce consumed
	// once this call succeeds (see BuildAuthorizationRequestResult.Nonce's
	// own doc comment) or a captured response can be replayed.
	ExpectedNonce string

	// IssuerKeys resolves the Issuer key for each "dc+sd-jwt"
	// Presentation. REQUIRED if Query requests any "dc+sd-jwt"
	// Credential.
	IssuerKeys SDJWTVCIssuerKeyResolver

	// Clock supplies the time used to check credential validity and Key
	// Binding JWT freshness, read once per call. If nil, verification
	// uses the instant supplied by WithVerificationTime, else the
	// Verifier's Dependencies.Clock, else the host clock. Under
	// AssuranceProduction an explicit clock must return a nonzero time
	// within one minute of the host. Set Config.AllowClockOffset only
	// for a deliberately corrected clock. NewTransactions also checks
	// its configured verification clock at setup.
	Clock oid4vci.Clock

	// MaxClockSkew is how far Clock may be from the issuer's clock when a
	// credential's validity window is checked: SD-JWT nbf/exp and mdoc
	// validFrom/validUntil are each widened by it. Zero checks them
	// exactly, which refuses a credential presented just after it was
	// issued valid from its signing time, when this Verifier's clock is
	// behind the issuer's. A minute is typical. It bounds, too, how far
	// in the future a Key Binding JWT's iat may be (never by more than
	// MaxKeyBindingAge): at zero, a holder whose clock runs a second
	// ahead of this Verifier's is refused. It doesn't apply to a status
	// or identifier list, which has a MaxClockSkew of its own
	// (statuslist.VerifyOptions) and is always refused once expired.
	MaxClockSkew time.Duration

	// MaxKeyBindingAge bounds how old a Key Binding JWT's own "iat"
	// may be; MaxClockSkew how far in the future. REQUIRED (must be positive) when Query includes any
	// "dc+sd-jwt" Credential Query: a credential bound to a key (cnf)
	// is presented with a KB-JWT, which is checked, even where the
	// query doesn't require holder binding (HAIP 1.0 §6.1.1.1).
	// VerifyResponse rejects the Go zero value in that case rather
	// than silently disabling this freshness check (see
	// credential/sdjwtvc.KeyBindingCheck.MaxAge's own doc comment for
	// why). Ignored when no "dc+sd-jwt" Credential Query is asked.
	MaxKeyBindingAge time.Duration

	// MdocIssuerKeys resolves the Issuer key for each "mso_mdoc"
	// Presentation. REQUIRED if Query requests any "mso_mdoc"
	// Credential.
	MdocIssuerKeys MdocIssuerKeyResolver

	// TrustedAuthorities enforces a Credential Query's own
	// TrustedAuthorities restriction (§6.1.1) against each verified
	// Presentation's own issuer certificate chain. REQUIRED if Query
	// includes any Credential Query with a non-empty
	// TrustedAuthorities; VerifyResponse rejects that combination
	// outright when this is nil rather than silently skipping the
	// restriction — see dcql.TrustedAuthoritiesChecker's own doc
	// comment. A dcql.AKITrustedAuthoritiesChecker must have Roots or
	// Anchors set (normally the issuer key resolver's own trust
	// anchors; Anchors where one's Subject Key Identifier isn't derived
	// from its key): without them it only reads what the leaf
	// certificate states about its issuer, which any CA can set.
	// Ignored when no requested Credential Query declares
	// TrustedAuthorities.
	TrustedAuthorities dcql.TrustedAuthoritiesChecker

	// IssuerAuthorized, if set, is asked for each presentation that
	// otherwise verified whether its issuer may issue a credential of
	// the type it's accepted as (see IssuerAuthorization), and an error
	// discards that presentation as ReasonUntrustedIssuer. Without it,
	// any issuer the key resolvers trust is accepted for any type the
	// query asks for, which is enough only where every trusted issuer
	// may issue every requested type. SD-JWT VC draft-19 §7.7 requires
	// the check, through this or the trust configuration itself.
	IssuerAuthorized func(ctx context.Context, a IssuerAuthorization) error

	// AnyIssuerForAnyType declares that every issuer the key resolvers
	// trust may issue every credential type the query asks for, so
	// IssuerAuthorized is deliberately unset. Under AssuranceProduction,
	// VerifyResponse needs IssuerAuthorized or this: without either, any
	// trusted issuer (a loyalty-card issuer under the same ecosystem CA,
	// say) would be accepted for a PID by mistake.
	AnyIssuerForAnyType bool

	// AllowUnanchoredSDJWTVCIssuers declares that IssuerKeys
	// deliberately establishes issuer trust without verifying a
	// certificate chain to configured roots — by keys from issuer
	// metadata (a JWKS) or DIDs, say — so it isn't an
	// SDJWTVCIssuerChainResolver, nor Unwraps to one. Under
	// AssuranceProduction, VerifyResponse (and NewTransactions, for
	// TransactionsConfig.Verify) refuses such an IssuerKeys without it.
	// With it, an SD-JWT VC's IssuerAnchor is nil (in VerifiedCredential
	// and IssuerAuthorization), and its IssuerChain is the x5c header's,
	// which no one has verified: IssuerAuthorized must identify the
	// issuer by other means it trusts — IssuerAuthorization.Issuer, say,
	// where IssuerKeys resolves each issuer's keys by its iss (from that
	// issuer's metadata, or its DID) and so declares (IssuerNameBinding)
	// — never by IssuerChain or ClaimedIssuer. It changes nothing for a
	// resolver that verifies chains, nor for mdocs, whose
	// MdocIssuerKeys must verify chains under AssuranceProduction.
	AllowUnanchoredSDJWTVCIssuers bool

	// DistinctCredentials refuses a response that presents one
	// credential for more than one credential query (the same
	// Issuer-signed JWT, or mdoc Mobile Security Object, whatever the
	// holder varied around it). Set it where each query is meant to be
	// answered by a credential of its own — two adults, two documents —
	// so one isn't counted as both. Without it, OpenID4VP 1.0 §6.1
	// applies: "Multiple Credential Queries in a request MAY request a
	// presentation of the same Credential", and a Wallet may answer
	// queries for different claims of one credential with it (walletflow
	// does). Under one query's multiple, a credential presented twice is
	// refused either way.
	DistinctCredentials bool

	// Status, if set, checks every verified credential's revocation
	// status (see StatusPolicy) before Accept runs, and its error is
	// VerifyResponse's. Nothing else checks revocation.
	Status *StatusPolicy

	// MinimizeResult returns only what the query asked for, after Status
	// and Accept have seen the whole result. Transactions also apply it
	// before storing or returning a completed result.
	//
	// An SD-JWT VC's Claims keep the claims the query asks for (as
	// AllowUnrequestedClaims says what counts), with vct, aka_vcts and
	// iss, which say what the credential is and who issued it. The rest
	// go: an issuer can leave claims that single the holder out, such as
	// sub, jti or iat, not selectively disclosable, so that every
	// presentation has them. Inside an object or array too, only what a
	// claims path selects stays. status and cnf go even when the query
	// names them.
	//
	// An mdoc's Claims keep the data elements the query names, in any of
	// its claim_sets, and those AgeAnswers says answer an age question.
	// Only AllowUnrequestedClaims lets others get this far. Its
	// MdocStatus goes, and for both formats ValidFrom and ValidUntil.
	//
	// Name a claim you need in the query, or keep it in Accept, as for a
	// status reference to check again later.
	MinimizeResult bool

	// AllowUnrequestedClaims accepts a presentation that discloses
	// claims its Credential Query didn't ask for. Without it, such a
	// presentation is discarded as ReasonUnrequestedClaims, as
	// mdocdcapi refuses one: OpenID4VP 1.0 §6.4.1 says "the Wallet MUST
	// NOT send selectively disclosable claims that have not been
	// selected", and a Verifier that took them would hold, pass to
	// Accept and keep in its result personal data it never asked for.
	// What counts as asked for is every claims path of the Credential
	// Query without claim_sets, and with them the claims paths of each
	// option the presentation satisfies, values filters included: a
	// claim of an option it doesn't satisfy, one whose value fails its
	// own values filter among them, isn't, as the Wallet would only
	// have sent the option it chose. None counts when the query lists
	// no claims (§6.4.1: then only the claims that aren't selectively
	// disclosable are presented); an mDL's or
	// a Photo ID's age element that answers another
	// asked for counts as that one (VerifiedCredential.AgeAnswers); an
	// SD-JWT VC's claims that aren't
	// selectively disclosable are always accepted without a values filter, and so is a
	// disclosure an array index selects anywhere in that array, since a
	// presentation's indices count only the elements it discloses. With
	// AllowUnrequestedClaims, a claim outside every satisfied option is
	// kept unchecked against its values filter.
	AllowUnrequestedClaims bool

	// NoStatusCheck declares that this Verifier deliberately checks no
	// revocation status — its credentials carry none, say, or it checks
	// status its own way in Accept. Under AssuranceProduction,
	// VerifyResponse needs Status or this (CheckStatusDecision), so a
	// Verifier that simply forgot Status doesn't take revoked
	// credentials; an Accept doesn't count.
	NoStatusCheck bool

	// Accept, if set, runs on a response that verified, after Status,
	// before VerifyResponse returns it, and its error is
	// VerifyResponse's: the Verifier's own checks (Chain composes
	// several). id is "" here; Transactions passes its request's.
	Accept func(ctx context.Context, id string, result VerifyResponseResult) error

	// statusByTransactions is set by Transactions, which runs its own
	// Status and Accept once the response is its request's.
	statusByTransactions bool

	// ResponseEncryptionKey is the public half of the ephemeral key a
	// prior BuildAuthorizationRequest/BuildDCAPIAuthorizationRequest
	// call returned as ResponseDecryptionKey: its PublicKey(). REQUIRED
	// if Query requests any "mso_mdoc" Credential: rebuilding
	// SessionTranscriptBytes needs its RFC 7638 thumbprint, per Appendix
	// B.2.6.1/B.2.6.2's own "jwkThumbprint" — the same value this
	// Verifier already advertised in the Authorization Request's own
	// client_metadata.jwks. Verifying needs no private key.
	ResponseEncryptionKey *ecdh.PublicKey

	// Origin, if set, verifies a DC API response instead of a
	// redirect-flow one (Appendix A): the expected audience for a
	// "dc+sd-jwt" Presentation's own Key Binding JWT becomes
	// "origin:"+Origin (Appendix A.4's own "the audience for the
	// response ... MUST be the Origin, prefixed with origin:") instead
	// of this Verifier's own Client Identifier, and a "mso_mdoc"
	// Presentation's own SessionTranscript is rebuilt via
	// oid4vpmdoc.BuildDCAPISessionTranscriptBytes (Appendix B.2.6.2)
	// instead of oid4vpmdoc.BuildSessionTranscriptBytes (Appendix
	// B.2.6.1). Leave zero to verify a redirect-flow response.
	//
	// Origin is the origin of the page that made the request — this
	// Verifier's own, as its configuration knows it. It must be one of
	// ExpectedOrigins. Never take it from the response's HTTP request
	// (an Origin header, a parameter): a site that relays a request as
	// its own would then have its presentation accepted. Serve it from
	// this Verifier alone: an SD-JWT VC presentation is bound to the
	// origin and nonce, not to the Verifier, so another Verifier on the
	// same origin can relay one made to it into this one's request
	// (SECURITY.md, Known limitations).
	// Production requires HTTPS. Development also accepts loopback HTTP.
	Origin string

	// ExpectedOrigins is REQUIRED with Origin: the request's
	// expected_origins (BuildDCAPIAuthorizationRequestResult.ExpectedOrigins).
	// VerifyResponse refuses an Origin that isn't one of them.
	ExpectedOrigins []string

	// chains and answer are VerifyResponse's own: see chainMemo and
	// answerLog.
	chains *chainMemo
	answer *answerLog
}

// VerifiedCredential is one successfully verified Presentation.
type VerifiedCredential struct {
	// CredentialQueryID is the dcql.CredentialQuery.ID this
	// Presentation was matched against.
	CredentialQueryID string

	// Format is the credential's format: "dc+sd-jwt"
	// (sdjwtvc.CredentialFormat) or "mso_mdoc" (mdoc.CredentialFormat),
	// as VerifyResponse, Transactions, mdocdcapi and proximity set it.
	// An "mso_mdoc" credential's status is MdocStatus alone, never a
	// namespace of Claims named "status". "" is read as either, as
	// before it was set: Claims["status"] when MdocStatus is nil.
	Format string

	// Claims is the Presentation's own disclosed claims — for
	// "dc+sd-jwt", credential/sdjwtvc.Verify's own resolved payload
	// (RFC 9901 §7.1's "Processed SD-JWT Payload"), including its
	// "status" claim when the credential has one.
	// With MinimizeResult, only the ones the query asks for, with an
	// SD-JWT VC's type and issuer.
	// To identify an account with an SD-JWT VC, configure the verified
	// issuer namespace before using its stable subject claim. See
	// X5CIssuerKeyResolver.IssuersByCA and OpenID4VP §14.4.
	Claims map[string]any

	// AgeAnswers maps each age threshold asked for of an mDL or a Photo ID
	// (org.iso.23220.photoid.1), such as "age_over_18", to the claim that
	// answers it: itself, or when the document has no such element, another
	// age_over_NN that settles the question (ISO/IEC 18013-5:2021 §7.2.5
	// and ISO/IEC TS 23220-2:2024 §6.3.2.2, which OpenID4VP 1.0's data
	// element selection rules apply). One with age_over_21 true answers
	// age_over_18 with it, and one with age_over_16 false answers with that.
	// Read the answer's value in Claims, which has it only under its own
	// name. Older stored results omit this map.
	AgeAnswers map[string]string `json:",omitempty"`

	// MdocStatus is an "mso_mdoc" credential's revocation reference,
	// from its issuer-signed MSO (ISO/IEC 18013-5 §12.3.6) — nil for
	// "dc+sd-jwt", whose reference is Claims["status"], and for an mdoc
	// without one. VerifyResponse checks it only with a StatusPolicy
	// (VerifyResponseRequest.Status, TransactionsConfig.Status), which
	// checks a status list with statuslist.Checker and an identifier
	// list with identifierlist.Checker; StatusListRef reads this (or
	// Claims["status"]) as one reference.
	MdocStatus *mdoc.Status

	// ValidFrom and ValidUntil are the credential's validity period, as
	// its issuer signed it and in UTC: an mdoc's MSO validFrom and
	// validUntil, or an SD-JWT VC's nbf (its iat, when it has no nbf)
	// and exp. Verification has checked them, but for an iat, against
	// the Verifier's clock and its allowed skew. Either is zero when the
	// credential doesn't say: an SD-JWT VC needs none of the three, and
	// its holder can withhold an iat the issuer made selectively
	// disclosable. MinimizeResult leaves both out.
	ValidFrom  time.Time `json:",omitzero"`
	ValidUntil time.Time `json:",omitzero"`

	// IssuerChain is the credential's issuer certificate chain (DER,
	// leaf first) when its leaf's key is the one the credential verified
	// with, and nil otherwise. Where the issuer key resolver verifies a
	// chain — IssuerKeys an SDJWTVCIssuerChainResolver (as
	// X5CIssuerKeyResolver is, or one reached through Unwrap),
	// MdocIssuerKeys an MdocIssuerChainResolver (as
	// X5ChainIssuerKeyResolver is, or one reached through Unwrap) — it's
	// the path the resolver verified, without the trust anchor: its last
	// certificate is the one an anchor signed. Otherwise an SD-JWT VC's is its signed x5c header, which no
	// one has checked against a trust anchor, and an mdoc's is nil (the
	// IssuerAuth x5chain is unprotected, so the holder could edit it).
	//
	// No name in the chain identifies the issuer: any trusted CA can
	// certify a leaf with any subject or subject alternative name, and
	// write any issuer name and authority key identifier into the
	// certificates it signs, the last one's included. Decide which issuer
	// this is by IssuerAnchor, or give each type its own roots
	// (X5CIssuerKeyResolver.RootsByVCT, X5ChainIssuerKeyResolver.RootsByDocType).
	// An SD-JWT VC's "iss" in Claims is the issuer's claim, not checked
	// against the leaf by default (SD-JWT VC §2.5). RequireIssuerName checks
	// the leaf name. IssuersByCA also requires a CA authorized for that
	// name on a verified path.
	IssuerChain [][]byte

	// IssuerAnchor is the trust anchor IssuerChain was verified to (DER):
	// the configured root that signed IssuerChain's last certificate, or
	// that certificate itself when it is the only one and a root. It is
	// what tells one trusted CA from another: compare its public key
	// (AnchorIs, AnchorHasKeyIdentifier) with the anchors you assign to
	// the issuer or type, never its names. nil when no chain was verified
	// against configured roots (a resolver that verifies no chain, whose
	// IssuerChain is the unverified header's or nil; AssuranceProduction
	// allows one for SD-JWT VCs only with AllowUnanchoredSDJWTVCIssuers,
	// and never for mdocs): decide nothing on an issuer by it then, and
	// refuse where you authorize by anchor.
	IssuerAnchor []byte

	// Withheld are the data elements an org-iso-mdoc request asked for
	// that the document didn't disclose, by namespace, each sorted
	// (mdocdcapi.Verified.Missing). Through Transactions, only a request
	// made with MdocDCAPIRequest.AllowWithheld completes with any. nil
	// when every element was disclosed, and for every OpenID4VP
	// presentation, whose Credential Query decides which claims must be
	// there (VerifyResponse refuses one that doesn't satisfy it).
	Withheld map[string][]string
}

// VerifyResponseResult is returned by a successful VerifyResponse.
type VerifyResponseResult struct {
	// Credentials are the presentations that verified. Under a Credential
	// Query's multiple, each is a different issued credential:
	// VerifyResponse refuses a response that presents one twice (the
	// same Issuer-signed JWT, or mdoc Mobile Security Object, whatever
	// the holder varied around it), at the second, before either is
	// verified. Across Credential Queries the same
	// credential may answer more than one unless
	// VerifyResponseRequest.DistinctCredentials is set. Different credentials can still be
	// the same holder's — batch-issued copies of one credential each
	// have their own key — so a Verifier counting people decides from
	// their claims who is who.
	Credentials []VerifiedCredential

	// Discarded are the presentations that failed verification while
	// the rest still answered the query (OpenID4VP §8.6: "the effected
	// Presentation MUST be discarded"): one under multiple, say, or an
	// optional credential set's. None of their claims are in
	// Credentials.
	Discarded []DiscardedPresentation
}

// DiscardedPresentation is a presentation VerifyResponse discarded.
type DiscardedPresentation struct {
	// CredentialQueryID is the Credential Query it answered.
	CredentialQueryID string
	// Code is why it failed verification.
	Code Reason
	// Reason is a fixed description of Code, never text the
	// presentation's sender chose, so a stored Transaction's result can
	// be shown as it is.
	Reason string
	// Err is the verification error, with the detail Reason leaves out,
	// some of it the sender's: for logs, not for display. It isn't
	// stored, so a result Transactions reads back from its store has
	// none.
	Err error `json:"-"`
}

// checkVerifyResponseRequest refuses a request VerifyResponse can't
// verify as configured, before anything presented is looked at.
func (v *Verifier) checkVerifyResponseRequest(req VerifyResponseRequest) error {
	if err := req.Query.Validate(); err != nil {
		return fmt.Errorf("verifier: verify response: query: %w", err)
	}
	if req.ExpectedNonce == "" {
		return fmt.Errorf("verifier: verify response: expected_nonce is required")
	}
	if req.Origin != "" {
		if err := weborigin.CheckPage(req.Origin, v.cfg.Assurance == AssuranceDevelopment); err != nil {
			return fmt.Errorf("verifier: verify response: %w", err)
		}
	}
	if req.Origin != "" && !slices.Contains(req.ExpectedOrigins, req.Origin) {
		return fmt.Errorf("verifier: verify response: origin %q isn't one of the request's expected_origins %v", req.Origin, req.ExpectedOrigins)
	}
	if err := checkMaxKeyBindingAgeRequired(req); err != nil {
		return err
	}
	if err := checkTimeBounds(req); err != nil {
		return err
	}
	if err := checkTrustedAuthoritiesConfigured(req); err != nil {
		return err
	}
	if err := checkIssuerKeysValid(req, v.cfg.Assurance); err != nil {
		return fmt.Errorf("verifier: verify response: %w", err)
	}
	if v.cfg.Assurance == AssuranceProduction {
		if err := checkProductionSDJWTVCIssuerKeys(req); err != nil {
			return fmt.Errorf("verifier: verify response: %w", err)
		}
		if err := checkProductionDecisions(req); err != nil {
			return fmt.Errorf("verifier: verify response: %w", err)
		}
	}
	if !req.statusByTransactions {
		if err := CheckStatusDecision(v.cfg.Assurance, req.Status, req.NoStatusCheck); err != nil {
			return fmt.Errorf("verifier: verify response: %w", err)
		}
	}
	return nil
}

// Most Verifiers want Transactions, which calls VerifyResponse for each
// answer and also does what it leaves to the caller: routing the answer
// to its request, consuming the nonce, and binding the result to the
// browser that asked, for the redirect flows and OpenID4VP over the
// Digital Credentials API (BeginDCAPI, HandleDCAPIResponse) alike. Call
// VerifyResponse directly only for flows Transactions doesn't cover.
//
// VerifyResponse implements §8.6's own VP Token Validation for both
// the "dc+sd-jwt" and "mso_mdoc" formats, and for both the redirect
// and DC API flows (req.Origin selects which — see its own doc
// comment): for each of req.Query's own Credential Queries, it locates
// the matching Presentation in req.Response.VPToken by id and
// dispatches by format.
//
// For "dc+sd-jwt", it resolves the Issuer key via req.IssuerKeys,
// derives the Holder Binding key from the credential's own
// (cryptographically verified) "cnf" claim — never from an
// externally-supplied value, since accepting one without deriving it
// from the credential itself would make the binding check meaningless
// — verifies the Presentation via credential/sdjwtvc.Verify (checking
// the Key Binding JWT's own "aud"/"nonce" against expectedAudience(req.Origin)/
// req.ExpectedNonce per §14.1.2/Appendix A.4, requiring it exactly when
// the Credential Query's own RequiresCryptographicHolderBinding is
// true), and checks the result via
// dcql.CredentialQuery.SatisfiedBySDJWTVCPresentation (§8.6 point 3),
// which can't check an array element's position: a presentation
// leaves out the elements it doesn't disclose.
//
// For "mso_mdoc", it base64url-decodes the Presentation into an
// oid4vpmdoc.Document, resolves the Issuer key via req.MdocIssuerKeys
// (from the credential's own unverified IssuerAuth x5chain),
// cryptographically verifies IssuerSigned (credential/mdoc.Verify),
// rebuilds SessionTranscriptBytes exactly as the Wallet did
// (buildMdocSessionTranscriptBytes, using req.ResponseEncryptionKey's
// own public key thumbprint per Appendix B.2.6.1/B.2.6.2), verifies
// DeviceSigned against the now-trusted DeviceKeyInfo.DeviceKey
// (credential/mdoc.VerifyDeviceSignature — DeviceAuthMAC isn't
// supported, see verifyMdocPresentation's own doc comment),
// checks §12.8.2's own key-authorization rule
// (credential/mdoc.CheckKeyAuthorizations), and checks the result via
// dcql.CredentialQuery.SatisfiedByMdocClaims.
//
// The Credential Queries req.Response.VPToken answers must select
// Credentials as §6.4.2's own "Selecting Credentials" rule asks
// (dcql.Query.CheckAnswered), or VerifyResponse fails: every key is
// one of req.Query's Credential Queries; without credential_sets,
// every Credential Query is answered; with them, the answers make up
// exactly one option of each dcql.CredentialSetQuery — none of an
// optional one, and never two alternatives ("presentations of a set
// of Credentials that match to one of the options") — and every
// answered Credential Query belongs to an answered option. A
// response is refused rather than partly ignored. Every answered
// Credential Query is then verified, and a failure fails
// VerifyResponse.
//
// VerifyResponse checks revocation only with req.Status: each
// VerifiedCredential carries its status reference (see
// VerifiedCredential.StatusListRef), which a StatusPolicy checks. A
// caller that sets neither Status nor a check of its own accepts
// revoked credentials.
//
// A Credential Query's own TrustedAuthorities (§6.1.1), when
// non-empty, is checked against the verified Presentation's own issuer
// certificate chain via req.TrustedAuthorities — see
// dcql.TrustedAuthoritiesChecker's own doc comment for why this is a
// separate, per-query dependency rather than something
// IssuerKeys/MdocIssuerKeys decide once for every request.
//
// Phase scope, explicitly: "claim_sets" (§6.4.1) is supported:
// dcql.CredentialQuery.SatisfiedBySDJWTVCClaims/SatisfiedByMdocClaims
// already try each option in order and report the Presentation as
// satisfying the query as soon as one option is fully present. A
// Credential Query's own Multiple (§6.1) is honored: when true,
// req.Response.VPToken may carry more than one Presentation for that
// id, and every one of them is verified and returned, but one
// credential presented more than once refuses the response (see
// VerifyResponseResult.Credentials); when false (the default), more
// than one is a hard error. Either way, once
// MaxFailedPresentationsPerResponse of the response's presentations
// have failed verification, the response is refused.
func (v *Verifier) VerifyResponse(ctx context.Context, req VerifyResponseRequest) (VerifyResponseResult, error) {
	if req.ExpectedState != "" && subtle.ConstantTimeCompare([]byte(req.Response.State), []byte(req.ExpectedState)) != 1 {
		return VerifyResponseResult{}, newError(ReasonStateMismatch, "the response's state doesn't match the request", nil)
	}
	// One instant for the whole response: the request's clock, else the
	// one the context carries, else this Verifier's own.
	clock := req.Clock
	if clock == nil {
		if at := verificationTime(ctx); !at.IsZero() {
			clock = clocks.Fixed(at)
		} else {
			clock = v.clock()
		}
	}
	if clock != nil {
		now, err := assurancecheck.Clock(clock, v.cfg.Assurance == AssuranceProduction, v.cfg.AllowClockOffset)
		if err != nil {
			return VerifyResponseResult{}, fmt.Errorf("verifier: %w", err)
		}
		ctx = WithVerificationTime(ctx, now)
		req.Clock = clocks.Fixed(now)
	}
	// Each distinct issuer chain in the answer is verified once, by the
	// request's own built-in resolver; each presentation is identified
	// before it is verified, and failures are counted across the answer.
	req.chains = newChainMemo()
	req.answer = newAnswerLog(req.DistinctCredentials)
	if err := v.checkVerifyResponseRequest(req); err != nil {
		return VerifyResponseResult{}, err
	}

	answered := make(map[string]bool, len(req.Response.VPToken))
	for id := range req.Response.VPToken {
		answered[id] = true
	}
	if err := req.Query.CheckAnswered(answered); err != nil {
		return VerifyResponseResult{}, fmt.Errorf("verifier: verify response: %w", newError(ReasonNotAnswered, "the vp_token doesn't answer the query as it asks", err))
	}
	result := VerifyResponseResult{}
	verifiedIDs := make(map[string]bool, len(answered))
	var firstFailure error
	for _, cq := range req.Query.Credentials {
		if !answered[cq.ID] {
			continue
		}
		vcs, discarded, err := v.verifyCredentialQuery(ctx, cq, req)
		var allFailed *discardedError
		switch {
		case errors.As(err, &allFailed):
			if firstFailure == nil {
				firstFailure = fmt.Errorf("verifier: verify response: credential query %q: %w", cq.ID, allFailed.err)
			}
		case err != nil:
			return VerifyResponseResult{}, fmt.Errorf("verifier: verify response: credential query %q: %w", cq.ID, err)
		}
		result.Credentials = append(result.Credentials, vcs...)
		result.Discarded = append(result.Discarded, discarded...)
		verifiedIDs[cq.ID] = len(vcs) > 0
	}
	if len(result.Discarded) > 0 {
		// §8.6: what's left must still answer the query (§6.4); if it
		// doesn't, the first failure is why. A credential set option a
		// discarded presentation left incomplete answers nothing, so the
		// rest of it is discarded too, and what's left checked again.
		if req.Query.CheckAnswered(verifiedIDs) != nil && len(req.Query.CredentialSets) > 0 {
			result, verifiedIDs = keepCompleteOptions(req.Query, result, verifiedIDs)
		}
		if err := req.Query.CheckAnswered(verifiedIDs); err != nil {
			if firstFailure == nil {
				firstFailure = fmt.Errorf("verifier: verify response: %w", newError(ReasonNotAnswered, "what verified doesn't answer the query as it asks", err))
			}
			return VerifyResponseResult{}, firstFailure
		}
	}
	if req.statusByTransactions {
		return result, nil
	}
	if status := v.statusPolicy(req.Status); status != nil {
		if err := status.Check(ctx, result.Credentials...); err != nil {
			return VerifyResponseResult{}, err
		}
	}
	if req.Accept != nil {
		if err := req.Accept(ctx, "", result); err != nil {
			return VerifyResponseResult{}, applicationRefusal(err)
		}
	}
	return result.forRetention(req.MinimizeResult, req.Query), nil
}

// MaxAllowedClockSkew and MaxAllowedKeyBindingAge bound
// VerifyResponseRequest's MaxClockSkew and MaxKeyBindingAge: beyond them
// a credential that has expired, or a Key Binding JWT made long ago for
// another purpose, would be taken as current. Clocks an hour apart are
// already broken; a holder presents within minutes of the request.
const (
	MaxAllowedClockSkew     = time.Hour
	MaxAllowedKeyBindingAge = time.Hour
)

// checkTimeBounds refuses a negative or excessive MaxClockSkew or
// MaxKeyBindingAge.
func checkTimeBounds(req VerifyResponseRequest) error {
	if req.MaxClockSkew < 0 || req.MaxClockSkew > MaxAllowedClockSkew {
		return fmt.Errorf("verifier: verify response: max_clock_skew %s is outside 0..%s", req.MaxClockSkew, MaxAllowedClockSkew)
	}
	if req.MaxKeyBindingAge < 0 || req.MaxKeyBindingAge > MaxAllowedKeyBindingAge {
		return fmt.Errorf("verifier: verify response: max_key_binding_age %s is outside 0..%s", req.MaxKeyBindingAge, MaxAllowedKeyBindingAge)
	}
	return nil
}

// checkProductionDecisions refuses, under AssuranceProduction, a
// request that hasn't decided which issuers may issue which types
// (IssuerAuthorized, or AnyIssuerForAnyType): left undecided, it
// silently accepts what it shouldn't. Its status decision is
// CheckStatusDecision's.
func checkProductionDecisions(req VerifyResponseRequest) error {
	if req.IssuerAuthorized == nil && !req.AnyIssuerForAnyType && !IssuerRootsConfinedToTypes(req.IssuerKeys, req.MdocIssuerKeys) {
		return errors.New("under AssuranceProduction, set issuer_authorized (which issuers may issue which types) or any_issuer_for_any_type: required for issuer resolvers with fallback roots or without per-type roots")
	}
	return nil
}

// checkMaxKeyBindingAgeRequired and checkTrustedAuthoritiesConfigured
// are VerifyResponse's own precondition checks, split into top-level
// helpers purely to keep it under the linter's own cognitive
// complexity ceiling.
func checkMaxKeyBindingAgeRequired(req VerifyResponseRequest) error {
	if req.MaxKeyBindingAge > 0 {
		return nil
	}
	for _, cq := range req.Query.Credentials {
		if cq.Format == sdjwtvc.CredentialFormat {
			return fmt.Errorf("verifier: verify response: max_key_binding_age is required (must be positive) for a %q credential query: a credential bound to a key is checked for its KB-JWT", sdjwtvc.CredentialFormat)
		}
	}
	return nil
}

func checkTrustedAuthoritiesConfigured(req VerifyResponseRequest) error {
	for _, cq := range req.Query.Credentials {
		if len(cq.TrustedAuthorities) == 0 {
			continue
		}
		if req.TrustedAuthorities == nil {
			return fmt.Errorf("verifier: verify response: trusted_authorities is required when a credential query %q declares trusted_authorities", cq.ID)
		}
		if isUnverifiedAKIChecker(req.TrustedAuthorities) {
			return fmt.Errorf("verifier: verify response: trusted_authorities: dcql.AKITrustedAuthoritiesChecker needs Roots or Anchors to verify a presented credential (without them it only reads what the certificate claims about its issuer)")
		}
	}
	return nil
}

// isUnverifiedAKIChecker reports whether checker is a
// dcql.AKITrustedAuthoritiesChecker with neither Roots nor Anchors —
// fit for a Wallet filtering its own credentials, not for verifying a
// presented one (see its doc comment).
func isUnverifiedAKIChecker(checker dcql.TrustedAuthoritiesChecker) bool {
	switch c := checker.(type) {
	case dcql.AKITrustedAuthoritiesChecker:
		return c.Roots == nil && len(c.Anchors) == 0
	case *dcql.AKITrustedAuthoritiesChecker:
		return c == nil || (c.Roots == nil && len(c.Anchors) == 0)
	}
	return false
}

// verifyCredentialQuery locates cq's own Presentation(s) in
// req.Response.VPToken, checks their count against cq.Multiple (§6.1
// and §8.1's own "when multiple is omitted, or set to false, the
// array MUST contain only one Presentation"), and verifies every one
// of them, dispatching to the format-specific verification
// VerifyResponse's own doc comment describes. Each presentation is
// identified in req.answer before it is verified (answerLog.identify),
// and one that fails is counted there toward
// MaxFailedPresentationsPerResponse.
func (v *Verifier) verifyCredentialQuery(ctx context.Context, cq dcql.CredentialQuery, req VerifyResponseRequest) ([]VerifiedCredential, []DiscardedPresentation, error) {
	presentations := req.Response.VPToken[cq.ID]
	if len(presentations) == 0 {
		return nil, nil, newError(ReasonMalformed, "no presentation returned", nil)
	}
	if len(presentations) > 1 && !cq.Multiple {
		return nil, nil, newError(ReasonMalformed, "multiple presentations were returned but multiple is not requested", nil)
	}
	if len(presentations) > MaxPresentationsPerQuery {
		// Each is a chain and signatures to verify: anyone holding the
		// public Request Object could otherwise make one POST cost
		// hundreds of them.
		return nil, nil, newError(ReasonMalformed, fmt.Sprintf("%d presentations for one credential query, over the %d accepted", len(presentations), MaxPresentationsPerQuery), nil)
	}
	var discarded []DiscardedPresentation
	var firstErr error

	vcs := make([]VerifiedCredential, 0, len(presentations))
	for i, presented := range presentations {
		if req.answer.full() {
			// Not this presentation's failure: the response's.
			return nil, nil, newError(ReasonMalformed, "verify presentations", errTooManyFailedPresentations)
		}
		vc, err := v.verifyPresented(ctx, cq, presented, req)
		var refused *refusedResponseError
		if errors.As(err, &refused) {
			// One credential presented twice (answerLog.identify).
			return nil, nil, refused.err
		}
		if errors.Is(err, errNotThisRequest) {
			// A presentation made for another request, or replayed: the
			// whole response is refused, not just it (§14.1.2: "If any
			// Verifiable Presentation in the response does not contain
			// the correct nonce value, the response MUST be rejected").
			return nil, nil, err
		}
		if errors.Is(err, errTooManyIssuerChains) {
			// Not this presentation's failure: the response's.
			return nil, nil, newError(ReasonMalformed, "verify issuer chains", errTooManyIssuerChains)
		}
		var failed *Error
		if errors.As(err, &failed) {
			// The presentation failed, not the response or the
			// configuration: discard it (§8.6).
			firstErr = cmp.Or(firstErr, err)
			req.answer.discarded(failed, err)
			if errors.Is(err, certchain.ErrChainBudget) {
				// A chain built to the signature-check cap: the rest
				// of the query's presentations, from the same sender,
				// are discarded with it unverified.
				discarded = append(discarded, discardedAs(cq.ID, failed, err, len(presentations)-i)...)
				break
			}
			discarded = append(discarded, discardedAs(cq.ID, failed, err, 1)...)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		vcs = append(vcs, vc)
	}
	if len(vcs) == 0 && firstErr != nil {
		// Nothing verified: the query's own failure, for the caller to
		// report if what's left doesn't answer the query.
		return nil, discarded, &discardedError{firstErr}
	}
	return vcs, discarded, nil
}

// verifyPresented verifies one presentation answering cq, and that its
// issuer may issue what it claims.
func (v *Verifier) verifyPresented(ctx context.Context, cq dcql.CredentialQuery, presented string, req VerifyResponseRequest) (VerifiedCredential, error) {
	vc := VerifiedCredential{CredentialQueryID: cq.ID, Format: cq.Format}
	var chain *anchoredChain
	var err error
	switch cq.Format {
	case sdjwtvc.CredentialFormat:
		vc.Claims, chain, err = v.verifySDJWTVCPresentation(ctx, cq, presented, req)
		vc.ValidFrom, vc.ValidUntil = sdjwtvcValidity(vc.Claims)
	case mdoc.CredentialFormat:
		var mso mdoc.VerifiedMSO
		vc.Claims, mso, chain, err = v.verifyMdocPresentation(ctx, cq, presented, req)
		vc.MdocStatus = mso.Status
		vc.ValidFrom, vc.ValidUntil = mso.ValidityInfo.ValidFrom.UTC(), mso.ValidityInfo.ValidUntil.UTC()
		vc.AgeAnswers = ageAnswers(cq, mso)
	default:
		return VerifiedCredential{}, fmt.Errorf("format %q is not yet supported", cq.Format)
	}
	if err == nil {
		err = authorizeIssuer(ctx, req, cq, vc.Claims, chain)
	}
	if err != nil {
		return VerifiedCredential{}, err
	}
	vc.IssuerChain, vc.IssuerAnchor = chain.chain, chain.anchor
	return vc, nil
}

// ageAnswers is VerifiedCredential's AgeAnswers for an mdoc answering
// cq: each age threshold cq asks for that mso answers, by the
// element cq's claims were satisfied with
// (dcql.CredentialQuery.SatisfiedMdocClaimPaths).
func ageAnswers(cq dcql.CredentialQuery, mso mdoc.VerifiedMSO) map[string]string {
	ages := mso.NameSpaces[mdocage.Namespace(mso.DocType)]
	var answers map[string]string
	for _, cl := range cq.Claims {
		namespace, asked, ok := cl.Path.MdocNamespaceAndElement()
		if !ok || !mdocage.IsQuestion(mso.DocType, namespace, asked) {
			continue
		}
		answer := mdocage.Element(mso.DocType, namespace, asked, ages)
		if _, isBool := ages[answer].(bool); !isBool {
			continue
		}
		if answers == nil {
			answers = map[string]string{}
		}
		answers[asked] = answer
	}
	return answers
}

// sdjwtvcValidity is VerifiedCredential's ValidFrom and ValidUntil for
// an SD-JWT VC with claims: each zero for a claim that's absent, or an
// iat that isn't a NumericDate (nbf and exp were checked to be).
func sdjwtvcValidity(claims map[string]any) (from, until time.Time) {
	date := func(name string) time.Time {
		n, ok := claims[name].(float64)
		if !ok {
			return time.Time{}
		}
		at, err := jwtdate.FromFloat(n)
		if err != nil {
			return time.Time{}
		}
		return at.UTC()
	}
	if from = date("nbf"); from.IsZero() {
		from = date("iat")
	}
	return from, date("exp")
}

// discardedAs is n presentations answering queryID discarded for
// failed, err.
func discardedAs(queryID string, failed *Error, err error, n int) []DiscardedPresentation {
	d := DiscardedPresentation{CredentialQueryID: queryID, Code: failed.Reason(), Reason: failed.Reason().description(), Err: err}
	out := make([]DiscardedPresentation, n)
	for i := range out {
		out[i] = d
	}
	return out
}

// sdjwtvcSignedPart is what identifies the credential an SD-JWT
// presentation carries: its Issuer-signed JWT's signing input (header
// and payload), which the holder can't change. Not the whole JWT: an
// ECDSA signature has another encoding that verifies too, so the same
// credential can be sent with different signature bytes. Disclosures
// and the KB-JWT are the holder's to vary.
func sdjwtvcSignedPart(compact string) []byte {
	issuerJWT, _, _ := strings.Cut(compact, "~")
	if i := strings.LastIndexByte(issuerJWT, '.'); i >= 0 {
		issuerJWT = issuerJWT[:i]
	}
	return []byte(issuerJWT)
}

// discardedError is a Credential Query all of whose presentations
// failed verification: VerifyResponse discards them, and reports the
// first's error only if the rest of the response doesn't answer the
// query.
// keepCompleteOptions is result and verified without the credentials
// of queries no credential set option they're part of verified in
// full: discarding one presentation of an option leaves the option
// unanswered, and the others in it answering nothing. Each of those is
// discarded, as ReasonNotAnswered.
func keepCompleteOptions(q dcql.Query, result VerifyResponseResult, verified map[string]bool) (VerifyResponseResult, map[string]bool) {
	kept := make(map[string]bool, len(verified))
	for _, set := range q.CredentialSets {
		for _, option := range set.Options {
			if !slices.ContainsFunc(option, func(id string) bool { return !verified[id] }) {
				for _, id := range option {
					kept[id] = true
				}
			}
		}
	}
	credentials := result.Credentials[:0:0]
	for _, vc := range result.Credentials {
		if kept[vc.CredentialQueryID] {
			credentials = append(credentials, vc)
			continue
		}
		result.Discarded = append(result.Discarded, DiscardedPresentation{
			CredentialQueryID: vc.CredentialQueryID, Code: ReasonNotAnswered, Reason: ReasonNotAnswered.description(),
			Err: newError(ReasonNotAnswered, "its credential set option lost a discarded presentation", nil),
		})
	}
	result.Credentials = credentials
	return result, kept
}

type discardedError struct{ err error }

func (e *discardedError) Error() string { return e.err.Error() }
func (e *discardedError) Unwrap() error { return e.err }

func (v *Verifier) verifySDJWTVCPresentation(ctx context.Context, cq dcql.CredentialQuery, compact string, req VerifyResponseRequest) (map[string]any, *anchoredChain, error) {
	if req.IssuerKeys == nil {
		return nil, nil, fmt.Errorf("dependencies.issuer_keys is required for a %q credential query — see X5CIssuerKeyResolver for a ready-made implementation backed by a trust anchor pool", sdjwtvc.CredentialFormat)
	}
	// Only the Issuer-signed JWT is read before its key is resolved;
	// the Disclosures are parsed once, by sdjwtvc.VerifyPresentation,
	// after the JWT's signature verifies (RFC 9901 §7.1).
	issuerJWT, _, found := strings.Cut(compact, "~")
	if !found {
		return nil, nil, newError(ReasonMalformed, "parse presentation", errors.New("not an SD-JWT (no '~' separator)"))
	}
	if err := req.answer.identify(cq.ID, sdjwtvcSignedPart(compact)); err != nil {
		return nil, nil, err
	}
	header, rawPayload, err := jose.DecodeUnverified(issuerJWT)
	if err != nil {
		return nil, nil, newError(ReasonMalformed, "decode issuer jwt", err)
	}
	var payload map[string]any
	if err := strictjson.Unmarshal(rawPayload, &payload); err != nil {
		return nil, nil, newError(ReasonMalformed, "unmarshal issuer jwt payload", err)
	}

	// X5CIssuerKeyResolver verifies the x5c header once for both the
	// key and the issuer chain, after checking the Issuer-signed JWT's
	// signature with the x5c leaf's key, so a genuine chain replayed
	// under another signature costs no chain check; any other resolver
	// is asked for each. That check, kept in proof, is the one
	// sdjwtvc.VerifyPresentation would make again once the leaf's key is
	// trusted: proof.For hands it over instead.
	var (
		issuerPub    crypto.PublicKey
		issuerAlg    oid4vci.JOSEAlg
		issuerChains [][]*x509.Certificate
		proof        *jose.Proof
	)
	x5c, resolvesBoth := x5cResolver(req.IssuerKeys)
	if resolvesBoth {
		signed := func(pub crypto.PublicKey) error {
			alg, err := jose.AlgForKeyAndHeader(pub, header)
			if err != nil {
				return nil
			}
			proof, err = jose.VerifyProof(alg, pub, issuerJWT)
			return err
		}
		issuerPub, issuerAlg, issuerChains, err = x5c.resolveIssuerKeyAndChains(ctx, req.chains, header, payload, signed)
	} else {
		issuerPub, issuerAlg, err = req.IssuerKeys.ResolveIssuerKey(ctx, header, payload)
	}
	if errors.As(err, new(*issuerSignatureError)) {
		return nil, nil, newError(ReasonInvalidCredential, "verify issuer signature", err)
	}
	if err != nil {
		return nil, nil, newError(ReasonUntrustedIssuer, "resolve issuer key", err)
	}

	// A credential bound to a key is presented with a KB-JWT whatever
	// the query asks (HAIP 1.0 §6.1.1.1: "If the credential has
	// cryptographic holder binding, a KB-JWT ... MUST always be present
	// when presenting an SD-JWT VC"), and that KB-JWT is verified: one
	// left unchecked could be replayed from another presentation.
	_, bound := payload["cnf"]
	if !bound && !strings.HasSuffix(compact, "~") {
		return nil, nil, newError(ReasonMalformed, "unbound credential carries a key binding component", nil)
	}
	requireHolderBinding := cq.RequiresCryptographicHolderBinding() || bound
	keyBindingRequirement := sdjwtvc.KeyBindingNotRequired
	var holderPub crypto.PublicKey
	var holderAlg jose.Alg
	if requireHolderBinding {
		keyBindingRequirement = sdjwtvc.KeyBindingRequired
		holderPub, holderAlg, err = holderPublicKeyFromCNF(payload["cnf"], keyBindingHeader(compact))
		if err != nil {
			return nil, nil, newError(ReasonHolderBinding, "resolve holder binding key", err)
		}
	}

	if err := v.checkSDJWTAlgorithms(issuerAlg, holderAlg); err != nil {
		return nil, nil, err
	}

	verified, err := sdjwtvc.VerifyPresentation(compact, proof.For(issuerPub, issuerAlg), issuerAlg, sdjwtvc.VerifyOptions{
		RequireKeyBinding:  keyBindingRequirement,
		HolderPublicKey:    holderPub,
		KeyBindingAlg:      holderAlg,
		ExpectedAudience:   v.expectedAudience(req.Origin),
		CredentialAudience: v.expectedAudience(req.Origin),
		ExpectedNonce:      req.ExpectedNonce,
		MaxKeyBindingAge:   req.MaxKeyBindingAge,
		Clock:              req.Clock,
		MaxClockSkew:       req.MaxClockSkew,
	})
	if err != nil {
		reason := ReasonInvalidCredential
		if errors.Is(err, sdjwtvc.ErrKeyBinding) {
			reason = ReasonHolderBinding
		}
		if errors.Is(err, sdjwtvc.ErrNotThisRequest) {
			return nil, nil, newError(reason, "verify", fmt.Errorf("%w: %w", errNotThisRequest, err))
		}
		return nil, nil, newError(reason, "verify", err)
	}
	claims, pres := verified.Payload, verified.Presentation

	allowed, err := cq.SatisfiedSDJWTVCPresentationPaths(claims)
	if err != nil {
		return nil, nil, newError(ReasonNotAnswered, "satisfied by sdjwtvc claims", err)
	}
	if !req.AllowUnrequestedClaims {
		if err := checkRequestedDisclosures(allowed, payload, pres.Disclosures); err != nil {
			return nil, nil, err
		}
	}

	// The resolver's verified path, where it gives one: the header's x5c
	// can carry certificates that aren't on it. Otherwise the header's
	// chain, and only where it's the key that verified the credential: a
	// header can carry anyone's public chain, and has no anchor.
	var chain [][]byte
	var anchor []byte
	if resolvesBoth {
		chain, anchor = verifiedPath(issuerChains, issuerPub)
	} else if chainResolver, ok := sdJWTVCChainResolver(req.IssuerKeys); ok {
		chains, err := resolveWrappedIssuerChains(ctx, req, chainResolver, header, payload)
		if err != nil {
			return nil, nil, newError(ReasonUntrustedIssuer, "resolve issuer chain", err)
		}
		chain, anchor = verifiedPath(chains, issuerPub)
		if len(anchor) == 0 && IssuerRootsConfinedToTypes(req.IssuerKeys, nil) {
			return nil, nil, newError(ReasonUntrustedIssuer, "resolved key does not match the type's verified issuer path", nil)
		}
	} else {
		headerChain, _ := certchain.X5CDERsFromHeader(header)
		chain = keyBoundChain(headerChain, issuerPub)
	}
	if len(cq.TrustedAuthorities) > 0 {
		if err := req.TrustedAuthorities.CheckTrustedAuthorities(ctx, cq.TrustedAuthorities, chain); err != nil {
			return nil, nil, newError(ReasonUntrustedIssuer, errCategoryTrustedAuthorities, err)
		}
	}
	return claims, &anchoredChain{chain, anchor}, nil
}

// resolveWrappedIssuerChains is the issuer chains of chainResolver, the
// SDJWTVCIssuerChainResolver req.IssuerKeys is or wraps, for the
// credential whose Issuer-signed JWT has header and payload. An
// X5CIssuerKeyResolver reached through Unwrap resolves them with the
// credential, so that RootsByVCT can choose its anchors by its vct; any
// other resolver is asked for the header's.
func resolveWrappedIssuerChains(ctx context.Context, req VerifyResponseRequest, chainResolver SDJWTVCIssuerChainResolver, header, payload map[string]any) ([][]*x509.Certificate, error) {
	if x5c, ok := x5cResolver(chainResolver); ok {
		// The signature was checked with the wrapper's key, and only a
		// path whose leaf has that key is kept (verifiedPath).
		_, _, chains, err := x5c.resolveIssuerKeyAndChains(ctx, req.chains, header, payload, nil)
		return chains, err
	}
	return chainResolver.ResolveIssuerChains(ctx, header)
}

// checkRequestedDisclosures refuses an SD-JWT VC presentation of
// payload (its Issuer-signed JWT's, before disclosures are resolved)
// with any of disclosures that allowed, the claims paths of the
// query's claim_sets options the presentation satisfies
// (dcql.CredentialQuery.SatisfiedSDJWTVCPresentationPaths), don't
// select — the ones the Wallet would have sent
// (sdjwtvc.SelectDisclosuresAt) — but with an array index widened to
// every element: the presentation's indices count only the elements it
// discloses (see AllowUnrequestedClaims).
func checkRequestedDisclosures(allowed []dcql.Path, payload map[string]any, disclosures []sdjwtvc.Disclosure) error {
	hashAlg, err := sdjwtvc.PayloadHashAlg(payload, sdjwtvc.DefaultHashAlg)
	if err != nil {
		return newError(ReasonInvalidCredential, "hash algorithm", err)
	}
	paths := make([][]any, len(allowed))
	for i, path := range allowed {
		paths[i] = make([]any, len(path))
		for j, elem := range path {
			if elem.IsKey() {
				paths[i][j] = elem.Key()
			}
		}
	}
	selected, err := sdjwtvc.SelectDisclosuresAt(payload, hashAlg, disclosures, paths)
	if err != nil {
		return newError(ReasonNotAnswered, "select requested disclosures", err)
	}
	requested := make(map[string]bool, len(selected))
	for _, d := range selected {
		digest, err := d.Digest(hashAlg)
		if err != nil {
			return newError(ReasonMalformed, "disclosure digest", err)
		}
		requested[digest] = true
	}
	var unrequested []string
	for _, d := range disclosures {
		digest, err := d.Digest(hashAlg)
		if err != nil {
			return newError(ReasonMalformed, "disclosure digest", err)
		}
		if !requested[digest] {
			name := strconv.Quote(d.Name)
			if d.IsArrayElement() {
				name = "an array element"
			}
			unrequested = append(unrequested, name)
		}
	}
	if len(unrequested) > 0 {
		return newError(ReasonUnrequestedClaims, fmt.Sprintf("the presentation discloses claims the query didn't ask for: %s", strings.Join(unrequested, ", ")), nil)
	}
	return nil
}

// checkRequestedElements refuses an mdoc presentation disclosing a data
// element that allowed, the claims paths of the query's claim_sets
// options the presentation satisfies
// (dcql.CredentialQuery.SatisfiedMdocClaimPaths), don't name.
func checkRequestedElements(allowed []dcql.Path, disclosed map[string]map[string]any) error {
	requested := make(map[[2]string]bool, len(allowed))
	for _, path := range allowed {
		if namespace, element, ok := path.MdocNamespaceAndElement(); ok {
			requested[[2]string{namespace, element}] = true
		}
	}
	var unrequested []string
	for namespace, elements := range disclosed {
		for element := range elements {
			if !requested[[2]string{namespace, element}] {
				unrequested = append(unrequested, strconv.Quote(namespace+"/"+element))
			}
		}
	}
	if len(unrequested) > 0 {
		slices.Sort(unrequested)
		return newError(ReasonUnrequestedClaims, fmt.Sprintf("the presentation discloses data elements the query didn't ask for: %s", strings.Join(unrequested, ", ")), nil)
	}
	return nil
}

// expectedAudience returns the audience a Presentation's own Holder
// Binding proof must be signed for: this Verifier's own Client
// Identifier for a redirect-flow response, or origin (Appendix A.4's
// own "origin:"-prefixed value) for a DC API one.
func (v *Verifier) expectedAudience(origin string) string {
	if origin != "" {
		return "origin:" + origin
	}
	return v.clientID
}

// verifyMdocPresentation verifies one "mso_mdoc" Presentation —
// base64url-decoded into an oid4vpmdoc.Document — and returns its own
// disclosed IssuerSigned namespaces as
// map[string]any{namespace: map[string]any{element: value}}.
//
// DeviceAuthMAC (§12.4.5) isn't supported: it needs an EReaderKey for
// ECDH agreement, but OID4VP's own redirect-flow SessionTranscript
// (Appendix B.2.6.1) always sets EReaderKeyBytes to null — there is no
// in-band reader ephemeral key to agree a MAC key from, so only
// DeviceAuthSignature (§12.4.6, ECDSA/EdDSA) is meaningful here.
//
// The IssuerAuth payload, the issuer-signed Mobile Security Object,
// identifies the credential (answerLog.identify): the holder can't
// change it, unlike IssuerAuth's unprotected header, or its signature's
// encoding.
func (v *Verifier) verifyMdocPresentation(ctx context.Context, cq dcql.CredentialQuery, presented string, req VerifyResponseRequest) (map[string]any, mdoc.VerifiedMSO, *anchoredChain, error) {
	if req.MdocIssuerKeys == nil {
		return nil, mdoc.VerifiedMSO{}, nil, fmt.Errorf("dependencies.mdoc_issuer_keys is required for a %q credential query — see X5ChainIssuerKeyResolver for a ready-made implementation backed by a trust anchor pool", mdoc.CredentialFormat)
	}
	if req.ResponseEncryptionKey == nil {
		return nil, mdoc.VerifiedMSO{}, nil, fmt.Errorf("response_encryption_key is required for a %q credential query", mdoc.CredentialFormat)
	}

	// Strictly: one DeviceResponse has one encoding (b64url).
	raw, err := b64url.Encoding{}.DecodeString(presented)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonMalformed, "decode device response", err)
	}
	doc, err := oid4vpmdoc.UnmarshalDeviceResponse(raw)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonMalformed, "unmarshal device response", err)
	}

	protected, unprotected, msoBytes, err := cose.DecodeUnverified(doc.IssuerSigned.IssuerAuth)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonMalformed, "decode issuer auth", err)
	}
	if err := req.answer.identify(cq.ID, msoBytes); err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, err
	}
	// The x5chain is normally in the unprotected header (ISO/IEC 18013-5
	// §12.3.4), so the holder chooses it: any chain to a trusted anchor
	// whose leaf certifies the key that signed the MSO. Every decision
	// made on the chain — the anchors for the doctype, the document
	// signer checks, issuer authorization, trusted_authorities, the
	// status list's signer — is made on the one path CheckMdocIssuer
	// verified, so the holder can only pick among CAs that each certified
	// this same key, each of which vouches for it under the trust
	// configuration. The doctype, claims and status reference are in the
	// signed MSO, and a status list fetched from it is signed under the
	// issuer's own CA: one bound to another chain fails closed.
	// Accepting a chain only from the protected header would refuse
	// conforming mdocs.
	//
	// An X5ChainIssuerKeyResolver's chain is verified after IssuerAuth's
	// signature is checked with the x5chain leaf's key, so a genuine
	// chain replayed under another signature costs no chain check. That
	// check, kept in proof, is the one mdoc.Verify would make again once
	// the leaf's key is trusted: proof.For hands it over instead.
	var proof *cose.Proof
	issuer, err := resolveMdocIssuer(ctx, req.chains, req.MdocIssuerKeys, cose.X5ChainOf(protected, unprotected), doc.DocType, issuerAuthSigned(doc.IssuerSigned.IssuerAuth, &proof))
	if errors.As(err, new(*issuerSignatureError)) {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonInvalidCredential, "verify issuer signed", err)
	}
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonUntrustedIssuer, "resolve issuer key", err)
	}

	verified, err := mdoc.Verify(doc.IssuerSigned, doc.DocType, proof.For(issuer.Key, issuer.Alg), issuer.Alg, mdoc.VerifyOptions{Clock: req.Clock, MaxClockSkew: req.MaxClockSkew})
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonInvalidCredential, "verify issuer signed", err)
	}
	chain, anchor, err := issuer.CheckAnchored(ctx, verified)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonUntrustedIssuer, "check document signer", err)
	}

	thumbprintBytes, err := jwk.Thumbprint(req.ResponseEncryptionKey)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, fmt.Errorf("response encryption key: %w", err)
	}
	sessionTranscriptBytes, err := v.buildMdocSessionTranscriptBytes(req, thumbprintBytes)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, fmt.Errorf("build session transcript: %w", err)
	}

	if doc.DeviceSigned.AuthType != mdoc.DeviceAuthSignature {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonHolderBinding, fmt.Sprintf("device authentication type %d is not supported (see verifyMdocPresentation's own doc comment)", doc.DeviceSigned.AuthType), nil)
	}
	deviceAlg, err := mdocAlgForKey(verified.DeviceKey)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonHolderBinding, "device key", err)
	}
	if err := v.checkMdocAlgorithms(issuer.Alg, deviceAlg, issuer.Key, verified.DeviceKey); err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, err
	}
	if err := mdocauth.VerifySignature(doc.DeviceSigned, verified, deviceAlg, sessionTranscriptBytes); err != nil {
		if errors.As(err, new(*mdocauth.AuthenticationError)) {
			// The signature binds the response to this request's nonce and client_id or origin.
			return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonHolderBinding, "verify device signature", fmt.Errorf("%w: %w", errNotThisRequest, err))
		}
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonHolderBinding, "check key authorizations", err)
	}

	values, err := doc.IssuerSigned.ClaimValuesForMatching()
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonNotAnswered, "mdoc claim values", err)
	}
	allowed, err := cq.SatisfiedMdocClaimPaths(verified.DocType, values)
	if err != nil {
		return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonNotAnswered, "satisfied by mdoc claims", err)
	}
	if !req.AllowUnrequestedClaims {
		if err := checkRequestedElements(allowed, verified.NameSpaces); err != nil {
			return nil, mdoc.VerifiedMSO{}, nil, err
		}
	}

	if len(cq.TrustedAuthorities) > 0 {
		if err := req.TrustedAuthorities.CheckTrustedAuthorities(ctx, cq.TrustedAuthorities, chain); err != nil {
			return nil, mdoc.VerifiedMSO{}, nil, newError(ReasonUntrustedIssuer, errCategoryTrustedAuthorities, err)
		}
	}

	claims := make(map[string]any, len(verified.NameSpaces))
	for namespace, elements := range verified.NameSpaces {
		claims[namespace] = elements
	}
	return claims, verified, &anchoredChain{chain, anchor}, nil
}

// buildMdocSessionTranscriptBytes rebuilds SessionTranscriptBytes
// exactly as the Wallet did: the redirect flow's own Handover
// (Appendix B.2.6.1) when req.Origin is empty, the DC API flow's own
// Handover (Appendix B.2.6.2) otherwise.
func (v *Verifier) buildMdocSessionTranscriptBytes(req VerifyResponseRequest, thumbprintBytes []byte) ([]byte, error) {
	if req.Origin != "" {
		return oid4vpmdoc.BuildDCAPISessionTranscriptBytes(oid4vpmdoc.DCAPIHandoverParams{
			Origin: req.Origin, Nonce: req.ExpectedNonce, ResponseEncryptionJWKThumbprint: thumbprintBytes,
		})
	}
	return oid4vpmdoc.BuildSessionTranscriptBytes(oid4vpmdoc.HandoverParams{
		ClientID: v.clientID, Nonce: req.ExpectedNonce, ResponseURI: v.cfg.ResponseURI.String(),
		ResponseEncryptionJWKThumbprint: thumbprintBytes,
	})
}

// mdocAlgForKey derives the mdoc COSE algorithm from a public key's
// own Go type — the same "derive alg from the already-trusted key,
// never from an unverified wire claim" discipline holderPublicKeyFromCNF
// applies for "dc+sd-jwt", used both for the mdoc authentication
// (device) key and X5ChainIssuerKeyResolver's own resolved issuer key.
func mdocAlgForKey(pub crypto.PublicKey) (cose.Alg, error) {
	return cose.AlgForKey(pub)
}

// holderPublicKeyFromCNF derives the Holder Binding key from an
// already-cryptographically-verified Issuer JWT payload's own "cnf"
// claim (RFC 7800), and the algorithm that key takes (jose.AlgForKey)
// — for an Ed25519 key, spelled as kbHeader, the Key Binding JWT's own
// header, spells it, EdDSA or Ed25519 (jose.AlgForKeyAndHeader), as
// the Issuer-signed JWT's algorithm is. This is the only source of
// that key VerifyResponse ever uses — see verifySDJWTVCPresentation's
// own doc comment for why accepting it from anywhere else would make
// the binding check meaningless.
func holderPublicKeyFromCNF(cnf any, kbHeader map[string]any) (crypto.PublicKey, jose.Alg, error) {
	cnfObj, ok := cnf.(map[string]any)
	if !ok {
		return nil, "", fmt.Errorf("credential carries no cnf claim")
	}
	rawJWK, ok := cnfObj["jwk"]
	if !ok {
		return nil, "", fmt.Errorf("cnf claim carries no jwk member")
	}
	jwkJSON, err := json.Marshal(rawJWK)
	if err != nil {
		return nil, "", fmt.Errorf("marshal cnf.jwk: %w", err)
	}
	pub, err := jwk.ParsePublicKey(jwkJSON)
	if err != nil {
		return nil, "", fmt.Errorf("parse cnf.jwk: %w", err)
	}
	alg, err := jose.AlgForKeyAndHeader(pub, kbHeader)
	if err != nil {
		return nil, "", err
	}
	return pub, alg, nil
}

// keyBindingHeader is the JOSE header of compact's Key Binding JWT,
// the part after its last "~", decoded but unverified, or nil where
// there's none or it doesn't decode, which sdjwtvc.VerifyPresentation
// then refuses. It's read before verification only to pick, of
// Ed25519's two identifiers, the one the holder signed under
// (holderPublicKeyFromCNF); the algorithm itself comes from the
// verified cnf key.
func keyBindingHeader(compact string) map[string]any {
	i := strings.LastIndexByte(compact, '~')
	if i < 0 || i == len(compact)-1 {
		return nil
	}
	header, _, err := jose.DecodeUnverified(compact[i+1:])
	if err != nil {
		return nil
	}
	return header
}

// errNotThisRequest marks a presentation that isn't bound to this
// request's nonce and audience, which refuses the whole response
// (§14.1.2), not just it.
var errNotThisRequest = errors.New("a presentation isn't bound to this request")

// MaxPresentationsPerQuery bounds how many presentations a response may
// carry for one credential query, under multiple.
const MaxPresentationsPerQuery = 32
