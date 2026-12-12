package issuer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.idfoundry.dev/oid4vcgo"
)

// credentialOfferReferenceEntropyBytes sets how much randomness backs
// a by-reference offer's Reference. 256 bits, matching this package's
// own c_nonce entropy choice (see nonceEntropyBytes) and FAPIgo's
// request_uri reference.
const credentialOfferReferenceEntropyBytes = 32

// credentialOfferScheme is the custom URI scheme a Wallet registers to
// handle a Credential Offer deep link (§4.1.2, Appendix G.7.1).
const credentialOfferScheme = "openid-credential-offer://" //nolint:gosec // a URI scheme, not a credential

// CreateCredentialOfferRequest is the input to CreateCredentialOffer.
type CreateCredentialOfferRequest struct {
	// CredentialConfigurationIDs is REQUIRED — see
	// oid4vci.CredentialOffer.CredentialConfigurationIDs' own doc comment.
	CredentialConfigurationIDs []string

	// Grants is OPTIONAL — see oid4vci.Grants' own doc comment.
	Grants *oid4vci.Grants

	// ByReference, when true, has CreateCredentialOffer store the
	// offer and return a credential_offer_uri reference (§4.1.3)
	// instead of embedding it by value — appropriate for a QR code,
	// where a by-value offer's size is often impractical. Requires
	// Config.CredentialOfferEndpoint and Dependencies.CredentialOffers
	// to be configured.
	ByReference bool
}

// CredentialOfferResult is returned by a successful CreateCredentialOffer.
// Its fields contain bearer secrets. Logging the result through fmt or as a
// slog value redacts those fields. Use [CredentialOfferResult.OfferID] to
// correlate a by-reference offer. Exclude the raw fields and Credential Offer
// Endpoint request path from application and edge logs.
type CredentialOfferResult struct {
	// Offer is the Credential Offer object itself.
	Offer oid4vci.CredentialOffer

	// URI is the complete deep-link URI (the openid-credential-offer
	// custom scheme, §4.1.2) a caller can render as a link or encode
	// into a QR code. It carries either a credential_offer (by value)
	// or credential_offer_uri (by reference) query parameter, matching
	// whether CreateCredentialOfferRequest.ByReference was set.
	URI string

	// Reference is the opaque lookup key GetCredentialOffer accepts —
	// set only when ByReference was requested, "" otherwise. URI
	// already embeds this value; Reference is exposed separately for
	// a caller that needs to look up a stored offer without
	// re-parsing URI.
	Reference string
}

// OfferID returns a logging identifier derived from the by-reference offer's
// random lookup key. The prefix distinguishes it from a redeemable reference.
// A by-value offer has no reference and returns the empty string.
func (r CredentialOfferResult) OfferID() string {
	if r.Reference == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(r.Reference))
	return "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// CredentialOfferIDFromRequest returns the same logging identifier as
// [CredentialOfferResult.OfferID] for a request to this issuer's configured
// Credential Offer Endpoint. It returns "" for other paths and malformed
// references. It uses only the URL path and does not look up the offer.
func (iss *Issuer) CredentialOfferIDFromRequest(r *http.Request) string {
	return CredentialOfferResult{Reference: iss.offerReferenceFromRequest(r)}.OfferID()
}

func (iss *Issuer) offerReferenceFromRequest(r *http.Request) string {
	if r == nil || r.URL == nil || iss.cfg.CredentialOfferEndpoint.IsZero() {
		return ""
	}
	base := iss.cfg.CredentialOfferEndpoint.URL()
	prefix := strings.TrimSuffix(base.JoinPath().EscapedPath(), "/") + "/"
	segment, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix)
	size := base64.RawURLEncoding.EncodedLen(credentialOfferReferenceEntropyBytes)
	if !ok || len(segment) < size || len(segment) > 3*size {
		return ""
	}
	reference, err := url.PathUnescape(segment)
	if err != nil || !validOfferReference(reference) {
		return ""
	}
	return reference
}

// String renders a credential offer for logs.
func (r CredentialOfferResult) String() string {
	if id := r.OfferID(); id != "" {
		return "CredentialOfferResult{offer_id=" + id + "}"
	}
	return "CredentialOfferResult{redacted}"
}

// Format applies fmt verbs, including %#v, to the redacted representation.
func (r CredentialOfferResult) Format(state fmt.State, verb rune) {
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), r.String())
}

// LogValue records the offer ID for a by-reference offer and a redaction
// marker for a by-value offer.
func (r CredentialOfferResult) LogValue() slog.Value {
	if id := r.OfferID(); id != "" {
		return slog.GroupValue(slog.String("offer_id", id))
	}
	return slog.StringValue(r.String())
}

// CreateCredentialOffer builds a Credential Offer (§4.1) from req,
// validates it against Config, and returns it either embedded by value
// in a deep-link URI or, when req.ByReference is set, stored and
// referenced by a credential_offer_uri deep-link URI.
//
// A grant's pre-authorized_code and issuer_state are the caller's. The
// JSON-encoded issuer_state must fit within oid4vci.MaxIssuerStateBytes.
// For a pre-authorized code grant, prefer CreatePreAuthorizedOffer,
// which generates the code and stores its record too: an offer built
// here asks for whatever Transaction Code its tx_code says, while
// redemption checks the one the stored record holds, so the two must
// agree. Under AssuranceProduction it refuses a pre-authorized code
// grant: use CreatePreAuthorizedOffer.
func (iss *Issuer) CreateCredentialOffer(ctx context.Context, req CreateCredentialOfferRequest) (out CredentialOfferResult, err error) {
	defer func() { iss.audit(ctx, AuditEventCreateCredentialOffer, "", err) }()
	if iss.cfg.Assurance == AssuranceProduction && req.Grants != nil && req.Grants.PreAuthorizedCode != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create credential offer: a pre-authorized code grant needs CreatePreAuthorizedOffer under AssuranceProduction, so the offer's tx_code and the stored record's agree")
	}
	return iss.createCredentialOffer(ctx, req, time.Time{})
}

// createCredentialOffer is CreateCredentialOffer without the production
// check, for CreatePreAuthorizedOffer.
func (iss *Issuer) createCredentialOffer(ctx context.Context, req CreateCredentialOfferRequest, deadline time.Time) (CredentialOfferResult, error) {
	offer := oid4vci.CredentialOffer{
		CredentialIssuer:           iss.cfg.Issuer.String(),
		CredentialConfigurationIDs: req.CredentialConfigurationIDs,
		Grants:                     req.Grants,
	}
	if err := validateCredentialOffer(offer, iss.cfg); err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create credential offer: %w", err)
	}

	if !req.ByReference {
		uri, err := credentialOfferURIByValue(offer)
		if err != nil {
			return CredentialOfferResult{}, fmt.Errorf("issuer: create credential offer: %w", err)
		}
		return CredentialOfferResult{Offer: offer, URI: uri}, nil
	}
	return iss.createCredentialOfferByReference(ctx, offer, deadline)
}

func (iss *Issuer) createCredentialOfferByReference(ctx context.Context, offer oid4vci.CredentialOffer, deadline time.Time) (CredentialOfferResult, error) {
	if iss.cfg.CredentialOfferEndpoint.IsZero() {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create credential offer: credential_offer_endpoint is not configured")
	}

	reference, err := iss.generateCredentialOfferReference()
	if err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create credential offer: %w", err)
	}

	expires := iss.deps.Clock.Now().Add(iss.cfg.Limits.CredentialOfferLifetime)
	if !deadline.IsZero() && deadline.Before(expires) {
		expires = deadline
	}
	legacy, err := iss.legacyOfferWrite(expires)
	if err != nil {
		return CredentialOfferResult{}, err
	}
	storeKey := CredentialOfferStoreKey(reference)
	if legacy {
		storeKey = reference
	}
	if err := iss.deps.CredentialOffers.Store(ctx, CredentialOfferRecord{
		Reference: storeKey,
		Offer:     offer,
		ExpiresAt: expires,
	}); err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create credential offer: persist offer: %w", err)
	}

	base := iss.cfg.CredentialOfferEndpoint.URL()
	offerURL := (&base).JoinPath(reference).String()
	uri := credentialOfferScheme + "?credential_offer_uri=" + url.QueryEscape(offerURL)
	return CredentialOfferResult{Offer: offer, URI: uri, Reference: reference}, nil
}

func credentialOfferURIByValue(offer oid4vci.CredentialOffer) (string, error) {
	uri, err := offer.AppendToURL(credentialOfferScheme)
	if err != nil {
		return "", fmt.Errorf("encode credential offer: %w", err)
	}
	return uri, nil
}

func (iss *Issuer) generateCredentialOfferReference() (string, error) {
	raw := make([]byte, credentialOfferReferenceEntropyBytes)
	if _, err := io.ReadFull(iss.deps.Random, raw); err != nil {
		return "", fmt.Errorf("generate reference: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// GetCredentialOffer retrieves a previously stored Credential Offer by
// its Reference (CredentialOfferResult.Reference, or the last path
// segment of the credential_offer_uri CreateCredentialOffer returned)
// — the domain logic behind the HTTP GET request §4.1.3 has the Wallet
// make when dereferencing a by-reference offer. Returns an error if
// reference is unknown or has expired.
func (iss *Issuer) GetCredentialOffer(ctx context.Context, reference string) (out oid4vci.CredentialOffer, err error) {
	defer func() { iss.audit(ctx, AuditEventGetCredentialOffer, "", err) }()
	if iss.deps.CredentialOffers == nil {
		return oid4vci.CredentialOffer{}, fmt.Errorf("issuer: get credential offer: credential offers are not configured")
	}
	record, err := iss.storedOffer(ctx, reference)
	if err != nil {
		return oid4vci.CredentialOffer{}, fmt.Errorf("issuer: get credential offer: %w", err)
	}
	if !iss.deps.Clock.Now().Before(record.ExpiresAt) {
		return oid4vci.CredentialOffer{}, fmt.Errorf("issuer: get credential offer: reference has expired")
	}
	return record.Offer, nil
}

// RevokeCredentialOffer invalidates the outstanding code of this issuer's
// by-reference offer when the pre-authorized code is its only grant. It also
// invalidates the code in copies a wallet already fetched.
// Pass [CredentialOfferResult.Reference]. The offer record must still be in the
// store, even if its fetch lifetime has ended. Repeating the call is safe.
// Fetches can still return the offer until it expires. Tokens already issued
// have their own revocation lifecycle at the Authorization Server.
func (iss *Issuer) RevokeCredentialOffer(ctx context.Context, reference string) (err error) {
	defer func() { iss.audit(ctx, AuditEventRevokeCredentialOffer, "", err) }()
	if iss.deps.CredentialOffers == nil || iss.deps.PreAuthorizedCodes == nil {
		return fmt.Errorf("issuer: revoke credential offer: offer and pre-authorized code stores are required")
	}
	if reference == "" {
		return fmt.Errorf("issuer: revoke credential offer: a reference is required")
	}
	record, err := iss.storedOffer(ctx, reference)
	if err != nil {
		return fmt.Errorf("issuer: revoke credential offer: %w", err)
	}
	grants := record.Offer.Grants
	if grants == nil || grants.AuthorizationCode != nil || grants.PreAuthorizedCode == nil || grants.PreAuthorizedCode.PreAuthorizedCode == "" {
		return fmt.Errorf("issuer: revoke credential offer: a pre-authorized code must be the only grant")
	}
	if err := iss.invalidateOfferCode(ctx, grants.PreAuthorizedCode.AuthorizationServer, grants.PreAuthorizedCode.PreAuthorizedCode); err != nil {
		return fmt.Errorf("issuer: revoke credential offer: %w", err)
	}
	return nil
}

// WriteCredentialOfferJSON writes offer as a Credential Offer Object
// response to w (§4.1.3: "The response from the Credential Issuer that
// contains a Credential Offer Object MUST use the media type
// application/json") — what an HTTP adapter's GET handler for
// Config.CredentialOfferEndpoint calls after a successful
// GetCredentialOffer. Must be called before anything else writes to w.
// The response is marked Cache-Control: no-store: an offer can carry a
// pre-authorized_code, a bearer secret no cache should keep.
func WriteCredentialOfferJSON(w http.ResponseWriter, offer oid4vci.CredentialOffer) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(offer)
}
