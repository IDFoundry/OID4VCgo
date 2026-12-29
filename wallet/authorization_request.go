package wallet

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/jwtdate"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// requestObjectTyp is the Request Object JWS's own mandatory "typ"
// header value (OID4VP §5, RFC9101) — a Wallet MUST reject one where
// it's missing or has any other value.
const requestObjectTyp = "oauth-authz-req+jwt"

// ParseAuthorizationRequestParams is the input to
// ParseAuthorizationRequestContext. Not to be confused with
// BuildAuthorizationRequest (authorization.go), this package's
// unrelated OID4VCI Authorization Code Flow request builder — this
// file is OID4VP (§5), the Wallet-side counterpart to
// verifier.BuildAuthorizationRequest/ParseDirectPostJWTResponse.
type ParseAuthorizationRequestParams struct {
	// RequestObject is REQUIRED: the raw compact JWS already fetched
	// from request_uri (or otherwise delivered to this Wallet) — this
	// function does no fetching of its own; see its own doc comment
	// for why.
	RequestObject string

	// ClientID is REQUIRED: the "client_id" query parameter this
	// Wallet was invoked with. Checked against both the Request
	// Object's own "client_id" claim and the signing certificate: its
	// own "x509_hash:..." value, or with AcceptX509SANDNS an
	// "x509_san_dns:<DNS name>" one of its dNSName subject alternative
	// names (OpenID4VP 1.0 §5.9.3).
	ClientID string

	// VerifierTrust decides whether to trust the certificate chain the
	// Request Object is signed with (OID4VP §5.9.3). REQUIRED — pass
	// NoVerifierTrust{} to opt out explicitly.
	VerifierTrust VerifierTrust

	// VerifierEndpointPolicy authorizes endpoints of certificate-authenticated presentations.
	VerifierEndpointPolicy VerifierEndpointPolicy

	// AcceptX509SANDNS also accepts the x509_san_dns Client Identifier
	// Prefix (OpenID4VP 1.0 §5.9.3): see Config.AcceptX509SANDNS. A
	// request using it is refused under NoVerifierTrust, which verifies
	// no chain.
	AcceptX509SANDNS bool

	// WalletNonce, when non-empty, is the "wallet_nonce" value this
	// Wallet sent on a POST fetch of request_uri (§5.10) — the
	// Request Object's own "wallet_nonce" claim MUST echo it back
	// (§5.10.1), and ParseAuthorizationRequestContext enforces that. Leave
	// empty for a plain GET fetch.
	WalletNonce string

	// RequestURI is the source of a fetched object, when known.
	RequestURI string

	// AllowLoopbackHTTP additionally accepts an http response_uri on a
	// loopback host, for local development and tests. Otherwise
	// response_uri must be an absolute https URL.
	AllowLoopbackHTTP bool

	// Clock is the clock a Request Object's exp and nbf are checked at,
	// read once; nil means the system clock. (*Wallet).ParseAuthorizationRequest
	// sets it to the Wallet's checked Dependencies.Clock.
	Clock oid4vci.Clock
}

// AuthorizationRequest is a verified Request Object's own relevant
// claims — the Wallet-side counterpart to
// verifier.BuildAuthorizationRequestResult, returned by
// ParseAuthorizationRequestContext instead of built by a Verifier.
type AuthorizationRequest struct {
	// RequestURI is the source of a fetched request object, when known.
	RequestURI  string
	ClientID    string
	ResponseURI string
	Nonce       string
	State       string

	// Query is the request's DCQL query, validated, with each claims
	// query repeating an earlier one dropped, and each "dc+sd-jwt" or
	// "mso_mdoc" credential query's meta reduced to the members its
	// format defines (vct_values, doctype_value): the others are
	// ignored, and matching reads a meta once per held credential.
	Query dcql.Query

	// VerifierCertificate is the Request Object's signing certificate,
	// as ParseAuthorizationRequestParams.VerifierTrust accepted it —
	// e.g. to show the holder who is asking.
	VerifierCertificate *x509.Certificate

	// ResponseEncryptionKey/ResponseEncryptionKeyID are extracted from
	// "client_metadata"'s own "jwks" (§5.1) — a real Verifier only
	// ever sends one genuinely usable key (HAIP's own "one ephemeral
	// response-encryption key per request" shape, see
	// verifier.Config.EncValuesSupported's own doc comment on the
	// building side), but "jwks" is a JWK Set, and RFC 7517 §5 permits
	// (and the OIDF conformance suite's own ignores-unusable-encryption-key
	// module deliberately exercises) additional unrelated/unusable
	// entries a conformant Wallet must skip past — see
	// selectResponseEncryptionKey. Pass both straight through to
	// BuildDirectPostResponseParams.
	ResponseEncryptionKey   *ecdh.PublicKey
	ResponseEncryptionKeyID string

	// ResponseEncryptionEnc is the response JWE content-encryption algorithm.
	// The wallet prefers A256GCM, then A192GCM, then A128GCM among the
	// Verifier's offers. An empty list defaults to A128GCM. A nonempty list
	// must contain a supported algorithm.
	ResponseEncryptionEnc string

	// Origin is set for a DC API request (ParseDCAPIRequestContext): the
	// calling page's or app's origin, as the platform reported it and
	// the request's expected_origins listed it. ResponseURI and State
	// are then empty.
	Origin string

	// VerifierInfo are the request's attestations about the Verifier
	// (verifier_info, OpenID4VP 1.0 §5.11), unverified: check one
	// before relying on it (registration.Registrars.Verify, for a registration).
	VerifierInfo []VerifierInfo

	// VPFormats is the Verifier's client_metadata.vp_formats_supported,
	// nil when it has none: present only credentials it Accepts.
	VPFormats VPFormats
}

// RequestRejectedError carries a protocol refusal that the wallet can
// return to the Verifier. ParseAuthorizationRequestContext verifies the signature
// and client_id before returning this error. Its response fields can be
// passed to BuildDirectPostErrorResponse. For a Digital Credentials API
// request, the error goes back through the platform to the calling origin.
// The platform origin is the only identity binding for an unsigned request.
type RequestRejectedError struct {
	// VerifierCertificate signed the request. RequestURI identifies its source when fetched.
	VerifierCertificate *x509.Certificate
	RequestURI          string
	// Code is the OpenID4VP or OAuth error to report, such as invalid_request,
	// invalid_transaction_data or unsupported_response_type.
	Code string

	// Description is a human-readable detail for the error response's
	// own "error_description".
	Description string

	// State/ResponseURI/ResponseEncryptionKey/ResponseEncryptionKeyID/
	// ResponseEncryptionEnc are AuthorizationRequest's own
	// identically-named fields, extracted from the same now-trusted
	// Request Object.
	State                   string
	ResponseURI             string
	ResponseEncryptionKey   *ecdh.PublicKey
	ResponseEncryptionKeyID string
	ResponseEncryptionEnc   string

	// CancelDCAPI requires the platform to cancel without returning a protocol
	// error. The diagnostic is for the wallet alone (OpenID4VP §15.9.2).
	CancelDCAPI bool

	// op names the function that refused the request, in Error.
	op string
}

func (e *RequestRejectedError) Error() string {
	op := e.op
	if op == "" {
		op = "parse authorization request"
	}
	return fmt.Sprintf("wallet: %s: %s", op, e.Description)
}

// wireRequestObjectPayload is the Request Object JWS's own payload
// (§5.2) — every member a caller might need, plus two checked only to
// reject: RedirectURI and TransactionData are never acted on (this
// function only ever supports a direct_post(.jwt) response via
// ResponseURI, and recognizes no transaction_data type at all), but
// their presence still causes ParseAuthorizationRequestContext to refuse the
// request rather than silently ignore them and let a caller proceed —
// confirmed live against the OIDF conformance suite's own
// negative-test-redirect-uri-with-direct-post/
// negative-test-unknown-transaction-data-type modules, which caught
// an earlier version of this logic calling response_uri anyway.
type wireRequestObjectPayload struct {
	ClientID        string            `json:"client_id"`
	ResponseURI     string            `json:"response_uri"`
	RedirectURI     string            `json:"redirect_uri"`
	Nonce           string            `json:"nonce"`
	State           string            `json:"state"`
	DCQLQuery       dcql.Query        `json:"dcql_query"`
	ClientMetadata  json.RawMessage   `json:"client_metadata"`
	TransactionData []json.RawMessage `json:"transaction_data"`
	WalletNonce     string            `json:"wallet_nonce"`
	ResponseType    string            `json:"response_type"`
	ResponseMode    string            `json:"response_mode"`
	ExpectedOrigins []string          `json:"expected_origins"`
	VerifierInfo    json.RawMessage   `json:"verifier_info"`
	Aud             json.RawMessage   `json:"aud"`
	Exp             *float64          `json:"exp"`
	Nbf             *float64          `json:"nbf"`
}

// vpTokenResponseType is the only response_type either parser accepts:
// a Request Object asking for anything else (an authorization code, an
// ID Token too) isn't one this Wallet can answer (OID4VP §5.4).
const vpTokenResponseType = "vp_token"

// directPostJWTResponseMode is the only Response Mode the redirect flow
// accepts: HAIP 1.0 §5.1 requires the encrypted response.
const directPostJWTResponseMode = "direct_post.jwt"

type wireClientMetadata struct {
	Jwks struct {
		Keys []json.RawMessage `json:"keys"`
	} `json:"jwks"`
	EncValuesSupported []string `json:"encrypted_response_enc_values_supported"`
}

type wireJWKKid struct {
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`
}

// ParseAuthorizationRequestContext validates the certificate chain in
// params.RequestObject's "x5c" header with params.VerifierTrust (OID4VP
// §5.9.3), verifies the JWS signature against its leaf (RFC9101 §5,
// matching verifier.BuildAuthorizationRequest's own signed-JAR
// convention on the building side), checks params.ClientID is bound to
// that leaf (its SHA-256 hash for "x509_hash:...", one of its dNSName
// subject alternative names for "x509_san_dns:..." with
// params.AcceptX509SANDNS), and decodes the verified payload. When
// params.WalletNonce is non-empty, the returned Request Object's own
// "wallet_nonce" claim MUST echo it back (§5.10.1) — this is checked
// here, not left to the caller, since a missing/mismatched echo means
// the object wasn't actually built fresh for this fetch and processing
// MUST terminate.
//
// This function does no fetching of its own — transport (GET vs. POST
// with a fresh wallet_nonce, §5.10) is the caller's own job, the same
// "protocol logic here, HTTP transport in the caller" split
// verifier.BuildAuthorizationRequest already draws (it doesn't host
// the Request Object it builds either — see that function's own doc
// comment). (*Wallet).FetchAuthorizationRequest and
// FetchAuthorizationRequestPost do both through the Wallet's hardened
// fetcher; request_uri comes from the invocation link, which anyone can
// make, so a caller fetching it some other way must refuse internal
// addresses itself.
//
// The request must ask for response_type vp_token in response_mode
// direct_post.jwt (HAIP 1.0 §5.1): one asking for anything else is
// refused with a *RequestRejectedError, since it's authentic and can be
// answered with an error response.
//
// The "x509_hash" Client Identifier Prefix is supported — the one HAIP
// mandates, and the only one verifier.BuildAuthorizationRequest itself
// produces — and with params.AcceptX509SANDNS "x509_san_dns", whose
// DNS name response_uri's host must then be (OpenID4VP 1.0 §5.9.3).
// Any other prefix is refused.
//
// ctx reaches params.VerifierTrust, so a revocation check made over the
// network ends with it.
func ParseAuthorizationRequestContext(ctx context.Context, params ParseAuthorizationRequestParams) (AuthorizationRequest, error) {
	now := requestVerificationTime(params.Clock)
	cert, payload, err := verifyRequestObject(ctx, params.RequestObject, params.VerifierTrust, now)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: %w", err)
	}
	dnsName, err := bindClientID(params.ClientID, cert, params.AcceptX509SANDNS, params.VerifierTrust)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: %w", err)
	}

	var wire wireRequestObjectPayload
	if err := strictjson.Unmarshal(payload, &wire); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: parse payload: %w", err)
	}
	if err := checkRequestObjectClaims(wire, now); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: %w", err)
	}
	if wire.ClientID != params.ClientID {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: payload client_id %q does not match %q", wire.ClientID, params.ClientID)
	}
	if err := checkResponseURI(wire.ResponseURI, params.AllowLoopbackHTTP); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: %w", err)
	}
	// Before any RequestRejectedError below, which is answered at
	// response_uri: one not on the x509_san_dns name isn't the
	// Verifier's to be answered at.
	if err := checkResponseURIHost(wire.ResponseURI, dnsName); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: %w", err)
	}
	if params.WalletNonce != "" && wire.WalletNonce != params.WalletNonce {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: wallet_nonce claim %q does not match the value sent %q", wire.WalletNonce, params.WalletNonce)
	}

	if err := params.VerifierEndpointPolicy.Check(ctx, cert, VerifierEndpoints{RequestURI: params.RequestURI, ResponseURI: wire.ResponseURI, RedirectURI: wire.RedirectURI}); err != nil {
		return AuthorizationRequest{}, err
	}
	// client_metadata is parsed here — before the redirect_uri/
	// transaction_data checks below, not after — specifically so
	// ResponseURI/the encryption key are already in hand by the time
	// RequestRejectedError needs to carry them: the Request Object's
	// authenticity is already established above (signature verified,
	// client_id matches), so they're safe to use for those two checks'
	// own error response, unlike for a Request Object that was never
	// authenticated at all.
	encPub, kid, enc, err := responseEncryption(wire.ClientMetadata)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: %w", err)
	}

	if wire.RedirectURI != "" {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code:        "invalid_request",
			Description: "redirect_uri must not be present alongside response_uri/direct_post",
			State:       wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}
	if len(wire.TransactionData) > 0 {
		// "invalid_transaction_data", not the generic "invalid_request" —
		// OID4VP §8.5 defines this specific error code for exactly this
		// case (an unrecognized/unsupported transaction_data entry
		// type), confirmed live against a real OIDF conformance suite
		// instance: EnsureInvalidTransactionDataError.java flags
		// "invalid_request" here as its own FAILURE ("'error' field has
		// unexpected value", OID4VP-1FINAL-8.4/8.5), not just a
		// looser-than-ideal but acceptable choice.
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code:        "invalid_transaction_data",
			Description: "transaction_data is present but this Wallet recognizes no transaction_data type",
			State:       wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}
	if wire.ResponseType != vpTokenResponseType {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code:        "unsupported_response_type",
			Description: fmt.Sprintf("response_type %q, want %q", wire.ResponseType, vpTokenResponseType),
			State:       wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}
	if wire.ResponseMode != directPostJWTResponseMode {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code:        "invalid_request",
			Description: fmt.Sprintf("response_mode %q, want %q", wire.ResponseMode, directPostJWTResponseMode),
			State:       wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}
	if missing := missingRequestParameter(wire.Nonce, wire.DCQLQuery); missing != "" {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code: "invalid_request", Description: missing + " is required",
			State: wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}
	if wire.DCQLQuery, err = prepareQuery(wire.DCQLQuery); err != nil {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code: "invalid_request", Description: err.Error(),
			State: wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}
	info, err := parseVerifierInfo(wire.VerifierInfo, wire.DCQLQuery)
	if err != nil {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code: "invalid_request", Description: err.Error(),
			State: wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}

	formats, err := parseVPFormats(wire.ClientMetadata)
	if err != nil {
		return AuthorizationRequest{}, &RequestRejectedError{
			VerifierCertificate: cert, RequestURI: params.RequestURI,
			Code: "invalid_request", Description: err.Error(),
			State: wire.State, ResponseURI: wire.ResponseURI,
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		}
	}

	return AuthorizationRequest{
		RequestURI: params.RequestURI, ClientID: params.ClientID, ResponseURI: wire.ResponseURI, Nonce: wire.Nonce, State: wire.State,
		Query: wire.DCQLQuery, VerifierCertificate: cert, ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid,
		ResponseEncryptionEnc: enc, VerifierInfo: info, VPFormats: formats,
	}, nil
}

// ErrUntrustedVerifier is returned, wrapped, for a Request Object whose
// x5c chain VerifierTrust doesn't accept: the Verifier isn't one the
// wallet trusts, so its request is refused unread.
var ErrUntrustedVerifier = errors.New("untrusted verifier")

// verifyRequestObject checks a signed Request Object: its typ, its
// signature by its x5c chain's leaf, and that chain with trust (OID4VP
// §5.9.3). The signature is checked first, with the presented leaf's
// key: it costs one check, where the chain's path building costs more,
// so a request signed by no one costs no chain verification (a
// multi-signed one may carry MaxDCAPISignatures). It returns the leaf,
// which the Client Identifier must then be bound to (bindClientID), and
// the verified payload.
func verifyRequestObject(ctx context.Context, requestObject string, trust VerifierTrust, now time.Time) (*x509.Certificate, []byte, error) {
	header, _, err := jose.DecodeUnverified(requestObject)
	if err != nil {
		return nil, nil, fmt.Errorf("decode: %w", err)
	}
	if typ, _ := header["typ"].(string); !jose.TypeIs(typ, requestObjectTyp) {
		return nil, nil, fmt.Errorf("typ = %q, want %q", typ, requestObjectTyp)
	}
	if trust == nil {
		return nil, nil, fmt.Errorf("VerifierTrust is required (NoVerifierTrust{} opts out explicitly)")
	}
	if nilVerifierTrustPointer(trust) {
		return nil, nil, fmt.Errorf("VerifierTrust is a nil %T", trust)
	}
	chain, err := certchain.X5CDERsFromHeader(header)
	if err != nil {
		return nil, nil, err
	}
	algStr, _ := header["alg"].(string)
	payload, err := verifyByPresentedLeaf(jose.Alg(algStr), chain[0], requestObject)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUntrustedVerifier, err)
	}
	cert, err := trust.VerifyVerifierChain(ctx, chain, now)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUntrustedVerifier, err)
	}
	if !bytes.Equal(cert.Raw, chain[0]) {
		// A VerifierTrust of the caller's answering with another
		// certificate: the signature must be that one's.
		if _, payload, err = jose.Verify(jose.Alg(algStr), cert.PublicKey, requestObject); err != nil {
			return nil, nil, fmt.Errorf("signature verification failed: %w", err)
		}
	}
	return cert, payload, nil
}

// verifyByPresentedLeaf verifies requestObject's signature by der, the
// x5c leaf it presents, not yet trusted, and returns its payload.
func verifyByPresentedLeaf(alg jose.Alg, der []byte, requestObject string) ([]byte, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse verifier certificate: %w", err)
	}
	if err := certchain.CheckKeySize(leaf); err != nil {
		return nil, fmt.Errorf("verifier certificate: %w", err)
	}
	_, payload, err := jose.Verify(alg, leaf.PublicKey, requestObject)
	if err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	return payload, nil
}

// responseEncryption picks the response encryption key and enc from a
// Request Object's client_metadata (§5.1).
func responseEncryption(clientMetadata json.RawMessage) (*ecdh.PublicKey, string, string, error) {
	var meta wireClientMetadata
	if err := strictjson.Unmarshal(clientMetadata, &meta); err != nil {
		return nil, "", "", fmt.Errorf("parse client_metadata: %w", err)
	}
	if len(meta.Jwks.Keys) == 0 {
		return nil, "", "", fmt.Errorf("client_metadata.jwks.keys is empty")
	}
	encPub, kid, err := selectResponseEncryptionKey(meta.Jwks.Keys)
	if err != nil {
		return nil, "", "", err
	}
	enc, err := responseEnc(meta.EncValuesSupported)
	if err != nil {
		return nil, "", "", err
	}
	return encPub, kid, enc, nil
}

// responseEnc is the content encryption for the response: the
// strongest of the Verifier's encrypted_response_enc_values_supported
// this package supports (HAIP 1.0 §5: a Wallet supporting both A128GCM
// and A256GCM "SHOULD use A256GCM"), or A128GCM, OpenID4VP §5.1's
// default, when it lists none.
func responseEnc(offered []string) (string, error) {
	if len(offered) == 0 {
		return string(jwe.A128GCM), nil
	}
	for _, enc := range jwe.ContentEncryptionPreference() {
		if containsString(offered, string(enc)) {
			return string(enc), nil
		}
	}
	return "", fmt.Errorf("client_metadata.encrypted_response_enc_values_supported %v has none this wallet supports", offered)
}

// FetchAuthorizationRequest is ParseAuthorizationRequestContext's own
// batteries-included counterpart for §5.10's plain GET fetch of
// request_uri — the OID4VP analog of ResolveCredentialOffer (offer.go)
// dereferencing a by-reference Credential Offer, using this Wallet's
// own hardened fetcher (SSRF/size/redirect protection, Config.Fetch)
// the same way. Fetches requestURI, then verifies the result with
// (*Wallet).ParseAuthorizationRequestContext — which requires
// Config.VerifierTrust.
//
// request_uri comes straight from the invocation link (a QR code or
// deep link anyone can make), so it is attacker input: fetch it only
// through this Wallet, never a plain http.Client. For a link with
// request_uri_method=post, use FetchAuthorizationRequestPost.
func (w *Wallet) FetchAuthorizationRequest(ctx context.Context, requestURI, clientID string) (AuthorizationRequest, error) {
	if w.cfg.VerifierTrust == nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: Config.VerifierTrust is required (NoVerifierTrust{} opts out explicitly)")
	}
	target, err := url.Parse(requestURI)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: parse request_uri: %w", redactURLs(err, redactedRequestURI))
	}
	res, err := w.fetcher.Fetch(ctx, fapihttp.FetchRequest{
		// RFC 9101 §5.2 serves a GET request_uri as either media type;
		// only POST (OpenID4VP §5.10.1) fixes it.
		URL: target, ExpectedContentType: "application/" + requestObjectTyp, AlternateContentTypes: []string{"application/jwt"},
	})
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: fetch request_uri: %w", redactURLs(err, redactedRequestURI))
	}
	return w.parseAuthorizationRequest(ctx, string(res.Body), clientID, "", requestURI)
}

// requestURIPostContentType is the only media type a request_uri POST
// response may have (OpenID4VP 1.0 §5.10.1).
const requestURIPostContentType = "application/" + requestObjectTyp

// FetchAuthorizationRequestPost is FetchAuthorizationRequest for an
// invocation link with request_uri_method=post (OpenID4VP 1.0 §5.10):
// it POSTs walletNonce and walletMetadata to requestURI as the
// form-encoded wallet_nonce and wallet_metadata parameters (§5.10.1),
// through this Wallet's hardened fetcher, and verifies the Request
// Object that comes back with (*Wallet).ParseAuthorizationRequestContext,
// which also requires its wallet_nonce claim to be walletNonce.
//
// walletNonce is REQUIRED: a fresh value from crypto/rand for each
// fetch (at least 128 bits, base64url-encoded), so a Request Object
// replayed from another fetch is refused. walletMetadata is the
// Wallet's own metadata (§10), a JSON object such as
// {"vp_formats_supported": {...}}; nil sends none. The response must be
// application/oauth-authz-req+jwt, and is never followed through a
// redirect.
func (w *Wallet) FetchAuthorizationRequestPost(ctx context.Context, requestURI, clientID, walletNonce string, walletMetadata json.RawMessage) (AuthorizationRequest, error) {
	if w.cfg.VerifierTrust == nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: Config.VerifierTrust is required (NoVerifierTrust{} opts out explicitly)")
	}
	if walletNonce == "" {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: wallet_nonce is required")
	}
	form := url.Values{"wallet_nonce": {walletNonce}}
	if len(walletMetadata) > 0 {
		var object map[string]json.RawMessage
		if err := strictjson.Unmarshal(walletMetadata, &object); err != nil || object == nil {
			return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: wallet_metadata isn't a JSON object")
		}
		form.Set("wallet_metadata", string(walletMetadata))
	}
	target, err := url.Parse(requestURI)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: parse request_uri: %w", redactURLs(err, redactedRequestURI))
	}
	res, err := w.fetcher.Post(ctx, fapihttp.PostRequest{
		URL: target, Body: []byte(form.Encode()), ContentType: "application/x-www-form-urlencoded",
		Accept: requestURIPostContentType, ExpectedContentType: requestURIPostContentType,
	})
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: fetch authorization request: post request_uri: %w", redactURLs(err, redactedRequestURI))
	}
	return w.parseAuthorizationRequest(ctx, string(res.Body), clientID, walletNonce, requestURI)
}

// ParseAuthorizationRequestContext is the package-level
// ParseAuthorizationRequestContext with this Wallet's own
// configuration: Config.VerifierTrust, which it therefore requires,
// Config.AcceptX509SANDNS, Config.Fetch.AllowLoopbackHTTP for
// response_uri, and Dependencies.Clock for exp and nbf. Use it for a
// Request Object obtained some other way than FetchAuthorizationRequest
// or FetchAuthorizationRequestPost; walletNonce is the wallet_nonce
// sent for it, or empty when none was.
func (w *Wallet) ParseAuthorizationRequestContext(ctx context.Context, requestObject, clientID, walletNonce string) (AuthorizationRequest, error) {
	return w.parseAuthorizationRequest(ctx, requestObject, clientID, walletNonce, "")
}
func (w *Wallet) parseAuthorizationRequest(ctx context.Context, requestObject, clientID, walletNonce, requestURI string) (AuthorizationRequest, error) {
	if w.cfg.VerifierTrust == nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse authorization request: Config.VerifierTrust is required (NoVerifierTrust{} opts out explicitly)")
	}
	now, err := w.requestClock()
	if err != nil {
		return AuthorizationRequest{}, err
	}
	return ParseAuthorizationRequestContext(ctx, ParseAuthorizationRequestParams{
		VerifierEndpointPolicy: w.cfg.VerifierEndpointPolicy, RequestURI: requestURI, RequestObject: requestObject, ClientID: clientID, VerifierTrust: w.cfg.VerifierTrust, WalletNonce: walletNonce,
		AcceptX509SANDNS: w.cfg.AcceptX509SANDNS, AllowLoopbackHTTP: w.cfg.Fetch.AllowLoopbackHTTP, Clock: now,
	})
}

// selectResponseEncryptionKey picks the one genuinely usable EC
// response-encryption key out of keys (client_metadata.jwks.keys,
// §5.1) — a real Verifier only ever sends one, but the OIDF
// conformance suite's own ignores-unusable-encryption-key module
// deliberately surrounds it with unparseable decoys (an unrecognized
// key type, and an EC-shaped key with an unsupported/made-up curve)
// specifically to check this: RFC 7517 §5 permits a JWK Set to carry
// members a consumer doesn't understand, which it MUST ignore rather
// than treat as fatal. Any entry that fails to parse as a P-256 EC
// public key, or whose "use" or "key_ops" rules out encryption, is
// skipped, as is one whose "alg" is another algorithm than ECDH-ES,
// which is the only one this package encrypts with (OpenID4VP §8.3:
// "The JWE alg algorithm used MUST be equal to the alg value of the
// chosen jwk"). A key without "alg", which §8.3 requires, is still
// used, for Verifiers that leave it out. Only running out of
// candidates is an error.
func selectResponseEncryptionKey(keys []json.RawMessage) (*ecdh.PublicKey, string, error) {
	for _, raw := range keys {
		var kid wireJWKKid
		if err := strictjson.Unmarshal(raw, &kid); err != nil {
			continue
		}
		if !usableForEncryption(kid.Use, kid.KeyOps) || (kid.Alg != "" && kid.Alg != string(jwe.ECDHES)) {
			continue
		}
		rawPub, err := jwk.ParsePublicKey(raw)
		if err != nil {
			continue
		}
		// ECDH-ES here is on P-256 only (internal/jwe).
		ecPub, ok := rawPub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() {
			continue
		}
		encPub, err := ecPub.ECDH()
		if err != nil {
			continue
		}
		return encPub, kid.Kid, nil
	}
	return nil, "", fmt.Errorf("no usable response-encryption key found in client_metadata.jwks.keys")
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// checkResponseURI requires response_uri to be an absolute https URL
// (http on a loopback host only when allowLoopbackHTTP) — the same
// rule verifier.Config.ResponseURI is built with — since the Wallet
// POSTs the Authorization Response there and, in the same-device flow,
// sends the user agent wherever its reply says (OID4VP §8.2).
func checkResponseURI(raw string, allowLoopbackHTTP bool) error {
	var opts []fapi.URLOption
	if allowLoopbackHTTP {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	if _, err := fapi.ParseEndpointURL(raw, opts...); err != nil {
		return fmt.Errorf("response_uri: %w", err)
	}
	return nil
}

// missingRequestParameter names the first REQUIRED request parameter
// an authenticated request lacks, "" when it has them: nonce, which
// the presentation is bound to (OpenID4VP 1.0 §5.2), and dcql_query,
// what it asks for (§5.1; this Wallet supports no scope alternative).
func missingRequestParameter(nonce string, query dcql.Query) string {
	switch {
	case nonce == "":
		return "nonce"
	case len(query.Credentials) == 0:
		return "dcql_query"
	}
	return ""
}

// selfIssuedAudience is the aud a Request Object carries for a Wallet
// it can't identify (OpenID4VP 1.0 §5.8: "the aud claim MUST be
// \"https://self-issued.me/v2\", when Static Discovery metadata is
// used"), which is every Wallet here: none publishes metadata to be
// discovered by.
const selfIssuedAudience = "https://self-issued.me/v2"

// requestObjectClockSkew is how far a Verifier's clock may be from the
// Wallet's for a Request Object's exp and nbf.
const requestObjectClockSkew = time.Minute

func requestVerificationTime(clock oid4vci.Clock) time.Time { return clocks.Now(clock) }

// checkRequestObjectClaims refuses a Request Object addressed to
// another audience, expired, or not yet valid (RFC 7519 §4.1.3–§4.1.5:
// each a MUST, when the claim is present). Without them, a signed
// request could be replayed indefinitely, or re-targeted at another
// Wallet. A Request Object with no aud at all is accepted: OpenID4VP
// 1.0 §5.8's requirement to set it is the Verifier's, and a signed
// request built for another recipient names that recipient in its aud
// and is refused by it (SPECIFICATIONS.md, "Known leniencies").
func checkRequestObjectClaims(wire wireRequestObjectPayload, now time.Time) error {
	if len(wire.Aud) > 0 {
		var one string
		var many []string
		switch {
		case strictjson.Unmarshal(wire.Aud, &one) == nil:
			many = []string{one}
		case strictjson.Unmarshal(wire.Aud, &many) == nil:
		default:
			return errors.New("aud is neither a string nor an array of strings")
		}
		if !slices.Contains(many, selfIssuedAudience) {
			return fmt.Errorf("aud %v isn't %q, the audience a Request Object to this Wallet carries", many, selfIssuedAudience)
		}
	}
	if wire.Exp != nil {
		exp, err := jwtdate.FromFloat(*wire.Exp)
		if err != nil {
			return fmt.Errorf("exp: %w", err)
		}
		if !now.Before(exp.Add(requestObjectClockSkew)) {
			return errors.New("the Request Object has expired (exp)")
		}
	}
	if wire.Nbf != nil {
		nbf, err := jwtdate.FromFloat(*wire.Nbf)
		if err != nil {
			return fmt.Errorf("nbf: %w", err)
		}
		if now.Add(requestObjectClockSkew).Before(nbf) {
			return errors.New("the Request Object isn't valid yet (nbf)")
		}
	}
	return nil
}

// prepareQuery is a request's DCQL query as the Wallet answers it,
// checked when the request is parsed rather than when it's matched:
// within its size bounds (a 1 MiB unsigned DC API request could
// otherwise carry thousands of Credential Queries, each matched against
// every held credential), and otherwise valid. A claims query repeating
// an earlier one exactly is dropped first, having nothing to add. One on
// the same path that differs otherwise, such as in values, is kept.
//
// The counts are bounded before anything is de-duplicated, duplicates
// included, and the de-duplication is a single pass, so the work done
// on a request is linear in its size: an unsigned DC API request is
// anyone's to send. Once valid, each credential query's meta is reduced
// to the members its format defines (knownMeta), so that matching and
// presenting, which read it once per held credential, never re-read
// what the Wallet ignores.
func prepareQuery(q dcql.Query) (dcql.Query, error) {
	if err := checkRawQueryCounts(q); err != nil {
		return dcql.Query{}, fmt.Errorf("dcql_query: %w", err)
	}
	for i, cq := range q.Credentials {
		q.Credentials[i].Claims = dedupClaims(cq.Claims)
	}
	if err := q.Validate(); err != nil {
		return dcql.Query{}, fmt.Errorf("dcql_query: %w", err)
	}
	for i, cq := range q.Credentials {
		q.Credentials[i] = knownMeta(cq)
	}
	return q, nil
}

// checkRawQueryCounts refuses a query with more credential queries, or
// a credential query with more claims queries or a bigger meta, than
// dcql.Query.Validate allows, counting duplicates: a Verifier has no
// reason to send more claims queries than it may ask for.
func checkRawQueryCounts(q dcql.Query) error {
	if len(q.Credentials) > dcql.MaxCredentialQueries {
		return fmt.Errorf("%d credential queries, more than %d", len(q.Credentials), dcql.MaxCredentialQueries)
	}
	for i, cq := range q.Credentials {
		switch {
		case len(cq.Claims) > dcql.MaxClaimsPerCredential:
			return fmt.Errorf("credentials[%d]: %d claims, more than %d", i, len(cq.Claims), dcql.MaxClaimsPerCredential)
		case len(cq.Meta) > dcql.MaxMetaBytes:
			return fmt.Errorf("credentials[%d]: a meta of %d bytes, more than %d", i, len(cq.Meta), dcql.MaxMetaBytes)
		}
	}
	return nil
}

// dedupClaims is claims without the claims queries equal to an earlier
// one, in one pass keyed by each query's JSON encoding, which is
// canonical for a query decoded from JSON: a Path element encodes by
// its kind, and Values holds only strings, float64s and booleans. A
// query that doesn't encode is kept, for Validate to refuse.
func dedupClaims(claims []dcql.ClaimsQuery) []dcql.ClaimsQuery {
	if len(claims) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(claims))
	kept := make([]dcql.ClaimsQuery, 0, len(claims))
	for _, cl := range claims {
		if key, err := json.Marshal(cl); err == nil {
			if _, dup := seen[string(key)]; dup {
				continue
			}
			seen[string(key)] = struct{}{}
		}
		kept = append(kept, cl)
	}
	return kept
}
