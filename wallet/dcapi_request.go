package wallet

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/b64url"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
	"go.idfoundry.dev/oid4vcgo/internal/weborigin"
)

// dcAPIResponseMode is the only Response Mode a DC API request may ask
// for here: HAIP 1.0 requires the encrypted response (dc_api.jwt).
const dcAPIResponseMode = "dc_api.jwt"

// dcAPIParseOp names the DC API parsers in a RequestRejectedError.
const dcAPIParseOp = "parse dc api request"

// ParseDCAPIRequestParams is the input to ParseDCAPIRequest.
type ParseDCAPIRequestParams struct {
	// Request is REQUIRED: the signed Request Object, the "request"
	// member of the DC API request's data (OID4VP Appendix A.3.2.1,
	// JWS Compact Serialization).
	Request string

	// Origin is REQUIRED: the origin of the page or app that called the
	// DC API, as the platform reports it — Android Credential Manager's
	// calling origin, for instance. Never take it from the request
	// itself, or from anything the caller supplies: it's what keeps a
	// request one Verifier built from being replayed by another site.
	// It must be a serialized web origin, as a browser gives a page's
	// (scheme, host and optional port: "https://verifier.example"), or
	// an Android app's ("android:apk-key-hash:" and the unpadded
	// base64url SHA-256 of the app's signing certificate). Anything else,
	// "null" included, is refused.
	Origin string

	// VerifierTrust decides whether to trust the certificate chain the
	// Request Object is signed with (OID4VP §5.9.3). REQUIRED — pass
	// NoVerifierTrust{} to opt out explicitly.
	VerifierTrust VerifierTrust

	// VerifierEndpointPolicy authorizes endpoints of certificate-authenticated presentations.
	VerifierEndpointPolicy VerifierEndpointPolicy

	// AcceptX509SANDNS also accepts the x509_san_dns Client Identifier
	// Prefix, as ParseAuthorizationRequestParams.AcceptX509SANDNS does.
	AcceptX509SANDNS bool

	// Now is the time a signed request's exp and nbf are checked at;
	// nil means time.Now.
	Now func() time.Time
}

// ParseDCAPIRequest verifies a signed OpenID4VP request delivered
// through the Digital Credentials API (OID4VP Appendix A) and returns
// its claims, with Origin set and no ResponseURI or State.
//
// It checks the Request Object as ParseAuthorizationRequest does — its
// x5c chain with params.VerifierTrust, its signature, and that its
// client_id is the x509_hash of the signing certificate, or with
// params.AcceptX509SANDNS an x509_san_dns one of its dNSName subject
// alternative names — and then what the DC API adds: params.Origin
// must be one of the request's expected_origins (Appendix A.2: "If the
// Origin does not match any of the entries in expected_origins, the
// Wallet MUST return an error"), response_type must be vp_token and
// response_mode dc_api.jwt. A request carrying transaction_data is
// refused with a *RequestRejectedError, as ParseAuthorizationRequest
// refuses it.
//
// The origin is checked first, before the signature, the certificate
// chain or anything else. One in neither of the forms
// ParseDCAPIRequestParams.Origin takes is refused with a plain error.
// So is a request that doesn't name params.Origin in its
// expected_origins, or names none, with the same plain error whatever
// else is wrong with it, and never with a
// *RequestRejectedError, the refusal a page is answered with. A page
// replaying another Verifier's request, or its redirect-flow Request
// Object, learns nothing of whether this Wallet trusts that Verifier,
// or of how it's configured. Reading expected_origins from the
// unverified payload only picks that error: a request is accepted, or
// refused with a *RequestRejectedError, only once its signature and
// chain are verified and the verified payload names the origin.
//
// An x509_san_dns DNS name isn't checked against the origin: OpenID4VP
// 1.0 §5.9.3 exempts the DC API from its redirect_uri FQDN rule
// ("applies unless the interaction is using the DC API"), since there
// the response goes back through the platform to the calling origin,
// which expected_origins, in the signed request, already binds it to
// (Appendix A.2).
//
// Answer it with PresentCredentials, setting PresentationRequest.Origin
// to the returned Origin (it binds the presentations to it, Appendix
// A.4), encrypt the vp_token with BuildDirectPostResponse, and return
// {"response": <that JWE>} to the platform as the DC API response.
// It takes only the JWS Compact form; ParseDCAPIRequestData takes the
// DC API request as delivered, in any of the three forms.
//
// Prefer (*Wallet).ParseDCAPIRequest, which uses Config.VerifierTrust,
// so AssuranceProduction's refusal of NoVerifierTrust applies.
//
// Deprecated: Use [ParseDCAPIRequestContext] to pass the caller's context.
func ParseDCAPIRequest(params ParseDCAPIRequestParams) (AuthorizationRequest, error) {
	return ParseDCAPIRequestContext(context.Background(), params)
}

// ParseDCAPIRequestContext is ParseDCAPIRequest ended early, with ctx's
// error, once ctx is done.
func ParseDCAPIRequestContext(ctx context.Context, params ParseDCAPIRequestParams) (AuthorizationRequest, error) {
	if err := checkDCAPIOrigin(params.Origin); err != nil {
		return AuthorizationRequest{}, err
	}
	if err := ctx.Err(); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	if len(params.Request) <= jose.MaxCompactBytes {
		if parts := strings.Split(params.Request, "."); len(parts) == 3 {
			if err := refuseOtherOrigin(parts[1], params.Origin); err != nil {
				return AuthorizationRequest{}, err
			}
		}
	}
	now := requestVerificationTime(params.Now)
	cert, payload, err := verifyRequestObject(ctx, params.Request, params.VerifierTrust, now)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	var wire wireRequestObjectPayload
	if err := strictjson.Unmarshal(payload, &wire); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: parse payload: %w", err)
	}
	if err := checkRequestObjectClaims(wire, now); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	if _, err := bindClientID(wire.ClientID, cert, params.AcceptX509SANDNS, params.VerifierTrust); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	return finishDCAPIRequest(ctx, wire, params.Origin, cert, wire.ClientID, params.VerifierEndpointPolicy)
}

// androidAppOriginPrefix starts an Android app's origin, as a
// Credential Manager provider names an app that calls it directly, and
// as passkeys do: then the unpadded base64url SHA-256 of the app's
// signing certificate.
const androidAppOriginPrefix = "android:apk-key-hash:"

// checkDCAPIOrigin refuses origin, a Digital Credentials API request's
// calling origin, unless it has the form a platform reports one in: a
// serialized web origin, spelled as a browser gives a page's
// (weborigin.Check), or an Android app's origin. The presentations are
// bound to it ("origin:" + origin, OpenID4VP 1.0 Appendix A.4) and a
// copy is recorded as shown to it, so one that isn't — "null", an
// opaque origin's, or one with a path, user info or a space — is
// refused rather than bound to as given.
func checkDCAPIOrigin(origin string) error {
	if origin == "" {
		return errors.New("wallet: parse dc api request: Origin is required")
	}
	if hash, app := strings.CutPrefix(origin, androidAppOriginPrefix); app {
		if digest, err := (b64url.Encoding{}).DecodeString(hash); err != nil || len(digest) != sha256.Size {
			return fmt.Errorf("wallet: parse dc api request: origin %q isn't an Android app's: %q and the unpadded base64url SHA-256 of its signing certificate", origin, androidAppOriginPrefix)
		}
		return nil
	}
	if origin == "null" {
		return errors.New(`wallet: parse dc api request: origin "null" is an opaque origin, which a presentation can't be bound to`)
	}
	if err := weborigin.Check(origin); err != nil {
		return fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	return nil
}

// refuseOtherOrigin is checkExpectedOrigins of a signed request's
// payload, the base64url payloadSegment of its JWS, read before its
// signature or certificate chain is checked. It only picks the error a
// request is refused with, never that one is accepted: the verified
// payload is checked again (finishDCAPIRequest), and a payload this
// can't read is left to the checks that follow, which refuse it. Run
// first, it refuses a request from a page the request doesn't name
// with one plain error, however the rest of it would have fared — its
// Verifier trusted or not, its certificate revoked or not, its
// response mode another flow's — and before any of that work is done
// (OpenID4VP 1.0 Appendix A.2).
func refuseOtherOrigin(payloadSegment, origin string) error {
	payload, err := b64url.Encoding{}.DecodeString(payloadSegment)
	if err != nil {
		return nil
	}
	var wire struct {
		ExpectedOrigins []string `json:"expected_origins"`
	}
	if strictjson.Unmarshal(payload, &wire) != nil {
		return nil
	}
	return checkExpectedOrigins(wire.ExpectedOrigins, origin)
}

// checkExpectedOrigins refuses a signed request whose expected_origins
// doesn't hold origin (Appendix A.2) with a plain error: no answer for
// the page. Appendix A.2 says the error SHOULD be invalid_request, but
// the OIDF suite's wrong-expected-origins fails a wallet that sends one
// (conformance/wallet-vp/README.md), so the platform's call fails
// instead.
func checkExpectedOrigins(expected []string, origin string) error {
	switch {
	case len(expected) == 0:
		return errors.New("wallet: parse dc api request: expected_origins is required for a signed request")
	case !slices.Contains(expected, origin):
		return fmt.Errorf("wallet: parse dc api request: origin %q is not in expected_origins", origin)
	}
	return nil
}

// finishDCAPIRequest checks what every DC API request must carry and
// builds its AuthorizationRequest: for a signed request, origin among
// its expected_origins, then response_type vp_token, response_mode
// dc_api.jwt, a nonce and a response encryption key. An unsigned
// request's expected_origins is ignored (Appendix A.2).
func finishDCAPIRequest(ctx context.Context, wire wireRequestObjectPayload, origin string, cert *x509.Certificate, clientID string, policy VerifierEndpointPolicy) (AuthorizationRequest, error) {
	privateQuery := wire.DCQLQuery.HasValueOrAuthorityConstraints()
	req, err := validateDCAPIRequest(ctx, wire, origin, cert, clientID, policy)
	var rejected *RequestRejectedError
	if errors.As(err, &rejected) {
		rejected.VerifierCertificate = cert
		rejected.CancelDCAPI = privateQuery
	}
	return req, err
}

// ErrDCAPICancelled tells the platform to cancel without returning protocol
// data. A refusal before consent must not identify a value or an issuer.
var ErrDCAPICancelled = errors.New("wallet: Digital Credentials API request cancelled")

func validateDCAPIRequest(ctx context.Context, wire wireRequestObjectPayload, origin string, cert *x509.Certificate, clientID string, policy VerifierEndpointPolicy) (AuthorizationRequest, error) {
	signed := cert != nil
	// A request from another origin, perhaps replayed by another page,
	// is refused with no answer for that page before anything that
	// would answer it: whether this Wallet would have answered it from
	// the origins it names is none of that page's business.
	if signed {
		if err := checkExpectedOrigins(wire.ExpectedOrigins, origin); err != nil {
			return AuthorizationRequest{}, err
		}
		if err := policy.Check(ctx, cert, VerifierEndpoints{Origin: origin, ExpectedOrigins: wire.ExpectedOrigins}); err != nil {
			return AuthorizationRequest{}, err
		}
	}
	// A request for another response type or mode: invalid_request,
	// which the page gets back unencrypted (OID4VP 1.0 Appendix A.4).
	var refused string
	switch {
	case wire.ResponseType != vpTokenResponseType:
		refused = fmt.Sprintf("response_type %q, want %q", wire.ResponseType, vpTokenResponseType)
	case wire.ResponseMode != dcAPIResponseMode:
		refused = fmt.Sprintf("response_mode %q, want %q", wire.ResponseMode, dcAPIResponseMode)
	}
	if refused != "" {
		return AuthorizationRequest{}, &RequestRejectedError{Code: "invalid_request", Description: refused, op: dcAPIParseOp}
	}
	encPub, kid, enc, err := responseEncryption(wire.ClientMetadata)
	if err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	if missing := missingRequestParameter(wire.Nonce, wire.DCQLQuery); missing != "" {
		// A request from where it claims to be, missing what the answer
		// is bound to or what it asks for: tell the Verifier, as the
		// redirect flow does.
		return AuthorizationRequest{}, &RequestRejectedError{
			Code: "invalid_request", Description: missing + " is required",
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
			op: dcAPIParseOp,
		}
	}
	if err := ctx.Err(); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	if wire.DCQLQuery, err = prepareQuery(wire.DCQLQuery); err != nil {
		return AuthorizationRequest{}, &RequestRejectedError{
			Code: "invalid_request", Description: err.Error(),
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
			op: dcAPIParseOp,
		}
	}
	if len(wire.TransactionData) > 0 {
		return AuthorizationRequest{}, &RequestRejectedError{
			Code:                  "invalid_transaction_data",
			Description:           "transaction_data is present but this Wallet recognizes no transaction_data type",
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
			op: dcAPIParseOp,
		}
	}
	info, err := parseVerifierInfo(wire.VerifierInfo, wire.DCQLQuery)
	if err != nil {
		return AuthorizationRequest{}, &RequestRejectedError{
			Code: "invalid_request", Description: err.Error(),
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
			op: dcAPIParseOp,
		}
	}
	formats, err := parseVPFormats(wire.ClientMetadata)
	if err != nil {
		return AuthorizationRequest{}, &RequestRejectedError{
			Code: "invalid_request", Description: err.Error(),
			ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
			op: dcAPIParseOp,
		}
	}
	return AuthorizationRequest{
		ClientID: clientID, Nonce: wire.Nonce, Query: wire.DCQLQuery, VerifierCertificate: cert,
		ResponseEncryptionKey: encPub, ResponseEncryptionKeyID: kid, ResponseEncryptionEnc: enc,
		Origin: origin, VerifierInfo: info, VPFormats: formats,
	}, nil
}

// ParseDCAPIRequest is the package-level ParseDCAPIRequest with this
// Wallet's Config.VerifierTrust, which New refuses to be NoVerifierTrust
// under AssuranceProduction. request is the "request" member of the DC
// API request's data; origin is the calling origin the platform reports.
//
// Deprecated: Use [Wallet.ParseDCAPIRequestContext] to pass the caller's context.
func (w *Wallet) ParseDCAPIRequest(request, origin string) (AuthorizationRequest, error) {
	return w.ParseDCAPIRequestContext(context.Background(), request, origin)
}

// ParseDCAPIRequestContext verifies a compact DC API request using the wallet clock
// and passes ctx to the configured trust policy.
func (w *Wallet) ParseDCAPIRequestContext(ctx context.Context, request, origin string) (AuthorizationRequest, error) {
	if w.cfg.VerifierTrust == nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: Config.VerifierTrust is required (NoVerifierTrust{} opts out explicitly)")
	}
	now, err := w.requestClock()
	if err != nil {
		return AuthorizationRequest{}, err
	}
	return ParseDCAPIRequestContext(ctx, ParseDCAPIRequestParams{
		Request: request, Origin: origin, VerifierTrust: w.cfg.VerifierTrust, VerifierEndpointPolicy: w.cfg.VerifierEndpointPolicy, AcceptX509SANDNS: w.cfg.AcceptX509SANDNS, Now: now,
	})
}

// The DC API protocol identifiers of OpenID4VP's three request forms
// (Appendix A.1), each request's "protocol".
const (
	// DCAPIProtocolUnsigned: the request parameters are data's own
	// members (Appendix A.3.1).
	DCAPIProtocolUnsigned = "openid4vp-v1-unsigned"
	// DCAPIProtocolSigned: data.request is a Request Object in JWS
	// Compact Serialization (Appendix A.3.2.1).
	DCAPIProtocolSigned = "openid4vp-v1-signed"
	// DCAPIProtocolMultiSigned: data.request is a Request Object in JWS
	// JSON Serialization, signed for one or more Client Identifiers
	// (Appendix A.3.2.2).
	DCAPIProtocolMultiSigned = "openid4vp-v1-multisigned"
)

// Limits on what ParseDCAPIRequestData accepts: each signature of a
// multi-signed request costs a certificate chain verification.
const (
	// MaxDCAPIRequestBytes is the largest request data accepted.
	MaxDCAPIRequestBytes = 1 << 20
	// MaxDCAPISignatures is the most signatures a multi-signed request
	// may carry.
	MaxDCAPISignatures = 8
)

// ParseDCAPIRequestDataParams is the input to ParseDCAPIRequestData.
type ParseDCAPIRequestDataParams struct {
	// Protocol is REQUIRED: the request's "protocol", one of the
	// DCAPIProtocol constants.
	Protocol string
	// Data is REQUIRED: the request's "data", as the platform hands it
	// over.
	Data json.RawMessage
	// Origin is REQUIRED: the calling origin the platform reports, in
	// one of the forms ParseDCAPIRequestParams.Origin takes.
	Origin string
	// VerifierTrust decides whether to trust a signed request's
	// certificate chain: REQUIRED for the signed and multi-signed
	// protocols (pass NoVerifierTrust{} to opt out explicitly), unused
	// for the unsigned one.
	VerifierTrust VerifierTrust

	// VerifierEndpointPolicy authorizes endpoints of certificate-authenticated presentations.
	VerifierEndpointPolicy VerifierEndpointPolicy

	// AcceptX509SANDNS also accepts the x509_san_dns Client Identifier
	// Prefix in a signed or multi-signed request, as
	// ParseDCAPIRequestParams.AcceptX509SANDNS does.
	AcceptX509SANDNS bool

	// Now is the time a signed request's exp and nbf are checked at;
	// nil means time.Now.
	Now func() time.Time
}

// ParseDCAPIRequestData parses an OpenID4VP request delivered through
// the Digital Credentials API in any of the three forms a Wallet must
// support (HAIP 1.0 §5.2: "The Wallet MUST support unsigned, signed,
// and multi-signed requests"), and returns it as ParseDCAPIRequest
// does:
//
//   - DCAPIProtocolSigned: ParseDCAPIRequest of data.request.
//   - DCAPIProtocolMultiSigned: data.request's signatures are tried in
//     order, and the first whose x5c chain VerifierTrust accepts and
//     whose signature verifies authenticates the request: its protected
//     header's client_id must be the leaf's x509_hash (or, with
//     AcceptX509SANDNS, an x509_san_dns one of its names), and its
//     verifier_info is the request's. client_id and verifier_info may
//     appear only there, never in the payload (Appendix A.3.2.2).
//     Signatures that don't verify are skipped, as long as one does.
//     When several Verifiers VerifierTrust accepts signed it, the first
//     one's identity is returned, whichever of them is calling: show
//     the holder the origin too.
//   - DCAPIProtocolUnsigned: data's own members are the request. Its
//     client_id and expected_origins are ignored (Appendix A.2), so the
//     returned AuthorizationRequest has no ClientID or
//     VerifierCertificate: the only thing identifying the Verifier is
//     Origin, which the platform vouches for — show the holder that.
//
// Each is then checked as ParseDCAPIRequest checks a signed request,
// expected_origins excepted for an unsigned one: Origin's form first,
// in every form, and then a signed or multi-signed request is refused
// with a plain error, before any of its signatures is checked, unless
// its expected_origins names Origin. Answer it the same way; the
// presentations are bound to "origin:" + Origin in every form
// (Appendix A.4).
//
// Deprecated: Use [ParseDCAPIRequestDataContext] to pass the caller's context.
func ParseDCAPIRequestData(params ParseDCAPIRequestDataParams) (AuthorizationRequest, error) {
	return ParseDCAPIRequestDataContext(context.Background(), params)
}

// ParseDCAPIRequestDataContext is ParseDCAPIRequestData ended early, with
// ctx's error, once ctx is done: it's checked between a multi-signed
// request's signatures and before the request's query is prepared.
func ParseDCAPIRequestDataContext(ctx context.Context, params ParseDCAPIRequestDataParams) (AuthorizationRequest, error) {
	if err := checkDCAPIOrigin(params.Origin); err != nil {
		return AuthorizationRequest{}, err
	}
	if len(params.Data) > MaxDCAPIRequestBytes {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: data is %d bytes, more than %d", len(params.Data), MaxDCAPIRequestBytes)
	}
	if err := ctx.Err(); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
	}
	switch params.Protocol {
	case DCAPIProtocolSigned:
		return parseSignedDCAPIRequest(ctx, params)
	case DCAPIProtocolMultiSigned:
		return parseMultiSignedDCAPIRequest(ctx, params)
	case DCAPIProtocolUnsigned:
		var wire wireRequestObjectPayload
		if err := strictjson.Unmarshal(params.Data, &wire); err != nil {
			return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: parse data: %w", err)
		}
		return finishDCAPIRequest(ctx, wire, params.Origin, nil, "", nil)
	default:
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: unsupported protocol %q", params.Protocol)
	}
}

// parseSignedDCAPIRequest is ParseDCAPIRequestData for
// DCAPIProtocolSigned.
func parseSignedDCAPIRequest(ctx context.Context, params ParseDCAPIRequestDataParams) (AuthorizationRequest, error) {
	var data struct {
		Request string `json:"request"`
	}
	if err := strictjson.Unmarshal(params.Data, &data); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: data.request must be a signed Request Object: %w", err)
	}
	if data.Request == "" {
		return AuthorizationRequest{}, errors.New("wallet: parse dc api request: data.request must be a signed Request Object")
	}
	return ParseDCAPIRequestContext(ctx, ParseDCAPIRequestParams{
		Request: data.Request, Origin: params.Origin, VerifierTrust: params.VerifierTrust, VerifierEndpointPolicy: params.VerifierEndpointPolicy, AcceptX509SANDNS: params.AcceptX509SANDNS, Now: params.Now,
	})
}

// wireJWSJSON is a JWS in General JWS JSON Serialization (RFC 7515
// §7.2.1).
type wireJWSJSON struct {
	Payload    string `json:"payload"`
	Signatures []struct {
		Protected string `json:"protected"`
		Signature string `json:"signature"`
	} `json:"signatures"`
}

// dcapiSignatureHeader is what a multi-signed request's protected
// header carries for its signer.
type dcapiSignatureHeader struct {
	ClientID     string          `json:"client_id"`
	VerifierInfo json.RawMessage `json:"verifier_info"`
}

// verifyDCAPISignature verifies one signature of a multi-signed request,
// over its one payload, as a JWS of its own in Compact Serialization
// (RFC 7515 §7.2.1, §5.1), and binds the client_id its protected header
// names to the signer's certificate.
func verifyDCAPISignature(ctx context.Context, protected, payloadSegment, signature string, params ParseDCAPIRequestDataParams, now time.Time) (*x509.Certificate, []byte, dcapiSignatureHeader, error) {
	var header dcapiSignatureHeader
	cert, payload, err := verifyRequestObject(ctx, protected+"."+payloadSegment+"."+signature, params.VerifierTrust, now)
	if err != nil {
		return nil, nil, header, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(protected)
	if err != nil || strictjson.Unmarshal(raw, &header) != nil {
		return nil, nil, header, errors.New("malformed protected header")
	}
	if _, err := bindClientID(header.ClientID, cert, params.AcceptX509SANDNS, params.VerifierTrust); err != nil {
		return nil, nil, header, err
	}
	return cert, payload, header, nil
}

// parseMultiSignedDCAPIRequest is ParseDCAPIRequestData for
// DCAPIProtocolMultiSigned.
func parseMultiSignedDCAPIRequest(ctx context.Context, params ParseDCAPIRequestDataParams) (AuthorizationRequest, error) {
	now := requestVerificationTime(params.Now)
	var data struct {
		Request wireJWSJSON `json:"request"`
	}
	if err := strictjson.Unmarshal(params.Data, &data); err != nil {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: data.request must be a Request Object in JWS JSON Serialization: %w", err)
	}
	if data.Request.Payload == "" || len(data.Request.Signatures) == 0 {
		return AuthorizationRequest{}, errors.New("wallet: parse dc api request: data.request must be a Request Object in JWS JSON Serialization")
	}
	if len(data.Request.Signatures) > MaxDCAPISignatures {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %d signatures, more than %d", len(data.Request.Signatures), MaxDCAPISignatures)
	}
	// Every signature signs the one payload: its expected_origins is
	// checked once, before any of them.
	if len(data.Request.Payload) <= jose.MaxCompactBytes {
		if err := refuseOtherOrigin(data.Request.Payload, params.Origin); err != nil {
			return AuthorizationRequest{}, err
		}
	}
	var errs []error
	for i, sig := range data.Request.Signatures {
		if err := ctx.Err(); err != nil {
			return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
		}
		cert, payload, header, err := verifyDCAPISignature(ctx, sig.Protected, data.Request.Payload, sig.Signature, params, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("signature %d: %w", i, err))
			continue
		}
		clientID := header.ClientID
		var wire wireRequestObjectPayload
		if err := strictjson.Unmarshal(payload, &wire); err != nil {
			return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: parse payload: %w", err)
		}
		if err := checkRequestObjectClaims(wire, now); err != nil {
			return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w", err)
		}
		if wire.ClientID != "" || len(wire.VerifierInfo) > 0 {
			return AuthorizationRequest{}, errors.New("wallet: parse dc api request: client_id and verifier_info belong in a multi-signed request's protected headers, not its payload")
		}
		wire.ClientID, wire.VerifierInfo = clientID, header.VerifierInfo
		req, err := finishDCAPIRequest(ctx, wire, params.Origin, cert, clientID, params.VerifierEndpointPolicy)
		if errors.Is(err, ErrUntrustedVerifier) {
			errs = append(errs, err)
			continue
		}
		return req, err
	}
	return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: no signature verifies: %w", errors.Join(errs...))
}

// ParseDCAPIRequestData is the package-level ParseDCAPIRequestData with
// this Wallet's Config.VerifierTrust for signed requests. protocol and
// data are the DC API request's; origin is the calling origin the
// platform reports.
//
// With Config.RequireSignedDCAPIRequests, an unsigned request is refused
// with an error wrapping ErrUntrustedVerifier.
//
// Prefer ParseDCAPIRequestDataContext, whose ctx can end the parse.
//
// Deprecated: Use [Wallet.ParseDCAPIRequestDataContext] to pass the caller's context.
func (w *Wallet) ParseDCAPIRequestData(protocol string, data []byte, origin string) (AuthorizationRequest, error) {
	return w.ParseDCAPIRequestDataContext(context.Background(), protocol, data, origin)
}

// ParseDCAPIRequestDataContext is ParseDCAPIRequestData ended early, with
// ctx's error, once ctx is done.
func (w *Wallet) ParseDCAPIRequestDataContext(ctx context.Context, protocol string, data []byte, origin string) (AuthorizationRequest, error) {
	if protocol == DCAPIProtocolUnsigned && w.cfg.RequireSignedDCAPIRequests {
		return AuthorizationRequest{}, fmt.Errorf("wallet: parse dc api request: %w: unsigned requests are refused (Config.RequireSignedDCAPIRequests)", ErrUntrustedVerifier)
	}
	if protocol != DCAPIProtocolUnsigned && w.cfg.VerifierTrust == nil {
		return AuthorizationRequest{}, errors.New("wallet: parse dc api request: Config.VerifierTrust is required (NoVerifierTrust{} opts out explicitly)")
	}
	now, err := w.requestClock()
	if err != nil {
		return AuthorizationRequest{}, err
	}
	return ParseDCAPIRequestDataContext(ctx, ParseDCAPIRequestDataParams{
		Protocol: protocol, Data: data, Origin: origin, VerifierTrust: w.cfg.VerifierTrust, VerifierEndpointPolicy: w.cfg.VerifierEndpointPolicy, AcceptX509SANDNS: w.cfg.AcceptX509SANDNS, Now: now,
	})
}
