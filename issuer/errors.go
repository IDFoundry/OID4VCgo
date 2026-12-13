package issuer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrorCode is the closed set of error codes this package's endpoints
// return: §8.3.1.2's own Credential Request/Response codes, §9.3's
// additional invalid_transaction_id, §11.3's own separate Notification
// Request error codes, and RFC 6749 §5.2's own Token Error Response
// codes for ExchangePreAuthorizedCode.
type ErrorCode string

const (
	ErrorInvalidCredentialRequest    ErrorCode = "invalid_credential_request" //nolint:gosec // an OID4VCI error code, not a credential
	ErrorUnknownCredentialConfig     ErrorCode = "unknown_credential_configuration"
	ErrorUnknownCredentialIdentifier ErrorCode = "unknown_credential_identifier"
	ErrorInvalidProof                ErrorCode = "invalid_proof"
	ErrorInvalidNonce                ErrorCode = "invalid_nonce"
	ErrorCredentialRequestDenied     ErrorCode = "credential_request_denied" //nolint:gosec // an OID4VCI error code, not a credential

	// ErrorInvalidEncryptionParameters is §8.3.1.2's own dedicated code
	// for §10 encryption failures — "the encryption parameters in the
	// Credential Request are either invalid or missing," including the
	// case where this issuer requires an encrypted Response but the
	// Request didn't arrive encrypted. Confirmed live against the real
	// OIDF conformance suite's own fail-unsupported-encryption-algorithm
	// module: it specifically checks for this code, not the more
	// generic ErrorInvalidCredentialRequest every encryption failure in
	// this package used before this fix.
	ErrorInvalidEncryptionParameters ErrorCode = "invalid_encryption_parameters"

	// ErrorInvalidTransactionID is the Deferred Credential Endpoint's
	// own additional error code (§9.3): the request's transaction_id
	// was not issued by this Credential Issuer, or was already used to
	// obtain a Credential.
	ErrorInvalidTransactionID ErrorCode = "invalid_transaction_id"

	// ErrorInvalidNotificationID and ErrorInvalidNotificationRequest
	// are the Notification Endpoint's own, separate error code set
	// (§11.3) — distinct from the codes above, which are all
	// Credential/Deferred Credential Endpoint errors (§8.3.1.2/§9.3).
	ErrorInvalidNotificationID      ErrorCode = "invalid_notification_id"
	ErrorInvalidNotificationRequest ErrorCode = "invalid_notification_request"

	// ErrorInvalidTokenRequest and ErrorInvalidGrant are
	// ExchangePreAuthorizedCode's own error codes — RFC 6749 §5.2's own
	// Token Error Response vocabulary ("invalid_request"/"invalid_grant"),
	// a third, separate code set from the two above (the Pre-Authorized
	// Code Flow's own Token Request/Response, §6.1/§6.2, isn't a
	// Credential Request/Response or a Notification Request). The Go
	// constant name for "invalid_request" is disambiguated from
	// ErrorInvalidCredentialRequest above, whose own wire value is the
	// different string "invalid_credential_request".
	ErrorInvalidTokenRequest ErrorCode = "invalid_request"
	ErrorInvalidGrant        ErrorCode = "invalid_grant"

	// ErrorInvalidAuthorizationDetails refuses a Token Request's
	// authorization_details (RFC 9396 §5).
	ErrorInvalidAuthorizationDetails ErrorCode = "invalid_authorization_details"

	// ErrorInvalidTarget refuses a Token Request naming an RFC 8707
	// resource other than this Credential Issuer (RFC 8707 §2;
	// ExchangePreAuthorizedCodeRequest.Resources).
	ErrorInvalidTarget ErrorCode = "invalid_target"

	// ErrorInsufficientScope is the Credential Endpoint's answer to an
	// access token that doesn't authorize the requested Credential
	// Configuration: OpenID4VCI §8.3.1.1 has it return "an
	// authorization error response such as defined in Section 3 of
	// [RFC6750]", which is 403 insufficient_scope with a
	// WWW-Authenticate challenge (RFC 6750 §3.1; RFC 9449 §7.1 for DPoP).
	ErrorInsufficientScope ErrorCode = "insufficient_scope"

	// ErrorInvalidToken refuses an access token issued for another
	// resource server (AuthorizedRequest.Audience): 401 invalid_token
	// with a WWW-Authenticate challenge (RFC 6750 §3.1; RFC 9449 §7.1
	// for DPoP).
	ErrorInvalidToken ErrorCode = "invalid_token"
)

// Error is the error type RequestCredential returns for a Credential
// Request/Response error (§8.3.1.2): HTTP 400 for every code above but
// ErrorInvalidToken (401) and ErrorInsufficientScope (403), the access
// token errors of RFC 6750 §3.1.
// Code and PublicDescription are safe to put directly into a Credential
// Error Response body; the underlying cause (Unwrap) is for logs only
// and must never be copied into a public response. A failure
// RequestCredential can't attribute to the request itself (e.g. an
// unexpected error from a Dependencies collaborator) is returned as a
// plain error instead — see WriteError.
type Error struct {
	code        ErrorCode
	httpStatus  int
	description string
	cause       error
}

// NewError builds an error response for a failure the caller decides —
// most often ErrorCredentialRequestDenied, when the issuer's own
// business rules refuse a request that is otherwise valid (§8.3.1.2:
// "the Credential Request has not been accepted by the Credential
// Issuer"). Its HTTP status is 400, but 401 for ErrorInvalidToken and
// 403 for ErrorInsufficientScope (RFC 6750 §3.1). description goes
// into the response's error_description as it is, so it must be safe
// to show the Wallet: never put passport data, internal errors or
// secrets in it. Write it with WriteJSON, or return it through
// WriteError.
func NewError(code ErrorCode, description string) *Error {
	status := http.StatusBadRequest
	switch code {
	case ErrorInvalidToken:
		status = http.StatusUnauthorized
	case ErrorInsufficientScope:
		status = http.StatusForbidden
	}
	return newError(code, status, description, nil)
}

func newError(code ErrorCode, httpStatus int, description string, cause error) *Error {
	return &Error{code: code, httpStatus: httpStatus, description: description, cause: cause}
}

// Code returns the error code.
func (e *Error) Code() ErrorCode { return e.code }

// PublicDescription returns a short, safe-to-expose description.
func (e *Error) PublicDescription() string { return e.description }

// HTTPStatus returns the HTTP status code an adapter should respond with.
func (e *Error) HTTPStatus() int { return e.httpStatus }

// Error implements the error interface. Its output includes the
// internal cause and is meant for logs, not for a public response.
func (e *Error) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("issuer: %s: %s: %v", e.code, e.description, e.cause)
	}
	return fmt.Sprintf("issuer: %s: %s", e.code, e.description)
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.cause }

// wwwAuthenticate is the header an insufficient_scope or invalid_token
// error carries its challenges in (RFC 6750 §3; RFC 9449 §7.1).
const wwwAuthenticate = "WWW-Authenticate"

// WriteJSON writes e as a complete error response — a Credential Error
// Response (§8.3.1.2) for a Credential/Deferred Credential Endpoint
// error, or a Token Error Response (RFC 6749 §5.2) for an
// ExchangePreAuthorizedCode error — to w: the "application/json"
// Content-Type, e's own
// HTTPStatus, and a {"error": ..., "error_description": ...} body
// built from Code and PublicDescription — never Unwrap's cause. Must
// be called before anything else writes to w.
func (e *Error) WriteJSON(w http.ResponseWriter) {
	e.writeJSON(w, "")
}

// writeError retains the issuer error for the application's OnError callback.
// Only the HTTP challenge for a token refusal depends on the verifier's policy.
func (g Grant) writeError(w http.ResponseWriter, r *http.Request, tokens AccessTokenVerifier, err error) {
	var refusal *Error
	if !errors.As(err, &refusal) || !refusal.tokenRefusal() {
		WriteError(w, err)
		return
	}
	if g.TokenError != nil {
		if challenge := g.TokenError(refusal.code, errorDescription(refusal.description)); challenge != nil {
			w.Header().Set("Cache-Control", "no-store")
			tokens.WriteError(w, challenge)
			return
		}
	}
	refusal.writeJSON(w, presentedScheme(r))
}

func (e *Error) tokenRefusal() bool {
	return e.code == ErrorInvalidToken || e.code == ErrorInsufficientScope
}

// presentedScheme is used only to format an already verified request's response.
func presentedScheme(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	token = strings.Trim(token, " ")
	if !ok || token == "" || strings.ContainsAny(token, ", \t") {
		return ""
	}
	for _, known := range []string{"DPoP", "Bearer"} {
		if strings.EqualFold(scheme, known) {
			return known
		}
	}
	return ""
}

func (e *Error) writeJSON(w http.ResponseWriter, scheme string) {
	if e.tokenRefusal() {
		param := ` error="` + string(e.code) + `"`
		if scheme != "" {
			w.Header().Add(wwwAuthenticate, scheme+param)
		} else {
			// There is no verified or unambiguous HTTP scheme available.
			w.Header().Add(wwwAuthenticate, "DPoP"+param)
			w.Header().Add(wwwAuthenticate, "Bearer"+param)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	// RFC 6749 §5.2 has a Token Endpoint's error responses, which
	// ExchangePreAuthorizedCode's are, marked no-store; the Credential
	// Endpoint's answer one request, so they're marked alike.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.httpStatus)
	_ = json.NewEncoder(w).Encode(struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description,omitempty"`
	}{Error: string(e.code), ErrorDescription: errorDescription(e.description)})
}

// WriteError writes err to w: err's own WriteJSON if err is a *Error
// (as every error this package's own Request* methods return for a
// failure they can attribute to the request itself is), or a generic
// 500 otherwise — the one case this package can't itself produce a
// *Error for, e.g. an unexpected error from a Dependencies
// collaborator (see Error's own doc comment). Saves every HTTP adapter
// from reimplementing this same errors.As-or-fallback dance itself —
// mirrors fapigo/resource.WriteError's identical role on the resource-
// server side.
func WriteError(w http.ResponseWriter, err error) {
	var issErr *Error
	if errors.As(err, &issErr) {
		issErr.WriteJSON(w)
		return
	}
	http.Error(w, "server_error", http.StatusInternalServerError)
}

// errorDescription is description as error_description allows it:
// printable ASCII without '"' or '\' (RFC 6749 §5.2, OID4VCI
// §8.3.1.2). Quotes become apostrophes, other characters '?'.
func errorDescription(description string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '"':
			return '\''
		case r == '\\' || r < 0x20 || r > 0x7e:
			return '?'
		default:
			return r
		}
	}, description)
}
