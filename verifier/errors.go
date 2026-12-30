package verifier

import (
	"errors"
	"fmt"
)

// Error describes a failed presentation check. Its Reason identifies
// the check, including whether a credential was revoked, suspended or
// its status could not be established. Use errors.As to inspect the
// Reason and errors.Is or errors.As to inspect the underlying cause.
// Configuration errors and application-defined Accept errors can also
// reach the caller. Transactions.ResponseHandler gives the wallet a
// generic response to a presentation refusal.
type Error struct {
	reason      Reason
	description string
	cause       error
}

// Reason is why a response or presentation failed verification, for a
// caller to branch on without matching error text.
type Reason string

const (
	// ReasonMalformed: a presentation that doesn't decode or parse, or a
	// VP Token with no presentation, or more than a query takes.
	ReasonMalformed Reason = "malformed"
	// ReasonStateMismatch: a response, or error response, whose state
	// isn't the request's: not an answer to it.
	ReasonStateMismatch Reason = "state_mismatch"
	// ReasonNotAnswered: what was presented doesn't answer the query, or
	// a credential's claims don't satisfy its Credential Query.
	ReasonNotAnswered Reason = "not_answered"
	// ReasonUntrustedIssuer: the issuer's key couldn't be resolved to a
	// trusted one, its certificate chain or document signer checks
	// failed, or it isn't one of the query's trusted_authorities.
	ReasonUntrustedIssuer Reason = "untrusted_issuer"
	// ReasonInvalidCredential: the credential's own signature or
	// validity (expiry, digests, status claim shape) failed.
	ReasonInvalidCredential Reason = "invalid_credential" //nolint:gosec // a failure reason, not a credential
	// ReasonRefused identifies an Accept refusal without a more specific
	// verifier reason. A hook that calls a verifier policy preserves its
	// reason, such as ReasonRevoked. The hook error is available through errors.Is/As.
	ReasonRefused Reason = "refused"
	// ReasonRevoked means a verified Token Status List reports INVALID
	// or a verified mdoc identifier list includes the credential.
	ReasonRevoked Reason = "revoked"
	// ReasonSuspended means a verified Token Status List reports SUSPENDED.
	ReasonSuspended Reason = "suspended"
	// ReasonStatusNotValid covers other non-VALID Token Status List
	// values. A wrapped *statuslist.NotValidError carries the value.
	ReasonStatusNotValid Reason = "status_not_valid"
	// ReasonStatusUnavailable means the referenced list could not be read
	// or verified. The cause can be a fetch failure or a verification
	// failure such as an untrusted list signer.
	ReasonStatusUnavailable Reason = "status_unavailable"
	// ReasonHolderBinding: the holder binding failed: the Key Binding
	// JWT or mdoc device authentication, its key, audience, nonce or
	// age.
	ReasonHolderBinding Reason = "holder_binding"
	// ReasonUnrequestedClaims: a presentation discloses claims its
	// Credential Query didn't ask for (see
	// VerifyResponseRequest.AllowUnrequestedClaims).
	ReasonUnrequestedClaims Reason = "unrequested_claims"
	// ReasonMdocDCAPIResponse: an org-iso-mdoc response
	// (Transactions.HandleMdocDCAPIResponse) that didn't decrypt or
	// verify — its encryption, its document's issuer or device
	// signature, its validity, or what it disclosed — when the cause
	// carries no Reason of its own.
	ReasonMdocDCAPIResponse Reason = "mdoc_dcapi_response"
	// ReasonTooManyAnswers: an answer to a request that has been sent
	// more answers than TransactionsConfig.ResponseKeyCalls allows to
	// be decrypted with a key TransactionsConfig.ResponseKeys holds. It
	// wasn't decrypted: it says nothing about the answer itself.
	ReasonTooManyAnswers Reason = "too_many_answers"
)

// description is a fixed description of r, for a display that mustn't
// show what an answer's sender wrote (Transaction.LastError).
func (r Reason) description() string {
	switch r {
	case ReasonMalformed:
		return "it is malformed (malformed)"
	case ReasonStateMismatch:
		return "its state isn't this request's (state_mismatch)"
	case ReasonNotAnswered:
		return "what it presents doesn't answer the request (not_answered)"
	case ReasonUntrustedIssuer:
		return "a credential's issuer isn't trusted for it (untrusted_issuer)"
	case ReasonInvalidCredential:
		return "a credential's signature or validity failed (invalid_credential)"
	case ReasonRefused:
		return "the application refused the presentation (refused)"
	case ReasonRevoked:
		return "a credential was revoked (revoked)"
	case ReasonSuspended:
		return "a credential was suspended (suspended)"
	case ReasonStatusNotValid:
		return "a credential's status is not valid (status_not_valid)"
	case ReasonStatusUnavailable:
		return "a credential's status could not be checked (status_unavailable)"
	case ReasonHolderBinding:
		return "a credential's holder binding failed (holder_binding)"
	case ReasonUnrequestedClaims:
		return "a credential discloses claims the request didn't ask for (unrequested_claims)"
	case ReasonMdocDCAPIResponse:
		return "the org-iso-mdoc response didn't decrypt or verify (mdoc_dcapi_response)"
	case ReasonTooManyAnswers:
		return "the request was sent more answers than are decrypted for one: begin a new request (too_many_answers)"
	}
	return "it failed verification"
}

func newError(reason Reason, description string, cause error) *Error {
	return &Error{reason: reason, description: description, cause: cause}
}

func applicationRefusal(cause error) error {
	var classified *Error
	if errors.As(cause, &classified) && classified != nil && classified.Reason() != "" {
		return cause
	}
	return newError(ReasonRefused, "application refused the presentation", cause)
}

// Reason is why verification failed.
func (e *Error) Reason() Reason { return e.reason }

// Error implements the error interface.
func (e *Error) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("verifier: %s: %v", e.description, e.cause)
	}
	return fmt.Sprintf("verifier: %s", e.description)
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.cause }
