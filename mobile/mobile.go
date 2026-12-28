package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"go.idfoundry.dev/oid4vcgo/svglogo"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// ABIVersion is the version of this package's API across the gomobile
// boundary: its functions, objects, JSON results and error codes. It
// changes whenever any of them changes incompatibly.
const ABIVersion = 20

// BindingVersion returns the loaded Go library's ABI at runtime.
func BindingVersion() int { return ABIVersion }

// BindingRevision identifies compatible additions within BindingVersion.
// Revision 1 adds Android platform trust to wallet and reader construction.
func BindingRevision() int { return 1 }

// LogoImage prepares downloaded display metadata images for a bounded native
// image decoder. Static SVG is returned as PNG. An unsupported image returns nil.
func LogoImage(data []byte) (out []byte) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	image, err := walletflow.LogoImage(data, svglogo.Render)
	if err != nil {
		return nil
	}
	return image
}

// Error codes, at the start of every error's text in brackets.
const (
	// CodeInvalidInput: an argument was malformed.
	CodeInvalidInput = "invalid_input"
	// CodePlatform: a callback into the app failed.
	CodePlatform = "platform"
	// CodeNetwork: a request couldn't be made, got no answer, or timed
	// out.
	CodeNetwork = "network"
	// CodeUnavailable: the service answered that it's failing or busy
	// (HTTP 5xx or 429); trying again later may succeed.
	CodeUnavailable = "unavailable"
	// CodeCancelled: the Operation was cancelled.
	CodeCancelled = "cancelled"
	// CodeNotFound: no key, credential or deferred credential with that
	// ID.
	CodeNotFound = "not_found"
	// CodeWrongStep: a session method called out of turn, or after
	// Close.
	CodeWrongStep = "wrong_step"
	// CodeAuthorizationDenied: the Authorization Server refused, e.g.
	// the holder declined at the issuer (the OAuth error code follows in
	// the message).
	CodeAuthorizationDenied = "authorization_denied"
	// CodeCredentialDenied: the issuer refused a deferred credential.
	CodeCredentialDenied = "credential_denied" //nolint:gosec // an error code, not a credential
	// CodeNoMatchingCredential: nothing the wallet holds answers the
	// Verifier's request.
	CodeNoMatchingCredential = "no_matching_credential"
	// CodeInvalidSelection: a presentation's selection doesn't answer
	// the request as it asks: an unknown query or credential, a
	// credential that doesn't answer its query, more than one for a
	// query that takes one, a required set left unanswered, or two
	// alternatives of one set answered. Also what the holder agreed to
	// no longer holding at Respond: a copy another Verifier has seen
	// would now be presented, or a selected credential was refreshed
	// since it was shown. Nothing is sent.
	CodeInvalidSelection = "invalid_selection"
	// CodeReissueRequired: the credential can't be refreshed (no refresh
	// token was kept, or the Authorization Server no longer accepts it):
	// receive it again from a new offer.
	CodeReissueRequired = "reissue_required"
	// CodeUntrustedVerifier: the Verifier's request is signed with a
	// certificate that doesn't chain to the wallet's verifier_roots, so
	// it's refused unread.
	CodeUntrustedVerifier = "untrusted_verifier"
	// CodeUntrustedIssuer: the offer names a Credential Issuer outside
	// the wallet's credential_issuers, so it's refused before fetching
	// its metadata or asking the holder for a code; or its metadata isn't
	// signed, or is signed naming another issuer, under
	// require_signed_issuer_metadata and require_issuer_metadata_name.
	// Resuming, refreshing and polling a deferred credential are refused
	// the same way for an issuer credential_issuers no longer lists
	// (walletflow.ErrUntrustedIssuer).
	CodeUntrustedIssuer = "untrusted_issuer"
	// CodeDeliveryUnknown: sending a presentation failed in a way that
	// leaves it unknown whether the Verifier received it. It isn't sent
	// again: that could present twice.
	CodeDeliveryUnknown = "delivery_unknown"
	// CodeTLSPin: a pinned host's certificate matched none of its
	// tls_pins: an interception, or a server whose keys changed beyond
	// its pins. Nothing was sent to it.
	CodeTLSPin = "tls_pin"
	// CodeProfileViolation: under "issuance_profile": "haip", the issuer
	// doesn't follow HAIP 1.0 (walletflow.ErrProfileViolation).
	CodeProfileViolation = "profile_violation"
	// CodeBearerAccessToken: the Authorization Server issued a Bearer
	// access token, which the wallet takes only with
	// "allow_bearer_access_tokens"; or a refresh grant or deferred
	// credential was kept with one. Nothing was sent to the issuer with
	// it, and what the wallet keeps is kept
	// (walletflow.ErrBearerAccessToken).
	CodeBearerAccessToken = "bearer_access_token"
	// CodeClientAuthUnsupported: the offer's Authorization Server takes
	// no client authentication the wallet can give: a Wallet Attestation
	// needs a WalletProvider and client_id
	// (walletflow.ErrClientAuthUnsupported).
	CodeClientAuthUnsupported = "client_auth_unsupported"
	// CodeProofUnsupported: the issuer takes no proof the wallet can give
	// for a credential: a key attestation needs a WalletProvider
	// (walletflow.ErrProofUnsupported).
	CodeProofUnsupported = "proof_unsupported"
	// CodeRequestRefused: the wallet refused an authentic presentation
	// request it must not answer — transaction_data it doesn't support,
	// or a parameter OpenID4VP forbids — and told the Verifier
	// (walletflow.ErrRequestRefused). Detail is the OpenID4VP error code
	// sent, such as invalid_transaction_data.
	CodeRequestRefused = "request_refused"
	// CodeDocumentNotValid means that a document failed the reader's status
	// policy. Detail is the status, including "none" when a reference is
	// required. CheckStatus returns it directly under "require_reference";
	// the Swift and Kotlin reader sessions also use it under "check".
	CodeDocumentNotValid = "document_not_valid"
	// CodeProtocol: an issuer, Authorization Server or Verifier answered
	// with an error, or with something the wallet refuses.
	CodeProtocol = "protocol"
	// CodeInternal: a bug, or anything else.
	CodeInternal = "internal"
)

// Error is an error as it crosses the boundary: its text is
// "[Code] Message", or "[Code:Detail] Message" when the issuer,
// Authorization Server or Verifier answered with an error code of its
// own (Detail: an OAuth error code such as invalid_grant, which a wrong
// PIN gets).
type Error struct {
	Code    string
	Detail  string
	Message string
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return "[" + e.Code + ":" + e.Detail + "] " + e.Message
	}
	return "[" + e.Code + "] " + e.Message
}

func newError(code string, err error) error {
	return &Error{Code: code, Message: cleanText(err.Error())}
}

var errBoundary = errors.New("wallet operation failed internally")

// recoverMobileError translates a recoverable Go panic at the language boundary.
// Native callers get the existing stable error code, without the panic payload.
func recoverMobileError(err *error) {
	if recover() != nil {
		*err = newError(CodeInternal, errBoundary)
	}
}

// recoverTo is recoverMobileError for a call that returns no error: a
// recoverable panic leaves *out as failure, the call's documented
// failure value, and fails b, when the call is on a session handle, so
// the handle's operations report internal from then on. Deferred before
// a lock the call takes, so the lock is released first.
func recoverTo[T any](b *sessionBoundary, out *T, failure T) {
	if recover() != nil {
		if b != nil {
			b.failed.Store(true)
		}
		*out = failure
	}
}

// recoverOnly is recoverTo for a call that returns nothing.
func recoverOnly(b *sessionBoundary) {
	if recover() != nil && b != nil {
		b.failed.Store(true)
	}
}

// failedResultJSON is a JSON-returning call's result after a
// recoverable panic: {"abi", "error"}, error being the internal error
// an operation reports in its place.
var failedResultJSON = func() string {
	text, _ := marshal(struct {
		result
		Error string `json:"error"`
	}{result{ABIVersion}, newError(CodeInternal, errBoundary).Error()})
	return text
}()

// sessionBoundary prevents another operation on a handle whose host callback
// unwound through mutable session state. Closing the original handle still
// releases its resources. New sessions are independent.
type sessionBoundary struct{ failed atomic.Bool }

func (s *sessionBoundary) contain(err *error) {
	if recover() != nil {
		s.failed.Store(true)
		*err = newError(CodeInternal, errBoundary)
	}
}

func failedSession() error { return newError(CodeInternal, errBoundary) }

// result is the JSON envelope's common part.
type result struct {
	ABI int `json:"abi"`
}

// PreviewOfferLink returns the first host an external offer would contact.
// It performs no network access and exposes no grant codes.
func PreviewOfferLink(link string) (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	p, err := wallet.ParseCredentialOfferLink(link)
	if err != nil {
		return "", newError(CodeInvalidInput, err)
	}
	b, err := json.Marshal(struct {
		result
		Host       string `json:"host"`
		Referenced bool   `json:"referenced"`
	}{result{ABIVersion}, p.Host, p.Reference != nil})
	if err != nil {
		return "", newError(CodeInternal, err)
	}
	return string(b), nil
}

// ParseRequestLink parses an OpenID4VP request link (openid4vp://?…) and
// returns {"abi", "client_id", "request_uri", "request_uri_method"}.
func ParseRequestLink(link string) (boundResult string, boundErr error) {
	defer recoverMobileError(&boundErr)
	parsed, err := wallet.ParseAuthorizationRequestLink(link)
	if err != nil {
		return "", newError(CodeInvalidInput, err)
	}
	out, err := json.Marshal(struct {
		result
		ClientID         string `json:"client_id"`
		RequestURI       string `json:"request_uri"`
		RequestURIMethod string `json:"request_uri_method,omitempty"`
	}{result{ABIVersion}, parsed.ClientID, parsed.RequestURI, parsed.RequestURIMethod})
	if err != nil {
		return "", newError(CodeInternal, err)
	}
	return string(out), nil
}

// Operation is a long call the app can cancel from another thread.
type Operation struct {
	ctx    context.Context
	cancel context.CancelFunc

	// refusalRedirect is the redirect_uri the Verifier answered a
	// request StartPresentation refused under this Operation with
	// (TakeRefusalRedirect).
	refusalMu       sync.Mutex
	refusalRedirect string
}

// NewOperation returns an Operation that times out after timeoutMillis
// (0: never).
func NewOperation(timeoutMillis int64) *Operation {
	if timeoutMillis > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMillis)*time.Millisecond)
		return &Operation{ctx: ctx, cancel: cancel}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Operation{ctx: ctx, cancel: cancel}
}

// Cancel cancels the operation: a call using it returns a "cancelled"
// error. Safe to call more than once, and from any thread.
func (o *Operation) Cancel() {
	defer recoverOnly(nil)
	o.cancel()
}

// TakeRefusalRedirect returns, once, the redirect_uri the Verifier
// answered with when StartPresentation, called with this Operation,
// failed with request_refused; "" for none and for one the wallet
// doesn't follow. Ask the holder before opening one that isn't https,
// as Wallet.TakeRefusalRedirect says. Unlike Wallet.TakeRefusalRedirect,
// which holds the latest refusal of any call, it is this call's own, so
// concurrent presentations each get their Verifier's.
func (o *Operation) TakeRefusalRedirect() string {
	if o == nil {
		return ""
	}
	o.refusalMu.Lock()
	defer o.refusalMu.Unlock()
	uri := o.refusalRedirect
	o.refusalRedirect = ""
	return uri
}

// setRefusalRedirect records uri as op's refusal redirect; nothing for
// a nil Operation.
func (o *Operation) setRefusalRedirect(uri string) {
	if o == nil {
		return
	}
	o.refusalMu.Lock()
	defer o.refusalMu.Unlock()
	o.refusalRedirect = uri
}

// context is op's context; a nil Operation never ends.
func (o *Operation) context() context.Context {
	if o == nil {
		return context.Background()
	}
	return o.ctx
}
