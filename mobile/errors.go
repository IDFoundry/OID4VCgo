package mobile

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"go.idfoundry.dev/fapigo/client"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/displaytext"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// classify gives err its code as it crosses the boundary, with a message
// fit for an app's logs: it never carries what the issuer,
// Authorization Server or Verifier said in its own words (an
// error_description, an error body), a URL's path or query (which can
// carry a pre-authorized code, a request_uri or a response_code), what
// follows the scheme of a URI without an authority (an app's redirect
// with its code, a mailto: or urn: URI), or control characters. The
// remote party's OAuth error code, checked to be
// a plain token, is the Detail. An error the remote party gave no code
// for, caused by a certificate revocation check, has the wallet's own
// (revocationDetail).
func classify(err error) error {
	if err == nil {
		return nil
	}
	return revocationDetail(classifyCode(err), err)
}

// DetailCertificateRevoked is the detail of an error whose cause is a
// certificate in a chain the wallet or reader checked being revoked
// (certrevocation.ErrRevoked): a credential's issuer on receipt, a
// Verifier's or mdoc reader's request signer, a status list's signer,
// or, from a ProximityReader, a document's signer. The code is the one
// the error has anyway (protocol, untrusted_verifier); the message names
// the certificate.
const DetailCertificateRevoked = "certificate_revoked"

// DetailNoCurrentCRL is the detail of an error whose cause is a
// revocation check that couldn't be decided because the CA's
// Certificate Revocation List held isn't current, or none is held
// (certrevocation.ErrNoCurrentCRL): refresh the lists (RefreshCRLs, or
// SetCRLs) and try again.
const DetailNoCurrentCRL = "no_current_crl"

// revocationDetail is classified, err as it crosses the boundary, with
// DetailCertificateRevoked or DetailNoCurrentCRL as its detail when err
// was caused by a certificate revocation check and it has no detail of
// its own.
func revocationDetail(classified, err error) error {
	var e *Error
	if !errors.As(classified, &e) || e.Detail != "" {
		return classified
	}
	e.Detail = revocationCause(err)
	return e
}

// revocationCause is DetailCertificateRevoked or DetailNoCurrentCRL
// when err was caused by a certificate revocation check, "" otherwise.
func revocationCause(err error) string {
	switch {
	case errors.Is(err, certrevocation.ErrRevoked):
		return DetailCertificateRevoked
	case errors.Is(err, certrevocation.ErrNoCurrentCRL):
		return DetailNoCurrentCRL
	}
	return ""
}

// classifyCode is classify's code and message for err.
func classifyCode(err error) error {
	var mobileErr *Error
	var denied *walletflow.AuthorizationDeniedError
	var protocol *wallet.Error
	var rejected *wallet.DirectPostRejectedError
	var refusedRequest *walletflow.RequestRefusedError
	var clientErr *client.Error
	var urlErr *url.Error
	var netErr net.Error
	switch {
	case errors.Is(err, walletflow.ErrDeliveryUnknown):
		// Before cancellation and network errors, which it wraps: the
		// Verifier may have the presentation even when the app cancelled
		// it as it was sent, so it's never reported as nothing sent, and
		// sending again could present twice.
		return newError(CodeDeliveryUnknown, walletflow.ErrDeliveryUnknown)
	case errors.Is(err, context.Canceled), errors.Is(err, wallet.ErrDCAPICancelled):
		return newError(CodeCancelled, errors.New("cancelled"))
	case errors.Is(err, context.DeadlineExceeded):
		// A request's own timeout, or the Operation's: either way, the
		// service didn't answer in time.
		return newError(CodeNetwork, errors.New("the request timed out"))
	case errors.Is(err, walletflow.ErrTLSPinMismatch):
		return newError(CodeTLSPin, walletflow.ErrTLSPinMismatch)
	case errors.Is(err, walletflow.ErrReissueRequired):
		// Before a callback's error, which it may wrap: a Wallet
		// Provider's refusal to attest a refresh grant's instance key
		// again (instance_key_expired, …) means receiving it again.
		return newError(CodeReissueRequired, err)
	case errors.As(err, &mobileErr):
		// A KeyStore or other callback's error, inside walletflow's
		// context, with its detail: a Wallet Provider's error code.
		return &Error{Code: mobileErr.Code, Detail: mobileErr.Detail, Message: cleanText(err.Error())}
	case errors.Is(err, walletflow.ErrWrongStep):
		return newError(CodeWrongStep, err)
	case errors.Is(err, walletflow.ErrTerminated):
		// The app ended the session while the holder key was signing:
		// nothing is sent.
		return newError(CodeCancelled, err)
	case errors.As(err, &denied):
		return &Error{Code: CodeAuthorizationDenied, Detail: errorCode(denied.Code), Message: "the authorization server didn't authorize the request"}
	case errors.Is(err, walletflow.ErrCredentialDenied):
		return newError(CodeCredentialDenied, err)
	case errors.Is(err, walletflow.ErrNoMatchingCredential):
		return newError(CodeNoMatchingCredential, err)
	case errors.Is(err, walletflow.ErrInvalidSelection):
		return newError(CodeInvalidSelection, err)
	case errors.Is(err, walletflow.ErrLinkable):
		// What the holder agreed to no longer holds: the selection would
		// now present a copy another Verifier has seen. Nothing was sent.
		return newError(CodeInvalidSelection, walletflow.ErrLinkable)
	case errors.Is(err, walletflow.ErrCredentialChanged):
		// Likewise: a selected credential was refreshed since the
		// holder was shown it. Nothing was sent.
		return newError(CodeInvalidSelection, walletflow.ErrCredentialChanged)
	case errors.Is(err, walletflow.ErrRefreshInProgress):
		// The app's other process is refreshing with the grant: retry
		// once it's done.
		return &Error{Code: CodeUnavailable, Detail: DetailRefreshInProgress, Message: "another process is refreshing with this refresh grant"}
	case errors.Is(err, walletflow.ErrTooManyDeferred):
		// The wallet's own bound: retry once deferred credentials have
		// been issued or abandoned.
		return &Error{Code: CodeUnavailable, Detail: DetailTooManyDeferred, Message: "too many deferred credentials are pending"}
	case errors.Is(err, wallet.ErrUntrustedVerifier):
		return newError(CodeUntrustedVerifier, wallet.ErrUntrustedVerifier)
	case errors.Is(err, walletflow.ErrUntrustedIssuer):
		return newError(CodeUntrustedIssuer, walletflow.ErrUntrustedIssuer)
	case errors.As(err, &refusedRequest):
		// Not the description: the message never carries a remote
		// party's text.
		return &Error{Code: CodeRequestRefused, Detail: errorCode(refusedRequest.Code), Message: "the wallet refused the verifier's request"}
	case errors.Is(err, walletflow.ErrMalformedRequest):
		// What the platform handed over, not a service's refusal.
		return newError(CodeInvalidInput, walletflow.ErrMalformedRequest)
	case errors.Is(err, walletflow.ErrNotConfigured):
		return notConfigured(err)
	case errors.Is(err, walletflow.ErrNotFound):
		return newError(CodeNotFound, err)
	case errors.Is(err, walletflow.ErrProfileViolation):
		return newError(CodeProfileViolation, err)
	case errors.Is(err, walletflow.ErrBearerAccessToken):
		return newError(CodeBearerAccessToken, errors.New(`the Authorization Server issued a Bearer access token, which the wallet takes only with "allow_bearer_access_tokens"`))
	case errors.Is(err, walletflow.ErrClientAuthUnsupported):
		return newError(CodeClientAuthUnsupported, err)
	case errors.Is(err, walletflow.ErrProofUnsupported), errors.Is(err, walletflow.ErrFormatUnsupported):
		return newError(CodeProofUnsupported, err)
	case errors.As(err, &protocol):
		return refused(protocol.HTTPStatus, protocol.Code, "the issuer or authorization server")
	case errors.As(err, &rejected):
		return refused(rejected.StatusCode, rejected.Code, "the verifier")
	case errors.As(err, &urlErr) && urlErr.Op == "parse":
		// A malformed link: don't echo it, it may carry a
		// pre-authorized code.
		return newError(CodeInvalidInput, errors.New("malformed link or URL"))
	case errors.As(err, &urlErr):
		// Its URL can carry a request_uri or a code: only the failure.
		return newError(CodeNetwork, fmt.Errorf("network error: %w", urlErr.Err))
	case errors.As(err, &netErr):
		return newError(CodeNetwork, fmt.Errorf("network error: %w", netErr))
	case errors.As(err, &clientErr):
		if resp, ok := clientErr.ServerResponse(); ok {
			return refused(resp.HTTPStatus, resp.Code, "the authorization server")
		}
		if clientErr.Code() == client.ErrorTransport {
			// No answer: the request wasn't sent, or its response
			// couldn't be read. A cause that is a url.Error or a
			// net.Error was classified above; this is any other, such as
			// a connection dropped mid-response. Not its text, which can
			// carry the URL.
			return newError(CodeNetwork, errors.New("network error: the authorization server didn't answer"))
		}
		return newError(CodeProtocol, fmt.Errorf("the authorization server's answer couldn't be used (%s)", clientErr.Code()))
	default:
		return newError(CodeProtocol, err)
	}
}

// DetailNotConfigured is the detail of an invalid_input error for a call
// the configuration the app passed lacks what it needs for — issuer_roots
// or redirect_uri to receive credentials, verifier_roots to present
// them, a WalletProvider and client_id under the haip issuance profile —
// rather than for a malformed argument: the integration to fix, not
// the holder's input.
const DetailNotConfigured = "not_configured"

// DetailRefreshInProgress is the detail of an unavailable error from
// RefreshCredential while another process sharing the CredentialStore —
// the app's extension, say — is redeeming the same refresh grant: the
// refresh token is never redeemed twice at once. Try again once that
// refresh is done.
const DetailRefreshInProgress = "refresh_in_progress"

// DetailTooManyDeferred is the detail of an unavailable error when
// the wallet has reserved or retained 64 deferred places for the issuer,
// or 256 in all. Poll or abandon saved credentials to free capacity.
const DetailTooManyDeferred = "too_many_deferred"

// configNames are walletflow's names for what a wallet is configured
// with, and NewWallet's for them.
var configNames = strings.NewReplacer(
	"Config.IssuerRoots", "issuer_roots",
	"Config.RedirectURI", "redirect_uri",
	"Config.VerifierTrust", "verifier_roots",
	"Config.ClientID", "client_id",
	"Dependencies.Provider", "a WalletProvider",
	"under ProfileHAIP", `under "issuance_profile": "haip"`,
)

// notConfigured is err, a walletflow.ErrNotConfigured, as invalid_input
// with DetailNotConfigured, naming NewWallet's configuration keys
// rather than walletflow's fields.
func notConfigured(err error) error {
	return &Error{Code: CodeInvalidInput, Detail: DetailNotConfigured, Message: cleanText(configNames.Replace(err.Error()))}
}

// refused is a remote party's error response: by whom, its HTTP status
// and OAuth error code, never its description. A 5xx or 429 is
// unavailable, worth trying again later.
func refused(status int, code, by string) error {
	c := CodeProtocol
	if status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
		c = CodeUnavailable
	}
	msg := by + " refused the request"
	if status != 0 {
		msg += fmt.Sprintf(" (HTTP %d)", status)
	}
	return &Error{Code: c, Detail: errorCode(code), Message: msg}
}

// maxMessage caps an error message's length, in runes.
const maxMessage = 300

// urlPattern matches a URL, to cut it to its scheme and host.
var urlPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]*`)

// uriPattern matches a URI whose scheme starts a word, and what follows
// its colon up to a space, quote or angle bracket: group 1 is what's
// before it, 2 the scheme and 3 the rest. Not a name with a colon after
// it inside another (invalid_request:, x509_hash:), whose underscore
// isn't a scheme's, nor a bracketed [code:detail], nor a colon followed
// by a space (key: value).
var uriPattern = regexp.MustCompile(`(^|[^A-Za-z0-9+.\-_\[])([A-Za-z][A-Za-z0-9+.\-]*):([^\s"'<>]+)`)

// urlStart matches the start of a URL, scheme://.
var urlStart = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// cleanText is s fit for an app's logs: each URL cut to its scheme and
// host, and each other URI to its scheme (cutURIs), then fit as
// displaytext.Shorten does to at most maxMessage runes, control
// characters and line or paragraph separators made spaces and invisible
// format characters dropped.
func cleanText(s string) string {
	s = urlPattern.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" {
			return "<URL>"
		}
		return u.Scheme + "://" + u.Host
	})
	return displaytext.Shorten(cutURIs(s), maxMessage)
}

// cutURIs is s with each URI that has no authority cut to its scheme:
// what follows the colon of a mailto:, urn:, data: or tel: URI, an
// openid4vp: or openid-credential-offer: link, or an app's redirect
// (com.example.wallet:/cb?code=…) can carry an identifier or a token.
// Punctuation ending a sentence after one stays. What only looks like
// one is kept: a host and port (issuer.example:443, or :443: as a dial
// error writes it), an IPv6 address, and a URL cleanText cut already,
// alone or after another scheme (origin:https://verifier.example). So
// is an IETF protocol parameter's URN (isIETFParamsURN), such as a
// grant type the wallet names in its own errors.
func cutURIs(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range uriPattern.FindAllStringSubmatchIndex(s, -1) {
		end := m[1]
		for end > m[6] && strings.IndexByte(".,;!?)", s[end-1]) >= 0 {
			end--
		}
		uri, scheme, rest := s[m[4]:end], s[m[4]:m[5]], s[m[6]:end]
		if rest == "" || strings.HasPrefix(rest, "//") || urlStart.MatchString(rest) || isPort(strings.TrimSuffix(rest, ":")) || isIETFParamsURN(scheme, rest) {
			continue
		}
		if _, err := netip.ParseAddr(uri); err == nil {
			continue
		}
		b.WriteString(s[last:m[4]])
		b.WriteString(scheme + ":")
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// isIETFParamsURN reports whether scheme:rest is a URN in the IETF's
// namespace for registered protocol parameters (urn:ietf:params:, RFC
// 3553), such as a grant type: a protocol's own name, never an
// identifier or a token, so an error naming one keeps it whole. The NID
// is case-insensitive (RFC 8141 §3.1).
func isIETFParamsURN(scheme, rest string) bool {
	const nid = "ietf:params:"
	return strings.EqualFold(scheme, "urn") && len(rest) > len(nid) && strings.EqualFold(rest[:len(nid)], nid)
}

// isPort reports whether s is a port number: 1 to 5 ASCII digits.
func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// errorCode is code if it's a plausible OAuth error code (RFC 6749
// §5.2: printable ASCII but space, quote and backslash; here letters,
// digits and underscores, which every registered one is), and "" if not:
// it's the remote party's text, so it's never let near the bracketed
// prefix unchecked.
func errorCode(code string) string {
	if code == "" || len(code) > 64 {
		return ""
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
			return ""
		}
	}
	return code
}
