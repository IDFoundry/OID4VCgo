package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	fapi "go.idfoundry.dev/fapigo"
	"io"
	"net/http"
	"net/url"
	"sync"

	"go.idfoundry.dev/oid4vcgo"
)

// headerContentType is the Content-Type header's name.
const headerContentType = "Content-Type"

// AccessTokenVerifier checks the access token presented to a protected
// Credential Issuer endpoint. This package doesn't verify access tokens
// itself (see resource_verifier.go); issuer/fapiresource adapts a
// fapigo/resource.Verifier to this interface.
type AccessTokenVerifier interface {
	// Verify checks r's access token, and its sender constraint (a DPoP
	// proof or client certificate), for a request to endpoint — the
	// endpoint's absolute URL, which a DPoP proof's htu is compared
	// with: a server-side r.URL has no scheme or host.
	Verify(r *http.Request, endpoint *url.URL) (Grant, error)

	// WriteError writes a refusal from Verify or Grant.TokenError: 401
	// or 403 with WWW-Authenticate, a DPoP-Nonce challenge, and so on.
	WriteError(w http.ResponseWriter, err error)
}

// Grant is what a verified access token allows.
//
// Subject and Authorized.Subject must be equal: Prepare looks up what
// to issue by the first, while deferred transactions and
// notification_ids are bound to the second, so a Grant whose two differ
// (or that sets only one) would issue one holder's Credentials under
// another's, or no, binding. The handlers answer such a Grant with a
// 500, as an AccessTokenVerifier misconfiguration.
type Grant struct {
	// Subject is who the token was issued for — for a token minted by
	// ExchangePreAuthorizedCode, the redeemed PreAuthorizedCodeRecord's
	// Subject. Look it up within Authorized.AuthorizationServer.
	Subject string

	// GrantID is an application-assigned grant identifier, when the AS
	// supplies one. CodeGrantID identifies a particular authorization
	// across refreshed access tokens when the AS provides that claim.
	// Both identifiers are scoped to Authorized.AuthorizationServer.
	GrantID     string
	CodeGrantID string

	// Authorized is checked against the Credential Request by
	// RequestCredential. Its Subject must be Subject.
	Authorized AuthorizedRequest

	// DPoPNonce, if set, is sent as the response's DPoP-Nonce header,
	// so the Wallet's next request already carries a fresh nonce.
	DPoPNonce string

	// TokenError optionally builds an invalid_token or insufficient_scope
	// refusal for this verified request. The handlers pass its result to
	// the AccessTokenVerifier's WriteError so the verifier can include the
	// verified scheme, its DPoP algorithms and its nonce. Returning nil
	// uses the issuer's error response and the presented HTTP scheme.
	TokenError func(code ErrorCode, description string) error `json:"-"`
}

// CredentialHandlerConfig configures CredentialHandler.
type CredentialHandlerConfig struct {
	// URL is the Credential Endpoint's absolute URL, as published in
	// the Issuer's metadata. Leave it nil to use
	// Config.Endpoints.Credential; set, it must equal it, the URL a
	// Wallet's DPoP proofs name (htu).
	URL *url.URL

	// Tokens checks each request's access token. Required. Under AssuranceProduction
	// it must implement ConfigurationCheck and accept the issuer's assurance.
	Tokens AccessTokenVerifier

	// Prepare decides what to issue for grant: it sets req's
	// SDJWTClaims and MdocClaims, and PerCredential or PerBatch when
	// each credential needs its own value (a status list index, for
	// instance) — or sets req.Defer to defer issuance, which the
	// handler answers with 202 and a transaction_id (§8.3). For immediate
	// issuance, set req.NotificationReference to correlate a later wallet
	// notification with the application's issuance record. The handler reads
	// only those fields back. On entry, req.ResolvedConfigurationID names
	// the configuration to build the claims of, and
	// req.AuthorizedClaims the claims the token's authorization detail
	// asks for (nil for all of them), which nothing but Prepare narrows
	// issuance to: end Prepare with Issuer.NarrowToAuthorizedClaims, or
	// build only those claims. Their paths are checked for form only,
	// not against credential_metadata, so match them against the claims
	// the configuration has and ignore the rest (see
	// CredentialRequest.AuthorizedClaims). Returning a *Error — typically
	// NewError(ErrorCredentialRequestDenied, ...) — refuses the request
	// with that error; any other error is a 500 whose detail the Wallet
	// never sees. REQUIRED.
	//
	// Look up what to issue by grant.Authorized.AuthorizationServer and
	// grant.Subject together. req.CredentialIdentifier,
	// when set, has been found among the access token's
	// authorization_details, which only says the Authorization Server
	// granted it: if it names a dataset beyond its configuration, look
	// that up among the identifiers minted for grant.Subject, never by
	// the identifier alone. With fapigo/server, register
	// issuer.AuthorizationDetailRARDefinition, which refuses a Wallet's
	// own credential_identifiers when it starts a grant and lets its
	// token requests only keep some of the grant's, so each is one the
	// Authorization Server minted for this grant, and a token asking for
	// a granted object that holds identifiers carries some. A token
	// request may leave the object out, though, and its token then
	// grants the configuration only by its scope: have the consent step
	// grant no configuration's scope beside an object for it
	// (Issuer.UndetailedScopes).
	//
	// The handler calls Prepare only for a request the access token
	// authorizes, once its proofs are verified and its c_nonce
	// consumed. The request can still fail after it — issuing fails, or
	// the response can't be encrypted — so Prepare must not do anything
	// done can't undo: reserve, and commit in done(true).
	//
	// done, if not nil, is called exactly once after Prepare succeeds,
	// with whether the Credential Response was sent — the Credentials,
	// or a deferral's transaction_id — so Prepare can release anything
	// it reserved when that fails.
	Prepare func(ctx context.Context, grant Grant, req *CredentialRequest) (done func(issued bool), err error)

	// OnError, if set, is called with the request and the underlying
	// cause once the handler has answered a POST with an error: a
	// refused access token, an inconsistent Grant from Tokens, an
	// unreadable or invalid request, a refusal or failure from Prepare,
	// or a failure to issue.
	//
	// A refused access token is the error Tokens.Verify returned,
	// answered by Tokens.WriteError with the status it chose: classify
	// it as Tokens does (fapigo's resource.Error has HTTPStatus). Any
	// other *Error is a refusal answered with its HTTPStatus, and any
	// other error a 500 whose detail the response doesn't carry. A
	// refusal from Prepare arrives wrapped: errors.As recovers its
	// *Error. Prepare's done has already run when OnError is called.
	OnError func(r *http.Request, err error)
}

// CredentialHandler serves the Credential Endpoint (§8). For each POST
// it checks the access token with cfg.Tokens, reads and parses the
// request (ParseCredentialRequest, decrypting it if it arrived
// encrypted), checks it as RequestCredential does, lets cfg.Prepare
// fill in what to issue once its proofs are verified, issues it, and
// sends the Credential Response — encrypted
// when the Wallet asked for that (EncryptResponseBody) — with
// Cache-Control: no-store. Errors are Credential Error Responses
// (WriteError).
func (iss *Issuer) CredentialHandler(cfg CredentialHandlerConfig) (http.Handler, error) {
	var err error
	if cfg.URL, err = endpointURL("credential handler", cfg.URL, iss.cfg.Endpoints.Credential); err != nil {
		return nil, err
	}
	if err := checkEndpointTokens("credential handler", cfg.Tokens, iss.cfg.Assurance); err != nil {
		return nil, err
	}
	if cfg.Prepare == nil {
		return nil, fmt.Errorf("issuer: credential handler: Prepare is required")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iss.serveCredential(w, r, cfg)
	}), nil
}

func (iss *Issuer) serveCredential(w http.ResponseWriter, r *http.Request, cfg CredentialHandlerConfig) {
	grant, body, ok := iss.authorizePost(w, r, AuditEventRequestCredential, cfg.URL, cfg.Tokens, MaxCredentialRequestBytes, ErrorInvalidCredentialRequest, cfg.OnError)
	if !ok {
		return
	}
	req, err := iss.ParseCredentialRequestContext(r.Context(), body, r.Header.Get(headerContentType))
	if err != nil {
		iss.audit(r.Context(), AuditEventRequestCredential, grant.Authorized.ClientID(), err)
		grant.writeError(w, r, cfg.Tokens, err)
		reportError(cfg.OnError, r, err)
		return
	}
	var done func(issued bool)
	prepare := func(ctx context.Context, req *CredentialRequest) error {
		grant.Authorized.AuthorizationServer = iss.authorizationServerID(grant.Authorized.AuthorizationServer)
		d, err := cfg.Prepare(ctx, grant, req)
		if err != nil {
			return fmt.Errorf("issuer: credential handler: prepare: %w", err)
		}
		done = d
		return nil
	}
	issued := false
	release := func() {
		if done != nil {
			d := done
			done = nil
			d(issued)
		}
	}
	defer release()
	status, encoded, contentType, err := iss.credentialResponse(r.Context(), grant, req, prepare)
	if err != nil {
		grant.writeError(w, r, cfg.Tokens, err)
		// Released before OnError, so the reservation doesn't wait on it.
		release()
		reportError(cfg.OnError, r, err)
		return
	}
	issued = true
	writeCredentialResponse(w, status, encoded, contentType)
}

// writeCredentialResponse sends a Credential or Deferred Credential
// Response body, uncached.
func writeCredentialResponse(w http.ResponseWriter, status int, encoded []byte, contentType string) {
	w.Header().Set(headerContentType, contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	// #nosec G705 -- encoded is a Credential Response this package built
	// (JSON, or a JWE of it), sent as its own Content-Type, not HTML.
	_, _ = w.Write(encoded)
}

// authorizePost checks a request to a protected endpoint: POST only,
// then its access token (passing the grant's next DPoP nonce on), then
// reads its body, at most maxBytes (a longer one is left for the
// parser to refuse). It reports whether to go on; if not, the response
// has been written, and then onError, if not nil, told of its error.
func (iss *Issuer) authorizePost(w http.ResponseWriter, r *http.Request, event AuditEventType, endpoint *url.URL, tokens AccessTokenVerifier, maxBytes int, unreadable ErrorCode, onError func(*http.Request, error)) (Grant, []byte, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		iss.audit(r.Context(), event, "", newError(unreadable, http.StatusMethodNotAllowed, "method not allowed", nil))
		return Grant{}, nil, false
	}
	grant, err := tokens.Verify(r, endpoint)
	if err != nil {
		tokens.WriteError(w, err)
		iss.audit(r.Context(), event, "", err)
		reportError(onError, r, err)
		return Grant{}, nil, false
	}
	if grant.Subject != grant.Authorized.Subject {
		// The verifier's own inconsistency, not the Wallet's: a 500
		// that doesn't reveal either subject.
		http.Error(w, "server_error", http.StatusInternalServerError)
		err := errors.New("issuer: access token verifier returned a Grant whose Subject and Authorized.Subject differ")
		iss.audit(r.Context(), event, "", err)
		reportError(onError, r, err)
		return Grant{}, nil, false
	}
	if grant.DPoPNonce != "" {
		w.Header().Set("DPoP-Nonce", grant.DPoPNonce)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBytes)+1))
	if err != nil {
		unreadableErr := newError(unreadable, http.StatusBadRequest, "request body is unreadable", err)
		WriteError(w, unreadableErr)
		iss.audit(r.Context(), event, grant.Authorized.ClientID(), unreadableErr)
		reportError(onError, r, unreadableErr)
		return Grant{}, nil, false
	}
	return grant, body, true
}

func reportError(onError func(*http.Request, error), r *http.Request, err error) {
	if onError != nil {
		onError(r, err)
	}
}

// ProtectedEndpointConfig configures NotificationEndpointHandler, and
// DeferredCredentialHandler through DeferredCredentialHandlerConfig.
type ProtectedEndpointConfig struct {
	// URL is the endpoint's absolute URL, as published in the Issuer's
	// metadata. Leave it nil to use the one in Config.Endpoints
	// (DeferredCredential or Notification); set, it must equal it, the
	// URL a Wallet's DPoP proofs name (htu).
	URL *url.URL

	// Tokens checks each request's access token. Required. Under AssuranceProduction
	// it must implement ConfigurationCheck and accept the issuer's assurance.
	Tokens AccessTokenVerifier

	// OnError, if set, receives the request and the cause once, after
	// the handler writes an error response to a POST. Tokens.WriteError
	// decides the status for a token verification error. Otherwise use
	// errors.As to find an *Error and its HTTPStatus. Other failures
	// receive a generic 500. When logging, omit tokens, proofs and
	// credential contents from the request and application errors.
	OnError func(r *http.Request, err error)
}

func (cfg *ProtectedEndpointConfig) writeError(w http.ResponseWriter, r *http.Request, grant Grant, err error) {
	grant.writeError(w, r, cfg.Tokens, err)
	reportError(cfg.OnError, r, err)
}

// validate checks cfg for handler, defaulting its URL to published.
func (cfg *ProtectedEndpointConfig) validate(handler string, published fapi.URL, assurance AssuranceLevel) error {
	var err error
	if cfg.URL, err = endpointURL(handler, cfg.URL, published); err != nil {
		return err
	}
	return checkEndpointTokens(handler, cfg.Tokens, assurance)
}

// checkEndpointTokens applies the issuer's assurance to every protected handler.
func checkEndpointTokens(handler string, tokens AccessTokenVerifier, assurance AssuranceLevel) error {
	if tokens == nil || isNilPointer(tokens) {
		return fmt.Errorf("issuer: %s: Tokens is required", handler)
	}
	checked, ok := tokens.(ConfigurationCheck)
	if !ok {
		if assurance == AssuranceProduction {
			return fmt.Errorf("issuer: %s: Tokens must implement ConfigurationCheck under AssuranceProduction", handler)
		}
		return nil
	}
	if err := checked.CheckConfiguration(assurance); err != nil {
		return fmt.Errorf("issuer: %s: Tokens: %w", handler, err)
	}
	return nil
}

// endpointURL is a handler's URL: given, which must equal published
// when both are set, or published when given is nil.
func endpointURL(handler string, given *url.URL, published fapi.URL) (*url.URL, error) {
	switch {
	case given == nil && published.IsZero():
		return nil, fmt.Errorf("issuer: %s: URL is required: Config.Endpoints doesn't publish this endpoint", handler)
	case given == nil:
		u := published.URL()
		return &u, nil
	case !given.IsAbs():
		return nil, fmt.Errorf("issuer: %s: URL must be the endpoint's absolute URL", handler)
	case !published.IsZero() && given.String() != published.String():
		return nil, fmt.Errorf("issuer: %s: URL %s isn't the published endpoint %s, which Wallets' DPoP proofs name", handler, given, published)
	}
	return given, nil
}

// DeferredCredentialHandlerConfig configures DeferredCredentialHandler.
type DeferredCredentialHandlerConfig struct {
	ProtectedEndpointConfig

	// Resolve, if set, is called when a poll finds its transaction
	// still pending, before it's answered — for a deployment that
	// decides when the Wallet asks rather than in a background process.
	// It may call IssueDeferredCredential or DenyDeferredCredential for
	// tx, or do nothing to leave it pending. It's called only when the
	// polling grant's client and Subject are the ones the transaction
	// was created for, so grant.Subject is the transaction's own, and
	// the grant still covers the transaction's credential configuration
	// (§9), so a poll the endpoint will refuse never makes the
	// deployment issue. Returning an *Error or wrapping one sends its
	// public refusal to the Wallet. Other failures get a generic 500.
	// ErrDeferredTransactionResolved means a concurrent poll resolved
	// tx first, and this poll is answered from the store.
	//
	// Resolve must supply claims within the original grant. Save the narrowed
	// data or original authorized claim selection when Prepare defers the
	// request. A later polling grant alone does not preserve that selection.
	//
	// The handler runs Resolve at most once per
	// Config.Limits.DeferredIssuancePollInterval per transaction, the
	// interval it tells the Wallet to wait (§8.3: "the minimum amount of
	// time in seconds that the Wallet SHOULD wait after receiving the
	// response before sending a new request to the Deferred Credential
	// Endpoint"). Before running it, the handler records the poll on
	// the transaction (DeferredTransactionRecord.LastPolledAt, through
	// the store's atomic Update, so handlers and instances sharing the
	// store share the limit); a poll arriving sooner than the interval
	// after that is answered from the store, still pending, without
	// Resolve. tx is the record as recorded. A Wallet keeping to the
	// interval never meets the limit.
	//
	// The handler also runs Resolve once at a time per transaction: a
	// poll arriving while another's Resolve for the same transaction is
	// running skips it and is answered from the store (still pending,
	// usually). That holds within one handler only: behind several
	// handlers or instances, polls can still run Resolve concurrently
	// when their polls are an interval apart but their Resolve calls
	// overlap, and only the first IssueDeferredCredential or
	// DenyDeferredCredential to finish takes effect (see
	// IssueDeferredCredential), so Resolve must release whatever a
	// losing call reserved.
	Resolve func(ctx context.Context, grant Grant, transactionID string, tx DeferredTransactionRecord) error
}

// errDeferredPollTooSoon is claimDeferredPoll's answer to a poll
// arriving sooner than Limits.DeferredIssuancePollInterval after the
// one that last ran Resolve for its transaction.
var errDeferredPollTooSoon = errors.New("issuer: deferred transaction polled again within the interval")

// DeferredCredentialHandler serves the Deferred Credential Endpoint
// (§9). For each POST it checks the access token with cfg.Tokens,
// reads and parses the request (ParseDeferredCredentialRequest,
// decrypting it if it arrived encrypted), lets cfg.Resolve decide a
// still-pending transaction (at most once per
// Config.Limits.DeferredIssuancePollInterval per transaction; see
// DeferredCredentialHandlerConfig.Resolve), and answers with
// RequestDeferredCredential's result: 200 with the Credentials, or 202
// with transaction_id and interval while the transaction is pending —
// encrypted when the Wallet asked for that, and with Cache-Control:
// no-store. Errors are Credential Error Responses (WriteError).
func (iss *Issuer) DeferredCredentialHandler(cfg DeferredCredentialHandlerConfig) (http.Handler, error) {
	if err := cfg.validate("deferred credential handler", iss.cfg.Endpoints.DeferredCredential, iss.cfg.Assurance); err != nil {
		return nil, err
	}
	var resolving sync.Map // transaction_ids whose Resolve is running
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant, body, ok := iss.authorizePost(w, r, AuditEventRequestDeferredCredential, cfg.URL, cfg.Tokens, MaxCredentialRequestBytes, ErrorInvalidCredentialRequest, cfg.OnError)
		if !ok {
			return
		}
		req, err := iss.ParseDeferredCredentialRequestContext(r.Context(), body, r.Header.Get(headerContentType))
		if err == nil {
			// Checked before Resolve, so a malformed poll can't make
			// the deployment issue.
			err = iss.checkDeferredCredentialRequest(grant.Authorized, req)
		}
		if err != nil {
			iss.audit(r.Context(), AuditEventRequestDeferredCredential, grant.Authorized.ClientID(), err)
			cfg.writeError(w, r, grant, err)
			return
		}
		if cfg.Resolve != nil {
			if err := iss.resolvePending(r.Context(), &resolving, grant, req.TransactionID, cfg.Resolve); err != nil {
				cfg.writeError(w, r, grant, err)
				return
			}
		}
		if err := iss.writeDeferredResult(w, r, grant, req); err != nil {
			cfg.writeError(w, r, grant, err)
		}
	}), nil
}

// writeDeferredResult answers a checked Deferred Credential Request
// with RequestDeferredCredential's result, encrypted when the Wallet
// asked for that.
func (iss *Issuer) writeDeferredResult(w http.ResponseWriter, r *http.Request, grant Grant, req DeferredCredentialRequest) error {
	result, err := iss.RequestDeferredCredential(r.Context(), grant.Authorized, req)
	if err != nil {
		return err
	}
	status, plain := result.wire()
	resultJSON, err := json.Marshal(plain)
	if err != nil {
		return fmt.Errorf("issuer: deferred credential handler: %w", err)
	}
	encoded, contentType, err := iss.EncryptResponseBody(resultJSON, req.ResponseEncryption)
	if err != nil {
		return err
	}
	writeCredentialResponse(w, status, encoded, contentType)
	return nil
}

// NotificationEndpointHandler serves the Notification Endpoint (§11).
// For each POST it checks the access token with cfg.Tokens, parses the
// request (ParseNotificationRequest), and passes it to
// RequestNotification, which hands the event to
// Dependencies.NotificationHandler. It answers 204 No Content (§11.2);
// errors are Notification Error Responses (WriteError).
func (iss *Issuer) NotificationEndpointHandler(cfg ProtectedEndpointConfig) (http.Handler, error) {
	if err := cfg.validate("notification endpoint handler", iss.cfg.Endpoints.Notification, iss.cfg.Assurance); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant, body, ok := iss.authorizePost(w, r, AuditEventRequestNotification, cfg.URL, cfg.Tokens, MaxNotificationRequestBytes, ErrorInvalidNotificationRequest, cfg.OnError)
		if !ok {
			return
		}
		var req NotificationRequest
		var err error
		if isMediaType(r.Header.Get(headerContentType), jsonContentType) {
			req, err = ParseNotificationRequest(body)
		} else {
			err = notJSON(ErrorInvalidNotificationRequest, "notification request")
		}
		if err != nil {
			iss.audit(r.Context(), AuditEventRequestNotification, grant.Authorized.ClientID(), err)
			cfg.writeError(w, r, grant, err)
			return
		}
		if err := iss.RequestNotification(r.Context(), grant.Authorized, req); err != nil {
			cfg.writeError(w, r, grant, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}), nil
}

// credentialResponse issues (or defers) req, with prepare filling in
// what to issue once it's checked, and encodes the Credential Response,
// encrypted when req asks for that, with its HTTP status.
func (iss *Issuer) credentialResponse(ctx context.Context, grant Grant, req CredentialRequest, prepare preparer) (int, []byte, string, error) {
	result, err := iss.requestCredentialAudited(ctx, grant.Authorized, req, prepare)
	if err != nil {
		return 0, nil, "", err
	}
	encoded, contentType, err := iss.encodeCredentialResponse(result, req.ResponseEncryption)
	if err != nil && result.TransactionID != "" {
		// The Wallet never learns this transaction_id, so nothing can
		// collect what the deployment would issue for it.
		iss.abandonDeferral(ctx, result.TransactionID)
	}
	return credentialResponseStatus(result), encoded, contentType, err
}

func (iss *Issuer) encodeCredentialResponse(result oid4vci.CredentialResponse, enc *ResponseEncryptionRequest) ([]byte, string, error) {
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return nil, "", fmt.Errorf("issuer: credential handler: %w", err)
	}
	return iss.EncryptResponseBody(resultJSON, enc)
}

// resolvePending calls resolve for transactionID when it's pending,
// belongs to grant's client and subject, and grant covers its
// credential configuration, or credential_identifier
// (deferredAuthorized: RequestDeferredCredential, which answers the
// poll, checks it again), and no poll ran resolve for it within the
// last Limits.DeferredIssuancePollInterval (claimDeferredPoll).
// Anything else — unknown, resolved, expired, someone else's, not
// granted, polled too soon — is left for RequestDeferredCredential to
// answer, as is a transaction a concurrent poll resolved first, or is
// resolving: resolving holds the transaction_ids whose resolve is
// running.
func (iss *Issuer) resolvePending(ctx context.Context, resolving *sync.Map, grant Grant, transactionID string,
	resolve func(context.Context, Grant, string, DeferredTransactionRecord) error) error {
	if transactionID == "" || iss.deps.DeferredTransactions == nil {
		return nil
	}
	record, err := iss.pendingDeferredTransaction(ctx, transactionID)
	if err != nil {
		return nil
	}
	if !iss.deferredAuthorized(record, grant.Authorized) {
		return nil
	}
	if _, running := resolving.LoadOrStore(transactionID, struct{}{}); running {
		return nil
	}
	defer resolving.Delete(transactionID)
	record, err = iss.claimDeferredPoll(ctx, transactionID)
	switch {
	case errors.Is(err, errDeferredPollTooSoon), errors.Is(err, ErrDeferredTransactionResolved), errors.Is(err, ErrDeferredTransactionUnknown):
		return nil
	case err != nil:
		return fmt.Errorf("issuer: deferred credential handler: dependencies.deferred_transactions: %w", err)
	}
	grant.Authorized.AuthorizationServer = iss.authorizationServerID(grant.Authorized.AuthorizationServer)
	if err := resolve(ctx, grant, transactionID, record); err != nil && !errors.Is(err, ErrDeferredTransactionResolved) {
		return err
	}
	return nil
}

// claimDeferredPoll records this poll as the one running Resolve for
// transactionID, setting the record's LastPolledAt to now in the
// store's atomic Update, and returns the record as recorded. It returns
// errDeferredPollTooSoon, recording nothing, when the poll that last
// ran Resolve was less than Limits.DeferredIssuancePollInterval ago
// (§8.3's interval, which the Wallet SHOULD wait between requests, so
// the deployment's Resolve runs at most once per interval however often
// the Wallet polls), ErrDeferredTransactionResolved for a transaction
// no longer pending, and the store's own error, wrapping
// ErrDeferredTransactionUnknown or not, when it can't update.
func (iss *Issuer) claimDeferredPoll(ctx context.Context, transactionID string) (DeferredTransactionRecord, error) {
	now := iss.deps.Clock.Now()
	var claimed DeferredTransactionRecord
	err := iss.deps.DeferredTransactions.Update(ctx, transactionID, func(r *DeferredTransactionRecord) error {
		if r.Status != DeferredTransactionPending {
			return ErrDeferredTransactionResolved
		}
		if !r.LastPolledAt.IsZero() && now.Before(r.LastPolledAt.Add(iss.cfg.Limits.DeferredIssuancePollInterval)) {
			return errDeferredPollTooSoon
		}
		r.LastPolledAt = now
		claimed = *r
		return nil
	})
	if err != nil {
		return DeferredTransactionRecord{}, err
	}
	return claimed, nil
}
