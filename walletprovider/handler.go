package walletprovider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Handler serves the provider's HTTP protocol, version 1: JSON over
// POST, each path relative to where it's mounted.
//
//	POST ChallengePath         {"purpose"}                                         → 200 {"challenge","purpose","expires_at"}
//	POST InstancesPath         {"challenge","registration_key","evidence"}         → 201 {"instance_id"}
//	POST WalletAttestationPath {"client_id","instance_key","challenge","evidence"} signed → 200 {"wallet_attestation"}
//	POST KeyAttestationPath    {"instance_key","challenge","keys","evidence","nonce"} signed → 200 {"key_attestation","expires_at"}
//	GET  StatusPath/{start}/{n} a status list (StatusLists), JWT or CWT by Accept
//
// "evidence" is {"kind","data"}, data base64url without padding (an
// array of them in a Key Attestation request); "registration_key",
// "instance_key" and "keys" are public JWKs. A Wallet Attestation
// request's "challenge" and "evidence" are for an instance key not yet
// recorded, and may be left out otherwise. The two signed requests
// carry SignRequest's JWT, signed with the registration key, over the
// request's method, path and body and a challenge issued for
// PurposeRequest, in the RequestHeader header; its sub names the
// instance. Client speaks the protocol, and mobile/WALLET_PROVIDER.md
// in the repository documents it for a client in another language.
//
// Request bodies are application/json, at most MaxRequestBytes, and
// decoded strictly: a member the request doesn't define, a duplicate
// member, or data after the object is refused. A refusal is a JSON
// object {"error","error_description"} whose error is one of the
// protocol's codes and whose description is fixed text: the internal
// error is logged (Dependencies.Logger), never sent. A signed request
// that doesn't verify — its JWT malformed, its signature not
// the registration key's, its challenge unknown or used, its instance
// unknown — is answered with one and the same 401, so it can't tell
// an unknown instance from a wrong key, and it doesn't use up the
// challenge it names.
//
// The status lists are StatusLists, served under StatusPath: with
// Handler at the provider's URL, Config.StatusListBaseURI is that URL
// followed by StatusPath.
//
// The path a signed request covers is the one the client sent
// (the request's RequestURI), so Handler may be mounted under a prefix
// with http.StripPrefix; a proxy in front of it must not rewrite paths.
//
// Handler limits no client's request rate: wrap it with the
// deployment's own. ChallengePath and InstancesPath answer anyone, and
// every challenge is stored until it's used or expires, so limit them
// per client. WalletAttestationPath and KeyAttestationPath answer only
// a registered instance, but each request it signs consumes a
// challenge and writes to the stores, so limit them per client as
// well, and per instance with Config.InstanceLimit, which Handler asks
// once a request has verified and before it writes anything, answering
// its refusal 429 rate_limited; the provider itself bounds the status
// list indices an instance's keys take in a period
// (Config.MaxInstanceKeysPerPeriod). Each such request updates the
// instance's record, as Suspend, Resume and Revoke do: those retry an
// update the instance's requests beat for up to 10 seconds, so an
// instance's own traffic can't hold off its revocation, but a limit
// keeps them from needing to. Don't key a limit in front of Handler on
// the signed request's sub: anyone can name another instance there,
// and only InstanceLimit sees the instance the signature proved.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+ChallengePath, p.serveChallenge)
	mux.HandleFunc("POST "+InstancesPath, p.serveRegister)
	mux.HandleFunc("POST "+WalletAttestationPath, p.serveWalletAttestation)
	mux.HandleFunc("POST "+KeyAttestationPath, p.serveKeyAttestation)
	mux.HandleFunc("GET "+StatusPath+"/{start}/{n}", p.serveStatusList)
	return mux
}

// apiError is a refusal as the protocol answers it.
type apiError struct {
	status      int
	code        string
	description string
}

// The protocol's refusals.
var (
	errMalformed     = apiError{http.StatusBadRequest, "invalid_request", "The request is malformed."}
	errBatchStorage  = apiError{http.StatusBadRequest, "invalid_request", "Key attestation for several keys needs evidence that they share one storage component; attest the keys one at a time or set batch_size to 1."}
	errTooLarge      = apiError{http.StatusRequestEntityTooLarge, "invalid_request", "The request body is too large."}
	errMediaType     = apiError{http.StatusUnsupportedMediaType, "invalid_request", "The request body must be application/json."}
	errClockSkew     = apiError{http.StatusUnauthorized, CodeClockSkew, "Check the device date and time and retry with a fresh challenge."}
	errUnauthorized  = apiError{http.StatusUnauthorized, "invalid_signed_request", "The signed request didn't verify."}
	errBadChallenge  = apiError{http.StatusBadRequest, "invalid_challenge", "The challenge is unknown, used, expired, or for another purpose."}
	errNoEvidence    = apiError{http.StatusBadRequest, "evidence_required", "Platform evidence is required."}
	errEvidenceKind  = apiError{http.StatusBadRequest, "unsupported_evidence", "The evidence kind isn't supported."}
	errRejected      = apiError{http.StatusForbidden, "evidence_rejected", "The evidence didn't verify."}
	errRegExpired    = apiError{http.StatusForbidden, CodeRegistrationExpired, "The instance's registration evidence expired: register again."}
	errKeyExpired    = apiError{http.StatusForbidden, CodeInstanceKeyExpired, "The instance key's evidence expired: attest a new instance key."}
	errPolicy        = apiError{http.StatusForbidden, "policy_refused", "The provider's policy refuses the evidence."}
	errNotActive     = apiError{http.StatusForbidden, "instance_not_active", "The instance is suspended."}
	errRevoked       = apiError{http.StatusForbidden, "instance_revoked", "The instance is revoked."}
	errKeyRegistered = apiError{http.StatusConflict, CodeInstanceKeyRegistered, "The key is already registered."}
	errUnknownKey    = apiError{http.StatusBadRequest, CodeUnknownInstanceKey, "The instance key isn't recorded for the instance."}
	errUnknownClient = apiError{http.StatusBadRequest, "unknown_client", "The provider doesn't attest that client."}
	errNoKeyAttested = apiError{http.StatusForbidden, "no_key_attested", "No key could be attested."}
	errTooManyKeys   = apiError{http.StatusTooManyRequests, "too_many_instance_keys", "The instance has used too many instance keys this period."}
	errRateLimited   = apiError{http.StatusTooManyRequests, CodeRateLimited, "The instance has sent too many requests: try again later."}
	errServer        = apiError{http.StatusInternalServerError, "server_error", "The provider couldn't answer."}
	errUnavailable   = apiError{http.StatusServiceUnavailable, "server_error", "The provider can't answer now: try again later."}
)

// unavailableRetryAfter is the Retry-After, in seconds, of a 503
// answer (ErrUnavailable) whose error says nothing of when to retry
// (retryAfter).
const unavailableRetryAfter = "30"

// retryAfter is the Retry-After, in whole seconds, of a 503 answer for
// err: what retryAfterHint says, if anything — androidkey.StatusSource's
// failure says when it fetches Google's list again, so a wallet doesn't
// retry before — and unavailableRetryAfter otherwise.
func retryAfter(err error) string {
	if s, ok := retryAfterHint(err); ok {
		return s
	}
	return unavailableRetryAfter
}

// retryAfterHint is what an error in err's chain with a RetryAfter()
// time.Duration method says, in whole seconds rounded up, when that's
// positive: a 429 rate_limited's Retry-After (RateLimited), and a
// 503's.
func retryAfterHint(err error) (string, bool) {
	var hint interface{ RetryAfter() time.Duration }
	if errors.As(err, &hint) {
		if d := hint.RetryAfter(); d > 0 {
			return strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10), true
		}
	}
	return "", false
}

// errDecoding wraps why a request body was refused, for the log.
var errDecoding = errors.New("walletprovider: decoding the request")

// refusal maps an error from a Provider method to the protocol's
// answer. Anything that isn't one of the documented refusals is the
// provider's own failure.
func refusal(err error) apiError {
	// Order matters: some errors wrap others (ErrNoKeyAttested the
	// last evidence error, ErrInstanceRevoked ErrInstanceNotActive).
	for _, m := range []struct {
		err error
		api apiError
	}{
		{ErrUnavailable, errUnavailable},
		{ErrNoKeyAttested, errNoKeyAttested},
		{ErrTooManyInstanceKeys, errTooManyKeys},
		{ErrRateLimited, errRateLimited},
		{ErrInstanceKeyRegistered, errKeyRegistered},
		{ErrUnknownInstanceKey, errUnknownKey},
		{ErrInstanceRevoked, errRevoked},
		{ErrInstanceNotActive, errNotActive},
		{ErrInstanceNotFound, errUnauthorized},
		{ErrUnknownClient, errUnknownClient},
		{ErrChallenge, errBadChallenge},
		{ErrEvidenceRequired, errNoEvidence},
		{ErrEvidenceKind, errEvidenceKind},
		{ErrRegistrationExpired, errRegExpired},
		{ErrInstanceKeyExpired, errKeyExpired},
		{ErrPolicy, errPolicy},
		{ErrEvidenceRejected, errRejected},
		{errBatchWithoutCommonStorage, errBatchStorage},
		{ErrInvalidRequest, errMalformed},
	} {
		if errors.Is(err, m.err) {
			return m.api
		}
	}
	return errServer
}

func (p *Provider) serveChallenge(w http.ResponseWriter, r *http.Request) {
	var req challengeRequestBody
	if !p.readJSON(w, r, &req) {
		return
	}
	c, err := p.Challenge(r.Context(), req.Purpose)
	if err != nil {
		p.fail(r, w, refusal(err), err)
		return
	}
	writeJSON(w, http.StatusOK, challengeResponseBody{Challenge: c.Value, Purpose: c.Purpose, ExpiresAt: c.ExpiresAt.Unix()})
}

func (p *Provider) serveRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequestBody
	if !p.readJSON(w, r, &req) {
		return
	}
	key, err := req.RegistrationKey.PublicOnly()
	if err != nil {
		p.fail(r, w, errMalformed, fmt.Errorf("registration_key: %w", err))
		return
	}
	ev, err := req.Evidence.evidence()
	if err != nil {
		p.fail(r, w, errMalformed, err)
		return
	}
	in, err := p.Register(r.Context(), RegisterRequest{Challenge: req.Challenge, RegistrationKey: key, Evidence: ev})
	if err != nil {
		p.fail(r, w, refusal(err), err)
		return
	}
	writeJSON(w, http.StatusCreated, registerResponseBody{InstanceID: in.ID})
}

func (p *Provider) serveWalletAttestation(w http.ResponseWriter, r *http.Request) {
	var req walletAttestationRequestBody
	in, ok := p.readSigned(w, r, &req)
	if !ok {
		return
	}
	key, err := req.InstanceKey.PublicOnly()
	if err != nil {
		p.fail(r, w, errMalformed, fmt.Errorf("instance_key: %w", err))
		return
	}
	wr := WalletAttestationRequest{InstanceID: in.ID, ClientID: req.ClientID, InstanceKey: key, Challenge: req.Challenge}
	if req.Evidence != nil {
		if wr.Evidence, err = req.Evidence.evidence(); err != nil {
			p.fail(r, w, errMalformed, err)
			return
		}
	}
	jwt, err := p.WalletAttestation(r.Context(), wr)
	if err != nil {
		p.fail(r, w, refusal(err), err)
		return
	}
	writeJSON(w, http.StatusOK, walletAttestationResponseBody{WalletAttestation: jwt})
}

func (p *Provider) serveKeyAttestation(w http.ResponseWriter, r *http.Request) {
	var req keyAttestationRequestBody
	in, ok := p.readSigned(w, r, &req)
	if !ok {
		return
	}
	if len(req.Keys) > p.cfg.Policy.maxKeys() || len(req.Evidence) > p.cfg.Policy.maxKeys() {
		p.fail(r, w, errMalformed, fmt.Errorf("%d keys and %d pieces of evidence, more than %d", len(req.Keys), len(req.Evidence), p.cfg.Policy.maxKeys()))
		return
	}
	instanceKey, err := req.InstanceKey.PublicOnly()
	if err != nil {
		p.fail(r, w, errMalformed, fmt.Errorf("instance_key: %w", err))
		return
	}
	kr := KeyAttestationRequest{InstanceID: in.ID, InstanceKey: instanceKey, Challenge: req.Challenge, Nonce: req.Nonce}
	for i, k := range req.Keys {
		key, err := k.PublicOnly()
		if err != nil {
			p.fail(r, w, errMalformed, fmt.Errorf("keys[%d]: %w", i, err))
			return
		}
		kr.Keys = append(kr.Keys, key)
	}
	for i, e := range req.Evidence {
		ev, err := e.evidence()
		if err != nil {
			p.fail(r, w, errMalformed, fmt.Errorf("evidence[%d]: %w", i, err))
			return
		}
		kr.Evidence = append(kr.Evidence, ev)
	}
	res, err := p.KeyAttestation(r.Context(), kr)
	if err != nil {
		p.fail(r, w, refusal(err), err)
		return
	}
	writeJSON(w, http.StatusOK, keyAttestationResponseBody{KeyAttestation: res.JWT, ExpiresAt: res.ExpiresAt.Unix()})
}

// evidence decodes e. Absent evidence decodes to the zero Evidence,
// which the Provider refuses with ErrEvidenceRequired.
func (e evidenceBody) evidence() (Evidence, error) {
	data, err := base64.RawURLEncoding.DecodeString(e.Data)
	if err != nil {
		return Evidence{}, fmt.Errorf("%w: evidence data isn't base64url: %w", ErrInvalidRequest, err)
	}
	return Evidence{Kind: e.Kind, Data: data}, nil
}

// readJSON reads r's body into v, as readBody and decodeBody do.
func (p *Provider) readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body, ok := p.readBody(w, r)
	return ok && p.decodeBody(w, r, body, v)
}

// readBody reads r's body, application/json of at most
// MaxRequestBytes; it answers the refusal itself and reports false if
// it can't.
func (p *Provider) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get(headerContentType)); err != nil || mt != mediaTypeJSON {
		p.fail(r, w, errMediaType, fmt.Errorf("%w: content type %q", errDecoding, r.Header.Get(headerContentType)))
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			p.fail(r, w, errTooLarge, err)
		} else {
			p.fail(r, w, errMalformed, fmt.Errorf("%w: %w", errDecoding, err))
		}
		return nil, false
	}
	return body, true
}

// decodeBody decodes body into v strictly (decodeStrict), answering
// the refusal itself and reporting false if it can't.
func (p *Provider) decodeBody(w http.ResponseWriter, r *http.Request, body []byte, v any) bool {
	if err := decodeStrict(body, v, bodyTokens(p.cfg.Policy.maxKeys())); err != nil {
		p.fail(r, w, errMalformed, fmt.Errorf("%w: %w", errDecoding, err))
		return false
	}
	return true
}

// readSigned reads a signed request's body, verifies its RequestHeader
// over it (VerifyRequest), and only then decodes it into v, returning
// the instance it comes from. Every way the signed request can fail to
// verify gets the one 401.
func (p *Provider) readSigned(w http.ResponseWriter, r *http.Request, v any) (Instance, bool) {
	signed := r.Header.Values(RequestHeader)
	if len(signed) != 1 || signed[0] == "" || len(signed[0]) > maxSignedRequestBytes {
		p.fail(r, w, errUnauthorized, fmt.Errorf("%w: %d %s headers", ErrInvalidRequest, len(signed), RequestHeader))
		return Instance{}, false
	}
	body, ok := p.readBody(w, r)
	if !ok {
		return Instance{}, false
	}
	path, err := requestPath(r)
	if err != nil {
		p.fail(r, w, errUnauthorized, err)
		return Instance{}, false
	}
	in, err := p.VerifyRequest(r.Context(), Request{JWT: signed[0], Method: r.Method, Path: path, Body: body})
	switch {
	case err == nil:
		return in, p.decodeBody(w, r, body, v)
	case errors.Is(err, ErrRateLimited):
		p.fail(r, w, errRateLimited, err)
	case errors.Is(err, ErrRequestClockSkew):
		p.fail(r, w, errClockSkew, err)
	case errors.Is(err, ErrInstanceRevoked):
		p.fail(r, w, errRevoked, err)
	case errors.Is(err, ErrInstanceNotActive):
		p.fail(r, w, errNotActive, err)
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrInstanceNotFound), errors.Is(err, ErrChallenge):
		p.fail(r, w, errUnauthorized, err)
	default:
		p.fail(r, w, errServer, err)
	}
	return Instance{}, false
}

// requestPath is the path r was sent to, as the client sent it: a
// prefix http.StripPrefix removed from r.URL is still there.
func requestPath(r *http.Request) (string, error) {
	u, err := url.ParseRequestURI(r.RequestURI)
	if err != nil {
		return "", fmt.Errorf("%w: request URI: %w", ErrInvalidRequest, err)
	}
	return u.EscapedPath(), nil
}

// fail answers a, logging err: at error level for the provider's own
// failure, info for a refusal.
func (p *Provider) fail(r *http.Request, w http.ResponseWriter, a apiError, err error) {
	level := slog.LevelInfo
	if a.status >= http.StatusInternalServerError {
		level = slog.LevelError
	}
	p.logger().LogAttrs(context.WithoutCancel(r.Context()), level, "walletprovider: request refused",
		slog.String("path", r.URL.Path), slog.Int("status", a.status), slog.String("error_code", a.code), slog.Any("error", err))
	switch a.status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", RequestHeader)
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", retryAfter(err))
	case http.StatusTooManyRequests:
		if s, ok := retryAfterHint(err); ok && a == errRateLimited {
			w.Header().Set("Retry-After", s)
		}
	}
	writeJSON(w, a.status, errorBody{Error: a.code, Description: a.description})
}

func (p *Provider) logger() *slog.Logger {
	if p.deps.Logger != nil {
		return p.deps.Logger
	}
	return slog.Default()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"server_error"}`)
	}
	h := w.Header()
	h.Set(headerContentType, mediaTypeJSON)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
