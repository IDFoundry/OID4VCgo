package issuer_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// fakeTokens accepts any request, or none when err is set.
type fakeTokens struct {
	grant    issuer.Grant
	err      error
	endpoint *url.URL
}

func (f *fakeTokens) Verify(_ *http.Request, endpoint *url.URL) (issuer.Grant, error) {
	f.endpoint = endpoint
	return f.grant, f.err
}

func (f *fakeTokens) WriteError(w http.ResponseWriter, _ error) {
	w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
	w.WriteHeader(http.StatusUnauthorized)
}

type credentialHandlerRun struct {
	tokens                *fakeTokens
	prepared              *issuer.Grant
	outcome               []bool
	errs                  []error
	perCredential         func(context.Context, *issuer.CredentialInstance) error
	notificationReference string
}

func newCredentialHandler(t *testing.T, f credentialEndpointFixture, prepareErr error) (http.Handler, *credentialHandlerRun) {
	t.Helper()
	run := &credentialHandlerRun{tokens: &fakeTokens{grant: issuer.Grant{
		Subject: "holder-1", DPoPNonce: "next-nonce",
		Authorized: issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Subject: "holder-1", Scopes: []string{"identity_credential"}},
	}}}
	h, err := f.iss.CredentialHandler(issuer.CredentialHandlerConfig{
		URL: mustURL(t, testCredentialEndpoint), Tokens: run.tokens,
		Prepare: func(_ context.Context, grant issuer.Grant, req *issuer.CredentialRequest) (func(bool), error) {
			if prepareErr != nil {
				return nil, prepareErr
			}
			run.prepared = &grant
			req.SDJWTClaims = testSDJWTClaims()
			req.PerCredential = run.perCredential
			req.NotificationReference = run.notificationReference
			return func(issued bool) { run.outcome = append(run.outcome, issued) }, nil
		},
		OnError: func(_ *http.Request, err error) { run.errs = append(run.errs, err) },
	})
	if err != nil {
		t.Fatalf("CredentialHandler: %v", err)
	}
	return h, run
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func postCredentialRequest(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/credential", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func sdjwtCredentialRequestBody(t *testing.T, f credentialEndpointFixture) string {
	t.Helper()
	proof := buildJWTProof(t, testP256Key(t), testIssuer, f.issueNonce(t))
	body, err := json.Marshal(map[string]any{
		"credential_configuration_id": testSDJWTConfigID,
		"proofs":                      map[string][]string{oid4vci.ProofTypeJWT: {proof}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestCredentialHandler_TokenChallenges(t *testing.T) {
	f := newCredentialEndpointFixture(t)
	h, run := newCredentialHandler(t, f, nil)
	run.tokens.grant.Authorized.Audience = []string{"https://another-issuer.example"}
	body := sdjwtCredentialRequestBody(t, f)
	const (
		dpop   = `DPoP error="invalid_token"`
		bearer = `Bearer error="invalid_token"`
	)
	for _, tc := range []struct {
		name          string
		authorization []string
		want          []string
	}{
		{"DPoP", []string{"dPoP example"}, []string{dpop}},
		{"Bearer", []string{"bEaReR example"}, []string{bearer}},
		{"no scheme from custom verifier", nil, []string{dpop, bearer}},
		{"unrecognized scheme", []string{"Example token"}, []string{dpop, bearer}},
		{"combined schemes", []string{"DPoP one, Bearer two"}, []string{dpop, bearer}},
		{"ambiguous scheme", []string{"DPoP example", "Bearer example"}, []string{dpop, bearer}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/credential", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			for _, line := range tc.authorization {
				r.Header.Add("Authorization", line)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			assertCredentialErrorResponse(t, w, http.StatusUnauthorized, issuer.ErrorInvalidToken)
			if got := w.Header().Values("WWW-Authenticate"); !slices.Equal(got, tc.want) {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.want)
			}
			if w.Header().Get("DPoP-Nonce") != "next-nonce" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("response headers = %v", w.Header())
			}
		})
	}

	t.Run("verified policy takes precedence", func(t *testing.T) {
		var calls int
		run.tokens.grant.TokenError = func(code issuer.ErrorCode, description string) error {
			calls++
			if code != issuer.ErrorInvalidToken || description == "" {
				t.Errorf("token refusal = %q %q", code, description)
			}
			return errors.New("use the verifier's challenge")
		}
		if _, err := json.Marshal(run.tokens.grant); err != nil {
			t.Fatalf("marshal grant with a response callback: %v", err)
		}
		// This fake verifier accepts a request without an Authorization header.
		w := postCredentialRequest(t, h, body)
		if got := w.Header().Values("WWW-Authenticate"); calls != 1 || !slices.Equal(got, []string{dpop}) {
			t.Errorf("token refusal called %d times, challenge %q", calls, got)
		}
	})
}

func TestCredentialHandler_Issues(t *testing.T) {
	f := newCredentialEndpointFixture(t)
	h, run := newCredentialHandler(t, f, nil)

	w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("DPoP-Nonce"); got != "next-nonce" {
		t.Errorf("DPoP-Nonce = %q, want the grant's next nonce", got)
	}
	var resp oid4vci.CredentialResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Credentials) != 1 {
		t.Fatalf("response = %s (%v), want one credential", w.Body, err)
	}
	if run.tokens.endpoint.String() != testCredentialEndpoint {
		t.Errorf("token checked for %v, want the configured endpoint URL", run.tokens.endpoint)
	}
	if run.prepared == nil || run.prepared.Subject != "holder-1" {
		t.Errorf("Prepare got %+v, want the verified grant", run.prepared)
	}
	if len(run.outcome) != 1 || !run.outcome[0] {
		t.Errorf("done called with %v, want [true]", run.outcome)
	}
	if len(run.errs) != 0 {
		t.Errorf("OnError called with %v for an issued credential", run.errs)
	}
}

func TestCredentialHandler_NotificationReferences(t *testing.T) {
	store, events := newFakeNotificationStore(), &fakeNotificationHandler{}
	requestKey := testRequestDecryptionKey(t, "req-1")
	f := newCredentialEndpointFixture(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
		cfg.Endpoints.Notification = mustEndpointURL(t, testNotificationEndpoint)
		cfg.RequestEncryption = &issuer.RequestEncryptionSupport{Keys: []issuer.RequestDecryptionKey{requestKey}, EncValuesSupported: []jwe.Enc{jwe.A128GCM}}
		cfg.ResponseEncryption = &issuer.ResponseEncryptionSupport{EncValuesSupported: []jwe.Enc{jwe.A128GCM}}
		deps.Notifications, deps.NotificationHandler = store, events
	})
	h, run := newCredentialHandler(t, f, nil)
	run.notificationReference = "issuance-first"
	w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
	if w.Code != http.StatusOK {
		t.Fatalf("plaintext issuance = %d %s", w.Code, w.Body)
	}
	first := notificationIDInResponse(t, w.Body.Bytes())
	run.notificationReference = "issuance-second"
	second := notificationIDInResponse(t, encryptedCredentialHandlerResponse(t, f, h, requestKey))
	if first == second || len(run.outcome) != 2 || !run.outcome[0] || !run.outcome[1] {
		t.Fatalf("issued IDs %q and %q, completion outcomes %v", first, second, run.outcome)
	}

	notify, err := f.iss.NotificationEndpointHandler(protectedEndpoint(t, run.tokens))
	if err != nil {
		t.Fatal(err)
	}
	for i, delivery := range []struct{ id, reference string }{
		{second, "issuance-second"}, {first, "issuance-first"}, {second, "issuance-second"},
	} {
		body := `{"notification_id":"` + delivery.id + `","event":"credential_failure"}`
		if w := postCredentialRequest(t, notify, body); w.Code != http.StatusNoContent || len(events.calls) != i+1 {
			t.Fatalf("delivery %d = %d, handler calls = %d", i, w.Code, len(events.calls))
		}
		record, err := store.Get(t.Context(), events.calls[i].NotificationID)
		if err != nil || record.Reference != delivery.reference || record.Subject != "holder-1" {
			t.Fatalf("delivery %d: record = %+v, error = %v", i, record, err)
		}
	}
}

func notificationIDInResponse(t *testing.T, body []byte) string {
	t.Helper()
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := json.Unmarshal(wire["notification_id"], &id); err != nil || id == "" {
		t.Fatalf("notification_id = %q, error = %v", id, err)
	}
	if len(wire) != 2 || wire["credentials"] == nil {
		t.Fatal("expected only credentials and notification_id in the wallet response")
	}
	return id
}

func encryptedCredentialHandlerResponse(t *testing.T, f credentialEndpointFixture, h http.Handler, key issuer.RequestDecryptionKey) []byte {
	t.Helper()
	walletKey := testP256Key(t)
	nonce, err := f.iss.RequestNonce(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	proof := buildJWTProof(t, testP256Key(t), testIssuer, nonce.CNonce)
	body, err := json.Marshal(wireCredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID,
		Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: {proof}},
		ResponseEncryption:        &wireResponseEncryption{JWK: encryptionJWK(t, &walletKey.PublicKey), Enc: string(jwe.A128GCM)},
	})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := jwe.Encrypt(&key.PrivateKey.PublicKey, jwe.A128GCM, body, jwe.EncryptOptions{KeyID: key.KeyID})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/credential", strings.NewReader(encrypted))
	r.Header.Set("Content-Type", "application/jwt")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/jwt" {
		t.Fatalf("encrypted issuance = %d, Content-Type %q", w.Code, w.Header().Get("Content-Type"))
	}
	plain, err := jwe.Decrypt(walletKey, w.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestCredentialHandler_NotificationReferenceStoreFailure(t *testing.T) {
	store := newFakeNotificationStore()
	store.issueErr = errors.New("notification store unavailable")
	f := newCredentialEndpointFixture(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
		cfg.Endpoints.Notification = mustEndpointURL(t, testNotificationEndpoint)
		deps.Notifications = store
	})
	h, run := newCredentialHandler(t, f, nil)
	run.notificationReference = "issuance-first"
	w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
	if w.Code != http.StatusInternalServerError || w.Body.String() != "server_error\n" {
		t.Errorf("response = %d %q", w.Code, w.Body)
	}
	if len(run.outcome) != 1 || run.outcome[0] || len(store.records) != 0 {
		t.Errorf("completion outcomes = %v, notification records = %d", run.outcome, len(store.records))
	}
	if len(run.errs) != 1 || !errors.Is(run.errs[0], store.issueErr) {
		t.Errorf("OnError received %v, want the store failure", run.errs)
	}
}

func TestCredentialHandler_ReleasesReservationOnPanic(t *testing.T) {
	f := newCredentialEndpointFixture(t)
	h, run := newCredentialHandler(t, f, nil)
	fault := errors.New("issuance callback panicked")
	run.perCredential = func(context.Context, *issuer.CredentialInstance) error { panic(fault) }

	defer func() {
		if got := recover(); got != fault {
			t.Errorf("recovered %v, want the original panic", got)
		}
		if len(run.outcome) != 1 || run.outcome[0] {
			t.Errorf("reservation completed with %v, want [false]", run.outcome)
		}
	}()
	postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
}

// TestCredentialHandler_OnError: OnError gets the cause of the error
// response, once that response is written as it would be without it.
func TestCredentialHandlerRecordsEarlyRefusals(t *testing.T) {
	sink := newFakeAuditSink()
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, d *issuer.Dependencies) { d.Audit = sink })
	h, run := newCredentialHandler(t, f, nil)
	postCredentialRequest(t, h, "{")
	run.tokens.err = errors.New("dependency failure")
	postCredentialRequest(t, h, "{}")
	events := sink.recorded()
	if len(events) != 2 {
		t.Fatalf("got %d events for two refusals", len(events))
	}
	for _, e := range events {
		if e.Type != issuer.AuditEventRequestCredential || e.Outcome != issuer.AuditOutcomeFailure {
			t.Fatalf("early refusal: %+v", e)
		}
	}
}

func TestCredentialHandler_OnError(t *testing.T) {
	t.Run("verifier refusal", func(t *testing.T) {
		f := newCredentialEndpointFixture(t)
		h, run := newCredentialHandler(t, f, nil)
		refused := errors.New("expired")
		run.tokens.err = refused
		w := postCredentialRequest(t, h, "{}")
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("response = %d (WWW-Authenticate %q), want the verifier's own 401", w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if len(run.errs) != 1 || !errors.Is(run.errs[0], refused) {
			t.Errorf("OnError called with %v, want the verifier's error", run.errs)
		}
	})

	t.Run("unreadable body", func(t *testing.T) {
		f := newCredentialEndpointFixture(t)
		h, run := newCredentialHandler(t, f, nil)
		cause := errors.New("connection reset by 10.0.0.7")
		r := httptest.NewRequest(http.MethodPost, "/credential", iotest.ErrReader(cause))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		assertCredentialErrorResponse(t, w, http.StatusBadRequest, issuer.ErrorInvalidCredentialRequest)
		if strings.Contains(w.Body.String(), "10.0.0.7") {
			t.Errorf("response %q reveals the read error", w.Body)
		}
		var reported *issuer.Error
		if len(run.errs) != 1 || !errors.As(run.errs[0], &reported) || reported.HTTPStatus() != http.StatusBadRequest || !errors.Is(run.errs[0], cause) {
			t.Errorf("OnError called with %v, want the 400 *Error the response carries, with the read error as its cause", run.errs)
		}
	})

	t.Run("internal failure", func(t *testing.T) {
		f := newCredentialEndpointFixture(t)
		failed := errors.New("database password is hunter2")
		h, run := newCredentialHandler(t, f, failed)
		w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "hunter2") {
			t.Errorf("response = %d %q, want a 500 that doesn't reveal the error", w.Code, w.Body)
		}
		var refusal *issuer.Error
		if len(run.errs) != 1 || !errors.Is(run.errs[0], failed) || errors.As(run.errs[0], &refusal) {
			t.Errorf("OnError called with %v, want Prepare's error, not a *Error", run.errs)
		}
	})
}

// TestHandlers_RefuseInconsistentGrantSubjects: a Grant whose Subject
// and Authorized.Subject differ, or that sets only one, is answered
// with a 500 by every protected endpoint, before Prepare runs or
// anything is read from the request.
func TestHandlers_RefuseInconsistentGrantSubjects(t *testing.T) {
	for name, grant := range map[string]issuer.Grant{
		"differ":                  {Subject: "holder-1", Authorized: issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Subject: "holder-2"}},
		"only Subject":            {Subject: "holder-1", Authorized: issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}},
		"only Authorized.Subject": {Authorized: issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Subject: "holder-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDeferralFixture(t)
			h, run := newCredentialHandler(t, f.credentialEndpointFixture, nil)
			run.tokens.grant = grant
			if w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f.credentialEndpointFixture)); w.Code != http.StatusInternalServerError || run.prepared != nil {
				t.Errorf("credential endpoint = %d, Prepare called: %v; want 500 without Prepare", w.Code, run.prepared != nil)
			}
			if len(run.errs) != 1 {
				t.Errorf("OnError called with %v, want the inconsistent Grant reported once", run.errs)
			}
			if _, err := f.nonces.Consume(context.Background(), issuer.NonceConsumption{Owner: testIssuer, Nonce: "test-nonce"}); err != nil {
				t.Errorf("the refused request consumed the nonce: %v", err)
			}
			tokens := &fakeTokens{grant: grant}
			dh, err := f.iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{ProtectedEndpointConfig: protectedEndpoint(t, tokens)})
			if err != nil {
				t.Fatal(err)
			}
			if w := postCredentialRequest(t, dh, `{"transaction_id":"x"}`); w.Code != http.StatusInternalServerError {
				t.Errorf("deferred credential endpoint = %d, want 500", w.Code)
			}
			nh, err := f.iss.NotificationEndpointHandler(protectedEndpoint(t, tokens))
			if err != nil {
				t.Fatal(err)
			}
			if w := postCredentialRequest(t, nh, `{"notification_id":"x","event":"credential_accepted"}`); w.Code != http.StatusInternalServerError {
				t.Errorf("notification endpoint = %d, want 500", w.Code)
			}
		})
	}
}

func TestCredentialHandler_Refusals(t *testing.T) {
	f := newCredentialEndpointFixture(t)

	t.Run("method", func(t *testing.T) {
		h, _ := newCredentialHandler(t, f, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/credential", nil))
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
			t.Errorf("GET = %d (Allow %q), want 405 allowing POST", w.Code, w.Header().Get("Allow"))
		}
	})

	t.Run("access token", func(t *testing.T) {
		h, run := newCredentialHandler(t, f, nil)
		run.tokens.err = errors.New("expired")
		w := postCredentialRequest(t, h, "{}")
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("status = %d, want the token verifier's own 401", w.Code)
		}
		if run.prepared != nil {
			t.Error("Prepare ran for a request whose access token failed")
		}
	})

	t.Run("malformed request", func(t *testing.T) {
		h, run := newCredentialHandler(t, f, nil)
		w := postCredentialRequest(t, h, "[]")
		assertCredentialErrorResponse(t, w, http.StatusBadRequest, issuer.ErrorInvalidCredentialRequest)
		if run.prepared != nil {
			t.Error("Prepare ran for an unparsable request")
		}
	})

	t.Run("denied by Prepare", func(t *testing.T) {
		f := newCredentialEndpointFixture(t) // each consumes its nonce
		h, run := newCredentialHandler(t, f, issuer.NewError(issuer.ErrorCredentialRequestDenied, "already issued"))
		w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
		assertCredentialErrorResponse(t, w, http.StatusBadRequest, issuer.ErrorCredentialRequestDenied)
		var refusal *issuer.Error
		if len(run.errs) != 1 || !errors.As(run.errs[0], &refusal) || refusal.Code() != issuer.ErrorCredentialRequestDenied || refusal.HTTPStatus() != http.StatusBadRequest {
			t.Errorf("OnError called with %v, want the refusal the Wallet got", run.errs)
		}
	})

	t.Run("Prepare failure stays private", func(t *testing.T) {
		f := newCredentialEndpointFixture(t) // each consumes its nonce
		h, _ := newCredentialHandler(t, f, errors.New("database password is hunter2"))
		w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "hunter2") {
			t.Errorf("status = %d, body %q: want a 500 that doesn't reveal the error", w.Code, w.Body)
		}
	})

	// Prepare runs only for a request the access token authorizes, once
	// its proofs are verified.
	for name, tc := range map[string]struct {
		body   func() string
		status int
		code   issuer.ErrorCode
	}{
		"no proof": {body: func() string { return `{"credential_configuration_id":"` + testSDJWTConfigID + `"}` }, status: http.StatusBadRequest, code: issuer.ErrorInvalidProof},
		"invalid proof": {body: func() string {
			return `{"credential_configuration_id":"` + testSDJWTConfigID + `","proofs":{"jwt":["` + buildJWTProof(t, testP256Key(t), "https://other.example.com", f.issueNonce(t)) + `"]}}`
		}, status: http.StatusBadRequest, code: issuer.ErrorInvalidProof},
		"unauthorized configuration": {body: func() string { return `{"credential_configuration_id":"` + testMdocConfigID + `"}` }, status: http.StatusForbidden, code: issuer.ErrorInsufficientScope},
		"unknown configuration":      {body: func() string { return `{"credential_configuration_id":"unknown"}` }, status: http.StatusBadRequest, code: issuer.ErrorUnknownCredentialConfig},
	} {
		t.Run(name, func(t *testing.T) {
			h, run := newCredentialHandler(t, f, nil)
			w := postCredentialRequest(t, h, tc.body())
			assertCredentialErrorResponse(t, w, tc.status, tc.code)
			if run.prepared != nil || len(run.outcome) != 0 {
				t.Errorf("Prepare ran (done called with %v) for a request refused before issuing", run.outcome)
			}
		})
	}

	t.Run("issuing fails", func(t *testing.T) {
		f := newCredentialEndpointFixture(t) // each consumes its nonce
		var resolved string
		var outcome []bool
		doneCallsAtOnError := -1
		h, err := f.iss.CredentialHandler(issuer.CredentialHandlerConfig{
			URL: mustURL(t, testCredentialEndpoint),
			Tokens: &fakeTokens{grant: issuer.Grant{Subject: "holder-1", Authorized: issuer.AuthorizedRequest{
				ClientIdentity: issuer.KnownClientID("test-client"), Subject: "holder-1", Scopes: []string{"identity_credential"},
			}}},
			Prepare: func(_ context.Context, _ issuer.Grant, req *issuer.CredentialRequest) (func(bool), error) {
				resolved = req.ResolvedConfigurationID
				req.SDJWTClaims = testSDJWTClaims()
				req.PerCredential = func(context.Context, *issuer.CredentialInstance) error { return errors.New("status list full") }
				return func(issued bool) { outcome = append(outcome, issued) }, nil
			},
			OnError: func(*http.Request, error) { doneCallsAtOnError = len(outcome) },
		})
		if err != nil {
			t.Fatal(err)
		}
		w := postCredentialRequest(t, h, sdjwtCredentialRequestBody(t, f))
		if w.Code != http.StatusInternalServerError {
			t.Errorf("status = %d, want 500 when PerCredential fails", w.Code)
		}
		if resolved != testSDJWTConfigID {
			t.Errorf("Prepare saw ResolvedConfigurationID %q, want %q", resolved, testSDJWTConfigID)
		}
		if len(outcome) != 1 || outcome[0] {
			t.Errorf("done called with %v, want [false]", outcome)
		}
		if doneCallsAtOnError != 1 {
			t.Errorf("done had run %d times when OnError was called, want once", doneCallsAtOnError)
		}
	})
}

func assertCredentialErrorResponse(t *testing.T, w *httptest.ResponseRecorder, status int, code issuer.ErrorCode) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != status || body.Error != string(code) {
		t.Errorf("response = %d %s, want %d with error %q", w.Code, w.Body, status, code)
	}
}

func TestCredentialHandler_RequiresConfig(t *testing.T) {
	f := newCredentialEndpointFixture(t)
	prepare := func(context.Context, issuer.Grant, *issuer.CredentialRequest) (func(bool), error) { return nil, nil }
	for name, cfg := range map[string]issuer.CredentialHandlerConfig{
		"another URL":  {URL: mustURL(t, "https://issuer.example.com/other"), Tokens: &fakeTokens{}, Prepare: prepare},
		"relative URL": {URL: &url.URL{Path: "/credential"}, Tokens: &fakeTokens{}, Prepare: prepare},
		"no Tokens":    {URL: mustURL(t, testCredentialEndpoint), Prepare: prepare},
		"no Prepare":   {URL: mustURL(t, testCredentialEndpoint), Tokens: &fakeTokens{}},
	} {
		if _, err := f.iss.CredentialHandler(cfg); err == nil {
			t.Errorf("%s: CredentialHandler succeeded, want an error", name)
		}
	}
}

// A handler's URL defaults to the published endpoint, the one a
// Wallet's DPoP proofs name.
func TestCredentialHandler_DefaultsURL(t *testing.T) {
	f := newCredentialEndpointFixture(t)
	prepare := func(context.Context, issuer.Grant, *issuer.CredentialRequest) (func(bool), error) { return nil, nil }
	if _, err := f.iss.CredentialHandler(issuer.CredentialHandlerConfig{Tokens: &fakeTokens{}, Prepare: prepare}); err != nil {
		t.Errorf("CredentialHandler without a URL: %v", err)
	}
	if _, err := f.iss.CredentialHandler(issuer.CredentialHandlerConfig{URL: mustURL(t, testCredentialEndpoint), Tokens: &fakeTokens{}, Prepare: prepare}); err != nil {
		t.Errorf("CredentialHandler with the published URL: %v", err)
	}
}
