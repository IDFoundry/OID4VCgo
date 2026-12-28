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

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func clientGrant(clientID string) *fakeTokens {
	return &fakeTokens{grant: issuer.Grant{
		DPoPNonce:  "next-nonce",
		Authorized: issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID(clientID), Scopes: identityScope},
	}}
}

func protectedEndpoint(t *testing.T, tokens issuer.AccessTokenVerifier) issuer.ProtectedEndpointConfig {
	t.Helper()
	// URL unset: the handler uses the one Config.Endpoints publishes.
	return issuer.ProtectedEndpointConfig{Tokens: tokens}
}

func deferredHandler(t *testing.T, mutate func(*issuer.Config)) (http.Handler, *fakeDeferredTransactionStore) {
	t.Helper()
	store := newFakeDeferredTransactionStore()
	cfg := validConfig(t)
	if mutate != nil {
		mutate(&cfg)
	}
	deps := validDependencies(t)
	deps.DeferredTransactions = store
	h, err := newTestIssuer(t, cfg, deps).DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{ProtectedEndpointConfig: protectedEndpoint(t, clientGrant("client-a"))})
	if err != nil {
		t.Fatalf("DeferredCredentialHandler: %v", err)
	}
	return h, store
}

func TestDeferredCredentialHandler_Issued(t *testing.T) {
	h, store := deferredHandler(t, nil)
	store.put("txn-1", issuer.DeferredTransactionRecord{
		ClientID: "client-a", Status: issuer.DeferredTransactionIssued,
		Credentials: []oid4vci.IssuedCredential{{Credential: "signed-credential"}}, NotificationID: "notif-1",
	})

	w := postCredentialRequest(t, h, `{"transaction_id":"txn-1"}`)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("DPoP-Nonce") != "next-nonce" {
		t.Fatalf("response = %d %v %s", w.Code, w.Header(), w.Body)
	}
	var body struct {
		Credentials    []oid4vci.IssuedCredential `json:"credentials"`
		NotificationID string                     `json:"notification_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Credentials) != 1 || body.NotificationID != "notif-1" {
		t.Errorf("body = %s (%v)", w.Body, err)
	}
}

func TestDeferredCredentialHandler_Pending(t *testing.T) {
	h, store := deferredHandler(t, nil)
	store.put("txn-2", issuer.DeferredTransactionRecord{ClientID: "client-a", Status: issuer.DeferredTransactionPending})

	w := postCredentialRequest(t, h, `{"transaction_id":"txn-2"}`)
	var body struct {
		TransactionID string `json:"transaction_id"`
		Interval      int64  `json:"interval"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusAccepted || body.TransactionID != "txn-2" || body.Interval <= 0 {
		t.Errorf("response = %d %s (%v), want 202 with transaction_id and interval", w.Code, w.Body, err)
	}
}

func TestDeferredCredentialHandler_EncryptsResponse(t *testing.T) {
	var requestKey issuer.RequestDecryptionKey
	h, store := deferredHandler(t, func(cfg *issuer.Config) {
		requestKey = testRequestDecryptionKey(t, "req-1")
		cfg.RequestEncryption = &issuer.RequestEncryptionSupport{Keys: []issuer.RequestDecryptionKey{requestKey}, EncValuesSupported: []jwe.Enc{jwe.A128GCM}}
		cfg.ResponseEncryption = &issuer.ResponseEncryptionSupport{EncValuesSupported: []jwe.Enc{jwe.A128GCM}}
	})
	store.put("txn-3", issuer.DeferredTransactionRecord{ClientID: "client-a", Status: issuer.DeferredTransactionPending})

	plain, err := json.Marshal(map[string]any{
		"transaction_id":                 "txn-3",
		"credential_response_encryption": map[string]any{"jwk": testWalletJWK(t), "enc": "A128GCM"},
	})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := jwe.EncryptTo(requestKey.PrivateKey.PublicKey(), jwe.A128GCM, plain, jwe.EncryptOptions{KeyID: "req-1"})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/deferred", strings.NewReader(encrypted))
	r.Header.Set("Content-Type", "application/jwt")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted || w.Header().Get("Content-Type") != "application/jwt" || strings.Count(w.Body.String(), ".") != 4 {
		t.Errorf("response = %d %q %s, want an encrypted 202", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}

func TestDeferredCredentialHandler_Refusals(t *testing.T) {
	h, store := deferredHandler(t, nil)
	store.put("txn-4", issuer.DeferredTransactionRecord{ClientID: "client-b", Status: issuer.DeferredTransactionPending})
	for name, c := range map[string]struct {
		body string
		code issuer.ErrorCode
	}{
		"not an object":  {`["txn"]`, issuer.ErrorInvalidCredentialRequest},
		"no transaction": {`{}`, issuer.ErrorInvalidCredentialRequest},
		"unknown":        {`{"transaction_id":"nope"}`, issuer.ErrorInvalidTransactionID},
		"other client":   {`{"transaction_id":"txn-4"}`, issuer.ErrorInvalidTransactionID},
		"too large":      {`{"transaction_id":"` + strings.Repeat("a", issuer.MaxCredentialRequestBytes) + `"}`, issuer.ErrorInvalidCredentialRequest},
	} {
		t.Run(name, func(t *testing.T) {
			assertCredentialErrorResponse(t, postCredentialRequest(t, h, c.body), http.StatusBadRequest, c.code)
		})
	}
}

func notificationHandler(t *testing.T) (http.Handler, *fakeNotificationStore, *fakeNotificationHandler, *fakeTokens) {
	t.Helper()
	store, events, tokens := newFakeNotificationStore(), &fakeNotificationHandler{}, clientGrant("client-a")
	deps := validDependencies(t)
	deps.Notifications, deps.NotificationHandler = store, events
	h, err := newTestIssuer(t, validConfig(t), deps).NotificationEndpointHandler(protectedEndpoint(t, tokens))
	if err != nil {
		t.Fatalf("NotificationEndpointHandler: %v", err)
	}
	return h, store, events, tokens
}

func TestNotificationEndpointHandler(t *testing.T) {
	h, store, events, tokens := notificationHandler(t)
	store.put("notif-1", issuer.NotificationRecord{ClientID: "client-a"})

	w := postCredentialRequest(t, h, `{"notification_id":"notif-1","event":"credential_accepted","event_description":"stored"}`)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("response = %d %s, want 204 with no body", w.Code, w.Body)
	}
	if len(events.calls) != 1 || events.calls[0].Event != oid4vci.NotificationEventCredentialAccepted {
		t.Errorf("handler calls = %+v", events.calls)
	}

	for name, c := range map[string]struct {
		body string
		code issuer.ErrorCode
	}{
		"not an object": {`"x"`, issuer.ErrorInvalidNotificationRequest},
		"bad event":     {`{"notification_id":"notif-1","event":"credential_lost"}`, issuer.ErrorInvalidNotificationRequest},
		"unknown id":    {`{"notification_id":"nope","event":"credential_deleted"}`, issuer.ErrorInvalidNotificationID},
		"too large":     {`{"notification_id":"notif-1","event":"credential_deleted","event_description":"` + strings.Repeat("a", issuer.MaxNotificationRequestBytes) + `"}`, issuer.ErrorInvalidNotificationRequest},
	} {
		t.Run(name, func(t *testing.T) {
			assertCredentialErrorResponse(t, postCredentialRequest(t, h, c.body), http.StatusBadRequest, c.code)
		})
	}

	tokens.err = errors.New("expired")
	if w := postCredentialRequest(t, h, `{}`); w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want the token verifier's 401", w.Code)
	}
}

func TestProtectedEndpointHandlers_OnError(t *testing.T) {
	deps := validDependencies(t)
	transactions, notifications := newFakeDeferredTransactionStore(), newFakeNotificationStore()
	events := &fakeNotificationHandler{}
	deps.DeferredTransactions, deps.Notifications, deps.NotificationHandler = transactions, notifications, events
	transactions.put("record-1", issuer.DeferredTransactionRecord{ClientID: "client-a", Status: issuer.DeferredTransactionPending})
	notifications.put("record-1", issuer.NotificationRecord{ClientID: "client-a"})
	iss := newTestIssuer(t, validConfig(t), deps)

	var resolveErr error
	deferred := func(cfg issuer.ProtectedEndpointConfig) (http.Handler, error) {
		return iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{
			ProtectedEndpointConfig: cfg,
			Resolve: func(context.Context, issuer.Grant, string, issuer.DeferredTransactionRecord) error {
				return resolveErr
			},
		})
	}
	failed := errors.New("private backend detail")
	denied := issuer.NewError(issuer.ErrorInsufficientScope, "additional scope required")
	for _, endpoint := range []struct {
		name, body string
		success    int
		handler    func(issuer.ProtectedEndpointConfig) (http.Handler, error)
	}{
		{"deferred", `{"transaction_id":"record-1"}`, http.StatusAccepted, deferred},
		{"notification", `{"notification_id":"record-1","event":"credential_accepted"}`, http.StatusNoContent, iss.NotificationEndpointHandler},
	} {
		for _, tc := range []struct {
			name, method, body string
			status             int
			tokenErr, appErr   error
		}{
			{"success", http.MethodPost, endpoint.body, endpoint.success, nil, nil},
			{"method", http.MethodGet, "", http.StatusMethodNotAllowed, nil, nil},
			{"token challenge", http.MethodPost, endpoint.body, http.StatusUnauthorized, failed, nil},
			{"invalid request", http.MethodPost, "{}", http.StatusBadRequest, nil, nil},
			{"unknown record", http.MethodPost, strings.ReplaceAll(endpoint.body, "record-1", "unknown"), http.StatusBadRequest, nil, nil},
			{"application failure", http.MethodPost, endpoint.body, http.StatusInternalServerError, nil, failed},
			{"application refusal", http.MethodPost, endpoint.body, http.StatusForbidden, nil, denied},
		} {
			t.Run(endpoint.name+"/"+tc.name, func(t *testing.T) {
				// A fresh transaction per case: the handler runs Resolve
				// at most once per DeferredIssuancePollInterval per
				// transaction, and these cases poll within one.
				transactions.put("record-1", issuer.DeferredTransactionRecord{ClientID: "client-a", Status: issuer.DeferredTransactionPending})
				tokens := clientGrant("client-a")
				tokens.err, resolveErr, events.err = tc.tokenErr, tc.appErr, tc.appErr
				cfg := protectedEndpoint(t, tokens)
				r := httptest.NewRequest(tc.method, "/"+endpoint.name, strings.NewReader(tc.body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer example")
				w := httptest.NewRecorder()
				var reported []error
				cfg.OnError = func(request *http.Request, err error) {
					if request != r || w.Code != tc.status {
						t.Errorf("callback received original request = %t, status at callback = %d", request == r, w.Code)
					}
					reported = append(reported, err)
				}
				h, err := endpoint.handler(cfg)
				if err != nil {
					t.Fatal(err)
				}
				h.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("response = %d %s, want %d", w.Code, w.Body, tc.status)
				}
				if tc.method != http.MethodPost || tc.status < 400 {
					if len(reported) != 0 {
						t.Errorf("unexpected callback errors: %v", reported)
					}
					return
				}
				if len(reported) != 1 {
					t.Fatalf("callback errors = %v, want exactly one", reported)
				}
				if tc.tokenErr != nil {
					if !errors.Is(reported[0], tc.tokenErr) || w.Header().Get("WWW-Authenticate") != `DPoP error="invalid_token"` {
						t.Errorf("token refusal = %v, challenge = %v", reported, w.Header())
					}
					return
				}
				if w.Header().Get("DPoP-Nonce") != "next-nonce" || (tc.appErr != nil && !errors.Is(reported[0], tc.appErr)) {
					t.Errorf("response headers = %v, callback error = %v", w.Header(), reported[0])
				}
				if tc.status == http.StatusInternalServerError {
					if w.Body.String() != "server_error\n" {
						t.Errorf("unexpected public error body %q", w.Body)
					}
					return
				}
				var refusal *issuer.Error
				if !errors.As(reported[0], &refusal) {
					t.Fatalf("callback error %v did not contain an issuer refusal", reported[0])
				}
				assertCredentialErrorResponse(t, w, refusal.HTTPStatus(), refusal.Code())
				if tc.status == http.StatusForbidden {
					want := []string{`Bearer error="insufficient_scope"`}
					if got := w.Header().Values("WWW-Authenticate"); !slices.Equal(got, want) {
						t.Errorf("scope challenges = %q, want %q", got, want)
					}
				}
			})
		}
	}
}

func TestProtectedEndpointHandlers_RequireConfig(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	for name, cfg := range map[string]issuer.ProtectedEndpointConfig{
		"another URL":  {URL: mustURL(t, "https://issuer.example.com/other"), Tokens: &fakeTokens{}},
		"relative URL": {URL: &url.URL{Path: "/x"}, Tokens: &fakeTokens{}},
		"no Tokens":    {URL: mustURL(t, "https://issuer.example.com/x")},
	} {
		if _, err := iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{ProtectedEndpointConfig: cfg}); err == nil {
			t.Errorf("DeferredCredentialHandler(%s) succeeded", name)
		}
		if _, err := iss.NotificationEndpointHandler(cfg); err == nil {
			t.Errorf("NotificationEndpointHandler(%s) succeeded", name)
		}
	}
	if _, err := iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{ProtectedEndpointConfig: protectedEndpoint(t, &fakeTokens{})}); err != nil {
		t.Errorf("DeferredCredentialHandler: %v", err)
	}
}

type checkedTokens struct {
	*fakeTokens
	level issuer.AssuranceLevel
}

func (v checkedTokens) CheckConfiguration(level issuer.AssuranceLevel) error {
	if v.level != level {
		return errors.New("wrong verifier assurance")
	}
	return nil
}

func TestProductionProtectedEndpointVerifiers(t *testing.T) {
	cfg, deps := productionIssuer(t)
	iss := newTestIssuer(t, cfg, deps)
	prepare := func(context.Context, issuer.Grant, *issuer.CredentialRequest) (func(bool), error) { return nil, nil }
	for name, build := range map[string]func(issuer.AccessTokenVerifier) (http.Handler, error){
		"credential": func(v issuer.AccessTokenVerifier) (http.Handler, error) {
			return iss.CredentialHandler(issuer.CredentialHandlerConfig{Tokens: v, Prepare: prepare})
		},
		"deferred": func(v issuer.AccessTokenVerifier) (http.Handler, error) {
			return iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{ProtectedEndpointConfig: protectedEndpoint(t, v)})
		},
		"notification": func(v issuer.AccessTokenVerifier) (http.Handler, error) {
			return iss.NotificationEndpointHandler(protectedEndpoint(t, v))
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, invalid := range []issuer.AccessTokenVerifier{(*fakeTokens)(nil), &fakeTokens{}, checkedTokens{&fakeTokens{}, issuer.AssuranceDevelopment}} {
				if _, err := build(invalid); err == nil {
					t.Fatal("accepted inadequate verifier")
				}
			}
			if _, err := build(checkedTokens{&fakeTokens{}, issuer.AssuranceProduction}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
