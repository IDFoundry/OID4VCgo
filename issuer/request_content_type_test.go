package issuer_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/issuer"
)

// TestEndpointHandlers_RequireJSON checks that a request that isn't
// encrypted is refused unless it's sent as application/json (§8.2,
// §9.1, §11.1), before it has any effect: the same body, its c_nonce
// included, is still good once sent with the right Content-Type.
func TestEndpointHandlers_RequireJSON(t *testing.T) {
	credentials := newCredentialEndpointFixture(t)
	credential, _ := newCredentialHandler(t, credentials, nil)
	deferred, transactions := deferredHandler(t, nil)
	transactions.put("txn-1", issuer.DeferredTransactionRecord{ClientID: "client-a", Status: issuer.DeferredTransactionPending})
	notification, notifications, events, _ := notificationHandler(t)
	notifications.put("notif-1", issuer.NotificationRecord{ClientID: "client-a"})

	for name, c := range map[string]struct {
		handler http.Handler
		body    func() string
		status  int
		code    issuer.ErrorCode
	}{
		"credential": {credential, func() string { return sdjwtCredentialRequestBody(t, credentials) },
			http.StatusOK, issuer.ErrorInvalidCredentialRequest},
		"deferred credential": {deferred, func() string { return `{"transaction_id":"txn-1"}` },
			http.StatusAccepted, issuer.ErrorInvalidCredentialRequest},
		"notification": {notification, func() string { return `{"notification_id":"notif-1","event":"credential_accepted"}` },
			http.StatusNoContent, issuer.ErrorInvalidNotificationRequest},
	} {
		t.Run(name, func(t *testing.T) {
			body := c.body()
			for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded", "application/jsonx", "application/json, text/plain"} {
				w := postAs(c.handler, contentType, body)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("Content-Type %q: status = %d %s, want 400", contentType, w.Code, w.Body)
				}
				assertCredentialErrorResponse(t, w, http.StatusBadRequest, c.code)
			}
			if len(events.calls) != 0 {
				t.Errorf("a refused notification reached the handler: %+v", events.calls)
			}
			if w := postAs(c.handler, "Application/JSON; charset=utf-8", body); w.Code != c.status {
				t.Errorf("application/json with a charset = %d %s, want %d", w.Code, w.Body, c.status)
			}
			events.calls = nil
		})
	}
}

// postAs posts body with contentType, or no Content-Type if it's "".
func postAs(h http.Handler, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
