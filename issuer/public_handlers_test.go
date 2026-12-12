package issuer_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/issuer"
)

// TestNonceHandler_HidesErrors: a Nonce Endpoint failure is answered
// with server_error alone, never the error's text, which can name the
// store's database, host or user, to its anonymous callers.
func TestNonceHandler_HidesErrors(t *testing.T) {
	deps := validDependencies(t)
	nonces := newFakeNonceStore()
	nonces.issueErr = errors.New("store nonce: failed to connect to user=oid4vc database=issuer host=db.internal")
	deps.Nonces = nonces
	iss := newTestIssuer(t, validConfig(t), deps)
	h, err := iss.NonceHandler()
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/nonce", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusInternalServerError || strings.TrimSpace(body) != "server_error" {
		t.Fatalf("POST /nonce = %d %q, want 500 server_error", rec.Code, body)
	}
	for _, leaked := range []string{"db.internal", "oid4vc", "store nonce"} {
		if strings.Contains(body, leaked) {
			t.Errorf("the answer carries %q: %q", leaked, body)
		}
	}
}

func TestPublicEndpointRequestLimits(t *testing.T) {
	cfg := validConfig(t)
	cfg.CredentialOfferEndpoint = mustEndpointURL(t, testIssuer+"/tenant/offers")
	iss := newTestIssuer(t, cfg, validDependencies(t))
	nonce, err := iss.NonceHandler()
	if err != nil {
		t.Fatal(err)
	}
	offers, err := iss.CredentialOfferHandler()
	if err != nil {
		t.Fatal(err)
	}
	result, err := iss.CreateCredentialOffer(t.Context(), issuer.CreateCredentialOfferRequest{CredentialConfigurationIDs: []string{"IdentityCredential"}, ByReference: true})
	if err != nil {
		t.Fatal(err)
	}
	path := "/tenant/offers/" + result.Reference
	for _, tc := range []struct {
		handler            http.Handler
		method, path, body string
		status             int
	}{
		{nonce, "POST", "/nonce", "", 200}, {nonce, "GET", "/nonce", "", 405},
		{offers, "GET", path, "", 200}, {offers, "POST", path, "", 405},
		{offers, "GET", "/elsewhere/" + result.Reference, "", 404},
		{nonce, "POST", "/nonce", strings.Repeat("x", 4097), 413},
		{offers, "GET", path, strings.Repeat("x", 4097), 413},
	} {
		for _, chunked := range []bool{false, true} {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if chunked {
				r.ContentLength = -1
			}
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s = %d (%s), want %d with no-store", tc.method, tc.path, w.Code, w.Body.String(), tc.status)
			}
		}
	}
}
