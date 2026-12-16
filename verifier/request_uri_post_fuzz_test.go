package verifier_test

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/verifier"
)

func FuzzRequestURIPostWalletNonce(f *testing.F) {
	f.Add([]byte("wallet"), true)
	f.Add([]byte{0, 1}, false)
	f.Fuzz(func(t *testing.T, value []byte, withMetadata bool) {
		if len(value) > 128 {
			t.Skip()
		}
		fix := newTxFixture(t, func(cfg *verifier.TransactionsConfig) { cfg.RequestURIMethodPost = true })
		tx := fix.begin(rand.Text(), false)
		nonce := "w-" + base64.RawURLEncoding.EncodeToString(value)
		form := url.Values{"wallet_nonce": {nonce}}
		if withMetadata {
			form.Set("wallet_metadata", `{"issuer":"https://self-issued.me/v2"}`)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/request-objects/"+tx.ID, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/oauth-authz-req+jwt")
		out := httptest.NewRecorder()
		fix.txs.RequestObjectHandler().ServeHTTP(out, req)
		if out.Code != http.StatusOK {
			t.Fatalf("request_uri POST returned HTTP %d", out.Code)
		}
		if got := requestObjectClaims(t, out.Body.String())["wallet_nonce"]; got != nonce {
			t.Fatalf("wallet_nonce = %q, want %q", got, nonce)
		}
	})
}
