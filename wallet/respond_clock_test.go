package wallet_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/testjwk"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// (*Wallet).Respond and RespondSelection issue the Key Binding JWTs
// they send at the Wallet's Dependencies.Clock, not the process clock:
// a Wallet running a deliberately corrected clock (AllowClockOffset)
// signs at the time it tells everywhere else, which a Verifier's
// MaxClockSkew then measures against one time, not two.
func TestWalletRespond_KeyBindingJWTAtWalletClock(t *testing.T) {
	ctx := context.Background()
	f := newHeldSDJWTVC(t)
	encKey := testP256Key(t)
	// posted is the last response JWE the Wallet sent to response_uri.
	var posted atomic.Pointer[string]
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := r.PostFormValue("response")
		posted.Store(&response)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	at := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	deps := validDependencies()
	deps.HTTP, deps.Clock = srv.Client(), fixedClock{now: at}
	w, err := wallet.New(validConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	req := wallet.AuthorizationRequest{
		ClientID: "x509_hash:clock", Nonce: "clock-nonce", ResponseURI: srv.URL + "/response",
		Query: testPresentationQuery(t), ResponseEncryptionKey: testjwk.Agreement(t, &encKey.PublicKey), ResponseEncryptionEnc: string(jwe.A128GCM),
	}
	for method, call := range map[string]func() (wallet.Responded, error){
		"Respond": func() (wallet.Responded, error) { return w.Respond(ctx, req, []wallet.HeldCredential{f.held}, nil) },
		"RespondSelection": func() (wallet.Responded, error) {
			return w.RespondSelection(ctx, req, map[string][]wallet.HeldCredential{"identity_credential": {f.held}}, nil)
		},
	} {
		posted.Store(nil)
		if _, err := call(); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		response := posted.Load()
		if response == nil {
			t.Fatalf("%s: nothing posted to response_uri", method)
		}
		plain, err := jwe.Decrypt(encKey, *response)
		if err != nil {
			t.Fatalf("%s: decrypt the response: %v", method, err)
		}
		var body struct {
			VPToken map[string][]string `json:"vp_token"`
		}
		if err := json.Unmarshal(plain, &body); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if iat := vpTokenKeyBindingIat(t, body.VPToken, "identity_credential"); iat != at.Unix() {
			t.Errorf("%s: Key Binding JWT iat = %d, want the Wallet's clock, %d", method, iat, at.Unix())
		}
	}
}

// vpTokenKeyBindingIat is the iat of the Key Binding JWT of the one
// "dc+sd-jwt" presentation vpToken carries for the Credential Query id.
func vpTokenKeyBindingIat(t *testing.T, vpToken map[string][]string, id string) int64 {
	t.Helper()
	if len(vpToken[id]) != 1 {
		t.Fatalf("vp_token[%q] = %v, want one presentation", id, vpToken[id])
	}
	pres, err := sdjwtvc.Parse(vpToken[id][0])
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := jose.DecodeUnverified(pres.KeyBindingJWT)
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Iat int64 `json:"iat"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Iat
}
