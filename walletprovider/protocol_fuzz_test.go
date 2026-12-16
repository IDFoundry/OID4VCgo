package walletprovider_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

func FuzzChallengeHandler(f *testing.F) {
	for i := range uint8(4) {
		f.Add(i, i+1)
	}
	f.Fuzz(func(t *testing.T, selection, indent uint8) {
		purposes := [...]walletprovider.Purpose{walletprovider.PurposeRegistration, walletprovider.PurposeInstance, walletprovider.PurposeHolder, walletprovider.PurposeRequest}
		purpose := purposes[int(selection)%len(purposes)]
		body, err := json.MarshalIndent(map[string]walletprovider.Purpose{"purpose": purpose}, "", string(bytes.Repeat([]byte(" "), int(indent%8))))
		if err != nil {
			t.Fatal(err)
		}
		h := newHarness(t, nil)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, walletprovider.ChallengePath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.p.Handler().ServeHTTP(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("challenge: HTTP %d", response.Code)
		}
		var got struct {
			Challenge string
			Purpose   walletprovider.Purpose
			ExpiresAt int64 `json:"expires_at"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		value, err := base64.RawURLEncoding.DecodeString(got.Challenge)
		if err != nil || len(value) != 32 || got.Purpose != purpose || got.ExpiresAt <= h.clock.now().Unix() {
			t.Fatalf("invalid challenge for %s", purpose)
		}
	})
}

func FuzzSignedRequestRoundTrip(f *testing.F) {
	f.Add([]byte("wallet"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1024 {
			t.Skip()
		}
		h := newHarness(t, nil)
		instance, key := h.register(kindStrongBox)
		body, err := json.Marshal(map[string]string{"label": base64.RawURLEncoding.EncodeToString(payload)})
		if err != nil {
			t.Fatal(err)
		}
		jwt, err := walletprovider.SignRequest(key, instance.ID, h.challenge(walletprovider.PurposeRequest), http.MethodPost, requestPath, body, h.clock.now())
		if err != nil {
			t.Fatal(err)
		}
		got, err := h.p.VerifyRequest(t.Context(), walletprovider.Request{JWT: jwt, Method: http.MethodPost, Path: requestPath, Body: body})
		if err != nil || got.ID != instance.ID {
			t.Fatalf("VerifyRequest returned %q, %v", got.ID, err)
		}
	})
}
