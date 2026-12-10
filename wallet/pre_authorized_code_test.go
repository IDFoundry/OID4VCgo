package wallet_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func decodeDPoPProofForTest(t *testing.T, proof string) (map[string]any, []byte) {
	t.Helper()
	header, payload, err := jose.DecodeUnverified(proof)
	if err != nil {
		t.Fatalf("DecodeUnverified: %v", err)
	}
	return header, payload
}

func testTokenEndpoint(t *testing.T) fapi.URL {
	t.Helper()
	u, err := fapi.ParseEndpointURL("http://localhost/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	return u
}

func newTestWalletWithHTTP(t *testing.T, do func(*http.Request) (*http.Response, error)) *wallet.Wallet {
	t.Helper()
	deps := validDependencies()
	deps.HTTP = fakeHTTPClient{do: do}
	w, err := wallet.New(validConfig(), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return w
}

func TestSuccessfulTokenNonceCarriedToRefresh(t *testing.T) {
	var proofs []string
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		_, payload := decodeDPoPProofForTest(t, req.Header.Get("DPoP"))
		var proof struct{ Nonce string }
		if err := json.Unmarshal(payload, &proof); err != nil {
			t.Fatal(err)
		}
		proofs = append(proofs, proof.Nonce)
		res := jsonResponse([]byte(`{"access_token":"access","token_type":"DPoP","refresh_token":"refresh"}`))
		res.Header.Set("DPoP-Nonce", fmt.Sprintf("next-%d", len(proofs)))
		return res, nil
	})
	ctx, endpoint, key := t.Context(), testTokenEndpoint(t), testP256Key(t)
	token, err := w.RequestPreAuthorizedCodeToken(ctx, endpoint, wallet.PreAuthorizedCodeTokenRequest{PreAuthorizedCode: "code", DPoPKey: key})
	if err != nil {
		t.Fatal(err)
	}
	other, err := fapi.ParseEndpointURL("http://localhost/other", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []fapi.URL{endpoint, other, endpoint} {
		if _, err := w.RequestRefreshToken(ctx, target, wallet.RefreshTokenRequest{RefreshToken: token.RefreshToken, DPoPKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(proofs, []string{"", "next-1", "", "next-2"}) {
		t.Errorf("proof nonces = %q", proofs)
	}
}

func TestRequestPreAuthorizedCodeToken_Success(t *testing.T) {
	var sentForm url.Values
	var sentDPoP string
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		if err := req.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		sentForm = req.Form
		sentDPoP = req.Header.Get("DPoP")
		return jsonResponse([]byte(`{"access_token":"tok-1","token_type":"DPoP","expires_in":3600}`)), nil
	})

	result, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		TxCode:            "493536",
		DPoPKey:           testP256Key(t),
	})
	if err != nil {
		t.Fatalf("RequestPreAuthorizedCodeToken: %v", err)
	}
	if result.AccessToken.Reveal() != "tok-1" {
		t.Errorf("AccessToken = %q, want tok-1", result.AccessToken.Reveal())
	}
	if result.TokenType != "DPoP" {
		t.Errorf("TokenType = %q, want DPoP", result.TokenType)
	}
	if !result.HasExpiresIn || result.ExpiresIn != time.Hour {
		t.Errorf("ExpiresIn = %v (has=%v), want 1h", result.ExpiresIn, result.HasExpiresIn)
	}

	if sentForm.Get("grant_type") != wallet.PreAuthorizedCodeGrantType {
		t.Errorf("grant_type = %q, want %q", sentForm.Get("grant_type"), wallet.PreAuthorizedCodeGrantType)
	}
	if sentForm.Get("pre-authorized_code") != "abc123" {
		t.Errorf("pre-authorized_code = %q", sentForm.Get("pre-authorized_code"))
	}
	if sentForm.Get("tx_code") != "493536" {
		t.Errorf("tx_code = %q", sentForm.Get("tx_code"))
	}
	if sentDPoP == "" {
		t.Errorf("DPoP header is empty")
	}
	if _, ok := sentForm["client_id"]; ok {
		t.Errorf("an anonymous request sent client_id %q", sentForm.Get("client_id"))
	}
}

// TestRequestPreAuthorizedCodeToken_ParsesAuthorizationDetails checks
// that the Token Response's own "authorization_details" parameter
// (RFC 9396 §6.2) — what issuer.ExchangePreAuthorizedCode's own
// mintAuthorizationDetails produces when configured — comes back on
// PreAuthorizedCodeTokenResult, ready to feed one of its own
// CredentialIdentifiers into a later CredentialRequest.CredentialIdentifier.
func TestRequestPreAuthorizedCodeToken_ParsesAuthorizationDetails(t *testing.T) {
	w := newTestWalletWithHTTP(t, func(*http.Request) (*http.Response, error) {
		return jsonResponse([]byte(`{
			"access_token":"tok-1","token_type":"DPoP",
			"authorization_details":[{"type":"openid_credential","credential_configuration_id":"IdentityCredential","credential_identifiers":["CivilEngineeringDegree-2023"],"dataset":"civil"},{"type":"other","claims":{"profile":"unrelated"}}]
		}`)), nil
	})

	result, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	if err != nil {
		t.Fatalf("RequestPreAuthorizedCodeToken: %v", err)
	}
	if len(result.AuthorizationDetails) != 2 || string(result.AuthorizationDetails[0].AdditionalFields["dataset"]) != `"civil"` ||
		string(result.AuthorizationDetails[1].AdditionalFields["claims"]) != `{"profile":"unrelated"}` {
		t.Fatalf("AuthorizationDetails = %v", result.AuthorizationDetails)
	}
	ad := result.AuthorizationDetails[0]
	if ad.CredentialConfigurationID != "IdentityCredential" {
		t.Errorf("CredentialConfigurationID = %q", ad.CredentialConfigurationID)
	}
	if len(ad.CredentialIdentifiers) != 1 || ad.CredentialIdentifiers[0] != "CivilEngineeringDegree-2023" {
		t.Errorf("CredentialIdentifiers = %v", ad.CredentialIdentifiers)
	}
}

func TestRequestPreAuthorizedCodeToken_OmitsTxCodeWhenEmpty(t *testing.T) {
	var sentForm url.Values
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		if err := req.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		sentForm = req.Form
		return jsonResponse([]byte(`{"access_token":"tok-1","token_type":"DPoP"}`)), nil
	})

	if _, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	}); err != nil {
		t.Fatalf("RequestPreAuthorizedCodeToken: %v", err)
	}
	if sentForm.Has("tx_code") {
		t.Errorf("tx_code = %q, want absent", sentForm.Get("tx_code"))
	}
}

func TestRequestPreAuthorizedCodeToken_RetriesOnDPoPNonceChallenge(t *testing.T) {
	var seenNonces []string
	calls := 0
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		calls++
		var claims struct {
			Nonce string `json:"nonce"`
		}
		_, payload := decodeDPoPProofForTest(t, req.Header.Get("DPoP"))
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatalf("unmarshal dpop payload: %v", err)
		}
		seenNonces = append(seenNonces, claims.Nonce)

		if calls == 1 {
			res := jsonResponse([]byte(`{"error":"use_dpop_nonce"}`))
			res.StatusCode = http.StatusBadRequest
			res.Header.Set("DPoP-Nonce", "fresh-nonce")
			return res, nil
		}
		return jsonResponse([]byte(`{"access_token":"tok-1","token_type":"DPoP"}`)), nil
	})

	result, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	if err != nil {
		t.Fatalf("RequestPreAuthorizedCodeToken: %v", err)
	}
	if result.AccessToken.Reveal() != "tok-1" {
		t.Errorf("AccessToken = %q", result.AccessToken.Reveal())
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if seenNonces[0] != "" {
		t.Errorf("first call nonce = %q, want empty", seenNonces[0])
	}
	if seenNonces[1] != "fresh-nonce" {
		t.Errorf("second call nonce = %q, want fresh-nonce", seenNonces[1])
	}
}

// TestRequestPreAuthorizedCodeToken_DoesNotRetryOnBareDPoPNonceHeader
// checks dpopNonceChallenge's own documented "both conditions must
// hold" requirement: a DPoP-Nonce header alone, on an otherwise
// ordinary invalid_grant error, isn't a nonce challenge — a server may
// send that header unprompted to pre-seed a future request.
func TestRequestPreAuthorizedCodeToken_DoesNotRetryOnBareDPoPNonceHeader(t *testing.T) {
	calls := 0
	w := newTestWalletWithHTTP(t, func(*http.Request) (*http.Response, error) {
		calls++
		res := jsonResponse([]byte(`{"error":"invalid_grant"}`))
		res.StatusCode = http.StatusBadRequest
		res.Header.Set("DPoP-Nonce", "unsolicited-nonce")
		return res, nil
	})

	_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	var werr *wallet.Error
	if !errors.As(err, &werr) || werr.Code != "invalid_grant" {
		t.Fatalf("error = %v, want *wallet.Error with Code invalid_grant", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want exactly 1 (no retry)", calls)
	}
}

func TestRequestPreAuthorizedCodeToken_DoesNotRetryTwice(t *testing.T) {
	calls := 0
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		calls++
		res := jsonResponse([]byte(`{"error":"use_dpop_nonce"}`))
		res.StatusCode = http.StatusBadRequest
		res.Header.Set("DPoP-Nonce", fmt.Sprintf("nonce-%d", calls))
		return res, nil
	})

	_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	if err == nil {
		t.Fatalf("RequestPreAuthorizedCodeToken = nil error, want error")
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want exactly 2 (one retry, then give up)", calls)
	}
}

func TestRequestPreAuthorizedCodeToken_RejectsMissingPreAuthorizedCode(t *testing.T) {
	w := newTestWalletWithHTTP(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		DPoPKey: testP256Key(t),
	})
	if err == nil {
		t.Fatalf("RequestPreAuthorizedCodeToken = nil error, want error")
	}
}

func TestRequestPreAuthorizedCodeToken_RejectsMissingDPoPKey(t *testing.T) {
	w := newTestWalletWithHTTP(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
	})
	if err == nil {
		t.Fatalf("RequestPreAuthorizedCodeToken = nil error, want error")
	}
}

func TestRequestPreAuthorizedCodeToken_RejectsMissingRandom(t *testing.T) {
	deps := validDependencies()
	deps.Random = nil
	deps.HTTP = fakeHTTPClient{do: func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	}}
	w, err := wallet.New(validConfig(), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	if err == nil {
		t.Fatalf("RequestPreAuthorizedCodeToken = nil error, want error")
	}
}

func TestRequestPreAuthorizedCodeToken_ParsesErrorResponse(t *testing.T) {
	w := newTestWalletWithHTTP(t, func(*http.Request) (*http.Response, error) {
		res := jsonResponse([]byte(`{"error":"invalid_grant","error_description":"code expired"}`))
		res.StatusCode = http.StatusBadRequest
		return res, nil
	})
	_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	var werr *wallet.Error
	if !errors.As(err, &werr) {
		t.Fatalf("error = %v, want *wallet.Error", err)
	}
	if werr.Code != "invalid_grant" {
		t.Errorf("Code = %q, want invalid_grant", werr.Code)
	}
}

func TestRequestPreAuthorizedCodeToken_PropagatesTransportError(t *testing.T) {
	w := newTestWalletWithHTTP(t, func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("simulated network failure")
	})
	_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
		PreAuthorizedCode: "abc123",
		DPoPKey:           testP256Key(t),
	})
	if err == nil {
		t.Fatalf("RequestPreAuthorizedCodeToken = nil error, want error")
	}
}

// The token request names the resources the token is for (RFC 8707),
// and refuses ones that aren't absolute URIs without a fragment, or
// repeat, before anything is sent.
func TestRequestPreAuthorizedCodeToken_Resource(t *testing.T) {
	var sentForm url.Values
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		if err := req.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		sentForm = req.Form
		return jsonResponse([]byte(`{"access_token":"tok-1","token_type":"DPoP"}`)), nil
	})
	request := func(resource ...string) error {
		_, err := w.RequestPreAuthorizedCodeToken(context.Background(), testTokenEndpoint(t), wallet.PreAuthorizedCodeTokenRequest{
			PreAuthorizedCode: "abc123", DPoPKey: testP256Key(t), Resource: resource,
		})
		return err
	}
	if err := request("https://issuer.example.com"); err != nil {
		t.Fatal(err)
	}
	if got := sentForm["resource"]; len(got) != 1 || got[0] != "https://issuer.example.com" {
		t.Errorf("resource = %v, want the Credential Issuer", got)
	}
	sentForm = nil
	for _, bad := range [][]string{{"issuer.example.com"}, {"https://issuer.example.com#x"}, {""}, {"https://a.example", "https://a.example"}} {
		if err := request(bad...); err == nil {
			t.Errorf("resource %q accepted", bad)
		}
	}
	if sentForm != nil {
		t.Error("a request with an invalid resource was sent")
	}
}
