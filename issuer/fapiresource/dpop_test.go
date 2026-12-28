package fapiresource_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/issuer/fapiresource"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

type resolvedDPoPToken struct{ resource.ResolvedAccessToken }

func (t resolvedDPoPToken) ResolveAccessToken(context.Context, resource.ResolveAccessTokenRequest) (resource.ResolvedAccessToken, error) {
	return t.ResolvedAccessToken, nil
}

func TestVerifyWalletDPoPBinding(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := jwk.Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	token := resolvedDPoPToken{resource.ResolvedAccessToken{
		Claims: map[string]json.RawMessage{}, Issuer: "https://as.example.com",
		Key: "token-1", Subject: "holder-1", ClientID: "wallet-1", ExpiresAt: time.Now().Add(time.Hour),
		Thumbprint: base64.RawURLEncoding.EncodeToString(digest), SenderConstrain: storage.SenderConstrainDPoP,
	}}
	rv, err := resource.NewVerifier(resource.Config{
		DPoPProofAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256},
		ResourceURLs:        issuerURLs(t), Assurance: resource.AssuranceDevelopment, Limits: resource.RecommendedLimits(),
	}, resource.Dependencies{
		AccessTokens: token, Replay: memstore.NewReplayStore(), Nonces: memstore.NewNonceStore(),
		Clock: resource.SystemClock{}, Revocation: resource.NoRevocation{}, Random: rand.Reader,
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := fapiresource.New(rv)
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.New(wallet.Config{
		Assurance: wallet.AssuranceDevelopment, ProofSigningAlg: oid4vci.ES256,
		Fetch: fapihttp.FetcherConfig{MaxResponseBytes: 1024, MaxRedirects: 1, RequestTimeout: time.Second},
	}, wallet.Dependencies{HTTP: http.DefaultClient, Clock: wallet.ClockFunc(time.Now), Random: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, _ := url.Parse("https://issuer.example.com/credential")
	const accessToken = "example-access-token"
	authHash := wallet.DPoPAccessTokenHash(accessToken)
	sign := func(htu, hash, nonce string) string {
		t.Helper()
		proof, err := w.GenerateDPoPProof(key, http.MethodPost, htu, nonce, hash)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	request := func(proof string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/credential", nil)
		r.Header.Set("Authorization", "DPoP "+accessToken)
		if proof != "" {
			r.Header.Set("DPoP", proof)
		}
		return r
	}
	_, err = v.Verify(request(sign(endpoint.String(), authHash, "")), endpoint)
	response := httptest.NewRecorder()
	if err == nil {
		t.Fatal("expected a nonce challenge")
	}
	v.WriteError(response, err)
	nonce := response.Header().Get("DPoP-Nonce")
	if response.Code != http.StatusUnauthorized || nonce == "" || !strings.Contains(response.Header().Get("WWW-Authenticate"), "use_dpop_nonce") {
		t.Fatalf("nonce challenge: status %d, headers %v", response.Code, response.Header())
	}
	proof := sign(endpoint.String(), authHash, nonce)
	grant, err := v.Verify(request(proof), endpoint)
	if err != nil || grant.Subject != "holder-1" || grant.DPoPNonce == "" {
		t.Fatalf("verified nonce-bearing request: subject %q, error %v", grant.Subject, err)
	}
	refusal := httptest.NewRecorder()
	v.WriteError(refusal, grant.TokenError(issuer.ErrorInsufficientScope, "additional scope required"))
	if got := refusal.Header().Get("WWW-Authenticate"); got != `DPoP error="insufficient_scope", algs="ES256"` ||
		refusal.Code != http.StatusForbidden || refusal.Header().Get("DPoP-Nonce") != grant.DPoPNonce {
		t.Errorf("verified DPoP grant refusal: status %d, headers %v", refusal.Code, refusal.Header())
	}
	refusal = httptest.NewRecorder()
	v.WriteError(refusal, grant.TokenError(issuer.ErrorInvalidToken, "credential issuer audience required"))
	if got := refusal.Header().Get("WWW-Authenticate"); got != `DPoP error="invalid_token", algs="ES256"` ||
		refusal.Code != http.StatusUnauthorized || refusal.Header().Get("DPoP-Nonce") != grant.DPoPNonce {
		t.Errorf("verified DPoP grant refusal: status %d, headers %v", refusal.Code, refusal.Header())
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherProof, err := w.GenerateDPoPProof(otherKey, http.MethodPost, endpoint.String(), grant.DPoPNonce, authHash)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(request(otherProof), endpoint)
	var refused *resource.Error
	if !errors.As(err, &refused) || refused.Code() != resource.ErrorInvalidToken {
		t.Fatalf("token presented with a second wallet key: %v, want invalid_token", err)
	}

	for _, tc := range []struct{ name, proof string }{
		{"missing proof", ""}, {"used proof", proof},
		{"different endpoint", sign("https://issuer.example.com/notification", authHash, nonce)},
		{"different token", sign(endpoint.String(), wallet.DPoPAccessTokenHash("other-token"), nonce)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.Verify(request(tc.proof), endpoint); err == nil {
				t.Fatal("expected the resource verifier to refuse the binding")
			}
		})
	}

	token.Claims["authorization_details"] = json.RawMessage(`{"type":"openid_credential"}`)
	_, err = v.Verify(request(sign(endpoint.String(), authHash, grant.DPoPNonce)), endpoint)
	if !errors.As(err, &refused) || refused.Code() != resource.ErrorInvalidToken ||
		refused.PublicDescription() != "access token authorization_details is malformed" {
		t.Fatalf("malformed authorization details: %v", err)
	}
	refusal = httptest.NewRecorder()
	v.WriteError(refusal, err)
	if got := refusal.Header().Get("WWW-Authenticate"); got != `DPoP error="invalid_token", algs="ES256"` ||
		refusal.Code != http.StatusUnauthorized || refusal.Header().Get("DPoP-Nonce") == "" {
		t.Errorf("authorization details refusal: status %d, headers %v", refusal.Code, refusal.Header())
	}
}
