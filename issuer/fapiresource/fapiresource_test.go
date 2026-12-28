package fapiresource_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/issuer/fapiresource"
)

// noTokens resolves no access token.
type noTokens struct{}

func (noTokens) ResolveAccessToken(context.Context, resource.ResolveAccessTokenRequest) (resource.ResolvedAccessToken, error) {
	return resource.ResolvedAccessToken{}, errors.New("unknown token")
}

type testProductionTokens struct{ *memstore.AccessTokenStore }

func (testProductionTokens) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true}
}

type testProductionReplay struct{ *memstore.ReplayStore }

func (testProductionReplay) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, AtomicConsume: true}
}

func TestProductionResourceVerifierDeclaration(t *testing.T) {
	urls := issuerURLs(t)
	rv, err := resource.NewVerifier(resource.Config{
		ResourceURLs: urls, Assurance: resource.AssuranceProduction, Deployment: resource.DeploymentSingleInstance, Limits: resource.RecommendedLimits(),
	}, resource.Dependencies{
		AccessTokens: resource.OpaqueAccessTokens{Issuer: urls[0], Audience: urls[0].String(), Store: testProductionTokens{memstore.NewAccessTokenStore()}},
		Replay:       testProductionReplay{memstore.NewReplayStore()}, Nonces: resource.NoDPoPNonces{}, Revocation: resource.NoRevocationUntilExpiry{MaxTokenLifetime: time.Minute}, Clock: resource.SystemClock{},
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := fapiresource.New(rv)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CheckConfiguration(issuer.AssuranceProduction); err != nil {
		t.Fatalf("checked production verifier: %v", err)
	}
}

func TestNewRequiresVerifier(t *testing.T) {
	if _, err := fapiresource.New(nil); err == nil {
		t.Error("New(nil) succeeded, want an error")
	}
}

// TestVerifyRefusesMissingToken checks a request without an access
// token fails, and that the failure is written as resource.WriteError
// writes it. The success path is covered end to end
// by cmd/conformance-issuer's full-flow tests.
func TestVerifyRefusesMissingToken(t *testing.T) {
	rv, err := resource.NewVerifier(resource.Config{
		ResourceURLs: issuerURLs(t),
		Assurance:    resource.AssuranceDevelopment, Limits: resource.Limits{MaxDPoPProofAge: time.Minute, MaxClockSkew: time.Minute},
	}, resource.Dependencies{
		AccessTokens: noTokens{}, Replay: memstore.NewReplayStore(),
		Revocation: resource.NoRevocation{}, Clock: resource.SystemClock{},
	})
	if err != nil {
		t.Fatalf("resource.NewVerifier: %v", err)
	}
	v, err := fapiresource.New(rv)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := v.CheckConfiguration(issuer.AssuranceDevelopment); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckConfiguration(issuer.AssuranceProduction); err == nil {
		t.Fatal("accepted development resource verifier in production")
	}
	endpoint, _ := url.Parse("https://issuer.example.com/credential")
	_, err = v.Verify(httptest.NewRequest(http.MethodPost, "/credential", nil), endpoint)
	if err == nil {
		t.Fatal("Verify succeeded without an access token")
	}
	got, want := httptest.NewRecorder(), httptest.NewRecorder()
	v.WriteError(got, err)
	resource.WriteError(want, err)
	if got.Code != want.Code || got.Code < 400 || got.Body.String() != want.Body.String() {
		t.Errorf("WriteError = %d %q, want resource.WriteError's %d %q", got.Code, got.Body, want.Code, want.Body)
	}
	if challenge := got.Header().Get("WWW-Authenticate"); challenge != want.Header().Get("WWW-Authenticate") ||
		!strings.Contains(challenge, "Bearer") || !strings.Contains(challenge, `DPoP algs="`) || strings.Contains(challenge, "error=") {
		t.Errorf("missing credentials challenge = %q", challenge)
	}
}

// certBoundTokens resolves any token to one bound to cert (RFC 8705),
// naming clientID, addressed to audience and carrying claims.
type certBoundTokens struct {
	cert     *x509.Certificate
	issuerID string
	clientID string
	audience []string
	claims   map[string]json.RawMessage
}

func (c certBoundTokens) ResolveAccessToken(context.Context, resource.ResolveAccessTokenRequest) (resource.ResolvedAccessToken, error) {
	sum := sha256.Sum256(c.cert.Raw)
	return resource.ResolvedAccessToken{
		Issuer: c.issuerID, Subject: "holder-1", ClientID: fapi.ClientID(c.clientID), Scopes: []string{"pid"}, Claims: c.claims, Audience: c.audience,
		ExpiresAt: time.Now().Add(time.Hour), Key: "token-1",
		Thumbprint: base64.RawURLEncoding.EncodeToString(sum[:]), SenderConstrain: storage.SenderConstrainMTLS,
	}, nil
}

// TestVerifyMapsTheToken covers a verified token's mapping onto a
// Grant: its client_id (or NoClientIdentity without one), scopes,
// audience (never nil, so the Issuer checks it) and
// authorization_details — and a malformed authorization_details, and a
// resolver that doesn't name the token's issuer.
func TestVerifyMapsTheToken(t *testing.T) {
	ca, caKey := testcert.CA(t, "client CA")
	cert, _ := testcert.Leaf(t, "wallet", ca, caKey)
	endpoint, _ := url.Parse("https://issuer.example.com/credential")
	verify := func(tokens certBoundTokens) (issuer.Grant, error) {
		t.Helper()
		rv, err := resource.NewVerifier(resource.Config{
			ResourceURLs: issuerURLs(t),
			Assurance:    resource.AssuranceDevelopment, Limits: resource.Limits{MaxDPoPProofAge: time.Minute, MaxClockSkew: time.Minute},
		}, resource.Dependencies{
			AccessTokens: tokens, Replay: memstore.NewReplayStore(),
			Revocation: resource.NoRevocation{}, Clock: resource.SystemClock{},
		})
		if err != nil {
			t.Fatal(err)
		}
		v, err := fapiresource.New(rv)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/credential", nil)
		r.Header.Set("Authorization", "Bearer token-1")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		return v.Verify(r, endpoint)
	}

	details := `[{"type":"openid_credential","credential_configuration_id":"pid","dataset":42},{"type":"other","claims":{"label":"custom"}}]`
	grant, err := verify(certBoundTokens{
		cert: cert, issuerID: "https://as.example.com", clientID: "wallet-1", audience: []string{"https://issuer.example.com"},
		claims: map[string]json.RawMessage{
			"authorization_details": json.RawMessage(details),
			"grant_id":              json.RawMessage(`"approval-1"`), "code_grant_id": json.RawMessage(`"exchange-1"`),
		},
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if grant.GrantID != "approval-1" || grant.CodeGrantID != "exchange-1" || grant.Authorized.AuthorizationServer != "https://as.example.com" ||
		grant.Subject != "holder-1" || grant.Authorized.Subject != "holder-1" || grant.Authorized.ClientIdentity != issuer.KnownClientID("wallet-1") ||
		len(grant.Authorized.Scopes) != 1 || len(grant.Authorized.AuthorizationDetails) != 2 ||
		grant.Authorized.AuthorizationDetails[0].CredentialConfigurationID != "pid" ||
		string(grant.Authorized.AuthorizationDetails[0].AdditionalFields["dataset"]) != "42" ||
		string(grant.Authorized.AuthorizationDetails[1].AdditionalFields["claims"]) != `{"label":"custom"}` ||
		!slices.Equal(grant.Authorized.Audience, []string{"https://issuer.example.com"}) {
		t.Errorf("grant = %+v", grant)
	}

	refusal := httptest.NewRecorder()
	resource.WriteError(refusal, grant.TokenError(issuer.ErrorInsufficientScope, "additional scope required"))
	if got := refusal.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` ||
		refusal.Code != http.StatusForbidden || refusal.Header().Get("DPoP-Nonce") != "" {
		t.Errorf("certificate-bound grant refusal: status %d, headers %v", refusal.Code, refusal.Header())
	}

	grant, err = verify(certBoundTokens{cert: cert, issuerID: "https://as.example.com"})
	if err != nil {
		t.Fatalf("Verify (no client_id): %v", err)
	}
	if _, ok := grant.Authorized.ClientIdentity.(issuer.NoClientIdentity); !ok {
		t.Errorf("ClientIdentity without a client_id = %#v, want NoClientIdentity", grant.Authorized.ClientIdentity)
	}
	if grant.Authorized.Audience == nil || len(grant.Authorized.Audience) != 0 {
		t.Errorf("Audience without an aud = %#v, want empty, not nil", grant.Authorized.Audience)
	}
	if grant.GrantID != "" || grant.CodeGrantID != "" {
		t.Errorf("unexpected identity fields for token without them: %+v", grant)
	}

	// Without the token's issuer, its revocation can't be checked.
	_, err = verify(certBoundTokens{cert: cert, clientID: "wallet-1"})
	var invalid *resource.Error
	if !errors.As(err, &invalid) || invalid.Code() != resource.ErrorServerError {
		t.Fatalf("a token whose resolver names no issuer: %v, want server_error", err)
	}

	_, err = verify(certBoundTokens{cert: cert, issuerID: "https://as.example.com", clientID: "wallet-1", claims: map[string]json.RawMessage{
		"authorization_details": json.RawMessage(`{"type":"openid_credential"}`),
	}})
	if !errors.As(err, &invalid) || invalid.Code() != resource.ErrorInvalidToken {
		t.Fatalf("malformed authorization details: %v", err)
	}
	refusal = httptest.NewRecorder()
	invalid.WriteJSON(refusal)
	if got := refusal.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` || refusal.Code != http.StatusUnauthorized {
		t.Errorf("certificate-bound authorization details refusal: status %d, challenge %q", refusal.Code, got)
	}

	// A client credentials token: its subject could equal a holder's.
	_, err = verify(certBoundTokens{cert: cert, issuerID: "https://as.example.com", clientID: "holder-1", claims: map[string]json.RawMessage{"grant_type": json.RawMessage(`"client_credentials"`)}})
	if err == nil {
		t.Fatal("a client credentials token was accepted")
	}
	w := httptest.NewRecorder()
	resource.WriteError(w, err)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Header().Get("WWW-Authenticate"), "insufficient_scope") {
		t.Errorf("a client credentials token: %d %q, want 403 insufficient_scope", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}

// issuerURLs is the test Credential Issuer's origin, the resource
// verifier's own URL.
func issuerURLs(t *testing.T) []fapi.URL {
	t.Helper()
	u, err := fapi.ParseEndpointURL("https://issuer.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return []fapi.URL{u}
}
