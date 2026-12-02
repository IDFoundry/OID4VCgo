package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/url"
	"testing"
	"time"

	fapi "github.com/idfoundry/fapigo"
	"github.com/idfoundry/fapigo/client"
	"github.com/idfoundry/fapigo/fapihttp"
	"github.com/idfoundry/fapigo/keys"
	"github.com/idfoundry/fapigo/keys/ephemeral"
	"github.com/idfoundry/fapigo/storage"
	"github.com/idfoundry/fapigo/storage/memstore"

	"github.com/idfoundry/oid4vcgo/internal/jose"
	"github.com/idfoundry/oid4vcgo/wallet"
)

// TestFullFlow_RealClientDrivesAttestationAuth is
// TestFullFlow_ParAuthorizeTokenNonceCredential's real-client
// counterpart: instead of this file's own hand-rolled
// buildClientAttestationJWT/PoP simulation driving raw net/http
// requests, a genuine fapigo/client.Client (storage.ClientAuthMethodAttestation)
// and oid4vcgo/wallet.Wallet drive PAR, the Authorization Code Flow,
// the Nonce Endpoint and the Credential Endpoint against this exact
// server wiring. This is the proof that FAPIgo's client-side
// Attestation-Based Client Authentication (FAPIgo PR #317) actually
// interoperates with this repo's own server-side verification, not
// just that each side's own unit tests pass in isolation.
//
// The one piece with no fapigo/client equivalent is the consent step
// itself (GET /authorize, POST /authorize/decision) — driving an
// actual browser is out of scope for any OAuth client library — so
// this reuses the same headless sequence performAuthFlowThroughNonce
// already drives by hand.
func TestFullFlow_RealClientDrivesAttestationAuth(t *testing.T) {
	now := time.Now()
	httpClient, cfg, attesterKey, _ := setupFullFlowTest(t, "real-wallet-client", "real-wallet-subject")
	ctx := context.Background()

	km, attestationJWT := buildRealClientAttestation(t, ctx, attesterKey, cfg, now)
	c := buildRealClientForAttestationAuth(t, cfg, httpClient, km, attestationJWT)
	success := driveRealClientAuthFlow(t, ctx, c, httpClient, cfg)
	if success.Tokens.Scope != cfg.Scope {
		t.Fatalf("granted scope = %q, want %q", success.Tokens.Scope, cfg.Scope)
	}
	requestCredentialViaRealClient(t, ctx, httpClient, cfg, c, success)
}

// buildRealClientAttestation builds this test's own Client Instance Key
// (via a fresh ephemeral.KeyManager) and Client Attestation JWT —
// split out of TestFullFlow_RealClientDrivesAttestationAuth purely to
// keep it under the linter's own cognitive complexity ceiling.
func buildRealClientAttestation(t *testing.T, ctx context.Context, attesterKey *ecdsa.PrivateKey, cfg Config, now time.Time) (*ephemeral.KeyManager, string) {
	t.Helper()
	km, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.ClientAttestationPoPSigning: fapi.ES256,
		keys.DPoPProofSigning:            fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ephemeral.NewKeyManager: %v", err)
	}
	instanceKeyInfo, err := km.PublicKey(ctx, keys.ClientAttestationPoPSigning, fapi.ES256)
	if err != nil {
		t.Fatalf("PublicKey(ClientAttestationPoPSigning): %v", err)
	}
	instancePub, ok := instanceKeyInfo.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("instance key PublicKey type = %T, want *ecdsa.PublicKey", instanceKeyInfo.PublicKey)
	}
	attestationJWT, err := buildClientAttestationJWT(attesterKey, "attester-1", cfg.Client.ExpectedAttesterIssuer, cfg.Client.ID, instancePub, now)
	if err != nil {
		t.Fatalf("buildClientAttestationJWT: %v", err)
	}
	return km, attestationJWT
}

// buildRealClientForAttestationAuth builds a real fapigo/client.Client
// configured for Attestation-Based Client Authentication — split out
// of TestFullFlow_RealClientDrivesAttestationAuth purely to keep it
// under the linter's own cognitive complexity ceiling.
func buildRealClientForAttestationAuth(t *testing.T, cfg Config, httpClient *http.Client, km *ephemeral.KeyManager, attestationJWT string) *client.Client {
	t.Helper()
	issuerURL, err := fapi.ParseIssuerURL(cfg.Issuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	authorizeURL, err := fapi.ParseEndpointURL(cfg.Issuer + "/authorize")
	if err != nil {
		t.Fatalf("ParseEndpointURL(authorize): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(cfg.Issuer + "/token")
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	parURL, err := fapi.ParseEndpointURL(cfg.Issuer + "/par")
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}

	clientCfg := client.Config{
		Issuer:      issuerURL,
		ClientID:    fapi.ClientID(cfg.Client.ID),
		RedirectURI: cfg.Client.RedirectURIs[0],
		Endpoints: client.Endpoints{
			Authorization:              authorizeURL,
			Token:                      tokenURL,
			PushedAuthorizationRequest: parURL,
		},
		Profile:                        client.ProfileFAPISecurity,
		Assurance:                      client.AssuranceDevelopment,
		ClientAuthMethod:               storage.ClientAuthMethodAttestation,
		AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
		OAuthOnly:                      true,
		Algorithms: client.Algorithms{
			DPoP:                 fapi.ES256,
			ClientAttestationPoP: fapi.ES256,
		},
		Limits: client.Limits{
			SessionLifetime:      5 * time.Minute,
			MaxClockSkew:         5 * time.Second,
			HTTPTimeout:          10 * time.Second,
			MaxHTTPResponseBytes: 1 << 16,
			MaxJOSECompactBytes:  16 * 1024,
		},
	}
	clientDeps := client.Dependencies{
		Sessions:    memstore.NewSessionStore(),
		Keys:        km,
		HTTP:        httpClient,
		Clock:       client.SystemClock{},
		Random:      rand.Reader,
		Attestation: client.StaticAttestation(attestationJWT),
	}
	c, err := client.New(clientCfg, clientDeps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c
}

// driveRealClientAuthFlow drives PAR (BeginAuthorization: real
// Attestation + PoP headers), the headless consent round trip (no
// fapigo/client equivalent exists for driving an actual browser, so
// this shares performAuthFlowThroughNonce's own raw-HTTP wallet
// simulation), and the token endpoint (CompleteAuthorization: real
// Attestation + PoP + DPoP) — split out of
// TestFullFlow_RealClientDrivesAttestationAuth purely to keep it under
// the linter's own cognitive complexity ceiling.
func driveRealClientAuthFlow(t *testing.T, ctx context.Context, c *client.Client, httpClient *http.Client, cfg Config) client.CompletionSuccess {
	t.Helper()
	// OID4VCI §5.1.2 allows a wallet to include a scope unknown to the issuer.
	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{cfg.Scope, "optional-credential"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}

	redirectURL := driveConsentToCallback(t, httpClient, cfg.Issuer, session.URL().String(), cfg.DefaultSubject, cfg.Scope)

	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: redirectURL.RawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}
	return success
}

// requestCredentialViaRealClient drives the Nonce + Credential Endpoint
// half of the flow via a real oid4vcgo/wallet.Wallet, reusing c's own
// ProtectedResource (a *client.ResourceClient, which satisfies
// wallet.ProtectedResourceClient directly — identical
// Do(ctx, *http.Request) (*http.Response, error) shape, no adapter
// needed, exactly per wallet/doc.go's own boundary) — split out of
// TestFullFlow_RealClientDrivesAttestationAuth purely to keep it under
// the linter's own cognitive complexity ceiling.
func requestCredentialViaRealClient(t *testing.T, ctx context.Context, httpClient *http.Client, cfg Config, c *client.Client, success client.CompletionSuccess) {
	t.Helper()
	w, err := wallet.New(wallet.Config{
		Assurance:       wallet.AssuranceDevelopment,
		ProofSigningAlg: jose.ES256,
		Fetch: fapihttp.Config{
			MaxResponseBytes: 1 << 16,
			RequestTimeout:   10 * time.Second,
			MaxRedirects:     2,
			// This test's own issuer runs on a loopback TLS listener
			// (startTestIssuerServer), not a real public host.
			AllowLoopbackHTTP: true,
		},
	}, wallet.Dependencies{
		HTTP:   httpClient,
		Clock:  wallet.ClockFunc(time.Now),
		Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("wallet.New: %v", err)
	}

	nonceEndpoint, err := fapi.ParseEndpointURL(cfg.Issuer + "/nonce")
	if err != nil {
		t.Fatalf("ParseEndpointURL(nonce): %v", err)
	}
	nonceResult, err := w.RequestNonce(ctx, nonceEndpoint)
	if err != nil {
		t.Fatalf("RequestNonce: %v", err)
	}

	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate holder key: %v", err)
	}
	credentialEndpoint, err := fapi.ParseEndpointURL(cfg.Issuer + "/credential")
	if err != nil {
		t.Fatalf("ParseEndpointURL(credential): %v", err)
	}

	resource := c.ProtectedResource(success.Tokens)

	credResult, err := w.RequestCredential(ctx, resource, credentialEndpoint, wallet.CredentialRequest{
		CredentialConfigurationID: cfg.CredentialConfigurationID,
		Keys:                      []crypto.Signer{holderKey},
		CredentialIssuer:          cfg.Issuer,
		Nonce:                     nonceResult.CNonce,
	})
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	if len(credResult.Credentials) != 1 {
		t.Fatalf("Credentials = %v, want exactly 1", credResult.Credentials)
	}
}

// eudiWalletRedirectURI is the EUDI reference wallet app's redirect
// URI: a private-use URI scheme with an authority, which its issuers
// register for it (interop/eudi/README.md).
const eudiWalletRedirectURI = "eu.europa.ec.euidi://authorization"

// A native client registering a private-use redirect URI with an
// authority, as the EUDI reference wallet does, completes the
// authorization code flow: PAR takes the URI, the consent redirects to
// exactly it, and the code redeems. Any other spelling of it is refused,
// since a redirect URI matches only as registered.
func TestFullFlow_NativeClientWithAuthorityRedirect(t *testing.T) {
	now := time.Now()
	base := baseTestConfig(t)
	base.Client.ApplicationType = "native"
	base.Client.RedirectURIs = []string{eudiWalletRedirectURI}
	httpClient, cfg, attesterKey, _ := setupFullFlowTestWithConfig(t, base, "native-wallet-client", "native-wallet-subject")
	ctx := context.Background()

	km, attestationJWT := buildRealClientAttestation(t, ctx, attesterKey, cfg, now)
	c := buildRealClientForAttestationAuth(t, cfg, httpClient, km, attestationJWT)
	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{cfg.Scope}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	redirectURL := driveConsentToCallback(t, httpClient, cfg.Issuer, session.URL().String(), cfg.DefaultSubject, cfg.Scope)
	if (&url.URL{Scheme: redirectURL.Scheme, Host: redirectURL.Host, Path: redirectURL.Path}).String() != eudiWalletRedirectURI {
		t.Fatalf("the consent redirected to %q, want %q", redirectURL, eudiWalletRedirectURI)
	}
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: redirectURL.RawQuery, Session: session.Handle()})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	success, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization result = %T, want client.CompletionSuccess", result)
	}
	requestCredentialViaRealClient(t, ctx, httpClient, cfg, c, success)

	for _, other := range []string{eudiWalletRedirectURI + "/", "eu.europa.ec.euidi:/authorization", "eu.europa.ec.euidi://other"} {
		otherCfg := cfg
		otherCfg.Client.RedirectURIs = []string{other}
		km, attestationJWT := buildRealClientAttestation(t, ctx, attesterKey, otherCfg, now)
		oc := buildRealClientForAttestationAuth(t, otherCfg, httpClient, km, attestationJWT)
		if _, err := oc.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{cfg.Scope}}); err == nil {
			t.Errorf("BeginAuthorization with redirect_uri %q, registered %q: nil error, want PAR to refuse it", other, eudiWalletRedirectURI)
		}
	}
}

// A web client can't use a private-use redirect URI, even one it
// registered: PAR refuses it. application_type "native" is what admits
// one.
func TestFullFlow_WebClientRefusedPrivateUseRedirect(t *testing.T) {
	now := time.Now()
	ctx := context.Background()
	for _, appType := range []string{"", "web"} {
		base := baseTestConfig(t)
		base.Client.ApplicationType = appType
		base.Client.RedirectURIs = []string{eudiWalletRedirectURI}
		httpClient, cfg, attesterKey, _ := setupFullFlowTestWithConfig(t, base, "web-client", "web-subject")
		km, attestationJWT := buildRealClientAttestation(t, ctx, attesterKey, cfg, now)
		c := buildRealClientForAttestationAuth(t, cfg, httpClient, km, attestationJWT)
		if _, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{cfg.Scope}}); err == nil {
			t.Errorf("application_type %q, redirect_uri %s: BeginAuthorization = nil error, want PAR to refuse it", appType, eudiWalletRedirectURI)
		}
	}
}
