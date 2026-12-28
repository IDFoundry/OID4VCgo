package wallet_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	fapistorage "go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/testjwk"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// issuerNonceFake plays the role of the network for wallet's own Nonce
// Endpoint call, routing it to a real issuer.Issuer's own RequestNonce
// — no HTTP server, but genuinely the production code on both sides.
type issuerNonceFake struct{ iss *issuer.Issuer }

func (f issuerNonceFake) Do(req *http.Request) (*http.Response, error) {
	result, err := f.iss.RequestNonce(req.Context())
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		CNonce string `json:"c_nonce"`
	}{CNonce: result.CNonce})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(body)),
		Header:     http.Header{"Content-Type": {"application/json"}},
	}, nil
}

// issuerCredentialFake plays the role of a sender-constrained
// Credential Endpoint call, routing it to a real issuer.Issuer's own
// RequestCredential. Sender-constraining itself (DPoP/mTLS) is
// fapigo/client's own job — this fake stands in for it, since proving
// that belongs to fapigo/client's own test suite, not this one; what
// this test proves is that wallet's outbound wire format is exactly
// what issuer's inbound parsing expects, and vice versa for the
// response.
type issuerCredentialFake struct {
	iss    *issuer.Issuer
	auth   issuer.AuthorizedRequest
	claims *sdjwtvc.Claims
}

func (f issuerCredentialFake) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	plaintext, wasEncrypted, err := f.iss.DecryptRequestBody(raw, req.Header.Get("Content-Type"))
	if err != nil {
		return issuerErrorResponse(err)
	}

	var wire struct {
		CredentialConfigurationID string                               `json:"credential_configuration_id"`
		CredentialIdentifier      string                               `json:"credential_identifier"`
		Proofs                    map[string][]string                  `json:"proofs"`
		ResponseEncryption        *issuerWireResponseEncryptionRequest `json:"credential_response_encryption"`
	}
	if err := json.Unmarshal(plaintext, &wire); err != nil {
		return nil, err
	}

	credReq := issuer.CredentialRequest{
		CredentialConfigurationID: wire.CredentialConfigurationID,
		CredentialIdentifier:      wire.CredentialIdentifier,
		Proofs:                    wire.Proofs,
		SDJWTClaims:               f.claims,
		RequestWasEncrypted:       wasEncrypted,
	}
	if wire.ResponseEncryption != nil {
		credReq.ResponseEncryption = &issuer.ResponseEncryptionRequest{
			JWK: wire.ResponseEncryption.JWK, Enc: jwe.Enc(wire.ResponseEncryption.Enc), Zip: jwe.Zip(wire.ResponseEncryption.Zip),
		}
	}

	result, reqErr := f.iss.RequestCredential(ctx, f.auth, credReq)
	if reqErr != nil {
		return issuerErrorResponse(reqErr)
	}

	body, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	encoded, contentType, err := f.iss.EncryptResponseBody(body, credReq.ResponseEncryption)
	if err != nil {
		return issuerErrorResponse(err)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(encoded)),
		Header:     http.Header{"Content-Type": {contentType}},
	}, nil
}

// issuerWireResponseEncryptionRequest mirrors the actual §8.2 wire
// shape of a Credential Request's own "credential_response_encryption"
// object — issuerCredentialFake's own stand-in for what a real HTTP
// handler's JSON decoding would produce.
type issuerWireResponseEncryptionRequest struct {
	JWK json.RawMessage `json:"jwk"`
	Enc string          `json:"enc"`
	Zip string          `json:"zip,omitempty"`
}

// issuerTokenFake delivers the outbound wallet request to the paired
// authorization server's real HTTP handler without a network listener.
type issuerTokenFake struct{ handler http.Handler }

func (f issuerTokenFake) Do(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return recorded(rec), nil
}

// recorded is rec's response.
func recorded(rec *httptest.ResponseRecorder) *http.Response {
	return &http.Response{
		StatusCode: rec.Code,
		Body:       io.NopCloser(bytes.NewReader(rec.Body.Bytes())),
		Header:     rec.Header(),
	}
}

// newTokenDPoPServer builds a fapigo/server for issuerURL whose token
// endpoint is tokenEndpoint, only to verify the pre-authorized_code
// Token Request's DPoP proof (Server.VerifyTokenRequestDPoP): it has no
// clients. With dpopNonces, it challenges a proof without a current
// nonce (RFC 9449 §8).
func newTokenDPoPServer(t *testing.T, issuerURL, tokenEndpoint fapi.URL, dpopNonces bool) *server.Server {
	t.Helper()
	endpoint := func(path string) fapi.URL {
		u, err := fapi.ParseEndpointURL(issuerURL.String()+path, fapi.AllowLoopbackHTTP())
		if err != nil {
			t.Fatalf("ParseEndpointURL(%s): %v", path, err)
		}
		return u
	}
	keyManager, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256, keys.IDTokenSigning: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ephemeral.NewKeyManager: %v", err)
	}
	clientKeys, err := ephemeral.NewClientKeySource(nil, nil)
	if err != nil {
		t.Fatalf("ephemeral.NewClientKeySource: %v", err)
	}
	cfg := server.Config{
		Issuer: issuerURL,
		Endpoints: server.Endpoints{
			Authorization: endpoint("/authorize"), Token: tokenEndpoint,
			PushedAuthorizationRequest: endpoint("/par"), JWKS: endpoint("/jwks"),
		},
		Profile:  server.ProfileFAPISecurity,
		Subjects: server.PublicSubjects(),
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime: 90 * time.Second, MaxClientAssertionLifetime: time.Minute, MaxRequestObjectLifetime: time.Minute,
			InteractionLifetime: 5 * time.Minute, AuthorizationCodeLifetime: time.Minute, AccessTokenLifetime: 5 * time.Minute,
			IDTokenLifetime: 5 * time.Minute, RefreshTokenLifetime: 5 * time.Minute, MaxDPoPProofAge: time.Minute,
			MaxClockSkew: 10 * time.Second, MaxIDTokenClaimsBytes: 4096, MaxAccessTokenClaimsBytes: 6144,
		},
		AdditionalGrantTypes: []string{oid4vci.PreAuthorizedCodeGrantType},
		Assurance:            server.AssuranceDevelopment,
	}
	deps := server.Dependencies{
		Clients: memstore.NewClientRepository([]fapistorage.RegisteredClient{}), Transactions: memstore.NewTransactionStore(),
		Grants: memstore.NewGrantStore(), Replay: memstore.NewReplayStore(), Keys: keyManager, ClientKeys: clientKeys,
		AccessTokens: server.JWTAccessTokens{Keys: keyManager, Algorithm: fapi.ES256},
		Revocation:   server.NoRevocation{}, Clock: server.SystemClock{}, Random: rand.Reader,
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
	}
	if dpopNonces {
		cfg.Limits.DPoPNonceLifetime = time.Minute
		deps.Nonces = memstore.NewNonceStore()
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv
}

// fakeTokenAccessTokenIssuer is a minimal issuer.AccessTokenIssuer for
// TestWalletPreAuthorizedCodeRoundTrip — a real deployment would adapt
// its paired fapigo/server's own AccessTokenIssuer here, per
// issuer.AccessTokenIssuer's own doc comment.
type fakeTokenAccessTokenIssuer struct{}

func (fakeTokenAccessTokenIssuer) IssueAccessToken(context.Context, issuer.AccessTokenParams) (string, string, error) {
	return "pre-authorized-access-token", "key-1", nil
}

// dpopProtectedResourceClient is exactly the kind of thing
// (*Wallet).GenerateDPoPProof's own doc comment describes a caller
// building for an access token: it attaches "Authorization: DPoP <token>" and a fresh DPoP proof
// (this package's own primitive, reused rather than reimplemented) to
// every request before forwarding to inner.
type dpopProtectedResourceClient struct {
	w           *wallet.Wallet
	key         crypto.Signer
	accessToken string
	inner       wallet.ProtectedResourceClient
}

func (c dpopProtectedResourceClient) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	htu := *req.URL
	htu.RawQuery, htu.Fragment = "", ""
	proof, err := c.w.GenerateDPoPProof(c.key, req.Method, htu.String(), "", wallet.DPoPAccessTokenHash(c.accessToken))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "DPoP "+c.accessToken)
	req.Header.Set("DPoP", proof)
	return c.inner.Do(ctx, req)
}

// TestWalletPreAuthorizedCodeRoundTrip drives the Pre-Authorized Code
// Flow's own Token Request end-to-end (against a canned Token
// Response — this repo has no OAuth Token Endpoint of its own to
// verify a DPoP-bound access token against; that's fapigo/resource's
// job in a real deployment), then uses the resulting access token,
// via a caller-built dpopProtectedResourceClient, to complete a real
// Credential Request against a real issuer.Issuer — proving the two
// halves this package deliberately keeps separate (acquiring the
// token, and presenting it) compose correctly.
// preAuthorizedRoundTripVCT is the Credential type both
// preAuthorizedRoundTripFixture-based tests issue.
const preAuthorizedRoundTripVCT = "https://credentials.example.com/identity_credential"

// preAuthorizedRoundTripFixture is a real *issuer.Issuer paired with a
// real *wallet.Wallet, wired together via issuerTokenFake/issuerCredentialFake
// — the shared "production code on both sides" setup
// TestWalletPreAuthorizedCodeRoundTrip and its own DPoP-nonce-challenge
// variant both need, differing only in whatever newPreAuthorizedRoundTripFixture's
// own configure callback sets.
type preAuthorizedRoundTripFixture struct {
	issuerURL          fapi.URL
	credentialEndpoint fapi.URL
	tokenEndpoint      fapi.URL
	issuerSigner       *ecdsa.PrivateKey
	preAuthorizedCodes *storage.PreAuthorizedCodeStore
	iss                *issuer.Issuer
	token              issuerTokenFake // the token endpoint
	w                  *wallet.Wallet
}

// newPreAuthorizedRoundTripFixture builds the fixture, with a token
// endpoint challenging DPoP proofs for a nonce when dpopNonces, and issues one
// pre-authorized_code ("oaKazRN8I0IbtZ0C7JuMn5", scope
// identity_credential) ready to redeem. configure, if non-nil, can set
// additional Config/Dependencies fields (e.g. DPoP nonce-challenge
// support) before issuer.New is called.
func newPreAuthorizedRoundTripFixture(t *testing.T, dpopNonces bool, configure func(cfg *issuer.Config, deps *issuer.Dependencies)) preAuthorizedRoundTripFixture {
	t.Helper()
	issuerURL, err := fapi.ParseIssuerURL("http://localhost", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	credentialEndpoint, err := fapi.ParseEndpointURL("http://localhost/credential", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	tokenEndpoint, err := fapi.ParseEndpointURL("http://localhost/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	issuerSigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}

	preAuthorizedCodes := storage.NewPreAuthorizedCodeStore()
	cfg := issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    issuerURL,
		Endpoints: issuer.Endpoints{Credential: credentialEndpoint},
		Limits:    issuer.Limits{AccessTokenLifetime: 5 * time.Minute, MaxTxCodeAttempts: 3, MaxProofAge: time.Minute},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"IdentityCredential": {
				Format:                               sdjwtvc.CredentialFormat,
				Scope:                                "identity_credential",
				VCT:                                  preAuthorizedRoundTripVCT,
				CryptographicBindingMethodsSupported: []string{"jwk"},
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
					oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
				},
			},
		},
	}
	deps := issuer.Dependencies{
		Clock:              issuer.ClockFunc(time.Now),
		Random:             rand.Reader,
		SDJWTSigner:        &issuer.SDJWTSigner{Signer: issuerSigner, Alg: jose.ES256},
		PreAuthorizedCodes: preAuthorizedCodes,
		AccessTokens:       fakeTokenAccessTokenIssuer{},
	}
	if configure != nil {
		configure(&cfg, &deps)
	}

	iss, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatalf("issuer.New: %v", err)
	}
	if err := iss.IssuePreAuthorizedCode(context.Background(), "oaKazRN8I0IbtZ0C7JuMn5", "", issuer.PreAuthorizedCodeRecord{
		Scopes: []string{"identity_credential"}, ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("Issue pre-authorized_code: %v", err)
	}

	handlers, err := iss.AuthorizationServerHandlers(newTokenDPoPServer(t, issuerURL, tokenEndpoint, dpopNonces))
	if err != nil {
		t.Fatal(err)
	}
	discovery := httptest.NewRecorder()
	handlers.Metadata.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	var md struct {
		Anonymous bool `json:"pre-authorized_grant_anonymous_access_supported"`
	}
	if err := json.Unmarshal(discovery.Body.Bytes(), &md); err != nil || !md.Anonymous {
		t.Fatalf("anonymous grant discovery = %t, %v", md.Anonymous, err)
	}

	w, err := wallet.New(wallet.Config{
		Assurance:       wallet.AssuranceDevelopment,
		ProofSigningAlg: jose.ES256,
		Fetch:           fapihttp.FetcherConfig{MaxResponseBytes: 1 << 20, RequestTimeout: 5 * time.Second, AllowLoopbackHTTP: true},
	}, wallet.Dependencies{
		Clock:  wallet.ClockFunc(time.Now),
		Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("wallet.New: %v", err)
	}

	return preAuthorizedRoundTripFixture{
		issuerURL: issuerURL, credentialEndpoint: credentialEndpoint, tokenEndpoint: tokenEndpoint,
		issuerSigner: issuerSigner, preAuthorizedCodes: preAuthorizedCodes, iss: iss, token: issuerTokenFake{handler: handlers.Token}, w: w,
	}
}

func TestAnonymousTokenHandlerRefusesClientCredentials(t *testing.T) {
	f := newPreAuthorizedRoundTripFixture(t, false, nil)
	h, err := f.iss.AuthorizationServerHandlers(newTokenDPoPServer(t, f.issuerURL, f.tokenEndpoint, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"client_secret", "client_assertion", "client_assertion_type", "Authorization"} {
		t.Run(field, func(t *testing.T) {
			form := url.Values{"grant_type": {oid4vci.PreAuthorizedCodeGrantType}}
			if field != "Authorization" {
				form.Set(field, "example")
			}
			r := httptest.NewRequest(http.MethodPost, f.tokenEndpoint.String(), strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			wantStatus, wantError := http.StatusBadRequest, "invalid_request"
			if field == "Authorization" {
				r.Header.Set(field, "Bearer example")
				wantStatus, wantError = http.StatusUnauthorized, "invalid_client"
			}
			rec := httptest.NewRecorder()
			h.Token.ServeHTTP(rec, r)
			var response struct {
				Code        string `json:"error"`
				Description string `json:"error_description"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if rec.Code != wantStatus || response.Code != wantError || !strings.Contains(response.Description, "client authentication") {
				t.Errorf("status %d, error %q, description %q", rec.Code, response.Code, response.Description)
			}
		})
	}
}

// redeem redeems code at the fixture's token endpoint with fapigo/client,
// as a wallet authenticating no client does, for tokens bound to dpopKey.
func (f preAuthorizedRoundTripFixture) redeem(t *testing.T, code string, dpopKey crypto.Signer) client.TokenSet {
	t.Helper()
	km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	public, err := client.NewPublicClient(client.PublicClientConfig{
		Issuer: f.issuerURL, Endpoints: client.Endpoints{Token: f.tokenEndpoint}, Algorithms: client.Algorithms{DPoP: fapi.ES256}, BearerTokens: client.BearerTokensRefused,
		Limits: client.RecommendedLimits(), Assurance: client.AssuranceDevelopment,
	}, client.PublicClientDependencies{Keys: km, HTTP: f.token, Clock: client.SystemClock{}, Random: rand.Reader})
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	tokens, err := public.ExchangePreAuthorizedCode(context.Background(), client.PreAuthorizedCodeRequest{PreAuthorizedCode: fapi.NewSecret(code)})
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	return tokens
}

// TestWalletPreAuthorizedCodeRoundTrip redeems a pre-authorized code
// with fapigo/client against a real issuer.Issuer's Token Endpoint
// handler, then uses the resulting access token, via a caller-built
// dpopProtectedResourceClient, to complete a real Credential Request
// against the same issuer.Issuer — proving the two halves this package
// deliberately keeps separate (acquiring the token, and presenting it)
// compose correctly.
func TestWalletPreAuthorizedCodeRoundTrip(t *testing.T) {
	f := newPreAuthorizedRoundTripFixture(t, false, nil)

	dpopKey := testP256Key(t)
	tokenResult := f.redeem(t, "oaKazRN8I0IbtZ0C7JuMn5", dpopKey)
	if tokenResult.AccessToken.Reveal() != "pre-authorized-access-token" {
		t.Fatalf("AccessToken = %q", tokenResult.AccessToken.Reveal())
	}
	if tokenResult.TokenType != "DPoP" {
		t.Fatalf("TokenType = %q, want DPoP", tokenResult.TokenType)
	}

	presentAndVerifyIdentityCredential(t, f, dpopKey, tokenResult.AccessToken.Reveal(),
		issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}},
		wallet.CredentialRequest{CredentialConfigurationID: "IdentityCredential", Keys: []crypto.Signer{testP256Key(t)}},
	)
}

// presentAndVerifyIdentityCredential drives the shared tail
// TestWalletPreAuthorizedCodeRoundTrip and its own credential_identifier
// variant both need once they already have an access token: build a
// dpopProtectedResourceClient/issuerCredentialFake pair from auth,
// complete a real Credential Request via credReq (CredentialIssuer
// filled in here), and check the single resulting Credential verifies
// with the expected vct. The two callers differ only in how they
// arrived at auth/credReq.
func presentAndVerifyIdentityCredential(
	t *testing.T, f preAuthorizedRoundTripFixture, dpopKey crypto.Signer, accessToken string,
	auth issuer.AuthorizedRequest, credReq wallet.CredentialRequest,
) {
	t.Helper()
	resource := dpopProtectedResourceClient{
		w: f.w, key: dpopKey, accessToken: accessToken,
		inner: issuerCredentialFake{iss: f.iss, auth: auth, claims: &sdjwtvc.Claims{VCT: preAuthorizedRoundTripVCT}},
	}
	credReq.CredentialIssuer = f.issuerURL.String()

	result, err := f.w.RequestCredential(context.Background(), resource, f.credentialEndpoint, credReq)
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	if len(result.Credentials) != 1 {
		t.Fatalf("got %d credentials, want 1", len(result.Credentials))
	}

	payload, _, err := sdjwtvc.Verify(result.Credentials[0].Credential, &f.issuerSigner.PublicKey, jose.ES256, sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired})
	if err != nil {
		t.Fatalf("sdjwtvc.Verify: %v", err)
	}
	if payload["vct"] != preAuthorizedRoundTripVCT {
		t.Errorf("vct = %v, want %q", payload["vct"], preAuthorizedRoundTripVCT)
	}
}

// TestWalletPreAuthorizedCodeRoundTrip_WithCredentialIdentifier extends
// the same fixture with RFC 9396's own credential_identifier mechanism
// end to end: the pre-authorized_code record's own
// CredentialConfigurationIDs makes issuer.ExchangePreAuthorizedCode
// mint a fresh credential_identifier, fapigo/client returns it from the
// real Token Response's authorization_details, and a Credential
// Request presenting it (instead of credential_configuration_id) still
// succeeds against the real issuer.Issuer — proving the
// mint-then-consume halves this and an earlier change each shipped
// independently actually interoperate, not just each side's own unit
// tests.
func TestWalletPreAuthorizedCodeRoundTrip_WithCredentialIdentifier(t *testing.T) {
	f := newPreAuthorizedRoundTripFixture(t, false, nil)
	if err := f.iss.IssuePreAuthorizedCode(context.Background(), "code-with-identifier", "", issuer.PreAuthorizedCodeRecord{
		Scopes: []string{"identity_credential"}, CredentialConfigurationIDs: []string{"IdentityCredential"},
		ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("Issue pre-authorized_code: %v", err)
	}

	dpopKey := testP256Key(t)
	tokenResult := f.redeem(t, "code-with-identifier", dpopKey)
	var details []oid4vci.AuthorizationDetail
	if err := json.Unmarshal(tokenResult.AuthorizationDetails, &details); err != nil {
		t.Fatalf("authorization_details: %v", err)
	}
	if len(details) != 1 || len(details[0].CredentialIdentifiers) != 1 {
		t.Fatalf("authorization_details = %v, want 1 entry with 1 identifier", details)
	}
	identifier := details[0].CredentialIdentifiers[0]

	// The same adaptation resource_verifier.go's own recipe describes —
	// a real deployment parses this out of the verified access token's
	// own claims instead of reusing the wallet-side parsed value
	// directly, but the shape is identical either way.
	presentAndVerifyIdentityCredential(t, f, dpopKey, tokenResult.AccessToken.Reveal(),
		issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), AuthorizationDetails: details},
		wallet.CredentialRequest{CredentialIdentifier: identifier, Keys: []crypto.Signer{testP256Key(t)}},
	)
}

// TestWalletPreAuthorizedCodeRoundTrip_WithDPoPNonceChallenge is
// TestWalletPreAuthorizedCodeRoundTrip's own twin with DPoP nonces
// configured on the Authorization Server verifying the Token Request's
// DPoP proof: it proves the real wire interop RFC 9449 §8's
// nonce-challenge flow depends on — fapigo/client's retry recognizes the
// HTTP response fapigo/server writes for use_dpop_nonce through the
// issuer's handler, and the pre-authorized_code itself survives the first,
// necessarily nonce-less attempt to be redeemed on the retry.
func TestWalletPreAuthorizedCodeRoundTrip_WithDPoPNonceChallenge(t *testing.T) {
	f := newPreAuthorizedRoundTripFixture(t, true, nil)

	tokenResult := f.redeem(t, "oaKazRN8I0IbtZ0C7JuMn5", testP256Key(t))
	if tokenResult.AccessToken.Reveal() != "pre-authorized-access-token" {
		t.Fatalf("AccessToken = %q", tokenResult.AccessToken.Reveal())
	}
}

// issuerDeferredCredentialFake plays the role of a sender-constrained
// Deferred Credential Endpoint call, routing it to a real
// issuer.Issuer's own RequestDeferredCredential — see
// issuerCredentialFake's own doc comment for why sender-constraining
// itself isn't what this proves.
type issuerDeferredCredentialFake struct {
	iss  *issuer.Issuer
	auth issuer.AuthorizedRequest
}

func (f issuerDeferredCredentialFake) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var wire struct {
		TransactionID string `json:"transaction_id"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}

	result, reqErr := f.iss.RequestDeferredCredential(ctx, f.auth, issuer.DeferredCredentialRequest{TransactionID: wire.TransactionID})
	if reqErr != nil {
		return issuerErrorResponse(reqErr)
	}

	rec := httptest.NewRecorder()
	result.WriteJSON(rec)
	return &http.Response{
		StatusCode: rec.Code,
		Body:       io.NopCloser(bytes.NewReader(rec.Body.Bytes())),
		Header:     rec.Header(),
	}, nil
}

// issuerNotificationFake plays the role of a sender-constrained
// Notification Endpoint call, routing it to a real issuer.Issuer's own
// RequestNotification.
type issuerNotificationFake struct {
	iss  *issuer.Issuer
	auth issuer.AuthorizedRequest
}

func (f issuerNotificationFake) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var wire struct {
		NotificationID   string `json:"notification_id"`
		Event            string `json:"event"`
		EventDescription string `json:"event_description"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}

	reqErr := f.iss.RequestNotification(ctx, f.auth, issuer.NotificationRequest{
		NotificationID:   wire.NotificationID,
		Event:            oid4vci.NotificationEvent(wire.Event),
		EventDescription: wire.EventDescription,
	})
	if reqErr != nil {
		return issuerErrorResponse(reqErr)
	}
	return &http.Response{StatusCode: http.StatusNoContent, Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

// issuerErrorResponse converts an *issuer.Error into the HTTP response
// a real HTTP adapter would have produced via its own WriteJSON.
func issuerErrorResponse(err error) (*http.Response, error) {
	var ierr *issuer.Error
	if !errors.As(err, &ierr) {
		return nil, err
	}
	rec := httptest.NewRecorder()
	ierr.WriteJSON(rec)
	return &http.Response{
		StatusCode: rec.Code,
		Body:       io.NopCloser(bytes.NewReader(rec.Body.Bytes())),
		Header:     rec.Header(),
	}, nil
}

// TestWalletIssuerDeferredAndNotificationRoundTrip drives the Deferred
// Credential Endpoint's polling protocol (pending, then issued) and
// the Notification Endpoint end-to-end against a real issuer.Issuer —
// the transaction's own creation/resolution stands in for whatever
// deployment-specific business process does that for real (see
// issuer.DeferredTransactionRecord's own doc comment), exactly like
// storage.DeferredTransactionStore.Put exists for. Its records say, as
// RequestCredential's do, that the request was by
// credential_configuration_id: a record that doesn't is refused.
func TestWalletIssuerDeferredAndNotificationRoundTrip(t *testing.T) {
	issuerURL, err := fapi.ParseIssuerURL("http://localhost", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	credentialEndpoint, err := fapi.ParseEndpointURL("http://localhost/credential", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	deferredEndpoint, err := fapi.ParseEndpointURL("http://localhost/deferred_credential", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	notificationEndpoint, err := fapi.ParseEndpointURL("http://localhost/notification", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	issuerSigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	deferredTransactions := storage.NewDeferredTransactionStore()
	notifications := storage.NewNotificationStore()

	iss, err := issuer.New(issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    issuerURL,
		Endpoints: issuer.Endpoints{
			Credential:         credentialEndpoint,
			DeferredCredential: deferredEndpoint,
			Notification:       notificationEndpoint,
		},
		Limits: issuer.Limits{DeferredIssuancePollInterval: 30 * time.Second, DeferredTransactionLifetime: time.Hour, MaxProofAge: time.Minute},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"IdentityCredential": {
				Format:                               sdjwtvc.CredentialFormat,
				Scope:                                "identity_credential",
				VCT:                                  "https://credentials.example.com/identity_credential",
				CryptographicBindingMethodsSupported: []string{"jwk"},
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
					oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
				},
			},
		},
	}, issuer.Dependencies{
		Clock:                issuer.ClockFunc(time.Now),
		Random:               rand.Reader,
		SDJWTSigner:          &issuer.SDJWTSigner{Signer: issuerSigner, Alg: jose.ES256},
		DeferredTransactions: deferredTransactions,
		Notifications:        notifications,
	})
	if err != nil {
		t.Fatalf("issuer.New: %v", err)
	}

	w, err := wallet.New(validConfig(), validDependencies())
	if err != nil {
		t.Fatalf("wallet.New: %v", err)
	}

	auth := issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a"), Scopes: []string{"identity_credential"}}
	if err := deferredTransactions.Put(context.Background(), "txn-1", issuer.DeferredTransactionRecord{
		ClientID: "client-a", Status: issuer.DeferredTransactionPending,
		CredentialConfigurationID: "IdentityCredential", RequestedByConfigurationID: true,
	}); err != nil {
		t.Fatalf("Put (pending): %v", err)
	}

	pending, err := w.RequestDeferredCredential(context.Background(), issuerDeferredCredentialFake{iss: iss, auth: auth},
		deferredEndpoint, wallet.DeferredCredentialRequest{TransactionID: "txn-1"})
	if err != nil {
		t.Fatalf("RequestDeferredCredential (pending): %v", err)
	}
	if len(pending.Credentials) != 0 || pending.TransactionID != "txn-1" || pending.Interval != 30*time.Second {
		t.Fatalf("pending result = %+v, want still-pending with a 30s interval", pending)
	}

	if err := deferredTransactions.Put(context.Background(), "txn-1", issuer.DeferredTransactionRecord{
		ClientID: "client-a", Status: issuer.DeferredTransactionIssued,
		CredentialConfigurationID: "IdentityCredential", RequestedByConfigurationID: true,
		Credentials:    []oid4vci.IssuedCredential{{Credential: "signed-credential"}},
		NotificationID: "notif-1",
	}); err != nil {
		t.Fatalf("Put (issued): %v", err)
	}
	if err := notifications.Issue(context.Background(), "notif-1", issuer.NotificationRecord{ClientID: "client-a"}); err != nil {
		t.Fatalf("Issue notification: %v", err)
	}

	issued, err := w.RequestDeferredCredential(context.Background(), issuerDeferredCredentialFake{iss: iss, auth: auth},
		deferredEndpoint, wallet.DeferredCredentialRequest{TransactionID: "txn-1"})
	if err != nil {
		t.Fatalf("RequestDeferredCredential (issued): %v", err)
	}
	if len(issued.Credentials) != 1 || issued.Credentials[0].Credential != "signed-credential" {
		t.Fatalf("issued result = %+v", issued)
	}
	if issued.NotificationID != "notif-1" {
		t.Fatalf("NotificationID = %q, want notif-1", issued.NotificationID)
	}

	if err := w.RequestNotification(context.Background(), issuerNotificationFake{iss: iss, auth: auth}, notificationEndpoint, wallet.NotificationRequest{
		NotificationID: issued.NotificationID,
		Event:          oid4vci.NotificationEventCredentialAccepted,
	}); err != nil {
		t.Fatalf("RequestNotification: %v", err)
	}
}

// walletIssuerRoundTripVCT is the SD-JWT VC vct every
// walletIssuerRoundTripFixture-based test issues against.
const walletIssuerRoundTripVCT = "https://credentials.example.com/identity_credential"

// walletIssuerRoundTripFixture is a real issuer.Issuer wired to a real
// wallet.Wallet over in-memory endpoints, with a c_nonce already drawn
// — the setup TestWalletIssuerRoundTrip and
// TestWalletIssuerAttestationProofRoundTrip both need, parameterized
// only by which proof type "IdentityCredential" accepts and any extra
// issuer.Dependencies (e.g. AttestationVerifier) that proof type
// requires.
type walletIssuerRoundTripFixture struct {
	iss                *issuer.Issuer
	w                  *wallet.Wallet
	issuerURL          fapi.URL
	credentialEndpoint fapi.URL
	issuerSigner       *ecdsa.PrivateKey
	cNonce             string
}

func newWalletIssuerRoundTripFixture(
	t *testing.T, proofType string, ptc oid4vci.ProofTypeConfiguration, extraDeps issuer.Dependencies,
	mutateConfig ...func(*issuer.Config),
) walletIssuerRoundTripFixture {
	t.Helper()
	issuerURL, err := fapi.ParseIssuerURL("http://localhost", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	credentialEndpoint, err := fapi.ParseEndpointURL("http://localhost/credential", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	nonceEndpoint, err := fapi.ParseEndpointURL("http://localhost/nonce", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	issuerSigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}

	deps := extraDeps
	deps.Nonces = storage.NewNonceStore()
	deps.Clock = issuer.ClockFunc(time.Now)
	deps.Random = rand.Reader
	deps.SDJWTSigner = &issuer.SDJWTSigner{Signer: issuerSigner, Alg: jose.ES256}

	cfg := issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    issuerURL,
		Endpoints: issuer.Endpoints{
			Credential: credentialEndpoint,
			Nonce:      nonceEndpoint,
		},
		Limits: issuer.Limits{NonceLifetime: time.Minute},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"IdentityCredential": {
				Format:                               sdjwtvc.CredentialFormat,
				Scope:                                "identity_credential",
				VCT:                                  walletIssuerRoundTripVCT,
				CryptographicBindingMethodsSupported: []string{"jwk"},
				ProofTypesSupported:                  map[string]oid4vci.ProofTypeConfiguration{proofType: ptc},
			},
		},
	}
	for _, mutate := range mutateConfig {
		mutate(&cfg)
	}
	iss, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatalf("issuer.New: %v", err)
	}

	w, err := wallet.New(wallet.Config{
		Assurance:       wallet.AssuranceDevelopment,
		ProofSigningAlg: jose.ES256,
		Fetch: fapihttp.FetcherConfig{
			MaxResponseBytes: 1 << 20, RequestTimeout: 5 * time.Second, AllowLoopbackHTTP: true,
		},
	}, wallet.Dependencies{
		HTTP:  issuerNonceFake{iss: iss},
		Clock: wallet.ClockFunc(time.Now),
	})
	if err != nil {
		t.Fatalf("wallet.New: %v", err)
	}

	nonceResult, err := w.RequestNonce(context.Background(), nonceEndpoint)
	if err != nil {
		t.Fatalf("RequestNonce: %v", err)
	}
	if nonceResult.CNonce == "" {
		t.Fatalf("CNonce is empty")
	}

	return walletIssuerRoundTripFixture{
		iss: iss, w: w, issuerURL: issuerURL, credentialEndpoint: credentialEndpoint,
		issuerSigner: issuerSigner, cNonce: nonceResult.CNonce,
	}
}

// verifyIssuedSDJWT checks result carries exactly one Credential and
// that it verifies as an SD-JWT VC signed by f's own issuer key with
// the expected vct — the common final assertion both
// walletIssuerRoundTripFixture-based tests share.
func (f walletIssuerRoundTripFixture) verifyIssuedSDJWT(t *testing.T, result wallet.CredentialResult) {
	t.Helper()
	if len(result.Credentials) != 1 {
		t.Fatalf("got %d credentials, want 1", len(result.Credentials))
	}
	payload, _, err := sdjwtvc.Verify(result.Credentials[0].Credential, &f.issuerSigner.PublicKey, jose.ES256, sdjwtvc.VerifyOptions{RequireKeyBinding: sdjwtvc.KeyBindingNotRequired})
	if err != nil {
		t.Fatalf("sdjwtvc.Verify: %v", err)
	}
	if payload["vct"] != walletIssuerRoundTripVCT {
		t.Errorf("vct = %v, want %q", payload["vct"], walletIssuerRoundTripVCT)
	}
}

// TestWalletIssuerRoundTrip drives a full immediate-issuance flow
// end-to-end — wallet requests a nonce, generates a real jwt-type key
// proof, POSTs a real Credential Request, and parses a real Credential
// Response, all verified by a real issuer.Issuer — to keep wallet's
// own wire format from silently drifting out of sync with what issuer
// actually accepts, and vice versa.
func TestWalletIssuerRoundTrip(t *testing.T) {
	f := newWalletIssuerRoundTripFixture(t, oid4vci.ProofTypeJWT,
		oid4vci.ProofTypeConfiguration{ProofSigningAlgValuesSupported: []string{"ES256"}}, issuer.Dependencies{})

	resource := issuerCredentialFake{
		iss:    f.iss,
		auth:   issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}},
		claims: &sdjwtvc.Claims{VCT: walletIssuerRoundTripVCT},
	}
	result, err := f.w.RequestCredential(context.Background(), resource, f.credentialEndpoint, wallet.CredentialRequest{
		CredentialConfigurationID: "IdentityCredential",
		Keys:                      []crypto.Signer{testP256Key(t)},
		CredentialIssuer:          f.issuerURL.String(),
		Nonce:                     f.cNonce,
	})
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	f.verifyIssuedSDJWT(t, result)
}

// fixedProofBindingKeyResolver plays the role of an issuer's trust
// policy for a jwt-type proof's kid/x5c header
// (issuer.ProofBindingKeyResolver): it always resolves to the one
// binding key this test's proof is actually signed by, standing in for
// whatever real trust mechanism (DID resolution, an x5c chain's own
// trust anchor) a deployment would use.
type fixedProofBindingKeyResolver struct{ pub crypto.PublicKey }

func (r fixedProofBindingKeyResolver) ResolveProofBindingKey(context.Context, map[string]any) (crypto.PublicKey, jose.Alg, error) {
	return r.pub, jose.ES256, nil
}

// TestWalletIssuerKidProofRoundTrip exercises a kid-conveyed jwt-type
// proof end to end: wallet.GenerateProofWithKeyID signs a proof
// pointing at a kid instead of embedding a jwk, wallet.RequestCredential
// submits it via CredentialRequest.JWTProofs, and a real issuer.Issuer
// resolves the binding key via issuer.ProofBindingKeyResolver before
// issuing — proving wallet's kid-conveyed proof is exactly what
// issuer's own inbound parsing (resolveProofBindingKey) expects.
func TestWalletIssuerKidProofRoundTrip(t *testing.T) {
	bindingKey := testP256Key(t)
	f := newWalletIssuerRoundTripFixture(t, oid4vci.ProofTypeJWT,
		oid4vci.ProofTypeConfiguration{ProofSigningAlgValuesSupported: []string{"ES256"}}, issuer.Dependencies{
			ProofBindingKeys: fixedProofBindingKeyResolver{pub: &bindingKey.PublicKey},
		})

	kidProof, err := f.w.GenerateProofWithKeyID(bindingKey, "did:example:wallet#key-1", f.issuerURL.String(), f.cNonce)
	if err != nil {
		t.Fatalf("GenerateProofWithKeyID: %v", err)
	}

	resource := issuerCredentialFake{
		iss:    f.iss,
		auth:   issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}},
		claims: &sdjwtvc.Claims{VCT: walletIssuerRoundTripVCT},
	}
	result, err := f.w.RequestCredential(context.Background(), resource, f.credentialEndpoint, wallet.CredentialRequest{
		CredentialConfigurationID: "IdentityCredential",
		JWTProofs:                 []string{kidProof},
	})
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	f.verifyIssuedSDJWT(t, result)
}

// fixedAttestationVerifier plays the role of an issuer's trust policy
// for the attestation proof type (issuer.AttestationVerifier): it
// always resolves to the one attestation-authority key this test
// signs with, standing in for whatever real trust mechanism (x5c
// chain validation, kid lookup, trust_chain resolution) a deployment
// would use.
type fixedAttestationVerifier struct {
	pub crypto.PublicKey
	alg jose.Alg
}

func (f fixedAttestationVerifier) ResolveAttestationKey(context.Context, attestation.KeyAttestation) (crypto.PublicKey, jose.Alg, error) {
	return f.pub, f.alg, nil
}

// TestWalletIssuerAttestationProofRoundTrip exercises the attestation
// proof type (Appendix F.3) end to end: wallet.GenerateAttestationProof
// builds a Key Attestation JWT with the issuer's own fresh c_nonce
// baked in, wallet.RequestCredential submits it as
// CredentialRequest.Attestation, and a real issuer.Issuer resolves and
// verifies it via issuer.AttestationVerifier before issuing — proving
// wallet's attestation proof type wire format is exactly what issuer's
// own inbound parsing (resolveAttestationProofKeys) expects.
func TestWalletIssuerAttestationProofRoundTrip(t *testing.T) {
	attestationSigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate attestation authority key: %v", err)
	}
	f := newWalletIssuerRoundTripFixture(t, oid4vci.ProofTypeAttestation,
		oid4vci.ProofTypeConfiguration{ProofSigningAlgValuesSupported: []string{"ES256"}}, issuer.Dependencies{
			AttestationVerifier: fixedAttestationVerifier{pub: &attestationSigner.PublicKey, alg: jose.ES256},
		})

	attestationJWT, err := f.w.GenerateAttestationProof(attestationSigner, jose.ES256, attestation.Header{}, attestation.Claims{
		AttestedKeys: []json.RawMessage{testAttestedKeyJWK(t)},
	}, f.cNonce)
	if err != nil {
		t.Fatalf("GenerateAttestationProof: %v", err)
	}

	resource := issuerCredentialFake{
		iss:    f.iss,
		auth:   issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}},
		claims: &sdjwtvc.Claims{VCT: walletIssuerRoundTripVCT},
	}
	result, err := f.w.RequestCredential(context.Background(), resource, f.credentialEndpoint, wallet.CredentialRequest{
		CredentialConfigurationID: "IdentityCredential",
		Attestation:               attestationJWT,
	})
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	f.verifyIssuedSDJWT(t, result)
}

// TestWalletIssuerEncryptedRoundTrip drives a full §10-encrypted
// Credential Request/Response exchange end to end against a real
// issuer.Issuer, both sides using their own production encryption
// code (wallet's RequestEncryption/ResponseEncryption via
// issuerCredentialFake's own calls to the real
// DecryptRequestBody/EncryptResponseBody, not a test-only simulation)
// — proving the two independently-built halves (this package's
// Phase 3, issuer's own Phase 2) actually interoperate.
func TestWalletIssuerEncryptedRoundTrip(t *testing.T) {
	requestDecryptionKey := testP256Key(t)
	f := newWalletIssuerRoundTripFixture(t, oid4vci.ProofTypeJWT,
		oid4vci.ProofTypeConfiguration{ProofSigningAlgValuesSupported: []string{"ES256"}}, issuer.Dependencies{},
		func(cfg *issuer.Config) {
			cfg.RequestEncryption = &issuer.RequestEncryptionSupport{
				Keys:               []issuer.RequestDecryptionKey{{KeyID: "req-1", PrivateKey: testjwk.AgreementKey(t, requestDecryptionKey)}},
				EncValuesSupported: []jwe.Enc{jwe.A128GCM},
			}
			cfg.ResponseEncryption = &issuer.ResponseEncryptionSupport{
				EncValuesSupported: []jwe.Enc{jwe.A128GCM},
			}
		})

	md := f.iss.Metadata()
	if md.CredentialRequestEncryption == nil || len(md.CredentialRequestEncryption.JWKS.Keys) != 1 {
		t.Fatalf("CredentialRequestEncryption metadata missing or malformed: %+v", md.CredentialRequestEncryption)
	}
	recipientJWK, err := json.Marshal(md.CredentialRequestEncryption.JWKS.Keys[0])
	if err != nil {
		t.Fatalf("json.Marshal recipient jwk: %v", err)
	}

	resource := issuerCredentialFake{
		iss:    f.iss,
		auth:   issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}},
		claims: &sdjwtvc.Claims{VCT: walletIssuerRoundTripVCT},
	}
	result, err := f.w.RequestCredential(context.Background(), resource, f.credentialEndpoint, wallet.CredentialRequest{
		CredentialConfigurationID: "IdentityCredential",
		Keys:                      []crypto.Signer{testP256Key(t)},
		CredentialIssuer:          f.issuerURL.String(),
		Nonce:                     f.cNonce,
		RequestEncryption: &wallet.RequestEncryption{
			RecipientJWK: recipientJWK,
			Enc:          jwe.A128GCM,
		},
		ResponseEncryption: &wallet.ResponseEncryption{Enc: jwe.A128GCM},
	})
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	f.verifyIssuedSDJWT(t, result)
}
