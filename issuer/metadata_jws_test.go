package issuer_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func testSignerAndCert(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	ca, caKey := testcert.CA(t, "metadata test CA")
	cert, key := testcert.Leaf(t, "issuer.example.com", ca, caKey)
	return key, cert
}

func TestMetadataHandler_WalletDiscovery(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	const prefix = "/.well-known/openid-credential-issuer"
	routes := []struct{ issuerPath, pattern string }{
		{"", prefix},
		{"/", prefix + "/{$}"},
		{"/tenant", prefix + "/tenant"},
		{"/tenant/", prefix + "/tenant/{$}"},
	}
	for _, route := range routes {
		cfg := validConfig(t)
		cfg.Issuer = mustIssuerURL(t, srv.URL+route.issuerPath)
		handler, err := issuer.NewMetadataHandler(newTestIssuer(t, cfg, validDependencies(t)), nil)
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle("GET "+route.pattern, handler)
	}

	fetch := fapihttp.RecommendedConfig()
	fetch.AllowLoopbackHosts = true
	fetch.MaxRedirects = 0
	w, err := wallet.New(wallet.Config{
		Assurance: wallet.AssuranceDevelopment, ProofSigningAlg: jose.ES256, Fetch: fetch,
	}, wallet.Dependencies{HTTP: srv.Client(), Clock: wallet.ClockFunc(time.Now), Random: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		id := srv.URL + route.issuerPath
		metadata, err := w.FetchCredentialIssuerMetadata(t.Context(), id)
		if err != nil {
			t.Errorf("discover %q: %v", id, err)
			continue
		}
		if got := metadata.CredentialIssuer.String(); got != id {
			t.Errorf("credential_issuer = %q, want %q", got, id)
		}
	}
}

// TestSignMetadataJWS_ProducesValidJWS proves the signed JWS carries
// §12.2.3's own REQUIRED "sub"/"iat" claims (plus every metadata
// member as a top-level claim), the mandatory "typ" header, and a
// single "x5c" entry verifying against cert.
func TestSignMetadataJWS_ProducesValidJWS(t *testing.T) {
	key, cert := testSignerAndCert(t)
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	meta := iss.Metadata()

	signed, err := issuer.SignMetadataJWS(meta, key, jose.ES256, cert)
	if err != nil {
		t.Fatalf("SignMetadataJWS: %v", err)
	}

	header, payload, err := jose.Verify(jose.ES256, &key.PublicKey, signed)
	if err != nil {
		t.Fatalf("jose.Verify: %v", err)
	}
	if header["typ"] != issuer.MetadataJWSTyp {
		t.Errorf("typ = %v, want %q", header["typ"], issuer.MetadataJWSTyp)
	}
	x5c, ok := header["x5c"].([]any)
	if !ok || len(x5c) != 1 {
		t.Fatalf("x5c = %#v, want a single-entry array", header["x5c"])
	}
	if x5c[0] != base64.StdEncoding.EncodeToString(cert.Raw) {
		t.Errorf("x5c[0] does not match cert")
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if claims["sub"] != testIssuer {
		t.Errorf("sub = %v, want %q (the credential_issuer value)", claims["sub"], testIssuer)
	}
	iat, _ := claims["iat"].(float64)
	if iat == 0 {
		t.Error("iat claim missing")
	}
	// A captured copy mustn't verify forever (§12.2.3's exp).
	if exp, _ := claims["exp"].(float64); exp-iat != issuer.DefaultMetadataLifetime.Seconds() {
		t.Errorf("exp = %v, want iat + DefaultMetadataLifetime (%v)", claims["exp"], iat+issuer.DefaultMetadataLifetime.Seconds())
	}
	if claims["credential_endpoint"] != testCredentialEndpoint {
		t.Errorf("credential_endpoint = %v, want passthrough of the metadata field", claims["credential_endpoint"])
	}
}

// TestMetadataHandler_NegotiatesContentType: NewMetadataHandler serves
// plain JSON unless the Wallet's Accept prefers application/jwt (by q),
// and a signed JWS when it does, with Vary: Accept either way.
func TestMetadataHandler_NegotiatesContentType(t *testing.T) {
	key, cert := testSignerAndCert(t)
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	handler, err := issuer.NewMetadataHandler(iss, &issuer.MetadataSigner{Signer: key, Alg: jose.ES256, Certificate: cert})
	if err != nil {
		t.Fatalf("NewMetadataHandler: %v", err)
	}
	for accept, want := range map[string]string{
		"":                 "application/json",
		"application/json": "application/json",
		"application/jwt":  "application/jwt",
		"application/jwt, application/json;q=0.5": "application/jwt",
		"application/json, application/jwt;q=0.5": "application/json",
		"application/jwt;q=0":                     "application/json",
	} {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if ct := rec.Header().Get("Content-Type"); ct != want {
			t.Errorf("Accept %q: Content-Type = %q, want %q", accept, ct, want)
		}
		if rec.Header().Get("Vary") != "Accept" {
			t.Errorf("Accept %q: no Vary: Accept", accept)
		}
		if want == "application/jwt" {
			if _, _, err := jose.Verify(jose.ES256, &key.PublicKey, rec.Body.String()); err != nil {
				t.Errorf("Accept %q: response body is not a valid JWS: %v", accept, err)
			}
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/.well-known/openid-credential-issuer", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", rec.Code)
	}
}

// The signed copy is reused until Refresh has passed on the Issuer's
// clock, then signed again with a new iat.
func TestMetadataHandler_CachesSignedCopy(t *testing.T) {
	key, cert := testSignerAndCert(t)
	clock := &mutableClock{now: time.Now()}
	deps := validDependencies(t)
	deps.Clock = clock
	iss := newTestIssuer(t, validConfig(t), deps)
	handler, err := issuer.NewMetadataHandler(iss, &issuer.MetadataSigner{Signer: key, Alg: jose.ES256, Certificate: cert, Refresh: time.Minute})
	if err != nil {
		t.Fatalf("NewMetadataHandler: %v", err)
	}
	get := func() string {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil)
		req.Header.Set("Accept", "application/jwt")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	first := get()
	if get() != first {
		t.Error("signed again within Refresh")
	}
	clock.now = clock.now.Add(2 * time.Minute)
	refreshed := get()
	if refreshed == first {
		t.Fatal("not signed again after Refresh")
	}
	_, payload, err := jose.Verify(jose.ES256, &key.PublicKey, refreshed)
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Iat != clock.now.Unix() {
		t.Errorf("iat = %d, want the Issuer's clock %d", claims.Iat, clock.now.Unix())
	}
	if want := clock.now.Add(issuer.DefaultMetadataLifetime).Unix(); claims.Exp != want {
		t.Errorf("exp = %d, want iat + DefaultMetadataLifetime %d", claims.Exp, want)
	}
}

// MetadataSigner.Lifetime sets exp; left zero, it's at least twice
// Refresh, so a copy is never served expired.
func TestMetadataHandler_Lifetime(t *testing.T) {
	key, cert := testSignerAndCert(t)
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	for name, tc := range map[string]struct {
		refresh, lifetime, want time.Duration
	}{
		"set":                   {refresh: time.Minute, lifetime: 10 * time.Minute, want: 10 * time.Minute},
		"default":               {want: issuer.DefaultMetadataLifetime},
		"default, long Refresh": {refresh: 48 * time.Hour, want: 96 * time.Hour},
	} {
		handler, err := issuer.NewMetadataHandler(iss, &issuer.MetadataSigner{Signer: key, Alg: jose.ES256, Certificate: cert, Refresh: tc.refresh, Lifetime: tc.lifetime})
		if err != nil {
			t.Fatalf("%s: NewMetadataHandler: %v", name, err)
		}
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil)
		req.Header.Set("Accept", "application/jwt")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		_, payload, err := jose.Verify(jose.ES256, &key.PublicKey, rec.Body.String())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var claims struct {
			Iat int64 `json:"iat"`
			Exp int64 `json:"exp"`
		}
		if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp-claims.Iat != int64(tc.want.Seconds()) {
			t.Errorf("%s: exp - iat = %d, want %d", name, claims.Exp-claims.Iat, int64(tc.want.Seconds()))
		}
	}
}

// NewMetadataHandler refuses a signer it couldn't sign verifiable
// metadata with, rather than serving unsigned metadata.
func TestNewMetadataHandler_RefusesMisconfiguredSigner(t *testing.T) {
	key, cert := testSignerAndCert(t)
	other, _ := testSignerAndCert(t)
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	for name, s := range map[string]*issuer.MetadataSigner{
		"another key's certificate": {Signer: other, Alg: jose.ES256, Certificate: cert},
		"an unsupported alg":        {Signer: key, Alg: "HS256", Certificate: cert},
		"no certificate":            {Signer: key, Alg: jose.ES256},
		"Lifetime not over Refresh": {Signer: key, Alg: jose.ES256, Certificate: cert, Refresh: time.Hour, Lifetime: time.Hour},
		"negative MaxStale":         {Signer: key, Alg: jose.ES256, Certificate: cert, MaxStale: -time.Second},
	} {
		if _, err := issuer.NewMetadataHandler(iss, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := issuer.NewMetadataHandler(iss, nil); err != nil {
		t.Errorf("no signer (JSON only): %v", err)
	}
}

// The deprecated MetadataHandler serves unsigned metadata when its
// signer is refused, but not under AssuranceProduction, where it
// answers with a server error instead.
func TestMetadataHandler_MisconfiguredSignerUnderProduction(t *testing.T) {
	other, _ := testSignerAndCert(t)
	_, cert := testSignerAndCert(t)
	for name, tc := range map[string]struct {
		assurance issuer.AssuranceLevel
		want      int
	}{
		"development": {issuer.AssuranceDevelopment, http.StatusOK},
		"production":  {issuer.AssuranceProduction, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, deps := productionIssuer(t)
			cfg.Assurance = tc.assurance
			iss, err := issuer.New(cfg, deps)
			if err != nil {
				t.Fatal(err)
			}
			h := issuer.MetadataHandler(iss, other, jose.ES256, cert) //nolint:staticcheck // the deprecated handler under test
			rec := httptest.NewRecorder()
			h(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil))
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

// A route pattern computed as ExampleNew computes it mounts for both
// identifier shapes: an origin-only identifier, whose route has no
// trailing slash and takes no {$} (ServeMux.Handle panics on one), and
// a path identifier ending in /, whose route needs {$} to match that
// path alone.
func TestMetadataHandler_RoutePatternForBothIdentifierShapes(t *testing.T) {
	for _, identifier := range []string{"https://issuer.example.com", "https://issuer.example.com/tenant/"} {
		cfg := validConfig(t)
		cfg.Issuer = mustIssuerURL(t, identifier)
		handler, err := issuer.NewMetadataHandler(newTestIssuer(t, cfg, validDependencies(t)), nil)
		if err != nil {
			t.Fatal(err)
		}
		route, err := oid4vci.CredentialIssuerMetadataURL(identifier)
		if err != nil {
			t.Fatal(err)
		}
		pattern := "GET " + route.EscapedPath()
		if strings.HasSuffix(pattern, "/") {
			pattern += "{$}"
		}
		mux := http.NewServeMux()
		mux.Handle(pattern, handler)

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route.EscapedPath(), nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: GET %s = %d, want 200", identifier, route.EscapedPath(), rec.Code)
		}
		var published struct {
			CredentialIssuer string `json:"credential_issuer"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &published); err != nil {
			t.Fatal(err)
		}
		if published.CredentialIssuer != identifier {
			t.Errorf("%s: credential_issuer = %q", identifier, published.CredentialIssuer)
		}
		other := strings.TrimSuffix(route.EscapedPath(), "/") + "/other"
		below := httptest.NewRecorder()
		mux.ServeHTTP(below, httptest.NewRequest(http.MethodGet, other, nil))
		if below.Code != http.StatusNotFound {
			t.Errorf("%s: GET %s = %d, want 404", identifier, other, below.Code)
		}
	}
}
