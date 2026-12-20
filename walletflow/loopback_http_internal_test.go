package walletflow

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

// loopbackHTTPServices is a plain-http server on 127.0.0.1 playing a
// Credential Issuer, its Authorization Server and a Verifier at once:
// it serves the issuer's and the server's metadata and records every
// request it gets. Its token endpoint and request_uri refuse what they
// are sent: what's under test is whether the wallet's requests reach
// them at all, which only Development permits over http.
type loopbackHTTPServices struct {
	url string

	mu   sync.Mutex
	seen []string
}

func newLoopbackHTTPServices(t *testing.T) *loopbackHTTPServices {
	t.Helper()
	s := &loopbackHTTPServices{}
	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	s.url = "http://" + srv.Listener.Addr().String()
	mux.HandleFunc("GET /.well-known/openid-credential-issuer", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"credential_issuer":%[1]q,"credential_endpoint":%[2]q,"nonce_endpoint":%[3]q,
			"credential_configurations_supported":{"pid":{"format":"dc+sd-jwt","vct":"urn:example:pid",
			"cryptographic_binding_methods_supported":["jwk"],"credential_signing_alg_values_supported":["ES256"],
			"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}}}}`,
			s.url, s.url+"/credential", s.url+"/nonce")
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"token_endpoint":%q,"grant_types_supported":["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
			"pre-authorized_grant_anonymous_access_supported":true}`, s.url, s.url+"/token")
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
	})
	mux.HandleFunc("GET /request", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no request object here", http.StatusNotFound)
	})
	srv.Start()
	return s
}

// saw reports whether the server was asked for request ("GET /request",
// say).
func (s *loopbackHTTPServices) saw(request string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.seen, request)
}

func (s *loopbackHTTPServices) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

// offerLink is a Credential Offer by value from s's issuer with a
// pre-authorized code.
func (s *loopbackHTTPServices) offerLink() string {
	offer := fmt.Sprintf(`{"credential_issuer":%q,"credential_configuration_ids":["pid"],`+
		`"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":"code"}}}`, s.url)
	return "openid-credential-offer://?credential_offer=" + url.QueryEscape(offer)
}

// requestLink is an OpenID4VP request link whose request_uri is on s.
func (s *loopbackHTTPServices) requestLink() string {
	return "openid4vp://?client_id=" + url.QueryEscape("x509_san_dns:verifier.example") + "&request_uri=" + url.QueryEscape(s.url+"/request")
}

// TestDevelopment_ReachesLoopbackHTTPServices: in Development, as
// Config.Development says, a Credential Issuer, its Authorization Server
// and a Verifier may be on loopback addresses over plain http: the
// wallet fetches the issuer's metadata and the server's, sends its token
// request, and fetches a Verifier's request_uri from http://127.0.0.1.
func TestDevelopment_ReachesLoopbackHTTPServices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newLoopbackHTTPServices(t)
	w, err := New(Config{
		ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", Development: true,
		IssuerRoots: x509.NewCertPool(), CredentialIssuers: []string{s.url}, VerifierTrust: wallet.NoVerifierTrust{},
	}, memoryDeps())
	if err != nil {
		t.Fatal(err)
	}

	iss, err := w.StartIssuance(ctx, s.offerLink())
	if err != nil {
		t.Fatalf("StartIssuance from %s = %v, want the issuer's and its server's metadata fetched over loopback http", s.url, err)
	}
	t.Cleanup(func() { _ = iss.Close(ctx) })
	for _, want := range []string{"GET /.well-known/openid-credential-issuer", "GET /.well-known/oauth-authorization-server"} {
		if !s.saw(want) {
			t.Errorf("the wallet didn't send %s; it sent %v", want, s.requests())
		}
	}
	// The token request goes through fapigo/client, whose own
	// development assurance admits the loopback http token endpoint.
	err = iss.RedeemPreAuthorizedCode(ctx, "")
	if err == nil || errors.Is(err, fapihttp.ErrInsecureURL) {
		t.Fatalf("RedeemPreAuthorizedCode = %v, want the server's own refusal of the code", err)
	}
	if !s.saw("POST /token") {
		t.Errorf("the wallet didn't send POST /token; it sent %v", s.requests())
	}

	_, err = w.StartPresentation(ctx, s.requestLink())
	if err == nil || errors.Is(err, fapihttp.ErrInsecureURL) {
		t.Fatalf("StartPresentation = %v, want the Verifier's own refusal of the fetch", err)
	}
	if !s.saw("GET /request") {
		t.Errorf("the wallet didn't fetch GET /request; it sent %v", s.requests())
	}
}

// TestProduction_RefusesLoopbackHTTPServices: outside Development, a
// Credential Issuer on a loopback address over plain http is refused
// before anything is sent to it (fapihttp.ErrInsecureURL), as before.
func TestProduction_RefusesLoopbackHTTPServices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newLoopbackHTTPServices(t)
	w, err := New(declined(Config{
		ClientID: "wallet", RedirectURI: "com.example.wallet:/cb",
		IssuerRoots: x509.NewCertPool(), CredentialIssuers: []string{s.url},
	}), Dependencies{
		Keys: durableKeyStore{NewMemoryKeyStore()}, Credentials: NewMemoryCredentialStore(),
		Provider: attestingProvider{}, Authorizations: durableAuthorizations{NewMemoryAuthorizationStore()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.StartIssuance(ctx, s.offerLink()); !errors.Is(err, fapihttp.ErrInsecureURL) {
		t.Fatalf("StartIssuance from %s in production = %v, want %v", s.url, err, fapihttp.ErrInsecureURL)
	}
	if got := s.requests(); len(got) != 0 {
		t.Errorf("a production wallet sent %v to a loopback http server, want nothing", got)
	}
}
