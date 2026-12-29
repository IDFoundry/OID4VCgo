package haip_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/server"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

const walletProvider = "https://wallet-provider.example.com"

// attesterUnder issues a Wallet Attestation signing certificate naming
// provider, under ca.
func attesterUnder(t *testing.T, provider string, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	u, err := url.Parse(provider)
	if err != nil {
		t.Fatal(err)
	}
	return testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: provider}, URIs: []*url.URL{u}}, ca, caKey)
}

// attestedRequest is a Wallet Attestation for the "wallet" client,
// signed by attester with status ("nil" for none), and its PoP for the
// Authorization Server issuerURL.
func attestedRequest(t *testing.T, attester *x509.Certificate, attesterKey *ecdsa.PrivateKey, issuerURL string, status map[string]any) server.AttestedClientAuthenticationRequest {
	t.Helper()
	instanceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	att, err := attestation.IssueWalletAttestation(attesterKey, oid4vci.ES256, attestation.Header{X5C: []string{base64.StdEncoding.EncodeToString(attester.Raw)}}, attestation.WalletAttestationClaims{
		Issuer: walletProvider, Subject: "wallet", InstanceKey: &instanceKey.PublicKey,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), Extra: attestation.WalletAttestationExtraClaims{Status: status, WalletName: "Example Wallet"},
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"iss": "wallet", "aud": issuerURL, "jti": rand.Text(), "iat": now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	pop, err := jose.Sign(jose.ES256, instanceKey, map[string]any{"typ": "oauth-client-attestation-pop+jwt"}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return server.AttestedClientAuthenticationRequest{ClientAttestations: []string{att}, ClientAttestationPoPs: []string{pop}}
}

// The authorization server calls this hook after authenticating the exact
// attestation and proof. Read Appendix E claims from the verified value.
type namedWalletStatus struct {
	haip.WalletAttestationStatusList
	walletName string
}

func (s *namedWalletStatus) CheckClientAttestationStatus(ctx context.Context, a server.VerifiedClientAttestation) error {
	if raw := a.Claims["wallet_name"]; raw != nil {
		if err := json.Unmarshal(raw, &s.walletName); err != nil {
			return err
		}
	}
	return s.WalletAttestationStatusList.CheckClientAttestationStatus(ctx, a)
}

// TestWalletAttestationStatusList_AuthorizationServer runs a real
// fapigo/server authenticating a Wallet Attestation with
// WalletAttestationStatusList as its ClientAttestationStatus: VALID
// authenticates; revoked, suspended or no status where one is required
// is invalid_client; a list another Wallet Provider under the same
// trust list signed, or one that can't be fetched, is server_error.
func TestWalletAttestationStatusList_AuthorizationServer(t *testing.T) {
	root, rootKey := testcert.CA(t, "shared trust list root")
	roots := x509.NewCertPool()
	roots.AddCert(root)
	attester, attesterKey := attesterUnder(t, walletProvider, root, rootKey)
	other, otherKey := attesterUnder(t, "https://other-wallet-provider.example.com", root, rootKey)
	for name, tc := range map[string]struct {
		publish  func(srv *teststatuslist.JWTServer)
		noStatus bool
		fapihttp bool
		idx      int
		want     server.ErrorCode
	}{
		"valid": {publish: func(srv *teststatuslist.JWTServer) {
			srv.Publish(t, attesterKey, []*x509.Certificate{attester}, 0, 1, 2)
		}},
		"valid, fetched with a fapihttp client": {
			publish: func(srv *teststatuslist.JWTServer) { srv.Publish(t, attesterKey, []*x509.Certificate{attester}, 0) }, fapihttp: true,
		},
		"revoked": {publish: func(srv *teststatuslist.JWTServer) {
			srv.Publish(t, attesterKey, []*x509.Certificate{attester}, 0, 1, 2)
		}, idx: 1, want: server.ErrorInvalidClient},
		"suspended": {publish: func(srv *teststatuslist.JWTServer) {
			srv.Publish(t, attesterKey, []*x509.Certificate{attester}, 0, 1, 2)
		}, idx: 2, want: server.ErrorInvalidClient},
		"no status": {publish: func(*teststatuslist.JWTServer) {}, noStatus: true, want: server.ErrorInvalidClient},
		"list signed by another Wallet Provider": {
			publish: func(srv *teststatuslist.JWTServer) { srv.Publish(t, otherKey, []*x509.Certificate{other}, 0) }, want: server.ErrorServerError,
		},
		"list unavailable": {publish: func(*teststatuslist.JWTServer) {}, want: server.ErrorServerError},
	} {
		t.Run(name, func(t *testing.T) {
			list := teststatuslist.ServeJWT(t)
			tc.publish(list)
			if tc.fapihttp {
				tlsRoots := x509.NewCertPool()
				tlsRoots.AddCert(list.Certificate)
				transport := fapihttp.RecommendedTransportConfig()
				transport.RootCAs = tlsRoots
				client, err := fapihttp.NewHTTPClient(transport)
				if err != nil {
					t.Fatal(err)
				}
				list.Fetcher.HTTP = client
			}
			cfg := completeAuthorizationServerConfig(t)
			deps := haipServerDependencies(t)
			deps.AttesterTrust = server.X5CAttesterChain{
				TrustAnchors:  server.StaticAttesterTrustAnchors{Roots: roots},
				IssuerBinding: server.AttesterIssuerInCertificate,
				Revocation:    server.NoClientCertificateRevocationCheck{},
			}
			status := haip.WalletAttestationStatusList{
				Checker:       statuslist.Checker{Fetcher: list.Fetcher, Roots: roots, Cache: statuslist.NewCache(statuslist.CacheOptions{})},
				RequireStatus: true,
			}
			if err := status.CheckConfiguration(cfg.Assurance); err != nil {
				t.Fatalf("CheckConfiguration: %v", err)
			}
			observer := &namedWalletStatus{WalletAttestationStatusList: status}
			deps.ClientAttestationStatus = observer
			srv, err := server.New(cfg, deps)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			claim := list.Claim(tc.idx)
			if tc.noStatus {
				claim = nil
			}
			_, err = srv.AuthenticateAttestedClient(context.Background(), attestedRequest(t, attester, attesterKey, cfg.Issuer.String(), claim))
			if observer.walletName != "Example Wallet" {
				t.Errorf("verified wallet_name = %q", observer.walletName)
			}
			var serr *server.Error
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("AuthenticateAttestedClient: %v", err)
			case tc.want != "" && (!errors.As(err, &serr) || serr.Code() != tc.want):
				t.Errorf("AuthenticateAttestedClient = %v, want %s", err, tc.want)
			case tc.want == server.ErrorInvalidClient && !errors.Is(err, issuer.ErrKeyAttestationRevoked):
				t.Errorf("AuthenticateAttestedClient = %v, want it to wrap the checker's refusal", err)
			}
		})
	}
}

// TestWalletAttestationStatusList_Claims: a status claim that can't be
// read refuses the attestation, as revoked.
func TestWalletAttestationStatusList_Claims(t *testing.T) {
	s := haip.WalletAttestationStatusList{Checker: statuslist.Checker{Roots: x509.NewCertPool()}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`null`, `"revoked"`, `[1]`, `{"identifier_list":{}}`,
		`{"status_list":{"idx":-1,"uri":"https://wallet-provider.example.com/1"}}`,
		`{"status_list":{"idx":0,"idx":1,"uri":"https://wallet-provider.example.com/1"}}`,
	} {
		err := s.CheckClientAttestationStatus(context.Background(), server.VerifiedClientAttestation{
			Claims: map[string]json.RawMessage{"status": json.RawMessage(raw)}, SignerKey: &key.PublicKey,
		})
		if !errors.Is(err, server.ErrClientAttestationRevoked) {
			t.Errorf("status %s: err = %v, want server.ErrClientAttestationRevoked", raw, err)
		}
	}
	const ref = `{"status_list":{"idx":0,"uri":"https://wallet-provider.example.com/1"}}`
	for _, raw := range []string{
		`null`, `"revoked"`, `[]`, `{}`, ref, `{"status":null}`, `{"status":"revoked"}`, `{"status":{"identifier_list":{}}}`,
		`{"status":` + ref + `,"exp":"soon"}`, `{"status":` + ref + `,"status":` + ref + `}`,
	} {
		err := s.CheckClientAttestationStatus(context.Background(), server.VerifiedClientAttestation{
			Claims: map[string]json.RawMessage{"client_status": json.RawMessage(raw)}, SignerKey: &key.PublicKey,
		})
		if !errors.Is(err, server.ErrClientAttestationRevoked) {
			t.Errorf("client_status %s: err = %v, want server.ErrClientAttestationRevoked", raw, err)
		}
	}
	if err := s.CheckClientAttestationStatus(context.Background(), server.VerifiedClientAttestation{SignerKey: &key.PublicKey}); err != nil {
		t.Errorf("no status, not required: %v", err)
	}
}

func TestWalletAttestationStatusList_CheckConfiguration(t *testing.T) {
	adequate := statuslist.Checker{
		Roots: x509.NewCertPool(), Options: statuslist.VerifyOptions{Revocation: certrevocation.NoCheck{}, Age: oid4vci.MaxAge(time.Hour)},
		Cache: statuslist.NewCache(statuslist.CacheOptions{}),
	}
	if err := (haip.WalletAttestationStatusList{Checker: adequate}).CheckConfiguration(server.AssuranceProduction); err != nil {
		t.Errorf("CheckConfiguration: %v", err)
	}
	unhardened := adequate
	unhardened.Fetcher.AllowLoopback = true
	s := haip.WalletAttestationStatusList{Checker: unhardened}
	if err := s.CheckConfiguration(server.AssuranceProduction); err == nil || !strings.Contains(err.Error(), "HardenedForProduction") {
		t.Errorf("CheckConfiguration(production) with a loopback Fetcher = %v, want a HardenedForProduction error", err)
	}
	if err := s.CheckConfiguration(server.AssuranceDevelopment); err != nil {
		t.Errorf("CheckConfiguration(development) with a loopback Fetcher: %v", err)
	}
}

// The three status policies read the list's age limit from their
// Checker's Options.Age alike: unset passes in development and is
// refused in production, naming the field; AnyAge and a bound pass
// both; a negative bound is refused at every level.
func TestAttestationStatusAgePolicy(t *testing.T) {
	for _, tc := range []struct {
		name              string
		age               oid4vci.AgeLimit
		valid, production bool
	}{
		{"unset", oid4vci.AgeLimit{}, true, false}, {"any age", oid4vci.AnyAge(), true, true},
		{"bounded", oid4vci.MaxAge(time.Minute), true, true}, {"negative", oid4vci.MaxAge(-time.Second), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := statuslist.Checker{Roots: x509.NewCertPool(), Cache: statuslist.NewCache(statuslist.CacheOptions{}),
				Options: statuslist.VerifyOptions{Age: tc.age, Revocation: certrevocation.NoCheck{}}}
			k := issuer.StatusListAttestationStatus{Checker: c}
			w := haip.WalletAttestationStatusList{Checker: c}
			for _, err := range []error{k.CheckConfiguration(issuer.AssuranceDevelopment), w.CheckConfiguration(server.AssuranceDevelopment)} {
				if (err == nil) != tc.valid {
					t.Errorf("development CheckConfiguration = %v, want accepted %t", err, tc.valid)
				}
			}
			v := &verifier.StatusPolicy{Checker: c}
			for _, err := range []error{k.CheckConfiguration(issuer.AssuranceProduction), w.CheckConfiguration(server.AssuranceProduction), verifier.CheckStatusDecision(verifier.AssuranceProduction, v, false)} {
				if (err == nil) != tc.production || (err != nil && !strings.Contains(err.Error(), "Checker.Options.Age")) {
					t.Errorf("production CheckConfiguration = %v, want accepted %t, naming Checker.Options.Age otherwise", err, tc.production)
				}
			}
		})
	}
}

func TestAttestationStatusChecksSignedAge(t *testing.T) {
	ca, caKey := testcert.CA(t, "provider")
	leaf, key := attesterUnder(t, walletProvider, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	list := teststatuslist.ServeJWT(t)
	list.Publish(t, key, []*x509.Certificate{leaf}, 0)
	claim := list.Claim(0)
	raw, err := json.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	for _, cache := range []*statuslist.Cache{nil, statuslist.NewCache(statuslist.CacheOptions{})} {
		now := time.Now()
		c := statuslist.Checker{Fetcher: list.Fetcher, Roots: roots, Cache: cache, Options: statuslist.VerifyOptions{Clock: oid4vci.ClockFunc(func() time.Time { return now }), Age: oid4vci.MaxAge(time.Minute)}}
		k := issuer.StatusListAttestationStatus{Checker: c, RequireStatus: true}
		w := haip.WalletAttestationStatusList{Checker: c, RequireStatus: true}
		ka := issuer.VerifiedKeyAttestation{SignerKey: leaf.PublicKey, Claims: attestation.VerifiedClaims{Status: claim}}
		wa := server.VerifiedClientAttestation{SignerKey: leaf.PublicKey, Claims: map[string]json.RawMessage{"status": raw}}
		if err := k.CheckAttestationStatus(t.Context(), ka); err != nil {
			t.Fatal(err)
		}
		if err := w.CheckClientAttestationStatus(t.Context(), wa); err != nil {
			t.Fatal(err)
		}
		now = now.Add(2 * time.Minute)
		for _, err := range []error{k.CheckAttestationStatus(t.Context(), ka), w.CheckClientAttestationStatus(t.Context(), wa)} {
			if err == nil || errors.Is(err, issuer.ErrKeyAttestationRevoked) || errors.Is(err, server.ErrClientAttestationRevoked) {
				t.Fatalf("over-age list: got %v, want indeterminate status", err)
			}
		}
	}
}

func TestStatusFetchPolicyAcrossRoles(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		c := statuslist.Checker{Roots: x509.NewCertPool(), Cache: statuslist.NewCache(statuslist.CacheOptions{}),
			Options: statuslist.VerifyOptions{Age: oid4vci.MaxAge(time.Hour), Revocation: certrevocation.NoCheck{}}}
		c.Fetcher.AllowPrivate = unsafe
		for name, err := range map[string]error{
			"issuer":               (issuer.StatusListAttestationStatus{Checker: c}).CheckConfiguration(issuer.AssuranceProduction),
			"authorization server": (haip.WalletAttestationStatusList{Checker: c}).CheckConfiguration(server.AssuranceProduction),
			"verifier":             verifier.CheckStatusDecision(verifier.AssuranceProduction, &verifier.StatusPolicy{Checker: c}, false),
		} {
			if unsafe && (err == nil || !strings.Contains(err.Error(), "HardenedForProduction")) || !unsafe && err != nil {
				t.Errorf("%s allowPrivate=%t: %v", name, unsafe, err)
			}
		}
	}
}
