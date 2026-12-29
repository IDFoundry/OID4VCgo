package haip_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"

	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// eudiWalletRequest is attestedRequest with more, the claims an EUDI
// Wallet's attestation has that package attestation doesn't issue.
func eudiWalletRequest(t *testing.T, attester *x509.Certificate, attesterKey *ecdsa.PrivateKey, issuerURL string, more map[string]any) server.AttestedClientAuthenticationRequest {
	t.Helper()
	instanceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	x, y := make([]byte, 32), make([]byte, 32)
	instanceKey.X.FillBytes(x)
	instanceKey.Y.FillBytes(y)
	claims := map[string]any{
		"iss": walletProvider, "sub": "wallet", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": map[string]any{
			"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y),
		}},
	}
	for name, value := range more {
		claims[name] = value
	}
	sign := func(key *ecdsa.PrivateKey, header, claims map[string]any) string {
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		token, err := jose.Sign(jose.ES256, key, header, payload)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	return server.AttestedClientAuthenticationRequest{
		ClientAttestations: []string{sign(attesterKey, map[string]any{
			"typ": "oauth-client-attestation+jwt", "x5c": []string{base64.StdEncoding.EncodeToString(attester.Raw)},
		}, claims)},
		ClientAttestationPoPs: []string{sign(instanceKey, map[string]any{"typ": "oauth-client-attestation-pop+jwt"}, map[string]any{
			"iss": "wallet", "aud": issuerURL, "jti": rand.Text(), "iat": now.Unix(),
		})},
	}
}

// An EUDI Wallet's attestation carries its status in client_status (TS3
// §2.3.1). A real fapigo/server with WalletAttestationStatusList checks
// it as it does status, and both when both are there: either being
// revoked is invalid_client, even while the other can't be determined.
func TestWalletAttestationStatusList_ClientStatus(t *testing.T) {
	root, rootKey := testcert.CA(t, "trust list root")
	roots := x509.NewCertPool()
	roots.AddCert(root)
	attester, attesterKey := attesterUnder(t, walletProvider, root, rootKey)
	other, otherKey := attesterUnder(t, "https://other-wallet-provider.example.com", root, rootKey)
	list, others, unpublished := teststatuslist.ServeJWT(t), teststatuslist.ServeJWT(t), teststatuslist.ServeJWT(t)
	list.Publish(t, attesterKey, []*x509.Certificate{attester}, 0, uint8(statuslist.StatusInvalid), uint8(statuslist.StatusSuspended))
	others.Publish(t, otherKey, []*x509.Certificate{other}, 0)
	valid, revoked, suspended, unavailable := list.Claim(0), list.Claim(1), list.Claim(2), unpublished.Claim(0)
	later, past := time.Now().Add(31*24*time.Hour).Unix(), time.Now().Add(-time.Minute).Unix()
	client := func(status map[string]any, exp int64) map[string]any {
		return map[string]any{"client_status": map[string]any{"status": status, "exp": exp}}
	}
	both := func(status, clientStatus map[string]any) map[string]any {
		claims := client(clientStatus, later)
		claims["status"] = status
		return claims
	}

	for name, tc := range map[string]struct {
		claims   map[string]any
		optional bool // RequireStatus unset
		want     server.ErrorCode
		reason   string
	}{
		"valid":                                  {claims: client(valid, later)},
		"valid, no exp":                          {claims: map[string]any{"client_status": map[string]any{"status": valid}}},
		"revoked":                                {claims: client(revoked, later), want: server.ErrorInvalidClient},
		"revoked, status not required":           {claims: client(revoked, later), optional: true, want: server.ErrorInvalidClient},
		"suspended":                              {claims: client(suspended, later), want: server.ErrorInvalidClient},
		"no longer kept up to date":              {claims: client(valid, past), want: server.ErrorInvalidClient},
		"malformed":                              {claims: map[string]any{"client_status": "valid"}, want: server.ErrorInvalidClient},
		"list signed by another Wallet Provider": {claims: client(others.Claim(0), later), want: server.ErrorServerError, reason: "it signs with another key"},
		"list unavailable":                       {claims: client(unavailable, later), want: server.ErrorServerError},
		"both valid":                             {claims: both(valid, valid)},
		"client revoked, status valid":           {claims: both(valid, revoked), want: server.ErrorInvalidClient},
		"status revoked, client valid":           {claims: both(revoked, valid), want: server.ErrorInvalidClient},
		"client revoked, status unavailable":     {claims: both(unavailable, revoked), want: server.ErrorInvalidClient},
		"client valid, status unavailable":       {claims: both(unavailable, valid), want: server.ErrorServerError},
		"neither, required":                      {want: server.ErrorInvalidClient},
		"neither, optional":                      {optional: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := completeAuthorizationServerConfig(t)
			deps := haipServerDependencies(t)
			deps.AttesterTrust = server.X5CAttesterChain{
				TrustAnchors:  server.StaticAttesterTrustAnchors{Roots: roots},
				IssuerBinding: server.AttesterIssuerInCertificate,
				Revocation:    server.NoClientCertificateRevocationCheck{},
			}
			deps.ClientAttestationStatus = haip.WalletAttestationStatusList{
				Checker:       statuslist.Checker{Fetcher: list.Fetcher, Roots: roots, Cache: statuslist.NewCache(statuslist.CacheOptions{})},
				RequireStatus: !tc.optional,
			}
			srv, err := server.New(cfg, deps)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			_, err = srv.AuthenticateAttestedClient(context.Background(), eudiWalletRequest(t, attester, attesterKey, cfg.Issuer.String(), tc.claims))
			var serr *server.Error
			if tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &serr) || serr.Code() != tc.want) {
				t.Errorf("AuthenticateAttestedClient = %v, want %q", err, tc.want)
			}
			if tc.reason != "" && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
				t.Errorf("AuthenticateAttestedClient = %v, want it to say %q", err, tc.reason)
			}
		})
	}
}
