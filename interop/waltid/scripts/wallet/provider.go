package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/interop/internal/interopwp"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// providerConfig is interop/eudi/scripts/setup-issuer's driver.json, as
// far as the wallet's Wallet Provider uses it: OID4VCgo's issuer
// trusts its attester key and x5c for Wallet Attestations, and its key
// attestation key for Key Attestations.
type providerConfig struct {
	ClientID          string            `json:"client_id"`
	AttesterIssuer    string            `json:"attester_issuer"`
	AttesterKey       map[string]string `json:"attester_key"`
	AttesterX5C       []string          `json:"attester_x5c"`
	KeyAttestationKey map[string]string `json:"key_attestation_key"`
}

// provider is the wallet's Wallet Provider for OID4VCgo's issuer, a
// stand-in signing with setup-issuer's keys, as scripts/serve's
// attester does for Wallet2.
type provider struct {
	cfg              providerConfig
	attester, keyAtt *ecdsa.PrivateKey
}

// loadProvider reads setup-issuer's driver.json at path.
func loadProvider(path string) (*provider, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's own file
	if err != nil {
		return nil, err
	}
	var cfg providerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	attester, err := ecPrivateKey(cfg.AttesterKey)
	if err != nil {
		return nil, fmt.Errorf("attester_key: %w", err)
	}
	keyAtt, err := ecPrivateKey(cfg.KeyAttestationKey)
	if err != nil {
		return nil, fmt.Errorf("key_attestation_key: %w", err)
	}
	return &provider{cfg: cfg, attester: attester, keyAtt: keyAtt}, nil
}

// WalletAttestation implements walletflow.WalletProvider.
func (p *provider) WalletAttestation(_ context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	now := time.Now()
	return attestation.IssueWalletAttestation(p.attester, oid4vci.ES256, attestation.Header{X5C: p.cfg.AttesterX5C}, attestation.WalletAttestationClaims{
		Issuer: p.cfg.AttesterIssuer, Subject: clientID, InstanceKey: instanceKey,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix(),
	})
}

// KeyAttestation implements walletflow.WalletProvider.
func (p *provider) KeyAttestation(_ context.Context, _ crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	attested := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		raw, err := attestation.AttestedKey(k)
		if err != nil {
			return "", err
		}
		attested = append(attested, raw)
	}
	now := time.Now()
	exp := now.Add(5 * time.Minute).Unix()
	return attestation.Issue(p.keyAtt, oid4vci.ES256, attestation.Header{}, attestation.Claims{
		IssuedAt: now.Unix(), ExpiresAt: &exp, Nonce: nonce, AttestedKeys: attested,
	})
}

var _ walletflow.WalletProvider = (*provider)(nil)

// ecPrivateKey is a P-256 private JWK's key.
func ecPrivateKey(jwk map[string]string) (*ecdsa.PrivateKey, error) {
	d, err := base64.RawURLEncoding.DecodeString(jwk["d"])
	if err != nil {
		return nil, err
	}
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
}

// revoke has the issuer revoke every copy of each credential received,
// as an issuer revokes a credential after issuing it: it POSTs each
// copy's status list entry to url, OID4VCgo's issuer's POST /status
// (cmd/conformance-issuer's statusHandler), and records it in res.
func revoke(ctx context.Context, url string, got []walletflow.StoredCredential, res *result) error {
	for _, c := range got {
		for _, cp := range c.AllCopies() {
			ref := cp.StatusList
			if ref == nil {
				ref = c.StatusList
			}
			if ref == nil {
				return fmt.Errorf("credential %s carries no status list entry to revoke", c.ConfigurationID)
			}
			body, err := json.Marshal(map[string]any{"uri": ref.URI, "idx": ref.Idx, "status": "INVALID"})
			if err != nil {
				return err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req) // #nosec G107 -- the operator's own loopback URL
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("revoke %s index %d: %s", ref.URI, ref.Idx, resp.Status)
			}
			res.Revoked = append(res.Revoked, fmt.Sprintf("%s#%d", ref.URI, ref.Idx))
		}
	}
	return nil
}

// registerAtProvider registers the wallet as an instance of OID4VCgo's
// Wallet Provider at baseURL, whose TLS certificate is the PEM file
// tlsCert, which then issues its Wallet Attestations and Key
// Attestations (interop/internal/interopwp).
func registerAtProvider(ctx context.Context, baseURL, tlsCert string) (*interopwp.Provider, error) {
	raw, err := os.ReadFile(tlsCert) // #nosec G304 -- the operator's own file
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s holds no PEM certificate", tlsCert)
	}
	hc := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
	}
	return interopwp.Register(ctx, baseURL, hc)
}

// revokingProvider is a Wallet Provider that revokes the wallet's
// instance as soon as it has attested it, as a provider does that
// finds the device compromised: the Wallet Attestation it handed out
// is valid but for its status list entry, which then reads INVALID.
// Its POST to revokeURL is the provider's admin /revoke
// (interop/walletprovider). A later Wallet Attestation is the first
// again, as the provider no longer attests a revoked instance.
type revokingProvider struct {
	walletflow.WalletProvider
	revokeURL string

	attested string
}

// WalletAttestation implements walletflow.WalletProvider.
func (p *revokingProvider) WalletAttestation(ctx context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	if p.attested != "" {
		return p.attested, nil
	}
	jwt, err := p.WalletProvider.WalletAttestation(ctx, clientID, instanceKey)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.revokeURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req) // #nosec G107 -- the operator's own loopback URL
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("revoke the instance: %s", resp.Status)
	}
	p.attested = jwt
	return jwt, nil
}

// AttestsKeyBatches implements walletflow.BatchKeyAttester: the stand-in
// attests whatever keys it's asked for together, so the wallet requests
// the issuer's batch of copies.
func (p *provider) AttestsKeyBatches() bool { return true }

// AttestsKeyBatches implements walletflow.BatchKeyAttester: what the
// wrapped provider says (interopwp's attests batches).
func (p *revokingProvider) AttestsKeyBatches() bool {
	b, ok := p.WalletProvider.(walletflow.BatchKeyAttester)
	return ok && b.AttestsKeyBatches()
}
