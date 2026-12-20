package issuerapp_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotest"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletprovider"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// revokingProvider is the demo Wallet Provider's client for a wallet
// whose instance the provider revokes during the issuance: right after
// the Wallet Attestation is issued (afterWalletAttestation), before the
// wallet takes it to PAR, or right after the first Key Attestation is
// (otherwise), before the wallet sends its first Credential Request.
// Each attestation was issued while the instance was active, so it
// verifies; only its status list entry says the instance is gone.
type revokingProvider struct {
	walletprovider.Client
	t                      *testing.T
	env                    *demotest.Env
	afterWalletAttestation bool
	revoked                atomic.Bool
}

func (p *revokingProvider) revoke(ctx context.Context, instanceKey crypto.PublicKey) {
	if p.revoked.Swap(true) {
		return
	}
	if err := p.env.ProviderService.RevokeInstance(ctx, instanceKey, "test"); err != nil {
		p.t.Errorf("RevokeInstance: %v", err)
	}
}

func (p *revokingProvider) WalletAttestation(ctx context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	jwt, err := p.Client.WalletAttestation(ctx, clientID, instanceKey)
	if err == nil && p.afterWalletAttestation {
		p.revoke(ctx, instanceKey)
	}
	return jwt, err
}

// ProvenKeyAttestation is what walletapp asks for (the Client offers
// it); KeyAttestation is overridden too, in case it ever asks for that.
func (p *revokingProvider) ProvenKeyAttestation(ctx context.Context, instance crypto.Signer, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	if err := p.noFurtherKeyAttestation(); err != nil {
		return "", err
	}
	jwt, err := p.Client.ProvenKeyAttestation(ctx, instance, keys, nonce)
	if err == nil {
		p.afterKeyAttestation(ctx, instance.Public())
	}
	return jwt, err
}

func (p *revokingProvider) KeyAttestation(ctx context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	if err := p.noFurtherKeyAttestation(); err != nil {
		return "", err
	}
	jwt, err := p.Client.KeyAttestation(ctx, instanceKey, keys, nonce)
	if err == nil {
		p.afterKeyAttestation(ctx, instanceKey)
	}
	return jwt, err
}

func (p *revokingProvider) afterKeyAttestation(ctx context.Context, instanceKey crypto.PublicKey) {
	if p.afterWalletAttestation {
		return
	}
	p.revoke(ctx, instanceKey)
	// The Authorization Server fetched the list for the Wallet
	// Attestation, and the Credential Issuer would reuse it within its
	// ttl: the test can't wait for that.
	p.env.Issuer.DropKeptAttestationStatusLists()
}

// noFurtherKeyAttestation answers the wallet's asks after the first,
// for the offer's other format, once the instance is revoked: the
// provider would refuse them (the instance is revoked), which the wallet
// would report in place of the issuer's answer to the first Credential
// Request. A final refusal of its own has the wallet report that one.
func (p *revokingProvider) noFurtherKeyAttestation() error {
	if p.afterWalletAttestation || !p.revoked.Load() {
		return nil
	}
	return &wallet.Error{Endpoint: wallet.EndpointCredential, HTTPStatus: http.StatusBadRequest, Code: "test_instance_revoked", Description: "the test revoked the instance; no further Key Attestation"}
}

// TestAttestationStatus_RevokedInstanceIsRefused: the issuer checks
// each attestation's status claim against the Wallet Provider's Token
// Status List, so a revoked instance's Wallet Attestation is refused
// at PAR (invalid_client) and its Key Attestation at the Credential
// Endpoint (invalid_proof), though each still verifies on its own.
func TestAttestationStatus_RevokedInstanceIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		afterWalletAttestation bool
		want                   string
	}{
		{"Wallet Attestation at PAR", true, "invalid_client"},
		{"Key Attestation at the Credential Endpoint", false, "invalid_proof"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			env := demotest.New(t, nil)
			offer, err := env.Issuer.CreateTransaction(ctx, demotest.SyntheticEvidence())
			if err != nil {
				t.Fatalf("CreateTransaction: %v", err)
			}
			cfg := env.WalletConfig()
			provider := &revokingProvider{
				Client: walletprovider.Client{URL: env.ProviderURL, HTTP: env.HTTP},
				t:      t, env: env, afterWalletAttestation: tc.afterWalletAttestation,
			}
			cfg.Provider = provider
			received, err := walletapp.Receive(ctx, cfg, offer.URI, walletapp.HeadlessApprover{HTTP: env.HTTP, Code: offer.ConfirmationCode})
			if !provider.revoked.Load() {
				t.Fatal("the instance was never revoked: the attestation wasn't asked for")
			}
			if err == nil {
				t.Fatalf("a revoked instance received %d credentials, want its attestation refused with %s", len(received), tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("a revoked instance: %v, want %s", err, tc.want)
			}
			t.Logf("refused: %v", err)
		})
	}
}
