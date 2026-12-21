package walletflow_test

import (
	"context"
	"crypto"
	"errors"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// outageProvider is a Wallet Provider whose Wallet Attestation fails,
// as on an HTTP 503 or a timeout, while down is set.
type outageProvider struct {
	walletflow.WalletProvider
	down atomic.Bool
}

func (p *outageProvider) WalletAttestation(ctx context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	if p.down.Load() {
		return "", errors.New("wallet provider: 503 service unavailable")
	}
	return p.WalletProvider.WalletAttestation(ctx, clientID, instanceKey)
}

// A resume that fails before the redirect is used — the Wallet Provider
// unreachable as the relaunched app asks it to attest the instance key
// again — keeps the authorization and its keys: the same redirect
// resumes it once the provider is back, and the issuance completes with
// the keys it began with. Nothing was sent to the Authorization Server,
// so nothing was consumed.
func TestResumeIssuance_TransientFailureKeepsTheAuthorization(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	auth := walletflow.NewMemoryAuthorizationStore()
	redirect := beginThenQuit(t, f, auth)
	if f.keys.Len() != 2 {
		t.Fatalf("keys held = %d before the relaunch, want the authorization's instance and DPoP keys", f.keys.Len())
	}

	provider := &outageProvider{WalletProvider: f.env.Provider}
	provider.down.Store(true)
	relaunched, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: provider, HTTP: f.env.HTTP, Authorizations: auth})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relaunched.ResumeIssuance(ctx, redirect); err == nil || errors.Is(err, walletflow.ErrNoAuthorization) {
		t.Fatalf("ResumeIssuance with the provider down = %v, want the provider's failure", err)
	}
	if pending, _ := auth.ListAuthorizations(ctx); len(pending) != 1 {
		t.Errorf("%d authorizations pending after the failed resume, want the one kept", len(pending))
	}
	if f.keys.Len() != 2 {
		t.Errorf("keys held = %d after the failed resume, want the authorization's two kept", f.keys.Len())
	}

	provider.down.Store(false)
	s, err := relaunched.ResumeIssuance(ctx, redirect)
	if err != nil {
		t.Fatalf("ResumeIssuance again = %v, want the authorization resumed", err)
	}
	result, err := s.RequestCredentials(ctx)
	if err != nil || len(result.Credentials) != 1 {
		t.Fatalf("RequestCredentials = %+v, %v", result, err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// The failed resume's holds didn't outlive it: Close deleted the
	// instance and DPoP keys, as after any completed issuance.
	if f.keys.Len() != 1 {
		t.Errorf("keys held = %d after Close, want the credential's holder key", f.keys.Len())
	}
}
