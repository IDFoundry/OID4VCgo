//go:build mobiletest

package mobile

import (
	"slices"
	"sync"
	"testing"

	"go.idfoundry.dev/oid4vcgo/mobile/internal/devjwk"
)

// countingProvider is the TestEnv's Wallet Provider behind a WalletProvider
// Go can't ask whether it attests key batches, as the Swift and Kotlin
// providers are to it, recording how many keys each Key Attestation
// request named.
type countingProvider struct {
	WalletProvider
	mu    sync.Mutex
	calls []int
}

func (p *countingProvider) KeyAttestation(instanceKeyJWK, keysJWK []byte, nonce string) ([]byte, error) {
	keys, err := devjwk.ParseP256Set(keysJWK)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.calls = append(p.calls, len(keys))
	p.mu.Unlock()
	return p.WalletProvider.KeyAttestation(instanceKeyJWK, keysJWK, nonce)
}

// keyCounts is how many keys each Key Attestation request named.
func (p *countingProvider) keyCounts() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// singleKeyProvider is a countingProvider that says it attests one key
// at a time (walletflow.BatchKeyAttester), as the Swift and Kotlin
// providers do over Android Key Attestation and App Attest evidence —
// a TestEnv's run has every provider that doesn't say attest batches.
type singleKeyProvider struct{ *countingProvider }

func (singleKeyProvider) AttestsKeyBatches() bool { return false }

// From a provider attesting one key at a time, an issuance offered a
// batch requests one copy of each credential, attesting one key.
func TestSessions_OneCopyFromSingleKeyProvider(t *testing.T) {
	counting := &countingProvider{}
	copies := batchHarnessWith(t, func(env *TestEnv) WalletProvider {
		counting.WalletProvider = env.Provider()
		return singleKeyProvider{counting}
	})
	if !slices.Equal(copies, []int{1, 1}) {
		t.Errorf("copies = %v, want one of each credential", copies)
	}
	if counts := counting.keyCounts(); !slices.Equal(counts, []int{1, 1}) {
		t.Errorf("keys per Key Attestation request = %v, want one key in each of 2 requests", counts)
	}
}

// While a TestEnv runs, a provider Go can't ask — the Swift and Kotlin
// tests' wrappers of the TestEnv's own — is taken to attest batches, as
// that provider does: the wallet asks for the batch in one request and
// receives every copy, as from the TestEnv's provider itself
// (TestSessions_Batch).
func TestSessions_WrappedProviderAttestsBatchesInTestEnv(t *testing.T) {
	provider := &countingProvider{}
	copies := batchHarnessWith(t, func(env *TestEnv) WalletProvider {
		provider.WalletProvider = env.Provider()
		return provider
	})
	if !slices.Equal(copies, []int{3, 3}) {
		t.Errorf("copies = %v, want three of each credential", copies)
	}
	if counts := provider.keyCounts(); !slices.Equal(counts, []int{3, 3}) {
		t.Errorf("keys per Key Attestation request = %v, want 3 keys in each of 2 requests", counts)
	}
}

// batchHarnessWith is batchHarness with the provider made from the
// TestEnv once it's started.
func batchHarnessWith(t *testing.T, provider func(*TestEnv) WalletProvider) []int {
	t.Helper()
	env, err := StartBatchTestEnv(false, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.Close)
	h := harness{env: env, keys: newGoKeyStore(), creds: newGoCredentialStore()}
	if h.w, err = NewWallet(env.ConfigJSON(), h.keys, h.creds, provider(env)); err != nil {
		t.Fatal(err)
	}
	received := h.receive(t)
	type copies struct {
		Copies int `json:"copies"`
	}
	held := decode[struct{ Credentials []copies }](t, mustText(t)(h.w.Credentials())).Credentials
	if len(held) != len(received) || len(held) != 2 {
		t.Fatalf("credentials = %d, want the 2 received", len(held))
	}
	counts := make([]int, len(held))
	for i, c := range held {
		counts[i] = c.Copies
	}
	return counts
}
