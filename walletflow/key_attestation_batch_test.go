package walletflow_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/flowclient"
	"go.idfoundry.dev/oid4vcgo/walletprovider/walletprovidertest"
)

// singleKeyProvider is a Wallet Provider that attests one holder key per
// Key Attestation, as walletprovider with its built-in verifiers does:
// it refuses a request over several as that provider does, and counts
// the keys of each request. Embedding the interface hides
// walletflowtest.Provider's AttestsKeyBatches.
type singleKeyProvider struct {
	walletflow.WalletProvider
	mu    sync.Mutex
	calls []int
}

func (p *singleKeyProvider) KeyAttestation(ctx context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	p.mu.Lock()
	p.calls = append(p.calls, len(keys))
	p.mu.Unlock()
	if len(keys) > 1 {
		return "", &walletprovider.RefusedError{
			Path: walletprovider.KeyAttestationPath, Status: http.StatusBadRequest, Code: "invalid_request",
			Description: "Key attestation for several keys needs evidence that they share one storage component; attest the keys one at a time or set batch_size to 1.",
		}
	}
	return p.WalletProvider.KeyAttestation(ctx, instanceKey, keys, nonce)
}

// keyCounts is how many keys each Key Attestation request named.
func (p *singleKeyProvider) keyCounts() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// decliningBatches is a singleKeyProvider that is a BatchKeyAttester,
// reporting that it attests none.
type decliningBatches struct{ *singleKeyProvider }

func (decliningBatches) AttestsKeyBatches() bool { return false }

// From a Wallet Provider that isn't a BatchKeyAttester, or reports
// false, an issuance offered a batch requests one copy: it makes one
// holder key, has it attested alone — where a request over the batch
// would be refused — and sends one proof, a jwt proof carrying the
// attestation and naming its key as kid "0", or the attestation itself.
// The issuer's batch comes from a provider attesting batches alone
// (TestBatch_JWTProofsWithKeyAttestation).
func TestBatch_OneCopyFromSingleKeyProvider(t *testing.T) {
	for name, tc := range map[string]struct{ jwt, decline bool }{
		"jwt proof":                   {jwt: true},
		"jwt proof, batches declined": {jwt: true, decline: true},
		"attestation proof type":      {},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{BatchSize: 3, JWTKeyAttestation: tc.jwt})
			single := &singleKeyProvider{WalletProvider: f.env.Provider}
			var provider walletflow.WalletProvider = single
			if tc.decline {
				provider = decliningBatches{single}
			}
			signing := &countingKeyStore{MemoryKeyStore: f.keys}
			headers := &proofHeaders{base: f.env.HTTP.Transport}
			httpClient := *f.env.HTTP
			httpClient.Transport = headers
			w, err := walletflow.New(walletflow.Config{
				ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
			}, walletflow.Dependencies{Keys: signing, Credentials: f.store, Provider: provider, HTTP: &httpClient})
			if err != nil {
				t.Fatal(err)
			}
			c := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
			if len(c.Copies) != 1 || f.keys.Len() != 1 {
				t.Fatalf("copies = %d, keys = %d; want one of each", len(c.Copies), f.keys.Len())
			}
			if counts := single.keyCounts(); !slices.Equal(counts, []int{1}) {
				t.Errorf("keys per Key Attestation request = %v, want one request of one key", counts)
			}
			if !tc.jwt {
				return
			}
			got := headers.all()
			if len(got) != 1 {
				t.Fatalf("jwt proofs = %d, want one", len(got))
			}
			if h := got[0]; h["key_attestation"] == nil || h["kid"] != "0" || h["jwk"] != nil {
				t.Errorf("proof header = %v, want a key_attestation, kid 0 and no jwk", h)
			}
			if n := signing.holderSigns.Load(); n != 1 {
				t.Errorf("holder key signatures = %d, want one", n)
			}
		})
	}
}

// memoryRegistration is a flowclient.RegistrationStore of one
// installation, in memory.
type memoryRegistration struct {
	mu     sync.Mutex
	active *flowclient.Registration
}

func (s *memoryRegistration) WithRegistration(_ context.Context, fn func(flowclient.RegistrationSlot) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *memoryRegistration) Load(context.Context) (*flowclient.Registration, error) {
	return s.active, nil
}

func (s *memoryRegistration) Enroll(_ context.Context, _ string, register func(crypto.Signer) (string, error)) (*flowclient.Registration, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id, err := register(key)
	if err != nil {
		return nil, err
	}
	s.active = &flowclient.Registration{InstanceID: id, Key: key}
	return s.active, nil
}

func (s *memoryRegistration) Forget(context.Context) error {
	s.active = nil
	return nil
}

// fakeEvidenceSource is a flowclient.EvidenceSource giving
// walletprovidertest.FakeEvidence over a fresh challenge for the keys
// it's asked about, as a platform gives its evidence, and recording how
// many holder keys each request named. It's a walletflow.BatchKeyAttester
// reporting batches.
type fakeEvidenceSource struct {
	client  *walletprovider.Client
	batches bool
	mu      sync.Mutex
	holder  []int
}

func (e *fakeEvidenceSource) Registration(_ context.Context, challenge string, key crypto.PublicKey) (walletprovider.Evidence, error) {
	return walletprovidertest.FakeEvidence(walletprovidertest.FakeKind, challenge, key)
}

func (e *fakeEvidenceSource) Keys(ctx context.Context, purpose walletprovider.Purpose, keys []crypto.PublicKey) (string, []walletprovider.Evidence, error) {
	ch, err := e.client.Challenge(ctx, purpose)
	if err != nil {
		return "", nil, err
	}
	if purpose == walletprovider.PurposeHolder {
		e.mu.Lock()
		e.holder = append(e.holder, len(keys))
		e.mu.Unlock()
	}
	evidence := make([]walletprovider.Evidence, 0, len(keys))
	for _, k := range keys {
		ev, err := walletprovidertest.FakeEvidence(walletprovidertest.FakeKind, ch.Value, k)
		if err != nil {
			return "", nil, err
		}
		evidence = append(evidence, ev)
	}
	return ch.Value, evidence, nil
}

func (e *fakeEvidenceSource) AttestsKeyBatches() bool { return e.batches }

// holderKeys is how many holder keys each holder-purpose request named.
func (e *fakeEvidenceSource) holderKeys() []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.holder)
}

// newWalletProviderClient serves a walletprovider.Provider over TLS,
// signing with the Env's Wallet Provider key so the Env's Authorization
// Server and issuer trust its attestations, with verifier as its
// evidence verifier, and returns a Client for it.
func newWalletProviderClient(t *testing.T, f fixture, verifier walletprovider.EvidenceVerifier) *walletprovider.Client {
	t.Helper()
	signer, chain := f.env.Provider.SignerChain()
	p, err := walletprovider.New(walletprovider.Config{
		Assurance:  walletprovider.AssuranceDevelopment,
		Identifier: walletflowtest.ProviderIssuer, ClientIDs: []string{walletflowtest.ClientID},
		WalletName:        "walletflow test wallet",
		StatusListBaseURI: walletflowtest.ProviderIssuer + "/status",
		Policy: walletprovider.Policy{
			Platforms: map[walletprovider.Platform]walletprovider.PlatformPolicy{
				walletprovidertest.FakePlatform: {SecurityLevels: []walletprovider.SecurityLevel{walletprovider.SecurityLevelTEE}},
			},
			KeyStorage: []walletprovider.KeyStorageRule{{
				Platform: walletprovidertest.FakePlatform, SecurityLevel: walletprovider.SecurityLevelTEE,
				KeyStorage: []attestation.AttackPotentialResistance{attestation.ISO18045Moderate},
			}},
		},
	}, walletprovider.Dependencies{
		Signer: signer, Chain: chain,
		Instances: &walletprovider.MemoryInstanceStore{}, InstanceKeys: &walletprovider.MemoryInstanceKeyStore{},
		Challenges: &walletprovider.MemoryChallengeStore{}, StatusIndices: &statuslist.MemoryIndexStore{},
		Evidence: []walletprovider.EvidenceVerifier{verifier}, Random: rand.Reader,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(p.Handler())
	t.Cleanup(ts.Close)
	c, err := walletprovider.NewClient(ts.URL, walletprovider.ClientOptions{HTTP: ts.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A walletflow wallet against walletprovider over HTTP, through
// walletprovider/flowclient, whose evidence verifier reports no storage
// component, as the built-in Android Key Attestation and App Attest
// verifiers report keys: offered a batch of five, the wallet has one
// holder key attested and receives one copy, where its one request over
// all five keys — what an EvidenceSource reporting batches gets it to
// send — is refused, with a description naming the cause.
func TestBatch_KeyAttestationWithWalletProvider(t *testing.T) {
	for name, tc := range map[string]struct {
		batches bool
		refused string
	}{
		"one copy":      {},
		"batch refused": {batches: true, refused: "share one storage component"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{BatchSize: 5, JWTKeyAttestation: true})
			client := newWalletProviderClient(t, f, walletprovidertest.FakeVerifier{NoStorageComponent: true, SecurityLevel: walletprovider.SecurityLevelTEE})
			source := &fakeEvidenceSource{client: client, batches: tc.batches}
			provider, err := flowclient.New(client, &memoryRegistration{}, source)
			if err != nil {
				t.Fatal(err)
			}
			w, err := walletflow.New(walletflow.Config{
				ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
			}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: provider, HTTP: f.env.HTTP})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close(ctx) }()
			authorize(t, f, s)
			result, err := s.RequestCredentials(ctx)
			if tc.refused != "" {
				var refused *walletprovider.RefusedError
				if !errors.As(err, &refused) || refused.Status != http.StatusBadRequest || refused.Code != "invalid_request" || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("RequestCredentials = %v, want the provider's 400 invalid_request naming the storage component", err)
				}
				if counts := source.holderKeys(); !slices.Equal(counts, []int{5}) {
					t.Errorf("holder keys per request = %v, want one request over all 5", counts)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Credentials) != 1 || len(result.Credentials[0].Copies) != 1 {
				t.Fatalf("RequestCredentials = %+v, want one credential of one copy", result)
			}
			if counts := source.holderKeys(); !slices.Equal(counts, []int{1}) {
				t.Errorf("holder keys per request = %v, want one request of one key", counts)
			}
		})
	}
}
