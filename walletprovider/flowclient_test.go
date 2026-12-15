package walletprovider_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"sync"
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/flowclient"
)

// A test installation reopens the same slot after a new Provider is created.
type flowRegistrationStore struct {
	lock                chan struct{}
	active              *flowclient.Registration
	enrolled, forgotten int
	saveErr             error
}

func (s *flowRegistrationStore) WithRegistration(ctx context.Context, fn func(flowclient.RegistrationSlot) error) error {
	select {
	case s.lock <- struct{}{}:
		defer func() { <-s.lock }()
		return fn(s)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *flowRegistrationStore) Load(context.Context) (*flowclient.Registration, error) {
	return s.active, nil
}

func (s *flowRegistrationStore) Enroll(_ context.Context, _ string, register func(crypto.Signer) (string, error)) (*flowclient.Registration, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id, err := register(key)
	if err != nil {
		return nil, err
	}
	if s.saveErr != nil {
		return nil, s.saveErr
	}
	s.enrolled++
	s.active = &flowclient.Registration{InstanceID: id, Key: key}
	return s.active, nil
}
func (s *flowRegistrationStore) Forget(context.Context) error {
	s.forgotten++
	s.active = nil
	return nil
}

type flowEvidence struct {
	t                *testing.T
	c                *walletprovider.Client
	instanceEvidence int
	err              error
}

func (e *flowEvidence) Registration(_ context.Context, ch string, key crypto.PublicKey) (walletprovider.Evidence, error) {
	return evidence(e.t, kindStrongBox, ch, key), nil
}
func (e *flowEvidence) Keys(ctx context.Context, purpose walletprovider.Purpose, keys []crypto.PublicKey) (string, []walletprovider.Evidence, error) {
	if e.err != nil {
		return "", nil, e.err
	}
	ch, err := e.c.Challenge(ctx, purpose)
	if err != nil {
		return "", nil, err
	}
	if purpose == walletprovider.PurposeInstance {
		e.instanceEvidence++
	}
	var result []walletprovider.Evidence
	for _, key := range keys {
		result = append(result, evidence(e.t, kindStrongBox, ch.Value, key))
	}
	return ch.Value, result, nil
}

func newFlowProvider(t *testing.T, c *walletprovider.Client, store *flowRegistrationStore, e *flowEvidence) *flowclient.Provider {
	t.Helper()
	p, err := flowclient.New(c, store, e)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFlowProviderRegistrationLifecycle(t *testing.T) {
	v := &recheckingVerifier{}
	h := newHarness(t, v.install)
	_, client := h.server("")
	store := &flowRegistrationStore{lock: make(chan struct{}, 1)}
	source := &flowEvidence{t: t, c: client}
	p := newFlowProvider(t, client, store, source)
	ctx := t.Context()
	key := newKey(t).Public()
	holder := []*ecdsa.PublicKey{&newKey(t).PublicKey}
	if _, err := p.KeyAttestation(ctx, key, holder, "nonce"); err == nil || store.enrolled != 0 {
		t.Fatal("key attestation enrolled the installation")
	}
	again := newFlowProvider(t, client, store, source)
	var group sync.WaitGroup
	for _, provider := range []*flowclient.Provider{p, again, p, again} {
		group.Go(func() {
			if jwt, err := provider.WalletAttestation(ctx, clientID, key); err != nil || jwt == "" {
				t.Errorf("wallet attestation: %v", err)
			}
		})
	}
	group.Wait()
	if store.enrolled != 1 || source.instanceEvidence != 1 {
		t.Fatalf("enrollments %d, instance proofs %d", store.enrolled, source.instanceEvidence)
	}
	original := store.active.InstanceID
	if jwt, err := again.KeyAttestation(ctx, key, holder, "nonce"); err != nil || jwt == "" {
		t.Fatalf("holder attestation: %v", err)
	}
	if err := h.p.Suspend(ctx, original, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.WalletAttestation(ctx, clientID, key); err == nil || store.active == nil {
		t.Fatal("suspension must retain registration and refuse attestation")
	}
	if err := h.p.Resume(ctx, original); err != nil {
		t.Fatal(err)
	}
	v.refuse(walletprovider.ErrUnavailable)
	if _, err := p.WalletAttestation(ctx, clientID, key); err == nil || store.active == nil {
		t.Fatal("temporary failure must retain registration")
	}
	v.refuse(nil)
	source.err = &walletprovider.RefusedError{Code: walletprovider.CodeRegistrationExpired, Status: http.StatusForbidden}
	if _, err := p.WalletAttestation(ctx, clientID, newKey(t).Public()); err == nil || store.forgotten != 0 {
		t.Fatal("local evidence failure retired registration")
	}
	source.err = nil
	if err := h.p.Revoke(ctx, original, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := again.WalletAttestation(ctx, clientID, key); err == nil || store.active != nil || store.enrolled != 1 {
		t.Fatal("revocation should retire registration and return the refusal")
	}
	if jwt, err := p.WalletAttestation(ctx, clientID, newKey(t).Public()); err != nil || jwt == "" || store.enrolled != 2 {
		t.Fatalf("new enrollment after revocation: %v", err)
	}
}

func TestFlowProviderExpiredRegistration(t *testing.T) {
	for _, holderRequest := range []bool{false, true} {
		name := "wallet"
		if holderRequest {
			name = "holder"
		}
		t.Run(name, func(t *testing.T) {
			v := &recheckingVerifier{}
			h := newHarness(t, v.install)
			_, client := h.server("")
			store := &flowRegistrationStore{lock: make(chan struct{}, 1)}
			p := newFlowProvider(t, client, store, &flowEvidence{t: t, c: client})
			key := newKey(t).Public()
			if _, err := p.WalletAttestation(t.Context(), clientID, key); err != nil {
				t.Fatal(err)
			}
			v.refuse(errors.Join(walletprovider.ErrEvidenceExpired, walletprovider.ErrEvidenceRejected))
			var err error
			if holderRequest {
				_, err = p.KeyAttestation(t.Context(), key, []*ecdsa.PublicKey{&newKey(t).PublicKey}, "nonce")
			} else {
				_, err = p.WalletAttestation(t.Context(), clientID, newKey(t).Public())
			}
			want := 2
			if holderRequest {
				want = 1
			}
			if !errors.Is(err, walletprovider.ErrRegistrationExpired) || store.active != nil || store.enrolled != want || store.forgotten != want {
				t.Fatalf("expiry: err %v, enrolled %d, forgot %d", err, store.enrolled, store.forgotten)
			}
			v.refuse(nil)
			if _, err := p.WalletAttestation(t.Context(), clientID, newKey(t).Public()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFlowProviderInterruptedEnrollment(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.server("")
	store := &flowRegistrationStore{lock: make(chan struct{}, 1), saveErr: errors.New("cannot persist key handle")}
	p := newFlowProvider(t, client, store, &flowEvidence{t: t, c: client})
	key := newKey(t).Public()
	if jwt, err := p.WalletAttestation(t.Context(), clientID, key); !errors.Is(err, store.saveErr) || jwt != "" || store.active != nil {
		t.Fatalf("store failure: %v", err)
	}
	store.saveErr = nil
	if _, err := p.WalletAttestation(t.Context(), clientID, key); err != nil {
		t.Fatal(err)
	}
	store.lock <- struct{}{}
	defer func() { <-store.lock }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.WalletAttestation(ctx, clientID, key); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting wallet: %v", err)
	}
}
