// Package flowclient connects a Go walletflow.Wallet to a Wallet Provider
// over HTTPS. The application supplies its installation's persistent
// registration, protected key storage and platform evidence.
package flowclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"

	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// Registration identifies one installation and its protected registration key.
// The signer can be a handle to a key that never leaves platform storage.
type Registration struct {
	InstanceID string
	Key        crypto.Signer
}

// RegistrationStore serializes operations across every user of the same
// installation's registration, including other Provider values. WithRegistration
// calls fn once under the lock and propagates its error. A canceled call waiting
// for the lock must return its context error.
type RegistrationStore interface {
	WithRegistration(ctx context.Context, fn func(RegistrationSlot) error) error
}

// RegistrationSlot gives exclusive access inside WithRegistration.
// Successful Enroll and Forget operations must survive a later error from fn.
type RegistrationSlot interface {
	// Load returns nil, nil for a new installation.
	Load(ctx context.Context) (*Registration, error)
	// Enroll creates a fresh protected key for this registration challenge,
	// calls register once, then durably records the returned ID and signer.
	// An interrupted or failed enrollment must leave no reusable partial
	// registration. Reclaim abandoned keys before the next enrollment.
	Enroll(ctx context.Context, challenge string, register func(crypto.Signer) (string, error)) (*Registration, error)
	// Forget retires the active registration and its key. A failure must
	// allow cleanup to be retried after recovery.
	Forget(ctx context.Context) error
}

// EvidenceSource obtains platform evidence for the keys supplied by the wallet.
// It can use Client.Challenge directly. Platforms that bind a challenge when
// generating a key must retain that challenge and the evidence with the key.
type EvidenceSource interface {
	// Registration returns evidence for the freshly created registration key.
	Registration(ctx context.Context, challenge string, key crypto.PublicKey) (walletprovider.Evidence, error)
	// Keys returns a provider challenge and evidence over it for keys, for
	// its purpose. PurposeInstance is asked with one key, and takes one
	// piece of evidence. PurposeHolder is asked with one holder key — the
	// wallet then requests one copy of a credential — and takes one piece
	// of evidence: the provider attests several keys together only when
	// their evidence establishes that they share one storage component
	// (walletprovider.AttestedKey.StorageComponent), which its built-in
	// android-key and apple-app-attest verifiers never do. A source whose
	// provider's verifier does may also implement walletflow.BatchKeyAttester
	// and report true: PurposeHolder is then asked with all of an issuance's
	// holder keys (walletflow.Config.BatchSize copies), and takes one
	// assertion over them all or one piece of evidence per key.
	// Return walletprovider.ErrEvidenceRequired for an existing instance key
	// that can never supply evidence again. Preserve transient failures.
	Keys(ctx context.Context, purpose walletprovider.Purpose, keys []crypto.PublicKey) (string, []walletprovider.Evidence, error)
}

// Provider implements walletflow.WalletProvider with a walletprovider.Client.
type Provider struct {
	client   *walletprovider.Client
	store    RegistrationStore
	evidence EvidenceSource
}

var (
	_ walletflow.WalletProvider   = (*Provider)(nil)
	_ walletflow.BatchKeyAttester = (*Provider)(nil)
)

// AttestsKeyBatches implements walletflow.BatchKeyAttester: what the
// EvidenceSource reports if it's one too, else false, so the wallet has
// one holder key attested and requests one copy (see EvidenceSource.Keys).
func (p *Provider) AttestsKeyBatches() bool {
	b, ok := p.evidence.(walletflow.BatchKeyAttester)
	return ok && b.AttestsKeyBatches()
}

// New builds a provider. Scope the registration store and evidence source to
// this installation and provider endpoint.
func New(client *walletprovider.Client, store RegistrationStore, evidence EvidenceSource) (*Provider, error) {
	if client == nil || store == nil || evidence == nil {
		return nil, errors.New("flowclient: client, registration store and evidence source are required")
	}
	return &Provider{client: client, store: store, evidence: evidence}, nil
}

func (p *Provider) enroll(ctx context.Context, slot RegistrationSlot) (*Registration, error) {
	ch, err := p.client.Challenge(ctx, walletprovider.PurposeRegistration)
	if err != nil {
		return nil, err
	}
	return slot.Enroll(ctx, ch.Value, func(key crypto.Signer) (string, error) {
		if key == nil {
			return "", errors.New("flowclient: enrollment requires a registration signer")
		}
		ev, err := p.evidence.Registration(ctx, ch.Value, key.Public())
		if err != nil {
			return "", err
		}
		return p.client.Register(ctx, walletprovider.RegisterRequest{Challenge: ch.Value, RegistrationKey: key.Public(), Evidence: ev})
	})
}

func (r *Registration) validate() error {
	if r == nil || r.Key == nil || r.InstanceID == "" {
		return errors.New("flowclient: incomplete registration")
	}
	return nil
}

// retire handles authenticated provider refusals that invalidate this registration.
// Only registration expiry allows an immediate retry of a Wallet Attestation.
func retire(ctx context.Context, slot RegistrationSlot, err error) (retry bool, result error) {
	var refused *walletprovider.RefusedError
	if !errors.As(err, &refused) || refused.Status != walletprovider.CodeStatus(refused.Code) {
		return false, err
	}
	if refused.Path != walletprovider.WalletAttestationPath && refused.Path != walletprovider.KeyAttestationPath {
		return false, err
	}
	expired := refused.Code == walletprovider.CodeRegistrationExpired
	if !expired && refused.Code != "instance_revoked" {
		return false, err
	}
	if clearErr := slot.Forget(ctx); clearErr != nil {
		return false, errors.Join(err, fmt.Errorf("flowclient: forget registration: %w", clearErr))
	}
	return expired, err
}

// WalletAttestation enrolls on first use and renews an expired registration once.
// Revocation is reported to this caller. A subsequent wallet attestation can enroll.
func (p *Provider) WalletAttestation(ctx context.Context, clientID string, key crypto.PublicKey) (string, error) {
	var jwt string
	err := p.store.WithRegistration(ctx, func(slot RegistrationSlot) error {
		r, err := slot.Load(ctx)
		if err != nil {
			return err
		}
		for attempt := 0; ; attempt++ {
			if r == nil {
				r, err = p.enroll(ctx, slot)
				if err != nil {
					return err
				}
			}
			if err := r.validate(); err != nil {
				return err
			}
			var retry bool
			jwt, retry, err = p.wallet(ctx, slot, r, clientID, key)
			if !retry || attempt > 0 {
				return err
			}
			r = nil
		}
	})
	if err != nil {
		return "", err
	}
	return jwt, nil
}

func (p *Provider) wallet(ctx context.Context, slot RegistrationSlot, r *Registration, clientID string, key crypto.PublicKey) (string, bool, error) {
	req := walletprovider.WalletAttestationRequest{InstanceID: r.InstanceID, ClientID: clientID, InstanceKey: key}
	jwt, err := p.client.WalletAttestation(ctx, r.Key, req)
	if errors.Is(err, walletprovider.ErrEvidenceRequired) {
		ch, evidence, evErr := p.evidence.Keys(ctx, walletprovider.PurposeInstance, []crypto.PublicKey{key})
		if evErr != nil {
			return "", false, evErr
		}
		if len(evidence) != 1 || ch == "" {
			return "", false, errors.New("flowclient: instance evidence requires a challenge and one assertion")
		}
		req.Challenge, req.Evidence = ch, evidence[0]
		jwt, err = p.client.WalletAttestation(ctx, r.Key, req)
	}
	retry, err := retire(ctx, slot, err)
	return jwt, retry, err
}

// KeyAttestation attests holder keys for an already registered instance.
// Expiry and revocation retire the registration. Only a later WalletAttestation
// can enroll again because these keys belong to the previous issuance.
func (p *Provider) KeyAttestation(ctx context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("flowclient: holder keys are required")
	}
	public := make([]crypto.PublicKey, len(keys))
	for i, key := range keys {
		if key == nil {
			return "", errors.New("flowclient: nil holder key")
		}
		public[i] = key
	}
	var jwt string
	err := p.store.WithRegistration(ctx, func(slot RegistrationSlot) error {
		r, err := slot.Load(ctx)
		if err != nil {
			return err
		}
		if err := r.validate(); err != nil {
			return err
		}
		ch, evidence, err := p.evidence.Keys(ctx, walletprovider.PurposeHolder, public)
		if err != nil {
			return err
		}
		if ch == "" || len(evidence) == 0 {
			return errors.New("flowclient: holder evidence requires a challenge and an assertion")
		}
		result, err := p.client.KeyAttestation(ctx, r.Key, walletprovider.KeyAttestationRequest{
			InstanceID: r.InstanceID, InstanceKey: instanceKey, Challenge: ch, Keys: public, Evidence: evidence, Nonce: nonce,
		})
		if err != nil {
			_, err = retire(ctx, slot, err)
			return err
		}
		jwt = result.JWT
		return nil
	})
	if err != nil {
		return "", err
	}
	return jwt, nil
}
