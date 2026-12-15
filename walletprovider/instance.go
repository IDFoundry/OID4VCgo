package walletprovider

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/registrationid"
)

// State is a wallet instance's state.
type State string

const (
	// StateActive: the provider attests for the instance.
	StateActive State = "active"

	// StateSuspended: the provider attests nothing for the instance,
	// and the status of each of its instance keys is SUSPENDED, until
	// it's resumed.
	StateSuspended State = "suspended"

	// StateRevoked: the provider attests nothing for the instance, and
	// the status of each of its instance keys is INVALID, for good.
	StateRevoked State = "revoked"
)

// EvidenceSummary is what an instance's registration evidence proved.
type EvidenceSummary struct {
	// Kind is the evidence's Kind, which names its EvidenceVerifier.
	Kind string

	Platform Platform

	// SecurityLevel is where the registration key is held, and Binding
	// how the evidence vouched for it.
	SecurityLevel SecurityLevel
	Binding       KeyBinding

	AppID        string
	AppVersion   uint64
	BootState    BootState
	DeviceLocked bool
}

// Instance is a registered wallet instance (HAIP 1.0's Wallet
// Instance): one installation of the app on one device, identified by
// its registration key, which signs every request it makes after
// registering (SignRequest). The registration key is the provider's
// alone: no attestation names it, and the instance has no status of
// its own. A Wallet Attestation's cnf names one of the instance's
// instance keys (InstanceKey), a fresh one per issuance, each with its
// own status, so issuers can't link one issuance to another.
type Instance struct {
	// ID is the provider's random identifier for the instance.
	ID string

	// KeyThumbprint is the registration key's RFC 7638 JWK SHA-256
	// thumbprint, base64url, and Key the key as a public JWK.
	KeyThumbprint string
	Key           json.RawMessage

	// Evidence is what the registration evidence proved.
	Evidence EvidenceSummary

	// Credential is the registration verifier's state for the instance
	// (VerifiedEvidence.Credential): an App Attest key. Opaque here.
	Credential []byte

	// CredentialID identifies the credential (VerifiedEvidence.CredentialID):
	// an App Attest key's key ID, base64, as DCAppAttestService gives
	// it. Empty when the registration verifier reported none, as an
	// Android one doesn't. No two instances have the same non-empty one.
	CredentialID string

	// EvidenceFacts are the registration verifier's facts about the
	// evidence (VerifiedEvidence.Facts), in its own format: decode
	// androidkey's with androidkey.InstanceFacts, to find the instances
	// a revoked certificate or a vulnerable patch level taints
	// (Provider.RevokeWhere), and those whose chain expires soon
	// (androidkey.Facts.Expiry). Empty when the verifier reported none,
	// or for an instance registered before the provider kept them
	// (v0.75.3 and before).
	EvidenceFacts []byte

	// Counter is the instance's signature counter (App Attest): the last
	// one a verifier accepted.
	Counter uint64

	State State
	// Reason is why the instance was last suspended or revoked.
	Reason string

	// KeyStatusesFor is the State the status of every one of the
	// instance's instance keys was last set for, all of them: a
	// transition stores it only once each of its status writes
	// succeeded. While it differs from State, a suspension, resumption
	// or revocation is pending: its state is stored, but some of the
	// statuses may not be set yet. Provider.RevokeWhere then selects a
	// revoked instance again, and a request from a suspended or revoked
	// one sets them before it's refused. Provider.FinishTransitions
	// finishes a pending suspension or revocation too, and also reads
	// back the statuses of a suspended or revoked instance whose
	// KeyStatusesFor says they're set, while an attestation issued to
	// it may still be live, as RevokeWhere does for a revoked one: a
	// transition whose process died may have overwritten some after it
	// was stored. Register stores StateActive; it's empty for an
	// instance stored before the provider kept it (v0.83.0 and before),
	// which is pending until its next transition completes.
	KeyStatusesFor State

	CreatedAt  time.Time
	LastSeenAt time.Time

	// AttestationExpiryBound is the latest expiry an issued Wallet or Key
	// Attestation can have. Registration initializes it to CreatedAt. Zero
	// identifies older records that require the maximum possible lifetime.
	AttestationExpiryBound time.Time `json:",omitzero"`

	// KeyRetentionBound is the latest retention promised for an instance key.
	// It is reserved before creating or extending a key on another store.
	KeyRetentionBound time.Time `json:",omitzero"`

	// WalletAttestations and KeyAttestations count the attestations
	// issued for the instance.
	WalletAttestations uint64
	KeyAttestations    uint64

	// IndexPeriodStart is the start, in seconds since the Unix epoch, of
	// the status list period IndicesInPeriod counts in, and
	// IndicesInPeriod how many status list indices the instance's
	// instance keys took in it, which Config.MaxInstanceKeysPerPeriod
	// bounds. Both are zero for an instance whose keys have taken none
	// since the provider counted them (v0.75.3 and before).
	IndexPeriodStart int64
	IndicesInPeriod  int

	// Revision is the store's version of the record: Create stores 1,
	// and each Update one more. Update compares it to detect a
	// concurrent change.
	Revision uint64
}

// clone returns a copy of in sharing no memory with it.
func (in Instance) clone() Instance {
	in.Key = slices.Clone(in.Key)
	in.Credential = slices.Clone(in.Credential)
	in.EvidenceFacts = slices.Clone(in.EvidenceFacts)
	return in
}

// InstanceStore keeps registered instances. A production store is
// durable and shared by every process serving the provider, as the
// go.idfoundry.dev/oid4vcgo/sqlstore module's
// DB.WalletProviderInstances is.
type InstanceStore interface {
	// Get returns the instance with id, or an error wrapping ErrNotFound.
	Get(ctx context.Context, id string) (Instance, error)

	// Create stores in with Revision 1 (whatever in.Revision is), or
	// returns an error wrapping ErrExists if an instance with its ID,
	// with its KeyThumbprint, or with its CredentialID when that isn't
	// empty, is stored: one registration key, and one App Attest key,
	// registers one instance. The check and the store are one atomic
	// step, as a UNIQUE constraint on each column makes them (with
	// CredentialID's column NULL when it's empty). A store implementing
	// InstanceRetirer also refuses registration credentials retained from
	// a retired, revoked instance.
	Create(ctx context.Context, in Instance) error

	// Update replaces the stored instance with in's ID by in, with
	// Revision in.Revision+1, if the stored one's Revision is
	// in.Revision — one atomic compare-and-swap, as an UPDATE ... WHERE
	// revision = ? is. It returns an error wrapping ErrConflict, and
	// changes nothing, if the stored Revision differs, and ErrNotFound
	// if no instance has the ID. The provider never changes an
	// instance's KeyThumbprint or CredentialID.
	Update(ctx context.Context, in Instance) error

	// List returns up to limit instances whose IDs sort after after
	// (every one when after is empty), in ascending ID order: a page of
	// a walk over every instance, for bulk actions. limit is positive.
	List(ctx context.Context, after string, limit int) ([]Instance, error)
}

// RegistrationKeyLookup reports whether any current instance owns a registration
// key. Implement it together with atomic cross-role checks in both stores'
// Create operations when several providers share the stores.
type RegistrationKeyLookup interface {
	HasRegistrationKey(ctx context.Context, thumbprint string) (bool, error)
}

// MemoryInstanceStore is an InstanceStore held in memory, safe for
// concurrent use; its zero value is ready to use. It isn't durable: a
// restart forgets every instance. For tests and demos.
type MemoryInstanceStore struct {
	roleMu             sync.Mutex // serializes provider writes across both memory stores
	mu                 sync.Mutex
	instances          map[string]Instance
	revoked            map[[sha256.Size]byte]struct{}
	registrationSecret [sha256.Size]byte
}

// Durable reports that a restart discards registered instances.
func (*MemoryInstanceStore) Durable() bool { return false }

var _ InstanceStore = (*MemoryInstanceStore)(nil)

// HasRegistrationKey implements RegistrationKeyLookup.
func (s *MemoryInstanceStore) HasRegistrationKey(ctx context.Context, thumbprint string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, in := range s.instances {
		if in.KeyThumbprint == thumbprint {
			return true, nil
		}
	}
	return false, nil
}

func (s *MemoryInstanceStore) withKeyRoles(fn func() error) error {
	s.roleMu.Lock()
	defer s.roleMu.Unlock()
	return fn()
}

// Get implements InstanceStore.
func (s *MemoryInstanceStore) Get(ctx context.Context, id string) (Instance, error) {
	if err := ctx.Err(); err != nil {
		return Instance{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.instances[id]
	if !ok {
		return Instance{}, ErrNotFound
	}
	return in.clone(), nil
}

// Create implements InstanceStore.
func (s *MemoryInstanceStore) Create(ctx context.Context, in Instance) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.instances[in.ID]; ok {
		return ErrExists
	}
	if len(s.revoked) != 0 {
		for _, digest := range registrationid.Digests(s.registrationSecret[:], in.KeyThumbprint, in.CredentialID) {
			if _, refused := s.revoked[digest]; refused {
				return ErrExists
			}
		}
	}
	for _, stored := range s.instances {
		if stored.KeyThumbprint == in.KeyThumbprint || in.CredentialID != "" && stored.CredentialID == in.CredentialID {
			return ErrExists
		}
	}
	if s.instances == nil {
		s.instances = make(map[string]Instance)
	}
	in = in.clone()
	in.Revision = 1
	s.instances[in.ID] = in
	return nil
}

// Update implements InstanceStore.
func (s *MemoryInstanceStore) Update(ctx context.Context, in Instance) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.instances[in.ID]
	switch {
	case !ok:
		return ErrNotFound
	case stored.KeyThumbprint != in.KeyThumbprint || stored.CredentialID != in.CredentialID:
		return errors.New("walletprovider: an update cannot change registration credentials")
	case stored.Revision != in.Revision:
		return ErrConflict
	}
	in = in.clone()
	in.Revision++
	s.instances[in.ID] = in
	return nil
}

// List implements InstanceStore.
func (s *MemoryInstanceStore) List(ctx context.Context, after string, limit int) ([]Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.instances))
	for id := range s.instances {
		if id > after {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:max(limit, 0)]
	}
	out := make([]Instance, len(ids))
	for i, id := range ids {
		out[i] = s.instances[id].clone()
	}
	return out, nil
}
