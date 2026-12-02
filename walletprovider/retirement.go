package walletprovider

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/idfoundry/oid4vcgo/internal/registrationid"
)

// ErrInstanceInUse means an attestation or key can still be in use, the
// instance is suspended, or a status transition is unfinished.
var ErrInstanceInUse = errors.New("walletprovider: instance cannot yet be retired")

// InstanceRetirer is the optional administrative extension to InstanceStore.
// Retire compares the stored revision and deletes the registration atomically
// with the registration-credential checks in Create. For a revoked instance
// it retains only keyed one-way identifiers of the key thumbprint and any
// evidence credential ID. Future Create calls with either return ErrExists.
// An ordinary retirement releases both. Retire returns ErrConflict for a
// changed revision and ErrNotFound for a missing instance.
type InstanceRetirer interface {
	Retire(ctx context.Context, id string, revision uint64) error
}

// ExpiredInstanceKeyPruner deletes only keys of id whose recorded retention
// deadline has passed. A zero deadline retains a legacy key until backfill.
type ExpiredInstanceKeyPruner interface {
	PruneExpiredInstanceKeys(ctx context.Context, id string, now time.Time) error
}

func (s *MemoryInstanceStore) Retire(ctx context.Context, id string, revision uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	in, ok := s.instances[id]
	if !ok {
		return ErrNotFound
	}
	if in.Revision != revision {
		return ErrConflict
	}
	if in.State == StateRevoked {
		if s.revoked == nil {
			s.revoked = make(map[[sha256.Size]byte]struct{})
			rand.Read(s.registrationSecret[:])
		}
		for _, digest := range registrationid.Digests(s.registrationSecret[:], in.KeyThumbprint, in.CredentialID) {
			s.revoked[digest] = struct{}{}
		}
	}
	delete(s.instances, id)
	return nil
}

func (s *MemoryInstanceKeyStore) PruneExpiredInstanceKeys(ctx context.Context, id string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, k := range s.keys {
		if k.InstanceID == id && !k.RetainUntil.IsZero() && k.RetainUntil.Before(now) {
			delete(s.keys, key)
		}
	}
	return nil
}

func (d Dependencies) checkRetirementStores() error {
	if _, ok := d.Instances.(InstanceRetirer); !ok {
		return errors.New("walletprovider: retirement requires an InstanceRetirer")
	}
	if _, ok := d.InstanceKeys.(ExpiredInstanceKeyPruner); !ok {
		return errors.New("walletprovider: retirement requires an ExpiredInstanceKeyPruner")
	}
	return nil
}

// RetireInstance removes an unused registration after its attestations and
// retained keys expire. A suspended instance must be resumed or revoked
// first. An idle revoked instance keeps only its credential refusal markers.
// ErrInstanceInUse indicates that a later attempt may succeed. ErrConflict
// means another replica updated the instance during this attempt.
func (p *Provider) RetireInstance(ctx context.Context, id string) error {
	if err := p.deps.checkRetirementStores(); err != nil {
		return err
	}
	in, err := p.getInstance(ctx, id)
	if err != nil {
		return err
	}
	return p.retireInstance(ctx, in, p.now())
}

func (p *Provider) retireInstance(ctx context.Context, in Instance, now time.Time) error {
	if in.State != StateRevoked {
		if ruleErr := p.enforceRevocationRules(ctx, in, ""); ruleErr != nil {
			if !errors.Is(ruleErr, ErrPolicy) {
				return ruleErr
			}
			// A matching rule permanently revokes the registration. Retire
			// that revision so its credentials keep their refusal markers.
			fresh, err := p.getInstance(ctx, in.ID)
			if err != nil {
				return err
			}
			if fresh.State != StateRevoked {
				return ruleErr
			}
			in = fresh
		}
	}
	if (in.State != StateActive && in.State != StateRevoked) || in.KeyStatusesFor != in.State ||
		mayHaveLiveAttestations(in, now) || (!in.KeyRetentionBound.IsZero() && !in.KeyRetentionBound.Before(now)) {
		return ErrInstanceInUse
	}
	pruner := p.deps.InstanceKeys.(ExpiredInstanceKeyPruner)
	if err := pruner.PruneExpiredInstanceKeys(ctx, in.ID, now); err != nil {
		return fmt.Errorf("walletprovider: pruning expired instance keys: %w", err)
	}
	keys, err := p.deps.InstanceKeys.List(ctx, in.ID, "", 1)
	if err != nil {
		return fmt.Errorf("walletprovider: checking retained keys: %w", err)
	}
	if len(keys) != 0 {
		return ErrInstanceInUse
	}
	return p.deps.Instances.(InstanceRetirer).Retire(ctx, in.ID, in.Revision)
}

// RetirementPage records progress of an inactive-registration sweep.
type RetirementPage struct {
	After   string
	Retired int
	Done    bool
}

// RetireInactivePage retires eligible instances idle for Config.InstanceRetention.
// Zero retention disables the sweep. An empty after starts a pass. Save After
// on errors and restart at the beginning after Done. The default page size is
// 100 and the maximum is 1,000. A busy instance is revisited next pass.
func (p *Provider) RetireInactivePage(ctx context.Context, after string, limit int) (RetirementPage, error) {
	result := RetirementPage{After: after}
	if p.cfg.InstanceRetention == 0 {
		result.Done = true
		return result, nil
	}
	if limit == 0 {
		limit = listPageSize
	}
	if limit < 1 || limit > 1000 {
		return result, errors.New("walletprovider: RetireInactivePage needs a limit of 1–1000")
	}
	page, err := p.listTransitionInstances(ctx, after, limit)
	if err != nil {
		return result, fmt.Errorf("walletprovider: listing instances for retirement: %w", err)
	}
	now := p.now()
	for _, in := range page {
		if !in.LastSeenAt.IsZero() && !now.Before(in.LastSeenAt.Add(p.cfg.InstanceRetention)) {
			err := p.retireInstance(ctx, in, now)
			switch {
			case err == nil:
				result.Retired++
			case errors.Is(err, ErrInstanceInUse), errors.Is(err, ErrConflict), errors.Is(err, ErrNotFound), errors.Is(err, ErrInstanceNotFound):
			default:
				return result, fmt.Errorf("walletprovider: retiring instance %q: %w", in.ID, err)
			}
		}
		result.After = in.ID
	}
	result.Done = len(page) < limit
	return result, nil
}
