package walletprovider

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// StatusListPeriodStore records the first period for a list base and rejects
// a conflicting value. Concurrent callers must agree on one persisted value.
type StatusListPeriodStore interface {
	BindStatusListPeriod(ctx context.Context, baseURI string, period time.Duration) error
}

// InstanceRevocationRules checks shared incident rules against verified
// registration evidence. A read error refuses the operation. A match refuses
// registration and permanently revokes an existing instance on its next use.
type InstanceRevocationRules interface {
	RefusesInstance(ctx context.Context, provider string, in Instance) (bool, error)
}

// RevocationRule selects an evidence kind and, optionally, an app and an exact
// app version. A nil version selects all versions, including version zero.
type RevocationRule struct {
	EvidenceKind string
	AppID        string
	AppVersion   *uint64
}

// Matches reports whether the instance's verified evidence satisfies the rule.
// Pass this method as the matcher for RevokeWherePage after installing a rule.
func (r RevocationRule) Matches(in Instance) bool {
	e := in.Evidence
	return r.EvidenceKind != "" && e.Kind == r.EvidenceKind && (r.AppID == "" || e.AppID == r.AppID) &&
		(r.AppVersion == nil || e.AppVersion == *r.AppVersion)
}

func (p *Provider) configureRevocation(ctx context.Context) error {
	d := &p.deps
	if d.RevocationRules != nil && isNil(d.RevocationRules) || d.StatusListPeriods != nil && isNil(d.StatusListPeriods) {
		return errors.New("RevocationRules and StatusListPeriods must hold usable stores when configured")
	}
	if d.RevocationRules == nil {
		d.RevocationRules, _ = d.Instances.(InstanceRevocationRules)
	}
	if d.StatusListPeriods == nil {
		d.StatusListPeriods, _ = d.StatusIndices.(StatusListPeriodStore)
	}
	if p.cfg.Assurance == AssuranceProduction {
		if s, ok := d.StatusIndices.(interface{ Durable() bool }); !ok || !s.Durable() {
			return errors.New("StatusIndices must declare Durable() true under AssuranceProduction")
		}
		if d.StatusListPeriods == nil {
			return errors.New("StatusListPeriods must bind the shared status-list period under AssuranceProduction")
		}
	}
	if d.StatusListPeriods != nil {
		return d.StatusListPeriods.BindStatusListPeriod(ctx, p.cfg.StatusListBaseURI, p.cfg.StatusListPeriod)
	}
	return nil
}

func (p *Provider) enforceRevocationRules(ctx context.Context, in Instance) error {
	if p.deps.RevocationRules == nil {
		return nil
	}
	refused, err := p.deps.RevocationRules.RefusesInstance(ctx, p.cfg.Identifier, in)
	if err != nil {
		return fmt.Errorf("walletprovider: reading instance revocation rules: %w", err)
	}
	if !refused {
		return nil
	}
	if in.ID != "" {
		if err := p.Revoke(ctx, in.ID, "matched an active revocation rule"); err != nil {
			return fmt.Errorf("walletprovider: applying instance revocation rule: %w", err)
		}
	}
	return fmt.Errorf("%w: matched an active revocation rule", ErrPolicy)
}
