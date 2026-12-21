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
		for _, store := range []struct {
			name  string
			value any
		}{{"Instances", d.Instances}, {"InstanceKeys", d.InstanceKeys}, {"StatusIndices", d.StatusIndices}} {
			if s, ok := store.value.(interface{ Durable() bool }); ok && !s.Durable() {
				return fmt.Errorf("%s must be durable under AssuranceProduction: go.idfoundry.dev/oid4vcgo/sqlstore provides such stores", store.name)
			}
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

// A post-commit check supplies the state to restore if the rule store is
// unavailable. A fresh registration's ID has not yet been returned. A resume
// may already have published valid statuses.
func (p *Provider) enforceRevocationRules(ctx context.Context, in Instance, onReadFailure State) error {
	if p.deps.RevocationRules == nil {
		return nil
	}
	if onReadFailure != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), transitionRetry)
		defer cancel()
	}
	refused, err := p.deps.RevocationRules.RefusesInstance(ctx, p.cfg.Identifier, in)
	if err != nil {
		readErr := fmt.Errorf("walletprovider: reading instance revocation rules: %w", err)
		if onReadFailure == "" {
			return readErr
		}
		repair, cancel := context.WithTimeout(context.WithoutCancel(ctx), transitionRetry)
		defer cancel()
		rollbackErr := p.transition(repair, in.ID, onReadFailure, "could not confirm revocation rules")
		if rollbackErr == nil || errors.Is(rollbackErr, ErrInstanceRevoked) {
			return readErr
		}
		return errors.Join(readErr, fmt.Errorf("walletprovider: restoring %s after a rule lookup failed: %w", onReadFailure, rollbackErr))
	}
	if !refused {
		return nil
	}
	if in.ID != "" {
		// Once observed, the permanent refusal outlives the client's request,
		// as an issuer's evidence revocation does in recheckRefused.
		if err := p.Revoke(context.WithoutCancel(ctx), in.ID, "matched an active revocation rule"); err != nil {
			return fmt.Errorf("walletprovider: applying instance revocation rule: %w", err)
		}
	}
	return fmt.Errorf("%w: matched an active revocation rule", ErrPolicy)
}
