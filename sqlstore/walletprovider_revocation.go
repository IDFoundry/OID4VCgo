package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/idfoundry/oid4vcgo/walletprovider"
)

var (
	_ walletprovider.StatusListPeriodStore   = (*StatusIndexStore)(nil)
	_ walletprovider.InstanceRevocationRules = (*InstanceStore)(nil)
)

// Durable reports that the SQL indices and status changes survive restart.
func (*StatusIndexStore) Durable() bool { return true }

// BindStatusListPeriod persists the period when a provider first opens this
// list base. Replicas and restarts must use the same period to serve and sweep
// the lists in the same time windows.
func (s *StatusIndexStore) BindStatusListPeriod(ctx context.Context, baseURI string, period time.Duration) error {
	if !storableKeys(baseURI) || baseURI == "" || period <= 0 || period%time.Second != 0 {
		return errors.New("sqlstore: invalid status-list base URI or period")
	}
	seconds := int64(period / time.Second)
	return s.d.write(ctx, func(q querier) error {
		if _, err := q.ExecContext(ctx, s.d.sql.wpPeriodInsert, baseURI, seconds); err != nil {
			return fmt.Errorf("sqlstore: bind status-list period: %w", err)
		}
		var bound int64
		if err := q.QueryRowContext(ctx, s.d.sql.wpPeriodGet, baseURI).Scan(&bound); err != nil {
			return fmt.Errorf("sqlstore: read status-list period: %w", err)
		}
		if seconds != bound {
			return fmt.Errorf("sqlstore: status-list base %q uses a period of %d seconds, configured %d", baseURI, bound, seconds)
		}
		return nil
	})
}

// SetRevocationRule installs or removes a rule for a provider. Repeating the
// operation is safe. Removing a rule permits future registrations and preserves
// every revocation already applied.
func (s *InstanceStore) SetRevocationRule(ctx context.Context, provider string, rule walletprovider.RevocationRule, active bool) error {
	if provider == "" || rule.EvidenceKind == "" || !storableKeys(provider, rule.EvidenceKind, rule.AppID) {
		return errors.New("sqlstore: revocation rule needs a provider and an evidence kind with storable identifiers")
	}
	version := ""
	if rule.AppVersion != nil {
		version = strconv.FormatUint(*rule.AppVersion, 10)
	}
	d := s.t.d
	stmt := d.sql.wpRuleDelete
	if active {
		stmt = d.sql.wpRuleInsert
	}
	return d.writeOne(ctx, func(q querier) error {
		_, err := q.ExecContext(ctx, stmt, provider, rule.EvidenceKind, rule.AppID, version)
		return err
	})
}

// RefusesInstance checks the verified evidence against the provider's active
// rules, including rules covering every app or every version of an app.
func (s *InstanceStore) RefusesInstance(ctx context.Context, provider string, in walletprovider.Instance) (bool, error) {
	e := in.Evidence
	if !storableKeys(provider, e.Kind, e.AppID) {
		return false, errUnstorableKey
	}
	d := s.t.d
	var refused bool
	err := d.db.QueryRowContext(ctx, d.sql.wpRuleMatch, provider, e.Kind, e.AppID, strconv.FormatUint(e.AppVersion, 10)).Scan(&refused)
	return refused, err
}
