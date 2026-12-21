// Package statuspolicy validates the checker settings shared by credential
// and attestation status policies.
package statuspolicy

import (
	"fmt"

	"go.idfoundry.dev/oid4vcgo/internal/statuscache"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// Unbound requires the caller to bind the signer for each object it checks.
func Unbound(field string, o statuslist.VerifyOptions) error {
	if o.Issuer != "" || o.IssuerKey != nil || o.UnboundSigner != nil {
		return fmt.Errorf("%s.Options's Issuer, IssuerKey and UnboundSigner must be unset: each check binds its own list signer", field)
	}
	return nil
}

// Validate checks the trust anchors, per-object binding, freshness decision
// (Options.Age, an oid4vci.AgeLimit: a negative bound is refused at
// every assurance level, an unset one under production), that a Cache
// given isn't the zero statuslist.Cache (refused at every level: it
// can't be used, and only statuslist.NewCache makes one that can), and
// production fetch, cache and certificate revocation settings. Callers
// add requirements particular to the objects they check.
func Validate(field string, c statuslist.Checker, production bool) error {
	if c.Roots == nil {
		return fmt.Errorf("%s.Roots is required: the trust anchors for status list signers", field)
	}
	if err := Unbound(field, c.Options); err != nil {
		return err
	}
	if c.Options.Age.Duration() < 0 {
		return fmt.Errorf("%s.Options.Age is %s: it must be positive", field, c.Options.Age)
	}
	if c.Cache != nil && statuscache.Unwrap(c.Cache) == nil {
		return fmt.Errorf("%s.Cache is a zero statuslist.Cache, which can't be used: construct it with statuslist.NewCache", field)
	}
	if !production {
		return nil
	}
	switch {
	case !c.Fetcher.HardenedForProduction():
		return fmt.Errorf("under production assurance, %s.Fetcher must be HardenedForProduction with address restrictions and verified TLS", field)
	case c.Cache == nil:
		return fmt.Errorf("under production assurance, %s.Cache is required: share a statuslist.Cache across requests", field)
	case c.Options.Age.IsZero():
		return fmt.Errorf("under production assurance, %s.Options.Age is required: oid4vci.MaxAge bounds how long ago a list may have been signed, or oid4vci.AnyAge() accepts a list of any age", field)
	case c.Options.Revocation == nil:
		return fmt.Errorf("under production assurance, %s.Options.Revocation is required: configure a checker or explicitly select certrevocation.NoCheck{}", field)
	}
	if v, ok := c.Options.Revocation.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return fmt.Errorf("%s.Options.Revocation: %w", field, err)
		}
	}
	return nil
}
