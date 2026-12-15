// Package statuspolicy validates the checker settings shared by credential
// and attestation status policies.
package statuspolicy

import (
	"fmt"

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
// and production fetch, cache and certificate revocation settings. Callers
// add requirements particular to the objects they check.
func Validate(field string, c statuslist.Checker, anyAge, production bool) error {
	if c.Roots == nil {
		return fmt.Errorf("%s.Roots is required: the trust anchors for status list signers", field)
	}
	if err := Unbound(field, c.Options); err != nil {
		return err
	}
	if anyAge && c.Options.MaxAge != 0 {
		return fmt.Errorf("choose %s.Options.MaxAge or AnyListAge, not both", field)
	}
	if !production {
		return nil
	}
	switch {
	case !c.Fetcher.HardenedForProduction():
		return fmt.Errorf("under production assurance, %s.Fetcher must be HardenedForProduction with address restrictions and verified TLS", field)
	case c.Cache == nil:
		return fmt.Errorf("under production assurance, %s.Cache is required: share a statuslist.Cache across requests", field)
	case c.Options.MaxAge < 0:
		return fmt.Errorf("%s.Options.MaxAge is %s: it must be positive", field, c.Options.MaxAge)
	case c.Options.MaxAge == 0 && !anyAge:
		return fmt.Errorf("under production assurance, %s.Options.MaxAge is required unless AnyListAge is set", field)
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
