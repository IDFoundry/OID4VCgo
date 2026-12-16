package verifier

import (
	"fmt"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
)

// validateRevocation refuses a resolver's missing Revocation, or one
// that reports itself incomplete (certrevocation.CRLs.Validate).
// Leaving revocation unchecked is a decision, made with
// certrevocation.NoCheck{}, never a field forgotten.
func validateRevocation(resolver string, revocation certrevocation.Checker) error {
	if revocation == nil {
		return fmt.Errorf("verifier: %s: Revocation is required: pass certrevocation.CRLs{...}, your own certrevocation.Checker, or certrevocation.NoCheck{} to decline", resolver)
	}
	if v, ok := revocation.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return fmt.Errorf("verifier: %s: Revocation: %w", resolver, err)
		}
	}
	return nil
}

// checkIssuerKeysValid runs Validate on whichever of req's issuer-key
// resolvers has it (X5CIssuerKeyResolver, X5ChainIssuerKeyResolver),
// for an mdoc resolver also on the ones it wraps, through Unwrap — so a
// resolver configured without Revocation is refused before any
// credential reaches it, at every assurance level.
func checkIssuerKeysValid(req VerifyResponseRequest, assurance AssuranceLevel) error {
	if v, ok := req.IssuerKeys.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return fmt.Errorf("issuer_keys: %w", err)
		}
	}
	return CheckMdocIssuerKeys(assurance, req.MdocIssuerKeys)
}

// CheckMdocIssuerKeys validates the configured resolver and its wrapped resolvers.
// Production also requires hardened fetching, chain verification and dedicated trust roots.
// A nil resolver means this verification path does not accept mdocs.
func CheckMdocIssuerKeys(assurance AssuranceLevel, keys MdocIssuerKeyResolver) error {
	if assurance != AssuranceDevelopment && assurance != AssuranceProduction {
		return fmt.Errorf("verifier: unrecognized assurance level %d", assurance)
	}
	resolver := keys
	for i := 0; resolver != nil && i < 16; i++ {
		if v, ok := resolver.(interface{ Validate() error }); ok {
			if err := v.Validate(); err != nil {
				return fmt.Errorf("mdoc_issuer_keys: %w", err)
			}
		}
		wrapper, ok := resolver.(MdocIssuerKeyResolverWrapper)
		if !ok {
			break
		}
		resolver = wrapper.Unwrap()
	}
	if assurance == AssuranceProduction {
		return checkProductionMdocIssuerKeys(keys)
	}
	return nil
}
