package verifier

import (
	"maps"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
)

// forRetention removes protocol identifiers, and the validity dates that
// can single out an mdoc as one, from a copy. A policy hook can
// retain its own result without the subsequent minimization mutating it.
func (r VerifyResponseResult) forRetention(minimize bool) VerifyResponseResult {
	if !minimize {
		return r
	}
	r.Credentials = slices.Clone(r.Credentials)
	for i := range r.Credentials {
		vc := &r.Credentials[i]
		vc.MdocStatus = nil
		vc.ValidFrom, vc.ValidUntil = time.Time{}, time.Time{}
		if vc.Format == sdjwtvc.CredentialFormat {
			vc.Claims = maps.Clone(vc.Claims)
			delete(vc.Claims, "status")
			delete(vc.Claims, "cnf")
		}
	}
	return r
}
