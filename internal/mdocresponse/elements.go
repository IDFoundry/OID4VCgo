package mdocresponse

import (
	"iter"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/mdlage"
)

// SignedAges returns the mDL age attestations among a holder's issuer-signed
// items, by identifier.
func SignedAges(s mdoc.IssuerSigned) map[string]any {
	items := s.NameSpaces[mdlage.Namespace]
	if len(items) == 0 {
		return nil
	}
	values := make(map[string]any)
	for _, item := range items {
		if mdlage.IsIdentifier(item.ElementIdentifier) {
			values[item.ElementIdentifier] = item.ElementValue
		}
	}
	return values
}

// UnrequestedElements yields the namespace/element paths in a disclosure that
// the ItemsRequest did not select. A requested key can have either retention
// flag. Pass the resolved issuer-signed age answers, or nil for exact matches.
func UnrequestedElements(disclosed map[string]map[string]any, requested map[string]map[string]bool, age mdlage.Answers) iter.Seq[string] {
	return func(yield func(string) bool) {
		for namespace, elements := range disclosed {
			for name := range elements {
				_, explicitlyRequested := requested[namespace][name]
				if age.Allows(namespace, name, explicitlyRequested) {
					continue
				}
				if !yield(namespace + "/" + name) {
					return
				}
			}
		}
	}
}
