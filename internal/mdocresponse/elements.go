package mdocresponse

import (
	"iter"

	"go.idfoundry.dev/oid4vcgo/internal/mdlage"
)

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
