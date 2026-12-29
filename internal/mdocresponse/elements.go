package mdocresponse

import (
	"iter"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/mdocage"
)

// SignedAges returns the age attestations among a holder's issuer-signed items
// of a document of type docType, by namespace and identifier.
func SignedAges(docType string, s mdoc.IssuerSigned) map[string]map[string]any {
	namespace := mdocage.Namespace(docType)
	values := map[string]any{}
	for _, item := range s.NameSpaces[namespace] {
		if mdocage.IsQuestion(docType, namespace, item.ElementIdentifier) {
			values[item.ElementIdentifier] = item.ElementValue
		}
	}
	return map[string]map[string]any{namespace: values}
}

// UnrequestedElements yields the namespace/element paths in a disclosure that
// the ItemsRequest did not select. A requested key can have either retention
// flag. Pass the resolved issuer-signed age answers, or none for exact matches.
func UnrequestedElements(disclosed map[string]map[string]any, requested map[string]map[string]bool, age mdocage.Answers) iter.Seq[string] {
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
