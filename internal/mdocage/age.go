// Package mdocage selects the issuer-signed age attestation that answers a
// request for an age_over_NN: the nearest that settles it. ISO/IEC
// 18013-5:2021 §7.2.5 (second-edition CD §13.4.6) has the rule for an mDL,
// and ISO/IEC TS 23220-2:2024 §6.3.2.2 the same one for the generic mdoc
// namespace, whose age elements a Photo ID has. OpenID4VP applies whichever
// rule a document type has.
package mdocage

import (
	"errors"
	"maps"
	"strings"
)

// The document types with the rule, each with the namespace its age elements
// are in.
const (
	mdlDocType       = "org.iso.18013.5.1.mDL"
	mdlNamespace     = "org.iso.18013.5.1"
	photoIDDocType   = "org.iso.23220.photoid.1"
	photoIDNamespace = "org.iso.23220.1"
)

// Namespace is the namespace docType's age attestations are in, or the empty
// string for a document type without the rule.
func Namespace(docType string) string {
	switch docType {
	case mdlDocType:
		return mdlNamespace
	case photoIDDocType:
		return photoIDNamespace
	default:
		return ""
	}
}

// threshold recognizes only the two decimal digits of an ISO age identifier.
func threshold(name string) (int, bool) {
	digits, ok := strings.CutPrefix(name, "age_over_")
	if !ok || len(digits) != 2 || digits[0] < '0' || digits[0] > '9' || digits[1] < '0' || digits[1] > '9' {
		return 0, false
	}
	return int(digits[0]-'0')*10 + int(digits[1]-'0'), true
}

// IsQuestion reports whether element, in namespace, is an age threshold of
// docType's that another can answer.
func IsQuestion(docType, namespace, element string) bool {
	_, ok := threshold(element)
	return ok && namespace != "" && namespace == Namespace(docType)
}

// CheckRequest bounds the number of age questions in an mDL retrieval, which
// ISO/IEC 18013-5 does and ISO/IEC TS 23220-2 doesn't.
func CheckRequest(docType string, elements map[string]map[string]bool) error {
	if docType == mdlDocType {
		count := 0
		for id := range elements[mdlNamespace] {
			if _, ok := threshold(id); ok {
				count++
			}
		}
		if count > 2 {
			return errors.New("an mDL reader may request at most two age attestations")
		}
	}
	return nil
}

// Answers are the requested age identifiers of one document, each with the
// signed identifier that answers it, or the empty string when the available
// evidence cannot answer. The zero value has no question, so matches exactly.
type Answers struct {
	namespace string
	answers   map[string]string
}

// Resolve answers the age questions among requested, by namespace, from
// values, a document of type docType's data elements by namespace.
func Resolve(docType string, requested map[string]map[string]bool, values map[string]map[string]any) Answers {
	a := Answers{namespace: Namespace(docType)}
	if a.namespace == "" {
		return Answers{}
	}
	for id := range requested[a.namespace] {
		if age, ok := threshold(id); ok {
			if a.answers == nil {
				a.answers = map[string]string{}
			}
			a.answers[id] = nearest(age, values[a.namespace])
		}
	}
	return a
}

// Element returns the identifier in values, an mdoc's data elements in
// namespace, that a request for requested selects under OpenID4VP 1.0's data
// element selection rules (Appendix B.2): requested itself when values has it,
// else for an age threshold the one that answers it, else the empty string.
func Element(docType, namespace, requested string, values map[string]any) string {
	if _, ok := values[requested]; ok {
		return requested
	}
	if !IsQuestion(docType, namespace, requested) {
		return ""
	}
	age, _ := threshold(requested)
	return nearest(age, values)
}

func nearest(request int, values map[string]any) string {
	var above, below string
	lowestTrue, highestFalse := 100, -1
	for id, value := range values {
		age, isAge := threshold(id)
		truth, isBool := value.(bool)
		if !isAge || !isBool {
			continue
		}
		switch {
		case truth && age >= request && age < lowestTrue:
			above, lowestTrue = id, age
		case !truth && age <= request && age > highestFalse:
			below, highestFalse = id, age
		}
	}
	if above != "" {
		return above
	}
	return below
}

// All returns every age question with its answer, empty when there is none.
func (a Answers) All() map[string]string { return maps.Clone(a.answers) }

// Disclosed returns only the age questions that have a signed answer.
func (a Answers) Disclosed() map[string]string {
	var out map[string]string
	for question, answer := range a.answers {
		if answer != "" {
			if out == nil {
				out = make(map[string]string, len(a.answers))
			}
			out[question] = answer
		}
	}
	return out
}

// Identifier returns the disclosure that answers a request, keeping ordinary
// data element identifiers exact.
func (a Answers) Identifier(namespace, requested string) string {
	if namespace == a.namespace {
		if actual, ok := a.answers[requested]; ok {
			return actual
		}
	}
	return requested
}

// Allows checks an actual disclosure. Readers know only the elements that
// were disclosed. Holders compute Answers from all age statements they hold.
func (a Answers) Allows(namespace, actual string, explicitlyRequested bool) bool {
	if namespace == a.namespace && len(a.answers) != 0 {
		if _, isAge := threshold(actual); isAge {
			for _, answer := range a.answers {
				if actual == answer {
					return true
				}
			}
			return false
		}
	}
	return explicitlyRequested
}
