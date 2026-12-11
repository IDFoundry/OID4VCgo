// Package mdlage selects issuer-signed age attestations during mDL device
// retrieval (ISO/IEC 18013-5:2021 §7.2.5 and second-edition CD §13.4.6).
package mdlage

import (
	"errors"
	"strings"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
)

const (
	DocType   = "org.iso.18013.5.1.mDL"
	Namespace = "org.iso.18013.5.1"
)

// threshold recognizes only the two decimal digits of an ISO age identifier.
func threshold(name string) (int, bool) {
	digits, ok := strings.CutPrefix(name, "age_over_")
	if !ok || len(digits) != 2 || digits[0] < '0' || digits[0] > '9' || digits[1] < '0' || digits[1] > '9' {
		return 0, false
	}
	return int(digits[0]-'0')*10 + int(digits[1]-'0'), true
}

// IsIdentifier reports whether name is an ISO mDL age threshold.
func IsIdentifier(name string) bool {
	_, ok := threshold(name)
	return ok
}

// CheckRequest bounds the number of age questions in an mDL retrieval.
func CheckRequest(docType string, elements map[string]map[string]bool) error {
	if docType == DocType {
		count := 0
		for id := range elements[Namespace] {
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

// SignedValues returns the mDL age namespace from a holder's issuer-signed items.
func SignedValues(s mdoc.IssuerSigned) map[string]any {
	items := s.NameSpaces[Namespace]
	if len(items) == 0 {
		return nil
	}
	values := make(map[string]any)
	for _, item := range items {
		if _, ok := threshold(item.ElementIdentifier); ok {
			values[item.ElementIdentifier] = item.ElementValue
		}
	}
	return values
}

// Answers maps each requested mDL age identifier to the actual signed identifier
// that answers it, or to the empty string when the available evidence cannot answer.
type Answers map[string]string

func Resolve(docType string, requested map[string]bool, values map[string]any) Answers {
	if docType != DocType {
		return nil
	}
	var answers Answers
	for id := range requested {
		if age, ok := threshold(id); ok {
			if answers == nil {
				answers = Answers{}
			}
			answers[id] = nearest(age, values)
		}
	}
	return answers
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

// Disclosed returns only the age questions that have a signed answer.
func (a Answers) Disclosed() map[string]string {
	var out map[string]string
	for question, answer := range a {
		if answer != "" {
			if out == nil {
				out = make(map[string]string, len(a))
			}
			out[question] = answer
		}
	}
	return out
}

// Identifier returns the disclosure that answers a request, keeping ordinary
// data element identifiers exact.
func (a Answers) Identifier(namespace, requested string) string {
	if namespace == Namespace {
		if actual, ok := a[requested]; ok {
			return actual
		}
	}
	return requested
}

// Allows checks an actual disclosure. Readers know only the elements that
// were disclosed. Holders compute Answers from all age statements they hold.
func (a Answers) Allows(namespace, actual string, explicitlyRequested bool) bool {
	if namespace == Namespace && len(a) != 0 {
		if _, isAge := threshold(actual); isAge {
			for _, answer := range a {
				if actual == answer {
					return true
				}
			}
			return false
		}
	}
	return explicitlyRequested
}
