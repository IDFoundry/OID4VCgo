package mdocage

import (
	"maps"
	"testing"
)

type (
	request = map[string]map[string]bool
	signed  = map[string]map[string]any
)

func TestAgeAnswers(t *testing.T) {
	// Independently chosen issuer data for a holder aged between 21 and 24.
	values := map[string]any{"age_over_18": true, "age_over_21": true, "age_over_25": false, "age_over_30": false,
		"age_over_20": "yes", "age_over_026": true, "age_in_years": 23}
	for docType, ns := range map[string]string{
		"org.iso.18013.5.1.mDL": "org.iso.18013.5.1", "org.iso.23220.photoid.1": "org.iso.23220.1",
	} {
		for question, want := range map[string]string{
			"age_over_00": "age_over_18", "age_over_18": "age_over_18", "age_over_19": "age_over_21",
			"age_over_22": "", "age_over_25": "age_over_25", "age_over_29": "age_over_25", "age_over_99": "age_over_30",
		} {
			a := Resolve(docType, request{ns: {question: false}}, signed{ns: values})
			if got := a.All(); !maps.Equal(got, map[string]string{question: want}) || a.Identifier(ns, question) != want {
				t.Errorf("%s: %s selects %v, want %q", docType, question, got, want)
			}
			if got := a.Disclosed(); len(got) != 0 != (want != "") || got[question] != want {
				t.Errorf("%s: %s discloses %v, want %q", docType, question, got, want)
			}
			for id := range values {
				if a.Allows(ns, id, id == question) != (id == want) {
					t.Errorf("%s: %s accepted the wrong disclosure %s", docType, question, id)
				}
			}
		}
		both := Resolve(docType, request{ns: {"age_over_18": false}}, signed{ns: {"age_over_17": false, "age_over_20": true}})
		if both.Identifier(ns, "age_over_18") != "age_over_20" {
			t.Errorf("%s: the qualifying true attestation takes precedence", docType)
		}
	}
}

// The rule is each document type's own, in its own namespace: an mDL's
// namespace has none in a Photo ID, nor a Photo ID's in an mDL.
func TestAgeAnswersKeepToTheirNamespace(t *testing.T) {
	const mdl, photoID = "org.iso.18013.5.1", "org.iso.23220.1"
	for _, tc := range []struct{ docType, namespace string }{
		{"some.other.doc", mdl}, {"some.other.doc", photoID}, {"some.other.doc", ""},
		{"org.iso.18013.5.1.mDL", photoID}, {"org.iso.23220.photoid.1", mdl}, {"org.iso.23220.photoid.1", "org.iso.23220.photoid.1"},
	} {
		held := map[string]any{"age_over_21": true}
		a := Resolve(tc.docType, request{tc.namespace: {"age_over_20": false}}, signed{tc.namespace: held})
		if a.Allows(tc.namespace, "age_over_21", false) || a.Identifier(tc.namespace, "age_over_20") != "age_over_20" || len(a.All()) != 0 {
			t.Errorf("%s: applied the rule to namespace %q", tc.docType, tc.namespace)
		}
		if got := Element(tc.docType, tc.namespace, "age_over_20", held); got != "" {
			t.Errorf("%s: namespace %q answered with %s", tc.docType, tc.namespace, got)
		}
	}
	// One document's answers leave its other namespaces exact.
	a := Resolve("org.iso.23220.photoid.1", request{photoID: {"age_over_20": false}, mdl: {"age_over_20": false}}, signed{photoID: {"age_over_21": true}, mdl: {"age_over_21": true}})
	if !a.Allows(photoID, "age_over_21", false) || a.Allows(mdl, "age_over_21", false) || !a.Allows(mdl, "age_over_20", true) {
		t.Error("a Photo ID's answers reached another namespace")
	}
}

// Only an mDL reader is held to two age questions.
func TestCheckRequest(t *testing.T) {
	three := map[string]bool{"age_over_16": false, "age_over_18": false, "age_over_21": false}
	if CheckRequest("org.iso.18013.5.1.mDL", request{"org.iso.18013.5.1": three}) == nil {
		t.Error("accepted three mDL age questions")
	}
	if err := CheckRequest("org.iso.23220.photoid.1", request{"org.iso.23220.1": three}); err != nil {
		t.Error(err)
	}
}
