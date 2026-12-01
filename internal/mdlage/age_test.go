package mdlage

import "testing"

func TestAgeAnswers(t *testing.T) {
	// Independently chosen issuer data for a holder aged between 21 and 24.
	values := map[string]any{"age_over_18": true, "age_over_21": true, "age_over_25": false, "age_over_30": false,
		"age_over_20": "yes", "age_over_026": true, "age_in_years": 23}
	for request, want := range map[string]string{
		"age_over_00": "age_over_18", "age_over_18": "age_over_18", "age_over_19": "age_over_21",
		"age_over_22": "", "age_over_25": "age_over_25", "age_over_29": "age_over_25", "age_over_99": "age_over_30",
	} {
		a := Resolve(DocType, map[string]bool{request: false}, values)
		if a[request] != want || a.Identifier(Namespace, request) != want {
			t.Errorf("%s selects %q, want %q", request, a[request], want)
		}
		for id := range values {
			if a.Allows(Namespace, id, id == request) != (id == want) {
				t.Errorf("%s accepted the wrong disclosure %s", request, id)
			}
		}
	}
	both := Resolve(DocType, map[string]bool{"age_over_18": false}, map[string]any{"age_over_17": false, "age_over_20": true})
	if both["age_over_18"] != "age_over_20" {
		t.Fatal("the qualifying true attestation takes precedence")
	}
	if a := Resolve("some.other.doc", map[string]bool{"age_over_20": false}, values); a.Allows(Namespace, "age_over_21", false) {
		t.Fatal("applied the mDL rule to another document type")
	}
	if both.Allows("some.other.namespace", "age_over_20", false) {
		t.Fatal("applied the mDL rule to another namespace")
	}
}
