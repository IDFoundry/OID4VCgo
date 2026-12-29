//go:build mobiletest

package mobile

import (
	"reflect"
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// Before the platform releases a request, a held mDL or Photo ID previews
// the signed age that answers each question, in its own namespace alone.
// Only an mDL reader is held to two questions.
func TestMdocAgeAttestations(t *testing.T) {
	h := newHarness(t, false)
	type answers = map[string]walletflow.MdocAgeAttestation
	yes := true
	for _, tc := range []struct {
		docType, namespace, other string
		threeQuestions            string
	}{
		{"org.iso.18013.5.1.mDL", "org.iso.18013.5.1", "org.iso.23220.1", CodeInvalidInput},
		{"org.iso.23220.photoid.1", "org.iso.23220.1", "org.iso.18013.5.1", ""},
	} {
		if err := h.w.creds.Put(t.Context(), walletflow.StoredCredential{
			ID: tc.docType, Format: "mso_mdoc", DocType: tc.docType, Claims: map[string]any{tc.namespace: map[string]any{"age_over_21": true}},
		}); err != nil {
			t.Fatal(err)
		}
		ask := func(namespace, more string) (answers, error) {
			out, err := h.w.MdocAgeAttestations(tc.docType, `[["`+namespace+`","age_over_18"],["`+namespace+`","family_name"]`+more+`]`)
			if err != nil {
				return nil, err
			}
			return decode[struct{ Answers answers }](t, out).Answers, nil
		}
		got, err := ask(tc.namespace, "")
		if want := (answers{"age_over_18": {Identifier: "age_over_21", Value: &yes}}); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: previewed %v, %v; want %v", tc.docType, got, err, want)
		}
		if got, err := ask(tc.other, ""); err != nil || len(got) != 0 {
			t.Errorf("%s: another namespace previewed %v, %v", tc.docType, got, err)
		}
		_, err = ask(tc.namespace, `,["`+tc.namespace+`","age_over_16"],["`+tc.namespace+`","age_over_25"]`)
		if (tc.threeQuestions == "") != (err == nil) || err != nil && code(err) != tc.threeQuestions {
			t.Errorf("%s: three questions: %v, want %q", tc.docType, err, tc.threeQuestions)
		}
	}
}
