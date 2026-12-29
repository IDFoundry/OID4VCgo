package verifier_test

import (
	"errors"
	"reflect"
	"testing"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testverify"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// An mDL or a Photo ID can answer an age threshold it doesn't have with another that
// settles the question: AgeAnswers says which, and Claims has it under
// its own name, minimized or not. One that settles nothing is refused.
func TestVerifyMdocResponse_AgeAnsweredByAnotherThreshold(t *testing.T) {
	t.Run("mDL", func(t *testing.T) { testVerifyAgeAnswer(t, "org.iso.18013.5.1.mDL", "org.iso.18013.5.1") })
	t.Run("Photo ID", func(t *testing.T) { testVerifyAgeAnswer(t, "org.iso.23220.photoid.1", "org.iso.23220.1") })
}

func testVerifyAgeAnswer(t *testing.T, docType, namespace string) {
	m := newMdocVerifyFixture(t)
	verify := func(ages map[string]any, minimize bool, asked ...dcql.ClaimsQuery) (verifier.VerifyResponseResult, error) {
		m.f = testmdoc.IssueWith(t, func(c *mdoc.Claims) {
			c.DocType, c.NameSpaces = docType, map[string]map[string]any{namespace: ages}
		})
		m.query = testmdoc.QueryFor(t, docType, asked...)
		return m.verifyWith(t, m.nonce, func(r *verifier.VerifyResponseRequest) { r.MinimizeResult = minimize })
	}
	over18 := dcql.ClaimsQuery{Path: dcql.KeyPath(namespace, "age_over_18")}
	over18True := over18
	over18True.Values = []any{true}

	for name, tc := range map[string]struct {
		ages   map[string]any
		asked  dcql.ClaimsQuery
		answer string
	}{
		"itself":            {map[string]any{"age_over_18": true}, over18, "age_over_18"},
		"a higher one true": {map[string]any{"age_over_21": true}, over18True, "age_over_21"},
		"a lower one false": {map[string]any{"age_over_16": false}, over18, "age_over_16"},
	} {
		for _, minimize := range []bool{false, true} {
			result, err := verify(tc.ages, minimize, tc.asked)
			vc := testverify.RequireOneCredential(t, result, err, "mdl")
			if want := map[string]string{"age_over_18": tc.answer}; !reflect.DeepEqual(vc.AgeAnswers, want) {
				t.Errorf("%s: AgeAnswers = %v, want %v", name, vc.AgeAnswers, want)
			}
			if want := map[string]any{namespace: tc.ages}; !reflect.DeepEqual(vc.Claims, want) {
				t.Errorf("%s, minimized %v: Claims = %v, want %v", name, minimize, vc.Claims, want)
			}
		}
	}

	for name, tc := range map[string]struct {
		ages   map[string]any
		asked  dcql.ClaimsQuery
		reason verifier.Reason
	}{
		"a lower one true settles nothing":    {map[string]any{"age_over_16": true}, over18, verifier.ReasonNotAnswered},
		"a false answer to values [true]":     {map[string]any{"age_over_16": false}, over18True, verifier.ReasonNotAnswered},
		"a threshold beyond the one it needs": {map[string]any{"age_over_21": true, "age_over_25": true}, over18, verifier.ReasonUnrequestedClaims},
	} {
		_, err := verify(tc.ages, false, tc.asked)
		var failed *verifier.Error
		if !errors.As(err, &failed) || failed.Reason() != tc.reason {
			t.Errorf("%s: %v, want reason %v", name, err, tc.reason)
		}
	}
}
