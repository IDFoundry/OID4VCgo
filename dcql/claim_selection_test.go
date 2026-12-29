package dcql_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"go.idfoundry.dev/oid4vcgo/dcql"
)

const (
	mdlDocType       = "org.iso.18013.5.1.mDL"
	mdlNamespace     = "org.iso.18013.5.1"
	photoIDDocType   = "org.iso.23220.photoid.1"
	photoIDNamespace = "org.iso.23220.1"
)

// claimQuery is a Credential Query of format, asking for claims, and
// claim_sets when claimSets isn't empty, both as JSON.
func claimQuery(t *testing.T, format string, meta json.RawMessage, claims, claimSets string) dcql.CredentialQuery {
	t.Helper()
	cq := dcql.CredentialQuery{ID: "q", Format: format, Meta: meta}
	if err := json.Unmarshal([]byte(claims), &cq.Claims); err != nil {
		t.Fatal(err)
	}
	if claimSets != "" {
		if err := json.Unmarshal([]byte(claimSets), &cq.ClaimSets); err != nil {
			t.Fatal(err)
		}
	}
	if err := (dcql.Query{Credentials: []dcql.CredentialQuery{cq}}).Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return cq
}

// Several claims queries can name one path (OpenID4VP 1.0's errata
// removed the rule against it): each is evaluated on its own, and the
// path selected once.
func TestClaimsOnTheSamePath(t *testing.T) {
	held := map[string]any{"vct": "urn:x", "country": "FR", "name": "Dupont"}
	country, name := dcql.KeyPath("country"), dcql.KeyPath("name")
	for label, tc := range map[string]struct {
		claims, claimSets string
		want              []dcql.Path
	}{
		"repeated exactly":        {`[{"path":["name"]},{"path":["name"]}]`, "", []dcql.Path{name}},
		"values both match":       {`[{"path":["country"],"values":["DE","FR"]},{"path":["country"],"values":["FR","IT"]}]`, "", []dcql.Path{country}},
		"values one doesn't":      {`[{"path":["country"],"values":["DE"]},{"path":["country"],"values":["FR"]}]`, "", nil},
		"values by option":        {`[{"id":"de","path":["country"],"values":["DE"]},{"id":"fr","path":["country"],"values":["FR"]},{"id":"n","path":["name"]}]`, `[["de","n"],["fr"]]`, []dcql.Path{country}},
		"one option, both claims": {`[{"id":"a","path":["name"]},{"id":"b","path":["name"]}]`, `[["a","b"]]`, []dcql.Path{name}},
	} {
		cq := claimQuery(t, "dc+sd-jwt", mustSDJWTVCMeta(t, "urn:x"), tc.claims, tc.claimSets)
		selected, err := cq.SelectedSDJWTVCClaimPaths(held)
		if (err == nil) != (tc.want != nil) || !reflect.DeepEqual(selected, tc.want) {
			t.Errorf("%s: the wallet selects %v, %v; want %v", label, selected, err, tc.want)
		}
		satisfied, err := cq.SatisfiedSDJWTVCPresentationPaths(held)
		if (err == nil) != (tc.want != nil) || !reflect.DeepEqual(satisfied, tc.want) {
			t.Errorf("%s: the verifier takes %v, %v; want %v", label, satisfied, err, tc.want)
		}
	}
}

// An mDL or a Photo ID without the age_over_NN asked for answers with the
// one that settles the question (OpenID4VP 1.0 Appendix B.2, "Data Element
// Selection Rules"; ISO/IEC 18013-5:2021 §7.2.5, ISO/IEC TS 23220-2:2024
// §6.3.2.2), for the wallet and the verifier alike.
func TestAgeAnsweredByAnotherThreshold(t *testing.T) {
	t.Run("mDL", func(t *testing.T) { testAgeAnswers(t, mdlDocType, mdlNamespace) })
	t.Run("Photo ID", func(t *testing.T) { testAgeAnswers(t, photoIDDocType, photoIDNamespace) })

	// The rule is each document type's, for its own namespace.
	held := map[string]any{"age_over_21": true}
	for _, tc := range []struct{ docType, namespace string }{
		{"org.example.card", mdlNamespace}, {mdlDocType, "org.example.1"},
		{"org.example.card", photoIDNamespace}, {mdlDocType, photoIDNamespace}, {photoIDDocType, mdlNamespace},
	} {
		cq := claimQuery(t, "mso_mdoc", mustMdocMeta(t, tc.docType), fmt.Sprintf(`[{"path":[%q,"age_over_18"]}]`, tc.namespace), "")
		if paths, err := cq.SelectedMdocClaimPaths(tc.docType, map[string]map[string]any{tc.namespace: held}); err == nil {
			t.Errorf("%s in %s answered with %v", tc.docType, tc.namespace, paths)
		}
	}
}

func testAgeAnswers(t *testing.T, docType, namespace string) {
	ask := func(ages ...string) string {
		out := "["
		for i, a := range ages {
			if i > 0 {
				out += ","
			}
			out += fmt.Sprintf(`{"path":[%q,%q]}`, namespace, a)
		}
		return out + "]"
	}
	over18 := fmt.Sprintf(`{"id":"a","path":[%q,"age_over_18"],"values":[true]}`, namespace)
	byOption := fmt.Sprintf(`[%s,{"id":"n","path":[%q,"given_name"]}]`, over18, namespace)
	ages := func(kv ...any) map[string]any {
		m := map[string]any{"given_name": "Alice"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	for label, tc := range map[string]struct {
		claims, claimSets string
		held              map[string]any
		want              []string
	}{
		"older than asked":                   {ask("age_over_18"), "", ages("age_over_21", true, "age_over_25", true), []string{"age_over_21"}},
		"younger than asked":                 {ask("age_over_18"), "", ages("age_over_14", false, "age_over_16", false), []string{"age_over_16"}},
		"the one asked for comes first":      {ask("age_over_18"), "", ages("age_over_18", false, "age_over_21", true), []string{"age_over_18"}},
		"nothing settles it":                 {ask("age_over_18"), "", ages("age_over_16", true, "age_over_21", false), nil},
		"two questions, one answer":          {ask("age_over_16", "age_over_18"), "", ages("age_over_21", true), []string{"age_over_21"}},
		"values match the answer":            {"[" + over18 + "]", "", ages("age_over_21", true), []string{"age_over_21"}},
		"values don't match the answer":      {"[" + over18 + "]", "", ages("age_over_16", false), nil},
		"claim_sets, the first option":       {byOption, `[["a"],["n"]]`, ages("age_over_21", true), []string{"age_over_21"}},
		"claim_sets, values fail the first":  {byOption, `[["a"],["n"]]`, ages("age_over_16", false), []string{"given_name"}},
		"an answer that isn't true or false": {ask("age_over_18"), "", ages("age_over_21", "yes"), nil},
		"another element has no such rule":   {ask("age_in_years"), "", ages("age_over_18", true), nil},
	} {
		cq := claimQuery(t, "mso_mdoc", mustMdocMeta(t, docType), tc.claims, tc.claimSets)
		var want []dcql.Path
		disclosed := map[string]any{}
		for _, el := range tc.want {
			want = append(want, dcql.KeyPath(namespace, el))
			disclosed[el] = tc.held[el]
		}
		selected, err := cq.SelectedMdocClaimPaths(docType, map[string]map[string]any{namespace: tc.held})
		if (err == nil) != (want != nil) || !reflect.DeepEqual(selected, want) {
			t.Errorf("%s: the wallet selects %v, %v; want %v", label, selected, err, want)
			continue
		}
		satisfied, err := cq.SatisfiedMdocClaimPaths(docType, map[string]map[string]any{namespace: disclosed})
		if (err == nil) != (want != nil) || !reflect.DeepEqual(satisfied, want) {
			t.Errorf("%s: the verifier takes %v, %v; want %v", label, satisfied, err, want)
		}
	}
}
