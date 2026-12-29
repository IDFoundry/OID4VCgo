package verifier

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
)

func TestResultMinimizationPreservesNamespacesAndHookData(t *testing.T) {
	ref := &mdoc.Status{StatusList: &mdoc.StatusListRef{URI: "https://issuer.example/list", Idx: 2}}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	query := dcql.Query{Credentials: []dcql.CredentialQuery{
		{ID: "pid", Format: sdjwtvc.CredentialFormat, Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("name")}}}},
		{ID: "mdl", Format: mdoc.CredentialFormat, Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("status"), dcql.PathKey("name")}}}},
	}}
	elements := map[string]any{"name": "Alice"}
	result := VerifyResponseResult{Credentials: []VerifiedCredential{
		{CredentialQueryID: "pid", Format: sdjwtvc.CredentialFormat, Claims: map[string]any{"status": "ref", "cnf": "key", "name": "Alice"}},
		{CredentialQueryID: "mdl", Format: mdoc.CredentialFormat, Claims: map[string]any{"status": elements}, MdocStatus: ref, ValidFrom: from, ValidUntil: from.Add(time.Hour)},
	}}
	got := result.forRetention(true, query)
	if len(got.Credentials[0].Claims) != 1 || got.Credentials[0].Claims["name"] != "Alice" ||
		got.Credentials[1].MdocStatus != nil || !reflect.DeepEqual(got.Credentials[1].Claims["status"], elements) {
		t.Fatal("unexpected minimized result")
	}
	if !got.Credentials[1].ValidFrom.IsZero() || !got.Credentials[1].ValidUntil.IsZero() {
		t.Error("a minimized result keeps the validity dates")
	}
	if !result.Credentials[1].ValidFrom.Equal(from) || len(result.Credentials[0].Claims) != 3 || result.Credentials[1].MdocStatus != ref {
		t.Fatal("mutated original verification result")
	}
}

// A minimized SD-JWT VC has the claims its query asks for, its type and
// its issuer, and nothing else the issuer put in every presentation.
func TestResultMinimizationKeepsWhatTheQueryAsksFor(t *testing.T) {
	const issued = `{
		"vct": "urn:x:1", "aka_vcts": ["urn:x"], "iss": "https://issuer.example",
		"sub": "holder-1", "jti": "credential-1", "iat": 1767225600, "nbf": 1767225600, "exp": 1767312000,
		"status": {"status_list": {"idx": 7, "uri": "https://issuer.example/list"}}, "cnf": {"jwk": {"kty": "EC"}},
		"given_name": "Jean", "middle_name": null,
		"address": {"country": "FR", "locality": "Paris", "geo": {"region": "IDF", "cell": "1234"}},
		"nationalities": ["FR", "DE"],
		"degrees": [{"type": "BSc", "id": "d-1"}, {"type": "MSc", "id": "d-2"}, "a note", {"id": "d-3"}]
	}`
	const typeAndIssuer = `"vct": "urn:x:1", "aka_vcts": ["urn:x"], "iss": "https://issuer.example"`
	for name, tc := range map[string]struct{ query, want string }{
		"no claims":               {`{}`, ``},
		"a claim":                 {`{"claims": [{"path": ["given_name"]}]}`, `"given_name": "Jean"`},
		"a claim that's null":     {`{"claims": [{"path": ["middle_name"]}]}`, `"middle_name": null`},
		"identifiers asked for":   {`{"claims": [{"path": ["sub"]}, {"path": ["exp"]}]}`, `"sub": "holder-1", "exp": 1767312000`},
		"type asked for":          {`{"claims": [{"path": ["vct"]}]}`, ``},
		"a whole object":          {`{"claims": [{"path": ["address"]}]}`, `"address": {"country": "FR", "locality": "Paris", "geo": {"region": "IDF", "cell": "1234"}}`},
		"members of an object":    {`{"claims": [{"path": ["address", "country"]}, {"path": ["address", "geo", "region"]}]}`, `"address": {"country": "FR", "geo": {"region": "IDF"}}`},
		"an object and a member":  {`{"claims": [{"path": ["address", "geo"]}, {"path": ["address", "geo", "region"]}]}`, `"address": {"geo": {"region": "IDF", "cell": "1234"}}`},
		"every element":           {`{"claims": [{"path": ["nationalities", null]}]}`, `"nationalities": ["FR", "DE"]`},
		"an element":              {`{"claims": [{"path": ["nationalities", 1]}]}`, `"nationalities": ["FR", "DE"]`},
		"a member of an element":  {`{"claims": [{"path": ["degrees", 0, "type"]}]}`, `"degrees": [{"type": "BSc"}, {"type": "MSc"}]`},
		"status and cnf as well":  {`{"claims": [{"path": ["status"]}, {"path": ["cnf", "jwk"]}, {"path": ["given_name"]}]}`, `"given_name": "Jean"`},
		"the option it satisfies": {`{"claims": [{"id": "a", "path": ["nationalities", null], "values": ["ES"]}, {"id": "b", "path": ["given_name"]}], "claim_sets": [["a"], ["b"]]}`, `"given_name": "Jean"`},
	} {
		t.Run(name, func(t *testing.T) {
			meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{"urn:x"}})
			if err != nil {
				t.Fatal(err)
			}
			var cq dcql.CredentialQuery
			if err := json.Unmarshal([]byte(tc.query), &cq); err != nil {
				t.Fatal(err)
			}
			// The type it answers for is one of its aka_vcts.
			cq.ID, cq.Format, cq.Meta = "pid", sdjwtvc.CredentialFormat, meta
			query := dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "other", Format: sdjwtvc.CredentialFormat}, cq}}
			wanted := "{" + typeAndIssuer
			if tc.want != "" {
				wanted += ", " + tc.want
			}
			want, claims := decodeClaims(t, wanted+"}"), decodeClaims(t, issued)
			result := VerifyResponseResult{Credentials: []VerifiedCredential{{CredentialQueryID: "pid", Format: sdjwtvc.CredentialFormat, Claims: claims}}}

			once := result.forRetention(true, query)
			if got := once.Credentials[0].Claims; !reflect.DeepEqual(got, want) {
				t.Errorf("minimized to %v, want %v", got, want)
			}
			// Transactions minimize a stored result again when it's read.
			if again := once.forRetention(true, query).Credentials[0].Claims; !reflect.DeepEqual(again, want) {
				t.Errorf("minimized again to %v, want %v", again, want)
			}
			if !reflect.DeepEqual(claims, decodeClaims(t, issued)) {
				t.Errorf("the result Accept got was changed: %v", claims)
			}
		})
	}
}

func decodeClaims(t *testing.T, raw string) map[string]any {
	t.Helper()
	var claims map[string]any
	if err := json.Unmarshal([]byte(raw), &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// A minimized mdoc keeps an element that answers an age question under
// another name, and only the elements named otherwise.
func TestResultMinimizationKeepsAgeAnswers(t *testing.T) {
	for docType, ns := range map[string]string{
		"org.iso.18013.5.1.mDL": "org.iso.18013.5.1", "org.iso.23220.photoid.1": "org.iso.23220.1",
	} {
		meta, err := json.Marshal(dcql.MdocMeta{DoctypeValue: docType})
		if err != nil {
			t.Fatal(err)
		}
		query := dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "id", Format: mdoc.CredentialFormat, Meta: meta, Claims: []dcql.ClaimsQuery{
			{Path: dcql.Path{dcql.PathKey(ns), dcql.PathKey("age_over_17")}},
		}}}}
		result := VerifyResponseResult{Credentials: []VerifiedCredential{{
			CredentialQueryID: "id", Format: mdoc.CredentialFormat, AgeAnswers: map[string]string{"age_over_17": "age_over_18"},
			Claims: map[string]any{ns: map[string]any{"age_over_18": true, "age_over_21": true}, "org.example.1": map[string]any{"age_over_18": true}},
		}}}
		want := map[string]any{ns: map[string]any{"age_over_18": true}}
		if got := result.forRetention(true, query).Credentials[0].Claims; !reflect.DeepEqual(got, want) {
			t.Errorf("%s minimized to %v, want %v", docType, got, want)
		}
	}
}
