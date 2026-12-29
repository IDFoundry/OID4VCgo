package dcql_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"go.idfoundry.dev/oid4vcgo/dcql"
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
