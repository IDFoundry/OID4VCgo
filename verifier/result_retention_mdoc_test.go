package verifier_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testverify"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// With AllowUnrequestedClaims, an mdoc can disclose elements the query
// doesn't name: Accept gets them, and a minimized result doesn't have
// them. A timestamp asked for by its value stays, though the claims no
// longer have the offset it was matched with.
func TestVerifyResponse_MinimizeResultMdocElements(t *testing.T) {
	const ns = "org.iso.18013.5.1"
	m := newMdocVerifyFixture(t)
	m.f = testmdoc.IssueWith(t, func(c *mdoc.Claims) {
		c.NameSpaces[ns]["issue_date"] = cbor.Tag{Number: 0, Content: "2020-01-02T03:04:05+02:00"}
		c.NameSpaces["org.example.1"] = map[string]any{"member_id": uint64(7)}
	})
	m.query = testmdoc.Query(t)
	m.query.Credentials = slices.Clone(m.query.Credentials)
	var claims []dcql.ClaimsQuery
	if err := json.Unmarshal([]byte(`[
		{"id": "date", "path": ["`+ns+`", "issue_date"], "values": ["2020-01-02T03:04:05+02:00"]},
		{"id": "name", "path": ["`+ns+`", "given_name"]}
	]`), &claims); err != nil {
		t.Fatal(err)
	}
	m.query.Credentials[0].Claims, m.query.Credentials[0].ClaimSets = claims, [][]string{{"date", "name"}, {"name"}}

	var accepted map[string]any
	result, err := m.verifyWith(t, m.nonce, func(r *verifier.VerifyResponseRequest) {
		r.AllowUnrequestedClaims, r.MinimizeResult = true, true
		r.Accept = func(_ context.Context, _ string, result verifier.VerifyResponseResult) error {
			accepted = result.Credentials[0].Claims
			return nil
		}
	})
	got := testverify.RequireOneCredential(t, result, err, "mdl").Claims
	if all, _ := accepted[ns].(map[string]any); all["family_name"] == nil || accepted["org.example.1"] == nil {
		t.Fatalf("Accept didn't get the unrequested elements: %v", accepted)
	}
	elements, _ := got[ns].(map[string]any)
	if len(got) != 1 || len(elements) != 2 || elements["given_name"] == nil || elements["issue_date"] == nil {
		t.Errorf("minimized to %v, want given_name and issue_date alone", got)
	}
}
