package dcql_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
)

func sdjwtQuery(t *testing.T, claims []dcql.ClaimsQuery, claimSets [][]string) dcql.CredentialQuery {
	t.Helper()
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{"urn:test"}})
	if err != nil {
		t.Fatalf("NewSDJWTVCMeta: %v", err)
	}
	return dcql.CredentialQuery{ID: "q", Format: "dc+sd-jwt", Meta: meta, Claims: claims, ClaimSets: claimSets}
}

func key(k ...string) dcql.Path {
	p := make(dcql.Path, len(k))
	for i, s := range k {
		p[i] = dcql.PathKey(s)
	}
	return p
}

// fromJSON decodes values the way a query arriving as JSON holds them.
func fromJSON(t *testing.T, s string) []any {
	t.Helper()
	var v []any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("unmarshal %s: %v", s, err)
	}
	return v
}

func TestSatisfiedBySDJWTVCClaims_EnforcesValues(t *testing.T) {
	claims := map[string]any{
		"vct": "urn:test", "age_over_18": false, "given_name": "Jane",
		"birth_year": float64(1985), "nationalities": []any{"DE", "FR"},
	}
	cases := []struct {
		name   string
		claim  dcql.ClaimsQuery
		wantOK bool
	}{
		{"bool differs", dcql.ClaimsQuery{Path: key("age_over_18"), Values: []any{true}}, false},
		{"bool matches", dcql.ClaimsQuery{Path: key("age_over_18"), Values: []any{false}}, true},
		{"string differs", dcql.ClaimsQuery{Path: key("given_name"), Values: []any{"John"}}, false},
		{"string matches one of", dcql.ClaimsQuery{Path: key("given_name"), Values: []any{"John", "Jane"}}, true},
		{"type differs", dcql.ClaimsQuery{Path: key("given_name"), Values: []any{true}}, false},
		{"number matches", dcql.ClaimsQuery{Path: key("birth_year"), Values: fromJSON(t, "[1985]")}, true},
		{"number differs", dcql.ClaimsQuery{Path: key("birth_year"), Values: []any{1986}}, false},
		{"number vs string", dcql.ClaimsQuery{Path: key("birth_year"), Values: []any{"1985"}}, false},
		{"Go int matches", dcql.ClaimsQuery{Path: key("birth_year"), Values: []any{1985}}, true},
		{"json.Number matches", dcql.ClaimsQuery{Path: key("birth_year"), Values: []any{json.Number("1985")}}, true},
		{"malformed json.Number", dcql.ClaimsQuery{Path: key("birth_year"), Values: []any{json.Number("x")}}, false},
		{"unsupported value type", dcql.ClaimsQuery{Path: key("birth_year"), Values: []any{[]any{1985}}}, false},
		{"string vs bool", dcql.ClaimsQuery{Path: key("age_over_18"), Values: []any{"false"}}, false},
		{"wildcard matches an element", dcql.ClaimsQuery{Path: dcql.Path{dcql.PathKey("nationalities"), dcql.Wildcard}, Values: []any{"FR"}}, true},
		{"wildcard matches no element", dcql.ClaimsQuery{Path: dcql.Path{dcql.PathKey("nationalities"), dcql.Wildcard}, Values: []any{"US"}}, false},
		{"no values: presence only", dcql.ClaimsQuery{Path: key("age_over_18")}, true},
	}
	for _, c := range cases {
		err := sdjwtQuery(t, []dcql.ClaimsQuery{c.claim}, nil).SatisfiedBySDJWTVCClaims(claims)
		if (err == nil) != c.wantOK {
			t.Errorf("%s: err = %v, want ok = %v", c.name, err, c.wantOK)
		}
	}
}

// Every Go numeric kind a query built in Go may hold in Values, as
// Validate accepts, matches the claim's number.
func TestSatisfiedBySDJWTVCClaims_ValuesOfEveryGoNumericKind(t *testing.T) {
	claims := map[string]any{"vct": "urn:test", "age": float64(18)}
	for _, v := range []any{
		int(18), int8(18), int16(18), int32(18), int64(18),
		uint(18), uint8(18), uint16(18), uint32(18), uint64(18), float32(18), float64(18),
	} {
		q := sdjwtQuery(t, []dcql.ClaimsQuery{{Path: key("age"), Values: []any{v}}}, nil)
		if err := (dcql.Query{Credentials: []dcql.CredentialQuery{q}}).Validate(); err != nil {
			t.Fatalf("%T: Validate: %v", v, err)
		}
		if err := q.SatisfiedBySDJWTVCClaims(claims); err != nil {
			t.Errorf("%T(18) against 18: %v", v, err)
		}
	}
}

// Validate refuses a values integer of any Go numeric kind JSON doesn't
// carry exactly: beyond ±(2^53 − 1), or, for a float32, ±2^24. Read back
// as a float64, by the Wallet or the Verifier's store, it would be
// another integer: 2^53 + 1 reads back as 2^53, and float32(1 << 30),
// written 1073741800, as that.
func TestValidate_ValuesIntegersJSONCarriesExactly(t *testing.T) {
	const safe = 1<<53 - 1
	for _, c := range []struct {
		value any
		ok    bool
	}{
		{int64(safe), true}, {int64(-safe), true}, {uint64(safe), true}, {float64(-safe), true},
		{json.Number("9007199254740991"), true}, {float32(1 << 24), true},
		{int64(safe + 1), false}, {int64(-safe - 1), false}, {uint64(safe + 1), false},
		{float64(safe + 1), false}, {1e300, false}, {json.Number("-9007199254740993"), false},
		{float32(1 << 30), false},
	} {
		q := sdjwtQuery(t, []dcql.ClaimsQuery{{Path: key("n"), Values: []any{c.value}}}, nil)
		err := (dcql.Query{Credentials: []dcql.CredentialQuery{q}}).Validate()
		if (err == nil) != c.ok {
			t.Errorf("%T(%v): Validate = %v, want ok = %v", c.value, c.value, err, c.ok)
		}
	}
}

// TestSelectedSDJWTVCClaimPaths_ValuesSelectClaimSetOption: an option
// whose value doesn't match is skipped for the next one.
func TestSelectedSDJWTVCClaimPaths_ValuesSelectClaimSetOption(t *testing.T) {
	claims := map[string]any{"vct": "urn:test", "age_over_18": false, "given_name": "Jane"}
	q := sdjwtQuery(t, []dcql.ClaimsQuery{
		{ID: "adult", Path: key("age_over_18"), Values: []any{true}},
		{ID: "name", Path: key("given_name")},
	}, [][]string{{"adult"}, {"name"}})
	paths, err := q.SelectedSDJWTVCClaimPaths(claims)
	if err != nil {
		t.Fatalf("SelectedSDJWTVCClaimPaths: %v", err)
	}
	if len(paths) != 1 || fmt.Sprint(paths[0]) != fmt.Sprint(key("given_name")) {
		t.Errorf("paths = %v, want the given_name option", paths)
	}
}

// Nested wildcards resolve to held indices in the winning option. A claim
// named by more than one option keeps the same matching indices.
func TestSelectedSDJWTVCClaimPaths_FilteredWildcards(t *testing.T) {
	path := dcql.Path{dcql.PathKey("groups"), dcql.Wildcard, dcql.Wildcard}
	claims := map[string]any{"vct": "urn:test", "groups": []any{[]any{"green", "blue"}, []any{"blue", "green", "blue"}}}
	q := sdjwtQuery(t, []dcql.ClaimsQuery{
		{ID: "blue", Path: path, Values: []any{"blue"}},
		{ID: "name", Path: key("name")},
	}, [][]string{{"blue", "name"}, {"blue"}})
	if err := q.Validate(); err != nil {
		t.Fatal(err)
	}
	paths, err := q.SelectedSDJWTVCClaimPaths(claims)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(paths)
	if string(got) != `[["groups",0,1],["groups",1,0],["groups",1,2]]` {
		t.Errorf("selected paths = %s", got)
	}
	// The same credential also satisfies the unfiltered request for every
	// group element. A wildcard must remain a wildcard in that preview.
	q.Claims, q.ClaimSets = []dcql.ClaimsQuery{{Path: path}}, nil
	unfiltered, err := q.SelectedSDJWTVCClaimPaths(claims)
	got, _ = json.Marshal(unfiltered)
	if err != nil || string(got) != `[["groups",null,null]]` {
		t.Errorf("unfiltered paths = %s, %v", got, err)
	}
}

// TestSatisfiedBySDJWTVCPresentation_IndexIsAnyElement: in a
// presentation, which holds only the disclosed elements, an index
// selects any of them; a credential held whole is checked by position.
func TestSatisfiedBySDJWTVCPresentation_IndexIsAnyElement(t *testing.T) {
	second := dcql.Path{dcql.PathKey("nationalities"), dcql.PathIndex(1)}
	q := sdjwtQuery(t, []dcql.ClaimsQuery{{Path: second, Values: []any{"DE"}}}, nil)
	presented := map[string]any{"vct": "urn:test", "nationalities": []any{"DE"}}
	if err := q.SatisfiedBySDJWTVCPresentation(presented); err != nil {
		t.Errorf("presentation: %v", err)
	}
	if err := q.SatisfiedBySDJWTVCClaims(presented); err == nil {
		t.Error("held credential: index 1 of a one-element array satisfied")
	}
	if err := q.SatisfiedBySDJWTVCPresentation(map[string]any{"vct": "urn:test", "nationalities": []any{"FR"}}); err == nil {
		t.Error("presentation without DE: satisfied")
	}
	if err := q.SatisfiedBySDJWTVCPresentation(map[string]any{"vct": "urn:other", "nationalities": []any{"DE"}}); err == nil {
		t.Error("presentation of another vct: satisfied")
	}
	malformed := dcql.CredentialQuery{ID: "q", Format: "dc+sd-jwt", Meta: json.RawMessage(`[]`)}
	if err := malformed.SatisfiedBySDJWTVCPresentation(presented); err == nil {
		t.Error("malformed meta: satisfied")
	}
}

// TestSatisfiedBySDJWTVCPresentation_IndexSkipsWhatItCantWalk: the
// Wallet walks an index to the element it names, so in a presentation,
// where the index selects every disclosed element, an element the rest
// of the path can't walk — a string beside the object, an object beside
// the array — is passed over, not refused as §7.1.1 refuses it under a
// Wildcard. A Wildcard the query itself has still is.
func TestSatisfiedBySDJWTVCPresentation_IndexSkipsWhatItCantWalk(t *testing.T) {
	presented := map[string]any{"vct": "urn:test",
		"c": []any{"y", map[string]any{"p": "y"}},
		"d": []any{map[string]any{"p": "x"}, []any{"x", "z"}},
	}
	for _, c := range []struct {
		path dcql.Path
		ok   bool
	}{
		{dcql.Path{dcql.PathKey("c"), dcql.PathIndex(1), dcql.PathKey("p")}, true},
		{dcql.Path{dcql.PathKey("d"), dcql.PathIndex(1), dcql.PathIndex(1)}, true},
		{dcql.Path{dcql.PathKey("c"), dcql.Wildcard, dcql.PathKey("p")}, false},
		{dcql.Path{dcql.PathKey("c"), dcql.PathIndex(0), dcql.PathIndex(0)}, false},
	} {
		q := sdjwtQuery(t, []dcql.ClaimsQuery{{Path: c.path, Values: []any{"y", "z"}}}, nil)
		if err := q.SatisfiedBySDJWTVCPresentation(presented); (err == nil) != c.ok {
			t.Errorf("%v: %v, want satisfied %v", c.path, err, c.ok)
		}
	}
	// The Wallet's check, of the credential it holds, is by position.
	held := dcql.Path{dcql.PathKey("c"), dcql.PathIndex(1), dcql.PathKey("p")}
	if err := sdjwtQuery(t, []dcql.ClaimsQuery{{Path: held}}, nil).SatisfiedBySDJWTVCClaims(presented); err != nil {
		t.Errorf("held credential: %v", err)
	}
}

func TestMdocEncodedTagValues(t *testing.T) {
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: "org.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id          string
		tag         cbor.Tag
		want, other any
	}{
		{"offset", cbor.Tag{Number: 0, Content: "2024-01-02T12:00:00+01:00"}, "2024-01-02T12:00:00+01:00", "2024-01-02T11:00:00Z"},
		{"epoch", cbor.Tag{Number: 1, Content: 3600}, 3600, "1970-01-01T01:00:00Z"},
		{"positive", cbor.Tag{Number: 2, Content: []byte{1, 2}}, "AQI", 258},
		{"negative", cbor.Tag{Number: 3, Content: []byte{1, 2}}, "~AQI", "AQI"},
	} {
		s := mdoc.IssuerSigned{NameSpaces: map[string][]mdoc.IssuerSignedItem{"ns": {{ElementIdentifier: tc.id, ElementValue: tc.tag}}}}
		raw, err := s.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := mdoc.UnmarshalIssuerSigned(raw)
		if err != nil {
			t.Fatal(err)
		}
		values, err := parsed.ClaimValuesForMatching()
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []any{tc.want, tc.other} {
			q := dcql.CredentialQuery{ID: "q", Format: "mso_mdoc", Meta: meta, Claims: []dcql.ClaimsQuery{{Path: key("ns", tc.id), Values: []any{want}}}}
			if err := q.SatisfiedByMdocClaims("org.test", values); (err == nil) != (want == tc.want) {
				t.Errorf("%s, %v: %v", tc.id, want, err)
			}
		}
	}
}

func TestSatisfiedByMdocClaims_EnforcesValues(t *testing.T) {
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: "org.test"})
	if err != nil {
		t.Fatalf("NewMdocMeta: %v", err)
	}
	nameSpaces := map[string]map[string]any{"ns": {
		"age_over_18": false, "age_birth_year": uint64(1985),
		// As the CBOR decoder delivers them: a full-date (tag 1004), a
		// tdate (tag 0) and a byte string.
		"birth_date":  cbor.Tag{Number: 1004, Content: "1985-04-12"},
		"issue_date":  time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		"portrait_id": []byte{0xfb, 0xff},
	}}
	for name, c := range map[string]struct {
		claim  dcql.ClaimsQuery
		wantOK bool
	}{
		"bool differs":              {dcql.ClaimsQuery{Path: key("ns", "age_over_18"), Values: []any{true}}, false},
		"CBOR uint vs JSON number":  {dcql.ClaimsQuery{Path: key("ns", "age_birth_year"), Values: fromJSON(t, "[1985]")}, true},
		"CBOR uint differs":         {dcql.ClaimsQuery{Path: key("ns", "age_birth_year"), Values: []any{int64(1984)}}, false},
		"presence only (no values)": {dcql.ClaimsQuery{Path: key("ns", "age_over_18")}, true},
		// OpenID4VP §6.3: the CBOR value is converted to JSON first.
		"full-date as its string": {dcql.ClaimsQuery{Path: key("ns", "birth_date"), Values: fromJSON(t, `["1985-04-12"]`)}, true},
		"full-date differs":       {dcql.ClaimsQuery{Path: key("ns", "birth_date"), Values: fromJSON(t, `["1985-04-13"]`)}, false},
		"tdate as RFC 3339":       {dcql.ClaimsQuery{Path: key("ns", "issue_date"), Values: fromJSON(t, `["2024-01-02T03:04:05Z"]`)}, true},
		"bytes as base64url":      {dcql.ClaimsQuery{Path: key("ns", "portrait_id"), Values: fromJSON(t, `["-_8"]`)}, true},
	} {
		q := dcql.CredentialQuery{ID: "q", Format: "mso_mdoc", Meta: meta, Claims: []dcql.ClaimsQuery{c.claim}}
		if err := q.SatisfiedByMdocClaims("org.test", nameSpaces); (err == nil) != c.wantOK {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.wantOK)
		}
	}
}

// A values filter converts a held CBOR value to JSON (a byte string's
// base64url form) once, not once per requested value: a portrait's
// encoding would otherwise be redone for each of a claim's values, on
// each credential query and held mdoc a request is matched against.
func TestSatisfiedByMdocClaims_ConvertsHeldValueOnce(t *testing.T) {
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: "org.test"})
	if err != nil {
		t.Fatalf("NewMdocMeta: %v", err)
	}
	portrait := make([]byte, 64<<10)
	nameSpaces := map[string]map[string]any{"ns": {"portrait": portrait}}
	values := make([]any, dcql.MaxValuesPerClaim)
	for i := range values {
		values[i] = fmt.Sprint(i)
	}
	q := dcql.CredentialQuery{ID: "q", Format: "mso_mdoc", Meta: meta, Claims: []dcql.ClaimsQuery{
		{Path: key("ns", "portrait"), Values: values},
	}}
	if err := q.SatisfiedByMdocClaims("org.test", nameSpaces); err == nil {
		t.Fatal("no requested value matches, yet the claim was satisfied")
	}
	allocs := testing.AllocsPerRun(10, func() { _ = q.SatisfiedByMdocClaims("org.test", nameSpaces) })
	if allocs >= dcql.MaxValuesPerClaim {
		t.Errorf("%v allocations matching %d values against one byte string: it's converted per value", allocs, dcql.MaxValuesPerClaim)
	}
}
