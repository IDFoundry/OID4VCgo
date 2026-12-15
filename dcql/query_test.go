package dcql_test

import (
	"encoding/json"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/dcql"
)

func mustSDJWTVCMeta(t *testing.T, vctValues ...string) json.RawMessage {
	t.Helper()
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: vctValues})
	if err != nil {
		t.Fatalf("NewSDJWTVCMeta: %v", err)
	}
	return meta
}

func mustMdocMeta(t *testing.T, doctype string) json.RawMessage {
	t.Helper()
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: doctype})
	if err != nil {
		t.Fatalf("NewMdocMeta: %v", err)
	}
	return meta
}

func TestMetaRoundTrip(t *testing.T) {
	cq := dcql.CredentialQuery{
		ID: "pid", Format: "dc+sd-jwt",
		Meta: mustSDJWTVCMeta(t, "https://credentials.example.com/identity_credential"),
	}
	meta, err := cq.SDJWTVCMeta()
	if err != nil {
		t.Fatalf("SDJWTVCMeta: %v", err)
	}
	if len(meta.VCTValues) != 1 || meta.VCTValues[0] != "https://credentials.example.com/identity_credential" {
		t.Errorf("VCTValues = %v", meta.VCTValues)
	}

	mdl := dcql.CredentialQuery{
		ID: "mdl", Format: "mso_mdoc",
		Meta: mustMdocMeta(t, "org.iso.18013.5.1.mDL"),
	}
	mdocMeta, err := mdl.MdocMeta()
	if err != nil {
		t.Fatalf("MdocMeta: %v", err)
	}
	if mdocMeta.DoctypeValue != "org.iso.18013.5.1.mDL" {
		t.Errorf("DoctypeValue = %q", mdocMeta.DoctypeValue)
	}
}

// TestQueryValidateAcceptsWorkedExample mirrors §6's own multi-format
// example (a "pid" as dc+sd-jwt and an "mdl" as mso_mdoc, combined via
// credential_sets), confirming Validate accepts real spec-published
// queries, not just hand-picked minimal ones.
func TestQueryValidateAcceptsWorkedExample(t *testing.T) {
	q := dcql.Query{
		Credentials: []dcql.CredentialQuery{
			{
				ID: "pid", Format: "dc+sd-jwt",
				Meta: mustSDJWTVCMeta(t, "https://credentials.example.com/identity_credential"),
				Claims: []dcql.ClaimsQuery{
					{Path: dcql.Path{dcql.PathKey("given_name")}},
					{Path: dcql.Path{dcql.PathKey("family_name")}},
					{Path: dcql.Path{dcql.PathKey("address"), dcql.PathKey("street_address")}},
				},
			},
			{
				ID: "mdl", Format: "mso_mdoc",
				Meta: mustMdocMeta(t, "org.iso.7367.1.mVRC"),
				Claims: []dcql.ClaimsQuery{
					{Path: dcql.Path{dcql.PathKey("org.iso.7367.1"), dcql.PathKey("vehicle_holder")}},
					{Path: dcql.Path{dcql.PathKey("org.iso.18013.5.1"), dcql.PathKey("first_name")}},
				},
			},
		},
		CredentialSets: []dcql.CredentialSetQuery{
			{Options: [][]string{{"pid"}, {"mdl"}}},
		},
	}
	if err := q.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if q.CredentialSets[0].IsRequired() != true {
		t.Errorf("IsRequired() = false, want true (default)")
	}
	if q.Credentials[0].RequiresCryptographicHolderBinding() != true {
		t.Errorf("RequiresCryptographicHolderBinding() = false, want true (default)")
	}
}

// claimSetsCredentialQuery mirrors §6.4.1's own worked example: a
// required claim plus an either/or pair, expressed as two claim_sets
// options — shared by TestQueryValidateAcceptsClaimSets (structural
// validation) and TestSatisfiedBySDJWTVCClaimsWithClaimSets (claim
// resolution) so the fixture exists exactly once.
func claimSetsCredentialQuery(t *testing.T) dcql.CredentialQuery {
	t.Helper()
	return dcql.CredentialQuery{
		ID: "identity_credential", Format: "dc+sd-jwt",
		Meta: mustSDJWTVCMeta(t, "https://credentials.example.com/identity_credential"),
		Claims: []dcql.ClaimsQuery{
			{ID: "last_name", Path: dcql.Path{dcql.PathKey("last_name")}},
			{ID: "postal_code", Path: dcql.Path{dcql.PathKey("postal_code")}},
			{ID: "locality", Path: dcql.Path{dcql.PathKey("locality")}},
			{ID: "region", Path: dcql.Path{dcql.PathKey("region")}},
		},
		ClaimSets: [][]string{
			{"last_name", "postal_code"},
			{"last_name", "locality", "region"},
		},
	}
}

// TestQueryValidateAcceptsClaimSets mirrors §6.4.1's own worked
// example: required claims plus an either/or pair via claim_sets.
func TestQueryValidateAcceptsClaimSets(t *testing.T) {
	q := dcql.Query{Credentials: []dcql.CredentialQuery{claimSetsCredentialQuery(t)}}
	if err := q.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestOptionalArrays(t *testing.T) {
	const credential = `{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["pid"]}`
	for _, tc := range []struct {
		wire  string
		valid bool
	}{
		{`{"credentials":[` + credential + `}]}`, true},
		{`{"credentials":[` + credential + `}],"credential_sets":[]}`, false},
		{`{"credentials":[` + credential + `,"trusted_authorities":[]}]}`, false},
	} {
		var q dcql.Query
		if err := json.Unmarshal([]byte(tc.wire), &q); err != nil {
			t.Fatal(err)
		}
		if err := q.Validate(); (err == nil) != tc.valid {
			t.Errorf("Validate(%s) = %v", tc.wire, err)
		}
	}
}

func TestQueryValidateRejects(t *testing.T) {
	validMeta := func(t *testing.T) json.RawMessage { return mustSDJWTVCMeta(t, "vct") }

	cases := map[string]struct {
		want  string
		build func(t *testing.T) dcql.Query
	}{
		"empty credentials": {"credentials must be non-empty", func(t *testing.T) dcql.Query {
			return dcql.Query{}
		}},
		"duplicate credential id": {"duplicate id", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{
				{ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t)},
				{ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t)},
			}}
		}},
		"missing id": {"id must be a non-empty string", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{Format: "dc+sd-jwt", Meta: validMeta(t)}}}
		}},
		"id with invalid characters": {"id must be a non-empty string", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "not valid!", Format: "dc+sd-jwt", Meta: validMeta(t)}}}
		}},
		"missing format": {"format is required", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "a", Meta: validMeta(t)}}}
		}},
		"missing meta": {"meta is required", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "a", Format: "dc+sd-jwt"}}}
		}},
		"meta not an object": {"meta must be a JSON object", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "a", Format: "dc+sd-jwt", Meta: json.RawMessage(`"nope"`)}}}
		}},
		"meta invalid json": {"meta is not valid JSON", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "a", Format: "dc+sd-jwt", Meta: json.RawMessage(`{`)}}}
		}},
		"claim id required with claim_sets": {"id is required when", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				Claims:    []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("x")}}},
				ClaimSets: [][]string{{"missing-id"}},
			}}}
		}},
		"duplicate claim id": {"duplicate id", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				Claims: []dcql.ClaimsQuery{
					{ID: "x", Path: dcql.Path{dcql.PathKey("x")}},
					{ID: "x", Path: dcql.Path{dcql.PathKey("y")}},
				},
			}}}
		}},
		"duplicate claim path": {"path references the same claim", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				Claims: []dcql.ClaimsQuery{
					{Path: dcql.Path{dcql.PathKey("x")}},
					{Path: dcql.Path{dcql.PathKey("x")}},
				},
			}}}
		}},
		"claim_sets references unknown claim id": {"references unknown claim id", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				Claims:    []dcql.ClaimsQuery{{ID: "x", Path: dcql.Path{dcql.PathKey("x")}}},
				ClaimSets: [][]string{{"nonexistent"}},
			}}}
		}},
		"empty claim path": {"path must be non-empty", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				Claims: []dcql.ClaimsQuery{{Path: dcql.Path{}}},
			}}}
		}},
		"trusted authority missing type": {"type is required", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				TrustedAuthorities: []dcql.TrustedAuthoritiesQuery{{Values: []string{"x"}}},
			}}}
		}},
		"trusted authority missing values": {"values must be non-empty", func(t *testing.T) dcql.Query {
			return dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t),
				TrustedAuthorities: []dcql.TrustedAuthoritiesQuery{{Type: dcql.TrustedAuthorityAKI}},
			}}}
		}},
		"credential_sets empty options": {"options must be non-empty", func(t *testing.T) dcql.Query {
			return dcql.Query{
				Credentials:    []dcql.CredentialQuery{{ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t)}},
				CredentialSets: []dcql.CredentialSetQuery{{}},
			}
		}},
		"credential_sets references unknown credential id": {"references unknown credential id", func(t *testing.T) dcql.Query {
			return dcql.Query{
				Credentials:    []dcql.CredentialQuery{{ID: "a", Format: "dc+sd-jwt", Meta: validMeta(t)}},
				CredentialSets: []dcql.CredentialSetQuery{{Options: [][]string{{"nonexistent"}}}},
			}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			q := tc.build(t)
			if err := q.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCredentialSetQueryIsRequiredExplicitFalse(t *testing.T) {
	f := false
	cs := dcql.CredentialSetQuery{Options: [][]string{{"a"}}, Required: &f}
	if cs.IsRequired() {
		t.Errorf("IsRequired() = true, want false")
	}
}

func TestCredentialQueryRequiresCryptographicHolderBindingExplicitFalse(t *testing.T) {
	f := false
	cq := dcql.CredentialQuery{RequireCryptographicHolderBinding: &f}
	if cq.RequiresCryptographicHolderBinding() {
		t.Errorf("RequiresCryptographicHolderBinding() = true, want false")
	}
}
