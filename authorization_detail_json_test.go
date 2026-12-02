package oid4vci_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/idfoundry/fapigo/extension"
	"github.com/idfoundry/oid4vcgo"
)

func TestCredentialExtensionsThroughConsent(t *testing.T) {
	registry := credentialRARRegistry(t)
	const request = `[{"type":"openid_credential","credential_configuration_id":"pid","dataset":{"id":9007199254740993,"tier":"A"},"claims":[{"path":["name"],"profile":{"locale":"en"}}]}]`
	parsed, err := registry.ParseRequest(json.RawMessage(request))
	if err != nil {
		t.Fatal(err)
	}
	details, err := extension.RARGet(parsed, oid4vci.AuthorizationDetailRARDefinition(2, 4096))
	if err != nil {
		t.Fatal(err)
	}
	d := details[0].Fields
	d.CredentialIdentifiers = []string{"opaque"}
	wire, err := json.Marshal([]oid4vci.AuthorizationDetail{d})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), "9007199254740993") || !strings.Contains(string(wire), `"profile":{"locale":"en"}`) {
		t.Fatalf("extension values lost: %s", wire)
	}
	granted, err := registry.Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ValidateGrant(parsed, granted); err != nil {
		t.Fatalf("ordinary grant: %v", err)
	}
	for _, tc := range []struct {
		name, from, to string
		ok             bool
	}{
		{"reordered object", `"id":9007199254740993,"tier":"A"`, `"tier":"A","id":9007199254740993`, true},
		{"different large integer", "9007199254740993", "9007199254740992", false},
		{"different claim extension", `"locale":"en"`, `"locale":"de"`, false},
		{"missing claim extension", `,"profile":{"locale":"en"}`, "", false},
		{"added detail extension", `"type":"openid_credential"`, `"type":"openid_credential","extra":true`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := parseCredentialDetails(t, registry, strings.Replace(string(wire), tc.from, tc.to, 1))
			if err := registry.ValidateNarrowing(granted, candidate, nil); (err == nil) != tc.ok {
				t.Errorf("narrowing: %v", err)
			}
			if err := registry.ValidateGrant(parsed, candidate); (err == nil) != tc.ok {
				t.Errorf("consent: %v", err)
			}
		})
	}
}

func TestUnrelatedAuthorizationDetailsKeepTheirOwnFields(t *testing.T) {
	const unrelated = `{"type":"other","claims":{"description":"custom"},"credential_configuration_id":73,"LOCATIONS":"local convention"}`
	var d oid4vci.AuthorizationDetail
	if err := json.Unmarshal([]byte(unrelated), &d); err != nil {
		t.Fatal(err)
	}
	if d.Type != "other" || d.CredentialConfigurationID != "" || len(d.Claims) != 0 || string(d.AdditionalFields["credential_configuration_id"]) != "73" {
		t.Fatalf("%+v", d)
	}
	wire, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), `"claims":{"description":"custom"}`) || !strings.Contains(string(wire), `"LOCATIONS":"local convention"`) {
		t.Fatalf("unrelated object: %s", wire)
	}
	typed := oid4vci.AuthorizationDetail{Type: "other", Locations: []string{"https://example.com"}}
	wire, err = json.Marshal(typed)
	if err != nil || !strings.Contains(string(wire), `"locations":["https://example.com"]`) {
		t.Fatalf("constructed detail: %s, %v", wire, err)
	}
	typed.AdditionalFields = map[string]json.RawMessage{"locations": json.RawMessage(`42`)}
	if _, err := json.Marshal(typed); err == nil {
		t.Error("accepted two definitions of locations")
	}
	for _, bad := range []string{
		`{"Type":"other"}`, `{"type":"other","x":{"a":1,"a":2}}`,
		`{"type":"openid_credential","credential_configuration_id":"pid","Claims":[]}`,
		`{"type":"openid_credential","credential_configuration_id":"pid","claims":[{"Path":["name"]}]}`,
		`{"type":"openid_credential"}`,
	} {
		if err := json.Unmarshal([]byte(bad), &d); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
