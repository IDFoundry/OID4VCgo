package oid4vci

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/idfoundry/oid4vcgo/internal/strictjson"
)

var credentialDetailNames = []string{"type", "credential_configuration_id", "credential_identifiers", "locations", "claims"}
var claimDescriptionNames = []string{"path", "mandatory", "display"}

type detailFields AuthorizationDetail
type descriptionFields ClaimsDescription
type detailType struct {
	Type string `json:"type"`
}

// UnmarshalJSON dispatches by the case-sensitive RFC 9396 type before
// interpreting credential-specific fields. Duplicate names at any depth
// and case variants of declared names are rejected by strictjson.
func (d *AuthorizationDetail) UnmarshalJSON(data []byte) error {
	var header detailType
	if err := strictjson.Unmarshal(data, &header); err != nil {
		return err
	}
	if header.Type == "" {
		return errors.New("authorization_details: type is required")
	}
	fields := detailFields{Type: header.Type}
	names := credentialDetailNames[:1]
	if header.Type == AuthorizationDetailsTypeOpenIDCredential {
		if err := strictjson.Unmarshal(data, &fields); err != nil {
			return err
		}
		if err := validateAuthorizationDetail(AuthorizationDetail(fields)); err != nil {
			return err
		}
		names = credentialDetailNames
	}
	additional, err := additionalMembers(data, names)
	if err != nil {
		return err
	}
	fields.AdditionalFields = additional
	*d = AuthorizationDetail(fields)
	return nil
}

// MarshalJSON preserves uninterpreted extension data for consent and token responses.
func (d AuthorizationDetail) MarshalJSON() ([]byte, error) {
	if d.Type != "" && d.Type != AuthorizationDetailsTypeOpenIDCredential {
		// A caller may also construct a foreign detail using the typed
		// members shared by its profile. Decoded foreign members live in
		// AdditionalFields and keep their original JSON types.
		fields := struct {
			detailFields
			ConfigurationID string `json:"credential_configuration_id,omitempty"`
		}{detailFields(d), d.CredentialConfigurationID}
		return marshalMembers(fields, credentialDetailNames[:1], d.AdditionalFields)
	}
	return marshalMembers(detailFields(d), credentialDetailNames, d.AdditionalFields)
}

// UnmarshalJSON retains optional claim description members alongside the
// typed fields of OpenID4VCI 1.0 Appendix B.
func (c *ClaimsDescription) UnmarshalJSON(data []byte) error {
	var fields descriptionFields
	if err := strictjson.Unmarshal(data, &fields); err != nil {
		return err
	}
	additional, err := additionalMembers(data, claimDescriptionNames)
	if err != nil {
		return err
	}
	fields.AdditionalFields = additional
	*c = ClaimsDescription(fields)
	return nil
}

// MarshalJSON includes the claim description's additional members.
func (c ClaimsDescription) MarshalJSON() ([]byte, error) {
	return marshalMembers(descriptionFields(c), claimDescriptionNames, c.AdditionalFields)
}

// additionalMembers is called after strictjson validated the complete object.
func additionalMembers(data []byte, known []string) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, err
	}
	for _, name := range known {
		delete(members, name)
	}
	if len(members) == 0 {
		return nil, nil
	}
	return members, nil
}

func marshalMembers(fields any, known []string, additional map[string]json.RawMessage) ([]byte, error) {
	encoded, err := json.Marshal(fields)
	if err != nil || len(additional) == 0 {
		return encoded, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &members); err != nil {
		return nil, err
	}
	for name, raw := range additional {
		_, present := members[name]
		if present || slices.ContainsFunc(known, func(k string) bool { return strings.EqualFold(name, k) }) {
			return nil, fmt.Errorf("extension member %q conflicts with a declared field", name)
		}
		members[name] = raw
	}
	return json.Marshal(members)
}

// extensionKey compares unordered JSON objects without rounding numbers.
// Unknown extensions have no narrowing semantics. Preserve their number
// spelling as well as values, accepting different whitespace and key order.
func extensionKey(fields map[string]json.RawMessage) (string, bool) {
	if len(fields) == 0 {
		return "", true
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return "", false
	}
	var obj map[string]any
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if err := decoder.Decode(&obj); err != nil {
		return "", false
	}
	b, err = json.Marshal(obj)
	return string(b), err == nil
}
