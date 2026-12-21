package sdjwtvc

import (
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
)

// RFC 9901 §4.1 item 7: the payload "MUST NOT contain the claims _sd or
// ... except for the purpose of conveying digests", and "..." conveys
// one only as the single key of an object that is an array element
// (§4.2.4.2). An object property named "..." is refused, in the payload
// and in a disclosed value, rather than kept as a claim literally named
// "..."; as an array element's single key it resolves as before.
func TestResolveDisclosures_RefusesEllipsisObjectProperty(t *testing.T) {
	elem, err := NewArrayElementDisclosure("elem")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := elem.Digest(SHA256)
	if err != nil {
		t.Fatal(err)
	}
	nested, err := NewObjectDisclosure("inner", map[string]any{"...": digest})
	if err != nil {
		t.Fatal(err)
	}
	nestedDigest, err := nested.Digest(SHA256)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		payload     map[string]any
		disclosures []Disclosure
	}{
		"at the top level":                       {map[string]any{"...": digest}, []Disclosure{elem}},
		"as a nested property":                   {map[string]any{"foo": map[string]any{"...": digest}}, []Disclosure{elem}},
		"without its disclosure":                 {map[string]any{"foo": map[string]any{"...": digest}}, nil},
		"beside another key in an array element": {map[string]any{"arr": []any{map[string]any{"...": digest, "x": 1}}}, []Disclosure{elem}},
		"in a disclosed value":                   {map[string]any{"_sd": []any{nestedDigest}}, []Disclosure{nested, elem}},
	} {
		if _, err := ResolveDisclosures(tc.payload, SHA256, tc.disclosures); err == nil || !strings.Contains(err.Error(), `"..."`) {
			t.Errorf("%s: ResolveDisclosures = %v, want a refusal naming \"...\"", name, err)
		}
	}

	got, err := ResolveDisclosures(map[string]any{"arr": []any{map[string]any{"...": digest}}}, SHA256, []Disclosure{elem})
	if err != nil {
		t.Fatalf("as an array element: %v", err)
	}
	if arr, _ := got["arr"].([]any); len(arr) != 1 || arr[0] != "elem" {
		t.Errorf("arr = %v, want [elem]", got["arr"])
	}
}

// Verify refuses an Issuer-signed JWT whose payload carries one.
func TestVerify_RefusesEllipsisObjectProperty(t *testing.T) {
	sdjwt, key := signRawSDJWT(t, map[string]any{"vct": "urn:example:vct", "foo": map[string]any{"...": "AAAA"}})
	_, _, err := Verify(sdjwt, key, jose.ES256, VerifyOptions{RequireKeyBinding: KeyBindingNotRequired})
	if err == nil || !strings.Contains(err.Error(), `"..."`) {
		t.Errorf("Verify = %v, want a refusal naming \"...\"", err)
	}
}
