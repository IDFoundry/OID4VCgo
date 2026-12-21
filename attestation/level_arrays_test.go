package attestation

import (
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
)

// OID4VCI 1.0 Appendix D.1 defines key_storage and user_authentication
// as "A non-empty array of case sensitive strings" when present: Parse
// refuses an empty one, as it refuses empty attested_keys, and still
// accepts an absent one, which claims no level.
func TestParse_RejectsEmptyLevelArrays(t *testing.T) {
	key := testKey(t)
	attested, err := AttestedKey(&testKey(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(payload string) string {
		t.Helper()
		compact, err := jose.Sign(jose.ES256, key, map[string]any{"typ": TypHeader}, []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}
	required := `"iat":1700000000,"attested_keys":[` + string(attested) + `]`

	for member, payload := range map[string]string{
		"key_storage":         `{` + required + `,"key_storage":[],"user_authentication":["iso_18045_high"]}`,
		"user_authentication": `{` + required + `,"key_storage":["iso_18045_high"],"user_authentication":[]}`,
	} {
		if _, err := Parse(sign(payload)); err == nil || !strings.Contains(err.Error(), member) {
			t.Errorf("%s = []: Parse = %v, want a refusal naming it", member, err)
		}
	}

	parsed, err := Parse(sign(`{` + required + `}`))
	if err != nil {
		t.Fatalf("Parse without the members: %v", err)
	}
	verified, err := parsed.Verify(&key.PublicKey, jose.ES256, VerifyOptions{})
	if err != nil || verified.KeyStorage != nil || verified.UserAuthentication != nil {
		t.Errorf("Verify = key_storage %v, user_authentication %v, %v; want neither and no error", verified.KeyStorage, verified.UserAuthentication, err)
	}
}
