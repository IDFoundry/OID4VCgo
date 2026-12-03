package sdjwtvc

import (
	"strings"
	"testing"

	"github.com/idfoundry/oid4vcgo/internal/jose"
)

func TestVerifyDigestWithNoDisclosures(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  any
		want HashAlg
	}{
		{"absent", nil, SHA256},
		{"sha-256", "sha-256", SHA256},
		{"sha-384", "sha-384", SHA384},
		{"sha-512", "sha-512", SHA512},
		{"unsupported", "sha-1", ""},
		{"wrong type", 256, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{"vct": "urn:example:degree"}
			if tc.alg != nil {
				payload["_sd_alg"] = tc.alg
			}
			got, err := PayloadHashAlg(payload, SHA384)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("PayloadHashAlg = %q, %v", got, err)
			}
			compact, pub := signRawSDJWT(t, payload)
			_, _, err = Verify(compact, pub, jose.ES256, VerifyOptions{RequireKeyBinding: KeyBindingNotRequired})
			if (err != nil) != (tc.want == "") {
				t.Errorf("Verify = %v, want accepted %t", err, tc.want != "")
			}
		})
	}
}

func TestOptionalKeyBindingSerialization(t *testing.T) {
	bare, pub := signRawSDJWT(t, map[string]any{"vct": "urn:example:degree"})
	pres, err := Parse(bare)
	if err != nil {
		t.Fatal(err)
	}
	holder := testKey(t)
	kb, err := NewKeyBindingJWT(holder, jose.ES256, pres, SHA256, KeyBindingClaims{Audience: "client", Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(typ, claims string) string {
		t.Helper()
		compact, err := jose.Sign(jose.ES256, holder, map[string]any{"typ": typ}, []byte(claims))
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}
	for _, tc := range []struct {
		name, compact string
		valid         bool
	}{
		{"bare", bare, true},
		{"with key binding", bare + kb, true},
		{"missing separator", strings.TrimSuffix(bare, "~"), false},
		{"unfinished component", bare + "unfinished", false},
		{"another JWT type", bare + sign("JWT", "{}"), false},
		{"non-object claims", bare + sign(KeyBindingTyp, "null"), false},
		{"missing signature", bare + kb[:strings.LastIndexByte(kb, '.')+1], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.compact)
			if (err == nil) != tc.valid {
				t.Errorf("Parse = %v, want valid %t", err, tc.valid)
			}
			_, _, err = Verify(tc.compact, pub, jose.ES256, VerifyOptions{RequireKeyBinding: KeyBindingNotRequired})
			if (err == nil) != tc.valid {
				t.Errorf("Verify = %v, want valid %t", err, tc.valid)
			}
		})
	}
}
