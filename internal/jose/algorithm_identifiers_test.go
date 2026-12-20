package jose

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// Ed25519's two identifiers, EdDSA (RFC 8037) and Ed25519 (RFC 9864),
// name one algorithm: a list naming either lists both, and a trusted
// key's algorithm is spelled as the header spells it when both name
// Ed25519. Any other algorithm is matched by name alone.
func TestEd25519IdentifiersAreOneAlgorithm(t *testing.T) {
	for _, list := range [][]string{{"EdDSA"}, {"Ed25519"}, {"ES256", "Ed25519"}} {
		for _, alg := range []Alg{EdDSA, Ed25519} {
			if !ListsSignatureAlg(list, alg) {
				t.Errorf("ListsSignatureAlg(%v, %s) = false", list, alg)
			}
		}
	}
	if ListsSignatureAlg([]string{"ES256"}, EdDSA) || ListsSignatureAlg([]string{"EdDSA"}, ES256) || ListsSignatureAlg(nil, Ed25519) {
		t.Error("ListsSignatureAlg matched an algorithm the list doesn't name")
	}

	for _, tc := range []struct {
		alg, header, want Alg
	}{
		{EdDSA, Ed25519, Ed25519},
		{Ed25519, EdDSA, EdDSA},
		{EdDSA, EdDSA, EdDSA},
		{Ed25519, Ed25519, Ed25519},
		{EdDSA, ES256, EdDSA},   // another algorithm: the key's holds, and Verify refuses the header
		{ES256, Ed25519, ES256}, // an ECDSA key has one identifier
		{ES256, "", ES256},
	} {
		header := map[string]any{}
		if tc.header != "" {
			header["alg"] = string(tc.header)
		}
		if got := AlgAsHeaderSpells(tc.alg, header); got != tc.want {
			t.Errorf("AlgAsHeaderSpells(%s, alg %q) = %s, want %s", tc.alg, tc.header, got, tc.want)
		}
	}
	if got := AlgAsHeaderSpells(EdDSA, nil); got != EdDSA {
		t.Errorf("AlgAsHeaderSpells(EdDSA, nil) = %s", got)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ header, want Alg }{{Ed25519, Ed25519}, {EdDSA, EdDSA}, {ES256, EdDSA}} {
		got, err := AlgForKeyAndHeader(pub, map[string]any{"alg": string(tc.header)})
		if err != nil || got != tc.want {
			t.Errorf("AlgForKeyAndHeader(ed25519, alg %q) = %s, %v; want %s", tc.header, got, err, tc.want)
		}
	}
	if _, err := AlgForKeyAndHeader(struct{}{}, map[string]any{"alg": "Ed25519"}); err == nil {
		t.Error("AlgForKeyAndHeader accepted an unsupported key type")
	}
}
