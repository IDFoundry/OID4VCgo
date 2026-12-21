package jwk

import (
	"encoding/base64"
	"math/big"
	"testing"
)

// A JWK that isn't a valid key has no thumbprint: Thumbprint decodes
// the key first, as PublicKey does, and fails as it fails, rather than
// hashing the raw members into a digest no key has. A valid key's
// thumbprint is RFC 7638's, unchanged (TestThumbprintEC256KnownAnswer's
// own cross-checked value).
func TestThumbprintRejectsInvalidKey(t *testing.T) {
	valid := JWK{
		Kty: "EC", Crv: "P-256",
		X: "2Tyl8GNWQ2AvlGyN1fuOAxJJgjPZoGUaPaWN3PDKT24",
		Y: "50Bc7ATi3wJAZHoLpYaiJADdjrZQ5vgbdUDRMciX3vQ",
	}
	const want = "-_J6uf9LweGjx5PbUVEAKEwOqF5LBkEg1nOCOv2BNLg"

	y, err := base64.RawURLEncoding.DecodeString(valid.Y)
	if err != nil {
		t.Fatal(err)
	}
	offCurve := valid
	offCurve.Y = base64.RawURLEncoding.EncodeToString(new(big.Int).Add(new(big.Int).SetBytes(y), big.NewInt(1)).FillBytes(make([]byte, 32)))
	short := valid
	short.X = valid.X[:40] // 30 bytes, not P-256's 32
	identity := JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))}

	for name, k := range map[string]JWK{
		"a point off the curve":       offCurve,
		"a short coordinate":          short,
		"a small-order Ed25519 point": identity,
		"an unsupported curve":        {Kty: "EC", Crv: "secp256k1", X: valid.X, Y: valid.Y},
		"an unsupported kty":          {Kty: "RSA"},
	} {
		if _, err := k.PublicKey(); err == nil {
			t.Fatalf("%s: the fixture decodes as a key", name)
		}
		if got, err := k.Thumbprint(); err == nil {
			t.Errorf("%s: Thumbprint = %s, want an error", name, got)
		}
	}

	got, err := valid.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint of the valid key: %v", err)
	}
	if got != want {
		t.Errorf("Thumbprint = %q, want %q", got, want)
	}
}
