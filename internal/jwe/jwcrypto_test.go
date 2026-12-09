package jwe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// The generator in testdata encrypts to the recipient from RFC 7518 Appendix C.
func TestDecryptJWCrypto(t *testing.T) {
	data, err := os.ReadFile("testdata/jwcrypto.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		RecipientD string `json:"recipient_d"`
		Plaintext  string
		Vectors    map[Enc]map[string]string
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	d, err := base64.RawURLEncoding.DecodeString(fixture.RecipientD)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range []Enc{A128GCM, A192GCM, A256GCM} {
		for _, mode := range []string{"uncompressed", "DEF"} {
			t.Run(string(enc)+"/"+mode, func(t *testing.T) {
				compact := fixture.Vectors[enc][mode]
				header, err := DecodeHeader(compact)
				if err != nil {
					t.Fatal(err)
				}
				var zip any
				if mode == "DEF" {
					zip = mode
				}
				if header["alg"] != "ECDH-ES" || header["enc"] != string(enc) || header["zip"] != zip ||
					header["apu"] != "QWxpY2U" || header["apv"] != "Qm9i" {
					t.Fatalf("unexpected protected header: %v", header)
				}
				plain, err := Decrypt(key, compact)
				if err != nil {
					t.Fatal(err)
				}
				if string(plain) != fixture.Plaintext {
					t.Errorf("decrypted %q, want %q", plain, fixture.Plaintext)
				}
			})
		}
	}
}
