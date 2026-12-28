package jwe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

// EncryptTo and DecryptWith are Encrypt and Decrypt for a key held as a
// key agreement key: what either encrypts, the other form of the same
// key decrypts.
func TestAgreementKeysAreTheSameRecipient(t *testing.T) {
	signingForm, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agreement, err := signingForm.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"vp_token":{"q":["x"]}}`)

	toAgreement, err := EncryptTo(agreement.PublicKey(), A256GCM, plaintext, EncryptOptions{KeyID: "k", Zip: DEF})
	if err != nil {
		t.Fatal(err)
	}
	toSigningForm, err := Encrypt(&signingForm.PublicKey, A128GCM, plaintext, EncryptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, compact := range map[string]string{"EncryptTo": toAgreement, "Encrypt": toSigningForm} {
		if got, err := DecryptWith(agreement, compact); err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("%s then DecryptWith = %q, %v", name, got, err)
		}
		if got, err := Decrypt(signingForm, compact); err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("%s then Decrypt = %q, %v", name, got, err)
		}
	}
	header, err := DecodeHeader(toAgreement)
	if err != nil || header["alg"] != "ECDH-ES" || header["enc"] != "A256GCM" || header["kid"] != "k" || header["zip"] != "DEF" {
		t.Errorf("EncryptTo's header = %v, %v", header, err)
	}

	other, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptWith(other, toAgreement); err == nil {
		t.Errorf("another key decrypted it: %q", got)
	}
}

// A recipient key is a P-256 key: no key, and a key on another curve,
// are refused before anything is encrypted or read.
func TestAgreementKeysMustBeP256(t *testing.T) {
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := EncryptTo(p256.PublicKey(), A128GCM, []byte("{}"), EncryptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*ecdh.PrivateKey{"no": nil}
	for name, curve := range map[string]ecdh.Curve{"a P-384": ecdh.P384(), "a P-521": ecdh.P521(), "an X25519": ecdh.X25519()} {
		if keys[name], err = curve.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	for name, key := range keys {
		var pub *ecdh.PublicKey
		if key != nil {
			pub = key.PublicKey()
		}
		if got, err := EncryptTo(pub, A128GCM, []byte("{}"), EncryptOptions{}); err == nil {
			t.Errorf("encrypted to %s key: %q", name, got)
		}
		if got, err := DecryptWith(key, compact); err == nil {
			t.Errorf("decrypted with %s key: %q", name, got)
		}
	}
	if _, err := EncryptTo(p256.PublicKey(), "A128CBC-HS256", []byte("{}"), EncryptOptions{}); err == nil {
		t.Error("encrypted with an enc this package doesn't support")
	}
	if _, err := EncryptTo(p256.PublicKey(), A128GCM, []byte("{}"), EncryptOptions{Zip: "GZIP"}); err == nil {
		t.Error("encrypted with a zip this package doesn't support")
	}
}

// DecryptWithLimits bounds the JWE and its inflated plaintext as
// DecryptLimits does, and refuses the same keys as DecryptWith.
func TestDecryptWithLimits(t *testing.T) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte("a"), 4096)
	compact, err := EncryptTo(key.PublicKey(), A128GCM, plaintext, EncryptOptions{Zip: DEF})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptWithLimits(key, compact, MaxCompactBytes, len(plaintext)); err != nil || !bytes.Equal(got, plaintext) {
		t.Errorf("within both limits: %d bytes, %v", len(got), err)
	}
	if _, err := DecryptWithLimits(key, compact, MaxCompactBytes, len(plaintext)-1); err == nil {
		t.Error("a plaintext over the inflation limit was returned")
	}
	if _, err := DecryptWithLimits(key, compact, len(compact)-1, len(plaintext)); err == nil {
		t.Error("a JWE over the size limit was read")
	}
	if _, err := DecryptWithLimits(nil, compact, MaxCompactBytes, len(plaintext)); err == nil {
		t.Error("decrypted with no key")
	}
	other, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptWithLimits(other, compact, MaxCompactBytes, len(plaintext)); err == nil {
		t.Error("decrypted with a P-384 key")
	}
}
