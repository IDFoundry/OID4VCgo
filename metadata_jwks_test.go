package oid4vci_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testjwk"
)

// metadataWithKeySet is Credential Issuer Metadata whose
// credential_request_encryption.jwks is jwks.
func metadataWithKeySet(jwks string) []byte {
	return []byte(`{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential",` +
		`"credential_configurations_supported":{},` +
		`"credential_request_encryption":{"jwks":` + jwks + `,"enc_values_supported":["A256GCM"],"encryption_required":true}}`)
}

func keySet(entries ...json.RawMessage) string {
	parts := make([]string, len(entries))
	for i, entry := range entries {
		parts[i] = string(entry)
	}
	return `{"keys":[` + strings.Join(parts, ",") + `]}`
}

// A Credential Issuer's request encryption key set may hold keys this
// package can't use, and entries it can't read, beside one it can (RFC
// 7517 §5). The first stay in the decoded set, for PublicKey to refuse;
// the second are left out; neither fails the metadata.
func TestDecodeMetadata_RequestEncryptionKeySet(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := oid4vci.NewEncryptionJWK(&priv.PublicKey, "recipient", oid4vci.ECDHES)
	if err != nil {
		t.Fatal(err)
	}
	usable, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(t *testing.T, jwks string) []oid4vci.JWK {
		t.Helper()
		meta, err := oid4vci.DecodeMetadata(metadataWithKeySet(jwks))
		if err != nil {
			t.Fatalf("DecodeMetadata: %v", err)
		}
		return meta.CredentialRequestEncryption.JWKS.Keys
	}

	for _, use := range []string{"sig", "enc", ""} {
		t.Run("unusable keys, use "+use, func(t *testing.T) {
			unusable := testjwk.Unusable(use)
			keys := decode(t, keySet(append(unusable, usable)...))
			if len(keys) != len(unusable)+1 {
				t.Fatalf("decoded %d keys, want every one of %d", len(keys), len(unusable)+1)
			}
			for _, k := range keys[:len(unusable)] {
				if k.Kid == "" {
					t.Errorf("an unusable key lost its kid: %+v", k)
				}
				if _, err := k.PublicKey(); err == nil && k.Alg == oid4vci.ECDHES {
					t.Errorf("key %q reads as a usable ECDH-ES key", k.Kid)
				}
			}
			if got, err := keys[len(unusable)].PublicKey(); err != nil || !priv.PublicKey.Equal(got) {
				t.Errorf("the usable key: %v", err)
			}
		})
	}
	for name, unreadable := range testjwk.Unreadable() {
		t.Run("unreadable entry, "+name, func(t *testing.T) {
			keys := decode(t, keySet(unreadable, usable, unreadable))
			if len(keys) != 1 || keys[0].Kid != "recipient" {
				t.Errorf("decoded %+v, want the usable key alone", keys)
			}
		})
	}
	t.Run("nothing readable", func(t *testing.T) {
		if keys := decode(t, keySet(testjwk.Unreadable()["a string"])); keys == nil || len(keys) != 0 {
			t.Errorf("decoded %+v, want an empty set", keys)
		}
		if keys := decode(t, `{"keys":[]}`); keys == nil || len(keys) != 0 {
			t.Errorf("an empty set decoded as %+v", keys)
		}
	})

	// Private key material fails the whole set, in a key that is
	// otherwise read and in one that isn't.
	for name, jwks := range map[string]string{
		"a private EC key":                      keySet(usable, json.RawMessage(`{"kty":"EC","crv":"P-256","kid":"private","x":"AA","y":"AA","d":"AA"}`)),
		"a symmetric key":                       keySet(json.RawMessage(`{"kty":"oct","kid":"secret","k":"AA"}`), usable),
		"a private member, null":                keySet(usable, json.RawMessage(`{"kty":"FUTURE","kid":"null-d","d":null}`)),
		"a private member beside an unread one": keySet(usable, json.RawMessage(`{"kty":"FUTURE","kid":"unread","x":7,"d":"AA"}`)),
		"a private member under another case":   keySet(usable, json.RawMessage(`{"kty":"FUTURE","kid":"case","D":"AA"}`)),
		"not a key set":                         `[` + string(usable) + `]`,
		"keys isn't an array":                   `{"keys":{"recipient":` + string(usable) + `}}`,
		"a member named twice":                  keySet(usable, json.RawMessage(`{"kty":"FUTURE","kid":"a","kid":"b"}`)),
	} {
		t.Run("refused, "+name, func(t *testing.T) {
			if _, err := oid4vci.DecodeMetadata(metadataWithKeySet(jwks)); err == nil {
				t.Error("DecodeMetadata accepted it")
			}
		})
	}
}
