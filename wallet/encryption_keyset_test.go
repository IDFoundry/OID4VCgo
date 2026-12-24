package wallet_test

import (
	"encoding/json"
	"strings"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/testjwk"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// issuerMetadataJSON is Credential Issuer Metadata offering request
// encryption to keys, as an issuer serves it.
func issuerMetadataJSON(required bool, keys ...json.RawMessage) []byte {
	parts := make([]string, len(keys))
	for i, key := range keys {
		parts[i] = string(key)
	}
	doc := `{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential",` +
		`"credential_configurations_supported":{},` +
		`"credential_request_encryption":{"jwks":{"keys":[` + strings.Join(parts, ",") + `]},"enc_values_supported":["A256GCM"],"encryption_required":false}}`
	if required {
		doc = strings.Replace(doc, `"encryption_required":false`, `"encryption_required":true`, 1)
	}
	return []byte(doc)
}

// The Credential Issuer's request encryption key set, as served, may
// list keys and entries the Wallet can't use before the one it can
// (RFC 7517 §5): the request is encrypted to that one. With none it
// can use, encryption the issuer requires is an error, and encryption
// it only offers is left out.
func TestEncryptionFromMetadata_UnusableKeysInTheSet(t *testing.T) {
	entry, err := oid4vci.NewEncryptionJWK(&testP256Key(t).PublicKey, "recipient", jwe.ECDHES)
	if err != nil {
		t.Fatal(err)
	}
	usable, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	var unreadable []json.RawMessage
	for _, raw := range testjwk.Unreadable() {
		unreadable = append(unreadable, raw)
	}
	for _, use := range []string{"sig", "enc", ""} {
		others := append(testjwk.Unusable(use), unreadable...)
		t.Run("use "+use, func(t *testing.T) {
			meta, err := oid4vci.DecodeMetadata(issuerMetadataJSON(true, append(others, usable)...))
			if err != nil {
				t.Fatalf("DecodeMetadata: %v", err)
			}
			req, _, err := wallet.EncryptionFromMetadata(meta)
			if err != nil || req == nil {
				t.Fatalf("EncryptionFromMetadata = %v, %v; want request encryption", req, err)
			}
			var chosen oid4vci.JWK
			if err := json.Unmarshal(req.RecipientJWK, &chosen); err != nil || chosen.Kid != "recipient" {
				t.Errorf("encrypts to %s (%v), want the usable key", req.RecipientJWK, err)
			}
		})
		t.Run("use "+use+", none usable", func(t *testing.T) {
			meta, err := oid4vci.DecodeMetadata(issuerMetadataJSON(true, others...))
			if err != nil {
				t.Fatalf("DecodeMetadata: %v", err)
			}
			if _, _, err := wallet.EncryptionFromMetadata(meta); err == nil {
				t.Error("required encryption with no usable key was accepted")
			}
			meta, err = oid4vci.DecodeMetadata(issuerMetadataJSON(false, others...))
			if err != nil {
				t.Fatalf("DecodeMetadata: %v", err)
			}
			if req, resp, err := wallet.EncryptionFromMetadata(meta); req != nil || resp != nil || err != nil {
				t.Errorf("optional encryption with no usable key = %v, %v, %v; want none", req, resp, err)
			}
		})
	}
}
