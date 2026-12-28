// Package testjwk holds entries of a JWK Set that nothing can use, for
// tests of the code that picks a key out of another party's set. RFC
// 7517 §5 has a consumer ignore the keys of a set that it doesn't
// understand, so each of these is to be passed over for the usable key
// beside it.
package testjwk

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"testing"
)

// rsaModulus and the EC coordinates are RFC 7517 Appendix A.1's
// example keys.
const (
	rsaModulus = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
	ecX        = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"
	ecY        = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
)

// Unusable returns five well-formed JWKs that no implementation can
// use, in the shapes the OpenID Foundation conformance suite publishes
// beside its own keys (its AddUnusableKeysToServerPublicJwks
// condition): a post-quantum-shaped key of a parameter set that doesn't
// exist, a key of a made-up key type, an RSA key and a P-256 key each
// for an algorithm that doesn't exist, and an EC key on a curve that
// doesn't exist. Each has "use" as its use, or no such member when use
// is "": a reader that goes by use alone never looks at the rest.
func Unusable(use string) []json.RawMessage {
	keys := []map[string]any{
		{"kty": "AKP", "alg": "ML-DSA-9999", "kid": "unusable-pq-key", "pub": "Z0FOY29uZm9ybWFuY2UtdGVzdC1wbGFjZWhvbGRlci1wdWJsaWMta2V5"},
		{"kty": "OIDF-CONFORMANCE-UNSUPPORTED", "alg": "OIDF-CONFORMANCE-UNSUPPORTED", "kid": "unusable-unknown-kty-key"},
		{"kty": "RSA", "alg": "RS9999", "kid": "unusable-rsa-unknown-alg-key", "n": rsaModulus, "e": "AQAB"},
		{"kty": "EC", "crv": "P-256", "alg": "ES9999", "kid": "unusable-ec-unknown-alg-key", "x": ecX, "y": ecY},
		{"kty": "EC", "crv": "P-9999", "kid": "unusable-ec-unknown-crv-key", "x": ecX, "y": ecY},
	}
	out := make([]json.RawMessage, len(keys))
	for i, key := range keys {
		if use != "" {
			key["use"] = use
		}
		raw, err := json.Marshal(key)
		if err != nil {
			panic(fmt.Sprintf("testjwk: %v", err))
		}
		out[i] = raw
	}
	return out
}

// Unreadable returns entries that aren't JWKs a typed reader can
// decode, by what is wrong with each: a member of another JSON type
// than a registered key type gives it, as a key type yet to come might,
// or an entry that isn't an object at all.
func Unreadable() map[string]json.RawMessage {
	return map[string]json.RawMessage{
		"x is an object":      json.RawMessage(`{"kty":"FUTURE","kid":"object-x","use":"enc","x":{"nested":true}}`),
		"x is a number":       json.RawMessage(`{"kty":"EC","crv":"P-256","kid":"numeric-x","use":"enc","x":7,"y":"` + ecY + `"}`),
		"key_ops is a string": json.RawMessage(`{"kty":"FUTURE","kid":"string-key-ops","key_ops":"deriveKey"}`),
		"kid is a number":     json.RawMessage(`{"kty":"FUTURE","kid":7}`),
		"alg is a number":     json.RawMessage(`{"kty":"FUTURE","kid":"numeric-alg","alg":7}`),
		"a string":            json.RawMessage(`"a key"`),
		"a number":            json.RawMessage(`7`),
		"an array":            json.RawMessage(`[]`),
		"null":                json.RawMessage(`null`),
	}
}

// Agreement is pub as the key agreement key a response encryption field
// takes: the same point.
func Agreement(t testing.TB, pub *ecdsa.PublicKey) *ecdh.PublicKey {
	t.Helper()
	key, err := pub.ECDH()
	if err != nil {
		t.Fatalf("testjwk: %v", err)
	}
	return key
}

// AgreementKey is key as a key agreement key: the same scalar.
func AgreementKey(t testing.TB, key *ecdsa.PrivateKey) *ecdh.PrivateKey {
	t.Helper()
	agreement, err := key.ECDH()
	if err != nil {
		t.Fatalf("testjwk: %v", err)
	}
	return agreement
}
