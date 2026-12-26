package walletprovider

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
)

// A key is written as it was when bodies carried it as raw JSON:
// jwk.JWK's members, and none of wireJWK's others.
func TestWireJWKKeepsTheWireFormat(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, pub := range []any{&ec.PublicKey, ed} {
		k, err := marshalKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(keyAttestationRequestBody{InstanceKey: wireJWK{JWK: k.jwk}, Keys: []wireJWK{{JWK: k.jwk}}, Challenge: "c"})
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(struct {
			InstanceKey json.RawMessage   `json:"instance_key"`
			Challenge   string            `json:"challenge"`
			Keys        []json.RawMessage `json:"keys"`
			Evidence    []evidenceBody    `json:"evidence"`
		}{k.json, "c", []json.RawMessage{k.json}, nil})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%T: written as %s, was %s", pub, got, want)
		}
	}
}

// A request's keys are public: a private or symmetric key parameter in
// one (every private-class parameter of IANA's JSON Web Key Parameters
// registry) is refused whatever it holds, in each body that carries a
// key, while the public parameters RFC 7517 §4 registers are taken.
func TestWireJWKRefusesPrivateMembers(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// keys decodes body, a request carrying key, and returns its keys'
	// public halves as the handlers take them.
	bodies := map[string]func(key string) error{
		"registration_key": func(key string) error {
			var req registerRequestBody
			if err := decodeStrict(fmt.Appendf(nil, `{"challenge":"c","registration_key":%s,"evidence":{"kind":"k","data":"e30"}}`, key), &req, bodyTokens(1)); err != nil {
				return err
			}
			_, err := req.RegistrationKey.public()
			return err
		},
		"wallet attestation instance_key": func(key string) error {
			var req walletAttestationRequestBody
			if err := decodeStrict(fmt.Appendf(nil, `{"client_id":"wallet","instance_key":%s}`, key), &req, bodyTokens(1)); err != nil {
				return err
			}
			_, err := req.InstanceKey.public()
			return err
		},
		"key attestation instance_key": func(key string) error {
			var req keyAttestationRequestBody
			if err := decodeStrict(fmt.Appendf(nil, `{"instance_key":%s,"challenge":"c","keys":[],"evidence":[]}`, key), &req, bodyTokens(1)); err != nil {
				return err
			}
			_, err := req.InstanceKey.public()
			return err
		},
		"keys": func(key string) error {
			var req keyAttestationRequestBody
			if err := decodeStrict(fmt.Appendf(nil, `{"instance_key":%s,"challenge":"c","keys":[%s],"evidence":[]}`, publicJWK(t, ed), key), &req, bodyTokens(1)); err != nil {
				return err
			}
			_, err := req.Keys[0].public()
			return err
		},
	}
	for _, pub := range []any{&ec.PublicKey, ed} {
		public := publicJWK(t, pub)
		with := func(member string) string { return public[:len(public)-1] + "," + member + "}" }
		for name, decode := range bodies {
			for _, key := range []string{public, with(`"kid":"k","use":"sig","alg":"ES256","key_ops":["verify"],"ext":true`)} {
				if err := decode(key); err != nil {
					t.Errorf("%s: %T as %s: %v", name, pub, key, err)
				}
			}
			for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"} {
				for _, value := range []string{`"AA"`, `""`, "null", "[]"} {
					if err := decode(with(`"` + member + `":` + value)); err == nil {
						t.Errorf("%s: took a %T with %q: %s", name, pub, member, value)
					}
				}
			}
		}
	}
}

// publicJWK is pub as the JSON of its public JWK.
func publicJWK(t *testing.T, pub any) string {
	t.Helper()
	k, err := marshalKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(k.json)
}
