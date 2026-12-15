package proximity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The peer uses RFC 7748 §6.1's Alice key. It independently assembles
// SessionTranscriptBytes from the wire and derives both directions' keys.
func TestX25519ReaderWithDeviceSignature(t *testing.T) {
	peer, err := ecdh.X25519().NewPrivateKey(mustHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	if err != nil {
		t.Fatal(err)
	}
	public := mustHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	tagged := func(b []byte) cbor.Tag { return cbor.Tag{Number: 24, Content: b} }
	key := mustMarshal(t, map[int]any{1: 1, -1: 4, -2: public})
	security := mustMarshal(t, []any{1, tagged(key)})
	de, err := encodeQREngagement(security, make([]byte, 16), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewReaderSession(qrScheme+base64.RawURLEncoding.EncodeToString(de), devReader()...)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := r.Establishment(mDL, ageOver18)
	if err != nil {
		t.Fatal(err)
	}
	var establishment struct {
		Key  cbor.RawTag `cbor:"eReaderKey"`
		Data []byte      `cbor:"data"`
	}
	if err := cbor.Unmarshal(wire, &establishment); err != nil {
		t.Fatal(err)
	}
	var readerBytes []byte
	if establishment.Key.Number != 24 {
		t.Fatal("missing reader key tag")
	}
	if err := cbor.Unmarshal(establishment.Key.Content, &readerBytes); err != nil {
		t.Fatal(err)
	}
	var reader map[int]any
	if err := cbor.Unmarshal(readerBytes, &reader); err != nil {
		t.Fatal(err)
	}
	if len(reader) != 3 || reader[1] != uint64(1) || reader[-1] != uint64(4) {
		t.Fatalf("unexpected reader key %v", reader)
	}
	remote, err := ecdh.X25519().NewPublicKey(reader[-2].([]byte))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := peer.ECDH(remote)
	if err != nil {
		t.Fatal(err)
	}
	transcript := mustMarshal(t, tagged(mustMarshal(t, []any{tagged(de), tagged(readerBytes), nil})))
	if !bytes.Equal(transcript, r.SessionTranscriptBytes()) {
		t.Fatal("transcript differs from transmitted keys")
	}
	salt := sha256.Sum256(transcript)
	aead := func(info string) cipher.AEAD {
		k, err := hkdf.Key(sha256.New, secret, salt[:], info, 32)
		if err != nil {
			t.Fatal(err)
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			t.Fatal(err)
		}
		g, err := cipher.NewGCM(b)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	plaintext, err := aead("SKReader").Open(nil, mustHex(t, "000000000000000000000001"), establishment.Data, nil)
	if err != nil {
		t.Fatal(err)
	}
	reqs, err := ParseDeviceRequest(plaintext)
	if err != nil || len(reqs) != 1 {
		t.Fatalf("request: %v", err)
	}
	fx := issueFixture(t, mDL)
	response, err := BuildDeviceResponse(reqs[0], fx.issuerSigned, fx.deviceKey, transcript, [][2]string{{mDLNS, "age_over_18"}})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead("SKDevice").Seal(nil, mustHex(t, "000000000000000100000001"), response, nil)
	if _, err := r.Verify(t.Context(), mustMarshal(t, map[string]any{"data": ciphertext}), fx.roots, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestUnsupportedX448(t *testing.T) {
	key := mustMarshal(t, map[int]any{1: 1, -1: 5, -2: make([]byte, 56)})
	if _, err := decodeEDeviceKey(key); err == nil || !strings.Contains(err.Error(), "X448") {
		t.Fatalf("X448: %v", err)
	}
}
