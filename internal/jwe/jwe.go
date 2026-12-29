package jwe

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/b64url"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// Alg identifies a JWE key management algorithm this package supports.
// Alg, Enc and Zip are the root package's types, where this module's
// callers name them.
type Alg = oid4vci.JWEAlg

// ECDHES is Direct Key Agreement using ECDH-ES (RFC 7518 §4.6): the
// content encryption key is derived directly from the ECDH shared
// secret via the Concat KDF, with no separate wrapped-key segment.
const ECDHES Alg = "ECDH-ES"

// Enc identifies a JWE content encryption algorithm this package
// supports — all AES-GCM (RFC 7518 §5.3), varying only in key size.
type Enc = oid4vci.JWEEnc

const (
	A128GCM Enc = "A128GCM"
	A192GCM Enc = "A192GCM"
	A256GCM Enc = "A256GCM"
)

// ContentEncryptionPreference lists the supported content encryption algorithms
// in the order the wallet selects them.
func ContentEncryptionPreference() []Enc {
	return []Enc{A256GCM, A192GCM, A128GCM}
}

// Zip identifies a JWE compression algorithm this package supports.
type Zip = oid4vci.JWEZip

// DEF is raw DEFLATE (RFC 1951, no zlib/gzip wrapper) — RFC 7516's
// only registered "zip" value.
const DEF Zip = "DEF"

// b64 is RFC 7515 §2 base64url: any byte outside its alphabet, line
// breaks included, and non-zero trailing bits (RFC 4648 §3.5) are
// refused, so one value has one encoding.
var b64 b64url.Encoding

// MaxCompactBytes bounds how large a compact JWE Decrypt/DecodeHeader
// will attempt to parse, to avoid doing unbounded base64url-decode and
// JSON-unmarshal work on attacker-supplied input before decryption is
// even attempted — the same "unbounded work on unauthenticated input"
// concern maxInflatedSize guards on the decrypted *plaintext* side,
// just one step earlier, on the ciphertext itself. Sized generously
// for this repo's own real payloads (an encrypted VP token or
// credential request/response); a caller whose accepted input can
// legitimately scale beyond it should call DecryptMax/DecodeHeaderMax
// with its own configured ceiling instead.
const MaxCompactBytes = 1 << 20 // 1 MiB

const (
	gcmIVSize  = 12 // RFC 7518 §5.3: a 96-bit IV.
	gcmTagSize = 16 // RFC 7518 §5.3: a full 128-bit authentication tag.
)

func encKeyLen(enc Enc) (int, error) {
	switch enc {
	case A128GCM:
		return 16, nil
	case A192GCM:
		return 24, nil
	case A256GCM:
		return 32, nil
	default:
		return 0, errors.New("jwe: unsupported enc")
	}
}

// EncryptOptions configures Encrypt.
type EncryptOptions struct {
	// Zip, when set, compresses the payload (RFC 7516's own "zip")
	// before encryption. Only DEF is supported.
	Zip Zip

	// KeyID, when set, is echoed into the JWE header's own "kid" — the
	// recipient public key's own key ID, per OID4VCI 1.0 §10's "If the
	// selected public key contains a kid parameter, the JWE MUST
	// include the same value in the kid JWE Header Parameter."
	KeyID string
}

// Encrypt encrypts payload for recipientPub — a P-256 EC public key —
// using ECDH-ES key agreement (RFC 7518 §4.6) with a fresh ephemeral
// key pair, and enc content encryption (RFC 7518 §5.3), producing JWE
// Compact Serialization (RFC 7516 §7.1):
// header.<empty>.iv.ciphertext.tag — the second segment (JWE Encrypted
// Key) is always empty, since ECDH-ES Direct Key Agreement derives the
// content encryption key itself rather than wrapping one.
func Encrypt(recipientPub *ecdsa.PublicKey, enc Enc, payload []byte, opts EncryptOptions) (string, error) {
	if _, err := encKeyLen(enc); err != nil {
		return "", err
	}
	if opts.Zip != "" && opts.Zip != DEF {
		return "", fmt.Errorf("jwe: unsupported zip %q", opts.Zip)
	}
	if recipientPub == nil || recipientPub.Curve != elliptic.P256() {
		return "", errors.New("jwe: the recipient key must be an EC P-256 key")
	}
	recipientECDH, err := recipientPub.ECDH()
	if err != nil {
		return "", fmt.Errorf("jwe: recipient public key: %w", err)
	}
	return EncryptTo(recipientECDH, enc, payload, opts)
}

// EncryptTo is Encrypt for a recipient key held as a key agreement key:
// the same P-256 point, and the same JWE.
func EncryptTo(recipientECDH *ecdh.PublicKey, enc Enc, payload []byte, opts EncryptOptions) (string, error) {
	keyLen, err := encKeyLen(enc)
	if err != nil {
		return "", err
	}
	if opts.Zip != "" && opts.Zip != DEF {
		return "", fmt.Errorf("jwe: unsupported zip %q", opts.Zip)
	}
	if recipientECDH == nil || recipientECDH.Curve() != ecdh.P256() {
		return "", errors.New("jwe: the recipient key must be an EC P-256 key")
	}
	ephemeralPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("jwe: generate ephemeral key: %w", err)
	}
	z, err := ephemeralPriv.ECDH(recipientECDH)
	if err != nil {
		return "", fmt.Errorf("jwe: ecdh: %w", err)
	}
	cek, err := concatKDF(z, string(enc), nil, nil, keyLen)
	if err != nil {
		return "", err
	}

	header := map[string]any{
		"alg": string(ECDHES),
		"enc": string(enc),
		"epk": jwkFromECDHPublicKey(ephemeralPriv.PublicKey()),
	}
	if opts.KeyID != "" {
		header["kid"] = opts.KeyID
	}
	if opts.Zip != "" {
		header["zip"] = string(opts.Zip)
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jwe: marshal header: %w", err)
	}
	encHeader := b64.EncodeToString(headerJSON)

	plaintext := payload
	if opts.Zip == DEF {
		plaintext, err = deflate(payload)
		if err != nil {
			return "", err
		}
	}

	gcm, err := newGCM(cek)
	if err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nil, plaintext, []byte(encHeader)) //nolint:gosec // G407: NewGCMWithRandomNonce's Seal takes a nil nonce and draws a random one
	iv := sealed[:gcmIVSize]
	ciphertext, tag := sealed[gcmIVSize:len(sealed)-gcmTagSize], sealed[len(sealed)-gcmTagSize:]

	return strings.Join([]string{
		encHeader,
		"",
		b64.EncodeToString(iv),
		b64.EncodeToString(ciphertext),
		b64.EncodeToString(tag),
	}, "."), nil
}

// Decrypt decrypts a JWE Compact Serialization produced by Encrypt
// (ECDH-ES + AES-GCM only — see the package doc comment), using priv,
// the recipient's own P-256 private key, to redo the ECDH-ES key
// agreement against the sender's ephemeral public key conveyed in the
// header's own "epk". It rejects a compact string larger than
// MaxCompactBytes; use DecryptMax for a caller that needs a different
// ceiling.
func Decrypt(priv *ecdsa.PrivateKey, compact string) ([]byte, error) {
	return DecryptMax(priv, compact, MaxCompactBytes)
}

// DecryptMax is Decrypt with an explicit size ceiling, in bytes,
// instead of MaxCompactBytes.
func DecryptMax(priv *ecdsa.PrivateKey, compact string, maxBytes int) ([]byte, error) {
	return DecryptLimits(priv, compact, maxBytes, maxInflatedSize)
}

// DecryptLimits is DecryptMax that also bounds a "zip":"DEF"
// plaintext's decompressed size at maxInflated bytes — for a caller
// whose plaintext can't legitimately exceed a known size, so a small
// compressed payload can't make it allocate far more.
func DecryptLimits(priv *ecdsa.PrivateKey, compact string, maxBytes, maxInflated int) ([]byte, error) {
	return DecryptWithAgreement(compact, maxBytes, maxInflated, func(peer *ecdh.PublicKey) ([]byte, error) {
		if priv == nil {
			return nil, errors.New("jwe: missing recipient private key")
		}
		key, err := priv.ECDH()
		if err != nil {
			return nil, err
		}
		return key.ECDH(peer)
	})
}

// DecryptWith is Decrypt for a recipient key held as a key agreement
// key: the same P-256 scalar, and the same plaintext.
func DecryptWith(priv *ecdh.PrivateKey, compact string) ([]byte, error) {
	return DecryptWithLimits(priv, compact, MaxCompactBytes, maxInflatedSize)
}

// DecryptWithLimits is DecryptWith with DecryptLimits' bounds on the
// JWE's size and on its plaintext's decompressed size.
func DecryptWithLimits(priv *ecdh.PrivateKey, compact string, maxBytes, maxInflated int) ([]byte, error) {
	if priv == nil || priv.Curve() != ecdh.P256() {
		return nil, errors.New("jwe: the recipient key must be an EC P-256 key")
	}
	return DecryptWithAgreement(compact, maxBytes, maxInflated, priv.ECDH)
}

// DecryptWithKey is DecryptWith for a recipient key that may be held
// outside this process, in a hardware module, say: all it's asked for is
// its key agreement with the sender's ephemeral key.
func DecryptWithKey(key ecdh.KeyExchanger, compact string) ([]byte, error) {
	if key == nil || key.Curve() != ecdh.P256() {
		return nil, errors.New("jwe: the recipient key must be an EC P-256 key")
	}
	return DecryptWithAgreement(compact, MaxCompactBytes, maxInflatedSize, key.ECDH)
}

// DecryptWithAgreement verifies a compact JWE using the recipient's P-256
// agreement operation. Header, KDF, AEAD and inflation rules are common to
// software and opaque keys.
func DecryptWithAgreement(compact string, maxBytes, maxInflated int, agree func(*ecdh.PublicKey) ([]byte, error)) ([]byte, error) {
	if len(compact) > maxBytes {
		return nil, fmt.Errorf("jwe: compact JWE is %d bytes, exceeds the %d byte limit", len(compact), maxBytes)
	}
	header, encHeader, ivB64, ctB64, tagB64, err := splitCompact(compact)
	if err != nil {
		return nil, err
	}

	if algStr, _ := header["alg"].(string); algStr != string(ECDHES) {
		return nil, errors.New("jwe: unsupported alg")
	}
	encStr, _ := header["enc"].(string)
	keyLen, err := encKeyLen(Enc(encStr))
	if err != nil {
		return nil, err
	}

	senderPub, err := decodeEPK(header)
	if err != nil {
		return nil, err
	}
	apu, err := decodePartyInfo(header, "apu")
	if err != nil {
		return nil, err
	}
	apv, err := decodePartyInfo(header, "apv")
	if err != nil {
		return nil, err
	}
	iv, err := b64.DecodeString(ivB64)
	if err != nil {
		return nil, fmt.Errorf("jwe: decode iv: %w", err)
	}
	if len(iv) != gcmIVSize {
		return nil, fmt.Errorf("jwe: iv has unexpected length %d, want %d", len(iv), gcmIVSize)
	}
	ciphertext, err := b64.DecodeString(ctB64)
	if err != nil {
		return nil, fmt.Errorf("jwe: decode ciphertext: %w", err)
	}
	tag, err := b64.DecodeString(tagB64)
	if err != nil {
		return nil, fmt.Errorf("jwe: decode tag: %w", err)
	}
	if len(tag) != gcmTagSize {
		return nil, fmt.Errorf("jwe: tag has unexpected length %d, want %d", len(tag), gcmTagSize)
	}
	z, err := agree(senderPub)
	if err != nil {
		return nil, fmt.Errorf("jwe: ecdh: %w", err)
	}
	if len(z) != 32 {
		return nil, errors.New("jwe: P-256 agreement must return 32 bytes")
	}
	cek, err := concatKDF(z, encStr, apu, apv, keyLen)
	if err != nil {
		return nil, err
	}

	gcm, err := newGCM(cek)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, 0, len(iv)+len(ciphertext)+len(tag))
	sealed = append(sealed, iv...)
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	plaintext, err := gcm.Open(nil, nil, sealed, []byte(encHeader))
	if err != nil {
		return nil, fmt.Errorf("jwe: decrypt: %w", err)
	}

	if zipStr, _ := header["zip"].(string); zipStr != "" {
		if zipStr != string(DEF) {
			return nil, errors.New("jwe: unsupported zip")
		}
		plaintext, err = inflate(plaintext, maxInflated)
		if err != nil {
			return nil, err
		}
	}
	return plaintext, nil
}

// DecodeHeader decodes a JWE Compact Serialization's own header
// without decrypting anything — for a caller that needs to read "kid"
// to resolve which private key to decrypt with before calling Decrypt.
// It rejects a compact string larger than MaxCompactBytes; use
// DecodeHeaderMax for a caller that needs a different ceiling.
func DecodeHeader(compact string) (map[string]any, error) {
	return DecodeHeaderMax(compact, MaxCompactBytes)
}

// DecodeHeaderMax is DecodeHeader with an explicit size ceiling, in
// bytes, instead of MaxCompactBytes.
func DecodeHeaderMax(compact string, maxBytes int) (map[string]any, error) {
	if len(compact) > maxBytes {
		return nil, fmt.Errorf("jwe: compact JWE is %d bytes, exceeds the %d byte limit", len(compact), maxBytes)
	}
	header, _, _, _, _, err := splitCompact(compact)
	return header, err
}

func splitCompact(compact string) (header map[string]any, encHeader, iv, ciphertext, tag string, err error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 5 {
		return nil, "", "", "", "", fmt.Errorf("jwe: not a compact JWE (expected 5 parts, got %d)", len(parts))
	}
	if parts[1] != "" {
		return nil, "", "", "", "", fmt.Errorf("jwe: encrypted key segment must be empty for ECDH-ES direct key agreement")
	}
	raw, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, "", "", "", "", fmt.Errorf("jwe: decode header: %w", err)
	}
	// strictjson: a Header Parameter named twice is refused (RFC 7516
	// §4), not read last-wins, which another parser of the same header
	// may not do.
	if err := strictjson.Unmarshal(raw, &header); err != nil {
		return nil, "", "", "", "", fmt.Errorf("jwe: unmarshal header: %w", err)
	}
	// "crit" (RFC 7516 §4.1.13) names header parameters a recipient
	// MUST understand and process, rejecting the JWE otherwise. This
	// package recognizes no critical extension at all — HAIP's own
	// mandatory ECDH-ES+GCM profile never requires one, and no sender
	// in this repo ever sets "crit" — so any non-empty "crit" on an
	// incoming JWE is, by construction, naming something this package
	// doesn't understand. An empty one is refused too: producers "MUST
	// NOT use the empty list" (RFC 7515 §4.1.11).
	if crit, ok := header["crit"]; ok {
		if arr, ok := crit.([]any); ok && len(arr) == 0 {
			return nil, "", "", "", "", errors.New(`jwe: JWE has an empty "crit" header parameter`)
		}
		return nil, "", "", "", "", errors.New("jwe: JWE names a critical header extension this package does not understand")
	}
	return header, parts[0], parts[2], parts[3], parts[4], nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("jwe: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("jwe: new gcm: %w", err)
	}
	return gcm, nil
}

// jwkFromECDHPublicKey encodes pub (a P-256 point) the same way
// internal/jwk.Marshal encodes a *ecdsa.PublicKey — the wire format is
// identical, only the Go type differs, so this stays local to jwe
// rather than teaching internal/jwk about crypto/ecdh.
func jwkFromECDHPublicKey(pub *ecdh.PublicKey) jwk.JWK {
	raw := pub.Bytes() // SEC1 uncompressed: 0x04 || X || Y.
	size := (len(raw) - 1) / 2
	return jwk.JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(raw[1 : 1+size]), Y: b64.EncodeToString(raw[1+size:])}
}

// decodeEPK extracts and decodes header's own "epk" member into a
// P-256 ECDH public key.
func decodeEPK(header map[string]any) (*ecdh.PublicKey, error) {
	epkVal, ok := header["epk"]
	if !ok {
		return nil, fmt.Errorf("jwe: header is missing epk")
	}
	epkJSON, err := json.Marshal(epkVal)
	if err != nil {
		return nil, fmt.Errorf("jwe: marshal epk: %w", err)
	}
	var epk jwk.JWK
	if err := strictjson.Unmarshal(epkJSON, &epk); err != nil {
		return nil, fmt.Errorf("jwe: unmarshal epk: %w", err)
	}
	if epk.Kty != "EC" || epk.Crv != "P-256" {
		return nil, errors.New("jwe: epk has an unsupported kty/crv; only EC P-256 is supported")
	}
	x, err := b64.DecodeString(epk.X)
	if err != nil {
		return nil, fmt.Errorf("jwe: epk: decode x: %w", err)
	}
	y, err := b64.DecodeString(epk.Y)
	if err != nil {
		return nil, fmt.Errorf("jwe: epk: decode y: %w", err)
	}
	if len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("jwe: epk has an EC coordinate of unexpected length")
	}
	uncompressed := make([]byte, 0, 65)
	uncompressed = append(uncompressed, 0x04)
	uncompressed = append(uncompressed, x...)
	uncompressed = append(uncompressed, y...)
	pub, err := ecdh.P256().NewPublicKey(uncompressed)
	if err != nil {
		return nil, fmt.Errorf("jwe: epk: %w", err)
	}
	return pub, nil
}

// decodePartyInfo reads header's own "apu" or "apv" member (RFC 7518
// §4.6.1.2/§4.6.1.3: base64url-encoded PartyUInfo/PartyVInfo octets)
// — nil, nil when the member is absent entirely (both are OPTIONAL),
// matching concatKDF's own "nil means absent" contract.
func decodePartyInfo(header map[string]any, member string) ([]byte, error) {
	raw, ok := header[member]
	if !ok {
		return nil, nil
	}
	s, ok := raw.(string)
	if !ok {
		return nil, fmt.Errorf("jwe: header %q is not a string", member)
	}
	decoded, err := b64.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("jwe: decode %s: %w", member, err)
	}
	return decoded, nil
}

func deflate(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return nil, fmt.Errorf("jwe: compress: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("jwe: compress: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("jwe: compress: %w", err)
	}
	return buf.Bytes(), nil
}

// maxInflatedSize bounds inflate's own output — without a limit, a
// small "zip":"DEF" ciphertext can exploit DEFLATE's own compression
// ratio to exhaust a caller's memory, a decompression-bomb DoS. This
// is reachable pre-authentication: this package's ECDH-ES-with-
// ephemeral-sender-key scheme proves only that *some* self-chosen
// party encrypted to the recipient's own public key, never that the
// sender is a legitimate protocol participant — and a recipient's
// public key is exactly what OID4VCI/OID4VP metadata and Request
// Objects publish openly. 128 MiB matches statuslist.decompress's own
// identical fix (statuslist/bits.go) and comfortably exceeds any
// legitimate JWE payload this repo's own issuer/verifier/wallet
// packages ever produce.
const maxInflatedSize = 128 << 20 // 128 MiB

// inflate reverses deflate, rejecting output larger than limit
// (maxInflatedSize at most) rather than exhausting memory on a
// decompression bomb.
func inflate(data []byte, limit int) ([]byte, error) {
	if limit <= 0 || limit > maxInflatedSize {
		limit = maxInflatedSize
	}
	r := flate.NewReader(bytes.NewReader(data))
	defer func() { _ = r.Close() }()
	// Read one byte past the limit so exceeding it is distinguishable
	// from landing exactly on it.
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("jwe: decompress: %w", err)
	}
	if len(out) > limit {
		return nil, fmt.Errorf("jwe: decompress: decompressed size exceeds %d bytes", limit)
	}
	return out, nil
}
