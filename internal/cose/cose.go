package cose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math"
	"sync/atomic"

	"github.com/fxamacker/cbor/v2"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/ecdsafixed"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictcbor"
)

// Alg identifies a COSE algorithm this package supports, by its IANA
// COSE Algorithms registry value (RFC 9053) — HMAC256 (mac0.go) is
// also one of these, drawn from the same registry as the signature
// algorithms below. The type is the root package's, where this
// module's callers name it.
type Alg = oid4vci.COSEAlg

const (
	// ES256 is ECDSA using P-256 and SHA-256 (RFC 9053 §2.1).
	ES256 Alg = -7

	// ES384 is ECDSA using P-384 and SHA-384 (RFC 9053 §2.1).
	ES384 Alg = -35

	// ES512 is ECDSA using P-521 and SHA-512 (RFC 9053 §2.1).
	ES512 Alg = -36

	// EdDSA is pure EdDSA over Ed25519 (RFC 9053 §2.2) — the digest
	// parameter Sign/Verify take is the raw signing input, not a
	// pre-hash, since Ed25519 signs the message itself.
	EdDSA Alg = -8

	// Ed25519 is the fully specified identifier for pure Ed25519 (RFC 9864 §2.2).
	Ed25519 Alg = -19
)

// IsSupportedSigningAlg reports whether alg is one Sign1/Verify
// actually implement for signing — the same set they switch on.
// Named distinctly from a plain IsSupported since Alg's own doc
// comment includes HMAC256 (mac0.go) too, a MAC algorithm this
// function deliberately excludes: it answers "is this usable as a
// Sign1 signing algorithm," not "is this any algorithm this package
// knows about at all." Mirrors internal/jose.IsSupported's own role —
// see that function's own doc comment for why a construction-time
// check like MdocSigner.validate's needs this instead of relying on
// Sign1/Verify's own switch to catch an unsupported value.
func IsSupportedSigningAlg(alg Alg) bool {
	switch alg {
	case ES256, ES384, ES512, EdDSA, Ed25519:
		return true
	default:
		return false
	}
}

// RFC 9052 §3.1 common header parameter labels, plus RFC 9360 §2's
// x5chain and RFC 9596's typ — the only ones this package models.
const (
	labelAlg     = 1
	labelCrit    = 2
	labelKID     = 4
	labelTyp     = 16
	labelX5Chain = 33
)

// Headers holds the COSE header parameters this package knows about.
// Sign and Verify pass protected and unprotected buckets separately,
// since which bucket a given parameter belongs in is meaningful (mdoc's
// IssuerAuth carries "alg" protected and "x5chain" unprotected).
type Headers struct {
	// Alg is header label 1. Sign always sets this in the protected
	// bucket itself, overwriting whatever the caller supplied there.
	Alg Alg

	// KID is header label 4, or nil if absent.
	KID []byte

	// Typ and TypContentFormat are the two forms of label 16 (RFC 9596).
	// Decoding sets only the form present. When signing, a non-empty
	// media type takes precedence over the CoAP Content-Format ID.
	Typ              string
	TypContentFormat *uint16

	// X5Chain is header label 33 (RFC 9360 §2): the signer's
	// certificate followed by any intermediates, leaf first. nil if
	// absent. A single-certificate chain is encoded as a bare byte
	// string on the wire, matching RFC 9360's own encoding rule.
	X5Chain [][]byte
}

func (h Headers) toMap() map[int]interface{} {
	m := make(map[int]interface{})
	if h.Alg != 0 {
		m[labelAlg] = int64(h.Alg)
	}
	if h.KID != nil {
		m[labelKID] = h.KID
	}
	if h.Typ != "" {
		m[labelTyp] = h.Typ
	} else if h.TypContentFormat != nil {
		m[labelTyp] = *h.TypContentFormat
	}
	switch len(h.X5Chain) {
	case 0:
	case 1:
		m[labelX5Chain] = h.X5Chain[0]
	default:
		m[labelX5Chain] = h.X5Chain
	}
	return m
}

func headersFromMap(m map[int]interface{}) (Headers, error) {
	// RFC 9052 §3.1: a recipient MUST reject a message whose "crit"
	// names a header parameter it doesn't understand — this package
	// understands none that would need marking critical, so any crit
	// is refused, as internal/jose does for JWS.
	if _, ok := m[labelCrit]; ok {
		return Headers{}, errors.New("cose: message names critical header parameters this package does not understand")
	}
	var h Headers
	if v, ok := m[labelAlg]; ok {
		i, err := toInt64(v)
		if err != nil {
			return Headers{}, fmt.Errorf("cose: alg header: %w", err)
		}
		h.Alg = Alg(i)
	}
	if v, ok := m[labelKID]; ok {
		b, ok := v.([]byte)
		if !ok {
			return Headers{}, errors.New("cose: kid header is not a byte string")
		}
		h.KID = b
	}
	if v, ok := m[labelTyp]; ok {
		switch typ := v.(type) {
		case string:
			h.Typ = typ
		case uint64:
			if typ > math.MaxUint16 {
				return Headers{}, errors.New("cose: typ exceeds the CoAP Content-Format range")
			}
			h.TypContentFormat = new(uint16(typ))
		default:
			return Headers{}, errors.New("cose: typ header must be a text string or a CoAP Content-Format ID")
		}
	}
	if v, ok := m[labelX5Chain]; ok {
		chain, err := x5ChainFromValue(v)
		if err != nil {
			return Headers{}, err
		}
		h.X5Chain = chain
	}
	return h, nil
}

func x5ChainFromValue(v interface{}) ([][]byte, error) {
	switch vv := v.(type) {
	case []byte:
		return [][]byte{vv}, nil
	case []interface{}:
		if len(vv) > certchain.MaxChainLength {
			return nil, fmt.Errorf("cose: x5chain has %d entries, more than %d", len(vv), certchain.MaxChainLength)
		}
		chain := make([][]byte, len(vv))
		for i, item := range vv {
			b, ok := item.([]byte)
			if !ok {
				return nil, fmt.Errorf("cose: x5chain entry %d is not a byte string", i)
			}
			chain[i] = b
		}
		return chain, nil
	default:
		return nil, fmt.Errorf("cose: x5chain header has unexpected type %T", v)
	}
}

func toInt64(v interface{}) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case uint64:
		// A header value this large can't be a real registered COSE
		// algorithm (RFC 9053's registry tops out in the low
		// thousands), and this is untrusted input — DecodeUnverified
		// reads it before any signature check — so reject it outright
		// rather than silently wrapping it into a negative int64.
		if n > math.MaxInt64 {
			return 0, fmt.Errorf("integer %d overflows int64", n)
		}
		return int64(n), nil
	default:
		return 0, fmt.Errorf("expected an integer, got %T", v)
	}
}

// rawSign1 is the wire shape of an untagged COSE_Sign1 (RFC 9052 §4.2):
// [protected: bstr .cbor header_map, unprotected: header_map, payload:
// bstr, signature: bstr].
type rawSign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[int]interface{}
	Payload     []byte
	Signature   []byte
}

// sigStructure is RFC 9052 §4.4's Sig_structure for a COSE_Sign1: the
// actual bytes a signature is computed and verified over.
type sigStructure struct {
	_             struct{} `cbor:",toarray"`
	Context       string
	BodyProtected []byte
	ExternalAAD   []byte
	Payload       []byte
}

// MaxBytes bounds how large a COSE_Sign1/COSE_Sign1_Tagged/COSE_Mac0
// structure Verify/VerifyDetached/DecodeUnverified/VerifyTagged/
// DecodeUnverifiedTagged/VerifyMAC will attempt to parse, to avoid
// doing unbounded CBOR-unmarshal work on attacker-supplied bytes
// before any signature/MAC has been checked (Verify/VerifyMAC) — or
// without one ever being checked at all (DecodeUnverified/
// DecodeUnverifiedTagged, whose whole point is reading headers, e.g.
// an x5chain, before the verifying key is even known). Matches
// internal/jose.MaxCompactBytes's own value and reasoning, ported here
// once a real caller (verifier.verifyMdocPresentation/wallet's own
// mdoc match path, both calling DecodeUnverified on wallet-controlled
// bytes) needed the identical protection this package never had — a
// gap found in a repo-wide security review. A caller whose accepted
// input can legitimately scale beyond it should call one of this
// package's own *Max variants with its own configured ceiling instead.
const MaxBytes = 1 << 16 // 64 KiB

var encMode = mustEncMode()

func mustEncMode() cbor.EncMode {
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("cose: build canonical CBOR encoder: %v", err))
	}
	return mode
}

// Sign builds an untagged COSE_Sign1 structure (RFC 9052 §4.2) over
// payload, using signer under alg. protected and unprotected carry any
// extra header parameters this package models; Sign always sets Alg in
// the protected bucket, overwriting whatever protected.Alg was set to.
// externalAAD is authenticated but not transported (§4.3) — pass nil if
// the caller has none. payload must not be nil (COSE's detached-payload
// form isn't supported).
func Sign(alg Alg, signer crypto.Signer, protected, unprotected Headers, payload, externalAAD []byte) ([]byte, error) {
	if payload == nil {
		return nil, errors.New("cose: payload must not be nil")
	}
	return signSign1(alg, signer, protected, unprotected, payload, externalAAD, payload)
}

// SignDetached is Sign, but for a detached payload (RFC 9052 §4.2): the
// wire COSE_Sign1's payload field is CBOR null, and detachedPayload is
// never embedded — the caller must convey it out of band. mdoc's
// DeviceSignature (ISO/IEC 18013-5 §12.4.6) uses this form.
func SignDetached(alg Alg, signer crypto.Signer, protected, unprotected Headers, detachedPayload, externalAAD []byte) ([]byte, error) {
	if detachedPayload == nil {
		return nil, errors.New("cose: detachedPayload must not be nil")
	}
	return signSign1(alg, signer, protected, unprotected, nil, externalAAD, detachedPayload)
}

// signSign1 is Sign/SignDetached's shared core. wirePayload is what's
// embedded in the wire COSE_Sign1's payload field (the payload itself,
// or nil for a detached signature); sigPayload is always the actual
// payload bytes, used to compute Sig_structure regardless of whether
// it ends up embedded.
func signSign1(alg Alg, signer crypto.Signer, protected, unprotected Headers, wirePayload, externalAAD, sigPayload []byte) ([]byte, error) {
	protected.Alg = alg
	protectedBytes, err := encMode.Marshal(protected.toMap())
	if err != nil {
		return nil, fmt.Errorf("cose: marshal protected headers: %w", err)
	}

	toSign, err := encMode.Marshal(sigStructure{
		Context:       "Signature1",
		BodyProtected: protectedBytes,
		ExternalAAD:   nonNil(externalAAD),
		Payload:       sigPayload,
	})
	if err != nil {
		return nil, fmt.Errorf("cose: marshal Sig_structure: %w", err)
	}

	sig, err := signBytes(alg, signer, toSign)
	if err != nil {
		return nil, err
	}

	sign1, err := encMode.Marshal(rawSign1{
		Protected:   protectedBytes,
		Unprotected: unprotected.toMap(),
		Payload:     wirePayload,
		Signature:   sig,
	})
	if err != nil {
		return nil, fmt.Errorf("cose: marshal COSE_Sign1: %w", err)
	}
	return sign1, nil
}

// Verify parses and verifies an untagged COSE_Sign1 structure, checking
// that its protected "alg" header matches alg and that its signature
// validates under pub. It returns the decoded protected and unprotected
// headers and the payload. It rejects a sign1 larger than MaxBytes; use
// VerifyMax for a caller that needs a different ceiling.
func Verify(alg Alg, pub crypto.PublicKey, sign1, externalAAD []byte) (protected, unprotected Headers, payload []byte, err error) {
	return VerifyMax(alg, pub, sign1, externalAAD, MaxBytes)
}

// VerifyMax is Verify with an explicit size ceiling, in bytes, instead
// of MaxBytes.
func VerifyMax(alg Alg, pub crypto.PublicKey, sign1, externalAAD []byte, maxBytes int) (protected, unprotected Headers, payload []byte, err error) {
	raw, err := decodeRaw(sign1, maxBytes)
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	if raw.Payload == nil {
		return Headers{}, Headers{}, nil, errors.New("cose: COSE_Sign1 has a detached (null) payload; use VerifyDetached")
	}
	protected, unprotected, _, err = verifySign1(alg, pub, raw, externalAAD, raw.Payload)
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	return protected, unprotected, raw.Payload, nil
}

// Proof is one signature Verify checked: under alg, with a key, over an
// exact Sig_structure. Given to Verify (or VerifyMax, VerifyDetached)
// in place of that key, it is the key, except that the same signature
// over the same Sig_structure under the same algorithm isn't checked
// again: a caller that checked a COSE_Sign1's signature before it knew
// whether to trust the key doesn't pay for it twice once it does. Only
// VerifyProof makes one, so a Proof covers nothing it didn't check, and
// a caller outside this module, unable to name the type, can't skip a
// check with a key of its own. Substitute one for a key only through
// For, which checks it is the same key.
type Proof struct {
	alg      Alg
	pub      crypto.PublicKey
	toVerify []byte
	sig      []byte
}

// VerifyProof is Verify, returning what it checked as a Proof.
func VerifyProof(alg Alg, pub crypto.PublicKey, sign1, externalAAD []byte) (*Proof, error) {
	raw, err := decodeRaw(sign1, MaxBytes)
	if err != nil {
		return nil, err
	}
	if raw.Payload == nil {
		return nil, errors.New("cose: COSE_Sign1 has a detached (null) payload; use VerifyDetached")
	}
	_, _, toVerify, err := verifySign1(alg, pub, raw, externalAAD, raw.Payload)
	if err != nil {
		return nil, err
	}
	if p, ok := pub.(*Proof); ok {
		pub = p.pub
	}
	return &Proof{alg: alg, pub: pub, toVerify: toVerify, sig: raw.Signature}, nil
}

// For is p in place of pub, a key the caller resolved and trusts on its
// own, when p proves a signature under alg by a key equal to pub; pub
// otherwise, and for a nil p. So Verify still checks under pub whatever
// p proved.
func (p *Proof) For(pub crypto.PublicKey, alg Alg) crypto.PublicKey {
	if p == nil || p.alg != alg {
		return pub
	}
	key, ok := p.pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(pub) {
		return pub
	}
	return p
}

// checks counts the signature checks verifyBytes has run (Checks).
var checks atomic.Int64

// Checks is how many signatures this package has checked in this
// process, a Proof's repeat not counted: for tests bounding what an
// input costs.
func Checks() int64 { return checks.Load() }

// VerifyDetached is Verify, but expects sign1 to have a detached
// (null) payload (see SignDetached) — the caller supplies the same
// detachedPayload bytes used to produce it. It rejects a sign1 larger
// than MaxBytes; use VerifyDetachedMax for a caller that needs a
// different ceiling.
func VerifyDetached(alg Alg, pub crypto.PublicKey, sign1, detachedPayload, externalAAD []byte) (protected, unprotected Headers, err error) {
	return VerifyDetachedMax(alg, pub, sign1, detachedPayload, externalAAD, MaxBytes)
}

// VerifyDetachedMax is VerifyDetached with an explicit size ceiling, in
// bytes, instead of MaxBytes.
func VerifyDetachedMax(alg Alg, pub crypto.PublicKey, sign1, detachedPayload, externalAAD []byte, maxBytes int) (protected, unprotected Headers, err error) {
	raw, err := decodeRaw(sign1, maxBytes)
	if err != nil {
		return Headers{}, Headers{}, err
	}
	if raw.Payload != nil {
		return Headers{}, Headers{}, errors.New("cose: COSE_Sign1 has an embedded payload; use Verify")
	}
	protected, unprotected, _, err = verifySign1(alg, pub, raw, externalAAD, detachedPayload)
	return protected, unprotected, err
}

// verifySign1 is Verify/VerifyDetached's shared core: sigPayload is
// always the actual payload bytes Sig_structure is computed over,
// whether they came embedded in raw or were supplied out of band. It
// also returns the Sig_structure it checked.
func verifySign1(alg Alg, pub crypto.PublicKey, raw rawSign1, externalAAD, sigPayload []byte) (protected, unprotected Headers, toVerify []byte, err error) {
	protected, unprotected, err = raw.headers()
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	if !MatchesAlgorithm(protected.Alg, alg) {
		return Headers{}, Headers{}, nil, fmt.Errorf("cose: protected alg %d does not match expected %d", protected.Alg, alg)
	}

	toVerify, err = encMode.Marshal(sigStructure{
		Context:       "Signature1",
		BodyProtected: raw.Protected,
		ExternalAAD:   nonNil(externalAAD),
		Payload:       sigPayload,
	})
	if err != nil {
		return Headers{}, Headers{}, nil, fmt.Errorf("cose: marshal Sig_structure: %w", err)
	}
	if err := verifyBytes(alg, pub, toVerify, raw.Signature); err != nil {
		return Headers{}, Headers{}, nil, err
	}
	return protected, unprotected, toVerify, nil
}

// DecodeUnverified decodes an untagged COSE_Sign1's headers and payload
// without checking its signature — for a caller that needs to read the
// unprotected x5chain (or another header) to resolve which key to
// verify with in the first place. Verify (or a direct call to Verify
// once the key is known) must still be used before the payload is
// trusted. It rejects a sign1 larger than MaxBytes; use
// DecodeUnverifiedMax for a caller that needs a different ceiling.
func DecodeUnverified(sign1 []byte) (protected, unprotected Headers, payload []byte, err error) {
	return DecodeUnverifiedMax(sign1, MaxBytes)
}

// DecodeUnverifiedMax is DecodeUnverified with an explicit size
// ceiling, in bytes, instead of MaxBytes.
func DecodeUnverifiedMax(sign1 []byte, maxBytes int) (protected, unprotected Headers, payload []byte, err error) {
	raw, err := decodeRaw(sign1, maxBytes)
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	protected, unprotected, err = raw.headers()
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	return protected, unprotected, raw.Payload, nil
}

func decodeRaw(sign1 []byte, maxBytes int) (rawSign1, error) {
	if len(sign1) > maxBytes {
		return rawSign1{}, fmt.Errorf("cose: COSE_Sign1 is %d bytes, exceeds the %d byte limit", len(sign1), maxBytes)
	}
	body, err := untag(sign1, sign1TagByte, "COSE_Sign1")
	if err != nil {
		return rawSign1{}, err
	}
	var raw rawSign1
	if err := decMode.Unmarshal(body, &raw); err != nil {
		return rawSign1{}, fmt.Errorf("cose: unmarshal COSE_Sign1: %w", err)
	}
	return raw, nil
}

// sign1TagByte and mac0TagByte are COSE_Sign1_Tagged's and
// COSE_Mac0_Tagged's tags (RFC 9052 §2: #6.18, #6.17) in their one-byte
// encoding.
const (
	sign1TagByte = 0xc0 | sign1Tag
	mac0TagByte  = 0xc0 | 17
)

// untag returns b's COSE array, with the structure's own tag (tagByte)
// stripped if it carries it. The structure may arrive with or without
// its tag (RFC 9052 §2 leaves that to the application, and issuers
// differ), but anything else in front of the array — another
// structure's tag, a CWT tag (61), the tag twice — is refused, not
// silently skipped: it says the bytes are something other than what
// they're being verified as.
func untag(b []byte, tagByte byte, name string) ([]byte, error) {
	if len(b) > 0 && b[0] == tagByte {
		b = b[1:]
	}
	if len(b) == 0 || b[0]>>5 != 4 { // CBOR major type 4: array
		return nil, fmt.Errorf("cose: %s is not a CBOR array, untagged or tagged %d", name, tagByte&0x1f)
	}
	return b, nil
}

// sign1Tag is COSE_Sign1_Tagged's own tag number (RFC 9052 §4.2:
// COSE_Sign1_Tagged = #6.18(COSE_Sign1)).
const sign1Tag = 18

// SignTagged is Sign, but wraps the result as COSE_Sign1_Tagged
// (#6.18(COSE_Sign1)) instead of a bare untagged array — for a context
// that doesn't otherwise establish the bytes are a COSE_Sign1.
func SignTagged(alg Alg, signer crypto.Signer, protected, unprotected Headers, payload, externalAAD []byte) ([]byte, error) {
	untagged, err := Sign(alg, signer, protected, unprotected, payload, externalAAD)
	if err != nil {
		return nil, err
	}
	tagged, err := cbor.Marshal(cbor.RawTag{Number: sign1Tag, Content: cbor.RawMessage(untagged)})
	if err != nil {
		return nil, fmt.Errorf("cose: wrap tag %d: %w", sign1Tag, err)
	}
	return tagged, nil
}

// VerifyTagged is Verify, but expects sign1 to be COSE_Sign1_Tagged
// (see SignTagged) rather than a bare untagged array. It rejects a
// sign1 larger than MaxBytes; use VerifyTaggedMax for a caller that
// needs a different ceiling.
func VerifyTagged(alg Alg, pub crypto.PublicKey, sign1, externalAAD []byte) (protected, unprotected Headers, payload []byte, err error) {
	return VerifyTaggedMax(alg, pub, sign1, externalAAD, MaxBytes)
}

// VerifyTaggedMax is VerifyTagged with an explicit size ceiling, in
// bytes, instead of MaxBytes.
func VerifyTaggedMax(alg Alg, pub crypto.PublicKey, sign1, externalAAD []byte, maxBytes int) (protected, unprotected Headers, payload []byte, err error) {
	untagged, err := stripSign1Tag(sign1, maxBytes)
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	return VerifyMax(alg, pub, untagged, externalAAD, maxBytes)
}

// DecodeUnverifiedTagged is DecodeUnverified, but for
// COSE_Sign1_Tagged input (see SignTagged). It rejects a sign1 larger
// than MaxBytes; use DecodeUnverifiedTaggedMax for a caller that needs
// a different ceiling.
func DecodeUnverifiedTagged(sign1 []byte) (protected, unprotected Headers, payload []byte, err error) {
	return DecodeUnverifiedTaggedMax(sign1, MaxBytes)
}

// DecodeUnverifiedTaggedMax is DecodeUnverifiedTagged with an explicit
// size ceiling, in bytes, instead of MaxBytes.
func DecodeUnverifiedTaggedMax(sign1 []byte, maxBytes int) (protected, unprotected Headers, payload []byte, err error) {
	untagged, err := stripSign1Tag(sign1, maxBytes)
	if err != nil {
		return Headers{}, Headers{}, nil, err
	}
	return DecodeUnverifiedMax(untagged, maxBytes)
}

func stripSign1Tag(sign1 []byte, maxBytes int) ([]byte, error) {
	if len(sign1) > maxBytes {
		return nil, fmt.Errorf("cose: COSE_Sign1_Tagged is %d bytes, exceeds the %d byte limit", len(sign1), maxBytes)
	}
	var raw cbor.RawTag
	if err := decMode.Unmarshal(sign1, &raw); err != nil {
		return nil, fmt.Errorf("cose: unmarshal COSE_Sign1_Tagged: %w", err)
	}
	if raw.Number != sign1Tag {
		return nil, fmt.Errorf("cose: expected CBOR tag %d, got %d", sign1Tag, raw.Number)
	}
	if len(raw.Content) == 0 || raw.Content[0]>>5 != 4 {
		return nil, errors.New("cose: COSE_Sign1_Tagged doesn't hold a COSE_Sign1 array")
	}
	return raw.Content, nil
}

func (raw rawSign1) headers() (protected, unprotected Headers, err error) {
	return decodeHeaders(raw.Protected, raw.Unprotected)
}

// decodeHeaders decodes a message's protected bucket, a serialized
// header map, and its unprotected one. A label in both buckets is
// refused (RFC 9052 §3): which of its two values applies would be up to
// the reader, and only one of them is integrity protected.
func decodeHeaders(protectedBytes []byte, unprotectedMap map[int]interface{}) (protected, unprotected Headers, err error) {
	var protectedMap map[int]interface{}
	if protectedBytes == nil {
		return Headers{}, Headers{}, errors.New("cose: protected headers must be a byte string")
	}
	if len(protectedBytes) != 0 {
		if protectedBytes[0]>>5 != 5 {
			return Headers{}, Headers{}, errors.New("cose: protected headers must encode a map")
		}
		if err := decMode.Unmarshal(protectedBytes, &protectedMap); err != nil {
			return Headers{}, Headers{}, fmt.Errorf("cose: unmarshal protected headers: %w", err)
		}
	}
	for label := range unprotectedMap {
		if _, ok := protectedMap[label]; ok {
			return Headers{}, Headers{}, fmt.Errorf("cose: header label %d is in both the protected and unprotected buckets", label)
		}
	}
	if protected, err = headersFromMap(protectedMap); err != nil {
		return Headers{}, Headers{}, err
	}
	if unprotected, err = headersFromMap(unprotectedMap); err != nil {
		return Headers{}, Headers{}, err
	}
	return protected, unprotected, nil
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func signBytes(alg Alg, signer crypto.Signer, toSign []byte) ([]byte, error) {
	if p, ok := ecdsaParamsFor(alg); ok {
		pub, ok := signer.Public().(*ecdsa.PublicKey)
		if !ok || pub.Curve != p.curve {
			return nil, fmt.Errorf("cose: %s requires a %s signer", p.name, p.curve.Params().Name)
		}
		der, err := signer.Sign(rand.Reader, p.digest(toSign), p.hash)
		if err != nil {
			return nil, fmt.Errorf("cose: sign: %w", err)
		}
		return ecdsafixed.ToFixed(der, p.size())
	}
	if alg != EdDSA && alg != Ed25519 {
		return nil, fmt.Errorf("cose: unsupported algorithm %d", alg)
	}
	if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		return nil, errors.New("cose: EdDSA requires an Ed25519 signer")
	}
	// crypto.Hash(0) signals "sign the message itself" — the only
	// contract ed25519.PrivateKey.Sign accepts (RFC 8032 pure EdDSA has
	// no pre-hash step).
	sig, err := signer.Sign(rand.Reader, toSign, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("cose: sign: %w", err)
	}
	return sig, nil
}

func verifyBytes(alg Alg, pub crypto.PublicKey, toVerify, sig []byte) error {
	if p, ok := pub.(*Proof); ok {
		if p == nil {
			return errors.New("cose: nil proof")
		}
		if p.alg == alg && bytes.Equal(p.toVerify, toVerify) && bytes.Equal(p.sig, sig) {
			return nil
		}
		pub = p.pub
	}
	checks.Add(1)
	if p, ok := ecdsaParamsFor(alg); ok {
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != p.curve {
			return fmt.Errorf("cose: %s requires a %s public key", p.name, p.curve.Params().Name)
		}
		der, err := ecdsafixed.ToDER(sig, p.size())
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(ecPub, p.digest(toVerify), der) {
			return fmt.Errorf("cose: %s signature verification failed", p.name)
		}
		return nil
	}
	if alg != EdDSA && alg != Ed25519 {
		return fmt.Errorf("cose: unsupported algorithm %d", alg)
	}
	edPub, ok := pub.(ed25519.PublicKey)
	// ed25519.Verify panics on a key of another length, which a
	// caller's own key resolver could return.
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return fmt.Errorf("cose: EdDSA requires a %d-byte Ed25519 public key", ed25519.PublicKeySize)
	}
	// A small-order key verifies a forged signature over any message:
	// COSE_Key parsing refuses one, and so must a key a caller's own
	// resolver returns.
	if jwk.IsSmallOrderEd25519(edPub) {
		return errors.New("cose: EdDSA public key is a point of small order")
	}
	if !ed25519.Verify(edPub, toVerify, sig) {
		return errors.New("cose: EdDSA signature verification failed")
	}
	return nil
}

// ecdsaParams is one ECDSA algorithm's curve and hash (RFC 9053 §2.1).
// Each algorithm is used with its one curve only: a key on another is
// refused, not verified under a hash its curve isn't paired with.
type ecdsaParams struct {
	name  string
	curve elliptic.Curve
	hash  crypto.Hash
}

// size is the length in octets of each of r and s in the signature's
// fixed-width encoding (RFC 9053 §2.1): the curve's order rounded up
// to whole octets — 32, 48 or 66.
func (p ecdsaParams) size() int { return (p.curve.Params().BitSize + 7) / 8 }

// digest is b hashed with p's hash.
func (p ecdsaParams) digest(b []byte) []byte {
	switch p.hash {
	case crypto.SHA384:
		d := sha512.Sum384(b)
		return d[:]
	case crypto.SHA512:
		d := sha512.Sum512(b)
		return d[:]
	default:
		d := sha256.Sum256(b)
		return d[:]
	}
}

// ecdsaParamsFor is alg's curve and hash, if alg is one of the ECDSA
// algorithms this package implements.
func ecdsaParamsFor(alg Alg) (ecdsaParams, bool) {
	switch alg {
	case ES256:
		return ecdsaParams{"ES256", elliptic.P256(), crypto.SHA256}, true
	case ES384:
		return ecdsaParams{"ES384", elliptic.P384(), crypto.SHA384}, true
	case ES512:
		return ecdsaParams{"ES512", elliptic.P521(), crypto.SHA512}, true
	default:
		return ecdsaParams{}, false
	}
}

// supportedKeys names the keys AlgForKey accepts, for its errors.
const supportedKeys = "only P-256 (ES256), P-384 (ES384), P-521 (ES512) and Ed25519 (EdDSA) are supported"

// AlgForKey is the signature algorithm pub verifies with, from its own
// type and curve — never from a header the signature carries: ES256
// for P-256, ES384 for P-384, ES512 for P-521 and EdDSA for Ed25519.
// Any other key is an error naming its curve or type, with no package
// prefix: the caller says whose key it is. ISO/IEC 18013-5's brainpool
// curves and Ed448 aren't in Go's standard library, and aren't
// supported.
func AlgForKey(pub crypto.PublicKey) (Alg, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		for _, alg := range []Alg{ES256, ES384, ES512} {
			if p, _ := ecdsaParamsFor(alg); k.Curve == p.curve {
				return alg, nil
			}
		}
		return 0, fmt.Errorf("an ECDSA key on %s, but %s", curveName(k.Curve), supportedKeys)
	case ed25519.PublicKey:
		return EdDSA, nil
	default:
		return 0, fmt.Errorf("unsupported key type %T: %s", pub, supportedKeys)
	}
}

// curveName is c's name, for an error: a key built by hand may have
// no curve at all.
func curveName(c elliptic.Curve) string {
	if c == nil || c.Params() == nil {
		return "an unknown curve"
	}
	return c.Params().Name
}

// decMode decodes the COSE structures this package parses, before any
// signature is checked, with bounds: nesting, elements per array and
// pairs per map, and no duplicate map key.
var decMode = func() strictcbor.DecMode {
	mode, err := cbor.DecOptions{
		MaxNestedLevels:  16,
		MaxArrayElements: 4096,
		MaxMapPairs:      4096,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		// A struct field matches only its exact key: "DocType" isn't
		// "docType".
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		panic("cose: build CBOR decoder: " + err.Error())
	}
	return strictcbor.Wrap(mode)
}()

// X5ChainOf is a COSE_Sign1's x5chain (RFC 9360): from the protected
// header if it carries one, which the signature covers, or else from
// the unprotected header. ISO/IEC 18013-5 §12.3.4 has an mdoc's
// IssuerAuth carry it unprotected, and has a reader accept it protected
// too.
func X5ChainOf(protected, unprotected Headers) [][]byte {
	if len(protected.X5Chain) > 0 {
		return protected.X5Chain
	}
	return unprotected.X5Chain
}

// esp256, esp384 and esp512 are COSE's fully-specified identifiers
// for ECDSA with P-256 and SHA-256, P-384 and SHA-384, and P-521 and
// SHA-512 (RFC 9864): the signatures ES256, ES384 and ES512 name. HAIP
// 1.0 §7 has a Verifier accept either ("-7 or -9, as applicable").
const (
	esp256 Alg = -9
	esp384 Alg = -51
	esp512 Alg = -52
)

// MatchesAlgorithm reports whether a header's alg names the signature algorithm
// alg verifies with: the same identifier, or its fully specified
// form when a key-derived algorithm is expected.
func MatchesAlgorithm(header, alg Alg) bool {
	if header == alg {
		return true
	}
	switch alg {
	case EdDSA:
		return header == Ed25519
	case ES256:
		return header == esp256
	case ES384:
		return header == esp384
	case ES512:
		return header == esp512
	default:
		return false
	}
}
