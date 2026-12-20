package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"go.idfoundry.dev/oid4vcgo/internal/b64url"
	"go.idfoundry.dev/oid4vcgo/internal/ecdsafixed"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// Alg identifies a JWS signature algorithm this package supports.
type Alg string

const (
	// ES256 is ECDSA using P-256 and SHA-256 (RFC 7518 §3.4).
	ES256 Alg = "ES256"

	// ES384 is ECDSA using P-384 and SHA-384 (RFC 7518 §3.4). Verify
	// only: Sign refuses it.
	ES384 Alg = "ES384"

	// ES512 is ECDSA using P-521 and SHA-512 (RFC 7518 §3.4). Verify
	// only: Sign refuses it.
	ES512 Alg = "ES512"

	// EdDSA is pure EdDSA over Ed25519 (RFC 8037 §3.1) — the digest
	// parameter Sign/Verify take is the raw signing input, not a
	// pre-hash, since Ed25519 signs the message itself.
	EdDSA Alg = "EdDSA"

	// Ed25519 explicitly identifies the Ed25519 JWS algorithm (RFC 9864 section 2.2).
	Ed25519 Alg = "Ed25519"
)

// IsSupported reports whether alg is one Sign (and so Verify) actually
// implements — the same set signBytes switches on. Every
// jose.Alg-typed configuration field across this module
// (verifier.Config.SigningAlg, wallet.Config.ProofSigningAlg,
// issuer.SDJWTSigner.Alg) is otherwise only checked for non-empty at
// construction time, not against this set: jose.Alg can't be
// exported for a caller to get real compile-time enum closure (an
// internal package), and oid4vci.ES256/EdDSA — the untyped string
// constants that work around that — are assignable from any string,
// so they give no protection against a typo or the wrong constant
// either. IsSupported lets each of those construction-time checks
// catch that case explicitly instead of only discovering it the first
// time Sign/Verify actually runs.
func IsSupported(alg Alg) bool {
	switch alg {
	case ES256, EdDSA, Ed25519:
		return true
	default:
		return false
	}
}

// IsVerifiable reports whether alg is one Verify implements: those
// IsSupported reports, plus ES384 and ES512, which this module accepts
// from others (HAIP 1.0 §7 makes ES256 a minimum, not a ceiling) but
// never signs with. A list of algorithms this module advertises it
// verifies, such as proof_signing_alg_values_supported, is checked
// against it.
func IsVerifiable(alg Alg) bool {
	if IsSupported(alg) {
		return true
	}
	_, ok := ecdsaAlgs[alg]
	return ok
}

// VerificationAlgorithms lists the algorithms Verify accepts in a stable order
// for capability metadata.
func VerificationAlgorithms() []Alg {
	return append(slices.Sorted(maps.Keys(ecdsaAlgs)), EdDSA, Ed25519)
}

// AlgForKey is the one algorithm Verify accepts with pub: ES256, ES384
// or ES512 for an ECDSA key on P-256, P-384 or P-521 (RFC 7518 §3.4
// pairs each with its curve), and EdDSA for an Ed25519 key. A caller
// verifying under a key it has already trusted (a certificate's, a cnf
// claim's) takes the algorithm from the key this way, never from the
// token's own header.
func AlgForKey(pub crypto.PublicKey) (Alg, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		for alg, p := range ecdsaAlgs {
			if k.Curve == p.curve {
				return alg, nil
			}
		}
		return "", fmt.Errorf("jose: unsupported ECDSA curve %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return EdDSA, nil
	default:
		return "", fmt.Errorf("jose: unsupported public key type %T", pub)
	}
}

// AlgForKeyAndHeader is AlgForKey's algorithm for pub, spelled as
// header's own alg spells it where both name Ed25519
// (AlgAsHeaderSpells): the identifier for a key-derived signature
// check of a JWS whose header is at hand. Every other key keeps its
// derived algorithm, and Verify checks the protected header exactly.
func AlgForKeyAndHeader(pub crypto.PublicKey, header map[string]any) (Alg, error) {
	alg, err := AlgForKey(pub)
	if err != nil {
		return "", err
	}
	return AlgAsHeaderSpells(alg, header), nil
}

// ecdsaAlg is an ECDSA JWS algorithm's curve and digest (RFC 7518
// §3.4): each algorithm verifies with keys on its own curve only.
type ecdsaAlg struct {
	curve elliptic.Curve
	size  int // bytes in each of R and S in the JWS signature
	hash  func([]byte) []byte
}

var ecdsaAlgs = map[Alg]ecdsaAlg{
	ES256: {elliptic.P256(), 32, func(b []byte) []byte { d := sha256.Sum256(b); return d[:] }},
	ES384: {elliptic.P384(), 48, func(b []byte) []byte { d := sha512.Sum384(b); return d[:] }},
	ES512: {elliptic.P521(), 66, func(b []byte) []byte { d := sha512.Sum512(b); return d[:] }},
}

// b64 is RFC 7515 §2 base64url: any byte outside its alphabet, line
// breaks included, and non-zero trailing bits (RFC 4648 §3.5) are
// refused, so one value has one encoding.
var b64 b64url.Encoding

// MaxCompactBytes bounds how large a compact JWS Verify/DecodeUnverified
// will attempt to parse, to avoid doing unbounded base64url-decode and
// JSON-unmarshal work on attacker-supplied input before any signature
// has been checked (Verify) — or without one ever being checked at all
// (DecodeUnverified, whose whole point is reading claims before the
// verifying key is even known). Matches this repo's own existing
// "bounded external response" convention
// (wallet/pre_authorized_code.go's own maxTokenResponseBytes) rather
// than inventing a new number. A caller whose accepted input can
// legitimately scale beyond it (e.g. a Status List Token, whose
// payload embeds a population-sized compressed bit array) should call
// VerifyMax/DecodeUnverifiedMax with its own configured ceiling
// instead.
const MaxCompactBytes = 1 << 16 // 64 KiB

// Sign builds a compact-serialized JWS —
// base64url(header).base64url(payload).base64url(signature) — over
// payload, using signer under alg. header must not set "alg"; Sign
// always sets it from alg, overwriting anything header supplies.
// signer's public key type must match alg: a P-256 *ecdsa.PublicKey for
// ES256, an ed25519.PublicKey for EdDSA.
func Sign(alg Alg, signer crypto.Signer, header map[string]any, payload []byte) (string, error) {
	h := make(map[string]any, len(header)+1)
	for k, v := range header {
		h[k] = v
	}
	h["alg"] = string(alg)

	headerJSON, err := json.Marshal(h)
	if err != nil {
		return "", fmt.Errorf("jose: marshal header: %w", err)
	}
	signingInput := b64.EncodeToString(headerJSON) + "." + b64.EncodeToString(payload)

	sig, err := signBytes(alg, signer, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64.EncodeToString(sig), nil
}

func signBytes(alg Alg, signer crypto.Signer, signingInput []byte) ([]byte, error) {
	switch alg {
	case ES256:
		pub, ok := signer.Public().(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return nil, errors.New("jose: ES256 requires a P-256 signer")
		}
		digest := sha256.Sum256(signingInput)
		der, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("jose: sign: %w", err)
		}
		return ecdsafixed.ToFixed(der, 32)
	case EdDSA, Ed25519:
		if _, ok := signer.Public().(ed25519.PublicKey); !ok {
			return nil, errors.New("jose: EdDSA requires an Ed25519 signer")
		}
		// crypto.Hash(0) signals "sign the message itself" — the only
		// contract ed25519.PrivateKey.Sign accepts (RFC 8032 pure
		// EdDSA has no pre-hash step).
		sig, err := signer.Sign(rand.Reader, signingInput, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("jose: sign: %w", err)
		}
		return sig, nil
	default:
		return nil, fmt.Errorf("jose: unsupported algorithm %q", alg)
	}
}

// Verify parses and verifies a compact JWS, checking that its "alg"
// header matches alg and that its signature validates under pub. It
// returns the decoded header and payload. It rejects a compact string
// larger than MaxCompactBytes; use VerifyMax for a caller that needs a
// different ceiling.
//
// alg must come from the caller — resolved independently of this
// token's own header, e.g. from a trust-anchored certificate's own key
// type — never read back out of the very header being verified. That,
// plus verifyBytes' own per-algorithm type check on pub, is what
// prevents an algorithm-confusion attack: a caller that instead let
// the token's own "alg" claim pick which verification path to run
// would let an attacker choose a weaker algorithm for a key that was
// only ever vetted under a stronger one.
func Verify(alg Alg, pub crypto.PublicKey, compact string) (header map[string]any, payload []byte, err error) {
	return VerifyMax(alg, pub, compact, MaxCompactBytes)
}

// VerifyMax is Verify with an explicit size ceiling, in bytes, instead
// of MaxCompactBytes.
func VerifyMax(alg Alg, pub crypto.PublicKey, compact string, maxBytes int) (header map[string]any, payload []byte, err error) {
	header, payload, _, err = verifyMax(alg, pub, compact, maxBytes)
	return header, payload, err
}

// verifyMax is VerifyMax, also returning the signature it checked as a
// Proof.
func verifyMax(alg Alg, pub crypto.PublicKey, compact string, maxBytes int) (header map[string]any, payload []byte, proof *Proof, err error) {
	if len(compact) > maxBytes {
		return nil, nil, nil, fmt.Errorf("jose: compact JWS is %d bytes, exceeds the %d byte limit", len(compact), maxBytes)
	}
	h, encPayload, encSig, err := split(compact)
	if err != nil {
		return nil, nil, nil, err
	}
	header, err = decodeHeader(h)
	if err != nil {
		return nil, nil, nil, err
	}
	if hdrAlg, _ := header["alg"].(string); hdrAlg != string(alg) {
		return nil, nil, nil, fmt.Errorf("jose: header alg %q does not match expected %q", hdrAlg, alg)
	}
	payload, err = b64.DecodeString(encPayload)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jose: decode payload: %w", err)
	}
	sig, err := b64.DecodeString(encSig)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("jose: decode signature: %w", err)
	}
	signingInput := h + "." + encPayload
	if err := verifyBytes(alg, pub, []byte(signingInput), sig); err != nil {
		return nil, nil, nil, err
	}
	if p, ok := pub.(*Proof); ok {
		pub = p.pub
	}
	return header, payload, &Proof{alg: alg, pub: pub, signingInput: signingInput, sig: sig}, nil
}

// Proof is one signature Verify checked: under alg, with a key, over
// exact signed bytes. Given to Verify (or VerifyMax) in place of that
// key, it is the key, except that the same signature over the same
// bytes under the same algorithm isn't checked again: a caller that
// checked a JWS's signature before it knew whether to trust the key
// doesn't pay for it twice once it does. Only VerifyProof makes one, so
// a Proof covers nothing it didn't check, and a caller outside this
// module, unable to name the type, can't skip a check with a key of its
// own. Substitute one for a key only through For, which checks it is
// the same key.
type Proof struct {
	alg          Alg
	pub          crypto.PublicKey
	signingInput string
	sig          []byte
}

// VerifyProof is Verify, returning what it checked as a Proof.
func VerifyProof(alg Alg, pub crypto.PublicKey, compact string) (*Proof, error) {
	_, _, proof, err := verifyMax(alg, pub, compact, MaxCompactBytes)
	return proof, err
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

// DecodeUnverified decodes a compact JWS's header and payload without
// checking its signature — for a caller that needs to read claims (an
// "iss", a "kid", an x5c chain) in order to resolve which key to verify
// with in the first place. Verify (or a direct call to Verify once the
// key is known) must still be used before the payload is trusted. It
// rejects a compact string larger than MaxCompactBytes; use
// DecodeUnverifiedMax for a caller that needs a different ceiling.
func DecodeUnverified(compact string) (header map[string]any, payload []byte, err error) {
	return DecodeUnverifiedMax(compact, MaxCompactBytes)
}

// DecodeUnverifiedMax is DecodeUnverified with an explicit size
// ceiling, in bytes, instead of MaxCompactBytes.
func DecodeUnverifiedMax(compact string, maxBytes int) (header map[string]any, payload []byte, err error) {
	if len(compact) > maxBytes {
		return nil, nil, fmt.Errorf("jose: compact JWS is %d bytes, exceeds the %d byte limit", len(compact), maxBytes)
	}
	h, encPayload, _, err := split(compact)
	if err != nil {
		return nil, nil, err
	}
	header, err = decodeHeader(h)
	if err != nil {
		return nil, nil, err
	}
	payload, err = b64.DecodeString(encPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("jose: decode payload: %w", err)
	}
	return header, payload, nil
}

func split(compact string) (header, payload, sig string, err error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("jose: not a compact JWS (expected 3 parts, got %d)", len(parts))
	}
	return parts[0], parts[1], parts[2], nil
}

func decodeHeader(encHeader string) (map[string]any, error) {
	raw, err := b64.DecodeString(encHeader)
	if err != nil {
		return nil, fmt.Errorf("jose: decode header: %w", err)
	}
	// strictjson: a Header Parameter named twice is refused (RFC 7515
	// §4: "MUST either reject JWSs with duplicate Header Parameter
	// names or use a JSON parser that returns only the lexically last
	// duplicate member name"), not read last-wins, which another
	// parser of the same header may not do.
	var header map[string]any
	if err := strictjson.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("jose: unmarshal header: %w", err)
	}
	// "crit" (RFC 7515 §4.1.11) names header parameters a receiver
	// MUST understand and process, rejecting the JWS otherwise. This
	// package recognizes no critical extension at all — no HAIP/
	// OID4VCI/OID4VP profile it implements ever requires one, and no
	// signer in this repo ever sets "crit" — so any non-empty "crit"
	// on an incoming JWS is, by construction, naming something this
	// package doesn't understand, and rejection is unconditional
	// rather than needing a caller-supplied "understood" set. An empty
	// one is refused too: producers "MUST NOT use the empty list".
	if crit, ok := header["crit"]; ok {
		if arr, ok := crit.([]any); ok && len(arr) == 0 {
			return nil, errors.New(`jose: JWS has an empty "crit" header parameter`)
		}
		return nil, fmt.Errorf("jose: JWS names a critical header extension this package does not understand: %v", crit)
	}
	return header, nil
}

func verifyBytes(alg Alg, pub crypto.PublicKey, signingInput, sig []byte) error {
	if p, ok := pub.(*Proof); ok {
		if p == nil {
			return errors.New("jose: nil proof")
		}
		if p.alg == alg && p.signingInput == string(signingInput) && bytes.Equal(p.sig, sig) {
			return nil
		}
		pub = p.pub
	}
	checks.Add(1)
	if p, ok := ecdsaAlgs[alg]; ok {
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != p.curve {
			return fmt.Errorf("jose: %s requires a %s public key", alg, p.curve.Params().Name)
		}
		der, err := ecdsafixed.ToDER(sig, p.size)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(ecPub, p.hash(signingInput), der) {
			return fmt.Errorf("jose: %s signature verification failed", alg)
		}
		return nil
	}
	switch alg {
	case EdDSA, Ed25519:
		edPub, ok := pub.(ed25519.PublicKey)
		// ed25519.Verify panics on a key of another length, which a
		// caller's own key resolver could return.
		if !ok || len(edPub) != ed25519.PublicKeySize {
			return fmt.Errorf("jose: EdDSA requires a %d-byte Ed25519 public key", ed25519.PublicKeySize)
		}
		// A small-order key verifies a forged signature over any message:
		// jwk parsing refuses one, and so must a key a caller's own
		// resolver returns.
		if jwk.IsSmallOrderEd25519(edPub) {
			return errors.New("jose: EdDSA public key is a point of small order")
		}
		if !ed25519.Verify(edPub, signingInput, sig) {
			return errors.New("jose: EdDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("jose: unsupported algorithm %q", alg)
	}
}
