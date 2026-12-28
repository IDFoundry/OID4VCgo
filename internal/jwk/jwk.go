package jwk

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go.idfoundry.dev/oid4vcgo/internal/b64url"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// b64 is RFC 7515 §2 base64url: any byte outside its alphabet, line
// breaks included, and non-zero trailing bits (RFC 4648 §3.5) are
// refused, so one value has one encoding.
var b64 b64url.Encoding

// curves are the EC curves this package supports, by their JWK "crv"
// names (RFC 7518 §6.2.1.1): those of ES256, ES384 and ES512.
var curves = map[string]elliptic.Curve{
	"P-256": elliptic.P256(),
	"P-384": elliptic.P384(),
	"P-521": elliptic.P521(),
}

// curveName is c's JWK "crv" name, if this package supports c.
func curveName(c elliptic.Curve) (string, bool) {
	for name, curve := range curves {
		if c == curve {
			return name, true
		}
	}
	return "", false
}

// JWK is the minimal JWK (RFC 7517) shape this package supports: P-256,
// P-384 and P-521 EC keys ("kty":"EC") and Ed25519 OKP keys
// ("kty":"OKP"). A caller that needs one curve only — ECDH-ES
// encryption on P-256, say — checks the key it gets. D is only
// ever populated by MarshalPrivate (Marshal never sets it) — kept on
// this same type, not a separate one, so PublicKey/Thumbprint/Matches
// all keep working unchanged on a JWK that happens to carry a private
// half too, the same way a real JWK Set entry can.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// D is the private key (RFC 7518 §6.2.2.1 "d" for EC, RFC 8037 §2
	// "d" for OKP) — the private scalar (the curve's field size)
	// or the 32-byte Ed25519 seed, base64url
	// (no padding) encoded. Empty for a public-only JWK.
	D string `json:"d,omitempty"`
}

// Marshal encodes pub as a JWK.
func Marshal(pub crypto.PublicKey) (JWK, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		// Bytes cannot encode an incomplete public point.
		if k == nil || k.X == nil || k.Y == nil { //nolint:staticcheck // SA1019: Bytes dereferences both coordinates.
			return JWK{}, fmt.Errorf("jwk: incomplete EC public key")
		}
		crv, ok := curveName(k.Curve)
		if !ok {
			return JWK{}, fmt.Errorf("jwk: unsupported EC curve (only P-256, P-384 and P-521 are supported)")
		}
		// SEC1 uncompressed point: 0x04 || X || Y, each the curve's
		// field size (RFC 7518 §6.2.1.2) — avoids the deprecated
		// PublicKey.X/Y field access (see crypto/ecdsa's own doc
		// comment as of Go 1.26).
		raw, err := k.Bytes()
		if err != nil {
			return JWK{}, fmt.Errorf("jwk: encode public key: %w", err)
		}
		size := (len(raw) - 1) / 2
		return JWK{Kty: "EC", Crv: crv, X: b64.EncodeToString(raw[1 : 1+size]), Y: b64.EncodeToString(raw[1+size:])}, nil
	case *ecdh.PublicKey:
		// A key agreement key on a curve above: the same JWK as the
		// *ecdsa.PublicKey of the same point.
		if k == nil {
			return JWK{}, fmt.Errorf("jwk: incomplete EC public key")
		}
		crv, ok := agreementCurveName(k.Curve())
		if !ok {
			return JWK{}, fmt.Errorf("jwk: unsupported EC curve (only P-256, P-384 and P-521 are supported)")
		}
		raw := k.Bytes() // SEC1 uncompressed: 0x04 || X || Y.
		size := (len(raw) - 1) / 2
		return JWK{Kty: "EC", Crv: crv, X: b64.EncodeToString(raw[1 : 1+size]), Y: b64.EncodeToString(raw[1+size:])}, nil
	case ed25519.PublicKey:
		return JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(k)}, nil
	default:
		return JWK{}, fmt.Errorf("jwk: unsupported public key type %T", pub)
	}
}

// agreementCurveName is c's JWK "crv" name, if this package supports c.
func agreementCurveName(c ecdh.Curve) (string, bool) {
	switch c {
	case ecdh.P256():
		return "P-256", true
	case ecdh.P384():
		return "P-384", true
	case ecdh.P521():
		return "P-521", true
	default:
		return "", false
	}
}

// MarshalPrivate encodes priv (its public half via Marshal, plus its
// own private scalar/seed as "d") as a JWK — the counterpart to
// Marshal for a caller that genuinely needs to hand a private key to
// something else as a JWK, e.g. embedding it in a JWK Set another
// party will use to sign with (this repo's own conformance harness
// does this to hand a throwaway private key to the OIDF suite, which
// plays a simulated Wallet/Attester that needs to actually sign with
// it). Ordinary key-holding code should keep using a crypto.Signer
// directly and never call this at all — a JWK's own "d" member is
// nothing more than a wire encoding of a value that should otherwise
// never leave the process holding it.
func MarshalPrivate(priv crypto.PrivateKey) (JWK, error) {
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		j, err := Marshal(&k.PublicKey)
		if err != nil {
			return JWK{}, err
		}
		d, err := k.Bytes()
		if err != nil {
			return JWK{}, fmt.Errorf("jwk: encode private key: %w", err)
		}
		j.D = b64.EncodeToString(d)
		return j, nil
	case ed25519.PrivateKey:
		j, err := Marshal(k.Public())
		if err != nil {
			return JWK{}, err
		}
		j.D = b64.EncodeToString(k.Seed())
		return j, nil
	default:
		return JWK{}, fmt.Errorf("jwk: unsupported private key type %T", priv)
	}
}

// PublicKey decodes k into a crypto.PublicKey.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "EC":
		curve, ok := curves[k.Crv]
		if !ok {
			return nil, fmt.Errorf("jwk: unsupported EC curve %q (only P-256, P-384 and P-521 are supported)", k.Crv)
		}
		x, err := b64.DecodeString(k.X)
		if err != nil {
			return nil, fmt.Errorf("jwk: decode x: %w", err)
		}
		y, err := b64.DecodeString(k.Y)
		if err != nil {
			return nil, fmt.Errorf("jwk: decode y: %w", err)
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return nil, fmt.Errorf("jwk: EC coordinate has unexpected length")
		}
		uncompressed := make([]byte, 0, 1+2*size)
		uncompressed = append(uncompressed, 0x04)
		uncompressed = append(uncompressed, x...)
		uncompressed = append(uncompressed, y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, fmt.Errorf("jwk: decode EC public key: %w", err)
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("jwk: unsupported OKP curve %q (only Ed25519 is supported)", k.Crv)
		}
		x, err := b64.DecodeString(k.X)
		if err != nil {
			return nil, fmt.Errorf("jwk: decode x: %w", err)
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("jwk: Ed25519 key has unexpected length %d", len(x))
		}
		if IsSmallOrderEd25519(x) {
			return nil, fmt.Errorf("jwk: Ed25519 key is a point of small order")
		}
		return ed25519.PublicKey(x), nil
	default:
		return nil, fmt.Errorf("jwk: unsupported key type %q", k.Kty)
	}
}

// ParsePublicKey decodes raw (a JSON-encoded JWK) into a crypto.PublicKey.
// raw must be a public key. Private and symmetric key members are refused,
// since wherever a public JWK is expected — a proof or DPoP header, a
// cnf claim, an encryption key — a private member means the key has
// been disclosed (OID4VCI 1.0 Appendix F.4, RFC 9449 §4.3, RFC 7800
// §3.2).
func ParsePublicKey(raw []byte) (crypto.PublicKey, error) {
	key, err := decodePublicJWK(raw)
	if err != nil {
		return nil, err
	}
	return key.PublicKey()
}

// decodePublicJWK checks the original JSON before decoding the public
// point. Reject private parameters even for another key type (RFC 7518
// §§6.2–6.4, RFC 9964 §4). RawMessage distinguishes absence from null.
func decodePublicJWK(raw []byte) (JWK, error) {
	var key struct {
		JWK
		D    json.RawMessage `json:"d"`
		P    json.RawMessage `json:"p"`
		Q    json.RawMessage `json:"q"`
		DP   json.RawMessage `json:"dp"`
		DQ   json.RawMessage `json:"dq"`
		QI   json.RawMessage `json:"qi"`
		Oth  json.RawMessage `json:"oth"`
		K    json.RawMessage `json:"k"`
		Priv json.RawMessage `json:"priv"`
	}
	if err := strictjson.Unmarshal(raw, &key); err != nil {
		return JWK{}, fmt.Errorf("jwk: unmarshal: %w", err)
	}
	if key.D != nil || key.P != nil || key.Q != nil || key.DP != nil || key.DQ != nil ||
		key.QI != nil || key.Oth != nil || key.K != nil || key.Priv != nil {
		return JWK{}, fmt.Errorf("jwk: a public key was expected, but the JWK carries a private key member")
	}
	return key.JWK, nil
}

// Matches reports whether raw (a JSON-encoded JWK) encodes the same
// public key as pub. Like ParsePublicKey, it rejects any private or
// symmetric key member in the input.
func Matches(raw []byte, pub crypto.PublicKey) (bool, error) {
	candidate, err := Marshal(pub)
	if err != nil {
		return false, err
	}
	want, err := decodePublicJWK(raw)
	if err != nil {
		return false, err
	}
	// Compared as re-encoded from the parsed key: the same key can be
	// written in more than one base64url form.
	parsed, err := want.PublicKey()
	if err != nil {
		return false, nil
	}
	if want, err = Marshal(parsed); err != nil {
		return false, nil
	}
	return want == candidate, nil
}

// Thumbprint computes the RFC 7638 JWK thumbprint: the base64url (no
// padding) encoding of the SHA-256 digest of the key's required
// members, serialized with no whitespace and in the lexicographic
// member-name order (§3.1) RFC 7638 §3.2/RFC 8037 §2 define per key
// type — "crv","kty","x","y" for EC, "crv","kty","x" for OKP, already
// alphabetical. The members are re-encoded from the parsed key, not
// taken as k carries them, so a thumbprint computed here matches one
// computed from the key itself; and a JWK that doesn't decode to a key
// (PublicKey: an unsupported kty or crv, a point off its curve, a
// coordinate of the wrong length or encoding, a small-order Ed25519
// point) has no thumbprint, and gets PublicKey's error, not a digest of
// its raw members.
func (k JWK) Thumbprint() (string, error) {
	pub, err := k.PublicKey()
	if err != nil {
		return "", fmt.Errorf("jwk: thumbprint: %w", err)
	}
	canonical, err := Marshal(pub)
	if err != nil {
		return "", fmt.Errorf("jwk: thumbprint: %w", err)
	}
	var members string
	switch canonical.Kty {
	case "EC":
		members = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, canonical.Crv, canonical.X, canonical.Y)
	case "OKP":
		members = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, canonical.X)
	default:
		return "", fmt.Errorf("jwk: thumbprint: unsupported kty %q", canonical.Kty)
	}
	sum := sha256.Sum256([]byte(members))
	return b64.EncodeToString(sum[:]), nil
}

// Thumbprint computes pub's own RFC 7638 SHA-256 JWK thumbprint as raw
// bytes — Marshal + JWK.Thumbprint + base64url-decode in one step,
// since every caller needing a public key's own thumbprint as bytes
// (rather than the base64url string RFC 7638 itself specifies) needs
// all three regardless of which package it's in; this repo's own
// mdoc SessionTranscript construction (Appendix B.2.6.1/B.2.6.2's own
// "jwkThumbprint" input) is one such caller, on both the presenting
// (wallet) and verifying (verifier) side.
func Thumbprint(pub crypto.PublicKey) ([]byte, error) {
	j, err := Marshal(pub)
	if err != nil {
		return nil, fmt.Errorf("jwk: thumbprint: marshal public key: %w", err)
	}
	thumbprint, err := j.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("jwk: thumbprint: %w", err)
	}
	raw, err := b64.DecodeString(thumbprint)
	if err != nil {
		return nil, fmt.Errorf("jwk: thumbprint: decode: %w", err)
	}
	return raw, nil
}

// SetEntry is a JWK plus the set-membership metadata RFC 7517 §5
// permits on an individual JWK Set entry ("kid"/"use"/"alg"/"x5c") —
// meaningful only in that context, not to JWK's own
// Marshal/PublicKey/Thumbprint/Matches round trip, so it lives here as
// a separate, composed type rather than on JWK itself. Embeds JWK, so
// a SetEntry marshals as one flat JSON object with the key-material
// fields alongside these — the exact shape a Credential
// Issuer/Verifier's own "client_metadata.jwks"/"jwks_uri" document,
// or a Wallet/Attester's own signing-key JWK Set, needs.
type SetEntry struct {
	JWK
	Kid string   `json:"kid,omitempty"`
	Use string   `json:"use,omitempty"`
	Alg string   `json:"alg,omitempty"`
	X5C []string `json:"x5c,omitempty"`
}

// Set is a JWK Set (RFC 7517 §5): {"keys": [...]}.
type Set struct {
	Keys []SetEntry `json:"keys"`
}
