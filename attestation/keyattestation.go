package attestation

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwtaud"
	"go.idfoundry.dev/oid4vcgo/internal/jwtdate"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// TypHeader is the required JOSE "typ" header of a Key Attestation JWT
// (OID4VCI 1.0 Appendix D.1).
const TypHeader = "key-attestation+jwt"

// AttackPotentialResistance is one of the case-sensitive strings
// key_storage/user_authentication may contain (Appendix D.2). Values
// beyond the four defined here are permitted — an ecosystem may define
// its own, ideally as a URL when it doesn't map to a well-known
// specification (Appendix D.2's own guidance) — so this is a set of
// named constants, not a closed enum.
type AttackPotentialResistance string

const (
	// ISO18045High: resistant to attack potential "High" (ISO/IEC 18045
	// VAN.5).
	ISO18045High AttackPotentialResistance = "iso_18045_high"

	// ISO18045Moderate: resistant to attack potential "Moderate"
	// (ISO/IEC 18045 VAN.4).
	ISO18045Moderate AttackPotentialResistance = "iso_18045_moderate"

	// ISO18045EnhancedBasic: resistant to attack potential
	// "Enhanced-Basic" (ISO/IEC 18045 VAN.3).
	ISO18045EnhancedBasic AttackPotentialResistance = "iso_18045_enhanced-basic"

	// ISO18045Basic: resistant to attack potential "Basic" (ISO/IEC
	// 18045 VAN.2).
	ISO18045Basic AttackPotentialResistance = "iso_18045_basic"
)

// Header carries the optional JOSE header parameters Appendix D.1
// permits for conveying the attestation signer's own public key and
// trust mechanism ("may use x5c, kid or trust_chain"). This package
// takes no position on which mechanism a deployment should use, or how
// to resolve a kid/trust_chain to an actual verification key — that's
// the caller's policy, the same division credential/sdjwtvc leaves to
// its own callers for Issuer Signature Mechanism resolution.
//
// HAIP 1.0 (§4.4.1 for a Wallet Attestation, §4.5.1 for a Key
// Attestation) requires x5c: a header with only kid or trust_chain
// isn't HAIP-conformant. When X5C is set, Issue and
// IssueWalletAttestation check it as HAIP requires: its leaf's key is
// the signer's, the leaf isn't self-signed, each certificate signs the
// one before it, and the trust anchor is left out.
type Header struct {
	KeyID      string
	X5C        []string // base64-encoded DER certificates (RFC 7515 §4.1.6)
	TrustChain []string // OpenID Federation 1.0 trust chain (Appendix F.1)
}

// Claims is a Key Attestation JWT's claims set (Appendix D.1).
type Claims struct {
	// Issuer is the attestation issuer's identifier ("iss") — shown in
	// Appendix D.1's own worked example but not separately itemized as
	// required/optional in its prose; treated as optional here, the
	// generic RFC 7519 claim it is.
	Issuer string

	IssuedAt int64 // REQUIRED

	// ExpiresAt: OPTIONAL, but "MUST be present if the attestation is
	// used with the JWT proof type" (Appendix D.1) — a context this
	// package doesn't know about at Claims-construction time, so that
	// requirement is left to the caller: package issuer refuses a jwt
	// proof whose key_attestation has no exp.
	ExpiresAt *int64

	// AttestedKeys is a non-empty array of attested public keys, each a
	// JWK (RFC 7517). REQUIRED.
	AttestedKeys []json.RawMessage

	// KeyStorage/UserAuthentication assert the attack-potential
	// resistance of the key storage component and the user
	// authentication methods gating it, respectively. Both OPTIONAL,
	// and "a non-empty array" when present (Appendix D.1): Issue omits
	// an empty one, and Parse refuses an empty one.
	KeyStorage         []AttackPotentialResistance
	UserAuthentication []AttackPotentialResistance

	Certification string         // OPTIONAL: URL to the key storage component's certification
	Nonce         string         // OPTIONAL: issuer-provided freshness nonce
	Status        map[string]any // OPTIONAL: see statuslist.StatusListRef.Claim
}

// wireClaims is Claims' JSON wire shape.
type wireClaims struct {
	Issuer             string                      `json:"iss,omitempty"`
	IssuedAt           int64                       `json:"iat"`
	ExpiresAt          *int64                      `json:"exp,omitempty"`
	AttestedKeys       []json.RawMessage           `json:"attested_keys"`
	KeyStorage         []AttackPotentialResistance `json:"key_storage,omitempty"`
	UserAuthentication []AttackPotentialResistance `json:"user_authentication,omitempty"`
	Certification      string                      `json:"certification,omitempty"`
	Nonce              string                      `json:"nonce,omitempty"`
	Status             map[string]any              `json:"status,omitempty"`
}

// Issue builds and signs a Key Attestation JWT.
func Issue(signer crypto.Signer, alg oid4vci.JOSEAlg, header Header, claims Claims) (string, error) {
	if claims.IssuedAt == 0 {
		return "", fmt.Errorf("attestation: Claims.IssuedAt is required")
	}
	if len(claims.AttestedKeys) == 0 {
		return "", fmt.Errorf("attestation: Claims.AttestedKeys must not be empty")
	}
	if err := header.checkX5C(signer); err != nil {
		return "", err
	}

	payload, err := json.Marshal(wireClaims(claims))
	if err != nil {
		return "", fmt.Errorf("attestation: marshal claims: %w", err)
	}

	compact, err := jose.Sign(alg, signer, joseHeader(TypHeader, header), payload)
	if err != nil {
		return "", fmt.Errorf("attestation: sign: %w", err)
	}
	return compact, nil
}

// checkX5C checks h.X5C, when set, as HAIP 1.0 §4.4.1 and §4.5.1
// require: the leaf's key is signer's, and the chain is one a signer
// presents (certchain.CheckPresentedChain: the leaf not self-signed,
// each certificate signing the one before, no anchor, no subject name
// or key repeated). A Verifier would refuse an attestation breaking
// these.
func (h Header) checkX5C(signer crypto.Signer) error {
	if len(h.X5C) == 0 {
		return nil
	}
	certs := make([]*x509.Certificate, len(h.X5C))
	for i, b64 := range h.X5C {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("attestation: Header.X5C[%d]: %w", i, err)
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return fmt.Errorf("attestation: Header.X5C[%d]: %w", i, err)
		}
	}
	key, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(certs[0].PublicKey) {
		return fmt.Errorf("attestation: Header.X5C's leaf certificate isn't the signer's")
	}
	if err := certchain.CheckPresentedChain(certs[0], certs[1:]); err != nil {
		return fmt.Errorf("attestation: Header.X5C: %w", err)
	}
	return nil
}

// joseHeader builds an attestation JWT's JOSE header: typ plus
// whichever of header's key-conveyance parameters are set.
func joseHeader(typ string, header Header) map[string]any {
	h := map[string]any{"typ": typ}
	if header.KeyID != "" {
		h["kid"] = header.KeyID
	}
	if len(header.X5C) > 0 {
		h["x5c"] = header.X5C
	}
	if len(header.TrustChain) > 0 {
		h["trust_chain"] = header.TrustChain
	}
	return h
}

// KeyAttestation is a parsed, but not yet signature-verified, Key
// Attestation JWT.
type KeyAttestation struct {
	header   map[string]any
	compact  string
	audience []string
	claims   wireClaims

	keyStorageStatus *KeyStorageStatus
}

// Parse parses a Key Attestation JWT without verifying its signature.
func Parse(compact string) (KeyAttestation, error) {
	header, payload, err := jose.DecodeUnverified(compact)
	if err != nil {
		return KeyAttestation{}, fmt.Errorf("attestation: %w", err)
	}
	// iat and exp are NumericDates, which may be fractional (RFC 7519
	// §2): read as numbers, their fraction dropped.
	var in struct {
		wireClaims
		Audience         json.RawMessage `json:"aud"`
		Status           json.RawMessage `json:"status"`
		KeyStorageStatus json.RawMessage `json:"key_storage_status"`
		IssuedAt         float64         `json:"iat"`
		ExpiresAt        *float64        `json:"exp,omitempty"`
	}
	if err := strictjson.Unmarshal(payload, &in); err != nil {
		return KeyAttestation{}, fmt.Errorf("attestation: unmarshal claims: %w", err)
	}
	if in.IssuedAt == 0 {
		return KeyAttestation{}, fmt.Errorf("attestation: claims are missing the required iat")
	}
	wire := in.wireClaims
	if in.Status != nil {
		if err := strictjson.Unmarshal(in.Status, &wire.Status); err != nil || wire.Status == nil {
			return KeyAttestation{}, fmt.Errorf("attestation: status must be an object when present")
		}
	}
	keyStorageStatus, err := parseKeyStorageStatus(in.KeyStorageStatus)
	if err != nil {
		return KeyAttestation{}, err
	}
	iat, err := jwtdate.FromFloat(in.IssuedAt)
	if err != nil {
		return KeyAttestation{}, fmt.Errorf("attestation: iat: %w", err)
	}
	wire.IssuedAt = iat.Unix()
	if in.ExpiresAt != nil {
		exp, err := jwtdate.FromFloat(*in.ExpiresAt)
		if err != nil {
			return KeyAttestation{}, fmt.Errorf("attestation: exp: %w", err)
		}
		expUnix := exp.Unix()
		wire.ExpiresAt = &expUnix
	}
	if len(wire.AttestedKeys) == 0 {
		return KeyAttestation{}, fmt.Errorf("attestation: claims are missing the required, non-empty attested_keys")
	}
	// Each is "A non-empty array of case sensitive strings" when
	// present (OID4VCI 1.0 Appendix D.1): absent (nil) claims no level,
	// but [] is malformed.
	if wire.KeyStorage != nil && len(wire.KeyStorage) == 0 {
		return KeyAttestation{}, fmt.Errorf("attestation: key_storage is an empty array; it must be non-empty when present")
	}
	if wire.UserAuthentication != nil && len(wire.UserAuthentication) == 0 {
		return KeyAttestation{}, fmt.Errorf("attestation: user_authentication is an empty array; it must be non-empty when present")
	}
	aud, err := jwtaud.Decode(in.Audience)
	if err != nil {
		return KeyAttestation{}, fmt.Errorf("attestation: %w", err)
	}
	return KeyAttestation{header: header, compact: compact, claims: wire, audience: aud, keyStorageStatus: keyStorageStatus}, nil
}

// parseKeyStorageStatus reads a key_storage_status claim, nil when raw is.
func parseKeyStorageStatus(raw json.RawMessage) (*KeyStorageStatus, error) {
	if raw == nil {
		return nil, nil
	}
	var in *struct {
		Status    map[string]any `json:"status"`
		ExpiresAt *float64       `json:"exp"`
	}
	if err := strictjson.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("attestation: key_storage_status: %w", err)
	}
	if in == nil || in.Status == nil {
		return nil, fmt.Errorf("attestation: key_storage_status must be an object with a status object when present")
	}
	out := &KeyStorageStatus{Status: in.Status}
	if in.ExpiresAt != nil {
		exp, err := jwtdate.FromFloat(*in.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("attestation: key_storage_status: exp: %w", err)
		}
		out.ExpiresAt = &exp
	}
	return out, nil
}

// KeyID returns the header's "kid", or "" if absent. Untrusted until
// Verify succeeds; use only to select which key to verify against.
func (a KeyAttestation) KeyID() string {
	kid, _ := a.header["kid"].(string)
	return kid
}

// Issuer returns the claims' "iss", or "" if absent. Untrusted until
// Verify succeeds; use only to select or check the key to verify
// against (issuer.X5CAttestationVerifier binds it to the signing
// certificate).
func (a KeyAttestation) Issuer() string { return a.claims.Issuer }

// X5C returns the header's "x5c" certificate chain, or nil if absent.
// Untrusted until Verify succeeds.
func (a KeyAttestation) X5C() []string { return stringSlice(a.header["x5c"]) }

// TrustChain returns the header's "trust_chain", or nil if absent.
// Untrusted until Verify succeeds.
func (a KeyAttestation) TrustChain() []string { return stringSlice(a.header["trust_chain"]) }

func stringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// VerifyOptions configures Verify.
type VerifyOptions struct {
	// Audience identifies the credential issuer processing this attestation.
	// A present aud must include it.
	Audience string

	// Now is used to check ExpiresAt, when present. Required only if
	// the parsed attestation actually carries an exp claim.
	Now time.Time

	// ExpectedNonce, if non-empty, must equal the attestation's nonce
	// claim.
	ExpectedNonce string

	// RequireExpiry, if true, rejects an attestation with no exp claim
	// — set this when using the attestation with the jwt proof type,
	// per Appendix D.1's "MUST be present if the attestation is used
	// with the JWT proof type."
	RequireExpiry bool
}

// VerifiedClaims is what remains once a Key Attestation has been
// verified.
type VerifiedClaims struct {
	Issuer             string
	IssuedAt           time.Time
	ExpiresAt          *time.Time
	AttestedKeys       []json.RawMessage
	KeyStorage         []AttackPotentialResistance
	UserAuthentication []AttackPotentialResistance
	Certification      string
	Nonce              string
	Status             map[string]any

	// KeyStorageStatus is the key_storage_status claim the EUDI Wallet's
	// TS3 (Wallet Unit Attestation, from version 1.5) adds and its
	// attestations carry instead of Status; nil when absent.
	KeyStorageStatus *KeyStorageStatus
}

// KeyStorageStatus is a key attestation's key_storage_status claim (EUDI
// Wallet TS3 §2.3.2): the revocation status of the key storage holding
// the attested keys, either of its type, shared by every attestation of
// that type, or of this Wallet's own (§2.5.2).
type KeyStorageStatus struct {
	// Status is a Token Status List reference, in the shape of a status
	// claim: statuslist.ParseStatusClaim reads it.
	Status map[string]any

	// ExpiresAt is until when the Wallet Provider keeps the status up to
	// date, often long after the attestation itself expires. TS3
	// requires it; nil when absent.
	ExpiresAt *time.Time
}

// KeyAttested reports whether pub is one of v's AttestedKeys — Appendix
// D.1's own requirement: "If used with the jwt proof type, the
// Credential Issuer MUST validate that the JWT used as a proof is
// signed by a key contained in the attestation in the JOSE Header."
func (v VerifiedClaims) KeyAttested(pub crypto.PublicKey) (bool, error) {
	for _, k := range v.AttestedKeys {
		ok, err := matchesPublicKey(k, pub)
		if err != nil {
			continue // an attested key this package can't parse is simply not a match, not a hard error
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// Verify checks a's signature against pub and its claims against opts.
// alg is the algorithm pub is trusted for, as the caller's trust
// policy resolved it, never a's own header's claim. Where it names
// Ed25519, a header spelling it under either of Ed25519's identifiers,
// EdDSA (RFC 8037) or Ed25519 (RFC 9864), verifies: both name one
// algorithm.
func (a KeyAttestation) Verify(pub crypto.PublicKey, alg oid4vci.JOSEAlg, opts VerifyOptions) (VerifiedClaims, error) {
	if typ, _ := a.header["typ"].(string); !jose.TypeIs(typ, TypHeader) {
		return VerifiedClaims{}, fmt.Errorf("attestation: typ is %q, want %q", typ, TypHeader)
	}
	if _, _, err := jose.Verify(jose.AlgAsHeaderSpells(alg, a.header), pub, a.compact); err != nil {
		return VerifiedClaims{}, fmt.Errorf("attestation: verify signature: %w", err)
	}
	if err := jwtaud.Check(a.audience, opts.Audience); err != nil {
		return VerifiedClaims{}, fmt.Errorf("attestation: %w", err)
	}
	c := a.claims

	var exp *time.Time
	if c.ExpiresAt != nil {
		t, err := jwtdate.FromUnix(*c.ExpiresAt)
		if err != nil {
			return VerifiedClaims{}, fmt.Errorf("attestation: exp: %w", err)
		}
		exp = &t
		if opts.Now.IsZero() {
			return VerifiedClaims{}, fmt.Errorf("attestation: VerifyOptions.Now is required when the attestation has an exp claim")
		}
		// RFC 7519 §4.1.4: the current time must be before exp.
		if !opts.Now.Before(t) {
			return VerifiedClaims{}, fmt.Errorf("attestation: expired")
		}
	} else if opts.RequireExpiry {
		return VerifiedClaims{}, fmt.Errorf("attestation: exp is required but absent")
	}

	if opts.ExpectedNonce != "" && c.Nonce != opts.ExpectedNonce {
		return VerifiedClaims{}, fmt.Errorf("attestation: nonce does not match the expected value")
	}

	issuedAt, err := jwtdate.FromUnix(c.IssuedAt)
	if err != nil {
		return VerifiedClaims{}, fmt.Errorf("attestation: iat: %w", err)
	}
	return VerifiedClaims{
		Issuer: c.Issuer, IssuedAt: issuedAt, ExpiresAt: exp,
		AttestedKeys: c.AttestedKeys, KeyStorage: c.KeyStorage, UserAuthentication: c.UserAuthentication,
		Certification: c.Certification, Nonce: c.Nonce, Status: c.Status,
		KeyStorageStatus: a.keyStorageStatus,
	}, nil
}
