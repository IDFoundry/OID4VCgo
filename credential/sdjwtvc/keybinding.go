package sdjwtvc

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwtdate"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// KeyBindingClaims is the input to NewKeyBindingJWT (RFC 9901 §4.3).
type KeyBindingClaims struct {
	Audience string // REQUIRED
	Nonce    string // REQUIRED
	Extra    map[string]any

	// Clock supplies the time the Key Binding JWT is issued at, its iat
	// (RFC 9901 §4.3); nil means the system clock. A holder that keeps a checked or
	// deliberately corrected clock passes it, so the iat a Verifier
	// checks for freshness (KeyBindingCheck.MaxAge, MaxClockSkew) is
	// the time the holder tells everywhere else.
	Clock oid4vci.Clock
}

// NewKeyBindingJWT signs a Key Binding JWT over presentation using
// signer/alg. signer must correspond to the public key the Issuer
// published in the SD-JWT's cnf claim (RFC 9901 §4.1.2) — that's the
// key a Verifier checks against (§4.3.2). Its iat is claims.Clock's time,
// or the system clock's.
func NewKeyBindingJWT(signer crypto.Signer, alg oid4vci.JOSEAlg, presentation Presentation, hashAlg HashAlg, claims KeyBindingClaims) (string, error) {
	if claims.Audience == "" || claims.Nonce == "" {
		return "", fmt.Errorf("sdjwtvc: KeyBindingClaims.Audience and Nonce are required")
	}
	sdHash, err := presentation.SDHash(hashAlg)
	if err != nil {
		return "", err
	}
	now := clocks.Now(claims.Clock)

	payload := make(map[string]any, len(claims.Extra)+4)
	for k, v := range claims.Extra {
		payload[k] = v
	}
	payload["iat"] = now.Unix()
	payload["aud"] = claims.Audience
	payload["nonce"] = claims.Nonce
	payload["sd_hash"] = sdHash

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("sdjwtvc: marshal key binding claims: %w", err)
	}
	kbJWT, err := jose.Sign(alg, signer, map[string]any{"typ": KeyBindingTyp}, raw)
	if err != nil {
		return "", fmt.Errorf("sdjwtvc: sign key binding JWT: %w", err)
	}
	return kbJWT, nil
}

// KeyBindingCheck configures VerifyKeyBindingJWT.
type KeyBindingCheck struct {
	ExpectedAudience string
	ExpectedNonce    string
	// ExpectedSDHash is the presented SD-JWT's sd_hash
	// (Presentation.SDHash). REQUIRED: the Key Binding JWT must carry
	// a matching sd_hash (RFC 9901 §4.3), or it binds no presentation.
	ExpectedSDHash string

	// MaxClockSkew is how far Now may be behind the holder's clock: a
	// Key Binding JWT whose iat is later than Now by more than this
	// (or than MaxAge, if that's less) is refused, and its own exp and
	// nbf, if it has them, are each widened by it. Zero refuses an iat
	// after Now at all: a holder whose clock runs a second ahead is
	// refused, so a Verifier sets a little, a minute say.
	MaxClockSkew time.Duration

	// MaxAge rejects a Key Binding JWT whose iat is older than MaxAge
	// (RFC 9901 §7.3 step 5.e). An iat in the future is bounded by
	// MaxClockSkew, never by more than MaxAge: a forward-dated iat is
	// just as clearly not "the current time" as a stale one (the OIDF
	// conformance suite's kb-jwt-iat-in-future negative test presents
	// one a year ahead). Clock defaults to the system clock, or the
	// clock of the role running the check.
	// REQUIRED (must be positive): VerifyKeyBindingJWT rejects the Go
	// zero value rather than silently treating "unset" as "no
	// freshness check at all" — a caller that left this unset would
	// otherwise accept an old-but-otherwise-valid Key Binding JWT for
	// the same transaction indefinitely (aud/nonce/sd_hash still all
	// have to match exactly, so this was never a primary bypass, but
	// it was a real defense-in-depth gap for anyone who expected
	// "unset" to mean "sensible default" rather than "off" — found
	// comparing this package's own trust-boundary DX against FAPIgo's).
	MaxAge time.Duration
	Clock  oid4vci.Clock
}

// VerifyKeyBindingJWT validates a Key Binding JWT per RFC 9901 §7.3
// steps 5.b-5.h against the holder's public key and check's
// expectations, returning its claims.
func VerifyKeyBindingJWT(kbJWT string, holderPub crypto.PublicKey, alg oid4vci.JOSEAlg, check KeyBindingCheck) (map[string]any, error) {
	if check.MaxAge <= 0 {
		return nil, fmt.Errorf("sdjwtvc: KeyBindingCheck.MaxAge is required (must be positive)")
	}
	if check.MaxClockSkew < 0 {
		return nil, fmt.Errorf("sdjwtvc: KeyBindingCheck.MaxClockSkew must not be negative")
	}
	// An empty expected value would match a Key Binding JWT missing that
	// claim altogether, leaving it replayable across Verifiers (aud) or
	// requests (nonce).
	if check.ExpectedAudience == "" || check.ExpectedNonce == "" {
		return nil, fmt.Errorf("sdjwtvc: KeyBindingCheck.ExpectedAudience and ExpectedNonce are required")
	}
	// Likewise sd_hash: without it the Key Binding JWT could be paired
	// with any SD-JWT, or any set of disclosures, of the same holder.
	if check.ExpectedSDHash == "" {
		return nil, fmt.Errorf("sdjwtvc: KeyBindingCheck.ExpectedSDHash is required")
	}
	header, raw, err := jose.Verify(alg, holderPub, kbJWT)
	if err != nil {
		return nil, fmt.Errorf("sdjwtvc: verify key binding JWT signature: %w", err)
	}
	if typ, _ := header["typ"].(string); !jose.TypeIs(typ, KeyBindingTyp) {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT typ is %q, want %q", typ, KeyBindingTyp)
	}

	var claims map[string]any
	if err := strictjson.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("sdjwtvc: unmarshal key binding claims: %w", err)
	}

	if aud, _ := claims["aud"].(string); aud != check.ExpectedAudience {
		return nil, fmt.Errorf("sdjwtvc: %w: its aud does not match the expected audience", ErrNotThisRequest)
	}
	if nonce, _ := claims["nonce"].(string); nonce != check.ExpectedNonce {
		return nil, fmt.Errorf("sdjwtvc: %w: its nonce does not match the expected value", ErrNotThisRequest)
	}
	sdHash, ok := claims["sd_hash"].(string)
	if !ok || sdHash == "" {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT has no sd_hash")
	}
	if sdHash != check.ExpectedSDHash {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT sd_hash does not match the presented SD-JWT")
	}

	iat, ok := claims["iat"].(float64)
	if !ok {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT iat claim is missing or not a number")
	}
	now := clocks.Now(check.Clock)
	issued, err := jwtdate.FromFloat(iat)
	if err != nil {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT iat: %w", err)
	}
	// Times compared, not a negated age: that overflows for an iat far
	// in the future.
	t := now
	// A holder signs at the current time: a later iat is the holder's
	// clock running ahead, which only MaxClockSkew allows for.
	if issued.After(t.Add(min(check.MaxClockSkew, check.MaxAge))) {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT iat is too far in the future (issued %s from now, more than the clock skew allowed, %s)", issued.Sub(t), min(check.MaxClockSkew, check.MaxAge))
	}
	if issued.Before(t.Add(-check.MaxAge)) {
		return nil, fmt.Errorf("sdjwtvc: key binding JWT is too old (issued %s ago)", t.Sub(issued))
	}
	// exp and nbf are optional in a Key Binding JWT, but registered
	// claims: when present, each is a NumericDate and holds (RFC 7519
	// §4.1.4, §4.1.5).
	if err := checkValidityWindow(claims, t, check.MaxClockSkew, "key binding JWT ", "key binding JWT"); err != nil {
		return nil, err
	}
	return claims, nil
}

// ErrNotThisRequest is wrapped by VerifyKeyBindingJWT, and so by Verify,
// when the Key Binding JWT is for another audience or nonce: a
// presentation made for another request, or replayed from one.
var ErrNotThisRequest = errors.New("key binding JWT is for another request")
