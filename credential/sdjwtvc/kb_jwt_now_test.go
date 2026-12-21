package sdjwtvc

import (
	"encoding/json"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
)

// A Key Binding JWT's iat is the time KeyBindingClaims.Clock tells, so a
// holder with a checked or corrected clock signs at the time it tells
// everywhere else, and a Verifier at that time finds it fresh; nil is
// time.Now.
func TestNewKeyBindingJWT_Now(t *testing.T) {
	issuerKey, holderKey := testKey(t), testKey(t)
	sdjwt, _, err := Issue(issuerKey, jose.ES256, Claims{VCT: "vc-type", CNF: map[string]any{"jwk": jwkFromECDSA(t, &holderKey.PublicKey)}}, IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pres, err := Parse(sdjwt)
	if err != nil {
		t.Fatal(err)
	}
	sdHash, err := pres.SDHash(SHA256)
	if err != nil {
		t.Fatal(err)
	}

	at := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	kb, err := NewKeyBindingJWT(holderKey, jose.ES256, pres, SHA256, KeyBindingClaims{Audience: "aud", Nonce: "n", Clock: oid4vci.ClockFunc(func() time.Time { return at })})
	if err != nil {
		t.Fatal(err)
	}
	if iat := keyBindingIat(t, kb); iat != at.Unix() {
		t.Errorf("iat = %d, want Clock's %d", iat, at.Unix())
	}
	if _, err := VerifyKeyBindingJWT(kb, &holderKey.PublicKey, jose.ES256, KeyBindingCheck{
		ExpectedAudience: "aud", ExpectedNonce: "n", ExpectedSDHash: sdHash, MaxAge: time.Minute, Clock: oid4vci.ClockFunc(func() time.Time { return at }),
	}); err != nil {
		t.Errorf("a Verifier at the same time: %v, want accepted", err)
	}

	before := time.Now().Unix()
	kb, err = NewKeyBindingJWT(holderKey, jose.ES256, pres, SHA256, KeyBindingClaims{Audience: "aud", Nonce: "n"})
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().Unix()
	if iat := keyBindingIat(t, kb); iat < before || iat > after {
		t.Errorf("without Clock, iat = %d, want time.Now's, in [%d, %d]", iat, before, after)
	}
}

// keyBindingIat is kb's iat claim.
func keyBindingIat(t *testing.T, kb string) int64 {
	t.Helper()
	_, payload, err := jose.DecodeUnverified(kb)
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Iat int64 `json:"iat"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Iat
}
