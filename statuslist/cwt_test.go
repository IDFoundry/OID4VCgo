package statuslist

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/internal/cose"
)

func TestIssueVerifyTokenCWT(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits1, []uint8{0, 1, 0, 1}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	exp := time.Now().Add(24 * time.Hour).Unix()
	claims := TokenClaims{
		Sub:        "https://example.com/statuslists/1",
		Iat:        time.Now().Add(-2 * time.Hour).Unix(),
		Exp:        &exp,
		StatusList: sl,
	}

	token, err := IssueTokenCWT(key, cose.ES256, claims, []byte("12"))
	if err != nil {
		t.Fatalf("IssueTokenCWT: %v", err)
	}

	got, err := VerifyTokenCWT(token, &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner})
	if err != nil {
		t.Fatalf("VerifyTokenCWT: %v", err)
	}
	if got.Sub != claims.Sub {
		t.Errorf("Sub = %q, want %q", got.Sub, claims.Sub)
	}
	if got.Iat != claims.Iat {
		t.Errorf("Iat = %d, want %d", got.Iat, claims.Iat)
	}
	if got.StatusList.Bits != Bits1 {
		t.Errorf("Bits = %d, want 1", got.StatusList.Bits)
	}
	status, err := got.StatusList.Status(1)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status != 1 {
		t.Errorf("status[1] = %d, want 1", status)
	}
}

func TestVerifyTokenCWTRejectsExpired(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits1, []uint8{0}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	exp := time.Now().Add(-time.Hour).Unix()
	token, err := IssueTokenCWT(key, cose.ES256, TokenClaims{
		Sub:        "https://example.com/statuslists/1",
		Iat:        time.Now().Add(-2 * time.Hour).Unix(),
		Exp:        &exp,
		StatusList: sl,
	}, nil)
	if err != nil {
		t.Fatalf("IssueTokenCWT: %v", err)
	}
	if _, err := VerifyTokenCWT(token, &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner}); err == nil {
		t.Errorf("VerifyTokenCWT accepted an expired token")
	}
}

// A text typ is a media type, matched case-insensitively in ASCII; another is
// refused, as is a ttl that isn't positive (draft-14 §5.2).
func TestVerifyTokenCWT_TypAndTTL(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits1, []uint8{0}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sign := func(typ string, ttl any) []byte {
		t.Helper()
		payload := map[int]interface{}{
			cwtClaimSub:        "https://example.com/statuslists/1",
			cwtClaimIat:        time.Now().Unix(),
			cwtClaimStatusList: cwtStatusList{Bits: sl.Bits, Lst: []byte{0}},
		}
		if ttl != nil {
			payload[cwtClaimTTL] = ttl
		}
		raw, err := cbor.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		sign1, err := cose.SignTagged(cose.ES256, key, cose.Headers{Typ: typ}, cose.Headers{}, raw, nil)
		if err != nil {
			t.Fatalf("SignTagged: %v", err)
		}
		return sign1
	}
	for name, tc := range map[string]struct {
		token []byte
		ok    bool
	}{
		"typ in another case": {sign("Application/StatusList+CWT", nil), true},
		"another typ":         {sign("not-a-statuslist+cwt", nil), false},
		"numeric string":      {sign("279", nil), false},
		// Case-insensitive in ASCII alone (RFC 6838 §4.2): "ſ" (U+017F)
		// folds to "s" in Unicode, not here.
		"typ with a long s": {sign("application/\u017ftatuslist+cwt", nil), false},
		"ttl 0":             {sign(CWTTokenMediaType, 0), false},
		"fractional ttl":    {sign(CWTTokenMediaType, 1.5), false},
	} {
		if _, err := VerifyTokenCWT(tc.token, &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner}); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerifyTokenCWT_ContentFormat(t *testing.T) {
	key := testKey(t)
	raw, err := cbor.Marshal(map[int]any{
		cwtClaimSub:        "https://example.com/statuslists/1",
		cwtClaimIat:        time.Now().Unix(),
		cwtClaimStatusList: cwtStatusList{Bits: Bits1, Lst: []byte{0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	format := cose.Headers{TypContentFormat: new(uint16(279))}
	for name, tc := range map[string]struct {
		protected, unprotected cose.Headers
		ok                     bool
	}{
		"registered":   {format, cose.Headers{}, true},
		"other":        {cose.Headers{TypContentFormat: new(uint16(278))}, cose.Headers{}, false},
		"zero":         {cose.Headers{TypContentFormat: new(uint16(0))}, cose.Headers{}, false},
		"unprotected":  {cose.Headers{}, format, false},
		"both buckets": {cose.Headers{Typ: CWTTokenMediaType}, format, false},
	} {
		tagged, err := cose.SignTagged(cose.ES256, key, tc.protected, tc.unprotected, raw, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for form, token := range map[string][]byte{"tagged": tagged, "untagged": tagged[1:]} {
			_, err := VerifyTokenCWT(token, &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner})
			if (err == nil) != tc.ok {
				t.Errorf("%s %s: %v, want success %t", name, form, err, tc.ok)
			}
		}
	}
}

// A signed CWT Status List Token is refused without the claims
// draft-14 §5.2 requires (sub, iat, status_list with bits 1, 2, 4 or
// 8), with an iat beyond the clock skew in the future, or without its
// typ in the protected header.
func TestVerifyTokenCWT_RefusesClaims(t *testing.T) {
	key := testKey(t)
	now := time.Now()
	valid := func() map[int]any {
		return map[int]any{
			cwtClaimSub:        "https://example.com/statuslists/1",
			cwtClaimIat:        now.Unix(),
			cwtClaimStatusList: cwtStatusList{Bits: Bits1, Lst: []byte{0}},
		}
	}
	// Signed without IssueTokenCWT's checks, which refuse some of these.
	sign := func(protected, unprotected cose.Headers, mutate func(map[int]any)) []byte {
		t.Helper()
		payload := valid()
		if mutate != nil {
			mutate(payload)
		}
		raw, err := cbor.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		sign1, err := cose.SignTagged(cose.ES256, key, protected, unprotected, raw, nil)
		if err != nil {
			t.Fatalf("SignTagged: %v", err)
		}
		return sign1
	}
	typ := cose.Headers{Typ: CWTTokenMediaType}
	for name, tc := range map[string]struct {
		token []byte
		opts  VerifyOptions
		want  string
	}{
		"no sub":               {sign(typ, cose.Headers{}, func(c map[int]any) { delete(c, cwtClaimSub) }), VerifyOptions{}, "sub claim"},
		"an empty sub":         {sign(typ, cose.Headers{}, func(c map[int]any) { c[cwtClaimSub] = "" }), VerifyOptions{}, "sub claim"},
		"no iat":               {sign(typ, cose.Headers{}, func(c map[int]any) { delete(c, cwtClaimIat) }), VerifyOptions{}, "iat claim"},
		"iat beyond a skew":    {sign(typ, cose.Headers{}, func(c map[int]any) { c[cwtClaimIat] = now.Add(10 * time.Second).Unix() }), VerifyOptions{MaxClockSkew: time.Second}, "in the future"},
		"iat an hour ahead":    {sign(typ, cose.Headers{}, func(c map[int]any) { c[cwtClaimIat] = now.Add(time.Hour).Unix() }), VerifyOptions{}, "in the future"},
		"no typ":               {sign(cose.Headers{}, cose.Headers{}, nil), VerifyOptions{}, "CWT typ"},
		"typ only unprotected": {sign(cose.Headers{}, typ, nil), VerifyOptions{}, "CWT typ"},
		"bits 3":               {sign(typ, cose.Headers{}, func(c map[int]any) { c[cwtClaimStatusList] = cwtStatusList{Bits: 3, Lst: []byte{0}} }), VerifyOptions{}, "bits is invalid"},
		"bits 0":               {sign(typ, cose.Headers{}, func(c map[int]any) { c[cwtClaimStatusList] = cwtStatusList{Lst: []byte{0}} }), VerifyOptions{}, "bits is invalid"},
		"no status_list":       {sign(typ, cose.Headers{}, func(c map[int]any) { delete(c, cwtClaimStatusList) }), VerifyOptions{}, "status_list claim"},
	} {
		tc.opts.UnboundSigner = AnyListSigner
		if _, err := VerifyTokenCWT(tc.token, &key.PublicKey, cose.ES256, tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, tc.want)
		}
	}
	if _, err := VerifyTokenCWT(sign(typ, cose.Headers{}, nil), &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner}); err != nil {
		t.Errorf("the valid token: refused: %v", err)
	}
}

func TestIssueTokenCWTRequiresSub(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits1, []uint8{0}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := IssueTokenCWT(key, cose.ES256, TokenClaims{Iat: 1, StatusList: sl}, nil); err == nil {
		t.Errorf("IssueTokenCWT accepted TokenClaims with no Sub")
	}
}

func TestVerifyTokenCWTRejectsMalformedInput(t *testing.T) {
	key := testKey(t)
	if _, err := VerifyTokenCWT([]byte("not cbor"), &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner}); err == nil {
		t.Errorf("VerifyTokenCWT accepted malformed input")
	}
}

// TestVectorCWTStatusListToken decodes draft-ietf-oauth-status-list-12
// §5.2's own non-normative Status List Token example (a real,
// spec-published COSE_Sign1_Tagged CWT — not one this package
// produced) and checks every claim this package's parseCWTClaims
// extracts against the values the draft's own CBOR-annotated
// breakdown publishes. The draft gives no example signing key, so this
// checks decoding, not signature verification — the CWT counterpart to
// credential/mdoc's Annex D digest vectors.
func TestVectorCWTStatusListToken(t *testing.T) {
	token := mustHexCWT(t, "d2845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b637774"+
		"a1044231325850a502782168747470733a2f2f6578616d706c652e636f6d2f7374617475736c697374732f"+
		"31061a648c5bea041a8898dfea19fffe19a8c019fffda2646269747301636c73744a78dadbb918000217015d"+
		"584064b10e1ed8874064d944e483e53b97b0349a7897db9f875986c501d88203bb0a278de3410fff7a99387c"+
		"ceffbc84c4fb6a24bf82b61bc09815c76cb5f9e2d9be")

	protected, _, raw, err := cose.DecodeUnverifiedTagged(token)
	if err != nil {
		t.Fatalf("DecodeUnverifiedTagged: %v", err)
	}
	if protected.Typ != CWTTokenMediaType {
		t.Errorf("Typ = %q, want %q", protected.Typ, CWTTokenMediaType)
	}
	if protected.Alg != cose.ES256 {
		t.Errorf("Alg = %d, want ES256", protected.Alg)
	}

	var decoded map[int]interface{}
	if err := cbor.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	claims, err := parseCWTClaims(decoded)
	if err != nil {
		t.Fatalf("parseCWTClaims: %v", err)
	}

	if claims.Sub != "https://example.com/statuslists/1" {
		t.Errorf("Sub = %q", claims.Sub)
	}
	if claims.Iat != 1686920170 {
		t.Errorf("Iat = %d, want 1686920170", claims.Iat)
	}
	if claims.Exp == nil || *claims.Exp != 2291720170 {
		t.Errorf("Exp = %v, want 2291720170", claims.Exp)
	}
	if claims.TTL == nil || *claims.TTL != 43200 {
		t.Errorf("TTL = %v, want 43200", claims.TTL)
	}
	if claims.StatusList.Bits != Bits1 {
		t.Errorf("Bits = %d, want 1", claims.StatusList.Bits)
	}
	wantLst := base64.RawURLEncoding.EncodeToString(mustHexCWT(t, "78dadbb918000217015d"))
	if claims.StatusList.Lst != wantLst {
		t.Errorf("Lst = %q, want %q", claims.StatusList.Lst, wantLst)
	}
}

// TestVectorCWTStatusListTokenUntagged decodes draft-14 §5.2's Status
// List Token example, which (unlike draft-12's, above) is an untagged
// COSE_Sign1 — draft-14 dropped the tag from its CWT examples, and the
// normative text requires neither form — checking the same claims.
func TestVectorCWTStatusListTokenUntagged(t *testing.T) {
	token := mustHexCWT(t, "845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b637774"+
		"a1044231325850a502782168747470733a2f2f6578616d706c652e636f6d2f7374617475736c697374732f"+
		"31061a648c5bea041a8898dfea19fffe19a8c019fffda2646269747301636c73744a78dadbb918000217015d"+
		"58405e1dfcf3b4499621dd2585c9cdd3f702543c040f1c6947e6d07b0092948ffb6d33ccff503c6938daecbc"+
		"57d3de5c9067b16da45c530e905b33a4787fba5d0599")

	protected, _, raw, err := cose.DecodeUnverified(token)
	if err != nil {
		t.Fatalf("DecodeUnverified: %v", err)
	}
	if protected.Typ != CWTTokenMediaType {
		t.Errorf("Typ = %q, want %q", protected.Typ, CWTTokenMediaType)
	}
	var decoded map[int]interface{}
	if err := cbor.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	claims, err := parseCWTClaims(decoded)
	if err != nil {
		t.Fatalf("parseCWTClaims: %v", err)
	}
	if claims.Sub != "https://example.com/statuslists/1" || claims.Iat != 1686920170 || claims.StatusList.Bits != Bits1 {
		t.Errorf("claims = %+v", claims)
	}
}

// TestVerifyTokenCWTAcceptsUntagged checks VerifyTokenCWT verifies a
// Status List Token CWT whether or not it carries the COSE_Sign1 tag:
// this package issues it tagged (draft-12's example), draft-14's example
// is untagged, and the normative text requires neither.
func TestVerifyTokenCWTAcceptsUntagged(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits1, []uint8{0, 1, 0}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tagged, err := IssueTokenCWT(key, cose.ES256, TokenClaims{Sub: "https://example.com/statuslists/1", Iat: time.Now().Unix(), StatusList: sl}, nil)
	if err != nil {
		t.Fatalf("IssueTokenCWT: %v", err)
	}
	if tagged[0] != 0xd2 {
		t.Fatalf("issued token doesn't start with tag 18 (0xd2): %x", tagged[:1])
	}
	for name, token := range map[string][]byte{"tagged": tagged, "untagged": tagged[1:]} {
		if _, err := VerifyTokenCWT(token, &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner}); err != nil {
			t.Errorf("VerifyTokenCWT(%s): %v", name, err)
		}
	}
}

// TestVectorCWTReferencedTokenStatusClaim decodes draft-12 §6.3's own
// non-normative "Referenced Token in CWT format" example and checks
// ParseCWTStatusClaim against the exact idx/uri it publishes.
func TestVectorCWTReferencedTokenStatusClaim(t *testing.T) {
	token := mustHexCWT(t, "d28443a10126a1044231325866a502653132333435017368747470733a2f2f65786"+
		"16d706c652e636f6d061a648c5bea041a8898dfea19ffffa16b7374617475735f6c69"+
		"7374a2636964780063757269782168747470733a2f2f6578616d706c652e636f6d2f"+
		"7374617475736c697374732f3158400c5aeec0aa51ffe7c1bd50def316df26e0d424"+
		"94ba7d5e168bf4dddc0cac365793754eb8e6dd3452210614dcef25e9ccbc35f62689"+
		"9f1b23dddad6d8c514106c")

	_, _, raw, err := cose.DecodeUnverifiedTagged(token)
	if err != nil {
		t.Fatalf("DecodeUnverifiedTagged: %v", err)
	}
	var decoded map[int]interface{}
	if err := cbor.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	statusRaw, ok := decoded[CWTClaimStatus]
	if !ok {
		t.Fatalf("claims are missing key %d (status)", CWTClaimStatus)
	}
	var status map[string]interface{}
	if err := decodeCBORValue(statusRaw, &status); err != nil {
		t.Fatalf("decode status claim: %v", err)
	}

	ref, err := ParseCWTStatusClaim(status)
	if err != nil {
		t.Fatalf("ParseCWTStatusClaim: %v", err)
	}
	if ref.Idx != 0 {
		t.Errorf("Idx = %d, want 0", ref.Idx)
	}
	if ref.URI != "https://example.com/statuslists/1" {
		t.Errorf("URI = %q", ref.URI)
	}
}

func TestCheckCWT_FullFlow(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits2, []uint8{0, 1, 2, 0, 1}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const uri = "https://example.com/statuslists/1"
	token, err := IssueTokenCWT(key, cose.ES256, TokenClaims{
		Sub:        uri,
		Iat:        time.Now().Unix(),
		StatusList: sl,
	}, nil)
	if err != nil {
		t.Fatalf("IssueTokenCWT: %v", err)
	}

	ref := StatusListRef{Idx: 2, URI: uri}
	status, claims, err := CheckCWT(token, &key.PublicKey, cose.ES256, ref, VerifyOptions{UnboundSigner: AnyListSigner})
	if err != nil {
		t.Fatalf("CheckCWT: %v", err)
	}
	if status != StatusSuspended {
		t.Errorf("status = %v, want %v", status, StatusSuspended)
	}
	if claims.Sub != uri {
		t.Errorf("Sub = %q, want %q", claims.Sub, uri)
	}
}

func TestCheckCWT_RejectsMismatchedURI(t *testing.T) {
	key := testKey(t)
	sl, err := New(Bits1, []uint8{0}, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token, err := IssueTokenCWT(key, cose.ES256, TokenClaims{
		Sub:        "https://example.com/statuslists/1",
		Iat:        time.Now().Unix(),
		StatusList: sl,
	}, nil)
	if err != nil {
		t.Fatalf("IssueTokenCWT: %v", err)
	}

	ref := StatusListRef{Idx: 0, URI: "https://example.com/statuslists/OTHER"}
	if _, _, err := CheckCWT(token, &key.PublicKey, cose.ES256, ref, VerifyOptions{UnboundSigner: AnyListSigner}); err == nil {
		t.Errorf("CheckCWT accepted a token whose sub doesn't match the Referenced Token's uri")
	}
}

func TestCWTStatusClaimRoundTrip(t *testing.T) {
	ref := StatusListRef{Idx: 5, URI: "https://example.com/statuslists/1"}
	claim, err := ref.CWTStatusClaim()
	if err != nil {
		t.Fatalf("CWTStatusClaim: %v", err)
	}
	got, err := ParseCWTStatusClaim(claim)
	if err != nil {
		t.Fatalf("ParseCWTStatusClaim: %v", err)
	}
	if got != ref {
		t.Errorf("round-tripped = %+v, want %+v", got, ref)
	}
}

func TestCWTStatusClaimRequiresURI(t *testing.T) {
	if _, err := (StatusListRef{Idx: 1}).CWTStatusClaim(); err == nil {
		t.Errorf("CWTStatusClaim accepted an empty URI")
	}
}

// TestToInt64Claim covers toInt64Claim's own branches directly — found
// only ever exercised via its int64 or in-range-uint64 branch through
// other tests, leaving the uint64 overflow guard and the
// wrong-CBOR-type error path unproven.
func TestToInt64Claim(t *testing.T) {
	if got, err := toInt64Claim(int64(42)); err != nil || got != 42 {
		t.Errorf("toInt64Claim(int64(42)) = (%d, %v), want (42, nil)", got, err)
	}
	if got, err := toInt64Claim(uint64(42)); err != nil || got != 42 {
		t.Errorf("toInt64Claim(uint64(42)) = (%d, %v), want (42, nil)", got, err)
	}
	if _, err := toInt64Claim(uint64(1) << 63); err == nil {
		t.Errorf("toInt64Claim(1<<63) = nil error, want error (out of range)")
	}
	if _, err := toInt64Claim("not a number"); err == nil {
		t.Errorf("toInt64Claim(string) = nil error, want error (wrong type)")
	}
}

func TestParseCWTStatusClaimRejectsMissingFields(t *testing.T) {
	if _, err := ParseCWTStatusClaim(map[string]interface{}{}); err == nil {
		t.Errorf("ParseCWTStatusClaim accepted a status claim with no status_list member")
	}
	if _, err := ParseCWTStatusClaim(map[string]interface{}{
		"status_list": map[string]interface{}{"uri": "https://example.com"},
	}); err == nil {
		t.Errorf("ParseCWTStatusClaim accepted a status_list missing idx")
	}
	if _, err := ParseCWTStatusClaim(map[string]interface{}{
		"status_list": map[string]interface{}{"idx": uint64(0)},
	}); err == nil {
		t.Errorf("ParseCWTStatusClaim accepted a status_list missing uri")
	}
}

func mustHexCWT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// TestVerifyTokenCWTLargeList: a CWT Status List Token past COSE's
// default 64 KiB verifies, as a JWT one of that size does — a list
// grows with the credentials it covers.
func TestVerifyTokenCWTLargeList(t *testing.T) {
	key := testKey(t)
	// Random statuses don't compress, so the token stays large.
	statuses := make([]uint8, 1<<20)
	if _, err := rand.Read(statuses); err != nil {
		t.Fatal(err)
	}
	for i := range statuses {
		statuses[i] &= 3
	}
	sl, err := New(Bits2, statuses, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	token, err := IssueTokenCWT(key, cose.ES256, TokenClaims{Sub: "https://example.com/statuslists/1", Iat: time.Now().Unix(), StatusList: sl}, []byte("12"))
	if err != nil {
		t.Fatalf("IssueTokenCWT: %v", err)
	}
	if len(token) <= 1<<16 {
		t.Fatalf("token is %d bytes; the test needs one past 64 KiB", len(token))
	}
	if _, err := VerifyTokenCWT(token, &key.PublicKey, cose.ES256, VerifyOptions{UnboundSigner: AnyListSigner}); err != nil {
		t.Errorf("VerifyTokenCWT of a %d-byte token: %v", len(token), err)
	}
}
