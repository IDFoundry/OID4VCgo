package walletflow

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// Copies of one credential may differ in what makes each a separate
// copy (validity, holder key, status entry, ID, pseudonymous subject),
// but not in what the holder is shown.
func TestSameHolderClaims(t *testing.T) {
	base := map[string]any{"vct": "pid", "given_name": "Alice", "age_over_18": true, "iat": 1.0, "cnf": map[string]any{"jwk": "a"}, "status": map[string]any{"idx": 1.0}}
	perCopy := map[string]any{"vct": "pid", "given_name": "Alice", "age_over_18": true, "iat": 2.0, "cnf": map[string]any{"jwk": "b"}, "status": map[string]any{"idx": 2.0}, "sub": "p2"}
	if !sameHolderClaims(base, perCopy) {
		t.Error("copies differing only per copy were refused")
	}
	for name, other := range map[string]map[string]any{
		"another name":  {"vct": "pid", "given_name": "Mallory", "age_over_18": true},
		"a claim fewer": {"vct": "pid", "given_name": "Alice"},
		"a claim more":  {"vct": "pid", "given_name": "Alice", "age_over_18": true, "birthdate": "2000-01-01"},
		"another type":  {"vct": "other", "given_name": "Alice", "age_over_18": true},
	} {
		if sameHolderClaims(base, other) {
			t.Errorf("%s: accepted", name)
		}
	}
	mdoc := map[string]any{"org.iso.18013.5.1": map[string]any{"family_name": "Doe"}}
	if sameHolderClaims(mdoc, map[string]any{"org.iso.18013.5.1": map[string]any{"family_name": "Roe"}}) {
		t.Error("mdoc copies with different elements accepted")
	}
}

// Copies sharing an SD-JWT VC's jti or sub, or a status list entry (an
// mdoc's too), are correlated; differing ones, and a jti in an mdoc's
// claims, aren't.
func TestCopiesCorrelated_Detection(t *testing.T) {
	ref := func(idx uint64) *statuslist.StatusListRef {
		return &statuslist.StatusListRef{URI: "https://status.example/1", Idx: idx}
	}
	two := func(a, b *statuslist.StatusListRef) []CredentialCopy {
		return []CredentialCopy{{StatusList: a}, {StatusList: b}}
	}
	for name, tc := range map[string]struct {
		format string
		copies []CredentialCopy
		claims []map[string]any
		want   bool
	}{
		"distinct":           {"dc+sd-jwt", two(ref(1), ref(2)), []map[string]any{{"jti": "a", "sub": "x"}, {"jti": "b", "sub": "y"}}, false},
		"one jti":            {"dc+sd-jwt", two(ref(1), ref(2)), []map[string]any{{"jti": "a"}, {"jti": "a"}}, true},
		"one sub":            {"dc+sd-jwt", two(nil, nil), []map[string]any{{"sub": "x"}, {"sub": "x"}}, true},
		"one status entry":   {"dc+sd-jwt", two(ref(1), ref(1)), []map[string]any{{}, {}}, true},
		"mdoc status entry":  {"mso_mdoc", two(ref(3), ref(3)), []map[string]any{{}, {}}, true},
		"mdoc namespace jti": {"mso_mdoc", two(nil, nil), []map[string]any{{"jti": "a"}, {"jti": "a"}}, false},
		"one copy":           {"dc+sd-jwt", []CredentialCopy{{StatusList: ref(1)}}, []map[string]any{{"jti": "a"}}, false},
	} {
		if got := copiesCorrelated(tc.format, tc.copies, tc.claims); got != tc.want {
			t.Errorf("%s: copiesCorrelated = %v, want %v", name, got, tc.want)
		}
	}
}

// Copies sharing a disclosure digest, an mdoc identifier list entry, or
// a validity timestamp to the second, are correlated: every Verifier
// receives those. A timestamp
// rounded to the day isn't counted, nor are copies differing in both.
func TestCopiesCorrelated_DigestsAndTimestamps(t *testing.T) {
	ca, caKey := testcert.CA(t, "correlation test CA")
	leaf, leafKey := testcert.Leaf(t, "correlation test issuer", ca, caKey)
	now := time.Now()
	sdjwt := func(nbf, exp int64) string {
		t.Helper()
		c, _, err := sdjwtvc.Issue(leafKey, jose.ES256, sdjwtvc.Claims{
			VCT: "urn:x", Nbf: &nbf, Exp: &exp,
			Additional: map[string]any{"given_name": sdjwtvc.SD("Alice"), "nationalities": []any{sdjwtvc.SDElement("DE")}},
		}, sdjwtvc.IssueOptions{IssuerCertificate: leaf})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	day := now.UTC().Truncate(24 * time.Hour).Unix()
	exp := sdjwtvc.RoundedExp(now, 48*time.Hour)
	precise := now.Unix()
	reused := sdjwt(day, exp)
	mdocCopy := func(signed time.Time) string {
		t.Helper()
		f := testmdoc.IssueWith(t, func(c *mdoc.Claims) {
			c.Signed, c.ValidFrom, c.ValidUntil = signed, signed, signed.Add(time.Hour)
		})
		raw, err := f.IssuerSigned.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	updated := func(update time.Time) string {
		t.Helper()
		start := now.UTC().Truncate(24 * time.Hour)
		f := testmdoc.IssueWith(t, func(c *mdoc.Claims) {
			c.Signed, c.ValidFrom, c.ValidUntil = start, start, start.Add(24*time.Hour)
			c.ExpectedUpdate = &update
		})
		raw, err := f.IssuerSigned.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	listed := func(id string) string {
		t.Helper()
		start := now.UTC().Truncate(24 * time.Hour)
		f := testmdoc.IssueWith(t, func(c *mdoc.Claims) {
			c.Signed, c.ValidFrom, c.ValidUntil = start, start, start.Add(24*time.Hour)
			c.IdentifierList = &mdoc.IdentifierListRef{ID: []byte(id), URI: "https://status.example/ids"}
		})
		raw, err := f.IssuerSigned.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	at := now.Truncate(time.Second)
	sharedMdoc := mdocCopy(at.Add(time.Second))
	nextDay := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	for name, tc := range map[string]struct {
		format string
		a, b   string
		want   bool
	}{
		"sd-jwt, rounded to the day": {"dc+sd-jwt", sdjwt(day, exp), sdjwt(day, exp), false},
		"sd-jwt, one precise nbf":    {"dc+sd-jwt", sdjwt(precise, exp), sdjwt(precise, exp), true},
		"sd-jwt, distinct precise":   {"dc+sd-jwt", sdjwt(precise, exp), sdjwt(precise+1, exp), false},
		"sd-jwt, reused disclosures": {"dc+sd-jwt", reused, reused, true},
		"mdoc, one precise signed":   {"mso_mdoc", mdocCopy(at), mdocCopy(at), true},
		"mdoc, distinct precise":     {"mso_mdoc", mdocCopy(at), mdocCopy(at.Add(-time.Second)), false},
		"mdoc, reused value digests": {"mso_mdoc", sharedMdoc, sharedMdoc, true},
		"mdoc, one precise update":   {"mso_mdoc", updated(at), updated(at), true},
		"mdoc, update to the day":    {"mso_mdoc", updated(nextDay), updated(nextDay), false},
		"mdoc, one identifier entry": {"mso_mdoc", listed("id-1"), listed("id-1"), true},
		"mdoc, distinct identifiers": {"mso_mdoc", listed("id-1"), listed("id-2"), false},
		"unreadable copies":          {"dc+sd-jwt", "x", "x", false},
	} {
		copies := []CredentialCopy{{Credential: tc.a}, {Credential: tc.b}}
		if got := copiesCorrelated(tc.format, copies, []map[string]any{{}, {}}); got != tc.want {
			t.Errorf("%s: copiesCorrelated = %v, want %v", name, got, tc.want)
		}
	}
}

func TestMdocCopyRandoms(t *testing.T) {
	f := testmdoc.Issue(t)
	raw, err := f.IssuerSigned.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	marks := marksOf(mdoc.CredentialFormat, base64.RawURLEncoding.EncodeToString(raw))
	for _, item := range f.IssuerSigned.NameSpaces[testmdoc.Namespace] {
		if !slices.Contains(marks.itemRandoms, string(item.Random)) {
			t.Fatalf("missing random for %s", item.ElementIdentifier)
		}
	}
}

func TestPresentationLinkable_MdocItemRandoms(t *testing.T) {
	// Both copies use the same ordinary digest IDs, with distinct MSO digests.
	// Compare the decoded elements at the same point as receipt of a verified batch.
	marks := func(copyName, given, family string) copyMarks {
		d0 := sha256.Sum256([]byte(copyName + " given"))
		d1 := sha256.Sum256([]byte(copyName + " family"))
		return mdocMarks(map[string][]mdoc.IssuerSignedItem{testmdoc.Namespace: {
			{DigestID: 0, ElementIdentifier: "given_name", Random: []byte(given)},
			{DigestID: 1, ElementIdentifier: "family_name", Random: []byte(family)},
		}}, mdoc.MobileSecurityObject{ValueDigests: map[string]mdoc.DigestIDs{testmdoc.Namespace: {0: d0[:], 1: d1[:]}}})
	}
	const a, b, c, d = "0123456789abcdef", "123456789abcdef0", "23456789abcdef01", "3456789abcdef012"
	first := marks("first", a, b)
	for _, tc := range []struct {
		name   string
		second copyMarks
		want   bool
	}{
		{"same random in different elements", marks("second", c, a), true},
		{"distinct randoms with the same digest IDs", marks("second", c, d), false},
		{"repeat within only one copy", marks("second", c, c), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Presentation{
				w:   &Wallet{cfg: Config{CopyPolicy: CopyPerPresentation}, deps: Dependencies{Clock: oid4vci.ClockFunc(time.Now)}},
				req: wallet.AuthorizationRequest{ClientID: "second-verifier"},
				byID: map[string]StoredCredential{"doc": {
					Copies:           []CredentialCopy{{Presented: true, ShownTo: []string{VerifierHash("first-verifier")}}, {}},
					CopiesCorrelated: marksShared([]copyMarks{first, tc.second}),
				}},
			}
			if got := p.Linkable("doc"); got != tc.want {
				t.Errorf("Linkable = %v, want %v", got, tc.want)
			}
		})
	}
}
