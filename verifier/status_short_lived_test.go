package verifier_test

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testverify"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// shortLivedPolicy requires a status reference of every credential valid
// for more than a day.
func shortLivedPolicy() *verifier.StatusPolicy {
	return &verifier.StatusPolicy{
		Checker: statuslist.Checker{Roots: x509.NewCertPool()}, RequireReference: true, ReferenceOptionalWithin: 24 * time.Hour,
	}
}

// ReferenceOptionalWithin lets through a credential with no status whose
// signed validity period is short enough, and nothing else: not one that
// leaves an end of the period out, and not one whose status is there but
// can't be read.
func TestStatusPolicy_ReferenceOptionalWithin(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	valid := func(period time.Duration) verifier.VerifiedCredential {
		return verifier.VerifiedCredential{CredentialQueryID: "pid", Format: sdjwtvc.CredentialFormat, Claims: map[string]any{"vct": "x"}, ValidFrom: from, ValidUntil: from.Add(period)}
	}
	with := func(vc verifier.VerifiedCredential, change func(*verifier.VerifiedCredential)) verifier.VerifiedCredential {
		change(&vc)
		return vc
	}
	for name, tc := range map[string]struct {
		vcs     []verifier.VerifiedCredential
		refused bool
	}{
		"a day":                 {vcs: []verifier.VerifiedCredential{valid(day)}},
		"a second more":         {vcs: []verifier.VerifiedCredential{valid(day + time.Second)}, refused: true},
		"a day, an mdoc":        {vcs: []verifier.VerifiedCredential{with(valid(day), func(vc *verifier.VerifiedCredential) { vc.Format, vc.Claims = mdoc.CredentialFormat, nil })}},
		"beside a long one":     {vcs: []verifier.VerifiedCredential{valid(day), valid(30 * day)}, refused: true},
		"no start":              {vcs: []verifier.VerifiedCredential{with(valid(day), func(vc *verifier.VerifiedCredential) { vc.ValidFrom = time.Time{} })}, refused: true},
		"no end":                {vcs: []verifier.VerifiedCredential{with(valid(day), func(vc *verifier.VerifiedCredential) { vc.ValidUntil = time.Time{} })}, refused: true},
		"ends as it starts":     {vcs: []verifier.VerifiedCredential{valid(0)}, refused: true},
		"ends before it starts": {vcs: []verifier.VerifiedCredential{valid(-day)}, refused: true},
		"claims to be short-lived": {vcs: []verifier.VerifiedCredential{with(valid(30*day), func(vc *verifier.VerifiedCredential) {
			vc.Claims = map[string]any{"vct": "x", "shortLived": nil}
		})}, refused: true},
		"an SD-JWT status naming no known mechanism": {vcs: []verifier.VerifiedCredential{with(valid(day), func(vc *verifier.VerifiedCredential) {
			vc.Claims = map[string]any{"status": map[string]any{"status_List": map[string]any{}}}
		})}, refused: true},
		"an SD-JWT status that's null": {vcs: []verifier.VerifiedCredential{with(valid(day), func(vc *verifier.VerifiedCredential) {
			vc.Claims = map[string]any{"status": nil}
		})}, refused: true},
		"an mdoc status naming no known mechanism": {vcs: []verifier.VerifiedCredential{with(valid(day), func(vc *verifier.VerifiedCredential) {
			vc.Format, vc.MdocStatus = mdoc.CredentialFormat, &mdoc.Status{}
		})}, refused: true},
	} {
		if err := shortLivedPolicy().Check(t.Context(), tc.vcs...); (err != nil) != tc.refused {
			t.Errorf("%s: %v, want refused %v", name, err, tc.refused)
		}
	}
	strict := shortLivedPolicy()
	strict.ReferenceOptionalWithin = 0
	if err := strict.Check(t.Context(), valid(time.Second)); err == nil {
		t.Error("without ReferenceOptionalWithin, a credential with no reference is accepted")
	}
}

// A short-lived credential with a reference still has its status checked.
func TestStatusPolicy_ShortLivedWithReferenceIsChecked(t *testing.T) {
	now := time.Now()
	vc := verifier.VerifiedCredential{
		Format: mdoc.CredentialFormat, ValidFrom: now, ValidUntil: now.Add(time.Hour),
		MdocStatus: &mdoc.Status{StatusList: &mdoc.StatusListRef{URI: "http://status.example/1"}},
	}
	if err := shortLivedPolicy().Check(t.Context(), vc); err == nil {
		t.Error("a short-lived credential's status reference wasn't checked")
	}
}

// An SD-JWT VC's validity period is its nbf, or its iat without one, to
// its exp, and decides whether it needs a status reference.
func TestTransactions_ShortLivedSDJWTVC(t *testing.T) {
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	at := func(d time.Duration) *int64 { unix := start.Add(d).Unix(); return &unix }
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		claims    func(*sdjwtvc.Claims)
		from      time.Time
		noEnd     bool
		wantError string
	}{
		"nbf and exp": {claims: func(c *sdjwtvc.Claims) { c.Nbf, c.Exp = at(0), at(day) }, from: start},
		"iat and exp": {claims: func(c *sdjwtvc.Claims) { c.Additional["iat"], c.Exp = start.Unix(), at(day) }, from: start},
		"nbf before iat": {claims: func(c *sdjwtvc.Claims) {
			c.Nbf, c.Additional["iat"], c.Exp = at(-day), start.Unix(), at(day)
		}, wantError: "status reference"},
		"too long": {claims: func(c *sdjwtvc.Claims) { c.Nbf, c.Exp = at(0), at(day+time.Second) }, wantError: "status reference"},
		"no exp":   {claims: func(c *sdjwtvc.Claims) { c.Nbf = at(0) }, wantError: "status reference"},
		"exp only": {claims: func(c *sdjwtvc.Claims) { c.Exp = at(day) }, wantError: "status reference"},
		// The query doesn't ask for iat, so the wallet withholds it.
		"iat withheld":   {claims: func(c *sdjwtvc.Claims) { c.Additional["iat"], c.Exp = sdjwtvc.SD(start.Unix()), at(day) }, wantError: "status reference"},
		"iat not a date": {claims: func(c *sdjwtvc.Claims) { c.Additional["iat"], c.Exp = "today", at(day) }, wantError: "status reference"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTxFixtureWithClaims(t, tc.claims, func(c *verifier.TransactionsConfig) { c.Status = shortLivedPolicy() })
			const binding = "browser-binding-A"
			begun := f.begin(binding, false)
			_, err := f.txs.HandleResponse(t.Context(), f.answer(begun, nil))
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("HandleResponse = %v, want refused for its %s", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			view, err := f.txs.Lookup(t.Context(), begun.ID, binding)
			if err != nil {
				t.Fatal(err)
			}
			vc := view.Result.Credentials[0]
			if !vc.ValidFrom.Equal(tc.from) || !vc.ValidUntil.Equal(start.Add(day)) {
				t.Errorf("valid from %s until %s, want from %s for a day", vc.ValidFrom, vc.ValidUntil, tc.from)
			}
		})
	}
}

// An mdoc's validity period is its MSO's, from validFrom rather than
// signed, over either flow.
func TestVerifyResponse_ShortLivedMdoc(t *testing.T) {
	signed := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	from, until := signed.Add(time.Hour), signed.Add(3*time.Hour)
	for name, fixture := range map[string]mdocVerifyFixture{"redirect": newMdocVerifyFixture(t), "DC API": newMdocDCAPIVerifyFixture(t)} {
		fixture.f = testmdoc.IssueWith(t, func(c *mdoc.Claims) { c.Signed, c.ValidFrom, c.ValidUntil = signed, from, until })
		for within, refused := range map[time.Duration]bool{2 * time.Hour: false, 2*time.Hour - time.Second: true} {
			accepted := 0
			result, err := fixture.verifyWith(t, fixture.nonce, func(r *verifier.VerifyResponseRequest) {
				r.Status = shortLivedPolicy()
				r.Status.ReferenceOptionalWithin = within
				r.Accept = func(context.Context, string, verifier.VerifyResponseResult) error { accepted++; return nil }
			})
			if refused {
				if err == nil || accepted != 0 || !strings.Contains(err.Error(), "status reference") {
					t.Errorf("%s, within %s: %v, want refused for its status reference", name, within, err)
				}
				continue
			}
			vc := testverify.RequireOneCredential(t, result, err, "mdl")
			if !vc.ValidFrom.Equal(from) || !vc.ValidUntil.Equal(until) {
				t.Errorf("%s: valid from %s until %s, want %s until %s", name, vc.ValidFrom, vc.ValidUntil, from, until)
			}
		}
	}
}
