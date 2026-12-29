package mdocdcapi

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// MinimizeResult leaves every returned document without its status
// reference and validity dates, which Accept still gets, and keeps what
// was asked for.
func TestVerifyResponse_MinimizeResult(t *testing.T) {
	h := newMultiHarness(t)
	answers := []Answer{h.answer(0), h.answer(2)}
	for _, i := range []int{0, 2} {
		h.fixtures[i] = testmdoc.IssueWith(t, func(c *mdoc.Claims) {
			c.DocType, c.Status = multiTypes[i], &mdoc.StatusListRef{Idx: 7, URI: "https://issuer.example.com/statuslists/1"}
		})
		h.keys[multiTypes[i]] = h.fixtures[i].IssuerKey.Public()
		answers[i/2] = h.answer(i)
	}
	encrypted, err := h.incoming.RespondDocuments(t.Context(), answers)
	if err != nil {
		t.Fatal(err)
	}
	single := newHarness(t, bothNames())
	for name, run := range map[string]func(accept func(context.Context, string, verifier.VerifyResponseResult) error, minimize bool) ([]Verified, error){
		"several documents": func(accept func(context.Context, string, verifier.VerifyResponseResult) error, minimize bool) ([]Verified, error) {
			return VerifyResponseDocuments(t.Context(), VerifyParams{
				Pending: h.request.Pending, Response: base64.RawURLEncoding.EncodeToString(encrypted), IssuerKeys: h.keys,
				Assurance: verifier.AssuranceDevelopment, NoStatusCheck: true, Accept: accept, MinimizeResult: minimize,
			})
		},
		"one document": func(accept func(context.Context, string, verifier.VerifyResponseResult) error, minimize bool) ([]Verified, error) {
			v, err := verify(t, single, respond(t, single.request.Data, testOrigin, single.f), func(p *VerifyParams) {
				p.NoStatusCheck, p.Accept, p.MinimizeResult = true, accept, minimize
			})
			return []Verified{v}, err
		},
	} {
		for _, minimize := range []bool{false, true} {
			var accepted []verifier.VerifiedCredential
			got, err := run(func(_ context.Context, _ string, r verifier.VerifyResponseResult) error {
				accepted = r.Credentials
				return nil
			}, minimize)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if len(got) != len(accepted) {
				t.Fatalf("%s: %d documents, but Accept got %d", name, len(got), len(accepted))
			}
			for i, v := range got {
				if accepted[i].ValidUntil.IsZero() || (name == "several documents") != (accepted[i].MdocStatus != nil) {
					t.Errorf("%s: Accept got valid until %s, status %v", name, accepted[i].ValidUntil, accepted[i].MdocStatus)
				}
				vc := v.Credential()
				if left := v.ValidityInfo != (mdoc.ValidityInfo{}) || vc.ValidFrom != (time.Time{}) || vc.ValidUntil != (time.Time{}); left == minimize {
					t.Errorf("%s, minimized %v: validity %+v", name, minimize, v.ValidityInfo)
				}
				if minimize && v.Status != nil {
					t.Errorf("%s: a minimized document keeps its status reference", name)
				}
				if len(v.NameSpaces) == 0 || v.DocType == "" {
					t.Errorf("%s, minimized %v: lost what was asked for: %+v", name, minimize, v)
				}
			}
		}
	}
}
