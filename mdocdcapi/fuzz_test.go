package mdocdcapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/weborigin"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// FuzzVerifyResponse feeds VerifyResponse arbitrary responses, seeded
// with a valid one: whatever a page posts back, it returns an error or
// a verified document, never panicking.
func FuzzVerifyResponse(f *testing.F) {
	h := newHarness(f, bothNames())
	f.Add(respond(f, h.request.Data, testOrigin, h.f))
	f.Add("")
	f.Add("gmVkY2FwaaA") // ["dcapi", {}]
	p := VerifyParams{Pending: h.request.Pending, IssuerKeys: fixedIssuerKey{pub: h.f.IssuerKey.Public()}, Assurance: verifier.AssuranceDevelopment}
	f.Fuzz(func(t *testing.T, response string) {
		p := p
		p.Response = response
		_, _ = VerifyResponse(context.Background(), p)
	})
}

// FuzzParseRequest feeds ParseRequest arbitrary request data, seeded
// with a signed request, and checks the reader and answers what parses:
// whatever a page asks, the wallet returns an error or a request, never
// panicking.
func FuzzParseRequest(f *testing.F) {
	h := newWalletHarness(f, bothNames())
	f.Add(h.data)
	f.Add([]byte(`{"deviceRequest":"oA","encryptionInfo":"oA"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		in, err := ParseRequest(data, testOrigin)
		if err != nil {
			return
		}
		_, _ = in.VerifyReader(h.roots, time.Time{})
		for i, d := range in.Documents {
			var elements [][2]string
			for ns, els := range d.Elements {
				for el := range els {
					elements = append(elements, [2]string{ns, el})
				}
			}
			_, _ = in.Respond(i, h.f.IssuerSigned, h.f.DeviceKey, elements)
		}
	})
}

// FuzzOriginChecks feeds the Verifier's origin checks an arbitrary
// request origin and allow-list entry: an origin they accept is one a
// browser gives (weborigin.Check), https or loopback http, and the
// entry normalizes to it.
func FuzzOriginChecks(f *testing.F) {
	for _, s := range [][2]string{
		{testOrigin, testOrigin}, {testOrigin, "HTTPS://Verifier.Example:443/"}, {"http://localhost:8080", "http://LOCALHOST:8080"},
		{"https://verifier.example/", testOrigin}, {"http://verifier.example", ""}, {"https://[::1]:443", "https://[::1]"},
	} {
		f.Add(s[0], s[1], true)
	}
	f.Fuzz(func(t *testing.T, origin, allowed string, development bool) {
		assurance := verifier.AssuranceProduction
		if development {
			assurance = verifier.AssuranceDevelopment
		}
		var origins []string
		if allowed != "" {
			origins = []string{allowed}
		}
		if checkPendingOrigin(VerifyParams{Pending: Pending{Origin: origin}, Origins: origins, Assurance: assurance}) != nil {
			return
		}
		if err := weborigin.CheckPage(origin, development); err != nil {
			t.Fatalf("accepted %q, which isn't a page's origin: %v", origin, err)
		}
		if allowed != "" && weborigin.Normalize(allowed) != origin {
			t.Fatalf("accepted %q under Origins %q", origin, allowed)
		}
		if !development && !strings.HasPrefix(origin, "https://") {
			t.Fatalf("accepted %q under production", origin)
		}
	})
}
