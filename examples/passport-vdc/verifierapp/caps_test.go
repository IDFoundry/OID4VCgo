package verifierapp_test

import (
	"io"
	"net/http"
	"net/url"
	"testing"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotest"
)

// TestCreateRequest_CapsOpenPages: POST /demo/requests, which needs no
// login, creates at most MaxRequests pages (100 by default), each
// holding its requests until it expires; the next is refused with 503,
// and no cookie, rather than adding to what the verifier holds.
func TestCreateRequest_CapsOpenPages(t *testing.T) {
	env := demotest.New(t, nil)
	env.StartVerifier(t, nil)
	client := *env.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(scenario string) *http.Response {
		t.Helper()
		resp, err := demotest.PostForm(&client, env.VerifierURL+"/demo/requests", url.Values{"scenario": {scenario}})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	const defaultMax = 100
	for i := range defaultMax {
		if resp := post("age"); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("request %d of %d answered %d, want 303", i+1, defaultMax, resp.StatusCode)
		}
	}
	over := post("age")
	if over.StatusCode != http.StatusServiceUnavailable || len(over.Cookies()) != 0 {
		t.Fatalf("request %d answered %d with %d cookies, want 503 and none", defaultMax+1, over.StatusCode, len(over.Cookies()))
	}
	// Every scenario shares the cap: the pages are what's held.
	if resp := post("signup"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("another scenario past the cap: %d, want 503", resp.StatusCode)
	}
}
