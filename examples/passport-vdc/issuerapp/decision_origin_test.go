package issuerapp_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cms"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/demotest"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/issuerapp"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/walletprovider"
)

// TestDecision_OriginIsTheIssuerURLsOrigin: the approval form's
// same-origin check compares the browser's Origin with the issuer URL's
// origin, so an issuer URL with a path (which fapi.ParseIssuerURL
// accepts) still takes its own browsers' approvals, while another
// site's form, and a request with no Origin at all (the CLI wallet's
// approver), are treated as before.
func TestDecision_OriginIsTheIssuerURLsOrigin(t *testing.T) {
	provider, err := walletprovider.New(demotest.ProviderIssuer)
	if err != nil {
		t.Fatal(err)
	}
	newApp := func(issuerURL string) *issuerapp.App {
		t.Helper()
		app, err := issuerapp.New(issuerapp.Config{
			IssuerURL: issuerURL, CSCAPool: &cms.GenericCertPool{},
			Wallet: issuerapp.WalletClient{
				ClientID: demotest.WalletClientID, RedirectURIs: []string{demotest.RedirectURI},
				ProviderIssuer: demotest.ProviderIssuer, ProviderCA: provider.CACertificatePEM(),
			},
		})
		if err != nil {
			t.Fatalf("issuerapp.New(%q): %v", issuerURL, err)
		}
		return app
	}
	post := func(app *issuerapp.App, origin string) int {
		t.Helper()
		form := url.Values{"decision": {"approve"}, "code": {"000000"}}
		req := httptest.NewRequest(http.MethodPost, "https://issuer.example/authorize/decision", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec.Code
	}
	// Past the origin check, the POST fails for want of the interaction
	// cookie: 400, not 403.
	const pastOriginCheck = http.StatusBadRequest
	for _, tc := range []struct {
		name, issuerURL, origin string
		want                    int
	}{
		{"own origin", "https://issuer.example", "https://issuer.example", pastOriginCheck},
		{"own origin, issuer URL with a path", "https://issuer.example/tenant", "https://issuer.example", pastOriginCheck},
		{"no Origin header", "https://issuer.example/tenant", "", pastOriginCheck},
		{"another site", "https://issuer.example/tenant", "https://evil.example", http.StatusForbidden},
		{"the issuer URL itself isn't an origin", "https://issuer.example/tenant", "https://issuer.example/tenant", http.StatusForbidden},
	} {
		if got := post(newApp(tc.issuerURL), tc.origin); got != tc.want {
			t.Errorf("%s: issuer %s, Origin %q: POST /authorize/decision answered %d, want %d", tc.name, tc.issuerURL, tc.origin, got, tc.want)
		}
	}
}
