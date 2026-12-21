package wallet_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

// verifierReply starts a TLS response_uri that checks the submitted
// "response" form parameter and answers with status, contentType and
// body.
func verifierReply(t *testing.T, status int, contentType, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, sent := r.Header["User-Agent"]; sent {
			t.Error("wallet sent User-Agent to response_uri")
		}
		if r.Method != http.MethodPost || r.PostFormValue("response") != "the-jwe" {
			http.Error(w, "unexpected request", http.StatusTeapot)
			return
		}
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSubmitDirectPostResponse(t *testing.T) {
	for name, tc := range map[string]struct {
		status      int
		contentType string
		body        string
		want        string // expected RedirectURI
		wantErr     string // substring; "" for success
	}{
		"redirect_uri":          {200, "application/json", `{"redirect_uri":"https://verifier.example/continue?response_code=abc"}`, "https://verifier.example/continue?response_code=abc", ""},
		"json with charset":     {200, "application/json; charset=utf-8", `{"redirect_uri":"https://verifier.example/cb"}`, "https://verifier.example/cb", ""},
		"no redirect_uri":       {200, "application/json", `{}`, "", ""},
		"not json":              {200, "text/plain", `ok`, "", ""},
		"http redirect_uri":     {200, "application/json", `{"redirect_uri":"http://verifier.example/cb"}`, "", "isn't an absolute URI the Wallet can follow"},
		"relative redirect_uri": {200, "application/json", `{"redirect_uri":"/cb"}`, "", "isn't an absolute URI the Wallet can follow"},
		"javascript redirect":   {200, "application/json", `{"redirect_uri":"javascript:alert(1)"}`, "", "isn't an absolute URI the Wallet can follow"},
		"wallet scheme":         {200, "application/json", `{"redirect_uri":"openid4vp://?request_uri=https://v.example/r"}`, "", "isn't an absolute URI the Wallet can follow"},
		"offer scheme":          {200, "application/json", `{"redirect_uri":"HAIP-VCI://?credential_offer_uri=x"}`, "", "isn't an absolute URI the Wallet can follow"},
		"mdoc wallet scheme":    {200, "application/json", `{"redirect_uri":"mdoc-openid4vp://?request_uri=https://v.example/r"}`, "", "isn't an absolute URI the Wallet can follow"},
		"eudi wallet scheme":    {200, "application/json", `{"redirect_uri":"eudi-openid4vp://?request_uri=https://v.example/r"}`, "", "isn't an absolute URI the Wallet can follow"},
		// Android's: an intent: URI launches any app component, with
		// extras; content: reads a content provider's data.
		"intent redirect":      {200, "application/json", `{"redirect_uri":"Intent://x#Intent;component=com.example/.Activity;end"}`, "", "isn't an absolute URI the Wallet can follow"},
		"content redirect":     {200, "application/json", `{"redirect_uri":"content://com.example.provider/data"}`, "", "isn't an absolute URI the Wallet can follow"},
		"android-app redirect": {200, "application/json", `{"redirect_uri":"android-app://com.example/https/example.com/"}`, "", "isn't an absolute URI the Wallet can follow"},
		// OpenID4VP §8.2: any absolute URI, which HAIP 1.0 §5.1 has the
		// Wallet follow: the Verifier's own app's, say.
		"app scheme redirect_uri": {200, "application/json", `{"redirect_uri":"com.example.verifier:/done?response_code=abc"}`, "com.example.verifier:/done?response_code=abc", ""},
		// User info in the authority reads as one host and opens
		// another; no Verifier's return page needs it.
		"userinfo redirect_uri":  {200, "application/json", `{"redirect_uri":"https://verifier.example@evil.example/done?response_code=abc"}`, "", "user info"},
		"userinfo in app scheme": {200, "application/json", `{"redirect_uri":"com.example.verifier://verifier.example@evil.example/done"}`, "", "user info"},
		"malformed json":         {200, "application/json", `{"redirect_uri":`, "", "parse reply"},
		"oversized reply":        {200, "application/json", `{"x":"` + strings.Repeat("a", 70<<10) + `"}`, "", "exceeds"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := verifierReply(t, tc.status, tc.contentType, tc.body)
			got, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got.RedirectURI != tc.want {
				t.Fatalf("SubmitDirectPostResponse = %+v, %v; want redirect %q", got, err, tc.want)
			}
		})
	}
}

// A redirect_uri with user info in its authority is refused, the
// presentation delivered, whatever Config.VerifierRedirectSchemes
// allows, and the refusal doesn't echo a password it carried; the
// same URI without the user info is followed.
func TestSubmitDirectPostResponse_RefusesUserInfo(t *testing.T) {
	ctx := context.Background()
	refused := verifierReply(t, http.StatusOK, "application/json", `{"redirect_uri":"https://verifier.example:secret-password@evil.example/done?response_code=abc"}`)
	_, err := wallet.SubmitDirectPostResponse(ctx, refused.Client(), refused.URL, "the-jwe")
	switch {
	case err == nil || !strings.Contains(err.Error(), "user info"):
		t.Fatalf("SubmitDirectPostResponse = %v, want a refusal naming the user info", err)
	case !errors.Is(err, wallet.ErrResponseDelivered):
		t.Errorf("SubmitDirectPostResponse = %v, want it to report the presentation delivered", err)
	case strings.Contains(err.Error(), "secret-password"):
		t.Errorf("SubmitDirectPostResponse = %v, want the password redacted", err)
	}
	deps := validDependencies()
	deps.HTTP = refused.Client()
	cfg := validConfig()
	cfg.VerifierRedirectSchemes = []string{"https"}
	w, err := wallet.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.SubmitDirectPostResponse(ctx, refused.URL, "the-jwe"); err == nil || !strings.Contains(err.Error(), "user info") {
		t.Errorf("(*Wallet).SubmitDirectPostResponse = %v, want a refusal naming the user info", err)
	}

	followed := verifierReply(t, http.StatusOK, "application/json", `{"redirect_uri":"https://evil.example/done?response_code=abc"}`)
	if got, err := wallet.SubmitDirectPostResponse(ctx, followed.Client(), followed.URL, "the-jwe"); err != nil || got.RedirectURI != "https://evil.example/done?response_code=abc" {
		t.Errorf("without the user info: %+v, %v; want it followed", got, err)
	}
}

// A redirect_uri that opens a system handler rather than the
// Verifier's page or app — an app's install prompt or store page, a
// call, a message, the settings, a Shortcut, a map — is refused, though
// the response reached the Verifier.
func TestSubmitDirectPostResponse_RefusesSystemHandlers(t *testing.T) {
	for _, uri := range []string{
		"itms-services://?action=download-manifest&url=https://attacker.example/app.plist",
		"itms-apps://apps.apple.com/app/id1", "ITMS-APPSS://apps.apple.com/app/id1", "market://details?id=com.attacker.app",
		"ms-appinstaller:?source=https://attacker.example/app.msix", "ms-windows-store://pdp/?productid=x",
		"tel:+15555550100", "facetime:+15555550100", "facetime-audio:+15555550100",
		"sms:+15555550100?body=hello", "smsto:+15555550100", "mms:+15555550100", "mmsto:+15555550100",
		"mailto:victim@example.com?body=x", "ms-settings:privacy", "shortcuts://run-shortcut?name=Export",
		"geo:0,0?q=x", "maps://?q=x",
	} {
		srv := verifierReply(t, http.StatusOK, "application/json", `{"redirect_uri":"`+uri+`"}`)
		got, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe")
		if !errors.Is(err, wallet.ErrResponseDelivered) || got.RedirectURI != "" {
			t.Errorf("%s: SubmitDirectPostResponse = %+v, %v; want it refused, the response delivered", uri, got, err)
		}
	}
}

func TestVerifierRedirectSystemSchemes(t *testing.T) {
	for _, scheme := range strings.Fields(
		"googlechrome googlechromes x-safari-http x-safari-https " +
			"microsoft-edge-http microsoft-edge-https opera-http opera-https firefox brave " +
			"prefs app-prefs app-settings x-apple.systempreferences workflow webcal " +
			"itms-beta itms itmss macappstore macappstores callto sip sips skype " +
			"search search-ms ms-msdt ms-officecmd ms-word ms-excel ms-powerpoint ") {
		srv := verifierReply(t, http.StatusOK, "application/json", `{"redirect_uri":"`+strings.ToUpper(scheme)+`:example"}`)
		got, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe")
		if !errors.Is(err, wallet.ErrResponseDelivered) || got.RedirectURI != "" {
			t.Errorf("%s: redirect %q, error %v", scheme, got.RedirectURI, err)
		}
	}
}

func TestSubmitDirectPostResponse_Rejected(t *testing.T) {
	srv := verifierReply(t, http.StatusBadRequest, "application/json", `{"error":"invalid_request","error_description":"nonce mismatch"}`)
	_, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe")
	var rejected *wallet.DirectPostRejectedError
	if !errors.As(err, &rejected) || rejected.StatusCode != http.StatusBadRequest || rejected.Code != "invalid_request" || rejected.Description != "nonce mismatch" {
		t.Fatalf("error = %#v, want a DirectPostRejectedError carrying the verifier's error", err)
	}
}

func TestSubmitDirectPostResponse_RejectedTextSanitized(t *testing.T) {
	srv := verifierReply(t, http.StatusBadRequest, "application/json",
		`{"error":"invalid_request\nFAKE LOG LINE","error_description":"`+strings.Repeat("x", 1000)+`"}`)
	_, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe")
	var rejected *wallet.DirectPostRejectedError
	if !errors.As(err, &rejected) {
		t.Fatalf("error = %#v, want a DirectPostRejectedError", err)
	}
	if rejected.Code != "invalid_requestFAKE LOG LINE" {
		t.Errorf("Code = %q, want the control character dropped", rejected.Code)
	}
	if n := len([]rune(rejected.Description)); n != 257 || !strings.HasSuffix(rejected.Description, "…") {
		t.Errorf("Description is %d runes, want 256 plus an ellipsis", n)
	}
}

// TestSubmitDirectPostResponse_DoesNotFollowRedirects checks a redirect
// from response_uri is refused without the response being resent to its
// target — here plain http, whose reply could name any redirect_uri.
func TestSubmitDirectPostResponse_DoesNotFollowRedirects(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"redirect_uri":"https://attacker.example/phish"}`))
	}))
	t.Cleanup(target.Close)
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/response", status)
		}))
		t.Cleanup(srv.Close)
		_, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe")
		if err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Errorf("status %d: error = %v, want a refused redirect", status, err)
		}
	}
	if targetHit.Load() {
		t.Error("the response was resent to the redirect target")
	}
}

// redirectingClient stands in for an HTTPClient other than *http.Client
// that followed a redirect: its reply comes from another URL.
type redirectingClient struct{ from string }

func (c redirectingClient) Do(req *http.Request) (*http.Response, error) {
	final, err := http.NewRequest(http.MethodGet, c.from, nil)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK, Request: final,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(strings.NewReader(`{"redirect_uri":"https://attacker.example/phish"}`)),
	}, nil
}

// (*Wallet).SubmitDirectPostResponse posts through the Wallet's own
// client: one trusting the Verifier reaches it, and the hardened one
// New builds by default refuses a response_uri on a loopback address.
func TestWalletSubmitDirectPostResponse(t *testing.T) {
	srv := verifierReply(t, http.StatusOK, "application/json", `{"redirect_uri":"https://verifier.example/cb"}`)
	deps := validDependencies()
	deps.HTTP = srv.Client()
	w, err := wallet.New(validConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.SubmitDirectPostResponse(context.Background(), srv.URL, "the-jwe"); err != nil || got.RedirectURI != "https://verifier.example/cb" {
		t.Fatalf("SubmitDirectPostResponse = %+v, %v", got, err)
	}

	var hit atomic.Bool
	internal := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer internal.Close()
	cfg := validConfig()
	cfg.Fetch.AllowLoopbackHTTP = false
	deps.HTTP = nil
	hardened, err := wallet.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hardened.SubmitDirectPostResponse(context.Background(), internal.URL, "the-jwe"); !errors.Is(err, fapihttp.ErrSSRFBlocked) || hit.Load() {
		t.Fatalf("posted to a loopback response_uri: %v, want fapihttp.ErrSSRFBlocked", err)
	}
}

// With Config.VerifierRedirectSchemes set, (*Wallet).SubmitDirectPostResponse
// follows a redirect_uri only with https or one of them, compared
// without case: another is refused, though the response reached the
// Verifier. The package-level form, with no Config, follows any scheme
// it doesn't always refuse.
func TestWalletSubmitDirectPostResponse_VerifierRedirectSchemes(t *testing.T) {
	for name, tc := range map[string]struct {
		schemes  []string
		redirect string
		followed bool
	}{
		"https":                  {[]string{"com.example.verifier"}, "https://verifier.example/done", true},
		"a scheme named":         {[]string{"com.example.verifier"}, "com.example.verifier:/done", true},
		"named in another case":  {[]string{"COM.Example.Verifier"}, "com.example.VERIFIER:/done", true},
		"a scheme not named":     {[]string{"com.example.verifier"}, "com.other.app:/done?response_code=x", false},
		"https alone":            {[]string{"https"}, "com.example.verifier:/done", false},
		"https alone, for https": {[]string{"https"}, "https://verifier.example/done", true},
		"none named":             {nil, "com.other.app:/done", true},
	} {
		srv := verifierReply(t, http.StatusOK, "application/json", `{"redirect_uri":"`+tc.redirect+`"}`)
		cfg, deps := validConfig(), validDependencies()
		cfg.VerifierRedirectSchemes, deps.HTTP = tc.schemes, srv.Client()
		w, err := wallet.New(cfg, deps)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := w.SubmitDirectPostResponse(context.Background(), srv.URL, "the-jwe")
		switch {
		case tc.followed && (err != nil || got.RedirectURI != tc.redirect):
			t.Errorf("%s: SubmitDirectPostResponse = %+v, %v; want the redirect followed", name, got, err)
		case !tc.followed && (!errors.Is(err, wallet.ErrResponseDelivered) || got.RedirectURI != ""):
			t.Errorf("%s: SubmitDirectPostResponse = %+v, %v; want it refused, the response delivered", name, got, err)
		}
		if got, err := wallet.SubmitDirectPostResponse(context.Background(), srv.Client(), srv.URL, "the-jwe"); err != nil || got.RedirectURI != tc.redirect {
			t.Errorf("%s: package-level SubmitDirectPostResponse = %+v, %v; want the redirect followed", name, got, err)
		}
	}
}

func TestSubmitDirectPostResponse_RefusesReplyFromElsewhere(t *testing.T) {
	_, err := wallet.SubmitDirectPostResponse(context.Background(), redirectingClient{from: "http://elsewhere.example/r"}, "https://verifier.example/response", "the-jwe")
	if err == nil || !strings.Contains(err.Error(), "not response_uri") {
		t.Fatalf("error = %v, want the reply from elsewhere refused", err)
	}
}
