package wallet_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestDPoPResourceClient_ResourceOrigins(t *testing.T) {
	const issuer = "https://issuer.example"
	const other = "https://deferred.example"

	var gotNonce, nextNonce string
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		_, proof := jwtParts(t, req.Header.Get("DPoP"))
		gotNonce, _ = proof["nonce"].(string)
		res := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		if nextNonce != "" {
			res.Header.Set("DPoP-Nonce", nextNonce)
		}
		return res, nil
	})
	token, key := fapi.NewSecret("access"), testP256Key(t)
	resource := w.DPoPResourceClient(token, key)
	endpoint, err := url.Parse("https://ISSUER.example:443/credential")
	if err != nil {
		t.Fatal(err)
	}
	user := resource.(wallet.DPoPNonceUser)
	user.UseDPoPNonce(t.Context(), endpoint, "credential-seed")
	user.UseDPoPNonce(t.Context(), endpoint, "invalid value")
	user.UseDPoPNonce(t.Context(), nil, "ignored")
	user.UseDPoPNonce(t.Context(), &url.URL{Path: "/relative"}, "ignored")
	for _, tc := range []struct{ target, want, next string }{
		{other + "/deferred", "", "deferred-1"},
		{issuer + "/credential?format=mdoc", "credential-seed", "credential-2"},
		{issuer + ":8443/notification", "", "port-1"},
		{"http://issuer.example/notification", "", "http-1"},
		{"https://ISSUER.example:0443/notification", "credential-2", ""},
		{other + "/another", "deferred-1", ""},
		{issuer + ":08443/another", "port-1", ""},
		{"http://ISSUER.example:80/another", "http-1", ""},
	} {
		nextNonce = tc.next
		getResource(t, resource, tc.target)
		if gotNonce != tc.want {
			t.Errorf("%s nonce = %q, want %q", tc.target, gotNonce, tc.want)
		}
	}
	nextNonce = ""
	getResource(t, w.DPoPResourceClient(token, key), issuer+"/credential")
	if gotNonce != "" {
		t.Errorf("a new token client used nonce %q", gotNonce)
	}
}

func TestDPoPResourceClient_NonceResponses(t *testing.T) {
	const target = "https://issuer.example/credential"
	const challenge = `DPoP error="use_dpop_nonce"`
	for _, tc := range []struct {
		name            string
		status          int
		nonces          []string
		auth            []string
		retry           string
		secondChallenge string
		next            string
	}{
		{name: "success rotates", status: 201, nonces: []string{"next"}, next: "next"},
		{name: "duplicate success", status: 200, nonces: []string{"one", "two"}, next: "seed"},
		{name: "oversized success", status: 200, nonces: []string{strings.Repeat("a", 1025)}, next: "seed"},
		{name: "challenge persists after retry", status: 401, nonces: []string{"fresh"}, auth: []string{challenge}, retry: "fresh", next: "fresh"},
		{name: "second challenge returned", status: 401, nonces: []string{"first"}, auth: []string{challenge}, retry: "first", secondChallenge: "second", next: "second"},
		{name: "several challenges", status: 401, nonces: []string{"fresh"}, auth: []string{`Basic realm="x,y", DPoP error=use_dpop_nonce`}, retry: "fresh", next: "fresh"},
		{name: "several fields", status: 401, nonces: []string{"fresh"}, auth: []string{`Bearer realm="issuer"`, challenge}, retry: "fresh", next: "fresh"},
		{name: "duplicate challenge nonce", status: 401, nonces: []string{"one", "two"}, auth: []string{challenge}},
		{name: "invalid challenge nonce", status: 401, nonces: []string{"bad nonce"}, auth: []string{challenge}},
		{name: "other scheme", status: 401, nonces: []string{"other"}, auth: []string{`Bearer error="use_dpop_nonce"`}},
		{name: "other error", status: 401, nonces: []string{"other"}, auth: []string{`DPoP error="invalid_token", error_description="use_dpop_nonce"`}},
		{name: "server error", status: 503, nonces: []string{"other"}, next: "seed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent []string
			w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
				_, proof := jwtParts(t, req.Header.Get("DPoP"))
				nonce, _ := proof["nonce"].(string)
				sent = append(sent, nonce)
				res := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
				if len(sent) == 1 {
					res.StatusCode = tc.status
					for _, value := range tc.nonces {
						res.Header.Add("DPoP-Nonce", value)
					}
					for _, value := range tc.auth {
						res.Header.Add("WWW-Authenticate", value)
					}
				} else if len(sent) == 2 && tc.secondChallenge != "" {
					res.StatusCode = http.StatusUnauthorized
					res.Header.Set("WWW-Authenticate", challenge)
					res.Header.Set("DPoP-Nonce", tc.secondChallenge)
				}
				return res, nil
			})
			resource := w.DPoPResourceClient(fapi.NewSecret("access"), testP256Key(t))
			issuer, _ := url.Parse(target)
			other, _ := url.Parse("https://other.example/notification")
			user := resource.(wallet.DPoPNonceUser)
			user.UseDPoPNonce(t.Context(), issuer, "seed")
			user.UseDPoPNonce(t.Context(), other, "other-seed")
			wantStatus := tc.status
			if tc.retry != "" && tc.secondChallenge == "" {
				wantStatus = http.StatusOK
			}
			if status := getResource(t, resource, target); status != wantStatus {
				t.Errorf("Do status = %d, want %d", status, wantStatus)
			}
			getResource(t, resource, target)
			getResource(t, resource, other.String())
			want := []string{"seed"}
			if tc.retry != "" {
				want = append(want, tc.retry)
			}
			want = append(want, tc.next, "other-seed")
			if !slices.Equal(sent, want) {
				t.Errorf("proof nonces = %q, want %q", sent, want)
			}
		})
	}
}

func TestDPoPResourceClient_RequestAuthority(t *testing.T) {
	var requests int
	w := newTestWalletWithHTTP(t, func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	resource := w.DPoPResourceClient(fapi.NewSecret("access"), testP256Key(t))
	req, err := http.NewRequest(http.MethodGet, "https://issuer.example/credential", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "ISSUER.example:443"
	res, err := resource.Do(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	req.Host = "other.example"
	if _, err := resource.Do(t.Context(), req); err == nil || requests != 1 {
		t.Fatalf("different request Host reached the transport or succeeded, requests = %d, err = %v", requests, err)
	}
	if req.Header.Get("DPoP") != "" || req.Header.Get("Authorization") != "" {
		t.Error("the caller's request retained the resource credentials")
	}
}

func getResource(t *testing.T, resource wallet.ProtectedResourceClient, target string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := resource.Do(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}
