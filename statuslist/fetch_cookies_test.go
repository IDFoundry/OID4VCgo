package statuslist

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"testing"
)

// A cookie a status list's server sets on one fetch isn't sent back
// on the next, whatever jar the client given has: the server can't
// recognise this process across its fetches by one.
func TestFetcher_DropsCookieJar(t *testing.T) {
	var mu sync.Mutex
	var cookies []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "track", Value: "rp-42", Secure: true})
		w.Header().Set("Content-Type", TokenMediaType)
		_, _ = w.Write([]byte("not-a-token"))
	}))
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	client.Jar = jar
	f := Fetcher{HTTP: client, AllowLoopback: true}
	for range 2 {
		if _, err := f.Fetch(context.Background(), srv.URL+"/statuslists/1", TokenMediaType); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cookies) != 2 || cookies[0] != "" || cookies[1] != "" {
		t.Errorf("Cookie headers sent: %q, want none", cookies)
	}
	if client.Jar == nil {
		t.Error("the caller's client lost its jar")
	}
}
