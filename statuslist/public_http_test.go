package statuslist

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPublicListCORS(t *testing.T) {
	list := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	for _, tc := range []struct {
		method, requested, headers string
		code                       int
		public                     bool
	}{
		{http.MethodGet, "", "", 200, true}, {http.MethodHead, "", "", 200, true},
		{http.MethodOptions, "GET", "accept, IF-NONE-MATCH", 204, true},
		{http.MethodOptions, "HEAD", "", 204, true},
		{http.MethodOptions, "GET", "Authorization", 403, false},
		{http.MethodOptions, "POST", "", 405, false}, {http.MethodPost, "", "", 405, false},
	} {
		r := httptest.NewRequest(tc.method, "/list", nil)
		r.Header.Set("Origin", "https://reader.example")
		r.Header.Set("Access-Control-Request-Method", tc.requested)
		r.Header.Set("Access-Control-Request-Headers", tc.headers)
		w := httptest.NewRecorder()
		PublicListCORS(list).ServeHTTP(w, r)
		if w.Code != tc.code || (w.Header().Get("Access-Control-Allow-Origin") == "*") != tc.public || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("%+v: %d %v", tc, w.Code, w.Header())
		}
	}
}
