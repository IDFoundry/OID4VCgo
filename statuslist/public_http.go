package statuslist

import (
	"net/http"
	"strings"
)

// PublicListCORS enables credential-free browser reads on a public list handler.
// Wrap a statuslist.Publisher, an identifierlist.Publisher or the list-only
// handler returned by walletprovider.Provider.StatusLists before mounting it.
func PublicListCORS(list http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Expose-Headers", "ETag")
		case http.MethodOptions:
			method := r.Header.Get("Access-Control-Request-Method")
			if r.Header.Get("Origin") != "" && (method == http.MethodGet || method == http.MethodHead) {
				for name := range strings.SplitSeq(strings.Join(r.Header.Values("Access-Control-Request-Headers"), ","), ",") {
					name = strings.TrimSpace(name)
					if name != "" && !strings.EqualFold(name, "Accept") && !strings.EqualFold(name, "If-None-Match") {
						http.Error(w, "unsupported request header", http.StatusForbidden)
						return
					}
				}
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, If-None-Match")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		list.ServeHTTP(w, r)
	})
}
