package issuer

import (
	"fmt"
	"io"
	"net/http"
)

// NonceHandler serves the configured Nonce Endpoint (OpenID4VCI §7).
// Mount it at Endpoints.Nonce. Its POST response is uncacheable.
func (iss *Issuer) NonceHandler() (http.Handler, error) {
	if iss.cfg.Endpoints.Nonce.IsZero() {
		return nil, fmt.Errorf("issuer: nonce endpoint is not configured")
	}
	return publicEndpoint(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		result, err := iss.RequestNonce(r.Context())
		if err != nil {
			WriteError(w, err)
			return
		}
		result.WriteJSON(w)
	}), nil
}

// CredentialOfferHandler serves by-reference offers (OpenID4VCI §4.1.3).
// Mount it under Config.CredentialOfferEndpoint with a trailing slash.
// Exclude its URL path from access logs. Use CredentialOfferIDFromRequest
// when a fetch must be correlated with the original offer.
func (iss *Issuer) CredentialOfferHandler() (http.Handler, error) {
	if iss.cfg.CredentialOfferEndpoint.IsZero() || iss.deps.CredentialOffers == nil {
		return nil, fmt.Errorf("issuer: credential offer endpoint and store are required")
	}
	return publicEndpoint(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		ref := iss.offerReferenceFromRequest(r)
		if ref != "" {
			if offer, err := iss.GetCredentialOffer(r.Context(), ref); err == nil {
				WriteCredentialOfferJSON(w, offer)
				return
			}
		}
		http.Error(w, "unknown or expired credential offer", http.StatusNotFound)
	}), nil
}

// Nonce and offer requests carry no protocol parameters in their bodies.
// Bound discarded content for both known-length and streaming requests.
func publicEndpoint(method string, serve http.HandlerFunc) http.Handler {
	const limit = 4 << 10
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != method {
			w.Header().Set("Allow", method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.ContentLength > limit {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil {
			n, err := io.Copy(io.Discard, io.LimitReader(r.Body, limit+1))
			if err != nil {
				http.Error(w, "unreadable request body", http.StatusBadRequest)
				return
			}
			if n > limit {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		serve(w, r)
	})
}
