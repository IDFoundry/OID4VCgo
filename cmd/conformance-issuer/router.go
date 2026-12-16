package main

import (
	"crypto"
	"crypto/x509"
	"net/http"
	"net/url"

	fapires "go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// metadataSigningIdentity is the same credential-issuer signing
// key/certificate pair issuer.Dependencies.SDJWTSigner already uses
// (see wiring.go) — reused by newRouter for signed Credential Issuer
// Metadata (§12.2.3) rather than parsed a second time per request. A
// named pair purely to keep newRouter under the linter's own
// parameter-count ceiling.
type metadataSigningIdentity struct {
	Signer crypto.Signer
	Cert   *x509.Certificate
}

// newRouter wires the FAPI 2.0 Authorization Server endpoints
// (fapigo/server) and the OID4VCI Credential Issuer endpoints
// (oid4vcgo/issuer) onto one plain net/http.ServeMux — mirrors
// FAPIgo's own cmd/conformance-as/router.go's "no third-party router"
// stance.
func newRouter(srv *server.Server, iss *issuer.Issuer, resourceVerifier *fapires.Verifier, consent *consentHandler, credentialURL *url.URL, cfg Config, metadataKey metadataSigningIdentity) (*http.ServeMux, error) {
	mux := http.NewServeMux()
	as, err := iss.AuthorizationServerHandlers(srv)
	if err != nil {
		return nil, err
	}
	mux.Handle("GET /.well-known/openid-configuration", as.Metadata)
	// cfg.OAuthOnly means this AS implements no OIDC surface at all
	// (see wiring.go), so RFC 8414 §3.1's own plain-OAuth well-known
	// path is the more accurate identity — serve the same document
	// there too rather than only at OIDC Discovery's own path. A
	// wallet that derives this path from the Credential Issuer
	// Metadata's own (OPTIONAL) missing "authorization_servers" entry,
	// per RFC 8414's own fallback derivation, needs this: confirmed
	// live against the OpenID Foundation conformance suite's own
	// oid4vci-1_0-issuer-haip-test-plan metadata-test module, whose
	// plain_oauth-profiled variant fetches exactly this path and 404s
	// without it.
	mux.Handle("GET /.well-known/oauth-authorization-server", as.Metadata)
	mux.HandleFunc("GET /jwks", jwksHandler(srv))
	mux.HandleFunc("POST /par", parHandler(srv, cfg.Production != nil))
	mux.HandleFunc("GET /authorize", consent.handleBegin)
	mux.HandleFunc("POST /authorize/decision", consent.handleDecision)
	if cfg.Offers != nil {
		offers, err := iss.CredentialOfferHandler()
		if err != nil {
			return nil, err
		}
		mux.Handle(credentialOfferPath+"/{reference}", offers)
	}
	mux.Handle("/token", as.Token)

	metadata, err := issuer.NewMetadataHandler(iss, &issuer.MetadataSigner{Signer: metadataKey.Signer, Alg: jose.ES256, Certificate: metadataKey.Cert})
	if err != nil {
		return nil, err
	}
	mux.Handle("GET /.well-known/openid-credential-issuer", metadata)
	nonce, err := iss.NonceHandler()
	if err != nil {
		return nil, err
	}
	mux.Handle("/nonce", nonce)
	credHandler, err := credentialHandler(iss, resourceVerifier, credentialURL, cfg)
	if err != nil {
		return nil, err
	}
	mux.Handle("POST /credential", credHandler)
	notifyHandler, err := notificationHandler(iss, resourceVerifier, cfg)
	if err != nil {
		return nil, err
	}
	mux.Handle("POST "+notificationPath, notifyHandler)
	deferredHandler, err := deferredCredentialHandler(iss, resourceVerifier, cfg)
	if err != nil {
		return nil, err
	}
	mux.Handle("POST "+deferredPath, deferredHandler)
	return mux, nil
}
