package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"

	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

const contentTypeHeader = "Content-Type"

// httpGetString GETs rawURL with client, for following a Verifier's
// redirect_uri as the browser would.
func httpGetString(client *http.Client, rawURL string) (string, error) {
	resp, err := client.Get(rawURL) //nolint:gosec,noctx // conformance harness only: rawURL is the Verifier's redirect_uri, which a browser would follow
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRequestObjectBytes))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: status %d: %s", rawURL, resp.StatusCode, body)
	}
	return string(body), nil
}

// server bundles this binary's own fixed dependencies.
type server struct {
	cred  wallet.HeldCredential
	trust wallet.VerifierTrust
	// acceptSANDNS is Config.AcceptX509SANDNS.
	acceptSANDNS bool
	// http makes every call to the Verifier: Config.verifierHTTPClient.
	http *http.Client
	// flow is the walletflow engine's Wallet (Config.Engine), nil for
	// the default engine.
	flow *walletflow.Wallet
}

// handleAuthorize is this binary's own "server.authorization_endpoint"
// — what the OIDF suite's own browser navigates to (a plain HTTPS GET
// with client_id/request_uri query parameters — not a custom
// "openid4vp://" scheme; see conformance/wallet-vp/README.md for how
// this was confirmed against the suite's own source). It runs the
// whole flow synchronously: fetch+verify the Request Object, select
// and present the fixture credential, POST the encrypted response,
// and follow the HAIP-required redirect_uri — the same "complete
// everything before rendering a result" strategy a real same-device
// in-app-browser wallet takes.
func (s *server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	link, err := wallet.ParseAuthorizationRequestLink(r.URL.String())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	authReq, err := s.fetchAndVerifyRequestObject(r.Context(), link)
	if err != nil {
		// A *wallet.RequestRejectedError means the Request Object itself
		// was authenticated (signature verified, client_id matches) —
		// only some other MUST it violates (redirect_uri alongside
		// direct_post, an unrecognized transaction_data type) stopped
		// processing — so its own carried ResponseURI/encryption key are
		// safe to send an OID4VP §8.1 error response to, the same as a
		// wallet.PresentCredentials failure below. Anything else (an
		// invalid signature, an untrusted client_id) means there is no
		// trustworthy response_uri yet, so it stays a local-only
		// rejection.
		var rejected *wallet.RequestRejectedError
		if errors.As(err, &rejected) {
			log.Printf("fetch/verify request object: %v", err)
			s.respondWithError(w, errorResponseParams{
				responseURI: rejected.ResponseURI, encryptionKey: rejected.ResponseEncryptionKey,
				encryptionKeyID: rejected.ResponseEncryptionKeyID, encryptionEnc: rejected.ResponseEncryptionEnc,
				state: rejected.State, code: rejected.Code, description: rejected.Description,
			})
			return
		}
		log.Printf("fetch/verify request object: %v", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// ResponseURI/ResponseEncryptionKey are only actually read when
	// authReq.Query asks for an "mso_mdoc" credential (see
	// wallet.PresentationRequest's own doc comment) — passing them
	// unconditionally is harmless for a "dc+sd-jwt"-only session
	// (presentSDJWTVCSelectively never looks at them), and
	// wallet.PresentCredentials now derives the JWK thumbprint itself,
	// so authReq's own *ecdsa.PublicKey goes straight through.
	vpToken, err := wallet.PresentCredentials(r.Context(), wallet.PresentationRequest{
		TrustedAuthorities: dcql.AKITrustedAuthoritiesChecker{},
		Query:              authReq.Query, Credentials: []wallet.HeldCredential{s.cred},
		Audience: authReq.ClientID, Nonce: authReq.Nonce,
		ResponseURI: authReq.ResponseURI, ResponseEncryptionKey: authReq.ResponseEncryptionKey,
	})
	if err != nil {
		// Unlike fetchAndVerifyRequestObject's own failures above (an
		// invalid signature, an untrusted client_id — no trustworthy
		// response_uri to contact yet), authReq is already verified
		// legitimate by this point: OID4VP §8.1 lets a Wallet that can't
		// or won't satisfy the request send an encrypted error response
		// instead of just rejecting locally, and doing so here avoids the
		// suite's own screenshot-REVIEW gate for a module this genuinely
		// passes. "invalid_request" (RFC 6749 §5.2) is the generic code
		// for a missing/invalid required parameter (e.g. no nonce); a
		// required DCQL query with no satisfying held credential is its
		// own case — OID4VP §8.5/§6.4.2 call for "access_denied" there
		// instead, confirmed live against a real OIDF conformance suite
		// instance: VP1FinalWalletRequiredNonMatchingCredential.java's own
		// EnsureAuthorizationEndpointErrorIsAccessDenied check; and a
		// query for a Credential Format this wallet doesn't present is
		// §8.5's own vp_formats_not_supported (errorCodeFor).
		log.Printf("present credentials: %v", err)
		s.respondWithError(w, errorResponseParams{
			responseURI: authReq.ResponseURI, encryptionKey: authReq.ResponseEncryptionKey,
			encryptionKeyID: authReq.ResponseEncryptionKeyID, encryptionEnc: authReq.ResponseEncryptionEnc,
			state: authReq.State, code: errorCodeFor(err), description: err.Error(),
		})
		return
	}

	responseJWE, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
		VPToken: vpToken, State: authReq.State,
		EncryptionKey: authReq.ResponseEncryptionKey, EncryptionKeyID: authReq.ResponseEncryptionKeyID,
		EncryptionEnc: authReq.ResponseEncryptionEnc,
	})
	if err != nil {
		log.Printf("build direct_post response: %v", err)
		http.Error(w, fmt.Sprintf("build direct_post response: %v", err), http.StatusInternalServerError)
		return
	}

	redirectURI, err := s.submitDirectPostResponse(r.Context(), authReq.ResponseURI, responseJWE)
	if err != nil {
		log.Printf("post direct_post.jwt response: %v", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	presentedLead := ""
	if redirectURI == "" {
		presentedLead = "<p>No redirect_uri was returned.</p>"
	}
	s.respondFollowingRedirect(w, "Presented", presentedLead, redirectURI)
}

// respondFollowingRedirect writes w's own response page, following
// redirectURI first if non-empty — shared by handleAuthorize's own
// success path and respondWithError's own error path, which differ
// only in title/leadParagraph, not in the follow-redirect-or-not
// branching itself. HAIP requires the Verifier's own direct_post.jwt
// response to carry a redirect_uri (see cmd/conformance-verifier's own
// handleResponse) — a real same-device wallet's in-app browser
// navigates there next, closing the loop back to the Verifier's own
// UI. This binary has no real browser; a plain GET completes the same
// round trip for an automated flow.
//
// Served as text/plain (with nosniff), not text/html: the body echoes
// Verifier-supplied values (redirect_uri, error descriptions)
// unescaped, and its only consumer is run-modules' own substring
// matching, so it never needs to render as HTML.
func (s *server) respondFollowingRedirect(w http.ResponseWriter, title, leadParagraph, redirectURI string) {
	w.Header().Set(contentTypeHeader, "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if redirectURI == "" {
		_, _ = fmt.Fprintf(w, "<html><body><h1>%s</h1>%s</body></html>", title, leadParagraph)
		return
	}
	if _, err := httpGetString(s.http, redirectURI); err != nil {
		log.Printf("follow redirect_uri %s: %v", redirectURI, err)
	}
	_, _ = fmt.Fprintf(w, "<html><body><h1>%s</h1>%s<p>Followed redirect_uri: %s</p></body></html>", title, leadParagraph, redirectURI)
}

// errorResponseParams bundles respondWithError's own trailing
// arguments — both call sites already have these five response-target
// fields sitting on a *wallet.RequestRejectedError or the verified
// authReq, just under those types' own field names, plus the two
// per-failure code/description strings.
type errorResponseParams struct {
	responseURI     string
	encryptionKey   *ecdsa.PublicKey
	encryptionKeyID string
	encryptionEnc   string
	state           string
	code            string
	description     string
}

// respondWithError builds an OID4VP §8.1 error response
// (wallet.BuildDirectPostErrorResponse) and POSTs it to p.responseURI —
// the same way handleAuthorize's own success path POSTs a vp_token
// one. Callable from two call sites in handleAuthorize, each already
// having established responseURI/the encryption key are trustworthy
// before calling this (see each one's own doc comment for why). Falls
// back to a local http.Error only if building/POSTing the error
// response itself fails, which that already-verified state makes
// unlikely in practice.
func (s *server) respondWithError(w http.ResponseWriter, p errorResponseParams) {
	responseJWE, err := wallet.BuildDirectPostErrorResponse(wallet.BuildDirectPostErrorResponseParams{
		Error: p.code, ErrorDescription: p.description, State: p.state,
		EncryptionKey: p.encryptionKey, EncryptionKeyID: p.encryptionKeyID,
		EncryptionEnc: p.encryptionEnc,
	})
	if err != nil {
		log.Printf("build direct_post error response: %v", err)
		http.Error(w, fmt.Sprintf("build direct_post error response: %v", err), http.StatusInternalServerError)
		return
	}

	redirectURI, err := s.submitDirectPostResponse(context.Background(), p.responseURI, responseJWE)
	if err != nil {
		log.Printf("post direct_post.jwt error response: %v", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	s.respondFollowingRedirect(w, "Rejected", fmt.Sprintf("<p>Sent error response: %s: %s</p>", p.code, p.description), redirectURI)
}

// submitDirectPostResponse POSTs responseJWE to responseURI
// (wallet.SubmitDirectPostResponse, OID4VP §8.3.1) and returns the
// Verifier's redirect_uri, if it sent one (§8.2).
func (s *server) submitDirectPostResponse(ctx context.Context, responseURI, responseJWE string) (string, error) {
	reply, err := wallet.SubmitDirectPostResponse(ctx, s.http, responseURI, responseJWE)
	if err != nil {
		return "", err
	}
	return reply.RedirectURI, nil
}

// errorCodeFor is the OpenID4VP 1.0 §8.5 error code answering a
// PresentCredentials failure for a request already verified authentic:
// vp_formats_not_supported for a Credential Query of a format this
// wallet doesn't present ("the Wallet does not support any of the
// formats requested by the Verifier"), access_denied for one it does
// that nothing held answers ("the Wallet did not have the requested
// Credentials"), and RFC 6749 §5.2's generic invalid_request for the
// rest.
func errorCodeFor(err error) string {
	switch {
	case errors.Is(err, wallet.ErrUnsupportedCredentialFormat):
		return "vp_formats_not_supported"
	case errors.Is(err, wallet.ErrNoMatchingCredential):
		return "access_denied"
	}
	return "invalid_request"
}
