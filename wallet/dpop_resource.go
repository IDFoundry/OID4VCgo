package wallet

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"

	"go.idfoundry.dev/oid4vcgo/internal/weborigin"
)

// DPoPResourceClient returns a ProtectedResourceClient that presents
// accessToken, bound to dpopKey, the way RFC 9449 §7 requires: each
// request carries "Authorization: DPoP <token>" and a fresh DPoP proof
// signed by dpopKey, with ath bound to the token (§4.3). It's for a
// token RequestPreAuthorizedCodeToken obtained with the same dpopKey;
// the Authorization Code Flow's token goes through fapigo/client's
// (*client.Client).ProtectedResource instead.
//
// When the resource server challenges with a fresh DPoP nonce (§9: 401,
// WWW-Authenticate naming use_dpop_nonce, and a DPoP-Nonce header), the
// request is retried once with it. A valid nonce from a challenge or a
// successful response is reused for subsequent requests to that origin.
// The request's Host must name the same origin as its URL. A request
// body must be replayable (req.GetBody set, as
// http.NewRequestWithContext does for a *bytes.Reader). Requests go
// through Dependencies.HTTP.
//
// Deprecated: fapigo/client presents the wallet's tokens, with the same
// proofs, nonce handling and retry: client.PublicClient.ProtectedResource
// for a token a public client obtained, client.Client.ProtectedResource
// for an authenticating client's, each with the client's own DPoP key,
// and client.NewResourceClient for a stored token whose client is gone,
// as after a restart, with the DPoP key it's bound to. walletflow uses
// all three. A *client.ResourceClient is a ProtectedResourceClient, and
// takes a Nonce Response's DPoP nonce through its UseDPoPNonce. This
// method stays for direct callers until a later release removes it.
func (w *Wallet) DPoPResourceClient(accessToken fapi.Secret, dpopKey crypto.Signer) ProtectedResourceClient {
	return &dpopResourceClient{w: w, token: accessToken.Reveal(), key: dpopKey, nonces: client.NewInMemoryDPoPNonceCache()}
}

type dpopResourceClient struct {
	w      *Wallet
	token  string
	key    crypto.Signer
	nonces *client.InMemoryDPoPNonceCache
}

func (c *dpopResourceClient) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if c.token == "" || c.key == nil {
		return nil, errors.New("wallet: dpop resource client: an access token and its DPoP key are required")
	}
	if req == nil || req.URL == nil {
		return nil, errors.New("wallet: dpop resource client: a resource URL is required")
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return nil, errors.New("wallet: dpop resource client: the request body must be replayable (GetBody) for a DPoP nonce retry")
	}
	if !hasNormalPath(req.URL) {
		return nil, fmt.Errorf("wallet: dpop resource client: %w", errNonNormalPath)
	}
	origin := resourceNonceOrigin(req.URL)
	if origin == "" {
		return nil, errors.New("wallet: dpop resource client: an absolute HTTP or HTTPS resource URL without user info is required")
	}
	if req.Host != "" && req.Host != req.URL.Host && resourceNonceOrigin(&url.URL{Scheme: req.URL.Scheme, Host: req.Host}) != origin {
		return nil, errors.New("wallet: dpop resource client: the request Host must match the resource origin")
	}
	nonce, _ := c.nonces.Get(ctx, origin)

	res, err := c.send(ctx, req, nonce)
	if err != nil {
		return nil, err
	}
	if fresh := c.recordNonce(ctx, origin, res); fresh != "" {
		_ = res.Body.Close()
		retry := req.Clone(ctx)
		if req.GetBody != nil {
			if retry.Body, err = req.GetBody(); err != nil {
				return nil, fmt.Errorf("wallet: dpop resource client: replay request body: %w", err)
			}
		}
		if res, err = c.send(ctx, retry, fresh); err != nil {
			return nil, err
		}
		c.recordNonce(ctx, origin, res)
	}
	return res, nil
}

// UseDPoPNonce pre-seeds the next request to the resource's origin.
func (c *dpopResourceClient) UseDPoPNonce(ctx context.Context, resource *url.URL, nonce string) {
	if origin := resourceNonceOrigin(resource); origin != "" && validDPoPNonce(nonce) {
		c.nonces.Set(ctx, origin, nonce)
	}
}

func resourceNonceOrigin(u *url.URL) string {
	if u == nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	host := strings.TrimSuffix(u.Host, ":")
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return ""
		}
		host = strings.TrimSuffix(host, port) + strconv.FormatUint(n, 10)
	}
	return weborigin.Normalize(u.Scheme + "://" + host)
}

// recordNonce updates only this origin and returns the nonce for a §9 retry.
func (c *dpopResourceClient) recordNonce(ctx context.Context, origin string, res *http.Response) string {
	nonce := dpopNonceFromHeader(res.Header)
	switch {
	case res.StatusCode == http.StatusUnauthorized && nonce != "" && hasDPoPNonceChallenge(res.Header):
		c.nonces.Set(ctx, origin, nonce)
		return nonce
	case res.StatusCode >= 200 && res.StatusCode < 300 && nonce != "":
		c.nonces.Set(ctx, origin, nonce)
	case res.StatusCode >= 400 && res.StatusCode < 500:
		c.nonces.Set(ctx, origin, "")
	}
	return ""
}

// hasDPoPNonceChallenge matches the error parameter of the DPoP scheme.
// RFC 9110 §11.6.1 allows several challenges in one field or across fields.
func hasDPoPNonceChallenge(header http.Header) bool {
	for _, field := range header.Values("WWW-Authenticate") {
		if challengeParam(field, "DPoP", "error") == "use_dpop_nonce" {
			return true
		}
	}
	return false
}

// send performs req with a fresh DPoP proof carrying nonce.
func (c *dpopResourceClient) send(ctx context.Context, req *http.Request, nonce string) (*http.Response, error) {
	htu := *req.URL
	htu.RawQuery, htu.Fragment = "", ""
	proof, err := c.w.GenerateDPoPProof(c.key, req.Method, htu.String(), nonce, DPoPAccessTokenHash(c.token))
	if err != nil {
		return nil, fmt.Errorf("wallet: dpop resource client: %w", err)
	}
	req = req.Clone(ctx)
	req.Header.Set("Authorization", "DPoP "+c.token)
	req.Header.Set("DPoP", proof)
	res, err := c.w.deps.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wallet: dpop resource client: %w", err)
	}
	return res, nil
}
