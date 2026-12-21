package wallet

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"

	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// MaxCNonceLength is the longest c_nonce RequestNonce accepts, in bytes.
// A Wallet signs its c_nonce into every proof of a Credential Request,
// and sends it to its Wallet Provider for each Key Attestation, so a
// Nonce Response can't make each of them as large as itself. An
// issuer's nonce is a few dozen bytes; §7.2 sets no length.
const MaxCNonceLength = 1024

// NonceResult is returned by a successful RequestNonce.
type NonceResult struct {
	// CNonce is the fresh challenge (§7.2) — pass it to GenerateProof.
	CNonce string

	// DPoPNonce is the DPoP nonce the response's DPoP-Nonce header
	// carried, if any: §7.2 has the Wallet use it "in the DPoP proof
	// when presenting an access token at the Credential Endpoint". Hand
	// it to the *client.ResourceClient that presents the token, through
	// its UseDPoPNonce, with the Credential Endpoint's URL. A wrong or
	// stale nonce costs only the challenge and retry that client already
	// handles.
	DPoPNonce string
}

// DPoPNonceUser is a ProtectedResourceClient that can be handed a DPoP
// nonce for a resource origin before its next request there: DPoPResourceClient
// is one, and so is fapigo/client's ResourceClient. A wrong or stale
// nonce costs only the challenge and retry such a client already
// handles.
//
// Deprecated: every ProtectedResourceClient fapigo/client makes is a
// *client.ResourceClient, whose UseDPoPNonce takes the nonce: call it
// directly, as walletflow does. This interface stays, for a
// DPoPResourceClient, until a later release removes both.
type DPoPNonceUser interface {
	UseDPoPNonce(ctx context.Context, resource *url.URL, nonce string)
}

// RequestNonce implements the Nonce Endpoint's own client side (§7.1):
// an unauthenticated HTTP POST with an empty body. The Nonce Endpoint
// is not a protected resource (§7.1) — no access token or DPoP proof
// is needed to call it. A c_nonce longer than MaxCNonceLength is refused.
func (w *Wallet) RequestNonce(ctx context.Context, endpoint fapi.URL) (NonceResult, error) {
	target := endpoint.URL()
	res, err := w.fetcher.Post(ctx, fapihttp.PostRequest{
		URL: &target,
		// The Nonce Request has no body (§7.1's own example: "Content-Length: 0").
		// A Content-Type is still set — fapihttp.Post requires one, and no
		// real server rejects an empty POST body over a stated
		// application/json type.
		ContentType:         "application/json",
		ExpectedContentType: "application/json",
	})
	if err != nil {
		return NonceResult{}, fmt.Errorf("wallet: request nonce: %w", err)
	}

	var body struct {
		CNonce string `json:"c_nonce"`
	}
	if err := strictjson.Unmarshal(res.Body, &body); err != nil {
		return NonceResult{}, fmt.Errorf("wallet: request nonce: decode response: %w", err)
	}
	if body.CNonce == "" {
		return NonceResult{}, fmt.Errorf("wallet: request nonce: response is missing c_nonce")
	}
	if len(body.CNonce) > MaxCNonceLength {
		return NonceResult{}, fmt.Errorf("wallet: request nonce: c_nonce is longer than %d bytes", MaxCNonceLength)
	}
	return NonceResult{CNonce: body.CNonce, DPoPNonce: dpopNonceFromHeader(res.Header)}, nil
}

// dpopNonceFromHeader accepts exactly one bounded RFC 9449 §8.1 nonce.
func dpopNonceFromHeader(header http.Header) string {
	values := header.Values("DPoP-Nonce")
	if len(values) == 1 && validDPoPNonce(values[0]) {
		return values[0]
	}
	return ""
}

func validDPoPNonce(nonce string) bool {
	if nonce == "" || len(nonce) > 1024 {
		return false
	}
	for _, c := range nonce {
		if c < '!' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
