package wallet

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"

	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
)

// dpopProofTyp is DPoP's own required JOSE "typ" header (RFC 9449
// §4.2).
const dpopProofTyp = "dpop+jwt"

// dpopJTIEntropyBytes sets how much randomness backs a DPoP proof's
// own jti claim — RFC 9449 §4.2 requires it "created with enough
// entropy that the probability of an attacker guessing it is
// negligible." 128 bits.
const dpopJTIEntropyBytes = 16

// GenerateDPoPProof builds an RFC 9449 §4.2 DPoP proof for one HTTP
// request: header {typ: "dpop+jwt", jwk: signer's own public key},
// body {jti, htm, htu, iat[, nonce][, ath]}.
//
// The deprecated RequestPreAuthorizedCodeToken calls this for its own
// Token Request, where ath is always "" (§4.3: ath is only meaningful
// "in conjunction with the presentation of an access token", which
// doesn't exist yet at the token endpoint), and the deprecated
// DPoPResourceClient for each request presenting the token, with ath
// set to DPoPAccessTokenHash(token); fapigo/client builds the proofs of
// its own requests. It's exported for a caller building
// sender-constrained requests of its own.
//
// It refuses an htu that isn't a URL whose path is in normal form: one
// with a "." or ".." segment or a percent-encoded unreserved character
// (RFC 3986 §6.2.2), which a front end routing by the raw path and a
// server comparing the normalized htu would read as different
// resources. The request the proof is for must be sent to that same
// normal path.
func (w *Wallet) GenerateDPoPProof(signer crypto.Signer, htm, htu, nonce, ath string) (string, error) {
	if target, err := url.Parse(htu); err != nil {
		return "", fmt.Errorf("wallet: generate dpop proof: htu: %w", err)
	} else if !hasNormalPath(target) {
		return "", fmt.Errorf("wallet: generate dpop proof: htu: %w", errNonNormalPath)
	}
	pub, err := jwk.Marshal(signer.Public())
	if err != nil {
		return "", fmt.Errorf("wallet: generate dpop proof: marshal jwk: %w", err)
	}
	header := map[string]any{"typ": dpopProofTyp, "jwk": pub}

	jti, err := w.randomToken(dpopJTIEntropyBytes)
	if err != nil {
		return "", fmt.Errorf("wallet: generate dpop proof: %w", err)
	}
	now, err := w.readClock()
	if err != nil {
		return "", err
	}
	body := map[string]any{
		"jti": jti,
		"htm": htm,
		"htu": htu,
		"iat": now.Unix(),
	}
	if nonce != "" {
		body["nonce"] = nonce
	}
	if ath != "" {
		body["ath"] = ath
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("wallet: generate dpop proof: marshal payload: %w", err)
	}

	proof, err := jose.Sign(w.cfg.ProofSigningAlg, signer, header, payload)
	if err != nil {
		return "", fmt.Errorf("wallet: generate dpop proof: %w", err)
	}
	return proof, nil
}

// DPoPAccessTokenHash returns the "ath" claim value RFC 9449 §4.3
// defines for a DPoP proof accompanying accessToken: the base64url
// (no padding) encoding of the access token's own SHA-256 digest.
func DPoPAccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// randomToken returns n bytes of Dependencies.Random, base64url-encoded.
func (w *Wallet) randomToken(n int) (string, error) {
	if w.deps.Random == nil {
		return "", fmt.Errorf("random is not configured")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(w.deps.Random, raw); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
