package wallet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// maxCredentialResponseBytes bounds how much of a Credential/Deferred
// Credential Response body postCredentialResult reads — this call
// goes through the caller-supplied ProtectedResourceClient, not a
// transport this package can assume already bounds response size
// itself (the same reasoning maxTokenResponseBytes documents for
// RequestPreAuthorizedCodeToken). Sized to comfortably exceed
// jwe.MaxCompactBytes, since an encrypted response's own body is
// exactly that compact JWE string (§10) — smaller than that would
// reject a legitimate encrypted response before jwe.Decrypt's own
// ceiling ever gets a chance to.
const maxCredentialResponseBytes = jwe.MaxCompactBytes + (1 << 16)

// CredentialResult is returned by a successful RequestCredential or
// RequestDeferredCredential — both endpoints share one wire shape for
// their own response (§9.2's own MUST: "the Deferred Credential
// Response MUST use the credentials parameter as defined in Section
// 8.3 ... MUST use the interval and transaction_id parameters as
// defined in Section 8.3"), so one result type serves both. Exactly
// one of the two cases below applies to any given result:
//
//   - Completed (HTTP 200): Credentials is non-empty, and
//     NotificationID is set if the Issuer supports the Notification
//     Endpoint. TransactionID and Interval are both zero.
//   - Still pending (HTTP 202): TransactionID and Interval are both
//     set — pass TransactionID to RequestDeferredCredential again once
//     Interval has elapsed. Credentials and NotificationID are both
//     zero.
//
// Credentials are unverified: nothing here checks their signatures or
// what they claim. Pass each through VerifyIssuedCredential before
// storing, showing or presenting it.
type CredentialResult struct {
	Credentials    []oid4vci.IssuedCredential
	NotificationID string
	TransactionID  string
	// Interval rounds the issuer's minimum polling delay up to whole seconds.
	// The wallet returns an error when that delay exceeds time.Duration.
	Interval time.Duration
}

// credentialResponseBody is the wire shape §8.3 defines for a
// Credential Response, reused by §9.2's own Deferred Credential
// Response per its own text (see CredentialResult's own doc comment)
// — covers both the completed and still-pending cases in one struct,
// since a caller must inspect the HTTP status to know which one
// actually applies; interval arrives as a plain JSON number of
// seconds, not RFC 3339 duration text.
type credentialResponseBody struct {
	Credentials    []oid4vci.IssuedCredential `json:"credentials"`
	NotificationID string                     `json:"notification_id,omitempty"`
	TransactionID  string                     `json:"transaction_id,omitempty"`
	// Interval is "a positive number" of seconds (§8.3), not
	// necessarily a whole one.
	Interval pollIntervalSeconds `json:"interval,omitempty"`
}

// pollIntervalSeconds keeps enough of the JSON decimal to round up even when
// the number is just above a whole second at the precision limit of float64.
type pollIntervalSeconds struct {
	whole      int64
	fractional bool
}

func (p *pollIntervalSeconds) UnmarshalJSON(raw []byte) error {
	// An omitted, null or negative interval uses the one-second minimum.
	// Keep the previous range check when decoding a negative number.
	if bytes.Equal(raw, []byte("null")) || raw[0] == '-' {
		*p = pollIntervalSeconds{}
		var previous float64
		return strictjson.Unmarshal(raw, &previous)
	}
	var ok bool
	p.whole, p.fractional, ok = strictjson.SplitSeconds(raw)
	if !ok {
		return errors.New("interval must be a JSON number")
	}
	return nil
}

func (p pollIntervalSeconds) duration() (time.Duration, error) {
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	if p.whole > maxSeconds || (p.whole == maxSeconds && p.fractional) {
		return 0, errors.New("decode response: interval exceeds the maximum whole-second polling delay")
	}
	seconds := p.whole
	if p.fractional {
		seconds++
	}
	return time.Duration(max(1, seconds)) * time.Second, nil
}

// parseCredentialResult decodes a Credential Response or Deferred
// Credential Response body: HTTP 200 or 202 decode as
// credentialResponseBody; anything else is a *Error built from
// statusCode/body via parseError.
func parseCredentialResult(statusCode int, header http.Header, body []byte) (CredentialResult, error) {
	switch statusCode {
	case http.StatusOK, http.StatusAccepted:
		var wire credentialResponseBody
		if err := strictjson.Unmarshal(body, &wire); err != nil {
			return CredentialResult{}, fmt.Errorf("decode response: %w", err)
		}
		// §8.3: credentials "MUST NOT be used if the transaction_id
		// parameter is present", and one of the two says what happened.
		switch {
		case len(wire.Credentials) > 0 && wire.TransactionID != "":
			return CredentialResult{}, errors.New("decode response: it carries both credentials and a transaction_id")
		case len(wire.Credentials) == 0 && wire.TransactionID == "":
			return CredentialResult{}, errors.New("decode response: it carries neither credentials nor a transaction_id")
		}
		var interval time.Duration
		if wire.TransactionID != "" {
			var err error
			if interval, err = wire.Interval.duration(); err != nil {
				return CredentialResult{}, err
			}
		}
		return CredentialResult{
			Credentials:    wire.Credentials,
			NotificationID: wire.NotificationID,
			TransactionID:  wire.TransactionID,
			Interval:       interval,
		}, nil
	default:
		return CredentialResult{}, parseErrorWithHeader(EndpointCredential, statusCode, header, body)
	}
}

// credentialPost is one Credential or Deferred Credential Request for
// postCredentialResult: its JSON body, how to encrypt it and decrypt the
// Response (§10), and the operation its errors name (e.g. "request
// credential").
type credentialPost struct {
	body           []byte
	reqEnc         *RequestEncryption
	respDecryptKey *ecdsa.PrivateKey
	respEnc        *ResponseEncryption
	errPrefix      string
}

// postCredentialResult POSTs an already-marshaled JSON body to
// endpoint as a sender-constrained request via resource, and parses
// the resulting Credential Response or Deferred Credential Response —
// the request/response mechanics RequestCredential and
// RequestDeferredCredential share (only how each builds its own
// outbound body differs). errPrefix names the caller in every wrapped
// error (e.g. "request credential").
//
// post.reqEnc/post.respDecryptKey implement §10 for both callers
// identically: reqEnc (nil unless the caller set
// CredentialRequest.RequestEncryption /
// DeferredCredentialRequest.RequestEncryption) encrypts post.body before
// it's sent; respDecryptKey (nil unless the caller set
// .ResponseEncryption, via prepareResponseEncryption) decrypts the
// Response — a Credential Error Response is never encrypted (§8.3.1.2's
// own "Credential Error Responses are never encrypted, even if a valid
// Credential Response would have been"), so decryption is only
// attempted for a 200/202 status.
func (w *Wallet) postCredentialResult(ctx context.Context, resource ProtectedResourceClient, endpoint fapi.URL, post credentialPost) (CredentialResult, error) {
	errPrefix := post.errPrefix
	outBody, contentType, err := encryptRequestBody(post.body, post.reqEnc)
	if err != nil {
		return CredentialResult{}, fmt.Errorf("wallet: %s: %w", errPrefix, err)
	}

	target := endpoint.URL()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(outBody))
	if err != nil {
		return CredentialResult{}, fmt.Errorf("wallet: %s: build request: %w", errPrefix, err)
	}
	httpReq.Header.Set("Content-Type", contentType)

	res, err := resource.Do(ctx, httpReq)
	if err != nil {
		return CredentialResult{}, fmt.Errorf("wallet: %s: %w", errPrefix, err)
	}
	defer func() { _ = res.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(res.Body, maxCredentialResponseBytes))
	if err != nil {
		return CredentialResult{}, fmt.Errorf("wallet: %s: read response: %w", errPrefix, err)
	}

	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusAccepted {
		respBody, err = decryptResponseBody(respBody, res.Header.Get("Content-Type"), post.respDecryptKey, post.respEnc)
		if err != nil {
			return CredentialResult{}, fmt.Errorf("wallet: %s: %w", errPrefix, err)
		}
	}

	result, err := parseCredentialResult(res.StatusCode, res.Header, respBody)
	if err != nil {
		return CredentialResult{}, fmt.Errorf("wallet: %s: %w", errPrefix, err)
	}
	return result, nil
}
