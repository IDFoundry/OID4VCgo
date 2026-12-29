package issuer

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"slices"

	"go.idfoundry.dev/fapigo/keys"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// jweContentType is the media type §10 requires for an encrypted
// Credential/Deferred Credential Request or Response.
const jweContentType = "application/jwt"

// jsonContentType is the media type of a request that isn't encrypted
// (§8.2, §9.1, §11.1).
const jsonContentType = "application/json"

// RequestDecryptionKey is one EC P-256 key pair this issuer accepts an
// encrypted Credential/Deferred Credential Request under (§10),
// published (public half only) in Metadata's own
// credential_request_encryption.jwks and looked up by KeyID to decrypt
// an incoming request whose JWE header names it.
type RequestDecryptionKey struct {
	// KeyID is REQUIRED: every published JWK needs a "kid" (§12.2.4's
	// own "Each JWK in the set MUST have a kid (Key ID) parameter that
	// uniquely identifies the key").
	KeyID string

	// PrivateKey is the software recipient's P-256 key. Construct an opaque
	// recipient with NewRequestDecryptionKey instead.
	PrivateKey *ecdh.PrivateKey
	agreement  keys.ECDHAgreer
	recipient  *ecdh.PublicKey
}

// NewRequestDecryptionKey resolves an opaque provider's public recipient and
// key ID once, using the caller's context. Each HTTP request later supplies its
// own context to agreement. Configure multiple recipients during rotation.
func NewRequestDecryptionKey(ctx context.Context, source keys.ECDHAgreer) (RequestDecryptionKey, error) {
	if source == nil || isNilPointer(source) {
		return RequestDecryptionKey{}, errors.New("issuer: missing ECDH agreement provider")
	}
	info, err := source.PublicKey(ctx)
	if err != nil {
		return RequestDecryptionKey{}, fmt.Errorf("issuer: ECDH public key: %w", err)
	}
	var public *ecdh.PublicKey
	switch key := info.PublicKey.(type) {
	case *ecdh.PublicKey:
		public = key
	case *ecdsa.PublicKey:
		if key != nil {
			public, err = key.ECDH()
		}
	}
	if err != nil || public == nil || public.Curve() != ecdh.P256() || info.KeyID == "" {
		return RequestDecryptionKey{}, errors.New("issuer: ECDH provider needs a key ID and P-256 public key")
	}
	return RequestDecryptionKey{KeyID: info.KeyID, agreement: source, recipient: public}, nil
}

func (k RequestDecryptionKey) publicKey() *ecdh.PublicKey {
	if k.recipient != nil {
		return k.recipient
	}
	return k.PrivateKey.PublicKey()
}

var errAgreementProvider = errors.New("issuer: ECDH agreement provider unavailable")

func (k RequestDecryptionKey) decrypt(ctx context.Context, body []byte) ([]byte, error) {
	if k.agreement == nil {
		return jwe.DecryptWithLimits(k.PrivateKey, string(body), jwe.MaxCompactBytes, MaxCredentialRequestBytes)
	}
	return jwe.DecryptWithAgreement(string(body), jwe.MaxCompactBytes, MaxCredentialRequestBytes, func(peer *ecdh.PublicKey) ([]byte, error) {
		z, err := k.agreement.AgreeSharedSecret(ctx, k.KeyID, peer)
		if err != nil {
			return nil, errors.Join(errAgreementProvider, err)
		}
		if len(z) != 32 {
			return nil, fmt.Errorf("%w: expected a 32-byte P-256 result", errAgreementProvider)
		}
		return z, nil
	})
}

func (k RequestDecryptionKey) validate() error {
	if k.KeyID == "" {
		return fmt.Errorf("key_id is required")
	}
	if k.agreement != nil {
		if k.PrivateKey != nil || k.recipient == nil {
			return errors.New("choose one request decryption key source")
		}
		return nil
	}
	if k.PrivateKey == nil {
		return fmt.Errorf("private_key is required or use NewRequestDecryptionKey")
	}
	if k.PrivateKey.Curve() != ecdh.P256() {
		return fmt.Errorf("private_key must be a P-256 key")
	}
	return nil
}

// RequestEncryptionSupport declares this issuer's own support for
// encrypted Credential/Deferred Credential Requests (§10), published as
// the credential_request_encryption Credential Issuer Metadata
// parameter (§12.2.4). The same support governs both endpoints (§9.1's
// own "credential_request_encryption parameter in the Credential
// Issuer Metadata").
type RequestEncryptionSupport struct {
	// Keys is REQUIRED: one or more decryption keys, published as
	// Metadata's own jwks (public halves only).
	Keys []RequestDecryptionKey

	// EncValuesSupported is REQUIRED: the JWE "enc" values this issuer
	// can decrypt with.
	EncValuesSupported []oid4vci.JWEEnc

	// ZipValuesSupported is OPTIONAL: the JWE "zip" values this issuer
	// can decompress after decryption.
	ZipValuesSupported []oid4vci.JWEZip

	// Required, when true, rejects an unencrypted Credential/Deferred
	// Credential Request (§12.2.4's own encryption_required).
	Required bool
}

func (s *RequestEncryptionSupport) validate() error {
	if s == nil {
		return nil
	}
	if len(s.Keys) == 0 {
		return fmt.Errorf("keys must not be empty")
	}
	seen := make(map[string]bool, len(s.Keys))
	for i, k := range s.Keys {
		if err := k.validate(); err != nil {
			return fmt.Errorf("keys[%d]: %w", i, err)
		}
		if seen[k.KeyID] {
			return fmt.Errorf("keys[%d]: duplicate key_id %q", i, k.KeyID)
		}
		seen[k.KeyID] = true
	}
	if len(s.EncValuesSupported) == 0 {
		return fmt.Errorf("enc_values_supported must not be empty")
	}
	for _, e := range s.EncValuesSupported {
		if !validEnc(e) {
			return fmt.Errorf("enc_values_supported: unsupported enc %q", e)
		}
	}
	for _, z := range s.ZipValuesSupported {
		if z != jwe.DEF {
			return fmt.Errorf("zip_values_supported: unsupported zip %q", z)
		}
	}
	return nil
}

// ResponseEncryptionSupport declares this issuer's own support for
// encrypting Credential/Deferred Credential Responses (§10), published
// as the credential_response_encryption Credential Issuer Metadata
// parameter (§12.2.4). Metadata's own alg_values_supported is always
// exactly ["ECDH-ES"] — the only alg internal/jwe implements — so
// there's no field for it here.
type ResponseEncryptionSupport struct {
	// EncValuesSupported is REQUIRED: the JWE "enc" values this issuer
	// can encode a Response with.
	EncValuesSupported []oid4vci.JWEEnc

	// ZipValuesSupported is OPTIONAL: the JWE "zip" values this issuer
	// can compress a Response with before encryption.
	ZipValuesSupported []oid4vci.JWEZip

	// Required, when true, means this issuer always encrypts every
	// Response (§12.2.4's own encryption_required):
	// RequestCredential/RequestDeferredCredential refuse a request
	// without credential_response_encryption with
	// invalid_encryption_parameters, which §8.3.1.2 defines for exactly
	// this ("the Credential Issuer requires the Credential Response to
	// be sent encrypted, but the Credential Request does not contain the
	// necessary encryption parameters").
	Required bool
}

func (s *ResponseEncryptionSupport) validate() error {
	if s == nil {
		return nil
	}
	if len(s.EncValuesSupported) == 0 {
		return fmt.Errorf("enc_values_supported must not be empty")
	}
	for _, e := range s.EncValuesSupported {
		if !validEnc(e) {
			return fmt.Errorf("enc_values_supported: unsupported enc %q", e)
		}
	}
	for _, z := range s.ZipValuesSupported {
		if z != jwe.DEF {
			return fmt.Errorf("zip_values_supported: unsupported zip %q", z)
		}
	}
	return nil
}

func validEnc(e jwe.Enc) bool {
	return e == jwe.A128GCM || e == jwe.A192GCM || e == jwe.A256GCM
}

// ResponseEncryptionRequest is the Wallet's own "credential_response_encryption"
// object (§8.2/§9.1): a single public key JWK to encrypt the Response
// to, plus the JWE "enc" (and optional "zip") to use. Present on
// CredentialRequest.ResponseEncryption/DeferredCredentialRequest.ResponseEncryption
// — nil means the corresponding Response isn't encrypted.
type ResponseEncryptionRequest struct {
	JWK json.RawMessage // REQUIRED
	Enc oid4vci.JWEEnc  // REQUIRED
	Zip oid4vci.JWEZip  // OPTIONAL
}

// DecryptRequestBody decrypts body if contentType is "application/jwt"
// (a JWE Compact Serialization, §10), resolving which of
// Config.RequestEncryption.Keys to decrypt with from the JWE header's
// own "kid" — or returns body unchanged (as plain JSON) for any other
// contentType, which ParseCredentialRequest and
// ParseDeferredCredentialRequest then require to be application/json.
// Shared by both the Credential Request (§8.2) and
// Deferred Credential Request (§9.1), since the same
// Config.RequestEncryption governs both (§9.1's own "using the
// parameters from the credential_request_encryption object").
//
// The caller must pass wasEncrypted through to
// CredentialRequest.RequestWasEncrypted (or DeferredCredentialRequest's
// own field) once it decodes plaintext into one:
// RequestCredential/RequestDeferredCredential use it to enforce
// §8.2-18's own "Credential Request encryption MUST be used if the
// credential_response_encryption parameter is included, to prevent it
// being substituted by an attacker."
func (iss *Issuer) DecryptRequestBody(body []byte, contentType string) (plaintext []byte, wasEncrypted bool, err error) {
	return iss.DecryptRequestBodyContext(context.Background(), body, contentType)
}

// DecryptRequestBodyContext is DecryptRequestBody with a context for a key provider.
func (iss *Issuer) DecryptRequestBodyContext(ctx context.Context, body []byte, contentType string) (plaintext []byte, wasEncrypted bool, err error) {
	if !isMediaType(contentType, jweContentType) {
		if iss.cfg.RequestEncryption != nil && iss.cfg.RequestEncryption.Required {
			return nil, false, newError(ErrorInvalidEncryptionParameters, 400, "this issuer requires an encrypted request", nil)
		}
		return body, false, nil
	}
	if iss.cfg.RequestEncryption == nil {
		return nil, false, newError(ErrorInvalidEncryptionParameters, 400, "this issuer does not support encrypted requests", nil)
	}

	header, err := jwe.DecodeHeader(string(body))
	if err != nil {
		return nil, false, newError(ErrorInvalidEncryptionParameters, 400, "malformed encrypted request", err)
	}
	kid, _ := header["kid"].(string)
	key := findRequestDecryptionKey(iss.cfg.RequestEncryption.Keys, kid)
	if key == nil {
		return nil, false, newError(ErrorInvalidEncryptionParameters, 400, "unknown encryption key id", nil)
	}
	encStr, _ := header["enc"].(string)
	if !slices.Contains(iss.cfg.RequestEncryption.EncValuesSupported, jwe.Enc(encStr)) {
		return nil, false, newError(ErrorInvalidEncryptionParameters, 400, fmt.Sprintf("unsupported enc %q", encStr), nil)
	}
	if zipStr, ok := header["zip"].(string); ok && !slices.Contains(iss.cfg.RequestEncryption.ZipValuesSupported, jwe.Zip(zipStr)) {
		return nil, false, newError(ErrorInvalidEncryptionParameters, 400, fmt.Sprintf("unsupported zip %q", zipStr), nil)
	}

	// The decrypted request may be no larger than an unencrypted one:
	// a compressed one can't make the issuer allocate more.
	plaintext, err = key.decrypt(ctx, body)
	if errors.Is(err, errAgreementProvider) {
		return nil, false, err
	}
	if err != nil {
		return nil, false, newError(ErrorInvalidEncryptionParameters, 400, "decryption failed", err)
	}
	return plaintext, true, nil
}

func findRequestDecryptionKey(keys []RequestDecryptionKey, kid string) *RequestDecryptionKey {
	for i := range keys {
		if keys[i].KeyID == kid {
			return &keys[i]
		}
	}
	return nil
}

// EncryptResponseBody encrypts body — a marshaled Credential Response
// or Deferred Credential Response — per req, the Wallet's own
// credential_response_encryption object from the request that produced
// body, or returns it unchanged (as plain JSON) when req is nil.
// Shared by both endpoints for the same reason DecryptRequestBody is.
func (iss *Issuer) EncryptResponseBody(body []byte, req *ResponseEncryptionRequest) (encoded []byte, contentType string, err error) {
	if req == nil {
		return body, "application/json", nil
	}
	ecPub, kid, err := iss.responseEncryptionKey(req)
	if err != nil {
		return nil, "", err
	}
	compact, err := jwe.Encrypt(ecPub, req.Enc, body, jwe.EncryptOptions{Zip: req.Zip, KeyID: kid})
	if err != nil {
		return nil, "", fmt.Errorf("issuer: encrypt response body: %w", err)
	}
	return []byte(compact), jweContentType, nil
}

// requireResponseEncryption refuses a request without
// credential_response_encryption when ResponseEncryptionSupport.Required
// (§12.2.4, §8.3.1.2), and one whose credential_response_encryption
// this issuer can't encrypt to — checked before a nonce is consumed or
// a deferred transaction invalidated, so a response that could never
// be encrypted doesn't use either up.
// requireRequestEncryption refuses a request that wasn't encrypted
// when it had to be: always, when the metadata says
// encryption_required (§10, RequestEncryptionSupport.Required), and
// when it asks for an encrypted response (§8.2: "Credential Request
// encryption MUST be used if the credential_response_encryption
// parameter is included"). Checked here, not only in
// DecryptRequestBody, so a handler of the deployment's own that calls
// RequestCredential directly can't skip it.
func (iss *Issuer) requireRequestEncryption(wasEncrypted, wantsEncryptedResponse bool) error {
	switch {
	case wasEncrypted:
		return nil
	case iss.cfg.RequestEncryption != nil && iss.cfg.RequestEncryption.Required:
		return newError(ErrorInvalidEncryptionParameters, 400, "this issuer requires an encrypted request", nil)
	case wantsEncryptedResponse:
		return newError(ErrorInvalidEncryptionParameters, 400, "credential_response_encryption requires the request itself to be encrypted", nil)
	}
	return nil
}

func (iss *Issuer) requireResponseEncryption(req *ResponseEncryptionRequest) error {
	if req == nil {
		if iss.cfg.ResponseEncryption != nil && iss.cfg.ResponseEncryption.Required {
			return newError(ErrorInvalidEncryptionParameters, 400, "this Credential Issuer requires an encrypted Credential Response: credential_response_encryption is required", nil)
		}
		return nil
	}
	_, _, err := iss.responseEncryptionKey(req)
	return err
}

// responseEncryptionKey checks req — the Wallet's
// credential_response_encryption — against this issuer's
// ResponseEncryptionSupport and returns the key to encrypt to and the
// kid to name it by. req must not be nil.
func (iss *Issuer) responseEncryptionKey(req *ResponseEncryptionRequest) (*ecdsa.PublicKey, string, error) {
	if iss.cfg.ResponseEncryption == nil {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, "this issuer does not support encrypted responses", nil)
	}
	if req.Enc == "" {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, "credential_response_encryption.enc is required", nil)
	}
	if !slices.Contains(iss.cfg.ResponseEncryption.EncValuesSupported, req.Enc) {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, fmt.Sprintf("unsupported enc %q", req.Enc), nil)
	}
	if req.Zip != "" && !slices.Contains(iss.cfg.ResponseEncryption.ZipValuesSupported, req.Zip) {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, fmt.Sprintf("unsupported zip %q", req.Zip), nil)
	}

	pub, err := jwk.ParsePublicKey(req.JWK)
	if err != nil {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, "malformed credential_response_encryption.jwk", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, "credential_response_encryption.jwk must be an EC P-256 key", nil)
	}
	// The Wallet's own jwk may optionally carry its own "kid" — if so,
	// §10-3's "If the selected public key contains a kid parameter, the
	// JWE MUST include the same value in the kid JWE Header Parameter"
	// applies to this direction too. A member named like kid or alg in
	// another case is refused, not read as it.
	var jwkFields struct {
		KeyID string  `json:"kid"`
		Alg   jwe.Alg `json:"alg"`
	}
	if err := strictjson.Unmarshal(req.JWK, &jwkFields); err != nil {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, "malformed credential_response_encryption.jwk", err)
	}
	// §10: "The alg parameter MUST be present. The JWE alg algorithm
	// used MUST be equal to the alg value of the chosen JWK." This
	// issuer only encrypts with ECDH-ES (internal/jwe's sole
	// implementation), so a JWK without alg, or with another, is
	// refused rather than encrypted with ECDH-ES anyway.
	if jwkFields.Alg == "" {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400, "credential_response_encryption.jwk must carry alg (Section 10)", nil)
	}
	if jwkFields.Alg != jwe.ECDHES {
		return nil, "", newError(ErrorInvalidEncryptionParameters, 400,
			fmt.Sprintf("credential_response_encryption.jwk declares alg %q, which this issuer cannot encrypt with", jwkFields.Alg), nil)
	}

	return ecPub, jwkFields.KeyID, nil
}

// isMediaType reports whether a Content-Type header names want,
// ignoring case and parameters (RFC 9110 §8.3.1): "application/jwt;
// charset=utf-8" is application/jwt.
func isMediaType(header, want string) bool {
	mediaType, _, err := mime.ParseMediaType(header)
	return err == nil && mediaType == want
}
