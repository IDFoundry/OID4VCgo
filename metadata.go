package oid4vci

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// KeyAttestationRequirement is a proof type's key_attestations_required
// object (§12.2.4): "the Credential Issuer expects the Wallet to send"
// a Key Attestation meeting these constraints. A present-but-empty
// value (both fields nil) means a key attestation is required with no
// further constraint — a Credential Issuer sets ProofTypeConfiguration's
// own KeyAttestationsRequired to a non-nil *KeyAttestationRequirement
// to require one at all, nil to not require one.
type KeyAttestationRequirement struct {
	// KeyStorage/UserAuthentication constrain which
	// attestation.AttackPotentialResistance values (Appendix D.2) an
	// issuer accepts, mirroring the Key Attestation claims of the same
	// name. Both OPTIONAL; non-empty if present.
	KeyStorage         []string `json:"key_storage,omitempty"`
	UserAuthentication []string `json:"user_authentication,omitempty"`
}

// ProofTypeConfiguration is one entry in a
// CredentialConfigurationMetadata's own ProofTypesSupported (§12.2.4).
type ProofTypeConfiguration struct {
	// ProofSigningAlgValuesSupported is REQUIRED: the algorithms an
	// issuer accepts a proof of this type to be signed with.
	ProofSigningAlgValuesSupported []string `json:"proof_signing_alg_values_supported"`

	// KeyAttestationsRequired, if non-nil, requires every proof of this
	// type to carry a Key Attestation — see the type's own doc comment.
	KeyAttestationsRequired *KeyAttestationRequirement `json:"key_attestations_required,omitempty"`
}

// Validate checks p's own structural requirements (§12.2.4) — not
// whether an issuer actually accepts a proof meeting them, that's the
// caller's own role-specific decision.
func (p ProofTypeConfiguration) Validate() error {
	if len(p.ProofSigningAlgValuesSupported) == 0 {
		return fmt.Errorf("proof_signing_alg_values_supported must not be empty")
	}
	return nil
}

// Logo is a "logo" object (§12.2.4/Appendix A) — the shared shape both
// Display's own Logo and CredentialDisplay's own Logo use.
type Logo struct {
	// URI is REQUIRED: where the Wallet can obtain the logo — any
	// scheme ("https:", "data:", ...); this package never fetches it.
	URI string `json:"uri"`

	// AltText is OPTIONAL: alternative text for the logo image.
	AltText string `json:"alt_text,omitempty"`
}

// Validate checks l's own structural requirements (§12.2.4/Appendix A).
func (l Logo) Validate() error {
	if l.URI == "" {
		return fmt.Errorf("uri is required")
	}
	return nil
}

// Display is one entry in Metadata's own top-level "display" (§12.2.4)
// — a Credential Issuer's own display properties for one language.
// §12.2.4: "There MUST be only one object for each language
// identifier"; ValidateDisplays checks a whole array for that.
type Display struct {
	// Name is OPTIONAL: a display name for the Credential Issuer.
	Name string `json:"name,omitempty"`

	// Locale is OPTIONAL: a BCP47 language tag.
	Locale string `json:"locale,omitempty"`

	// Logo is OPTIONAL.
	Logo *Logo `json:"logo,omitempty"`
}

// Validate checks d's own structural requirements (§12.2.4).
func (d Display) Validate() error {
	if d.Logo != nil {
		if err := d.Logo.Validate(); err != nil {
			return fmt.Errorf("logo: %w", err)
		}
	}
	return nil
}

// BatchCredentialIssuance is Metadata's own optional
// "batch_credential_issuance" (§12.2.4): an issuer's own advertised
// support for more than one key proof per Credential Request.
type BatchCredentialIssuance struct {
	// BatchSize is REQUIRED: the maximum array size for a Credential
	// Request's own "proofs" parameter an issuer advertising this
	// supports. Must be 2 or greater.
	BatchSize int `json:"batch_size"`
}

// Validate checks b's own structural requirements (§12.2.4).
func (b BatchCredentialIssuance) Validate() error {
	if b.BatchSize < 2 {
		return fmt.Errorf("batch_size must be 2 or greater")
	}
	return nil
}

// BackgroundImage is CredentialDisplay's own "background_image" object
// (Appendix A).
type BackgroundImage struct {
	// URI is REQUIRED: where the Wallet can obtain the background
	// image.
	URI string `json:"uri"`
}

// CredentialDisplay is one entry in CredentialMetadata's own "display"
// array (Appendix A) — a Credential Configuration's own display
// properties for one language. Distinct from Display (the Credential
// *Issuer*-level display type): Name is REQUIRED here, unlike there.
type CredentialDisplay struct {
	// Name is REQUIRED: a display name for the Credential.
	Name string `json:"name"`

	Locale          string           `json:"locale,omitempty"`
	Logo            *Logo            `json:"logo,omitempty"`
	Description     string           `json:"description,omitempty"`
	BackgroundColor string           `json:"background_color,omitempty"`
	BackgroundImage *BackgroundImage `json:"background_image,omitempty"`
	TextColor       string           `json:"text_color,omitempty"`
}

// Validate checks cd's own structural requirements (Appendix A).
func (cd CredentialDisplay) Validate() error {
	if cd.Name == "" {
		return fmt.Errorf("name is required")
	}
	if cd.Logo != nil {
		if err := cd.Logo.Validate(); err != nil {
			return fmt.Errorf("logo: %w", err)
		}
	}
	if cd.BackgroundImage != nil && cd.BackgroundImage.URI == "" {
		return fmt.Errorf("background_image: uri is required")
	}
	return nil
}

// ClaimDisplay is one entry in a ClaimsDescription's own "display"
// array (Appendix B.2).
type ClaimDisplay struct {
	// Name and Locale are both OPTIONAL.
	Name   string `json:"name,omitempty"`
	Locale string `json:"locale,omitempty"`
}

// ClaimsDescription is one entry in CredentialMetadata's own "claims"
// array (Appendix B.2): how one claim in the issued Credential is
// displayed to the End-User. Path is a Claims Path Pointer (Appendix
// C) — the exact same wire shape OID4VP's own dcql.Path implements
// (§7.1 there: a non-empty array of strings, nulls, and non-negative
// integers), kept here as a plain []any rather than importing that
// OID4VP-specific package: describing display metadata never needs
// dcql.Path's own Select/evaluation behavior, only its wire shape, and
// this OID4VCI-side type has no reason to depend on an OID4VP one for
// that.
type ClaimsDescription struct {
	// Path is REQUIRED: each element a string, nil (wire null, "select
	// every array element"), or non-negative int.
	Path []any `json:"path"`

	// Mandatory is OPTIONAL, default false — use IsMandatory to read
	// the effective value.
	Mandatory *bool `json:"mandatory,omitempty"`

	// Display is OPTIONAL.
	Display []ClaimDisplay `json:"display,omitempty"`

	// AdditionalFields retains ecosystem-specific claim description members
	// when a credential authorization request is carried through consent.
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// IsMandatory reports c's own effective value — false unless Mandatory
// was explicitly set to true (Appendix B.2's own default).
func (c ClaimsDescription) IsMandatory() bool {
	return c.Mandatory != nil && *c.Mandatory
}

// Validate checks c's own structural requirements (Appendix B.2).
func (c ClaimsDescription) Validate() error {
	if len(c.Path) == 0 {
		return fmt.Errorf("path must be non-empty")
	}
	for i, elem := range c.Path {
		switch v := elem.(type) {
		case string, nil:
		case int:
			if v < 0 {
				return fmt.Errorf("path[%d]: negative integer not allowed", i)
			}
		case float64: // a path decoded from JSON
			if v < 0 || v != math.Trunc(v) || v > 1<<53 {
				return fmt.Errorf("path[%d]: must be a non-negative integer, got %v", i, v)
			}
		default:
			return fmt.Errorf("path[%d]: must be a string, null, or non-negative integer, got %T", i, elem)
		}
	}
	return nil
}

// validateClaimsDescriptions checks each of claims, and that no path is
// described twice (Appendix B.3: "When a repeated or contradictory
// claim description is provided, the processing MUST be aborted").
func validateClaimsDescriptions(claims []ClaimsDescription) error {
	paths := map[string]bool{}
	for i, c := range claims {
		if err := c.Validate(); err != nil {
			return fmt.Errorf("claims[%d]: %w", i, err)
		}
		key, err := json.Marshal(c.Path)
		if err != nil {
			return fmt.Errorf("claims[%d]: path: %w", i, err)
		}
		if paths[string(key)] {
			return fmt.Errorf("claims[%d]: path %s is described twice (Appendix B.3)", i, key)
		}
		paths[string(key)] = true
	}
	return nil
}

// CredentialMetadata is a CredentialConfigurationMetadata's own
// optional "credential_metadata" object (Appendix A): display/claims
// metadata for the issued Credential. Format-specific mechanisms (e.g.
// SD-JWT VC's own type metadata) are always preferred by the Wallet
// over this, which serves only as a fallback default (Appendix A's own
// text) — this type makes no attempt to keep the two in sync.
type CredentialMetadata struct {
	// Display and Claims are both OPTIONAL; non-empty if present.
	Display []CredentialDisplay `json:"display,omitempty"`
	Claims  []ClaimsDescription `json:"claims,omitempty"`
}

// Validate checks cm's own structural requirements (Appendix A/B.2):
// one display object per language identifier, in cm.Display and in each
// claim's, and one description per claim path (B.3: "When a repeated or
// contradictory claim description is provided, the processing MUST be
// aborted").
func (cm CredentialMetadata) Validate() error {
	for i, d := range cm.Display {
		if err := d.Validate(); err != nil {
			return fmt.Errorf("display[%d]: %w", i, err)
		}
	}
	if err := uniqueLocales(cm.Display, func(d CredentialDisplay) string { return d.Locale }); err != nil {
		return fmt.Errorf("display: %w", err)
	}
	if err := validateClaimsDescriptions(cm.Claims); err != nil {
		return err
	}
	for i, c := range cm.Claims {
		if err := uniqueLocales(c.Display, func(d ClaimDisplay) string { return d.Locale }); err != nil {
			return fmt.Errorf("claims[%d].display: %w", i, err)
		}
	}
	return nil
}

// ValidateDisplays checks a Credential Issuer's "display" array
// (§12.2.4): each entry, and one per language identifier.
func ValidateDisplays(displays []Display) error {
	for i, d := range displays {
		if err := d.Validate(); err != nil {
			return fmt.Errorf("display[%d]: %w", i, err)
		}
	}
	if err := uniqueLocales(displays, func(d Display) string { return d.Locale }); err != nil {
		return fmt.Errorf("display: %w", err)
	}
	return nil
}

// uniqueLocales refuses two items with one language identifier ("There
// MUST be only one object for each language identifier", §12.2.4 and
// Appendix B.2). BCP 47 tags compare case-insensitively (RFC 5646
// §2.1.1); "" is an identifier like any other.
func uniqueLocales[T any](items []T, locale func(T) string) error {
	seen := map[string]bool{}
	for i, item := range items {
		l := strings.ToLower(locale(item))
		if seen[l] {
			return fmt.Errorf("[%d]: a second object for language %q", i, locale(item))
		}
		seen[l] = true
	}
	return nil
}

// CredentialConfigurationMetadata is one entry in Metadata's own
// "credential_configurations_supported" (§12.2.4) — the wire shape of
// one Credential an issuer publishes support for. Distinct from
// issuer.CredentialConfiguration (that package's own Go-ergonomic
// *input* shape, which a Credential Issuer builds one of these from):
// CredentialSigningAlgValuesSupported is untyped here because the wire
// carries either JOSE alg strings or COSE alg numbers depending on
// Format, where issuer.CredentialConfiguration instead exposes two
// separate typed fields for the same reason RequestCredential wants
// (build-time type safety) that a wire decoder doesn't.
type CredentialConfigurationMetadata struct {
	// Format is REQUIRED — a Credential Format Identifier such as
	// credential/sdjwtvc.CredentialFormat ("dc+sd-jwt").
	Format string `json:"format"`

	// Scope is OPTIONAL: the Authorization Request scope value that
	// selects this Credential.
	Scope string `json:"scope,omitempty"`

	// CryptographicBindingMethodsSupported is REQUIRED when
	// Cryptographic Key Binding applies to this Credential; omitted
	// otherwise.
	CryptographicBindingMethodsSupported []string `json:"cryptographic_binding_methods_supported,omitempty"`

	// CredentialSigningAlgValuesSupported is OPTIONAL: either a
	// []string of JOSE alg values or a []int/[]float64 of COSE alg
	// numbers (Appendix A.2.2), depending on Format — decode into the
	// shape Format implies, or inspect it with a type switch.
	CredentialSigningAlgValuesSupported any `json:"credential_signing_alg_values_supported,omitempty"`

	// ProofTypesSupported is REQUIRED exactly when
	// CryptographicBindingMethodsSupported is present, keyed by proof
	// type identifier (ProofTypeJWT, ProofTypeAttestation).
	ProofTypesSupported map[string]ProofTypeConfiguration `json:"proof_types_supported,omitempty"`

	// VCT is credential/sdjwtvc's own format-specific metadata
	// parameter (Appendix A.3.2): present when Format is
	// credential/sdjwtvc.CredentialFormat, meaningless otherwise.
	VCT string `json:"vct,omitempty"`

	// DocType is credential/mdoc's own format-specific metadata
	// parameter (Appendix A.2.2): present when Format is
	// credential/mdoc.CredentialFormat, meaningless otherwise.
	DocType string `json:"doctype,omitempty"`

	// CredentialMetadata is OPTIONAL (Appendix A).
	CredentialMetadata *CredentialMetadata `json:"credential_metadata,omitempty"`
}

// JWK is a JSON Web Key (RFC 7517) plus the "kid"/"alg" every entry in
// an encryption jwks needs — internal/jwk.JWK itself has neither field,
// since both are contextual to where a key is published, not part of
// the key material Marshal encodes. §10's own "The alg parameter MUST
// be present. The JWE alg algorithm used MUST be equal to the alg
// value of the chosen JWK" makes Alg REQUIRED here, not optional
// metadata — confirmed live: the OIDF suite's own
// VCICheckCredentialRequestEncryptionSupported check rejects a
// published key with no "alg" member outright ("expected at least one
// key with... an asymmetric JWE alg").
//
// Use ParsePublicJWK to read public key material from JSON.
// NewEncryptionJWK constructs an entry suitable for this library's
// credential encryption metadata. Alg identifies a JWE algorithm here.
type JWK struct {
	jwk.JWK
	Kid string `json:"kid"`
	Alg JWEAlg `json:"alg"`

	// Use is the key's intended use (RFC 7517 §4.2): "enc" for an
	// encryption key, "sig" for a signing one. OPTIONAL.
	Use string `json:"use,omitempty"`

	// KeyOps is the operations the key is for (RFC 7517 §4.3), e.g.
	// "deriveKey" for an ECDH-ES encryption key. OPTIONAL.
	KeyOps []string `json:"key_ops,omitempty"`
}

// ParsePublicJWK reads a public EC or Ed25519 JWK. It checks the raw JSON
// for ambiguous member names and refuses a private key member.
func ParsePublicJWK(raw []byte) (crypto.PublicKey, error) {
	return jwk.ParsePublicKey(raw)
}

// NewEncryptionJWK constructs an encryption metadata entry for ECDH-ES
// with a P-256 public key. kid identifies the recipient's decryption key.
func NewEncryptionJWK(pub crypto.PublicKey, kid string, alg JWEAlg) (JWK, error) {
	if kid == "" {
		return JWK{}, fmt.Errorf("oid4vci: encryption JWK requires a kid")
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key == nil || key.Curve != elliptic.P256() || alg != ECDHES {
		return JWK{}, fmt.Errorf("oid4vci: encryption requires a P-256 public key and %s", ECDHES)
	}
	wire, err := jwk.Marshal(key)
	if err != nil {
		return JWK{}, err
	}
	return JWK{JWK: wire, Kid: kid, Alg: alg, Use: "enc"}, nil
}

// JWKSet is a JSON Web Key Set (RFC 7517 §5) — §12.2.4's own "jwks"
// member is REQUIRED to be one (a {"keys": [...]} object, not a bare
// JSON array of keys).
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// RequestEncryptionMetadata is Metadata's own "credential_request_encryption"
// (§12.2.4) — the wire shape of an issuer's own advertised support for
// §10 Credential Request encryption. Distinct from
// issuer.RequestEncryptionSupport (that package's own input shape,
// which holds private decryption keys, not the public JWKS this
// publishes).
type RequestEncryptionMetadata struct {
	JWKS               JWKSet   `json:"jwks"`
	EncValuesSupported []JWEEnc `json:"enc_values_supported"`
	ZipValuesSupported []JWEZip `json:"zip_values_supported,omitempty"`
	EncryptionRequired bool     `json:"encryption_required"`
}

// ResponseEncryptionMetadata is Metadata's own "credential_response_encryption"
// (§12.2.4) — the wire shape of an issuer's own advertised support for
// §10 Credential Response encryption. AlgValuesSupported is always
// exactly ["ECDH-ES"] for every issuer this repo builds (see
// issuer.ResponseEncryptionSupport's own doc comment for why).
type ResponseEncryptionMetadata struct {
	AlgValuesSupported []JWEAlg `json:"alg_values_supported"`
	EncValuesSupported []JWEEnc `json:"enc_values_supported"`
	ZipValuesSupported []JWEZip `json:"zip_values_supported,omitempty"`
	EncryptionRequired bool     `json:"encryption_required"`
}

// Metadata is the Credential Issuer Metadata document (§12.2.4).
// issuer.Issuer.Metadata builds it and wallet.Wallet.FetchCredentialIssuerMetadata
// fetches it at /.well-known/openid-credential-issuer followed by the
// issuer identifier's path, including any trailing slash (§12.2.2).
// CredentialIssuer must match that identifier exactly.
type Metadata struct {
	CredentialIssuer fapi.URL `json:"credential_issuer"`
	// AuthorizationServers are the OAuth 2.0 Authorization Servers
	// (their issuer identifiers) this Credential Issuer relies on
	// (§12.2.4). OPTIONAL: when absent, the Credential Issuer is its
	// own Authorization Server. With more than one, a Credential Offer
	// grant's authorization_server says which one to use.
	AuthorizationServers              []fapi.URL                                 `json:"authorization_servers,omitempty"`
	CredentialEndpoint                fapi.URL                                   `json:"credential_endpoint"`
	NonceEndpoint                     *fapi.URL                                  `json:"nonce_endpoint,omitempty"`
	DeferredCredentialEndpoint        *fapi.URL                                  `json:"deferred_credential_endpoint,omitempty"`
	NotificationEndpoint              *fapi.URL                                  `json:"notification_endpoint,omitempty"`
	CredentialConfigurationsSupported map[string]CredentialConfigurationMetadata `json:"credential_configurations_supported"`
	CredentialRequestEncryption       *RequestEncryptionMetadata                 `json:"credential_request_encryption,omitempty"`
	CredentialResponseEncryption      *ResponseEncryptionMetadata                `json:"credential_response_encryption,omitempty"`
	BatchCredentialIssuance           *BatchCredentialIssuance                   `json:"batch_credential_issuance,omitempty"`
	Display                           []Display                                  `json:"display,omitempty"`
}

// wireMetadata is Metadata's own decode-only wire shape: fapi.URL's
// own MarshalJSON has no UnmarshalJSON counterpart — its own doc
// comment explains why ("parsing a URL back out needs one of
// ParseIssuerURL/ParseEndpointURL's validation modes, a choice a
// generic decoder can't make on the caller's behalf") — so
// UnmarshalJSON below decodes into this plain-string shape first, then
// makes that choice itself: ParseIssuerURL for CredentialIssuer (an
// Issuer identifier) and each AuthorizationServers entry (an
// Authorization Server's issuer identifier), ParseEndpointURL for
// every other URL field (a
// plain reachable endpoint), matching issuer.Config's own identical
// split between its Issuer and Endpoints fields.
type wireMetadata struct {
	CredentialIssuer                  string                                     `json:"credential_issuer"`
	AuthorizationServers              []string                                   `json:"authorization_servers,omitempty"`
	CredentialEndpoint                string                                     `json:"credential_endpoint"`
	NonceEndpoint                     *string                                    `json:"nonce_endpoint,omitempty"`
	DeferredCredentialEndpoint        *string                                    `json:"deferred_credential_endpoint,omitempty"`
	NotificationEndpoint              *string                                    `json:"notification_endpoint,omitempty"`
	CredentialConfigurationsSupported map[string]CredentialConfigurationMetadata `json:"credential_configurations_supported"`
	CredentialRequestEncryption       *RequestEncryptionMetadata                 `json:"credential_request_encryption,omitempty"`
	CredentialResponseEncryption      *ResponseEncryptionMetadata                `json:"credential_response_encryption,omitempty"`
	BatchCredentialIssuance           *BatchCredentialIssuance                   `json:"batch_credential_issuance,omitempty"`
	Display                           []Display                                  `json:"display,omitempty"`
}

// UnmarshalJSON decodes m per §12.2.4 — see wireMetadata's own doc
// comment for why this is a custom implementation, not the default
// struct decode. It is DecodeMetadata with no URL options: every URL
// must be https.
func (m *Metadata) UnmarshalJSON(data []byte) error {
	decoded, err := DecodeMetadata(data)
	if err != nil {
		return err
	}
	*m = decoded
	return nil
}

// DecodeMetadata decodes a Credential Issuer Metadata document,
// parsing its URL members with opts — for example
// fapi.AllowLoopbackHTTP() to accept a local development issuer at
// http://127.0.0.1. With no opts it is exactly Metadata's UnmarshalJSON.
func DecodeMetadata(data []byte, opts ...fapi.URLOption) (Metadata, error) {
	var m Metadata
	err := m.decode(data, opts)
	return m, err
}

func (m *Metadata) decode(data []byte, opts []fapi.URLOption) error {
	var wire wireMetadata
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return err
	}
	issuerURL, err := fapi.ParseIssuerURL(wire.CredentialIssuer, opts...)
	if err != nil {
		return fmt.Errorf("credential_issuer: %w", err)
	}
	var authorizationServers []fapi.URL
	for i, raw := range wire.AuthorizationServers {
		u, err := fapi.ParseIssuerURL(raw, opts...)
		if err != nil {
			return fmt.Errorf("authorization_servers[%d]: %w", i, err)
		}
		authorizationServers = append(authorizationServers, u)
	}
	credentialURL, err := fapi.ParseEndpointURL(wire.CredentialEndpoint, opts...)
	if err != nil {
		return fmt.Errorf("credential_endpoint: %w", err)
	}
	nonceURL, err := parseOptionalEndpointURL("nonce_endpoint", wire.NonceEndpoint, opts)
	if err != nil {
		return err
	}
	deferredURL, err := parseOptionalEndpointURL("deferred_credential_endpoint", wire.DeferredCredentialEndpoint, opts)
	if err != nil {
		return err
	}
	notificationURL, err := parseOptionalEndpointURL("notification_endpoint", wire.NotificationEndpoint, opts)
	if err != nil {
		return err
	}

	*m = Metadata{
		CredentialIssuer: issuerURL, AuthorizationServers: authorizationServers, CredentialEndpoint: credentialURL,
		NonceEndpoint: nonceURL, DeferredCredentialEndpoint: deferredURL, NotificationEndpoint: notificationURL,
		CredentialConfigurationsSupported: wire.CredentialConfigurationsSupported,
		CredentialRequestEncryption:       wire.CredentialRequestEncryption,
		CredentialResponseEncryption:      wire.CredentialResponseEncryption,
		BatchCredentialIssuance:           wire.BatchCredentialIssuance,
		Display:                           wire.Display,
	}
	return nil
}

// parseOptionalEndpointURL parses raw (nil means the field was absent)
// as an endpoint URL, returning nil unchanged — shared by
// UnmarshalJSON's three optional *fapi.URL fields.
func parseOptionalEndpointURL(field string, raw *string, opts []fapi.URLOption) (*fapi.URL, error) {
	if raw == nil {
		return nil, nil
	}
	u, err := fapi.ParseEndpointURL(*raw, opts...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	return &u, nil
}
