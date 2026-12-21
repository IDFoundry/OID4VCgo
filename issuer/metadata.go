package issuer

import (
	"fmt"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"slices"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
)

// CredentialConfiguration describes one Credential this issuer
// supports (§12.2.4's credential_configurations_supported entries) —
// this package's own Go-ergonomic *input* shape (Config's own
// CredentialConfigurationsSupported field), distinct from
// oid4vci.CredentialConfigurationMetadata (the wire shape Metadata()
// builds one of these into): CredentialSigningAlgValuesSupported/
// CredentialSigningAlgValuesSupportedCOSE are two separate typed
// fields here, for the same build-time type safety RequestCredential's
// own typed fields want, where the wire shape instead needs one
// untyped field to carry either.
type CredentialConfiguration struct {
	// Format is REQUIRED — a Credential Format Identifier such as
	// credential/sdjwtvc.CredentialFormat ("dc+sd-jwt").
	Format string

	// Scope is OPTIONAL: the Authorization Request scope value that
	// selects this Credential.
	Scope string

	// CryptographicBindingMethodsSupported is how the Credential is
	// bound to the holder's key (§12.2.4). REQUIRED here, since this
	// package issues only key-bound credentials: "jwk" (or a "did:"
	// method) for an SD-JWT VC, "cose_key" for an mdoc. New refuses
	// another, or none.
	CryptographicBindingMethodsSupported []string

	// CredentialSigningAlgValuesSupported is OPTIONAL: the algorithms
	// this issuer signs this Credential with. When set, New requires it
	// to list SDJWTSigner.Alg.
	CredentialSigningAlgValuesSupported []string

	// ProofTypesSupported is REQUIRED exactly when
	// CryptographicBindingMethodsSupported is present, keyed by proof
	// type identifier: oid4vci.ProofTypeJWT or oid4vci.ProofTypeAttestation,
	// the two the Credential Endpoint serves. New refuses another
	// (di_vp, say, OpenID4VCI 1.0 Appendix F.2), which it could only
	// advertise and then refuse with invalid_proof.
	//
	// Each key a Credential is bound to must be a key for an algorithm
	// listed here: the jwt proof type's ProofSigningAlgValuesSupported
	// for a jwt proof's own key and for each key its key_attestation
	// attests, and, for each key an attestation proof attests, either
	// proof type's list, since OpenID4VCI 1.0 lists no algorithms for
	// those keys (the attestation proof type's list is for the key
	// attestation's own signature, Appendix F.3). An attested key for
	// another algorithm fails the proof with invalid_proof.
	// The wallet chooses among these proof types. Each entry constrains only its
	// own proofs. Align key storage and user authentication levels across entries
	// when the credential requires those levels.
	ProofTypesSupported map[string]oid4vci.ProofTypeConfiguration

	// VCT is credential/sdjwtvc's own format-specific metadata
	// parameter (Appendix A.3.2): REQUIRED when Format is
	// credential/sdjwtvc.CredentialFormat, and meaningless otherwise.
	VCT string

	// DocType is credential/mdoc's own format-specific metadata
	// parameter (Appendix A.2.2): REQUIRED when Format is
	// credential/mdoc.CredentialFormat, and meaningless otherwise.
	DocType string

	// CredentialSigningAlgValuesSupportedCOSE is
	// CredentialSigningAlgValuesSupported's mdoc counterpart (Appendix
	// A.2.2): the numeric COSE algorithm identifiers (e.g. -7 for
	// ES256) an mdoc's IssuerAuth is signed with, wire-encoded as bare
	// JSON numbers rather than JOSE alg strings. Set this instead of
	// CredentialSigningAlgValuesSupported when Format is
	// credential/mdoc.CredentialFormat — setting both is rejected. When
	// set, New requires it to list MdocSigner.Alg.
	CredentialSigningAlgValuesSupportedCOSE []oid4vci.COSEAlg

	// CredentialMetadata is OPTIONAL (Appendix A): display/claims
	// metadata for this Credential — see oid4vci.CredentialMetadata's
	// own doc comment for the "format-specific mechanisms take
	// precedence" caveat.
	CredentialMetadata *oid4vci.CredentialMetadata

	// TypeMetadata, for an SD-JWT VC configuration, is the SD-JWT VC
	// Type Metadata the Issuer publishes for VCT, if any. Every
	// credential issued for this configuration is checked against its
	// claim metadata (sdjwtvc.CheckTypeMetadata), and refused when it
	// breaks it. Supply resolved claim requirements for inherited types.
	// Publish the type metadata at its own URL.
	TypeMetadata *sdjwtvc.TypeMetadata
}

func (c CredentialConfiguration) validate() error {
	if c.Format == "" {
		return fmt.Errorf("format is required")
	}
	if len(c.CredentialSigningAlgValuesSupported) > 0 && len(c.CredentialSigningAlgValuesSupportedCOSE) > 0 {
		return fmt.Errorf("credential_signing_alg_values_supported must not be set in both its JOSE-alg-string and COSE-alg-number forms")
	}
	if err := c.validateFormatSpecific(); err != nil {
		return err
	}
	if err := c.validateBindingAndProofTypes(); err != nil {
		return err
	}
	if c.CredentialMetadata != nil {
		if err := c.CredentialMetadata.ValidateForFormat(c.Format); err != nil {
			return fmt.Errorf("credential_metadata: %w", err)
		}
	}
	return nil
}

// validateFormatSpecific checks that VCT/DocType/the alg-form fields —
// each documented as REQUIRED/format-specific on their own doc comments
// (see VCT's own) — actually agree with Format, which nothing
// previously checked — found in a repo-wide integrator-misconfiguration
// scan. Metadata() serializes VCT/DocType and whichever alg-form field
// is set unconditionally, with json:",omitempty" on both — leaving VCT
// empty on an sdjwtvc-format config, or setting the JOSE-alg-string
// form for an mdoc-format one, silently produces a spec-non-conformant
// Credential Issuer Metadata document (missing vct, or
// credential_signing_alg_values_supported in the wrong wire shape)
// rather than failing at New().
func (c CredentialConfiguration) validateFormatSpecific() error {
	if c.TypeMetadata != nil {
		if err := c.validateTypeMetadata(); err != nil {
			return err
		}
	}
	switch c.Format {
	case sdjwtvc.CredentialFormat:
		if c.VCT == "" {
			return fmt.Errorf("vct is required when format is %q", sdjwtvc.CredentialFormat)
		}
		if len(c.CredentialSigningAlgValuesSupportedCOSE) > 0 {
			return fmt.Errorf("credential_signing_alg_values_supported_cose must not be set when format is %q; use credential_signing_alg_values_supported instead", sdjwtvc.CredentialFormat)
		}
	case mdoc.CredentialFormat:
		if c.DocType == "" {
			return fmt.Errorf("doctype is required when format is %q", mdoc.CredentialFormat)
		}
		if len(c.CredentialSigningAlgValuesSupported) > 0 {
			return fmt.Errorf("credential_signing_alg_values_supported must not be set when format is %q; use credential_signing_alg_values_supported_cose instead", mdoc.CredentialFormat)
		}
	}
	return nil
}

// validateBindingAndProofTypes checks CryptographicBindingMethodsSupported
// and ProofTypesSupported are set together or not at all, that every
// proof type is one the Credential Endpoint serves, and delegates each
// proof type's own validation.
//
// Advertised is what's verified: proof_types_supported "describes
// specifics of the key proof(s) that the Credential Issuer supports"
// (OpenID4VCI 1.0 §12.2.4), and the Wallet picks one of them for its
// Credential Request (§8.2). Appendix F lets "additional proof types
// ... be defined and used" (di_vp, Appendix F.2, for W3C Data Integrity
// proofs, say), but this issuer verifies only the jwt and attestation
// proof types (resolveProofKeys), so another identifier, like an
// algorithm it can't verify, would only ever fail as invalid_proof.
func (c CredentialConfiguration) validateBindingAndProofTypes() error {
	if len(c.CryptographicBindingMethodsSupported) > 0 && len(c.ProofTypesSupported) == 0 {
		return fmt.Errorf("proof_types_supported is required when cryptographic_binding_methods_supported is present")
	}
	if len(c.ProofTypesSupported) > 0 && len(c.CryptographicBindingMethodsSupported) == 0 {
		return fmt.Errorf("cryptographic_binding_methods_supported is required when proof_types_supported is present")
	}
	for id, p := range c.ProofTypesSupported {
		if id != oid4vci.ProofTypeJWT && id != oid4vci.ProofTypeAttestation {
			return fmt.Errorf("proof_types_supported[%q]: this issuer serves only the %q and %q proof types (OpenID4VCI 1.0 Appendix F.1 and F.3)", id, oid4vci.ProofTypeJWT, oid4vci.ProofTypeAttestation)
		}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("proof_types_supported[%q]: %w", id, err)
		}
		for _, alg := range p.ProofSigningAlgValuesSupported {
			if !jose.IsVerifiable(jose.Alg(alg)) {
				return fmt.Errorf("proof_types_supported[%q]: proof_signing_alg_values_supported lists %q, which this issuer can't verify", id, alg)
			}
		}
	}
	return nil
}

// Metadata returns this issuer's Credential Issuer Metadata document.
// It's the caller's own copy: changing it (localising or trimming it
// before serving, say) changes neither what the Issuer enforces nor
// what Metadata returns next.
func (iss *Issuer) Metadata() oid4vci.Metadata {
	md := oid4vci.Metadata{
		CredentialIssuer:                  iss.cfg.Issuer,
		AuthorizationServers:              slices.Clone(iss.cfg.AuthorizationServers),
		CredentialEndpoint:                iss.cfg.Endpoints.Credential,
		CredentialConfigurationsSupported: make(map[string]oid4vci.CredentialConfigurationMetadata, len(iss.cfg.CredentialConfigurationsSupported)),
	}
	if !iss.cfg.Endpoints.Nonce.IsZero() {
		nonce := iss.cfg.Endpoints.Nonce
		md.NonceEndpoint = &nonce
	}
	if !iss.cfg.Endpoints.DeferredCredential.IsZero() {
		deferred := iss.cfg.Endpoints.DeferredCredential
		md.DeferredCredentialEndpoint = &deferred
	}
	if !iss.cfg.Endpoints.Notification.IsZero() {
		notification := iss.cfg.Endpoints.Notification
		md.NotificationEndpoint = &notification
	}
	if rs := iss.cfg.RequestEncryption; rs != nil {
		jwks := make([]oid4vci.JWK, len(rs.Keys))
		for i, k := range rs.Keys {
			// New validated each recipient's identifier and P-256 key.
			jwks[i], _ = oid4vci.NewEncryptionJWK(k.publicKey(), k.KeyID, jwe.ECDHES)
		}
		md.CredentialRequestEncryption = &oid4vci.RequestEncryptionMetadata{
			JWKS: oid4vci.JWKSet{Keys: jwks}, EncValuesSupported: slices.Clone(rs.EncValuesSupported),
			ZipValuesSupported: slices.Clone(rs.ZipValuesSupported), EncryptionRequired: rs.Required,
		}
	}
	if rs := iss.cfg.ResponseEncryption; rs != nil {
		md.CredentialResponseEncryption = &oid4vci.ResponseEncryptionMetadata{
			AlgValuesSupported: []jwe.Alg{jwe.ECDHES},
			EncValuesSupported: slices.Clone(rs.EncValuesSupported), ZipValuesSupported: slices.Clone(rs.ZipValuesSupported), EncryptionRequired: rs.Required,
		}
	}
	if b := iss.cfg.BatchCredentialIssuance; b != nil {
		batch := *b
		md.BatchCredentialIssuance = &batch
	}
	md.Display = cloneDisplays(iss.cfg.Display)
	for id, c := range iss.cfg.CredentialConfigurationsSupported {
		c = cloneConfiguration(c)
		wire := oid4vci.CredentialConfigurationMetadata{
			Format: c.Format, Scope: c.Scope,
			CryptographicBindingMethodsSupported: c.CryptographicBindingMethodsSupported,
			VCT:                                  c.VCT,
			DocType:                              c.DocType,
			CredentialMetadata:                   c.CredentialMetadata,
		}
		// CredentialSigningAlgValuesSupported is only assigned when one
		// of the two typed fields is actually non-empty — otherwise
		// assigning a nil []string/[]cose.Alg would leave the wire
		// interface{} field non-nil (wrapping a nil slice), which
		// omitempty does not treat as empty.
		switch {
		case len(c.CredentialSigningAlgValuesSupportedCOSE) > 0:
			wire.CredentialSigningAlgValuesSupported = c.CredentialSigningAlgValuesSupportedCOSE
		case len(c.CredentialSigningAlgValuesSupported) > 0:
			wire.CredentialSigningAlgValuesSupported = c.CredentialSigningAlgValuesSupported
		}
		if len(c.ProofTypesSupported) > 0 {
			wire.ProofTypesSupported = c.ProofTypesSupported
		}
		md.CredentialConfigurationsSupported[id] = wire
	}
	return md
}

// validateTypeMetadata checks TypeMetadata belongs to this
// configuration: an SD-JWT VC one, for its vct, and a valid document.
func (c CredentialConfiguration) validateTypeMetadata() error {
	if c.Format != sdjwtvc.CredentialFormat {
		return fmt.Errorf("type_metadata is only for format %q", sdjwtvc.CredentialFormat)
	}
	if c.TypeMetadata.VCT != c.VCT {
		return fmt.Errorf("type_metadata is for vct %q, not this configuration's %q", c.TypeMetadata.VCT, c.VCT)
	}
	if c.TypeMetadata.Extends != "" || c.TypeMetadata.ExtendsIntegrity != "" {
		return fmt.Errorf("type_metadata: resolve inherited claim requirements before configuring issuance")
	}
	if err := c.TypeMetadata.Validate(); err != nil {
		return fmt.Errorf("type_metadata: %w", err)
	}
	return nil
}
