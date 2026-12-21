package haip

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// RecommendedJWTProofType returns a jwt proof type's own
// ProofTypeConfiguration (OID4VCI 1.0 Appendix F.1), accepting
// RecommendedJOSEAlgorithm (HAIP 1.0 §7) and requiring no Key
// Attestation. See RecommendedAttestationProofType for HAIP §4.5.1's
// Key-Attestation posture instead.
func RecommendedJWTProofType() oid4vci.ProofTypeConfiguration {
	return oid4vci.ProofTypeConfiguration{
		ProofSigningAlgValuesSupported: []string{string(RecommendedJOSEAlgorithm)},
	}
}

// RecommendedAttestationProofType returns an attestation proof type's
// own ProofTypeConfiguration (OID4VCI 1.0 Appendix F.3), accepting
// RecommendedJOSEAlgorithm (HAIP 1.0 §7) and requiring a Key
// Attestation with no further constraint — HAIP 1.0 §4.5.1's own
// recommended posture: "Ecosystems that desire wallet-issuer
// interoperability on the level of key attestations SHOULD require
// Wallets to support the format specified in Appendix D ... in
// combination with ... attestation proof type."
//
// RecommendedJWTKeyAttestationProofType is §4.5.1's other combination,
// and the one to prefer where the issuer chooses its proof types: an
// attestation proof names no audience, so its only binding to this
// issuer is a c_nonce from the unauthenticated Nonce Endpoint, and a
// key attestation can be relayed between issuers (see
// oid4vci.ProofTypeAttestation), whereas a jwt proof is signed by an
// attested key and names the issuer in aud. issuer.New refuses this
// proof type under AssuranceProduction unless
// issuer.Config.AllowAttestationProofType takes it.
func RecommendedAttestationProofType() oid4vci.ProofTypeConfiguration {
	return oid4vci.ProofTypeConfiguration{
		ProofSigningAlgValuesSupported: []string{string(RecommendedJOSEAlgorithm)},
		KeyAttestationsRequired:        &oid4vci.KeyAttestationRequirement{},
	}
}

// RecommendedJWTKeyAttestationProofType returns a jwt proof type's
// ProofTypeConfiguration (OID4VCI 1.0 Appendix F.1) requiring a Key
// Attestation in each proof's key_attestation header, accepting
// RecommendedJOSEAlgorithm: HAIP 1.0 §4.5.1's "jwt proof type using
// key_attestation", the other combination beside
// RecommendedAttestationProofType. The issuer verifies the header with
// Dependencies.AttestationVerifier, which issuer.New then requires.
func RecommendedJWTKeyAttestationProofType() oid4vci.ProofTypeConfiguration {
	return oid4vci.ProofTypeConfiguration{
		ProofSigningAlgValuesSupported: []string{string(RecommendedJOSEAlgorithm)},
		KeyAttestationsRequired:        &oid4vci.KeyAttestationRequirement{},
	}
}

// IssuerRecommendations is what RecommendedIssuerConfig returns: the
// pieces of an issuer.Config/issuer.CredentialConfiguration that HAIP
// 1.0 actually grounds a specific recommendation for. It is not a
// complete issuer.Config — see the package doc comment for what's
// deliberately left out and why.
type IssuerRecommendations struct {
	// ProofTypesSupported is ready to assign directly to a
	// CredentialConfiguration that requires cryptographic key binding
	// (i.e. one that also sets CryptographicBindingMethodsSupported):
	// jwt proofs carrying a Key Attestation in their key_attestation
	// header (RecommendedJWTKeyAttestationProofType), HAIP 1.0 §4.5.1's
	// combination that binds each proof to this issuer by its aud.
	ProofTypesSupported map[string]oid4vci.ProofTypeConfiguration
}

// RecommendedIssuerConfig returns HAIP 1.0's own recommendations for
// the parts of an issuer.Config/issuer.CredentialConfiguration it
// actually grounds a specific value for. As with FAPIgo's own
// RecommendedLimits/RecommendedAlgorithms, this is a starting point to
// call and override, not something issuer.New applies on its own.
//
// Its proof types require a Key Attestation (Wallets MUST support them,
// §4.5.1) in jwt proofs only: the attestation proof type
// (RecommendedAttestationProofType) names no audience, so another
// issuer could relay a Wallet's key attestation here, and issuer.New
// refuses it under AssuranceProduction without
// issuer.Config.AllowAttestationProofType.
func RecommendedIssuerConfig() IssuerRecommendations {
	return IssuerRecommendations{
		ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
			oid4vci.ProofTypeJWT: RecommendedJWTKeyAttestationProofType(),
		},
	}
}

// IssuerProfile is HAIP 1.0 as an issuer.Profile: with
// issuer.Config.Profile set to it, issuer.New runs ValidateIssuerConfig
// along with its own checks, under either assurance level, and reports
// what it finds with them. What HAIP requires of a deployment's own
// configuration — a scope on every Credential Configuration, the Nonce
// Endpoint, ES256 proofs, client authentication for pre-authorized
// codes, the SD-JWT VC signing certificate in x5c — is checked here at
// either level, so a HAIP configuration is validated under development
// too; issuer.AssuranceProduction checks what every deployment needs,
// HAIP or not, and lifts none of these (its own
// issuer.Config.AllowUnanchoredSDJWTVC lifts only its own certificate
// requirement, not this profile's).
type IssuerProfile struct {
	// CheckProofTypeLevels requires every supported proof type to meet the same
	// key storage and user authentication levels when any levels are specified.
	CheckProofTypeLevels bool
}

// CheckIssuer implements issuer.Profile with ValidateIssuerConfig.
func (p IssuerProfile) CheckIssuer(cfg issuer.Config, deps issuer.Dependencies) error {
	err := ValidateIssuerConfig(cfg, deps)
	if p.CheckProofTypeLevels {
		return errors.Join(err, CheckProofTypeKeyAttestations(cfg))
	}
	return err
}

// CheckAttestationSigner applies the Appendix D certificate rules to a verified
// key attestation in both immediate issuance and deferred revalidation.
func (IssuerProfile) CheckAttestationSigner(a issuer.VerifiedKeyAttestation) error {
	return a.CheckX5CSigner()
}

// X5CKeyAttestationVerifier identifies a verifier that authenticates the
// Appendix D x5c chain and rejects a presented trust anchor, including a
// cross-certified anchor. A wrapper must uphold its delegate's restrictions.
type X5CKeyAttestationVerifier interface {
	issuer.AttestationVerifier
	VerifiesKeyAttestationX5C() bool
}

// ValidateIssuerConfig checks cfg and deps against HAIP 1.0's own
// additional requirements on an issuer on top of plain OID4VCI, and
// reports every one they miss (errors.Join):
//
//   - every Credential Configuration must declare a Scope (§4.1: "The
//     Credential Issuer metadata MUST include a scope for every
//     Credential Configuration it supports"), mapping to one Credential
//     Type (§4.3). Configurations sharing a scope must have the same set
//     of key attestation requirements. CheckProofTypeKeyAttestations also
//     checks levels across the proof types within each configuration.
//   - Endpoints.Nonce must be configured whenever any Credential
//     Configuration requires cryptographic key binding (§4.1: "If the
//     Issuer supports Credential Configurations that require key
//     binding, as indicated by the presence of
//     cryptographic_binding_methods_supported, the nonce_endpoint MUST
//     be present in the Credential Issuer Metadata"). Every key proof is
//     then single-use, and Limits.MaxProofAge plays no part.
//   - every proof type must accept ES256 (§7: issuers MUST support it
//     for validating proofs and key attestations), or HAIP Wallets,
//     which may sign with nothing else, are refused.
//   - pre-authorized codes, when deps.PreAuthorizedCodes redeems them,
//     must be redeemed with client authentication (§4.4.1: "Wallets
//     MUST use, and Issuers MUST require, an OAuth2 Client
//     authentication mechanism at OAuth2 Endpoints that support client
//     authentication"): PreAuthorizedCodeClientAuthentication is
//     issuer.VerifiedPreAuthorizedCode{}, its Authorization Server
//     having authenticated the client and verified the DPoP proof.
//     issuer.AnonymousPreAuthorizedCode{} redeems without it, and so
//     does nil under development assurance.
//   - deps.SDJWTSigner must carry an IssuerCertificate that isn't
//     self-signed when any Credential Configuration has format
//     dc+sd-jwt (§6.1.1: "The SD-JWT VC MUST contain the credential
//     issuer's signing certificate along with a trust chain in the x5c
//     JOSE header parameter", and "The X.509 certificate of the trust
//     anchor MUST NOT be included", which a self-signed certificate, its
//     own anchor, would be). A missing signer is issuer.New's own to
//     report. issuer.New requires the certificate under
//     AssuranceProduction too, unless issuer.Config.AllowUnanchoredSDJWTVC
//     lifts that for Verifiers that trust the key by JWKS or DID; this
//     profile requires it under development as well and reads no such
//     opt-out.
//
// They are HAIP-specific profiling on top of plain OID4VCI (base OID4VCI
// leaves scope, the Nonce Endpoint, client authentication at the Token
// Endpoint and the x5c header optional), so issuer.New runs them only
// when issuer.Config.Profile is IssuerProfile{}. Called directly, it
// takes the Config and Dependencies passed to issuer.New.
func ValidateIssuerConfig(cfg issuer.Config, deps issuer.Dependencies) error {
	var errs []error
	if deps.AttestationVerifier != nil {
		v, ok := deps.AttestationVerifier.(X5CKeyAttestationVerifier)
		if !ok || (reflect.ValueOf(v).Kind() == reflect.Pointer && reflect.ValueOf(v).IsNil()) || !v.VerifiesKeyAttestationX5C() {
			errs = append(errs, errors.New("haip: AttestationVerifier must verify Appendix D x5c certificates and omit the trust anchor (HAIP §4.5.1)"))
		}
	}
	if err := checkPreAuthorizedCodeClientAuthentication(cfg, deps); err != nil {
		errs = append(errs, err)
	}
	if err := checkSDJWTVCSigner(cfg, deps); err != nil {
		errs = append(errs, err)
	}
	// HAIP 1.0 §4.3: "The scope value MUST map to a specific Credential
	// Type": configurations sharing a scope must be of one type, or a
	// token for it grants more than one. They must ask for the same key
	// attestations too, or a token for the stricter one is good for the
	// other, whose Credential a Verifier can't tell from it.
	types, attestations := map[string]string{}, map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(cfg.CredentialConfigurationsSupported)) {
		c := cfg.CredentialConfigurationsSupported[id]
		errs = append(errs, checkCredentialConfiguration(cfg, id, c)...)
		if c.Scope == "" {
			continue
		}
		credentialType := c.Format + " " + c.VCT + c.DocType
		if seen, ok := types[c.Scope]; ok && seen != credentialType {
			errs = append(errs, fmt.Errorf("haip: credential_configurations_supported[%q]: scope %q is another configuration's, of another Credential Type (HAIP 1.0 §4.3)", id, c.Scope))
		}
		required := keyAttestationsRequired(c)
		if seen, ok := attestations[c.Scope]; ok && seen != required {
			errs = append(errs, fmt.Errorf("haip: credential_configurations_supported[%q]: scope %q is another configuration's that requires other key attestations, so a token for either is good for both (HAIP 1.0 §4.3, §4.5.1)", id, c.Scope))
		}
		types[c.Scope], attestations[c.Scope] = credentialType, required
	}
	return errors.Join(errs...)
}

// checkPreAuthorizedCodeClientAuthentication refuses pre-authorized
// code redemption without client authentication (HAIP 1.0 §4.4.1).
func checkPreAuthorizedCodeClientAuthentication(cfg issuer.Config, deps issuer.Dependencies) error {
	switch cfg.PreAuthorizedCodeClientAuthentication.(type) {
	case issuer.AnonymousPreAuthorizedCode, *issuer.AnonymousPreAuthorizedCode:
		return fmt.Errorf("haip: pre_authorized_code_client_authentication: anonymous pre-authorized code redemption has no client authentication at the Token Endpoint, which HAIP 1.0 §4.4.1 requires")
	case nil:
		if deps.PreAuthorizedCodes != nil {
			return fmt.Errorf("haip: pre_authorized_code_client_authentication: with none set, dependencies.pre_authorized_codes redeems pre-authorized codes without client authentication at the Token Endpoint, which HAIP 1.0 §4.4.1 requires: set issuer.VerifiedPreAuthorizedCode{}")
		}
	}
	return nil
}

// checkSDJWTVCSigner requires the SD-JWT VC signer's certificate, not
// self-signed, when any Credential Configuration has format dc+sd-jwt
// (HAIP 1.0 §6.1.1: the signing certificate and its chain in x5c, the
// trust anchor left out). A missing signer is issuer.New's own to
// report, and an issuer of mdocs alone needs none.
func checkSDJWTVCSigner(cfg issuer.Config, deps issuer.Dependencies) error {
	if deps.SDJWTSigner == nil {
		return nil
	}
	issuesSDJWTVC := false
	for _, c := range cfg.CredentialConfigurationsSupported {
		if c.Format == sdjwtvc.CredentialFormat {
			issuesSDJWTVC = true
			break
		}
	}
	if !issuesSDJWTVC {
		return nil
	}
	leaf := deps.SDJWTSigner.IssuerCertificate
	if leaf == nil {
		return errors.New("haip: sdjwt_signer.issuer_certificate is required: an SD-JWT VC carries its issuer's signing certificate, with the chain below the trust anchor, in x5c (HAIP 1.0 §6.1.1)")
	}
	if isSelfSigned(leaf) {
		return errors.New("haip: sdjwt_signer.issuer_certificate is self-signed: an SD-JWT VC's x5c carries the signing certificate and the chain below the trust anchor, never the anchor itself, which a self-signed certificate is (HAIP 1.0 §6.1.1); have a CA issue it")
	}
	return nil
}

// isSelfSigned reports whether cert names itself as issuer and verifies
// under its own key — what a verifier of the x5c finds in it. (This
// package uses only the module's public API, so this stands in for the
// internal chain checker's; a certificate the standard library won't
// verify at all, under an insecure signature algorithm, is left for
// issuance to refuse.)
func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// checkCredentialConfiguration checks one Credential Configuration's
// own HAIP requirements: a scope (§4.1), the Nonce Endpoint when it
// binds a key (§4.1), and ES256 for every proof type (§7).
func checkCredentialConfiguration(cfg issuer.Config, id string, c issuer.CredentialConfiguration) []error {
	var errs []error
	if c.Scope == "" {
		errs = append(errs, fmt.Errorf("haip: credential_configurations_supported[%q]: scope is required (HAIP 1.0 §4.1)", id))
	}
	if len(c.CryptographicBindingMethodsSupported) > 0 && cfg.Endpoints.Nonce.IsZero() {
		errs = append(errs, fmt.Errorf("haip: credential_configurations_supported[%q]: requires cryptographic key binding, so endpoints.nonce is required (HAIP 1.0 §4.1)", id))
	}
	for _, proofType := range slices.Sorted(maps.Keys(c.ProofTypesSupported)) {
		if !slices.Contains(c.ProofTypesSupported[proofType].ProofSigningAlgValuesSupported, string(RecommendedJOSEAlgorithm)) {
			errs = append(errs, fmt.Errorf("haip: credential_configurations_supported[%q]: proof type %q must accept %s in proof_signing_alg_values_supported (HAIP 1.0 §7)", id, proofType, RecommendedJOSEAlgorithm))
		}
	}
	return errs
}

// keyAttestationsRequired is what c's proof types require of a key
// attestation, each one's key_attestations_required (none for a proof
// type that takes a proof without one, and for a configuration that
// takes no proofs), as a string comparable across configurations
// whichever proof types they take, and however their levels are
// ordered or repeated.
func keyAttestationsRequired(c issuer.CredentialConfiguration) string {
	seen := map[string]bool{}
	for kind, proof := range c.ProofTypesSupported {
		seen[proofRequirements(kind, proof)] = true
	}
	if len(seen) == 0 {
		return "none"
	}
	return strings.Join(slices.Sorted(maps.Keys(seen)), ";")
}

// CheckProofTypeKeyAttestations checks that the wallet's choice of proof type
// preserves any key storage and user authentication levels advertised for a
// credential. An issuer may offer both an unattested JWT proof and an attested
// proof when neither specifies levels.
func CheckProofTypeKeyAttestations(cfg issuer.Config) error {
	var errs []error
	for _, id := range slices.Sorted(maps.Keys(cfg.CredentialConfigurationsSupported)) {
		configuration := cfg.CredentialConfigurationsSupported[id]
		levels := make(map[string]bool)
		constrained := false
		for kind, proof := range configuration.ProofTypesSupported {
			r := proof.KeyAttestationsRequired
			if r != nil && (len(r.KeyStorage) > 0 || len(r.UserAuthentication) > 0) {
				constrained = true
			}
			levels[proofRequirements(kind, proof)] = true
		}
		if constrained && len(levels) > 1 {
			errs = append(errs, fmt.Errorf("haip: credential configuration %q has different key attestation levels across proof types", id))
		}
	}
	return errors.Join(errs...)
}

func proofRequirements(kind string, proof oid4vci.ProofTypeConfiguration) string {
	r := proof.KeyAttestationsRequired
	if r == nil {
		if kind != oid4vci.ProofTypeAttestation {
			return "none"
		}
		r = &oid4vci.KeyAttestationRequirement{}
	}
	return fmt.Sprintf("%q/%q", levelSet(r.KeyStorage), levelSet(r.UserAuthentication))
}

// levelSet is levels sorted, without repeats.
func levelSet(levels []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(levels)))
}
