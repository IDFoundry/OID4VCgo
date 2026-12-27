package oid4vci

// JOSEAlg is a JWS signature algorithm, the "alg" of a JWS header (RFC
// 7518 §3.1): ES256, ES384, ES512, EdDSA or Ed25519 below. Public
// interfaces return it — verifier.SDJWTVCIssuerKeyResolver,
// issuer.AttestationVerifier, issuer.ProofBindingKeyResolver — so an
// implementation declares its method with this name:
//
//	func (r MyResolver) ResolveIssuerKey(ctx context.Context, header, payload map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error)
type JOSEAlg string

// COSEAlg is a COSE algorithm by its value in IANA's COSE Algorithms
// registry (RFC 9053): COSEES256, COSEES384, COSEES512, COSEEdDSA or
// COSEEd25519 below. verifier.MdocIssuerKeyResolver returns it.
type COSEAlg int64

// COSE signature algorithm identifiers (RFC 9053 and RFC 9864) accepted
// by every COSEAlg parameter and field — mdoc.Issue, mdoc.Verify,
// statuslist.IssueTokenCWTX5Chain, issuer.MdocSigner.Alg. COSEES256
// and COSEEdDSA are the COSE counterparts of ES256 and EdDSA below;
// COSEES384 and COSEES512 are those of ES384 and ES512, but unlike
// them sign as well as verify: mdoc and CWT tokens sign with them.
const (
	// COSEES256 is ECDSA using P-256 and SHA-256 (COSE algorithm -7).
	COSEES256 COSEAlg = -7

	// COSEES384 is ECDSA using P-384 and SHA-384 (COSE algorithm -35).
	COSEES384 COSEAlg = -35

	// COSEES512 is ECDSA using P-521 and SHA-512 (COSE algorithm -36).
	COSEES512 COSEAlg = -36

	// COSEEdDSA is EdDSA (COSE algorithm -8).
	COSEEdDSA COSEAlg = -8

	// COSEEd25519 is pure Ed25519 (COSE algorithm -19, RFC 9864 §2.2).
	COSEEd25519 COSEAlg = -19
)

// JOSE signature algorithm identifiers accepted by every JOSEAlg
// configuration field across this module — verifier.Config.SigningAlg,
// wallet.Config.ProofSigningAlg, issuer's SDJWTSigner and
// MetadataSigner Alg fields, and haip's recommendations. These are
// untyped string constants, each assignable to a JOSEAlg field or
// parameter, and to a string, without a conversion. ES256 and EdDSA
// are the algorithms this module signs with; ES384 and ES512 it only
// verifies (HAIP 1.0 §7 makes ES256 a minimum, not a ceiling), so
// they're for lists of what a party accepts —
// proof_signing_alg_values_supported, or
// verifier.SDJWTVCFormatSupport's sd-jwt_alg_values — and a signing
// field refuses them. See internal/jose's own doc comment before adding
// another.
const (
	// ES256 is ECDSA using P-256 and SHA-256 (RFC 7518 §3.4) — HAIP
	// 1.0's own minimum signing algorithm requirement.
	ES256 = "ES256"

	// ES384 is ECDSA using P-384 and SHA-384 (RFC 7518 §3.4). Verified,
	// never signed with.
	ES384 = "ES384"

	// ES512 is ECDSA using P-521 and SHA-512 (RFC 7518 §3.4). Verified,
	// never signed with.
	ES512 = "ES512"

	// EdDSA is pure EdDSA over Ed25519 (RFC 8037 §3.1).
	EdDSA = "EdDSA"
	// Ed25519 selects the fully specified RFC 9864 identifier for Ed25519 signatures.
	Ed25519 = "Ed25519"
)
