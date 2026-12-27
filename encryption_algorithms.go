package oid4vci

// JWEAlg is a JWE key management algorithm, the "alg" of a JWE header
// (RFC 7518 §4.1). ECDHES is the one this module supports.
type JWEAlg string

// JWEEnc is a JWE content encryption algorithm, the "enc" of a JWE
// header (RFC 7518 §5.1). A configuration lists the ones it accepts
// (issuer.RequestEncryptionSupport, issuer.ResponseEncryptionSupport,
// verifier.Config.EncValuesSupported): []oid4vci.JWEEnc{oid4vci.A256GCM}.
type JWEEnc string

// JWEZip is a JWE compression algorithm, the "zip" of a JWE header
// (RFC 7516 §4.1.3). ZipDEF is the one this module supports.
type JWEZip string

// ECDHES is ECDH-ES Direct Key Agreement (RFC 7518 §4.6), the one JWE
// "alg" this module supports.
const ECDHES JWEAlg = "ECDH-ES"

// JWE "enc" and "zip" values this module supports.
const (
	// A128GCM and A256GCM are AES-GCM with 128- and 256-bit keys (RFC
	// 7518 §5.3) — the values HAIP 1.0 §5.1 requires for OpenID4VP
	// response encryption.
	A128GCM JWEEnc = "A128GCM"
	A256GCM JWEEnc = "A256GCM"

	// ZipDEF is DEFLATE compression before encryption (RFC 7516 §4.1.3).
	ZipDEF JWEZip = "DEF"
)
