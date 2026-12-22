package verifier

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
)

// Config is this Verifier's immutable configuration.
type Config struct {
	// Assurance gates how strict this package's own validation is —
	// see AssuranceLevel's own doc comment. REQUIRED: New rejects the
	// Go zero value, forcing every caller to make an explicit choice
	// rather than silently getting AssuranceDevelopment's weaker
	// checks by omission.
	Assurance AssuranceLevel

	// AllowClockOffset permits an explicitly managed verification clock
	// to differ from the host's time by more than one minute in production.
	AllowClockOffset bool

	// ClientCertificate is the leaf X.509 certificate whose SHA-256
	// hash forms this Verifier's own "x509_hash" Client Identifier
	// (§5.9.3) — HAIP §5's own mandated Client Identifier Prefix for
	// a signed redirect-flow Authorization Request — and whose DER
	// encoding becomes the Request Object JWS's own "x5c" header
	// entry. Its public key must match Dependencies.Signer's own
	// public key: New rejects a mismatch. Under AssuranceProduction it
	// must be issued by a CA, not self-signed (HAIP 1.0 §5: "The X.509
	// certificate signing the request MUST NOT be self-signed").
	// REQUIRED.
	ClientCertificate *x509.Certificate

	// ClientCertificateChain are the CA certificates between
	// ClientCertificate and the trust anchor, in order, the anchor left
	// out: they follow it in the Request Object's x5c, so a Wallet
	// holding only the anchor can build the path. Each must sign the
	// certificate before it, and no two certificates of the chain may
	// share a subject name or public key (as a CA key rollover's two
	// would): a Wallet refuses such a chain. OPTIONAL.
	ClientCertificateChain []*x509.Certificate

	// ResponseURI is where a Wallet POSTs its (encrypted) response —
	// the Authorization Request's own "response_uri" (§8.3.1). This
	// package always builds a direct_post.jwt request (HAIP §5.1's
	// own mandatory encryption), so ResponseURI is always required,
	// never "redirect_uri" (§8.2's own unencrypted mode, which HAIP's
	// redirect flow doesn't permit). REQUIRED.
	ResponseURI fapi.URL

	// SigningAlg is the JOSE algorithm the Request Object is signed
	// with — HAIP §7 requires ES256 support from every entity for
	// "signed presentation requests", so ES256 is the natural
	// default; internal/jose also supports EdDSA if a deployment
	// needs it. REQUIRED. Set it from the root oid4vci package's own
	// ES256/EdDSA constants rather than a bare string literal —
	// jose.Alg itself lives in an unexported internal package, so
	// those are the only named, typo-checked values an external
	// caller has to reference.
	SigningAlg oid4vci.JOSEAlg

	// EncValuesSupported is this Verifier's own
	// "encrypted_response_enc_values_supported" (§5.1) — the JWE
	// "enc" values it advertises it can decrypt a direct_post.jwt
	// response with. HAIP §5 requires both jwe.A128GCM and
	// jwe.A256GCM be supported by Verifiers. REQUIRED, non-empty.
	EncValuesSupported []oid4vci.JWEEnc

	// VPFormatsSupported is this Verifier's own "client_metadata"
	// "vp_formats_supported" value (§10, §11.1) — a map from Credential
	// Format Identifier (e.g. "dc+sd-jwt") to that format's own
	// format-specific parameters (e.g. its own supported signature
	// algorithms), describing what this Verifier can actually verify.
	// §5.10 marks it "REQUIRED when not available to the Wallet via
	// another mechanism" — this package has no such other mechanism
	// (no separate Verifier metadata endpoint), so it's always included
	// once set. REQUIRED, non-empty: a caller must state what it can
	// actually verify, not leave the Wallet guessing.
	VPFormatsSupported map[string]any

	// EnforceVPFormatAlgorithms checks each OpenID4VP credential and its holder
	// signature against the algorithm lists this verifier advertises for the format.
	// An omitted list places no additional constraint on that signature.
	EnforceVPFormatAlgorithms bool

	// VerifierInfo are attestations about this Verifier, such as its
	// registration (the registration package), that every request it
	// builds carries in verifier_info (OpenID4VP 1.0 §5.11). Optional:
	// a Wallet may use them, and ignores a format it doesn't support.
	VerifierInfo []VerifierInfo
}

// SDJWTVCFormatSupport builds Config.VPFormatsSupported's own
// "dc+sd-jwt" entry (§10, §11.1): sdJWTAlgs/kbJWTAlgs are the JOSE
// algorithm names (e.g. "ES256") this Verifier advertises for the
// Issuer-signed SD-JWT and the Key Binding JWT respectively (that
// format's own "sd-jwt_alg_values"/"kb-jwt_alg_values" members). Typed
// []string, not []oid4vci.JOSEAlg: it predates that alias, when a
// slice of internal/jose's type had no spelling outside this module.
func SDJWTVCFormatSupport(sdJWTAlgs, kbJWTAlgs []string) map[string]any {
	return map[string]any{
		"dc+sd-jwt": map[string]any{
			"sd-jwt_alg_values": sdJWTAlgs,
			"kb-jwt_alg_values": kbJWTAlgs,
		},
	}
}

// MdocFormatSupport builds Config.VPFormatsSupported's own "mso_mdoc"
// entry with no algorithm lists. Use MdocFormatSupportWithAlgorithms to advertise
// issuer and device signature algorithms (OpenID4VP 1.0 Appendix B.2.2).
func MdocFormatSupport() map[string]any {
	return map[string]any{"mso_mdoc": map[string]any{}}
}

// Dependencies are this Verifier's external collaborators.
type Dependencies struct {
	// Signer signs the Request Object; its public key must match
	// Config.ClientCertificate's own public key — the x509_hash
	// Client Identifier binds the two together, so New rejects a
	// mismatch rather than letting a Wallet later reject a
	// self-inconsistent request. REQUIRED.
	Signer crypto.Signer

	// Random supplies request nonces. Nil selects crypto/rand.Reader, which
	// production requires. The supported Go toolchain uses crypto/rand for
	// ephemeral key generation by default, independently of this reader.
	Random io.Reader

	// Clock supplies the current time: the instant New checks the
	// signing certificate at under AssuranceProduction, the time a
	// Transactions issues, expires and verifies requests at, and the
	// default for every per-call clock left nil
	// (VerifyResponseRequest.Clock, TransactionsConfig.Verify.Clock,
	// StatusPolicy.Checker.Options.Clock, MdocDCAPIBuild.Clock and
	// MdocDCAPIVerify.Clock). nil means the system clock. Under
	// AssuranceProduction a supplied Clock must read within one minute
	// of the host unless Config.AllowClockOffset is set for a
	// deliberately corrected source.
	Clock oid4vci.Clock
}

// Verifier is this Verifier's own role implementation — the
// OID4VCgo analog of issuer.Issuer/wallet.Wallet, built on this
// repo's own JOSE primitives rather than FAPIgo (see the package doc
// comment for why).
//
// A Verifier can serve concurrent requests. Keep its trust configuration
// immutable and supply signers, clocks and resolvers that allow concurrent calls.
type Verifier struct {
	cfg              Config
	deps             Dependencies
	clientID         string
	signerValidity   certchain.ValidityPeriod
	formatAlgorithms map[string]formatAlgorithms
}

// Assurance reports the effective assurance level chosen at construction.
func (x *Verifier) Assurance() AssuranceLevel { return x.cfg.Assurance }

// New validates cfg and deps, computes this Verifier's own
// "x509_hash:..." Client Identifier from cfg.ClientCertificate, and
// returns a ready-to-use Verifier.
func New(cfg Config, deps Dependencies) (*Verifier, error) {
	deps.Random = assurancecheck.Random(deps.Random)
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := deps.validate(cfg); err != nil {
		return nil, err
	}
	if deps.Clock != nil && clocks.IsNil(deps.Clock) {
		return nil, errors.New("verifier: dependencies: Clock holds a nil implementation")
	}
	if _, err := assurancecheck.Clock(deps.Clock, cfg.Assurance == AssuranceProduction, cfg.AllowClockOffset); err != nil {
		return nil, fmt.Errorf("verifier: dependencies: clock: %w", err)
	}
	clientID := ClientIDForCertificate(cfg.ClientCertificate)
	if err := checkCarriedRegistrations(cfg.VerifierInfo, clientID); err != nil {
		return nil, fmt.Errorf("verifier: config: %w", err)
	}
	var algorithms map[string]formatAlgorithms
	if cfg.EnforceVPFormatAlgorithms {
		var err error
		cfg.VPFormatsSupported, algorithms, err = advertisedAlgorithms(cfg.VPFormatsSupported)
		if err != nil {
			return nil, fmt.Errorf("verifier: config: vp_formats_supported: %w", err)
		}
	}
	cfg.ClientCertificateChain = slices.Clone(cfg.ClientCertificateChain)
	v := &Verifier{
		cfg: cfg, deps: deps, clientID: clientID, formatAlgorithms: algorithms,
		signerValidity: certchain.SigningValidity(cfg.ClientCertificate, cfg.ClientCertificateChain),
	}
	if cfg.Assurance == AssuranceProduction {
		if err := v.CheckSigningCertificate(v.now()); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// now is Dependencies.Clock's reading, the system clock's when none
// was supplied.
func (v *Verifier) now() time.Time { return clocks.Now(v.deps.Clock) }

// clock is Dependencies.Clock, nil for the system clock: the default
// for a per-call clock left nil.
func (v *Verifier) clock() oid4vci.Clock { return v.deps.Clock }

// statusPolicy is p with its Checker's clock defaulted to this
// Verifier's, so that a frozen Dependencies.Clock governs the status
// lists' times too; nil for nil.
func (v *Verifier) statusPolicy(p *StatusPolicy) *StatusPolicy {
	if p == nil || p.Checker.Options.Clock != nil || v.deps.Clock == nil {
		return p
	}
	defaulted := *p
	defaulted.Checker.Options.Clock = v.deps.Clock
	return &defaulted
}

// CheckSigningCertificate reports whether the request-signing leaf and
// presented intermediates are valid at the given instant. A readiness
// probe can pass a future time to allow for certificate renewal.
func (v *Verifier) CheckSigningCertificate(at time.Time) error {
	if err := v.signerValidity.Check(at); err != nil {
		return fmt.Errorf("verifier: request signing: %w", err)
	}
	return nil
}

// validate is New's check of cfg on its own.
func (cfg Config) validate() error {
	if cfg.Assurance != AssuranceDevelopment && cfg.Assurance != AssuranceProduction {
		return fmt.Errorf("verifier: config: assurance level is invalid")
	}
	if cfg.ClientCertificate == nil {
		return fmt.Errorf("verifier: config: client_certificate is required")
	}
	if len(cfg.ClientCertificateChain) > 0 {
		if err := certchain.CheckPresentedChain(cfg.ClientCertificate, cfg.ClientCertificateChain); err != nil {
			return fmt.Errorf("verifier: config: client_certificate_chain: %w", err)
		}
	}
	if cfg.Assurance == AssuranceProduction && certchain.IsSelfSigned(cfg.ClientCertificate) {
		return fmt.Errorf("verifier: config: client_certificate is self-signed, which AssuranceProduction refuses (HAIP 1.0 §5: it MUST NOT be)")
	}
	if cfg.ResponseURI.IsZero() {
		return fmt.Errorf("verifier: config: response_uri is required")
	}
	if cfg.Assurance == AssuranceProduction && cfg.ResponseURI.URL().Scheme == "http" {
		return fmt.Errorf("verifier: config: response_uri was parsed with fapi.AllowLoopbackHTTP, which is not permitted under AssuranceProduction")
	}
	if cfg.SigningAlg == "" {
		return fmt.Errorf("verifier: config: signing_alg is required")
	}
	if !jose.IsSupported(cfg.SigningAlg) {
		return fmt.Errorf("verifier: config: signing_alg %q is not supported", cfg.SigningAlg)
	}
	if err := validateEncValues(cfg.EncValuesSupported, cfg.Assurance); err != nil {
		return err
	}
	if len(cfg.VPFormatsSupported) == 0 {
		return fmt.Errorf("verifier: config: vp_formats_supported must be non-empty")
	}
	if err := validateVerifierInfo(cfg.VerifierInfo); err != nil {
		return fmt.Errorf("verifier: config: %w", err)
	}
	return nil
}

// validate is New's check of deps, against cfg.
func (deps Dependencies) validate(cfg Config) error {
	if deps.Signer == nil {
		return fmt.Errorf("verifier: dependencies: signer is required")
	}

	if cfg.Assurance == AssuranceProduction && deps.Random != rand.Reader {
		// Every request's nonce, response decryption key, transaction
		// ID and response_code come from it: a predictable reader makes
		// them guessable.
		return fmt.Errorf("verifier: dependencies: random must be crypto/rand.Reader under AssuranceProduction")
	}
	// A two-value assertion, not a direct one: deps.Signer.Public() is
	// every stdlib key type's own crypto.PublicKey, all of which
	// implement Equal, but a custom Signer (an HSM/KMS-backed one, a
	// common choice for exactly the security-conscious integrators
	// this package targets) may not — a direct assertion would panic
	// instead of returning this func's own documented config-mismatch
	// error. Found in a repo-wide security review.
	comparableKey, ok := deps.Signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return fmt.Errorf("verifier: dependencies: signer's own public key type %T does not implement Equal(crypto.PublicKey) bool", deps.Signer.Public())
	}
	if !comparableKey.Equal(cfg.ClientCertificate.PublicKey) {
		return fmt.Errorf("verifier: config: client_certificate's public key does not match dependencies.signer")
	}
	return nil
}

// ClientIDForCertificate is the "x509_hash:..." Client Identifier
// (OpenID4VP 1.0 §5.9.3) of a Verifier whose Config.ClientCertificate is
// cert: what a registrar registers it under (registration.Registration's
// ClientID) before the Verifier is made.
func ClientIDForCertificate(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	return "x509_hash:" + base64.RawURLEncoding.EncodeToString(hash[:])
}

// ClientID is this Verifier's own "x509_hash:..." Client Identifier
// (§5.9.3), computed once in New from Config.ClientCertificate.
func (v *Verifier) ClientID() string { return v.clientID }

// validateEncValues checks the enc values a Verifier advertises: each
// one this package can decrypt, and, under AssuranceProduction, both of
// HAIP 1.0 §5's ("Verifiers MUST list both A128GCM and A256GCM in
// encrypted_response_enc_values_supported").
func validateEncValues(values []oid4vci.JWEEnc, assurance AssuranceLevel) error {
	if len(values) == 0 {
		return fmt.Errorf("verifier: config: enc_values_supported must be non-empty")
	}
	for _, v := range values {
		switch v {
		case jwe.A128GCM, jwe.A192GCM, jwe.A256GCM:
		default:
			return fmt.Errorf("verifier: config: enc_values_supported: %q can't be decrypted (A128GCM, A192GCM and A256GCM can)", v)
		}
	}
	if assurance == AssuranceProduction && (!slices.Contains(values, oid4vci.A128GCM) || !slices.Contains(values, oid4vci.A256GCM)) {
		return fmt.Errorf("verifier: config: enc_values_supported must list both A128GCM and A256GCM under AssuranceProduction (HAIP 1.0 §5)")
	}
	return nil
}
