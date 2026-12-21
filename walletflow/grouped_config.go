package walletflow

import (
	"crypto/x509"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// GroupedConfig configures a Go wallet by operation and certificate role.
// Each setting has the defaults and requirements documented on [Config].
// Call [GroupedConfig.New] to validate the settings and take a trust snapshot.
type GroupedConfig struct {
	ClientID       string
	RedirectURI    string
	Issuance       IssuanceConfig
	Credentials    CredentialConfig
	IssuerMetadata IssuerMetadataConfig
	Status         StatusConfig
	Presentation   PresentationConfig
	Runtime        RuntimeConfig
	RoleSeparation RoleSeparation
}

// AgeLimit selects the maximum age of a signed status list or issuer
// metadata: oid4vci.AgeLimit, the one type every role's age decision
// takes. Its zero value leaves the decision unset. Production requires
// an explicit choice for each role in use.
type AgeLimit = oid4vci.AgeLimit

// MaxAge bounds the time since the issuer signed the object
// (oid4vci.MaxAge). New validates the duration under the selected
// role's policy.
func MaxAge(d time.Duration) AgeLimit { return oid4vci.MaxAge(d) }

// AnyAge explicitly accepts any signing age within the object's
// validity (oid4vci.AnyAge).
func AnyAge() AgeLimit { return oid4vci.AnyAge() }

// IssuerAcceptance selects which credential issuers the wallet contacts.
// Its zero value allows signed and named issuer metadata to establish trust.
// [Config.CredentialIssuers] describes how the metadata policy and list interact.
type IssuerAcceptance struct {
	identifiers []string
	allowAny    bool
}

// ListedIssuers restricts issuance to the exact credential issuer identifiers.
// When signed and named metadata is required, both checks apply.
func ListedIssuers(identifiers ...string) IssuerAcceptance {
	return IssuerAcceptance{identifiers: identifiers}
}

// AnyIssuer explicitly accepts offers from any issuer. See
// [Config.AllowAnyCredentialIssuer] for the transaction-code implications.
func AnyIssuer() IssuerAcceptance { return IssuerAcceptance{allowAny: true} }

// IssuanceConfig controls offers, proof keys, credential copies and deferral.
// The default proof key reference is its attested index.
type IssuanceConfig struct {
	Issuers                     IssuerAcceptance
	Profile                     IssuanceProfile
	AllowBearerAccessTokens     bool
	Locales                     []string
	RequestRefresh              bool
	ProofKeyByJWK               bool
	BatchSize                   int
	MaxPendingDeferredPerIssuer int
	MaxPendingDeferred          int
}

// IssuerTrust selects signing certificates for one credential format.
// ByType is keyed by vct for SD-JWT VC or by docType for mdoc.
type IssuerTrust struct {
	Roots      *x509.CertPool
	ByType     map[string]*x509.CertPool
	LeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
}

// CredentialConfig checks received credentials. SDJWT also supplies the
// fallback roots for mdoc as documented on [Config.MdocIssuerRoots].
// Revocation applies to both formats.
type CredentialConfig struct {
	SDJWT             IssuerTrust
	Mdoc              IssuerTrust
	Revocation        certrevocation.Checker
	RequireIssuerName bool
	AllowForeignIss   bool
}

// CertificateTrust configures the trust anchors, leaf policy and revocation
// checker for one role. Each role retains its own default leaf policy.
type CertificateTrust struct {
	Roots      *x509.CertPool
	LeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	Revocation certrevocation.Checker
}

// IssuerMetadataConfig controls the verification of signed issuer metadata.
type IssuerMetadataConfig struct {
	Trust             CertificateTrust
	RequireSigned     bool
	RequireIssuerName bool
	Age               AgeLimit
}

// StatusConfig controls signed status and identifier list verification.
// Issuers maps credential issuer identifiers to authorized status issuers.
type StatusConfig struct {
	Revocation             certrevocation.Checker
	Issuers                map[string][]string
	Audience               string
	MaxBytes               int
	IdentifierListMaxBytes int
	Age                    AgeLimit
}

// PresentationConfig selects trusted verifiers, registrars and mdoc readers,
// and the wallet's responses to OpenID4VP, DC API and proximity requests.
type PresentationConfig struct {
	VerifierTrust              wallet.VerifierTrust
	VerifierEndpointPolicy     wallet.VerifierEndpointPolicy
	AcceptX509SANDNS           bool
	VerifierRedirectSchemes    []string
	Registrars                 CertificateTrust
	MdocReaders                CertificateTrust
	RequireTrustedMdocReader   bool
	RequireSignedDCAPIRequests bool
	ProximityDeviceAuth        ProximityDeviceAuth
	CopyPolicy                 CopyPolicy
}

// RuntimeConfig selects assurance, store and transport settings.
// The zero value uses production assurance.
type RuntimeConfig struct {
	Development         bool
	AllowClockOffset    bool
	UnsealedStores      bool
	TLSPins             TLSPins
	AllowedPrivateHosts []string
}

// New constructs a wallet using the same validation and trust snapshot as [New].
func (c GroupedConfig) New(deps Dependencies) (*Wallet, error) {
	return New(c.config(), deps)
}

func (c GroupedConfig) config() Config {
	return Config{
		ClientID:       c.ClientID,
		RedirectURI:    c.RedirectURI,
		RoleSeparation: c.RoleSeparation,

		CredentialIssuers:           c.Issuance.Issuers.identifiers,
		AllowAnyCredentialIssuer:    c.Issuance.Issuers.allowAny,
		IssuanceProfile:             c.Issuance.Profile,
		AllowBearerAccessTokens:     c.Issuance.AllowBearerAccessTokens,
		Locales:                     c.Issuance.Locales,
		RequestRefresh:              c.Issuance.RequestRefresh,
		ProofKeyByJWK:               c.Issuance.ProofKeyByJWK,
		BatchSize:                   c.Issuance.BatchSize,
		MaxPendingDeferredPerIssuer: c.Issuance.MaxPendingDeferredPerIssuer,
		MaxPendingDeferred:          c.Issuance.MaxPendingDeferred,

		IssuerRoots:              c.Credentials.SDJWT.Roots,
		IssuerRootsByVCT:         c.Credentials.SDJWT.ByType,
		IssuerLeafPolicy:         c.Credentials.SDJWT.LeafPolicy,
		MdocIssuerRoots:          c.Credentials.Mdoc.Roots,
		MdocIssuerRootsByDocType: c.Credentials.Mdoc.ByType,
		MdocIssuerLeafPolicy:     c.Credentials.Mdoc.LeafPolicy,
		IssuerRevocation:         c.Credentials.Revocation,
		RequireIssuerName:        c.Credentials.RequireIssuerName,
		AllowForeignIss:          c.Credentials.AllowForeignIss,

		IssuerMetadataRoots:         c.IssuerMetadata.Trust.Roots,
		IssuerMetadataLeafPolicy:    c.IssuerMetadata.Trust.LeafPolicy,
		IssuerMetadataRevocation:    c.IssuerMetadata.Trust.Revocation,
		RequireSignedIssuerMetadata: c.IssuerMetadata.RequireSigned,
		RequireIssuerMetadataName:   c.IssuerMetadata.RequireIssuerName,
		MaxIssuerMetadataAge:        c.IssuerMetadata.Age.Duration(),
		IssuerMetadataAnyAge:        c.IssuerMetadata.Age.IsAny(),

		StatusRevocation:       c.Status.Revocation,
		StatusIssuers:          c.Status.Issuers,
		StatusAudience:         c.Status.Audience,
		StatusMaxBytes:         c.Status.MaxBytes,
		IdentifierListMaxBytes: c.Status.IdentifierListMaxBytes,
		StatusMaxAge:           c.Status.Age.Duration(),
		StatusAnyAge:           c.Status.Age.IsAny(),

		VerifierTrust:              c.Presentation.VerifierTrust,
		VerifierEndpointPolicy:     c.Presentation.VerifierEndpointPolicy,
		AcceptX509SANDNS:           c.Presentation.AcceptX509SANDNS,
		VerifierRedirectSchemes:    c.Presentation.VerifierRedirectSchemes,
		RegistrarRoots:             c.Presentation.Registrars.Roots,
		RegistrarLeafPolicy:        c.Presentation.Registrars.LeafPolicy,
		RegistrarRevocation:        c.Presentation.Registrars.Revocation,
		MdocReaderRoots:            c.Presentation.MdocReaders.Roots,
		MdocReaderLeafPolicy:       c.Presentation.MdocReaders.LeafPolicy,
		MdocReaderRevocation:       c.Presentation.MdocReaders.Revocation,
		RequireTrustedMdocReader:   c.Presentation.RequireTrustedMdocReader,
		RequireSignedDCAPIRequests: c.Presentation.RequireSignedDCAPIRequests,
		ProximityDeviceAuth:        c.Presentation.ProximityDeviceAuth,
		CopyPolicy:                 c.Presentation.CopyPolicy,

		Development:         c.Runtime.Development,
		AllowClockOffset:    c.Runtime.AllowClockOffset,
		UnsealedStores:      c.Runtime.UnsealedStores,
		TLSPins:             c.Runtime.TLSPins,
		AllowedPrivateHosts: c.Runtime.AllowedPrivateHosts,
	}
}
