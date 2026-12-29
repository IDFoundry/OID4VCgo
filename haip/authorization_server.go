package haip

import (
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"

	"go.idfoundry.dev/oid4vcgo"
)

// RecommendedClientAttestationAlgorithm is the algorithm a Wallet
// Attestation and its PoP are accepted under: ES256, HAIP 1.0 §7's
// minimum — the fapigo counterpart of RecommendedJOSEAlgorithm.
const RecommendedClientAttestationAlgorithm = fapi.ES256

// RecommendedAuthorizationServerConfig returns the parts of a
// fapigo/server.Config that an Authorization Server for a HAIP 1.0
// Credential Issuer needs, starting from fapigo's own
// RecommendedAlgorithms and RecommendedLimits:
//
//   - Profile ProfileFAPISecurity and OAuthOnly: HAIP 1.0 §4 builds on
//     the FAPI 2.0 Security Profile, and the Credential Issuer's
//     Authorization Server is plain OAuth 2.0, not OpenID Connect.
//   - AttestationBasedClientAuthentication, with the ClientAttestation
//     and ClientAttestationPoP algorithm sets set to
//     RecommendedClientAttestationAlgorithm: HAIP 1.0 §4.4.1 requires
//     Wallet Attestation as the Wallet's client authentication.
//     RequireClientAttestationIssuers requires the registered Wallet Provider's
//     issuer in the attestation and the client ID in its PoP (draft-07 §§5.1–5.2).
//   - IgnoreUnregisteredPARScopes limits an issuance request to the client's
//     registered scopes (OID4VCI 1.0 §5.1.2). A request whose scope has
//     no permitted value fails, unless authorization_details says what it
//     asks for: then the scope is ignored, and the token response has none.
//   - Extensions registering oid4vci.IssuerStateParameter(): without it,
//     the issuer_state an issuer-initiated flow's Credential Offer
//     carries (OID4VCI 1.0 §4.1.1) is dropped at PAR.
//   - Limits.MaxClientAttestationPoPAge set to MaxDPoPProofAge (60
//     seconds): a PoP, like a DPoP proof, is created fresh for each
//     request. Under server.AssuranceProduction, server.New refuses one
//     above 5 minutes, since without a challenge a PoP's iat is its
//     only freshness.
//
// For a production Credential Issuer, also set the Authorization Server to
// server.AssuranceProduction and select its server.Deployment topology. Build
// the credential endpoints' access-token verifier at resource.AssuranceProduction:
// serverresource.NewVerifier derives its level from the server's
// Config.Assurance, so a production server gives a production verifier.
//
// The caller sets the rest: Issuer, Endpoints and Assurance, under
// server.AssuranceProduction Deployment (single instance or
// horizontally scaled, which server.New then requires), and
// Limits.MaxClientAttestationLifetime — how long a Wallet Attestation
// stays usable is the Wallet Provider's and the ecosystem's decision,
// which HAIP doesn't number, so it's left zero and server.New refuses
// the Config until it's set. For SQL-backed pushed requests, set
// server.Dependencies.PushedRequestLookup to the AS store's PushedRequestLookup().
// Server dependencies are the caller's too;
// for Wallet Attestations trusted by certificate chain, use
// server.X5CAttesterChain with server.AttesterIssuerBoundToAnchor and
// each Wallet Provider's anchor in Anchors, bound to the providers it
// may vouch for, so one Wallet Provider can't attest for another's
// wallets even under a shared trust list. Under production assurance,
// server.New takes only an anchor source declaring itself hardened for
// live fetches, as server.StaticAttesterAnchors does.
// X5CAttesterChain.LeafPolicy, left nil, is
// server.DefaultAttesterLeafPolicy{}: it refuses an attestation signed
// by a certificate (or reached through a CA) issued for another role —
// TLS, OCSP or code signing, or the ISO/IEC 18013-5 mdoc reader or
// document signer — so give each Wallet Provider a dedicated
// attestation signing certificate; wrap the default in a
// server.AttesterLeafPolicyFunc to require a Wallet Provider purpose
// too. A Wallet Attestation's x5c is its signing certificate and
// intermediates only: X5CAttesterChain refuses one carrying the trust
// anchor (HAIP 1.0).
// X5CAttesterChain.Revocation is required at every assurance level:
// server.ClientCertificateCRLs for the Wallet Provider CAs' CRLs, or
// server.NoClientCertificateRevocationCheck{} to explicitly decline.
// Under production assurance, server.New also requires
// Dependencies.ClientAttestationStatus, which checks a Wallet
// Attestation's status claim (OID4VCI 1.0 Appendix E):
// WalletAttestationStatusList for Wallet Providers that publish a Token
// Status List, binding each list's signer to the attestation's
// (server.New runs its CheckConfiguration at Config.Assurance). Set
// RequireStatus when every trusted provider publishes status for its
// attestations. Use the same policy on issuer.StatusListAttestationStatus.
// Use server.NoClientAttestationStatusCheck{} to decline status checking.
// To take openid_credential authorization_details, register
// issuer.AuthorizationDetailRARDefinition, built from the Credential
// Issuer's issuer.Config, in Config.RAR: it refuses a Wallet's own
// credential_identifiers, at the pushed authorization request and at
// the token endpoint alike, and a token request leaving a granted
// object out while the token keeps its configuration's scope, which
// would then grant the configuration whole. Have the consent step grant
// no configuration's scope beside an object for it
// (issuer.Issuer.UndetailedScopes), so a Wallet may still leave one
// out. Size the registry for the configurations one grant names, for
// example extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 8<<10, MaxDepth: 6},
// issuer.AuthorizationDetailRARDefinition(issuerConfig, 2, 4<<10)) for
// two objects of up to 4 KiB each. Give it a nesting depth of 6: an object's claims
// are 5 deep and a claims description's display 6, and a shallower
// registry refuses them, at the token endpoint too, after the
// Credential Issuer's RedeemPreAuthorizedCode has spent a
// pre-authorized code. The
// definition caps one object at oid4vci.MaxAuthorizationDetailClaims
// claims, and compares objects in time linear in their size.
func RecommendedAuthorizationServerConfig() (server.Config, error) {
	extensions, err := extension.NewRegistry(oid4vci.IssuerStateParameter())
	if err != nil {
		return server.Config{}, fmt.Errorf("haip: authorization server extensions: %w", err)
	}
	algorithms := server.RecommendedAlgorithms()
	algorithms.ClientAttestation = server.AlgorithmSet{RecommendedClientAttestationAlgorithm}
	algorithms.ClientAttestationPoP = server.AlgorithmSet{RecommendedClientAttestationAlgorithm}
	limits := server.RecommendedLimits()
	limits.MaxClientAttestationPoPAge = limits.MaxDPoPProofAge
	return server.Config{
		Profile:                              server.ProfileFAPISecurity,
		OAuthOnly:                            true,
		AttestationBasedClientAuthentication: true,
		RequireClientAttestationIssuers:      true,
		IgnoreUnregisteredPARScopes:          true,
		Algorithms:                           algorithms,
		Limits:                               limits,
		Extensions:                           extensions,
	}, nil
}

// RecommendedWalletClient returns the registration of a Wallet that
// authenticates with a Wallet Attestation (HAIP 1.0 §4.4.1) issued by
// attesterIssuer — its Wallet Provider, the attestation's "iss" —
// under RecommendedClientAttestationAlgorithm. Add RedirectURIs and
// AllowedScopes, then pass it to storage.NewRegisteredClient.
func RecommendedWalletClient(id fapi.ClientID, attesterIssuer string) storage.RegisteredClientConfig {
	return storage.RegisteredClientConfig{
		ID:                         id,
		ClientAuthMethod:           storage.ClientAuthMethodAttestation,
		ExpectedAttesterIssuer:     attesterIssuer,
		ClientAttestationAlgorithm: RecommendedClientAttestationAlgorithm,
	}
}
