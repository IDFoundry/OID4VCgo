package haip

import oid4vci "go.idfoundry.dev/oid4vcgo"

// WalletRecommendations is what RecommendedWalletConfig returns: the
// pieces of a wallet.Config HAIP 1.0 actually grounds a specific
// recommendation for. It is not a complete wallet.Config — wallet.Config's
// own Fetch field (SSRF/redirect/timeout policy for the Nonce Endpoint
// and a by-reference Credential Offer fetch) is deployment-specific,
// not something HAIP numbers, so it's deliberately left out rather
// than padded with an unlabeled guess — the same restraint
// IssuerRecommendations already applies to issuer.Config's own
// ungrounded fields.
type WalletRecommendations struct {
	// ProofSigningAlg sets wallet.Config.ProofSigningAlg. HAIP 1.0 §7
	// requires Issuers to support ES256 for the JWT proof type defined in
	// OpenID4VCI 1.0 Appendix F.1. The wallet uses this setting for both
	// credential key proofs and pre-authorized code flow DPoP proofs.
	// HAIP §4 requires DPoP in that flow.
	ProofSigningAlg oid4vci.JOSEAlg
}

// RecommendedWalletConfig returns HAIP 1.0's own recommendation for the
// one part of a wallet.Config it actually grounds a specific value
// for. As with RecommendedIssuerConfig, this is a starting point to
// call and override, not something wallet.New applies on its own.
func RecommendedWalletConfig() WalletRecommendations {
	return WalletRecommendations{ProofSigningAlg: RecommendedJOSEAlgorithm}
}
