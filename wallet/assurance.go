package wallet

// AssuranceLevel gates how strict New's own validation is — the same
// mechanism issuer.AssuranceLevel and FAPIgo's own
// server.AssuranceLevel/client.AssuranceLevel use, mirrored here so a
// deployment has the same lever on the wallet side it already has on
// the issuer side.
type AssuranceLevel uint8

const (
	_ AssuranceLevel = iota

	// AssuranceDevelopment permits a configuration meant for local
	// development only — most importantly Config.Fetch.AllowLoopbackHTTP.
	AssuranceDevelopment

	// AssuranceProduction rejects a Config.Fetch with AllowLoopbackHTTP
	// set: fapihttp documents that option as existing for local
	// development only, and it lets this Wallet's own unauthenticated
	// fetches (a by-reference Credential Offer, the Nonce Endpoint, a
	// request_uri Request Object) go over plain http:// — the same
	// reasoning FAPIgo's own server.AssuranceProduction applies to an
	// endpoint URL parsed with fapi.AllowLoopbackHTTP. It rejects
	// AllowLoopbackHosts too, the https-only form of the same
	// development switch, which lets a fetch reach this machine's own
	// services, and AllowedLoopbackHosts, which fapihttp counts among
	// the same development-only loopback exceptions
	// (fapihttp.FetcherConfig.AllowsLoopback).
	//
	// It also rejects Config.VerifierTrust set to NoVerifierTrust{},
	// which skips OID4VP §5.9.3's Verifier trust chain validation, and
	// a Dependencies.Random other than crypto/rand.Reader (nil means
	// it). An X5CVerifierRoots VerifierTrust must set Revocation, and
	// Config.IssuerMetadataRoots needs IssuerMetadataRevocation, each
	// certrevocation.NoCheck{} to decline checking certificate
	// revocation.
	//
	// Config.Fetch.AllowedPrivateHosts is deliberately not rejected: it
	// is an explicit, named allow-list for a fixed deployment topology
	// (e.g. a Wallet backend reaching an internal Credential Issuer),
	// not a development switch, and every other SSRF check still
	// applies to an allowed host.
	AssuranceProduction
)
