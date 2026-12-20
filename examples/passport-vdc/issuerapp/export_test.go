package issuerapp

// WithExtraResources has the Authorization Server accept resources
// besides the Credential Issuer, as one serving other Credential
// Issuers too does.
func WithExtraResources(resources ...string) func(*Config) {
	return func(cfg *Config) { cfg.extraResources = resources }
}

// DropKeptAttestationStatusLists drops the Wallet Provider's Token
// Status Lists the issuer kept, so its next attestation status check
// fetches them afresh rather than within their ttl.
func (a *App) DropKeptAttestationStatusLists() { a.attestationStatus.Purge() }
