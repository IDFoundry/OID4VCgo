package issuer

import (
	"crypto/rand"
	"fmt"
	"maps"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/sealing"
)

// AssuranceLevel gates how strict New's validation of Config and
// Dependencies is — the same mechanism FAPIgo's own server.New/client.New
// use (fapigo/server.AssuranceLevel), mirrored here since this package
// has its own store dependencies FAPIgo's own assurance gate never sees.
type AssuranceLevel uint8

const (
	_ AssuranceLevel = iota

	// AssuranceDevelopment permits a configuration meant for local
	// development only — most importantly, it does not require any
	// configured store to declare StoreAssurance capabilities.
	AssuranceDevelopment

	// AssuranceProduction rejects a configuration whose configured
	// stores or key sources don't declare themselves adequate: every
	// store Dependencies actually needs (Nonces, CredentialOffers,
	// DeferredTransactions, Notifications, PreAuthorizedCodes — each
	// checked only when its own feature is enabled, matching New's own
	// existing conditional-required pattern) must implement
	// StoreAssurance and assert at least Durable, plus AtomicConsume for
	// whichever of those expose a Consume-style operation (Nonces,
	// PreAuthorizedCodes), or an Update and Invalidate that must each
	// happen at most once (DeferredTransactions) —
	// CredentialOffers/Notifications are plain store/get operations,
	// with nothing to assert atomicity for). Those holding holders' data
	// (CredentialOffers, DeferredTransactions, Notifications,
	// PreAuthorizedCodes) must also implement sealing.Store and declare
	// they seal their records, as sqlstore's do with a Sealer, unless
	// Config.UnsealedStores accepts them unsealed. The Token Request's DPoP
	// proof is the Authorization Server's to verify, under its own
	// production bounds, replay record and nonces.
	// Without a Nonce Endpoint, Limits.MaxProofAge must be at most
	// MaxProductionProofAge; with one, Limits.NonceLifetime at most an
	// hour. Limits.AccessTokenLifetime must be at most
	// MaxProductionAccessTokenLifetime when Dependencies.AccessTokens is
	// set, Limits.CredentialOfferLifetime at most
	// MaxProductionCredentialOfferLifetime and
	// Limits.DeferredTransactionLifetime at most
	// MaxProductionDeferredTransactionLifetime. A store that doesn't implement
	// StoreAssurance at all is rejected rather than assumed adequate —
	// declaring capabilities is not optional under this level. This
	// does not verify any declaration; a store should still be tested
	// against its own documented contract before being trusted with an
	// honest one.
	//
	// The same "declaring capabilities is not optional" stance applies
	// to AttestationVerifier and ProofBindingKeys, whichever is
	// actually configured: each must implement KeySourceAssurance and
	// declare LiveFetchHardened — the same check FAPIgo's own
	// server.AssuranceProduction/client.AssuranceProduction run against
	// a configured ClientKeySource/IssuerKeySource, extended here to
	// this package's own analogous resolvers (a real production Signer
	// carries no equivalent "did I fetch this key over the network"
	// question, so SDJWTSigner.Signer/MdocSigner.Signer aren't gated
	// this way — there's nothing this package could meaningfully ask a
	// bare crypto.Signer to self-declare). An X5CAttestationVerifier or
	// X5CProofBindingKeyResolver must also set Revocation, to
	// certrevocation.NoCheck{} to decline checking certificate
	// revocation, and an X5CAttestationVerifier an IssuerBinding other
	// than AttestationIssuerUnbound, or SingleWalletProvider to declare
	// that its roots certify one Wallet Provider alone.
	//
	// Also requires Dependencies.Audit, an audittrail.Recorder, to be
	// configured — the same requirement FAPIgo's own
	// server.AssuranceProduction places on server.Dependencies.Audit,
	// and the one verifier.NewTransactions and walletprovider.New
	// place on theirs — and Dependencies.Clock to be nil, the
	// system clock, or a Clock declaring ClockAssurance. Each
	// Dependencies.NonceKeys key must not be plainly degenerate: fewer
	// than four distinct byte values, or a pattern repeated over it (see
	// MinNonceKeyBytes).
	AssuranceProduction
)

// StoreAssurance lets a store declare its own operational guarantees
// so New can refuse an inadequate one under AssuranceProduction — this
// package has no way to inspect a store's actual implementation, only
// what it claims about itself.
type StoreAssurance interface {
	Capabilities() StoreCapabilities
}

// StoreCapabilities describes what a store implementer asserts about
// its operational guarantees.
type StoreCapabilities struct {
	// Durable means state survives a process restart — an in-memory
	// map (e.g. everything in this repo's own storage package) is not
	// durable.
	Durable bool

	// AtomicConsume means a consume-once-style operation (a
	// NonceStore/PreAuthorizedCodeStore's own Consume, a NonceSpender's
	// Spend) is a single atomic check-and-retire: two concurrent calls
	// for the same key can never both succeed.
	AtomicConsume bool
}

// checkStoreAssurance requires store to implement StoreAssurance and
// to assert Durable (always) and AtomicConsume (when
// requireAtomicConsume is true). Each refusal names sqlstore, whose
// stores declare both.
func checkStoreAssurance(name string, store any, requireAtomicConsume bool) error {
	const sqlstore = ": go.idfoundry.dev/oid4vcgo/sqlstore provides such stores"
	asserter, ok := store.(StoreAssurance)
	if !ok {
		return fmt.Errorf("dependencies.%s must implement issuer.StoreAssurance under AssuranceProduction%s", name, sqlstore)
	}
	caps := asserter.Capabilities()
	if !caps.Durable {
		return fmt.Errorf("dependencies.%s must declare Durable capability under AssuranceProduction%s", name, sqlstore)
	}
	if requireAtomicConsume && !caps.AtomicConsume {
		return fmt.Errorf("dependencies.%s must declare AtomicConsume capability under AssuranceProduction%s", name, sqlstore)
	}
	return nil
}

// KeySourceCapabilities is what an AttestationVerifier or
// ProofBindingKeyResolver implementation self-declares about its own
// safety properties — the same shape and rationale as FAPIgo's own
// keys.KeySourceCapabilities, mirrored here for this package's own two
// analogous resolvers.
type KeySourceCapabilities struct {
	// LiveFetchHardened is true iff every live network fetch this
	// resolver performs (DID resolution, an OCSP/CRL check, a private
	// key-registry lookup, ...) goes through fapihttp's own
	// SSRF/size-limit/redirect protections, or the implementation
	// performs no live fetch at all — X5CAttestationVerifier and
	// X5CProofBindingKeyResolver both declare this unconditionally
	// true, since validating an already-presented x5c chain against an
	// in-memory CertPool never touches the network.
	LiveFetchHardened bool
}

// KeySourceAssurance is the optional interface an AttestationVerifier
// or ProofBindingKeyResolver implementation can declare its own
// KeySourceCapabilities through. There is no default: an
// implementation that doesn't implement this interface at all is
// rejected under AssuranceProduction, the same "declaring capabilities
// is not optional" stance StoreAssurance takes.
type KeySourceAssurance interface {
	Capabilities() KeySourceCapabilities
}

// checkKeySourceAssurance requires source to implement
// KeySourceAssurance and declare LiveFetchHardened.
func checkKeySourceAssurance(name string, source any) error {
	asserter, ok := source.(KeySourceAssurance)
	if !ok {
		return fmt.Errorf("dependencies.%s must implement issuer.KeySourceAssurance under AssuranceProduction", name)
	}
	if !asserter.Capabilities().LiveFetchHardened {
		return fmt.Errorf("dependencies.%s must declare LiveFetchHardened capability under AssuranceProduction", name)
	}
	return nil
}

// checkProductionAttestationProofType refuses the attestation proof
// type unless Config.AllowAttestationProofType takes it, and then
// without a Nonce Endpoint: without a c_nonce, such a proof has no
// freshness. Even with one it isn't bound to this issuer, since anyone
// can fetch a c_nonce (see AllowAttestationProofType).
func checkProductionAttestationProofType(cfg Config) error {
	for _, id := range slices.Sorted(maps.Keys(cfg.CredentialConfigurationsSupported)) {
		if _, ok := cfg.CredentialConfigurationsSupported[id].ProofTypesSupported[oid4vci.ProofTypeAttestation]; !ok {
			continue
		}
		switch {
		case !cfg.AllowAttestationProofType:
			return fmt.Errorf("credential_configurations_supported[%q]: the %q proof type names no audience, so another issuer can relay a Wallet's key attestation here; under AssuranceProduction take jwt proofs with a key_attestation header instead (haip.RecommendedJWTKeyAttestationProofType), or set config.allow_attestation_proof_type", id, oid4vci.ProofTypeAttestation)
		case cfg.Endpoints.Nonce.IsZero():
			return fmt.Errorf("credential_configurations_supported[%q]: the %q proof type requires endpoints.nonce under AssuranceProduction (without a c_nonce an attestation-type proof has no freshness)", id, oid4vci.ProofTypeAttestation)
		}
	}
	return nil
}

// checkProductionAssurance runs checkStoreAssurance/checkKeySourceAssurance
// against every store or key source New's own existing
// conditional-required checks have already confirmed is actually
// configured — called only once cfg.Assurance is known to be
// AssuranceProduction. It returns every problem it finds, for New to
// report together. Split out of New purely to keep its own cognitive
// complexity manageable.
func checkProductionAssurance(cfg Config, deps Dependencies) []error {
	var errs []error
	// Nonces, transaction IDs, notification IDs, Credential Offer
	// references and access tokens all come from it: a predictable
	// source makes them guessable.
	if deps.Random != rand.Reader {
		errs = append(errs, fmt.Errorf("dependencies.random must be crypto/rand.Reader under AssuranceProduction"))
	}
	if !readsSystemTime(deps.Clock) {
		errs = append(errs, fmt.Errorf("dependencies.clock must be nil, the system clock, or declare issuer.ClockAssurance under AssuranceProduction"))
	}
	if deps.PreAuthorizedCodes != nil && cfg.PreAuthorizedCodeClientAuthentication == nil {
		errs = append(errs, fmt.Errorf("config.pre_authorized_code_client_authentication is required under AssuranceProduction when dependencies.pre_authorized_codes is set (set issuer.VerifiedPreAuthorizedCode{} to have the Authorization Server authenticate the client, as HAIP 1.0 §4.4.1 requires, or issuer.AnonymousPreAuthorizedCode{} to redeem without client authentication, which doesn't follow HAIP for this grant)"))
	}
	if deps.PreAuthorizedCodes != nil && cfg.Limits.MaxTxCodeAttempts > MaxProductionTxCodeAttempts {
		errs = append(errs, fmt.Errorf("config: limits.max_tx_code_attempts is %d; under AssuranceProduction it must be at most %d", cfg.Limits.MaxTxCodeAttempts, MaxProductionTxCodeAttempts))
	}
	if deps.Audit == nil {
		errs = append(errs, fmt.Errorf("dependencies.audit is required under AssuranceProduction: an audittrail.Recorder writing to a restricted security log"))
	}
	if !cfg.Endpoints.Notification.IsZero() && cfg.Limits.NotificationLifetime <= 0 {
		// A record naming the client and subject would otherwise be
		// kept, and Sweep keep it, for ever.
		errs = append(errs, fmt.Errorf("config: limits.notification_lifetime must be positive under AssuranceProduction when endpoints.notification is set"))
	}
	errs = append(errs,
		checkProductionHTTPS(cfg),
		checkProductionAttestationProofType(cfg),
		checkProductionProofFreshness(cfg),
		checkProductionNonceKeys(deps.NonceKeys),
	)
	errs = append(errs, checkProductionLifetimes(cfg, deps)...)
	errs = append(errs, checkProductionKeySources(cfg, deps)...)
	return append(errs, checkProductionStores(cfg, deps)...)
}

// checkProductionStores runs checkStoreAssurance on each store a
// configured feature uses, and checkStoreSealing on those of them that
// hold holders' data.
func checkProductionStores(cfg Config, deps Dependencies) []error {
	// Each store a configured feature uses, whether consuming from it
	// must be atomic, and whether it holds holders' data, which it must
	// seal. A c_nonce record holds nothing of the holder's.
	stores := []struct {
		used          bool
		name          string
		store         any
		atomicConsume bool
		holderData    bool
	}{
		{!cfg.Endpoints.Nonce.IsZero(), "nonces", deps.Nonces, true, false},
		{!cfg.CredentialOfferEndpoint.IsZero(), "credential_offers", deps.CredentialOffers, false, true},
		{!cfg.Endpoints.DeferredCredential.IsZero(), "deferred_transactions", deps.DeferredTransactions, true, true},
		{!cfg.Endpoints.Notification.IsZero(), "notifications", deps.Notifications, false, true},
		{deps.PreAuthorizedCodes != nil, "pre_authorized_codes", deps.PreAuthorizedCodes, true, true},
	}
	var errs []error
	for _, st := range stores {
		if !st.used {
			continue
		}
		errs = append(errs, checkStoreAssurance(st.name, st.store, st.atomicConsume))
		if st.holderData && !cfg.UnsealedStores {
			errs = append(errs, checkStoreSealing(st.name, st.store))
		}
	}
	return errs
}

// checkStoreSealing requires store to implement sealing.Store and
// declare it seals its records, as verifier.NewTransactions requires of
// its TransactionStore.
func checkStoreSealing(name string, store any) error {
	if s, ok := store.(sealing.Store); ok && s.SealsRecords() {
		return nil
	}
	return fmt.Errorf("dependencies.%s holds holders' data: under AssuranceProduction it must seal its records (implement sealing.Store and declare SealsRecords: sqlstore's stores do when its DB has Options.Sealer, such as sealing.AESGCMSealer), or set config.unsealed_stores where the stores are as protected as the issuer's keys", name)
}

// checkProductionKeySources runs checkKeySourceAssurance on the
// configured AttestationVerifier and ProofBindingKeys, and requires a
// key attestation status decision with the former.
func checkProductionKeySources(cfg Config, deps Dependencies) []error {
	var errs []error
	if deps.AttestationVerifier != nil {
		errs = append(errs, checkKeySourceAssurance("attestation_verifier", deps.AttestationVerifier))
		if deps.AttestationStatus == nil && !cfg.NoAttestationStatusCheck {
			errs = append(errs, fmt.Errorf("dependencies.attestation_status is required under AssuranceProduction when dependencies.attestation_verifier is set, unless config.no_attestation_status_check: without it, a revoked key attestation is accepted until it expires"))
		}
	}
	if deps.ProofBindingKeys != nil {
		errs = append(errs, checkKeySourceAssurance("proof_binding_keys", deps.ProofBindingKeys))
	}
	return errs
}

// maxProductionNonceLifetime is the longest Limits.NonceLifetime
// AssuranceProduction takes: a c_nonce is a proof's only freshness, so
// one valid much longer lets a Wallet's proofs be made well before
// they're sent.
const maxProductionNonceLifetime = time.Hour

// MaxProductionProofAge is the longest Limits.MaxProofAge
// AssuranceProduction takes when there is no Nonce Endpoint: a jwt
// proof's iat is then its only freshness, and nothing records that a
// proof was used, so one captured proof is good for another Credential
// bound to the Wallet's key until it ages out (OpenID4VCI 1.0 §13.8).
// A Nonce Endpoint (Endpoints.Nonce), which HAIP 1.0 §4.1 requires,
// makes each proof single-use instead.
const MaxProductionProofAge = 5 * time.Minute

// checkProductionProofFreshness bounds how long a key proof stays
// usable: a c_nonce's lifetime with a Nonce Endpoint, and the proof's
// own age without one.
func checkProductionProofFreshness(cfg Config) error {
	if !cfg.Endpoints.Nonce.IsZero() {
		if cfg.Limits.NonceLifetime > maxProductionNonceLifetime {
			return fmt.Errorf("config: limits.nonce_lifetime is %s; under AssuranceProduction it must be at most %s", cfg.Limits.NonceLifetime, maxProductionNonceLifetime)
		}
		return nil
	}
	if cfg.Limits.MaxProofAge > MaxProductionProofAge {
		return fmt.Errorf("config: limits.max_proof_age is %s; without endpoints.nonce, under AssuranceProduction it must be at most %s (a proof's iat is then its only freshness: set endpoints.nonce, as HAIP 1.0 §4.1 requires, to make each proof single-use)", cfg.Limits.MaxProofAge, MaxProductionProofAge)
	}
	return nil
}

// MaxProductionAccessTokenLifetime is the longest
// Limits.AccessTokenLifetime AssuranceProduction takes when
// Dependencies.AccessTokens mints the pre-authorized code grant's
// access tokens (ExchangePreAuthorizedCode). Such a token names no
// grant, so revoking the grant (fapigo/server's RevokeGrant, or the
// Wallet revoking its refresh token, RFC 7009) doesn't end it: it stays
// usable at the Credential Endpoint until it expires. Ten minutes is
// how long fapigo/server.RecommendedLimits, and so
// haip.RecommendedAuthorizationServerConfig, has access tokens live, a
// ceiling fapigo/server's NoRevocation says to stay under for tokens
// nothing revokes. There's no opt-out: to issue longer-lived tokens,
// redeem the code with RedeemPreAuthorizedCode (under
// VerifiedPreAuthorizedCode) and have the Authorization Server issue
// them, naming the grant (fapigo/server's Server.IssueAccessToken), so
// that revoking it ends them.
const MaxProductionAccessTokenLifetime = 10 * time.Minute

// MaxProductionCredentialOfferLifetime is the longest
// Limits.CredentialOfferLifetime AssuranceProduction takes when
// CredentialOfferEndpoint is set: Dependencies.CredentialOffers keeps
// each by-reference offer, its pre-authorized_code included, and
// serves it to whoever has its URI, for that long. It is
// MaxProductionPreAuthorizedLifetime, the longest a pre-authorized code
// lives, so an offer can be fetched for as long as its code can be
// redeemed, and is kept no longer. There's no opt-out: an offer for the
// authorization code grant that must stay usable longer can be sent by
// value, which nothing stores.
const MaxProductionCredentialOfferLifetime = MaxProductionPreAuthorizedLifetime

// MaxProductionDeferredTransactionLifetime is the longest
// Limits.DeferredTransactionLifetime AssuranceProduction takes when
// Endpoints.DeferredCredential is set. A deferred transaction stays
// answerable that long once RequestCredential defers it, and again once
// IssueDeferredCredential issues it, its record holding the holder's
// binding keys and key attestations, then the issued Credentials. Thirty
// days leaves a review outside the protocol weeks to finish. There's no
// opt-out: where one takes longer, deny the transaction
// (DenyDeferredCredential) and, once the review is done, issue with a
// new Credential Offer.
const MaxProductionDeferredTransactionLifetime = 30 * 24 * time.Hour

// checkProductionLifetimes bounds how long a production issuer keeps
// usable what nothing ends early: the access tokens it mints itself,
// by-reference Credential Offers and deferred transactions. Each bound
// applies where its lifetime is used.
func checkProductionLifetimes(cfg Config, deps Dependencies) []error {
	var errs []error
	if deps.PreAuthorizedCodes != nil && deps.AccessTokens != nil && cfg.Limits.AccessTokenLifetime > MaxProductionAccessTokenLifetime {
		errs = append(errs, fmt.Errorf("config: limits.access_token_lifetime is %s; under AssuranceProduction it must be at most %s when dependencies.access_tokens is set, as an access token ExchangePreAuthorizedCode issues names no grant, so revoking the grant doesn't end it (for longer-lived tokens, have the Authorization Server issue them: RedeemPreAuthorizedCode)", cfg.Limits.AccessTokenLifetime, MaxProductionAccessTokenLifetime))
	}
	if !cfg.CredentialOfferEndpoint.IsZero() && cfg.Limits.CredentialOfferLifetime > MaxProductionCredentialOfferLifetime {
		errs = append(errs, fmt.Errorf("config: limits.credential_offer_lifetime is %s; under AssuranceProduction it must be at most %s, the longest a pre-authorized code lives (send an offer that must stay usable longer by value)", cfg.Limits.CredentialOfferLifetime, MaxProductionCredentialOfferLifetime))
	}
	if !cfg.Endpoints.DeferredCredential.IsZero() && cfg.Limits.DeferredTransactionLifetime > MaxProductionDeferredTransactionLifetime {
		errs = append(errs, fmt.Errorf("config: limits.deferred_transaction_lifetime is %s; under AssuranceProduction it must be at most %s", cfg.Limits.DeferredTransactionLifetime, MaxProductionDeferredTransactionLifetime))
	}
	return errs
}

// issuesAnonymousAccessTokens reports whether this issuer issues the
// access token for a redemption without client authentication: it
// redeems pre-authorized codes (Dependencies.PreAuthorizedCodes), and
// not only for clients the Authorization Server authenticated
// (VerifiedPreAuthorizedCode), whose tokens it may issue itself
// (RedeemPreAuthorizedCode).
func issuesAnonymousAccessTokens(cfg Config, deps Dependencies) bool {
	if deps.PreAuthorizedCodes == nil {
		return false
	}
	_, verified := cfg.PreAuthorizedCodeClientAuthentication.(VerifiedPreAuthorizedCode)
	return !verified
}

// checkProductionHTTPS refuses, under AssuranceProduction, a published
// URL that isn't https: the identifier, every endpoint, the Credential
// Offer base and the Authorization Servers. fapi.URL admits http only
// for loopback development (fapi.AllowLoopbackHTTP).
func checkProductionHTTPS(cfg Config) error {
	urls := []struct {
		name string
		u    fapi.URL
	}{
		{"issuer", cfg.Issuer},
		{"endpoints.credential", cfg.Endpoints.Credential},
		{"endpoints.nonce", cfg.Endpoints.Nonce},
		{"endpoints.deferred_credential", cfg.Endpoints.DeferredCredential},
		{"endpoints.notification", cfg.Endpoints.Notification},
		{"credential_offer_endpoint", cfg.CredentialOfferEndpoint},
	}
	for i, as := range cfg.AuthorizationServers {
		urls = append(urls, struct {
			name string
			u    fapi.URL
		}{fmt.Sprintf("authorization_servers[%d]", i), as})
	}
	for _, x := range urls {
		if !x.u.IsZero() && x.u.URL().Scheme != "https" {
			return fmt.Errorf("config.%s must be https under AssuranceProduction", x.name)
		}
	}
	return nil
}
