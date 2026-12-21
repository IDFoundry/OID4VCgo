// Package walletprovider is the Wallet Provider role: the service that
// vouches for a wallet app's instances and keys. It checks platform
// evidence, registers wallet instances and records their per-issuance
// instance keys, and issues the two attestations
// HAIP 1.0 has a Credential Issuer rely on — the Wallet Attestation
// (§4.4.1, OID4VCI 1.0 Appendix E) that authenticates a wallet instance
// as an OAuth client, and the Key Attestation (§4.5.1, OID4VCI 1.0
// Appendix D) that vouches for the holder keys a credential is bound
// to — claiming in each only what the evidence proved. It withdraws
// that trust through Token Status Lists (draft-ietf-oauth-status-list-14)
// every attestation it issues references, which issuers check with
// haip.WalletAttestationStatusList and issuer.StatusListAttestationStatus.
//
// Package attestation mints and parses the two JWTs; this package
// decides whether to mint them at all.
//
// # Evidence
//
// Nothing is attested without platform evidence: a registration, a
// Wallet Attestation for an instance key not yet recorded, or a Key
// Attestation request carrying none is refused, in development as in
// production, and there is no setting that changes that. Evidence is
// checked by an EvidenceVerifier for its Kind: an Android Key
// Attestation verifier, an Apple App Attest verifier, or one of the
// integrator's own (Play Integrity, a WSCD's attestation, a TPM). Tests
// and emulators plug in a verifier of their own;
// walletprovidertest.FakeVerifier is one, never for production:
// AssuranceProduction refuses it.
//
// Every piece of evidence is bound to a challenge the provider issued
// (Provider.Challenge): random, used once, short-lived, and bound to its
// Purpose, so a challenge issued for registering an instance can't
// attest an instance key or a holder key, nor one issued for a request
// be replayed.
//
// The two platforms fit the one interface differently:
//
//   - Android Key Attestation attests each key itself: the key's
//     certificate chain, with the challenge in its attestation
//     extension, proves the key was generated in a TEE or StrongBox
//     for this challenge. The verifier returns that key in
//     VerifiedEvidence.Keys with KeyBindingAttested and the chain's
//     security level, and needs no state from the instance.
//     Nor does it tie the key to the device the instance registered
//     from: Android attests no device identity a provider can rely
//     on, so a holder key need only come from the instance's platform
//     and app. A user with two registered devices can have a key made
//     on one attested under the other's instance; what the Key
//     Attestation claims of the key still holds, but its status is
//     that of an instance key of the instance it was attested under, so
//     revoking the other device's instance doesn't withdraw it. Revoke
//     every instance of a user whose device is lost, where the provider
//     knows which they are. An instance key is likewise tied only to
//     the instance's platform and app.
//   - Apple App Attest attests the app, not its keys. At registration
//     the attestation object's client data hash covers the challenge
//     and the registration key, and the verifier returns the
//     registration key with KeyBindingAppAssertion, plus
//     VerifiedEvidence.Credential (the App Attest key), its
//     CredentialID (the key ID) and Counter, which the provider stores
//     in the Instance: a key ID another instance registered with is
//     refused, so one App Attest key registers one instance. A later
//     request — an instance key's first Wallet Attestation, or a Key
//     Attestation — carries an assertion over the challenge and the
//     keys it names; the verifier checks it against
//     EvidenceInput.Instance's Credential and Counter and returns the
//     new Counter, which the provider stores with a compare-and-swap
//     (InstanceStore.Update), so an assertion is accepted once.
//
// This module ships both verifiers: walletprovider/androidkey for
// Android Key Attestation and walletprovider/appattest for App Attest,
// whose client data binds the keys (mobile/WALLET_PROVIDER.md in the
// repository has its exact bytes). The Swift and Kotlin libraries'
// HttpWalletProvider are the protocol's native clients, with App
// Attest and Android Key Attestation evidence, and this package's
// Client the Go one.
//
// Set Config.Assurance to AssuranceProduction in production. New then
// refuses FakeVerifier, whose evidence is a JSON document anyone can
// write; stores that don't seal their records, unless
// Config.UnsealedStores; and the evidence verifiers' development
// settings, which a verifier refuses through its CheckConfiguration
// (ConfigurationCheck): appattest's AllowDevelopment, and an androidkey
// StatusSource's AllowLoopback. It also requires Dependencies.Audit,
// the audittrail.Recorder the Credential Issuer and the Verifier take
// too, which records each operation as an audittrail.Event
// ("provider.register", "provider.wallet_attestation", …).
//
// Production also needs durable StatusIndices shared by all replicas.
// New rejects known non-durable revocation stores and binds the configured
// status-list period in shared storage before serving. An empty status store
// loses revocations and can issue an index twice.
//
// DEPLOYING.md in the repository is the checklist for running several
// replicas: Config.Assurance, sqlstore's stores,
// Dependencies.StatusListTokens, SweepStatusLists and sizing
// Config.StatusListSize.
//
// # Policy
//
// Policy decides what verified evidence is good enough: per platform,
// the accepted security levels, a minimum app version and verified
// boot; and the table that alone decides a Key Attestation's
// key_storage and user_authentication claims (Appendix D.2), keyed by
// what the evidence proved, never by what the app says. A key vouched
// for by an app assertion (App Attest) matches only a row naming
// KeyBindingAppAssertion: a Secure Enclave key's storage is never
// claimed unless the integrator says so. The policy is applied again at
// every attestation, so tightening it stops existing instances too.
//
// # Instances, instance keys and status
//
// An Instance is one installation of the wallet app (HAIP 1.0's Wallet
// Instance), registered once with a registration key that signs its
// requests to the provider and is never named to an issuer. A Wallet
// Attestation's cnf names an instance key (InstanceKey) instead: a key
// the wallet makes for one issuance, so that no two Credential Issuers
// see the same Wallet Attestation, key or status entry (HAIP 1.0
// §4.4.1; draft-ietf-oauth-attestation-based-client-auth-07 §11.1).
// Platform evidence vouches for an instance key the first time a
// Wallet Attestation is asked for it; the provider then records it
// against the instance (InstanceKeyStore) with an index of its own on
// one of the provider's status lists, reserved by statuslist.Allocator
// and never reused, which every Wallet Attestation for the key and
// every Key Attestation issued with it reference. Issuers see only
// per-issuance keys, per-issuance status indices and the shared client
// ID; until the instance is suspended, resumed or revoked (below), the
// provider alone knows which instance keys belong to which
// instance (HAIP 1.0 §11.1 asks a Wallet Provider's backend to be
// designed with its users' privacy in mind), so keep its stores as
// private as the users they describe.
//
// The lists belong to periods (Config.StatusListPeriod, a week by
// default): each period has up to MaxStatusListsPerPeriod lists of
// Config.StatusListSize indices, at Config.StatusListBaseURI/{start}/{n},
// filled one after another, and every attestation names an index on a
// list of the current period. The keys of instances registered in the
// current or previous period take indices from the first
// Config.RecentInstanceStatusLists lists alone, a quarter by default,
// so that instances registered in a burst can't fill the lists the
// wallets registered before need. An instance key used in a later period
// than its index's gets a fresh index there first, keeping its old one,
// while that list is served, as InstanceKey.PreviousStatus, since an
// attestation naming it may still be live; an attestation outlives its
// period by less than another. So a period's lists hold the instance keys used in it,
// not every one ever recorded, and a list is served through the two
// periods after its own, by the end of which no live attestation names
// it.
//
// Suspend, Resume and Revoke set the status of every one of an
// instance's instance keys SUSPENDED, VALID and INVALID, at both its
// indices, so revoking an installation withdraws every attestation
// issued for it; a revocation is final. The state is stored first, and
// the instance's KeyStatusesFor only once every status is set, so a
// transition whose status writes fail part-way is finished later: by
// calling it again, by FinishTransitions' next run (or RevokeWhere's,
// for a revocation), or by the instance's next request, which sets
// them before it's refused. A transition that fails after writing
// statuses for a state a concurrent one replaced clears that one's
// KeyStatusesFor, as its writes may have landed after. A transition
// whose process dies after writing them can't clear it:
// FinishTransitions, run periodically, reads back the statuses of each
// instance suspended or revoked recently enough for its attestations
// to be live, and sets them again where a racing transition overwrote
// them; RevokeWhere does the same for a revoked instance.
//
// Those status changes tell issuers which instance keys belong to one
// instance, which otherwise the provider alone knows. A transition
// changes every one of the instance's statuses within moments, and status
// changes on a list are rare, so an issuer holding two of the
// instance's issuances — or issuers that pool what they hold — sees
// exactly their indices change between two fetches of the lists and
// learns that they belong to one instance, and can link whatever
// those keys do from then on. Spreading the writes out wouldn't hide
// them: an issuer may fetch the lists as often as it likes, not only
// once a TTL, so they'd have to be scattered among other changes over
// hours to hide on lists where few change, and a revocation must act
// at once. A suspension later lifted (Resume) leaves the instance's
// keys linked all the same, as long as they're used.
//
// Provider.StatusLists serves the lists (JWT or CWT form, by the
// request's Accept header), signed with
// the provider's own key and certificate chain, so an issuer's default
// check — the list signed with the attestation's own key — accepts
// them. Size Config.StatusListSize for the instance keys used in a
// period, and watch Provider.StatusListFill, how many more the current
// period's lists take; Config.MaxInstanceKeysPerPeriod bounds how many
// of them one instance's keys take, and Config.RecentInstanceStatusLists
// how many recently registered instances' keys take between them. With Dependencies.StatusListTokens, the replicas serving the
// lists share their tokens: one signs a list's token at a time, and a
// status change is served by every replica from its next check.
//
// Neither store of instance keys and their statuses grows for good. An
// instance key's record is kept for Config.InstanceKeyRetention after
// the start of the period it was last used in (InstanceKey.RetainUntil),
// and then the InstanceKeyStore may delete it, as sqlstore's DB.Sweep
// does: a key used again after that needs evidence, as a new one does.
// Provider.SweepStatusLists keeps one extra period for slower replicas,
// then retires the lists. Run it periodically. It also gives keys recorded
// before retention a RetainUntil, when the InstanceKeyStore can list
// them (UnretainedInstanceKeyLister, as sqlstore's can). The single
// list of v0.67.0 and before, at the old Config.StatusListURI, is no
// longer served or changed: delete it once with
// statuslist.IndexStore.Delete. A key still naming it moves on its next
// use, as one on any deleted list does. To retire an unused registration,
// call Provider.RetireInstance. To retire inactive registrations in batches,
// set Config.InstanceRetention and run Provider.RetireInactivePage.
//
// # Requests after registration
//
// Proving possession of the registration key on each later request is
// the HTTP layer's job; SignRequest and Provider.VerifyRequest are the
// signed request it uses: a short JWT over the method, path, a hash of
// the body and a fresh challenge, signed with the registration key, so
// an instance ID alone is useless to anyone who learns it. The
// signature is checked first: a request that doesn't verify learns
// nothing of the instance's state and leaves its challenge unused.
//
// # HTTP
//
// No standard defines how a wallet talks to its provider. Provider.Handler
// serves this package's own JSON protocol, versioned in its paths
// (ChallengePath, InstancesPath, WalletAttestationPath,
// KeyAttestationPath, StatusPath), and Client speaks it for a wallet
// written in Go. Requests are bounded, in bytes and in JSON tokens, and
// decoded strictly, a key's members as a JWK's (RFC 7517 §4's); refusals
// carry fixed error codes, never internal error text; and every signed
// request that doesn't verify gets the same 401. The handler limits no
// client's request rate: an integrator wraps it with their own, per
// client, as the challenge and registration endpoints answer anyone,
// and the attestation endpoints write to the stores on each request.
// Config.InstanceLimit limits each instance's signed requests, keyed on
// the instance their signature proved: asked before anything is
// written, its refusal (ErrRateLimited) is answered 429 rate_limited.
//
// Evidence kinds plug in from subpackages: androidkey.EvidenceVerifier
// for Android Key Attestation, appattest.EvidenceVerifier for Apple App
// Attest (an EvidenceRechecker of the instance's App Attest environment
// and App ID). A verifier may report facts about the
// registration evidence (VerifiedEvidence.Facts), kept with the
// instance (Instance.EvidenceFacts), and, as an EvidenceRechecker,
// judge them again before each attestation, so an instance whose
// attestation key has since been revoked gets nothing more, even for
// an instance key it recorded before. It may report facts about an
// instance key's evidence too, kept with the key's record
// (InstanceKey.EvidenceFacts), and, as an InstanceKeyRechecker, judge
// them again each time the provider relies on the record: an instance
// key's chain may be another than the registration chain (Android
// rotates attestation keys), revoked when that one isn't. A recheck
// finding either evidence revoked (or suspended) by its issuer —
// Google's attestation status list naming a certificate of an Android
// chain — revokes (or suspends) the instance too, so the attestations
// it holds read INVALID (or SUSPENDED); Config.OnRecheckRefused hears
// of every recheck refusal. Any other refusal only refuses the request
// (ErrEvidenceRejected or ErrPolicy). Among them is evidence past its
// lifetime: an Android chain with a certificate past its validity
// period, which Remote Key Provisioning's short-lived attestation
// certificates soon are, after which the wallet sends fresh evidence —
// registering again if the registration chain expired, attesting a new
// instance key if only the key's did — and a record an earlier version
// kept that androidkey can't judge (androidkey.ErrLegacyFacts), refused
// unless androidkey.EvidenceVerifier.AllowUncheckedLegacyEvidence. Such
// a refusal wraps ErrEvidenceExpired, and the provider refuses the
// request with ErrRegistrationExpired or ErrInstanceKeyExpired, which
// Handler answers as registration_expired or instance_key_expired, and
// Client's RefusedError matches again: the wallet knows what to send
// fresh evidence for without reading the description.
//
// The HAIP Authorization Server and Credential Issuer presets accept ES256 for
// Wallet and Key Attestations. Configure a P-256 provider signer with them.
package walletprovider
