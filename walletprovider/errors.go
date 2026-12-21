package walletprovider

import (
	"errors"
	"fmt"
)

// The errors a Provider's methods return, possibly wrapped, for a
// request it refuses. An HTTP layer maps them to responses; any other
// error is the provider's own failure.
var (
	// ErrChallenge: the challenge is unknown, already used, expired, or
	// was issued for another Purpose.
	ErrChallenge = errors.New("walletprovider: invalid challenge")

	// ErrEvidenceRequired: the request carries no evidence. Nothing is
	// attested without it.
	ErrEvidenceRequired = errors.New("walletprovider: platform evidence is required")

	// ErrEvidenceKind: no EvidenceVerifier is configured for the
	// evidence's Kind.
	ErrEvidenceKind = errors.New("walletprovider: unsupported evidence kind")

	// ErrEvidenceRejected: the evidence didn't verify, or doesn't cover
	// the keys it was sent for.
	ErrEvidenceRejected = errors.New("walletprovider: evidence rejected")

	// ErrEvidenceRevoked and ErrEvidenceSuspended: an
	// EvidenceRechecker found that whoever issued the registration
	// evidence's attestation has since revoked or suspended it — a
	// verdict on the device's attestation key, such as Google's
	// attestation status list naming a certificate of an Android
	// instance's chain REVOKED or SUSPENDED, not a change of the
	// provider's own configuration — or an InstanceKeyRechecker found
	// that of an instance key's evidence, or an EvidenceVerifier that
	// of fresh evidence a registered instance sent. A Recheck error
	// wrapping one also wraps ErrEvidenceRejected. The provider then
	// revokes, or suspends, the instance before refusing the request.
	ErrEvidenceRevoked   = errors.New("walletprovider: evidence revoked by its issuer")
	ErrEvidenceSuspended = errors.New("walletprovider: evidence suspended by its issuer")

	// ErrEvidenceExpired: an EvidenceRechecker or InstanceKeyRechecker
	// refuses kept evidence that fresh evidence would replace — evidence
	// past its lifetime, such as an Android chain with a certificate
	// past its validity period, or a record kept by an earlier version
	// that can't be judged (androidkey.ErrLegacyFacts). A recheck error
	// wrapping it also wraps ErrEvidenceRejected; the provider neither
	// revokes nor suspends the instance, and refuses the request with
	// ErrRegistrationExpired or ErrInstanceKeyExpired, for the wallet to
	// know what to send fresh evidence for.
	ErrEvidenceExpired = errors.New("walletprovider: evidence expired")

	// ErrRegistrationExpired: the instance's registration evidence no
	// longer passes its recheck for a reason fresh evidence would fix
	// (ErrEvidenceExpired): the wallet must register again, as a new
	// instance. Answered as registration_expired.
	ErrRegistrationExpired = errors.New("walletprovider: the instance's registration evidence expired")

	// ErrInstanceKeyExpired: a recorded instance key's own evidence no
	// longer passes its recheck for a reason fresh evidence would fix
	// (ErrEvidenceExpired), while the instance's registration does: the
	// wallet must attest a new instance key, with fresh evidence.
	// Answered as instance_key_expired.
	ErrInstanceKeyExpired = errors.New("walletprovider: the instance key's evidence expired")

	// ErrPolicy: the evidence verified, but the Policy refuses it.
	ErrPolicy = errors.New("walletprovider: refused by policy")

	// ErrInstanceNotFound: no instance has the ID.
	ErrInstanceNotFound = errors.New("walletprovider: instance not found")

	// ErrInstanceKeyRegistered: the key is already another's: a
	// registration key that's already registered or recorded as an
	// instance key, registration evidence whose credential (an App
	// Attest key) another instance registered with, or an instance key
	// recorded for another instance or that is the instance's
	// registration key. A key is one instance's registration key or one
	// of its instance keys, once, and an App Attest key one instance's.
	ErrInstanceKeyRegistered = errors.New("walletprovider: instance key already registered")

	// ErrUnknownInstanceKey: a Key Attestation request names an
	// instance key no Wallet Attestation recorded for the instance, or
	// whose record retention deleted (Config.InstanceKeyRetention).
	// Answered as unknown_instance_key (CodeUnknownInstanceKey): a
	// refresh grant bound to the key is over, and walletflow forgets it.
	ErrUnknownInstanceKey = errors.New("walletprovider: unknown instance key")

	// ErrInstanceNotActive: the instance is suspended or revoked.
	ErrInstanceNotActive = errors.New("walletprovider: instance not active")

	// ErrInstanceRevoked: the instance is revoked, which is final.
	ErrInstanceRevoked = errors.New("walletprovider: instance revoked")

	// ErrUnknownClient: the client ID isn't one of Config.ClientIDs.
	ErrUnknownClient = errors.New("walletprovider: unknown client")

	// ErrInvalidRequest: the request is malformed: an unsupported key,
	// too many keys, a key listed twice, or a signed request that
	// doesn't verify or doesn't match.
	ErrInvalidRequest = errors.New("walletprovider: invalid request")

	// ErrRequestClockSkew means the authenticated request's signing time is outside
	// the provider's window. The client can correct its clock and request a new challenge.
	ErrRequestClockSkew = fmt.Errorf("%w: signed request clock skew", ErrInvalidRequest)

	// ErrNoKeyAttested: no key in a Key Attestation request has evidence
	// that passed and a security level the Policy accepts.
	ErrNoKeyAttested = errors.New("walletprovider: no key could be attested")

	// ErrTooManyInstanceKeys: the instance's instance keys have taken
	// Config.MaxInstanceKeysPerPeriod status list indices in the
	// current period, so a Wallet Attestation for a new instance key,
	// or for a recorded one not yet used in the period, waits for the
	// next period. A recorded key that keeps its previous period's
	// index because the lists are full is attested all the same.
	ErrTooManyInstanceKeys = errors.New("walletprovider: too many instance keys this period")

	// ErrRateLimited: Config.InstanceLimit refused the instance's
	// request for now. Nothing was written, the request's challenge
	// included; the wallet retries later, with a new challenge.
	// Answered as HTTP 429 rate_limited (CodeRateLimited), and a
	// Client's RefusedError with that code and status matches it.
	ErrRateLimited = errors.New("walletprovider: too many requests from the instance")

	// ErrUnavailable means an operation can be retried. The attestation
	// signing chain may need renewal. An EvidenceVerifier, EvidenceRechecker
	// or InstanceKeyRechecker can also wrap this error when it needs a
	// resource such as a revocation list (androidkey.ErrStatusUnavailable).
	// Handler answers HTTP 503 server_error with Retry-After. The default
	// is 30 seconds. An error with a RetryAfter() time.Duration method can
	// supply a positive duration, as androidkey.StatusSource's failures do.
	ErrUnavailable = errors.New("walletprovider: can't decide for now")
)

// Store errors, which InstanceStore, InstanceKeyStore and
// ChallengeStore implementations return, possibly wrapped.
var (
	// ErrNotFound: no record has the key.
	ErrNotFound = errors.New("walletprovider: not found")

	// ErrExists: a record with the key already exists.
	ErrExists = errors.New("walletprovider: already exists")

	// ErrConflict: the record changed since it was read
	// (InstanceStore.Update's compare-and-swap).
	ErrConflict = errors.New("walletprovider: concurrent update")
)
