package walletprovider

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
)

// checkAttestationSigner uses the validity period of the x5c retained at New.
func (p *Provider) checkAttestationSigner(now time.Time) error {
	if err := p.signerValidity.Check(now); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	// X.509 includes NotAfter, but an attestation must have an exp
	// strictly after its iat and after the time it is returned.
	if now.Unix() >= p.SignerNotAfter().Unix() {
		return fmt.Errorf("%w: no attestation lifetime remains before signing certificate expiry", ErrUnavailable)
	}
	return nil
}

func (p *Provider) attestationExpiry(now time.Time, ttl time.Duration) time.Time {
	return time.Unix(min(now.Add(ttl).Unix(), p.SignerNotAfter().Unix()), 0).UTC()
}

func (p *Provider) checkAttestationExpiry(exp time.Time) error {
	now := p.now()
	if err := p.checkAttestationSigner(now); err != nil {
		return err
	}
	if !now.Before(exp) {
		return fmt.Errorf("%w: attestation expired during issuance", ErrUnavailable)
	}
	return nil
}

// WalletAttestationRequest asks for a Wallet Attestation. The HTTP
// layer has already checked the request was signed with the instance's
// registration key (VerifyRequest).
type WalletAttestationRequest struct {
	InstanceID string

	// ClientID is the client the Wallet Attestation authenticates: its
	// sub. One of Config.ClientIDs.
	ClientID string

	// InstanceKey is the instance key the Wallet Attestation's cnf
	// names: the wallet's key for one issuance, P-256 or Ed25519.
	// REQUIRED.
	InstanceKey crypto.PublicKey

	// Challenge, a challenge issued for PurposeInstance, and Evidence,
	// bound to it and vouching for InstanceKey, are REQUIRED the first
	// time the instance asks for a Wallet Attestation for InstanceKey.
	// Once the key is recorded for the instance they're ignored: not
	// verified, and the challenge not used up.
	Challenge string
	Evidence  Evidence
}

// WalletAttestation issues a Wallet Attestation (HAIP 1.0 §4.4.1,
// OID4VCI 1.0 Appendix E) for an active instance whose registration
// evidence the Policy still accepts: sub is the client ID, cnf the
// instance key, status the instance key's status list entry, and
// wallet_name and wallet_link are Config's. Its expiry is the earlier of
// Config.WalletAttestationTTL from issuance and the expiry of Chain, which
// it carries as x5c.
//
// The first time the instance asks for one for an instance key, it
// consumes the challenge and verifies the evidence for the key, as
// KeyAttestation does a holder key's: of the Kind the instance
// registered with, from its platform and app, accepted by the Policy,
// at a security level the Policy accepts for the platform. It stores
// the instance's new counter if the evidence advanced it (an App
// Attest assertion), refusing an assertion a concurrent request used
// meanwhile, and only then records the key for the instance
// (InstanceKeyStore) with a status list index of its own, and the
// facts the verifier reported of the key's evidence. Later requests
// for the key reuse the record, without evidence — once the
// instance's verifier, if an InstanceKeyRechecker, has checked the
// key's evidence again and accepted it — and its index while it's on
// the current period's lists
// (Config.StatusListPeriod); in a later period, the key gets an index
// on that period's lists first. A key unused for
// Config.InstanceKeyRetention, whose record the InstanceKeyStore has
// deleted, is a new key again: evidence is required, and refused with
// ErrEvidenceRequired if missing.
// A key recorded for another instance, or that is the instance's
// registration key, is refused with ErrInstanceKeyRegistered.
func (p *Provider) WalletAttestation(ctx context.Context, req WalletAttestationRequest) (out string, outcomeErr error) {
	defer func() {
		p.deps.Audit.Emit(ctx, "provider.wallet_attestation", req.InstanceID, p.now(), 0, outcomeErr == nil)
	}()
	if !slices.Contains(p.cfg.ClientIDs, req.ClientID) {
		return "", fmt.Errorf("%w: %q", ErrUnknownClient, req.ClientID)
	}
	key, err := marshalKey(req.InstanceKey)
	if err != nil {
		return "", err
	}
	in, err := p.activeInstance(ctx, req.InstanceID, req.InstanceKey)
	if err != nil {
		return "", err
	}
	ik, err := p.instanceKeyFor(ctx, in, key, req)
	if err != nil {
		return "", err
	}
	now := p.now()
	if err := p.checkAttestationSigner(now); err != nil {
		return "", err
	}
	if ik, err = p.inCurrentPeriod(ctx, ik, now); err != nil {
		return "", err
	}
	// The instance is updated after its instance key is recorded or
	// moved, and only while it's still active. Suspend and Revoke store
	// the state before they set the statuses of the instance's keys, so
	// either this request sees the new state and gets nothing, or they
	// find the key's record and set its statuses too.
	expires := p.attestationExpiry(now, p.cfg.WalletAttestationTTL)
	if err := p.recordUse(ctx, in, nil, func(cur *Instance) {
		cur.recordAttestationExpiry(now, expires)
		cur.WalletAttestations++
	}); err != nil {
		return "", err
	}
	if err := p.checkAttestationExpiry(expires); err != nil {
		return "", err
	}
	jwt, err := attestation.IssueWalletAttestation(p.deps.Signer, p.alg, p.header, attestation.WalletAttestationClaims{
		Issuer: p.cfg.Identifier, Subject: req.ClientID, InstanceKey: req.InstanceKey,
		IssuedAt: now.Unix(), ExpiresAt: expires.Unix(),
		Extra: attestation.WalletAttestationExtraClaims{
			WalletName: p.cfg.WalletName, WalletLink: p.cfg.WalletLink, Status: ik.Status.Claim(),
		},
	})
	if err != nil {
		return "", fmt.Errorf("walletprovider: %w", err)
	}
	if err := p.checkAttestationExpiry(expires); err != nil {
		return "", err
	}
	return jwt, nil
}

// instanceKeyFor returns the instance key key of in, recording it with
// req's evidence if it's new.
func (p *Provider) instanceKeyFor(ctx context.Context, in Instance, key marshaledKey, req WalletAttestationRequest) (InstanceKey, error) {
	if key.thumbprint == in.KeyThumbprint {
		return InstanceKey{}, fmt.Errorf("%w: the instance key is the instance's registration key", ErrInstanceKeyRegistered)
	}
	if err := p.requireUnusedRegistrationKey(ctx, key.thumbprint); err != nil {
		return InstanceKey{}, err
	}
	ik, err := p.deps.InstanceKeys.Get(ctx, key.thumbprint)
	switch {
	case errors.Is(err, ErrNotFound):
		return p.recordInstanceKey(ctx, in, key, req)
	case err != nil:
		return InstanceKey{}, fmt.Errorf("walletprovider: reading instance key: %w", err)
	case ik.InstanceID != in.ID:
		return InstanceKey{}, fmt.Errorf("%w: the instance key is another instance's", ErrInstanceKeyRegistered)
	}
	return ik, p.checkRecordedInstanceKey(ctx, in, ik)
}

// recordInstanceKey verifies req's evidence for the new instance key
// key of in, stores the instance's new counter if the evidence
// advanced it, reserves the key's status list index and records it.
func (p *Provider) recordInstanceKey(ctx context.Context, in Instance, key marshaledKey, req WalletAttestationRequest) (InstanceKey, error) {
	if req.Evidence.Kind == "" || len(req.Evidence.Data) == 0 {
		return InstanceKey{}, fmt.Errorf("%w: the instance key isn't recorded yet", ErrEvidenceRequired)
	}
	challenge, err := p.consumeChallenge(ctx, req.Challenge, PurposeInstance)
	if err != nil {
		return InstanceKey{}, err
	}
	ev, err := p.verify(ctx, EvidenceInput{
		Evidence: req.Evidence, Challenge: challenge, Purpose: PurposeInstance,
		Keys: []crypto.PublicKey{req.InstanceKey}, Instance: &in,
	})
	if issuerVerdict(err) {
		// The device's attestation key is revoked or suspended: so is
		// the instance, as when a recheck finds it.
		return InstanceKey{}, p.recheckRefused(ctx, in, err)
	}
	if err == nil {
		err = p.checkEvidenceFrom(in, req.Evidence.Kind, ev)
	}
	if err != nil {
		return InstanceKey{}, err
	}
	attested, ok := attestedKey(ev.Keys, req.InstanceKey)
	switch {
	case !ok:
		return InstanceKey{}, fmt.Errorf("%w: the evidence doesn't vouch for the instance key", ErrEvidenceRejected)
	case ev.Counter != nil && *ev.Counter <= in.Counter:
		return InstanceKey{}, fmt.Errorf("%w: the counter %d doesn't exceed the instance's %d", ErrEvidenceRejected, *ev.Counter, in.Counter)
	}
	ik := InstanceKey{
		Thumbprint: key.thumbprint, Key: key.json, InstanceID: in.ID,
		SecurityLevel: attested.SecurityLevel, Binding: attested.Binding,
		EvidenceFacts: slices.Clone(ev.Facts), CreatedAt: p.now(),
	}
	if err := p.checkAttestationSigner(ik.CreatedAt); err != nil {
		return InstanceKey{}, err
	}
	if err := p.checkInstanceKey(in, ik); err != nil {
		return InstanceKey{}, err
	}
	// The counter is stored before the key is recorded, so a replayed
	// or concurrent assertion the compare-and-swap refuses leaves no
	// record behind for a later request to reuse without evidence. A
	// key then not recorded leaves the counter advanced, which costs
	// the wallet only a fresh assertion.
	if ev.Counter != nil {
		if err := p.recordUse(ctx, in, ev.Counter, func(*Instance) {
			// Only the counter is stored: the instance is otherwise unchanged.
		}); err != nil {
			return InstanceKey{}, err
		}
	}
	// An index allocated for a key that then isn't recorded stays
	// reserved, as every allocated index does: it's never reused.
	if ik.Status, err = p.allocateStatus(ctx, in.ID, ik.CreatedAt); err != nil {
		return InstanceKey{}, err
	}
	ik.RetainUntil = p.retainUntil(p.periodStart(ik.CreatedAt))
	createErr := p.withKeyRoles(func() error {
		if err := p.requireUnusedRegistrationKey(ctx, ik.Thumbprint); err != nil {
			return err
		}
		return p.deps.InstanceKeys.Create(ctx, ik)
	})
	switch err := createErr; {
	case errors.Is(err, ErrExists):
		// Recorded meanwhile, by a concurrent request: this instance's
		// keeps its record, another's is refused.
		stored, err := p.deps.InstanceKeys.Get(ctx, ik.Thumbprint)
		switch {
		case err != nil:
			return InstanceKey{}, fmt.Errorf("walletprovider: reading instance key: %w", err)
		case stored.InstanceID != in.ID:
			return InstanceKey{}, fmt.Errorf("%w: the instance key is another instance's", ErrInstanceKeyRegistered)
		}
		return stored, nil
	case err != nil:
		return InstanceKey{}, fmt.Errorf("walletprovider: storing the instance key: %w", err)
	}
	return ik, nil
}

// checkInstanceKey refuses an instance key of in at a security level
// the Policy no longer accepts for in's platform.
func (p *Provider) checkInstanceKey(in Instance, ik InstanceKey) error {
	if !slices.Contains(p.cfg.Policy.Platforms[in.Evidence.Platform].SecurityLevels, ik.SecurityLevel) {
		return fmt.Errorf("%w: the instance key's security level %q isn't accepted for %q", ErrPolicy, ik.SecurityLevel, in.Evidence.Platform)
	}
	return nil
}

// checkRecordedInstanceKey refuses a recorded instance key of in that
// the provider is about to rely on without fresh evidence: one at a
// security level the Policy no longer accepts, or whose own evidence
// the instance's verifier, an InstanceKeyRechecker, refuses now. Its
// refusal is acted on as the instance's own recheck's is (judge). A
// record without EvidenceFacts, from before the provider kept them, is
// rechecked too: the rechecker decides what to make of it
// (androidkey's refuses it, unless AllowUncheckedLegacyEvidence).
func (p *Provider) checkRecordedInstanceKey(ctx context.Context, in Instance, ik InstanceKey) error {
	v, err := p.verifierOf(in)
	if err != nil {
		return p.recheckRefused(ctx, in, err)
	}
	var recheck func() error
	if r, ok := v.(InstanceKeyRechecker); ok {
		recheck = func() error { return r.RecheckInstanceKey(ctx, in, ik) }
	}
	return p.judge(ctx, in, p.checkInstanceKey(in, ik), recheck, "the instance key's evidence", ErrInstanceKeyExpired)
}

// recordedInstanceKey returns the instance key pub of in, refusing a
// key not recorded for in with ErrUnknownInstanceKey, or one
// checkRecordedInstanceKey refuses.
func (p *Provider) recordedInstanceKey(ctx context.Context, in Instance, pub crypto.PublicKey) (InstanceKey, error) {
	key, err := marshalKey(pub)
	if err != nil {
		return InstanceKey{}, fmt.Errorf("the instance key: %w", err)
	}
	ik, err := p.deps.InstanceKeys.Get(ctx, key.thumbprint)
	switch {
	case errors.Is(err, ErrNotFound):
		return InstanceKey{}, ErrUnknownInstanceKey
	case err != nil:
		return InstanceKey{}, fmt.Errorf("walletprovider: reading instance key: %w", err)
	case ik.InstanceID != in.ID:
		// The same refusal as for an unknown key: whose it is isn't
		// this instance's business.
		return InstanceKey{}, ErrUnknownInstanceKey
	}
	if err := p.requireUnusedRegistrationKey(ctx, key.thumbprint); err != nil {
		return InstanceKey{}, err
	}
	return ik, p.checkRecordedInstanceKey(ctx, in, ik)
}

// recordUse updates the instance in with count, only while it's still
// active, and stores counter, if set, as its new counter with a
// compare-and-swap against the one the verifier was given (in's), so
// a replayed or concurrent assertion gets nothing.
func (p *Provider) recordUse(ctx context.Context, in Instance, counter *uint64, count func(*Instance)) error {
	// Evidence verification may take long enough for a new incident rule to
	// have been installed since activeInstance checked it.
	if err := p.enforceRevocationRules(ctx, in, ""); err != nil {
		return err
	}
	return p.update(ctx, in.ID, func(cur *Instance) error {
		if err := stateError(cur.State); err != nil {
			return err
		}
		if err := p.checkAttestationSigner(p.now()); err != nil {
			return err
		}
		if counter != nil {
			if cur.Counter != in.Counter {
				return fmt.Errorf("%w: the instance's counter changed while its assertion was verified", ErrEvidenceRejected)
			}
			cur.Counter = *counter
		}
		count(cur)
		return nil
	})
}

// KeyAttestationRequest asks for a Key Attestation over holder keys.
// The HTTP layer has already checked the request was signed with the
// instance's registration key (VerifyRequest).
type KeyAttestationRequest struct {
	InstanceID string

	// InstanceKey is the instance key of the issuance the holder keys
	// are for, which a Wallet Attestation recorded for the instance: the
	// Key Attestation's status is the instance key's. REQUIRED.
	InstanceKey crypto.PublicKey

	// Challenge is a challenge issued for PurposeHolder, which every
	// piece of Evidence is bound to.
	Challenge string

	// Keys are the holder keys to attest: P-256 or Ed25519, at most
	// Policy.MaxKeys, each once.
	Keys []crypto.PublicKey

	// Evidence vouches for the keys: one per key (Android Key
	// Attestation), or one for all of them (an App Attest assertion).
	// At least one is REQUIRED.
	Evidence []Evidence

	// Nonce is the Credential Issuer's c_nonce, carried as the
	// attestation's nonce (HAIP 1.0 §4.5.1); empty leaves it out.
	Nonce string
}

// KeyAttestationResult is an issued Key Attestation.
type KeyAttestationResult struct {
	// JWT is the Key Attestation (OID4VCI 1.0 Appendix D.1).
	JWT string

	// AttestedKeys are the keys it attests: those of the request whose
	// evidence passed and whose security level the Policy accepts, in
	// the request's order.
	AttestedKeys []crypto.PublicKey

	// KeyStorage and UserAuthentication are its key_storage and
	// user_authentication claims, from Policy.KeyStorage alone.
	KeyStorage         []attestation.AttackPotentialResistance
	UserAuthentication []attestation.AttackPotentialResistance

	ExpiresAt time.Time
}

// KeyAttestation issues a Key Attestation (HAIP 1.0 §4.5.1, OID4VCI 1.0
// Appendix D) for holder keys of an active instance whose registration
// evidence the Policy still accepts, for the issuance of one of its
// instance keys (ErrUnknownInstanceKey for a key a Wallet Attestation
// didn't record for the instance, or whose record retention deleted:
// Config.InstanceKeyRetention), whose own evidence the instance's
// verifier, if an InstanceKeyRechecker, still accepts. It consumes the
// challenge and verifies each piece of evidence; evidence must be of the Kind the
// instance registered with, from its platform and app. attested_keys
// lists only the keys some evidence that passed vouches for at a
// security level the Policy accepts — a key without one is left out, and the request fails with
// ErrNoKeyAttested if that leaves none. A request over several keys is
// refused (ErrInvalidRequest, with a description naming the cause)
// unless every attested key's evidence reports the same
// AttestedKey.StorageComponent and security level, which the built-in
// androidkey and appattest verifiers never report: a wallet using them
// asks for one key per request, each over a fresh challenge, as
// walletflow does. key_storage and
// user_authentication come from Policy.KeyStorage alone. status is the
// instance key's status list entry, on the current period's lists as a
// Wallet Attestation's is, so suspending or revoking the instance
// withdraws its Key Attestations too. Its expiry is the earlier of
// Config.KeyAttestationTTL from issuance and the signing chain's expiry.
func (p *Provider) KeyAttestation(ctx context.Context, req KeyAttestationRequest) (out KeyAttestationResult, outcomeErr error) {
	defer func() {
		p.deps.Audit.Emit(ctx, "provider.key_attestation", req.InstanceID, p.now(), 0, outcomeErr == nil)
	}()
	if err := p.checkKeys(req.Keys); err != nil {
		return KeyAttestationResult{}, err
	}
	if len(req.Evidence) == 0 || slices.ContainsFunc(req.Evidence, func(e Evidence) bool { return e.Kind == "" || len(e.Data) == 0 }) {
		return KeyAttestationResult{}, ErrEvidenceRequired
	}
	if len(req.Evidence) > len(req.Keys) {
		return KeyAttestationResult{}, fmt.Errorf("%w: more evidence than keys", ErrInvalidRequest)
	}
	in, err := p.activeInstance(ctx, req.InstanceID, req.InstanceKey)
	if err != nil {
		return KeyAttestationResult{}, err
	}
	ik, err := p.recordedInstanceKey(ctx, in, req.InstanceKey)
	if err != nil {
		return KeyAttestationResult{}, err
	}
	if err := p.withKeyRoles(func() error {
		for _, pub := range req.Keys {
			key, err := marshalKey(pub)
			if err != nil {
				return err
			}
			if key.thumbprint == in.KeyThumbprint {
				return fmt.Errorf("%w: holder key is the registration key", ErrInstanceKeyRegistered)
			}
			if err := p.requireUnusedInstanceKey(ctx, key.thumbprint); err != nil {
				return err
			}
			if err := p.requireUnusedRegistrationKey(ctx, key.thumbprint); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return KeyAttestationResult{}, err
	}
	challenge, err := p.consumeChallenge(ctx, req.Challenge, PurposeHolder)
	if err != nil {
		return KeyAttestationResult{}, err
	}

	attested, counter, err := p.verifyHolderKeys(ctx, in, challenge, req)
	if err != nil {
		return KeyAttestationResult{}, err
	}
	keyStorage, userAuth := p.cfg.Policy.claims(in.Evidence.Platform, attested)

	// The instance key moves to the current period's lists, and the
	// instance is updated, before the attestation is issued, and only
	// while it's still active, its counter stored first.
	now := p.now()
	if err := p.checkAttestationSigner(now); err != nil {
		return KeyAttestationResult{}, err
	}
	if ik, err = p.inCurrentPeriod(ctx, ik, now); err != nil {
		return KeyAttestationResult{}, err
	}
	expires := p.attestationExpiry(now, p.cfg.KeyAttestationTTL)
	if err := p.recordUse(ctx, in, counter, func(cur *Instance) {
		cur.recordAttestationExpiry(now, expires)
		cur.KeyAttestations++
	}); err != nil {
		return KeyAttestationResult{}, err
	}

	result := KeyAttestationResult{KeyStorage: keyStorage, UserAuthentication: userAuth, ExpiresAt: expires}
	jwks := make([]json.RawMessage, len(attested))
	for i, k := range attested {
		if jwks[i], err = attestation.AttestedKey(k.Key); err != nil {
			return KeyAttestationResult{}, fmt.Errorf("walletprovider: %w", err)
		}
		result.AttestedKeys = append(result.AttestedKeys, k.Key)
	}
	exp := result.ExpiresAt.Unix()
	if err := p.checkAttestationExpiry(expires); err != nil {
		return KeyAttestationResult{}, err
	}
	result.JWT, err = attestation.Issue(p.deps.Signer, p.alg, p.header, attestation.Claims{
		Issuer: p.cfg.Identifier, IssuedAt: now.Unix(), ExpiresAt: &exp,
		AttestedKeys: jwks, KeyStorage: keyStorage, UserAuthentication: userAuth,
		Nonce: req.Nonce, Status: ik.Status.Claim(),
	})
	if err != nil {
		return KeyAttestationResult{}, fmt.Errorf("walletprovider: %w", err)
	}
	if err := p.checkAttestationExpiry(expires); err != nil {
		return KeyAttestationResult{}, err
	}
	return result, nil
}

// checkKeys refuses an empty, oversized or repeating key list, or a key
// of a type the attestation can't carry.
func (p *Provider) checkKeys(keys []crypto.PublicKey) error {
	switch {
	case len(keys) == 0:
		return fmt.Errorf("%w: no keys", ErrInvalidRequest)
	case len(keys) > p.cfg.Policy.maxKeys():
		return fmt.Errorf("%w: %d keys, more than %d", ErrInvalidRequest, len(keys), p.cfg.Policy.maxKeys())
	}
	for i, k := range keys {
		if _, err := marshalKey(k); err != nil {
			return fmt.Errorf("key %d: %w", i, err)
		}
		if slices.ContainsFunc(keys[:i], func(prev crypto.PublicKey) bool { return certchain.SameKey(prev, k) }) {
			return fmt.Errorf("%w: key %d is listed twice", ErrInvalidRequest, i)
		}
	}
	return nil
}

// advancedCounter is the instance's new counter once next, one piece
// of evidence's counter, is taken: next must exceed the instance's
// stored counter, and only one piece of evidence may advance it.
func advancedCounter(counter, next *uint64, stored uint64) (*uint64, error) {
	switch {
	case next == nil:
		return counter, nil
	case counter != nil:
		return nil, fmt.Errorf("%w: more than one piece of evidence advances the instance's counter", ErrInvalidRequest)
	case *next <= stored:
		return nil, fmt.Errorf("%w: the counter %d doesn't exceed the instance's %d", ErrEvidenceRejected, *next, stored)
	}
	return next, nil
}

// verifyHolderKeys verifies req's evidence for in and returns the keys
// to attest, in req.Keys' order, and the instance's new counter if an
// assertion advanced it. Evidence that fails, is of another Kind than
// the instance registered with, or comes from another platform or app
// than the instance's, vouches for nothing; a key its evidence places
// at a security level the Policy refuses is left out. Evidence its
// issuer has revoked or suspended fails the request, revoking or
// suspending the instance (recheckRefused).
func (p *Provider) verifyHolderKeys(ctx context.Context, in Instance, challenge []byte, req KeyAttestationRequest) ([]AttestedKey, *uint64, error) {
	var vouched []AttestedKey
	var counter *uint64
	var lastErr error
	for _, e := range req.Evidence {
		ev, err := p.verify(ctx, EvidenceInput{Evidence: e, Challenge: challenge, Purpose: PurposeHolder, Keys: req.Keys, Instance: &in})
		switch {
		case errors.Is(err, ErrUnavailable):
			// Not a verdict on the key: the wallet asks again later,
			// rather than get an attestation leaving the key out.
			return nil, nil, err
		case issuerVerdict(err):
			// The device's attestation key is revoked or suspended: so
			// is the instance, as when a recheck finds it.
			return nil, nil, p.recheckRefused(ctx, in, err)
		}
		if err == nil {
			err = p.checkEvidenceFrom(in, e.Kind, ev)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if counter, err = advancedCounter(counter, ev.Counter, in.Counter); err != nil {
			return nil, nil, err
		}
		vouched = append(vouched, ev.Keys...)
	}
	levels := p.cfg.Policy.Platforms[in.Evidence.Platform].SecurityLevels
	var attested []AttestedKey
	for _, k := range req.Keys {
		// A key two pieces of evidence vouch for at different levels
		// takes the first.
		if a, ok := attestedKey(vouched, k); ok && slices.Contains(levels, a.SecurityLevel) {
			attested = append(attested, a)
		}
	}
	if len(attested) == 0 {
		if lastErr != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrNoKeyAttested, lastErr)
		}
		return nil, nil, ErrNoKeyAttested
	}
	if !commonStorageComponent(attested) {
		return nil, nil, errBatchWithoutCommonStorage
	}
	return attested, counter, nil
}

// errBatchWithoutCommonStorage refuses a Key Attestation over several
// keys whose evidence doesn't establish that they share one storage
// component (AttestedKey.StorageComponent), which the built-in
// androidkey and appattest verifiers never do. It's an
// ErrInvalidRequest the Handler answers with a description naming the
// cause, not the generic malformed-request one, so a wallet can act on
// it.
var errBatchWithoutCommonStorage = fmt.Errorf("%w: a Key Attestation over several keys needs evidence that they share one storage component; attest the keys one at a time", ErrInvalidRequest)

// A single key needs no cross-key evidence.
func commonStorageComponent(keys []AttestedKey) bool {
	if len(keys) < 2 {
		return true
	}
	first := keys[0]
	return first.StorageComponent != "" && !slices.ContainsFunc(keys[1:], func(k AttestedKey) bool {
		return k.StorageComponent != first.StorageComponent || k.SecurityLevel != first.SecurityLevel
	})
}

// checkEvidenceFrom refuses evidence of kind sent after registration —
// for holder keys or an instance key — of another Kind than the
// instance registered with, from another platform or app than the
// instance's, or that the Policy refuses. The Kind is checked as well
// as the platform: another verifier for the same platform would skip
// the checks the instance's own makes, such as App Attest's counter.
func (p *Provider) checkEvidenceFrom(in Instance, kind string, ev VerifiedEvidence) error {
	if kind != in.Evidence.Kind {
		return fmt.Errorf("%w: %q evidence for an instance registered with %q", ErrEvidenceRejected, kind, in.Evidence.Kind)
	}
	if ev.Platform != in.Evidence.Platform {
		return fmt.Errorf("%w: evidence from %q for an instance on %q", ErrEvidenceRejected, ev.Platform, in.Evidence.Platform)
	}
	if ev.AppID != in.Evidence.AppID {
		return fmt.Errorf("%w: evidence from app %q for an instance of %q", ErrEvidenceRejected, ev.AppID, in.Evidence.AppID)
	}
	_, err := p.cfg.Policy.checkEvidence(ev.Platform, ev.AppVersion, ev.BootState, ev.DeviceLocked)
	return err
}

// activeInstance returns the instance with id, refusing one that isn't
// active, whose evidence Kind has no configured verifier, whose
// registration evidence the Policy no longer accepts, or whose
// registration verifier, an EvidenceRechecker, refuses it now
// (verdict). A suspended or revoked instance's keys' statuses are set
// first when a transition left them pending (completePending).
//
// When the Policy or the rechecker refuses the instance for another
// reason than its evidence's issuer revoking or suspending it, the
// request's instance key, if recorded for the instance, is rechecked
// too (instanceKeyIssuerVerdict), and its issuer's revocation or
// suspension wins: the key's evidence is a chain of its own, which can
// have certificates the registration's doesn't (Remote Key
// Provisioning's intermediates), so a refusal returning before the key
// is reached would otherwise hide its revocation.
func (p *Provider) activeInstance(ctx context.Context, id string, instanceKey crypto.PublicKey) (Instance, error) {
	in, err := p.getInstance(ctx, id)
	if err != nil {
		return Instance{}, err
	}
	stateErr := stateError(in.State)
	if stateErr != nil {
		p.completePending(ctx, in)
		if in.State != StateSuspended {
			return Instance{}, stateErr
		}
	}
	if err := p.enforceRevocationRules(ctx, in, ""); err != nil {
		return Instance{}, err
	}
	if stateErr != nil {
		return Instance{}, stateErr
	}
	v, err := p.verifierOf(in)
	if err != nil {
		return Instance{}, p.recheckRefused(ctx, in, err)
	}
	policyErr := p.cfg.Policy.checkInstance(in)
	var recheckErr error
	if r, ok := v.(EvidenceRechecker); ok {
		recheckErr = r.Recheck(ctx, in)
	}
	if (policyErr != nil || refusedEvidence(recheckErr)) && !issuerVerdict(recheckErr) {
		if keyErr := p.instanceKeyIssuerVerdict(ctx, in, v, instanceKey); keyErr != nil {
			return Instance{}, p.recheckRefused(ctx, in, recheckError("the instance key's evidence", ErrInstanceKeyExpired, keyErr))
		}
	}
	if err := p.verdict(ctx, in, policyErr, recheckErr, "the instance's registration evidence", ErrRegistrationExpired); err != nil {
		return Instance{}, err
	}
	if err := p.checkAttestationSigner(p.now()); err != nil {
		return Instance{}, err
	}
	return in, nil
}

// verifierOf returns the verifier of in's evidence Kind, refusing, by
// policy, an instance whose Kind no configured verifier checks: its
// evidence can't be rechecked, and attesting it unjudged would skip
// whatever its rechecks would have refused.
func (p *Provider) verifierOf(in Instance) (EvidenceVerifier, error) {
	v, ok := p.verifiers[in.Evidence.Kind]
	if !ok {
		return nil, fmt.Errorf("%w: the instance was registered with %q evidence, which no configured verifier checks", ErrPolicy, in.Evidence.Kind)
	}
	return v, nil
}

// judge acts on what the provider's own Policy (policyErr) and the
// instance's rechecker (recheck, nil when there's none) make of
// evidence the provider is about to rely on, what, and returns the
// error the request fails with. The rechecker runs whatever the
// Policy decided, and its verdict that the evidence's issuer revoked or
// suspended it wins, so the instance is revoked or suspended even when
// the Policy refuses it too; otherwise a Policy refusal is the one
// answered. Either refusal is acted on by recheckRefused, so
// Config.OnRecheckRefused hears of a Policy refusal as well; expired
// is the refusal a rechecker's fresh-evidence verdict becomes
// (recheckError).
func (p *Provider) judge(ctx context.Context, in Instance, policyErr error, recheck func() error, what string, expired error) error {
	var recheckErr error
	if recheck != nil {
		recheckErr = recheck()
	}
	return p.verdict(ctx, in, policyErr, recheckErr, what, expired)
}

// verdict is judge's decision once the rechecker has run: recheckErr is
// its outcome.
func (p *Provider) verdict(ctx context.Context, in Instance, policyErr, recheckErr error, what string, expired error) error {
	switch {
	case recheckErr != nil && (policyErr == nil || issuerVerdict(recheckErr)):
		return p.recheckRefused(ctx, in, recheckError(what, expired, recheckErr))
	case policyErr != nil:
		return p.recheckRefused(ctx, in, policyErr)
	}
	return nil
}

// instanceKeyIssuerVerdict rechecks pub, when it's an instance key
// recorded for in and in's verifier v is an InstanceKeyRechecker, and
// returns the rechecker's refusal when it's the key's evidence's issuer
// revoking or suspending it (issuerVerdict), nil otherwise: any other
// outcome, a key not recorded for in among them, leaves the request to
// the instance's own verdict.
func (p *Provider) instanceKeyIssuerVerdict(ctx context.Context, in Instance, v EvidenceVerifier, pub crypto.PublicKey) error {
	r, ok := v.(InstanceKeyRechecker)
	if !ok {
		return nil
	}
	key, err := marshalKey(pub)
	if err != nil {
		return nil
	}
	ik, err := p.deps.InstanceKeys.Get(ctx, key.thumbprint)
	if err != nil || ik.InstanceID != in.ID {
		return nil
	}
	if err := r.RecheckInstanceKey(ctx, in, ik); issuerVerdict(err) {
		return err
	}
	return nil
}

// issuerVerdict reports whether err refuses evidence its issuer has
// revoked or suspended.
func issuerVerdict(err error) bool {
	return errors.Is(err, ErrEvidenceRevoked) || errors.Is(err, ErrEvidenceSuspended)
}

// refusedEvidence reports whether err, a rechecker's, refuses the
// evidence, rather than failing to decide (ErrUnavailable) or being the
// provider's own failure.
func refusedEvidence(err error) bool {
	return errors.Is(err, ErrEvidenceRejected) || errors.Is(err, ErrPolicy)
}

// recheckError is a rechecker's err for what, wrapping expired too when
// err is a refusal fresh evidence would fix (ErrEvidenceExpired), so the
// request is refused as needing fresh evidence for what. A revocation
// or suspension verdict outranks it: fresh evidence doesn't undo that.
func recheckError(what string, expired, err error) error {
	if errors.Is(err, ErrEvidenceExpired) && errors.Is(err, ErrEvidenceRejected) &&
		!errors.Is(err, ErrEvidenceRevoked) && !errors.Is(err, ErrEvidenceSuspended) {
		return fmt.Errorf("walletprovider: rechecking %s: %w: %w", what, expired, err)
	}
	return fmt.Errorf("walletprovider: rechecking %s: %w", what, err)
}

// recheckRefused acts on err, an EvidenceRechecker's error for in, and
// returns the error the request fails with. A refusal for evidence its
// issuer has revoked or suspended revokes or suspends the instance
// first — through the transitions Revoke and Suspend make, so one
// racing an operator's Resume still ends with the instance revoked —
// and every refusal is reported to Config.OnRecheckRefused, even one
// whose transition failed. The transition isn't cut short by the
// request's cancellation: once begun, it sets the instance's key
// statuses too.
func (p *Provider) recheckRefused(ctx context.Context, in Instance, err error) error {
	if !errors.Is(err, ErrEvidenceRejected) && !errors.Is(err, ErrPolicy) {
		return err
	}
	var state State
	switch {
	case errors.Is(err, ErrEvidenceRevoked):
		state = StateRevoked
	case errors.Is(err, ErrEvidenceSuspended):
		state = StateSuspended
	}
	var terr error
	if state != "" {
		reason := fmt.Sprintf("%s automatically: %v", state, err)
		if terr = p.transition(context.WithoutCancel(ctx), in.ID, state, reason); errors.Is(terr, ErrInstanceRevoked) {
			terr = nil
		}
		if stored, gerr := p.getInstance(context.WithoutCancel(ctx), in.ID); gerr == nil {
			in = stored
		}
	}
	if p.cfg.OnRecheckRefused != nil {
		p.cfg.OnRecheckRefused(ctx, in, err)
	}
	if terr != nil {
		// The provider's own failure. Had the state been stored, the
		// instance's next request, refused for it, sets the statuses
		// (completePending); had it not, the next request rechecks,
		// and tries again.
		return fmt.Errorf("walletprovider: making the instance %s after its recheck refused it (%v): %w", state, err, terr)
	}
	return err
}

func (p *Provider) getInstance(ctx context.Context, id string) (Instance, error) {
	if id == "" {
		return Instance{}, ErrInstanceNotFound
	}
	in, err := p.deps.Instances.Get(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return Instance{}, ErrInstanceNotFound
	case err != nil:
		return Instance{}, fmt.Errorf("walletprovider: reading instance: %w", err)
	}
	return in, nil
}

// maxUpdateAttempts is how many times update retries a compare-and-swap
// another update beat.
const maxUpdateAttempts = 8

// update applies fn to the stored instance with id and stores the
// result, reading it again and retrying at once when a concurrent
// update changed it in between, up to maxUpdateAttempts times: a
// request's update. A transition's is updateForTransition. An error
// from fn stops it, unstored.
func (p *Provider) update(ctx context.Context, id string, fn func(*Instance) error) error {
	for range maxUpdateAttempts {
		if stored, err := p.tryUpdate(ctx, id, fn); stored || err != nil {
			return err
		}
	}
	return fmt.Errorf("walletprovider: updating instance: %w after %d attempts", ErrConflict, maxUpdateAttempts)
}

// tryUpdate is one of update's attempts: it reports false, with no
// error, when a concurrent update changed the instance first.
func (p *Provider) tryUpdate(ctx context.Context, id string, fn func(*Instance) error) (bool, error) {
	in, err := p.getInstance(ctx, id)
	if err != nil {
		return false, err
	}
	if err := fn(&in); err != nil {
		return false, err
	}
	switch err := p.deps.Instances.Update(ctx, in); {
	case err == nil:
		return true, nil
	case !errors.Is(err, ErrConflict):
		return false, fmt.Errorf("walletprovider: updating instance: %w", err)
	}
	return false, nil
}
