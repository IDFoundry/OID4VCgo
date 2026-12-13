package walletprovider

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
)

// RegisterRequest asks to register a wallet instance.
type RegisterRequest struct {
	// Challenge is a challenge issued for PurposeRegistration, which the
	// evidence is bound to.
	Challenge string

	// RegistrationKey is the registration key, which signs the
	// instance's requests (SignRequest): P-256 or Ed25519. It is never
	// an instance key.
	RegistrationKey crypto.PublicKey

	// Evidence is the platform evidence for the registration key.
	// REQUIRED.
	Evidence Evidence
}

// Register registers a wallet instance: it consumes the challenge,
// verifies the evidence with the EvidenceVerifier for its Kind,
// requires it to vouch for the registration key, applies the Policy,
// and stores the instance, active. The instance has no status list
// index of its own: each of its instance keys gets one
// (WalletAttestation). It refuses a registration key that's already
// registered, or recorded as an instance key, and evidence whose
// credential (VerifiedEvidence.CredentialID: an App Attest key) another
// instance registered with, with ErrInstanceKeyRegistered
// (InstanceStore.Create enforces both registrations, atomically): one
// App Attest key is one instance, as Apple asks a server to refuse a
// key ID it has seen. If the shared rule store fails after Create, Register
// returns the error and revokes the unacknowledged registration. A new
// enrollment then needs a fresh registration key. If the verifier recorded
// a platform credential ID, that credential must also be new.
func (p *Provider) Register(ctx context.Context, req RegisterRequest) (out Instance, outcomeErr error) {
	defer func() { p.deps.Audit.Emit(ctx, "provider.register", out.ID, p.now(), 0, outcomeErr == nil) }()
	key, err := marshalKey(req.RegistrationKey)
	if err != nil {
		return Instance{}, err
	}
	if req.Evidence.Kind == "" || len(req.Evidence.Data) == 0 {
		return Instance{}, ErrEvidenceRequired
	}
	challenge, err := p.consumeChallenge(ctx, req.Challenge, PurposeRegistration)
	if err != nil {
		return Instance{}, err
	}
	ev, err := p.verify(ctx, EvidenceInput{
		Evidence: req.Evidence, Challenge: challenge, Purpose: PurposeRegistration,
		Keys: []crypto.PublicKey{req.RegistrationKey},
	})
	if err != nil {
		return Instance{}, err
	}
	attested, ok := attestedKey(ev.Keys, req.RegistrationKey)
	if !ok {
		return Instance{}, fmt.Errorf("%w: the evidence doesn't vouch for the registration key", ErrEvidenceRejected)
	}
	switch _, err := p.deps.InstanceKeys.Get(ctx, key.thumbprint); {
	case err == nil:
		return Instance{}, fmt.Errorf("%w: the registration key is an instance key", ErrInstanceKeyRegistered)
	case !errors.Is(err, ErrNotFound):
		return Instance{}, fmt.Errorf("walletprovider: reading instance key: %w", err)
	}

	now := p.now()
	in := Instance{
		KeyThumbprint: key.thumbprint, Key: key.json,
		Evidence: EvidenceSummary{
			Kind: req.Evidence.Kind, Platform: ev.Platform,
			SecurityLevel: attested.SecurityLevel, Binding: attested.Binding,
			AppID: ev.AppID, AppVersion: ev.AppVersion, BootState: ev.BootState, DeviceLocked: ev.DeviceLocked,
		},
		Credential: slices.Clone(ev.Credential), CredentialID: ev.CredentialID, EvidenceFacts: slices.Clone(ev.Facts),
		State: StateActive, KeyStatusesFor: StateActive, CreatedAt: now, LastSeenAt: now, AttestationExpiryBound: now,
	}
	if ev.Counter != nil {
		in.Counter = *ev.Counter
	}
	if err := p.cfg.Policy.checkInstance(in); err != nil {
		return Instance{}, err
	}
	if err := p.enforceRevocationRules(ctx, in, ""); err != nil {
		return Instance{}, err
	}
	if in.ID, err = randomID(p.deps.Random); err != nil {
		return Instance{}, err
	}
	if err := p.deps.Instances.Create(ctx, in); err != nil {
		// A random 128-bit ID doesn't collide: an existing record is
		// one with the same registration key or credential.
		if errors.Is(err, ErrExists) {
			return Instance{}, fmt.Errorf("%w: the registration key, or the evidence's credential, is another instance's", ErrInstanceKeyRegistered)
		}
		return Instance{}, fmt.Errorf("walletprovider: storing the instance: %w", err)
	}
	in.Revision = 1
	// A shared rule can be installed while Create is in progress, after a
	// revocation job has already passed the new ID.
	if err := p.enforceRevocationRules(ctx, in, StateRevoked); err != nil {
		return Instance{}, err
	}
	return in, nil
}

// verify runs the EvidenceVerifier for in.Evidence's Kind and checks
// what it returns is well-formed: a platform, and only keys it was
// asked about, each with a security level and binding.
func (p *Provider) verify(ctx context.Context, in EvidenceInput) (VerifiedEvidence, error) {
	v, ok := p.verifiers[in.Evidence.Kind]
	if !ok {
		return VerifiedEvidence{}, fmt.Errorf("%w: %q", ErrEvidenceKind, in.Evidence.Kind)
	}
	ev, err := v.Verify(ctx, in)
	switch {
	case errors.Is(err, ErrUnavailable):
		return VerifiedEvidence{}, fmt.Errorf("walletprovider: verifying %q evidence: %w", in.Evidence.Kind, err)
	case err != nil:
		return VerifiedEvidence{}, fmt.Errorf("%w: %w", ErrEvidenceRejected, err)
	}
	if ev.DevelopmentOnly && p.cfg.Assurance == AssuranceProduction {
		return VerifiedEvidence{}, fmt.Errorf("%w: verifier returned development-only evidence", ErrEvidenceRejected)
	}
	if ev.Platform == "" {
		return VerifiedEvidence{}, fmt.Errorf("walletprovider: the %q verifier reported no platform", in.Evidence.Kind)
	}
	for _, k := range ev.Keys {
		switch {
		case !slices.ContainsFunc(in.Keys, func(want crypto.PublicKey) bool { return certchain.SameKey(want, k.Key) }):
			return VerifiedEvidence{}, fmt.Errorf("walletprovider: the %q verifier reported a key it wasn't asked about", in.Evidence.Kind)
		case k.SecurityLevel == "":
			return VerifiedEvidence{}, fmt.Errorf("walletprovider: the %q verifier reported a key without a security level", in.Evidence.Kind)
		case k.Binding != KeyBindingAttested && k.Binding != KeyBindingAppAssertion:
			return VerifiedEvidence{}, fmt.Errorf("walletprovider: the %q verifier reported a key with binding %q", in.Evidence.Kind, k.Binding)
		}
	}
	return ev, nil
}

// attestedKey returns the entry of keys for pub.
func attestedKey(keys []AttestedKey, pub crypto.PublicKey) (AttestedKey, bool) {
	i := slices.IndexFunc(keys, func(k AttestedKey) bool { return certchain.SameKey(k.Key, pub) })
	if i < 0 {
		return AttestedKey{}, false
	}
	return keys[i], true
}

type marshaledKey struct {
	jwk        jwk.JWK
	json       json.RawMessage
	thumbprint string
}

// marshalKey encodes pub as a public JWK and its thumbprint, refusing a
// key other than the P-256 and Ed25519 keys a wallet signs with.
func marshalKey(pub crypto.PublicKey) (marshaledKey, error) {
	if pub == nil {
		return marshaledKey{}, fmt.Errorf("%w: a key is required", ErrInvalidRequest)
	}
	if _, err := certchain.SignerKeyIsEdDSA(pub); err != nil {
		return marshaledKey{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	k, err := jwk.Marshal(pub)
	if err != nil {
		return marshaledKey{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	raw, err := json.Marshal(k)
	if err != nil {
		return marshaledKey{}, fmt.Errorf("walletprovider: marshal jwk: %w", err)
	}
	thumbprint, err := k.Thumbprint()
	if err != nil {
		return marshaledKey{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return marshaledKey{jwk: k, json: raw, thumbprint: thumbprint}, nil
}

// randomID returns 16 random bytes, base64url.
func randomID(r io.Reader) (string, error) {
	raw := make([]byte, 16)
	if _, err := io.ReadFull(r, raw); err != nil {
		return "", fmt.Errorf("walletprovider: generating an ID: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
