package issuer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/attestationstatus"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// StatusListAttestationStatus is an AttestationStatusChecker for key
// attestations whose "status" claim is a Token Status List reference
// (OID4VCI 1.0 Appendix D.1, draft-ietf-oauth-status-list): it fetches
// the Status List Token the claim names with Checker and refuses the
// attestation unless its entry is VALID. It checks an EUDI Wallet's
// key_storage_status claim (TS3 §2.3.2) the same way, and both when an
// attestation has both.
//
//	statusCache := statuslist.NewCache(statuslist.CacheOptions{}) // one for the process
//	...
//	AttestationStatus: issuer.StatusListAttestationStatus{
//		Checker: statuslist.Checker{
//			Roots:   walletProviderRoots,
//			Options: statuslist.VerifyOptions{Revocation: certrevocation.CRLs{...}, Age: oid4vci.MaxAge(15 * time.Minute)},
//			Cache:   statusCache,
//		},
//		RequireStatus: true,
//	},
//
// The Status List Token's signer is bound to the attestation's, so
// that under roots several Wallet Providers share none can decide
// another's attestations: by default the list must be signed with the
// very key that signed the attestation (VerifiedKeyAttestation's
// SignerKey; draft-ietf-oauth-status-list §11.3's same-key
// arrangement). ListSignerUnderAttesterCA widens that to a list signed
// under the CA that issued the attestation's signing certificate. The
// attestation's iss doesn't bind the list: it's whatever its signer
// wrote (see AttestationStatusChecker).
//
// What the Wallet sees: an attestation whose status is anything but
// VALID (INVALID, SUSPENDED or an application-specific value), whose
// status claim can't be read, whose key_storage_status is past its exp
// (the Wallet Provider no longer keeps it up to date), or that has
// neither claim where RequireStatus requires one, is refused with an
// error wrapping
// ErrKeyAttestationRevoked — invalid_proof for a Credential Request,
// and a denied deferred transaction. A status that can't be determined
// — a list that couldn't be fetched, whose signature, signer or
// freshness doesn't verify, or signed by someone the binding refuses —
// is any other error: a server error the Wallet retries, and a deferred
// transaction left pending (ErrDeferredAttestationStatusUnknown).
//
// Checker.Fetcher connects only to public https addresses, so an
// attestation's status uri can't point the issuer at its own network;
// New refuses one that isn't HardenedForProduction under
// AssuranceProduction (see CheckConfiguration).
type StatusListAttestationStatus struct {
	// Checker fetches and verifies each Status List Token, with its
	// Fetcher, Roots (REQUIRED: the anchors of the Wallet Providers'
	// status list signers), Options and Cache. Leave Options.Issuer,
	// IssuerKey and UnboundSigner unset: each check binds the list's
	// signer to the attestation's itself, and New refuses a Checker
	// setting them. Options.LeafPolicy still applies to every signer.
	// Options.Age (an oid4vci.AgeLimit) bounds how long ago a list
	// may have been signed: oid4vci.MaxAge above the Wallet Provider's
	// re-signing interval, or oid4vci.AnyAge() to leave freshness to the
	// list's signed exp and the statuslist defaults; New refuses a
	// Checker leaving it unset under AssuranceProduction. Share one
	// statuslist.Cache across the process, so a Wallet Provider's list
	// is fetched once per its ttl rather than once per Credential
	// Request.
	Checker statuslist.Checker

	// RequireStatus refuses a key attestation with neither a status nor
	// a key_storage_status claim: one its Wallet Provider couldn't revoke
	// before it expires. Unset, such an attestation passes.
	RequireStatus bool

	// ListSignerUnderAttesterCA also accepts a Status List Token whose
	// signer's verified path passes through the CA that issued the
	// attestation's signing certificate — the x5c header's second
	// certificate, or that CA certified again under the same subject
	// and key — for a Wallet Provider that signs its lists with a
	// certificate of their own. Set it only where that CA is a single
	// Wallet Provider's: a CA issuing certificates to several would let
	// each decide the others' attestations. An attestation verified by
	// key alone, or whose x5c is its leaf alone, still needs a list
	// signed with its own key.
	ListSignerUnderAttesterCA bool
}

// CheckAttestationStatus implements AttestationStatusChecker.
func (s StatusListAttestationStatus) CheckAttestationStatus(ctx context.Context, a VerifiedKeyAttestation) error {
	policy, attested := s.policy(), attestationstatus.Attestation{
		Status: a.Claims.Status, HasStatus: a.Claims.Status != nil,
		SignerKey: a.SignerKey, SignerCertificates: a.SignerCertificates,
	}
	storage := a.Claims.KeyStorageStatus
	if storage == nil {
		return policy.Check(ctx, attested, ErrKeyAttestationRevoked)
	}
	policy.RequireStatus = false // key_storage_status is one
	err := policy.Check(ctx, attested, ErrKeyAttestationRevoked)
	if errors.Is(err, ErrKeyAttestationRevoked) {
		return err
	}
	// A refusal is final, so it comes before a status that couldn't be
	// determined.
	if storageErr := s.checkKeyStorage(ctx, policy, attested, *storage); err == nil || errors.Is(storageErr, ErrKeyAttestationRevoked) {
		return storageErr
	}
	return err
}

// checkKeyStorage checks storage, the key_storage_status of attested.
func (s StatusListAttestationStatus) checkKeyStorage(ctx context.Context, policy attestationstatus.Policy, attested attestationstatus.Attestation, storage attestation.KeyStorageStatus) error {
	if storage.ExpiresAt != nil && !clocks.Now(s.Checker.Options.Clock).Before(*storage.ExpiresAt) {
		return fmt.Errorf("%w: key_storage_status: the Wallet Provider kept it up to date only until %s", ErrKeyAttestationRevoked, storage.ExpiresAt.UTC().Format(time.RFC3339))
	}
	attested.Status, attested.HasStatus = storage.Status, true
	if err := policy.Check(ctx, attested, ErrKeyAttestationRevoked); err != nil {
		return fmt.Errorf("key_storage_status: %w", err)
	}
	return nil
}

// CheckConfiguration implements ConfigurationCheck: New refuses a
// Checker without Roots, setting Options.Issuer, IssuerKey or
// UnboundSigner, or with a negative Options.Age. Under
// AssuranceProduction it also refuses a Checker.Fetcher that isn't
// HardenedForProduction, a nil Options.Revocation
// (certrevocation.NoCheck{} declines checking the list signers'
// certificates explicitly), an unset Options.Age (oid4vci.AnyAge()
// declines bounding a list's age explicitly), and a nil Cache: without
// one, every Credential Request a Wallet sends has the issuer fetch its
// Wallet Provider's list again, whatever the list's ttl says.
func (s StatusListAttestationStatus) CheckConfiguration(assurance AssuranceLevel) error {
	if err := s.policy().Validate(assurance == AssuranceProduction); err != nil {
		return fmt.Errorf("StatusListAttestationStatus: %w", err)
	}
	return nil
}

func (s StatusListAttestationStatus) policy() attestationstatus.Policy {
	return attestationstatus.Policy{Checker: s.Checker, RequireStatus: s.RequireStatus, ListSignerUnderAttesterCA: s.ListSignerUnderAttesterCA}
}
