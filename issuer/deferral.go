package issuer

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// transactionIDEntropyBytes sets how much randomness backs a
// transaction_id: 256 bits, like a notification_id.
const transactionIDEntropyBytes = 32

// Deferral asks RequestCredential to defer issuance — see
// CredentialRequest.Defer.
type Deferral struct {
	// Reference is the deployment's own handle for the business
	// process that will decide the request — kept on the
	// DeferredTransactionRecord, never sent to the Wallet.
	Reference string
}

// ErrDeferredKeyAttestation is returned, wrapped with the reason, by
// IssueDeferredCredential when a key attestation that attested the
// transaction's binding keys no longer verifies (it has expired, been
// revoked, or lost its trust): the transaction is denied instead of
// issued, and the Wallet's next poll receives credential_request_denied
// (§9.3).
var ErrDeferredKeyAttestation = errors.New("issuer: a key attestation behind the deferred transaction is no longer valid")

// ErrDeferredAttestationStatusUnknown is returned, wrapped with the
// reason, by IssueDeferredCredential when a key attestation's validity
// couldn't be decided now, and none is known to be invalid:
// Dependencies.AttestationStatus returned an error that didn't wrap
// ErrKeyAttestationRevoked (a Status List that couldn't be fetched,
// say), or Dependencies.AttestationVerifier one saying the signer's
// certificate revocation couldn't be decided (see AttestationVerifier).
// The transaction stays pending, so it can be issued once the status
// can be checked again, or denied with DenyDeferredCredential. Until
// then it waits at most Limits.DeferredTransactionLifetime, when it
// expires, or the attestation's exp, after which a re-check denies it.
var ErrDeferredAttestationStatusUnknown = errors.New("issuer: a key attestation behind the deferred transaction has a status that can't be checked now")

// ErrDeferredProofKey is returned, wrapped with the reason, by
// IssueDeferredCredential when a binding key a jwt proof conveyed by
// kid or x5c (DeferredTransactionRecord.ProofKeyHeaders) no longer
// resolves through Dependencies.ProofBindingKeys: its certificate has
// expired or been revoked, or is no longer trusted. The transaction is
// denied instead of issued, as for ErrDeferredKeyAttestation.
var ErrDeferredProofKey = errors.New("issuer: a proof key behind the deferred transaction is no longer trusted")

// ErrDeferredProofKeyTrustUnknown is returned, wrapped with the reason,
// by IssueDeferredCredential when whether a binding key a jwt proof
// conveyed by kid or x5c is still trusted couldn't be decided now (its
// certificate's revocation, or a resolver's ErrProofKeyTrustUndecided:
// see ProofBindingKeyResolver), and none is known not to be. The
// transaction stays pending, as for ErrDeferredAttestationStatusUnknown.
var ErrDeferredProofKeyTrustUnknown = errors.New("issuer: the trust of a proof key behind the deferred transaction can't be decided now")

// ErrDeferredProofPolicy is returned, wrapped with the reason, by
// IssueDeferredCredential when the transaction's binding keys don't
// meet what its credential configuration requires of them now, after
// the configuration has changed: a key is for an algorithm the proof
// type it arrived under no longer takes, that proof type now has
// key_attestations_required the transaction's key attestations don't
// meet, or keys that arrived by jwt proofs without a key attestation
// find the jwt proof type no longer supported. The transaction is
// denied instead of issued, as for ErrDeferredKeyAttestation.
var ErrDeferredProofPolicy = errors.New("issuer: the deferred transaction's keys don't meet what its credential configuration requires now")

// ErrDeferredTransactionResolved is returned by IssueDeferredCredential
// and DenyDeferredCredential for a transaction that isn't pending any
// more: already issued, denied or expired.
var ErrDeferredTransactionResolved = errors.New("issuer: the deferred transaction is no longer pending")

// requireDeferral checks this Issuer can defer auth's request when it
// asks for deferral (d isn't nil): it has a Deferred Credential
// Endpoint to poll and a store for the transactions, and auth has a
// Subject to bind the transaction to.
func (iss *Issuer) requireDeferral(auth AuthorizedRequest, d *Deferral) error {
	if d == nil {
		return nil
	}
	if iss.cfg.Endpoints.DeferredCredential.IsZero() || iss.deps.DeferredTransactions == nil {
		return fmt.Errorf("issuer: request credential: deferral needs Endpoints.DeferredCredential and Dependencies.DeferredTransactions")
	}
	if auth.Subject == "" {
		return fmt.Errorf("issuer: request credential: deferral needs AuthorizedRequest.Subject to bind the transaction to")
	}
	return nil
}

// startDeferral saves a pending transaction for a checked request for
// configID, by credential_identifier identifier ("" for one by
// credential_configuration_id), whose proofs were of proofType, and
// returns the Credential Response that tells the Wallet to poll for it.
func (iss *Issuer) startDeferral(ctx context.Context, auth AuthorizedRequest, configID, identifier, proofType string, keys []resolvedKey, d Deferral) (oid4vci.CredentialResponse, error) {
	raw := make([]byte, transactionIDEntropyBytes)
	if _, err := io.ReadFull(iss.deps.Random, raw); err != nil {
		return oid4vci.CredentialResponse{}, fmt.Errorf("issuer: request credential: transaction_id: %w", err)
	}
	transactionID := base64.RawURLEncoding.EncodeToString(raw)
	bindingKeys := make([]json.RawMessage, len(keys))
	var keyAttestations []string
	var proofKeyHeaders []json.RawMessage
	for i, k := range keys {
		bindingKeys[i] = k.JWKRaw
		if k.KeyAttestation != "" && !slices.Contains(keyAttestations, k.KeyAttestation) {
			keyAttestations = append(keyAttestations, k.KeyAttestation)
		}
		if k.ProofKeyHeader != nil {
			if proofKeyHeaders == nil {
				proofKeyHeaders = make([]json.RawMessage, len(keys))
			}
			proofKeyHeaders[i] = k.ProofKeyHeader
		}
	}
	record := DeferredTransactionRecord{
		Owner: iss.storeOwner(), AuthorizationServer: iss.authorizationServerID(auth.AuthorizationServer),
		ClientID: auth.ClientID(), Subject: auth.Subject, Status: DeferredTransactionPending,
		CredentialConfigurationID: configID, CredentialIdentifier: identifier,
		RequestedByConfigurationID: identifier == "",
		BindingKeys:                bindingKeys, Reference: d.Reference,
		ExpiresAt:       iss.deps.Clock.Now().Add(iss.cfg.Limits.DeferredTransactionLifetime),
		KeyAttestations: keyAttestations, ProofKeyHeaders: proofKeyHeaders,
	}
	if keyAttestations != nil {
		record.KeyAttestationProofType = proofType
	}
	if err := iss.deps.DeferredTransactions.Create(ctx, transactionID, record); err != nil {
		return oid4vci.CredentialResponse{}, fmt.Errorf("issuer: request credential: save deferred transaction: %w", err)
	}
	if err := iss.checkGrantKept(&iss.deferredOwner, iss.deps.DeferredTransactions, record.grantBinding(), func() (grantBinding, error) {
		saved, err := iss.deps.DeferredTransactions.Get(ctx, transactionID)
		return saved.grantBinding(), err
	}); err != nil {
		// Only return a transaction ID after confirming its stored grant.
		return oid4vci.CredentialResponse{}, fmt.Errorf("issuer: request credential: save deferred transaction: %w", err)
	}
	return oid4vci.CredentialResponse{
		TransactionID: transactionID,
		Interval:      pollIntervalSeconds(iss.cfg.Limits.DeferredIssuancePollInterval),
	}, nil
}

// DeferredIssuance is what IssueDeferredCredential issues: the
// Credential content, as a CredentialRequest's SDJWTClaims, MdocClaims,
// PerCredential and PerBatch would give it for an immediate issuance.
type DeferredIssuance struct {
	SDJWTClaims   *sdjwtvc.Claims
	MdocClaims    *mdoc.Claims
	PerCredential func(ctx context.Context, instance *CredentialInstance) error
	PerBatch      func(ctx context.Context, batch []*CredentialInstance) error

	// NotificationReference is the issuer's optional handle for this
	// issuance or batch, stored in NotificationRecord.Reference. A resolver
	// may explicitly reuse the pending transaction's Deferral.Reference.
	NotificationReference string
}

// IssueDeferredCredential resolves the pending transaction
// transactionID by issuing its Credentials: one per binding key its
// request's proofs established, built from content, exactly as
// RequestCredential would have issued them. It issues a notification_id
// bound to the transaction's client when Endpoints.Notification is set.
// The Wallet's next poll of the Deferred Credential Endpoint receives
// them. It returns ErrDeferredTransactionResolved for a transaction
// that isn't pending, and an error wrapping ErrDeferredTransactionUnknown
// for an unknown one, or one another Credential Issuer sharing the
// store created (DeferredTransactionRecord.Owner).
//
// Supply claims narrowed to the original grant. Save the authorized claim
// paths or narrowed data with the application's deferral reference at Prepare
// time. The deferred transaction stores the configuration and binding keys;
// it does not store the original claim selection.
//
// The key attestations the transaction's request carried
// (DeferredTransactionRecord.KeyAttestations) are verified again first,
// as of now: one that has expired, been revoked
// (ErrKeyAttestationRevoked, or certrevocation.ErrRevoked for its
// signer's certificate) or is no longer trusted denies the
// transaction, and IssueDeferredCredential returns
// ErrDeferredKeyAttestation, wrapped with the reason. Every one is
// checked: only when none is invalid does one whose status, or whose
// signer's revocation, can't be checked now leave the transaction
// pending, with ErrDeferredAttestationStatusUnknown. A key attestation's exp is when
// its keys expire too (Appendix D.1), so a Wallet Provider's must
// outlast the time a deferred transaction waits for its decision.
//
// A binding key a jwt proof conveyed by kid or x5c
// (DeferredTransactionRecord.ProofKeyHeaders) is resolved again with
// Dependencies.ProofBindingKeys the same way: one that no longer
// resolves to that key (its certificate expired, revoked or no longer
// trusted) denies the transaction, with ErrDeferredProofKey, and one
// whose trust can't be decided now leaves it pending, with
// ErrDeferredProofKeyTrustUnknown, unless another check denies it.
//
// The binding keys are also held to the credential configuration as it
// is now, as a Credential Request's would be, so a configuration
// changed since the request was deferred applies to the transaction:
// each key must be for an algorithm the proof type it arrived under
// takes, and, where that proof type now has key_attestations_required,
// be attested by one of the transaction's key attestations, each
// asserting a level it accepts. The proof type is the key attestations'
// (DeferredTransactionRecord.KeyAttestationProofType), or jwt for keys
// that arrived without one, which the configuration must still take. A
// transaction that doesn't meet them is denied, with
// ErrDeferredProofPolicy, so tightening a proof type, to require
// hardware-backed keys say, reaches the transactions already pending.
//
// Concurrent calls for one transaction may each build Credentials, and
// run content.PerCredential and PerBatch for them, but only the first
// to finish saves them; the others return
// ErrDeferredTransactionResolved, and anything their PerCredential or
// PerBatch reserved is unused.
func (iss *Issuer) IssueDeferredCredential(ctx context.Context, transactionID string, content DeferredIssuance) error {
	clientID, err := iss.issueDeferredCredential(ctx, transactionID, content)
	iss.audit(ctx, AuditEventIssueDeferredCredential, clientID, err)
	return err
}

func (iss *Issuer) issueDeferredCredential(ctx context.Context, transactionID string, content DeferredIssuance) (string, error) {
	record, err := iss.pendingDeferredTransaction(ctx, transactionID)
	if err != nil {
		return "", err
	}
	cc, ok := iss.cfg.CredentialConfigurationsSupported[record.CredentialConfigurationID]
	if !ok || len(record.BindingKeys) == 0 {
		return record.ClientID, fmt.Errorf("issuer: issue deferred credential: the transaction wasn't created by a deferred Credential Request")
	}
	if err := iss.checkCredentialSigner(cc); err != nil {
		return record.ClientID, err
	}
	keys, err := deferredBindingKeys(record)
	if err != nil {
		return record.ClientID, err
	}
	if err := iss.recheckOrDeny(ctx, transactionID, cc, record, keys); err != nil {
		return record.ClientID, err
	}
	credentials, err := iss.issueBatch(ctx, cc, CredentialRequest{
		SDJWTClaims: content.SDJWTClaims, MdocClaims: content.MdocClaims,
		PerCredential: content.PerCredential, PerBatch: content.PerBatch,
	}, keys)
	if err != nil {
		return record.ClientID, err
	}
	// Bound to the transaction's client (none for one with none) and
	// subject, as an immediate issuance's is: a client_id alone names a
	// whole wallet solution under HAIP, not one holder. Its access token
	// was checked, audience included, when the transaction was created.
	notificationID, err := iss.notificationIDFor(ctx, NotificationRecord{
		AuthorizationServer: record.AuthorizationServer, ClientID: record.ClientID,
		Subject: record.Subject, Reference: content.NotificationReference,
	})
	if err != nil {
		return record.ClientID, fmt.Errorf("issuer: issue deferred credential: %w", err)
	}
	return record.ClientID, iss.saveDeferredIssued(ctx, transactionID, credentials, notificationID)
}

// deferredBindingKeys parses record's BindingKeys.
func deferredBindingKeys(record DeferredTransactionRecord) ([]resolvedKey, error) {
	keys := make([]resolvedKey, len(record.BindingKeys))
	for i, raw := range record.BindingKeys {
		pub, err := jwk.ParsePublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("issuer: issue deferred credential: binding key %d: %w", i, err)
		}
		keys[i] = resolvedKey{Public: pub, JWKRaw: raw}
	}
	return keys, nil
}

// recheckOrDeny runs recheckDeferredTrust for transactionID, denying
// the transaction when a key is no longer trusted, and returns its
// error, if any.
func (iss *Issuer) recheckOrDeny(ctx context.Context, transactionID string, cc CredentialConfiguration, record DeferredTransactionRecord, keys []resolvedKey) error {
	err := iss.recheckDeferredTrust(ctx, cc, record, keys)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrDeferredKeyAttestation) && !errors.Is(err, ErrDeferredProofKey) && !errors.Is(err, ErrDeferredProofPolicy) {
		return fmt.Errorf("issuer: issue deferred credential: %w", err)
	}
	if _, denyErr := iss.denyPending(ctx, transactionID); denyErr != nil {
		return denyErr
	}
	return fmt.Errorf("issuer: issue deferred credential: %w", err)
}

// saveDeferredIssued marks transactionID issued with credentials and
// notificationID if it's still pending, restarting its lifetime when
// it has one.
func (iss *Issuer) saveDeferredIssued(ctx context.Context, transactionID string, credentials []oid4vci.IssuedCredential, notificationID string) error {
	return iss.deps.DeferredTransactions.Update(ctx, transactionID, func(cur *DeferredTransactionRecord) error {
		if err := iss.checkPending(*cur); err != nil {
			return err
		}
		cur.Status, cur.Credentials, cur.NotificationID = DeferredTransactionIssued, credentials, notificationID
		if !cur.ExpiresAt.IsZero() {
			cur.ExpiresAt = iss.deps.Clock.Now().Add(iss.cfg.Limits.DeferredTransactionLifetime)
		}
		return nil
	})
}

// DenyDeferredCredential resolves the pending transaction
// transactionID by refusing it: the Wallet's next poll receives
// credential_request_denied (§9.3). It returns
// ErrDeferredTransactionResolved for a transaction that isn't pending.
func (iss *Issuer) DenyDeferredCredential(ctx context.Context, transactionID string) error {
	var clientID string
	err := iss.requireDeferredStore()
	if err == nil {
		clientID, err = iss.denyPending(ctx, transactionID)
	}
	iss.audit(ctx, AuditEventDenyDeferredCredential, clientID, err)
	return err
}

// denyPending marks the pending transaction transactionID denied, and
// returns its client. It returns ErrDeferredTransactionResolved for a
// transaction that isn't pending.
func (iss *Issuer) denyPending(ctx context.Context, transactionID string) (string, error) {
	var clientID string
	err := iss.deps.DeferredTransactions.Update(ctx, transactionID, func(cur *DeferredTransactionRecord) error {
		clientID = cur.ClientID
		if err := iss.checkPending(*cur); err != nil {
			return err
		}
		cur.Status = DeferredTransactionDenied
		return nil
	})
	return clientID, err
}

// recheckDeferredTrust checks again, as of now, what record's binding
// keys were trusted through: its key attestations
// (recheckKeyAttestations) and the keys Dependencies.ProofBindingKeys
// resolved (recheckProofKeys), and that the keys meet cc as it is now
// (checkDeferredProofPolicy). keys are record's BindingKeys, parsed. A
// key no longer trusted, or no longer meeting cc, returns an error
// wrapping ErrDeferredKeyAttestation, ErrDeferredProofPolicy or
// ErrDeferredProofKey, which denies the transaction, even when another
// check couldn't be decided; only when none is untrusted does one that
// couldn't be decided return an error wrapping
// ErrDeferredAttestationStatusUnknown or ErrDeferredProofKeyTrustUnknown,
// leaving the transaction pending.
func (iss *Issuer) recheckDeferredTrust(ctx context.Context, cc CredentialConfiguration, record DeferredTransactionRecord, keys []resolvedKey) error {
	verified, attestations := iss.recheckKeyAttestations(ctx, cc, record)
	if attestations != nil && !errors.Is(attestations, ErrDeferredAttestationStatusUnknown) {
		return fmt.Errorf("%w: %w", ErrDeferredKeyAttestation, attestations)
	}
	if err := checkDeferredProofPolicy(cc, record, keys, verified); err != nil {
		return fmt.Errorf("%w: %w", ErrDeferredProofPolicy, err)
	}
	proofKeys := iss.recheckProofKeys(ctx, record, keys)
	if proofKeys != nil && !errors.Is(proofKeys, ErrDeferredProofKeyTrustUnknown) {
		return proofKeys
	}
	if err := errors.Join(attestations, proofKeys); err != nil {
		return err
	}
	for i := range keys {
		for _, v := range verified {
			if matches, _ := v.Claims.KeyAttested(keys[i].Public); matches {
				keys[i].verifiedAttestation = v
				break
			}
		}
	}
	return nil
}

// recheckProofKeys resolves again, as of now, each binding key a jwt
// proof conveyed by kid or x5c (record.ProofKeyHeaders) with
// Dependencies.ProofBindingKeys — an X5CProofBindingKeyResolver checks
// the chain, its LeafPolicy and its Revocation again — and requires the
// key it resolves to still be that binding key. A key that no longer
// resolves returns an error wrapping ErrDeferredProofKey; one whose
// trust can't be decided now (trustUndecided), and none no longer
// resolving, one wrapping ErrDeferredProofKeyTrustUnknown.
func (iss *Issuer) recheckProofKeys(ctx context.Context, record DeferredTransactionRecord, keys []resolvedKey) error {
	if len(record.ProofKeyHeaders) == 0 {
		return nil
	}
	if len(record.ProofKeyHeaders) != len(keys) {
		return fmt.Errorf("%w: the transaction has %d proof key headers for %d binding keys", ErrDeferredProofKey, len(record.ProofKeyHeaders), len(keys))
	}
	if iss.deps.ProofBindingKeys == nil {
		return fmt.Errorf("%w: this issuer has no Dependencies.ProofBindingKeys to resolve them with", ErrDeferredProofKey)
	}
	ctx = certchain.WithTime(ctx, iss.deps.Clock.Now())
	var undecided error
	for i, raw := range record.ProofKeyHeaders {
		keyUndecided, err := iss.recheckProofKey(ctx, i, raw, keys[i])
		if err != nil {
			return err
		}
		if undecided == nil {
			undecided = keyUndecided
		}
	}
	return undecided
}

// recheckProofKey resolves the i-th binding key's proof key header raw
// again, as recheckProofKeys does. It returns, as undecided, an error
// wrapping ErrDeferredProofKeyTrustUnknown when the key's trust can't
// be decided now, and, as err, one wrapping ErrDeferredProofKey when it
// no longer resolves to key; both nil for a key conveyed otherwise
// (raw null or empty), or still trusted.
func (iss *Issuer) recheckProofKey(ctx context.Context, i int, raw json.RawMessage, key resolvedKey) (undecided, err error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil // a key conveyed by jwk, or attested
	}
	var header map[string]any
	if err := strictjson.Unmarshal(raw, &header); err != nil || header == nil {
		return nil, fmt.Errorf("%w: binding key %d: proof key header isn't a JSON object: %w", ErrDeferredProofKey, i, err)
	}
	pub, _, err := iss.deps.ProofBindingKeys.ResolveProofBindingKey(ctx, header)
	if err != nil && trustUndecided(err) {
		return fmt.Errorf("%w: binding key %d: %w", ErrDeferredProofKeyTrustUnknown, i, err), nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: binding key %d: %w", ErrDeferredProofKey, i, err)
	}
	if !sameKey(pub, key.Public) {
		return nil, fmt.Errorf("%w: binding key %d: its proof's header now resolves to another key", ErrDeferredProofKey, i)
	}
	return nil, nil
}

// sameKey reports whether a and b are one public key, by their JWKs.
func sameKey(a, b crypto.PublicKey) bool {
	ja, errA := publicJWK(a)
	jb, errB := publicJWK(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// recheckKeyAttestations verifies record's KeyAttestations again, as of
// now: each one's signature against the key
// Dependencies.AttestationVerifier resolves, by an algorithm the proof
// type they arrived under accepts (attestationAlgs), its exp, and its status
// (checkAttestationStatus). The request-time checks of freshness
// (nonce, iat) and of the proofs themselves aren't repeated: they were
// met when the transaction was created.
//
// Every attestation is checked, so one no longer valid denies the
// transaction even after another whose status, or signer's trust,
// can't be decided now (trustUndecided), which alone wraps
// ErrDeferredAttestationStatusUnknown.
//
// It returns each attestation's claims, at its index in
// record.KeyAttestations, once its signature and status check out, and
// nil for one that couldn't be decided.
func (iss *Issuer) recheckKeyAttestations(ctx context.Context, cc CredentialConfiguration, record DeferredTransactionRecord) ([]*VerifiedKeyAttestation, error) {
	if len(record.KeyAttestations) == 0 {
		return nil, nil
	}
	if iss.deps.AttestationVerifier == nil {
		return nil, fmt.Errorf("this issuer has no Dependencies.AttestationVerifier to verify them with")
	}
	algs, err := attestationAlgs(cc, record.KeyAttestationProofType)
	if err != nil {
		return nil, err
	}
	now := iss.deps.Clock.Now()
	claims := make([]*VerifiedKeyAttestation, len(record.KeyAttestations))
	var unknown error
	for i, compact := range record.KeyAttestations {
		verified, err := iss.verifyOneAttestation(ctx, compact, i, now, algs)
		if err == nil {
			if err = iss.checkAttestationStatus(ctx, verified); errors.Is(err, ErrKeyAttestationRevoked) {
				return nil, fmt.Errorf("attestation %d: status: %w", i, err)
			}
		} else if !trustUndecided(err) {
			return nil, err
		}
		if err == nil {
			claims[i] = &verified
		} else if unknown == nil {
			unknown = fmt.Errorf("%w: attestation %d: %w", ErrDeferredAttestationStatusUnknown, i, err)
		}
	}
	return claims, unknown
}

// deferredProofType is the proof type record's binding keys arrived
// under: its KeyAttestationProofType, or jwt for a record without key
// attestations, the one proof type that binds a key without one; ""
// for a record whose key attestations name none, saved before
// KeyAttestationProofType existed.
func deferredProofType(record DeferredTransactionRecord) string {
	if record.KeyAttestationProofType == "" && len(record.KeyAttestations) == 0 {
		return oid4vci.ProofTypeJWT
	}
	return record.KeyAttestationProofType
}

// checkDeferredProofPolicy checks keys, record's binding keys, against
// what cc's proof type for them (deferredProofType) requires now, as a
// Credential Request's keys are checked (checkProofTypePolicy).
// attestations are record's key attestations as recheckKeyAttestations
// returns them. A record naming no proof type meets it if it meets cc's
// jwt or attestation proof type, as its key attestations' signatures are
// checked against either one's algorithms (attestationAlgs).
func checkDeferredProofPolicy(cc CredentialConfiguration, record DeferredTransactionRecord, keys []resolvedKey, attestations []*VerifiedKeyAttestation) error {
	if proofType := deferredProofType(record); proofType != "" {
		return checkProofTypePolicy(cc, proofType, keys, attestations)
	}
	err := checkProofTypePolicy(cc, oid4vci.ProofTypeJWT, keys, attestations)
	if err != nil && checkProofTypePolicy(cc, oid4vci.ProofTypeAttestation, keys, attestations) == nil {
		return nil
	}
	return err
}

// checkProofTypePolicy checks keys, bound under proofType, against what
// cc's proofType requires of them: that cc still supports it, that each
// key is of an algorithm it takes (bindingKeyAlgs), and, under its
// key_attestations_required, checkAttestedKeys.
func checkProofTypePolicy(cc CredentialConfiguration, proofType string, keys []resolvedKey, attestations []*VerifiedKeyAttestation) error {
	ptc, ok := cc.ProofTypesSupported[proofType]
	if !ok {
		return fmt.Errorf("the %q proof type the keys arrived under is no longer supported for this credential configuration", proofType)
	}
	algs := bindingKeyAlgs(cc, proofType)
	for i, k := range keys {
		if alg, ok := keyAlgListed(k.Public, algs); !ok {
			return fmt.Errorf("binding key %d is a key for alg %q, which the %q proof type no longer takes", i, alg, proofType)
		}
	}
	if ptc.KeyAttestationsRequired == nil {
		return nil
	}
	return checkAttestedKeys(proofType, *ptc.KeyAttestationsRequired, keys, attestations)
}

// checkAttestedKeys checks keys, bound under proofType, meet req, its
// key_attestations_required: each of attestations asserts a level req
// accepts, and each key is attested by one of them, as
// RequestCredential requires of a request under req. A nil entry in
// attestations is one whose trust couldn't be decided now, and could
// attest any key: a key none attests is refused only once every one
// was decided.
func checkAttestedKeys(proofType string, req oid4vci.KeyAttestationRequirement, keys []resolvedKey, attestations []*VerifiedKeyAttestation) error {
	decided := true
	for i, claims := range attestations {
		if claims == nil {
			decided = false
			continue
		}
		if err := meetsKeyAttestationRequirement(claims.Claims, &req, i); err != nil {
			return err
		}
	}
	if !decided {
		return nil
	}
	for i, k := range keys {
		if !slices.ContainsFunc(attestations, func(claims *VerifiedKeyAttestation) bool {
			attested, err := claims.Claims.KeyAttested(k.Public)
			return err == nil && attested
		}) {
			return fmt.Errorf("binding key %d has no key attestation, which the %q proof type now requires", i, proofType)
		}
	}
	return nil
}

// attestationAlgs are the algorithms a deferred transaction's key
// attestations may be signed by: those cc's proofType lists, the proof
// type they arrived under, or, for a record that doesn't name it (saved
// before DeferredTransactionRecord.KeyAttestationProofType existed),
// those any of cc's proof types lists. A proof type cc no longer
// supports denies the transaction.
func attestationAlgs(cc CredentialConfiguration, proofType string) ([]string, error) {
	if proofType != "" {
		ptc, ok := cc.ProofTypesSupported[proofType]
		if !ok {
			return nil, fmt.Errorf("the key attestations' proof type %q is no longer supported for this credential configuration", proofType)
		}
		return ptc.ProofSigningAlgValuesSupported, nil
	}
	var algs []string
	for _, ptc := range cc.ProofTypesSupported {
		algs = append(algs, ptc.ProofSigningAlgValuesSupported...)
	}
	return algs, nil
}

// abandonDeferral denies a pending transaction whose Credential
// Response never reached the Wallet, so the deployment's business
// process gets ErrDeferredTransactionResolved instead of issuing for
// it. It's best effort: a store error leaves the transaction to expire.
func (iss *Issuer) abandonDeferral(ctx context.Context, transactionID string) {
	_ = iss.deps.DeferredTransactions.Update(ctx, transactionID, func(cur *DeferredTransactionRecord) error {
		if cur.Status == DeferredTransactionPending && iss.owns(cur.Owner) {
			cur.Status = DeferredTransactionDenied
		}
		return nil
	})
}

// pendingDeferredTransaction returns transactionID's record if it's
// still pending.
func (iss *Issuer) pendingDeferredTransaction(ctx context.Context, transactionID string) (DeferredTransactionRecord, error) {
	if err := iss.requireDeferredStore(); err != nil {
		return DeferredTransactionRecord{}, err
	}
	record, err := iss.deps.DeferredTransactions.Get(ctx, transactionID)
	if err != nil {
		return DeferredTransactionRecord{}, fmt.Errorf("issuer: deferred transaction: %w", err)
	}
	if err := iss.checkPending(record); err != nil {
		return DeferredTransactionRecord{}, err
	}
	return record, nil
}

func (iss *Issuer) requireDeferredStore() error {
	if iss.deps.DeferredTransactions == nil {
		return fmt.Errorf("issuer: deferred issuance is not configured")
	}
	return nil
}

// checkPending refuses a record that's resolved or past its ExpiresAt,
// and, as unknown (ErrDeferredTransactionUnknown), one that isn't this
// Issuer's.
func (iss *Issuer) checkPending(record DeferredTransactionRecord) error {
	if !iss.owns(record.Owner) || iss.authorizationServerID(record.AuthorizationServer) == "" {
		return fmt.Errorf("issuer: deferred transaction: %w", ErrDeferredTransactionUnknown)
	}
	if record.Status != DeferredTransactionPending || iss.deferredExpired(record) {
		return ErrDeferredTransactionResolved
	}
	return nil
}

// deferredExpired reports whether record has an ExpiresAt that has
// passed. A record with none never lapses, except under
// AssuranceProduction, where it's treated as lapsed: RequestCredential
// always sets one, so only a record a deployment wrote itself, or one
// migrated from a store that didn't keep it, has none, and it would
// otherwise stay collectable for ever.
func (iss *Issuer) deferredExpired(record DeferredTransactionRecord) bool {
	if record.ExpiresAt.IsZero() {
		return iss.cfg.Assurance == AssuranceProduction
	}
	return !iss.deps.Clock.Now().Before(record.ExpiresAt)
}

// deferredAuthorized reports whether auth may poll record: it's
// record's owner, and, §9, the access token is still
// "valid for the issuance of the Credential(s) previously requested":
// resolved as the Credential Endpoint resolves the request the
// transaction was deferred for. For one by credential_identifier
// (§8.2), the token still authorizes that identifier for the
// transaction's configuration: a token authorized only for another
// identifier of the same configuration (another dataset) may not
// collect it. For one by credential_configuration_id, the token passes
// authorizeCredentialConfigurationID: one whose authorization detail
// for the configuration carries credential_identifiers may not collect
// it. A record with neither marker — saved by OID4VCgo v0.81.0 and
// before, or written by a deployment without them — is refused, as an
// unknown transaction: nothing says which request it answers, and
// checking it against the configuration alone, the fallback v0.82.0
// and v0.83.0 kept for such records, let a token for another dataset
// collect it.
func (iss *Issuer) deferredAuthorized(record DeferredTransactionRecord, auth AuthorizedRequest) bool {
	if !iss.matchesGrantOwner(record.AuthorizationServer, record.ClientID, record.Subject, auth) {
		return false
	}
	id := record.CredentialConfigurationID
	switch {
	case record.CredentialIdentifier != "":
		configID, _, err := iss.resolveCredentialConfiguration(auth, CredentialRequest{CredentialIdentifier: record.CredentialIdentifier})
		return err == nil && (id == "" || configID == id)
	case record.RequestedByConfigurationID:
		return iss.authorizeCredentialConfigurationID(auth, id, iss.cfg.CredentialConfigurationsSupported[id]) == nil
	}
	return false
}

// pollIntervalSeconds is d as §9.2's "interval": whole seconds, rounded
// up.
func pollIntervalSeconds(d time.Duration) int64 {
	return int64((d + time.Second - 1) / time.Second)
}

// credentialResponseStatus is the HTTP status a Credential Response is
// sent with: 202 for a deferred one (§8.3), 200 otherwise.
func credentialResponseStatus(resp oid4vci.CredentialResponse) int {
	if resp.TransactionID != "" {
		return http.StatusAccepted
	}
	return http.StatusOK
}
