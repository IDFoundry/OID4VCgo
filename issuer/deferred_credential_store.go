package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.idfoundry.dev/oid4vcgo"
)

// ErrDeferredTransactionUnknown is what a DeferredTransactionStore's
// Get, Invalidate and Update return, or wrap, for a transaction_id it
// holds no record of, or one already invalidated.
// RequestDeferredCredential answers it invalid_transaction_id, and
// IssueDeferredCredential and DenyDeferredCredential return it wrapped.
// Any other store error means the store couldn't answer (its backend
// unreachable, a timeout, context.Canceled or
// context.DeadlineExceeded), and fails a Deferred Credential Request as
// a plain error, a 500 from WriteError.
var ErrDeferredTransactionUnknown = errors.New("issuer: unknown or invalidated transaction_id")

// DeferredTransactionStatus is a Deferred Issuance transaction's
// current state.
type DeferredTransactionStatus int

const (
	// DeferredTransactionPending means the Credential Issuer still
	// requires more time (§9.2's HTTP 202 case).
	DeferredTransactionPending DeferredTransactionStatus = iota

	// DeferredTransactionIssued means the requested Credential(s) are
	// ready (§9.2's HTTP 200 case).
	DeferredTransactionIssued

	// DeferredTransactionDenied means this Credential Issuer can no
	// longer issue the requested Credential(s) (§9.3's own
	// credential_request_denied guidance).
	DeferredTransactionDenied
)

// String names the status for logs: "pending", "issued" or "denied". A
// value this version doesn't know prints as DeferredTransactionStatus(n).
func (s DeferredTransactionStatus) String() string {
	switch s {
	case DeferredTransactionPending:
		return "pending"
	case DeferredTransactionIssued:
		return "issued"
	case DeferredTransactionDenied:
		return "denied"
	default:
		return fmt.Sprintf("DeferredTransactionStatus(%d)", int(s))
	}
}

// DeferredTransactionRecord is one Deferred Issuance transaction
// (§9). RequestCredential creates one when a request is deferred
// (CredentialRequest.Defer), holding what the request's proofs
// established; the deployment's own business process later resolves
// it with IssueDeferredCredential or DenyDeferredCredential, and
// RequestDeferredCredential answers the Wallet's polls from it. A
// deployment may also create and resolve records itself through the
// store.
type DeferredTransactionRecord struct {
	// Owner is the Credential Issuer that created the transaction, its
	// Config.Issuer: only that Issuer answers, issues or denies it, so
	// Credential Issuers sharing a store each see only their own
	// transactions, and another's transaction_id is unknown to them.
	// RequestCredential sets it; a record a deployment creates itself
	// must set it too. One with none is honoured only under
	// AssuranceDevelopment.
	Owner string

	// AuthorizationServer is the verified token issuer that scopes the
	// client and subject. Persist it on every new deferred record.
	AuthorizationServer string `json:",omitempty"`

	// ClientID binds this transaction to the client that originally
	// requested it. When set, RequestDeferredCredential rejects a
	// request whose AuthorizedRequest.ClientIdentity isn't that client —
	// including an anonymous one (§9: "The Wallet MUST present ... an Access Token that
	// is valid for the issuance of the Credential(s) previously
	// requested").
	ClientID string

	// Subject binds this transaction to the access token subject that
	// requested it (AuthorizedRequest.Subject). When set,
	// RequestDeferredCredential rejects a request with a different
	// Subject. RequestCredential always sets it when it defers; a record
	// a deployment creates itself with neither ClientID nor Subject is
	// answerable by any access token.
	Subject string

	Status DeferredTransactionStatus

	// Credentials/NotificationID are meaningful, and should be set,
	// only when Status is DeferredTransactionIssued. NotificationID
	// should come from IssueNotificationID, called before marking this
	// transaction Issued — a value that was never issued through it
	// fails validation at RequestNotification, since it was never
	// persisted to Dependencies.Notifications.
	Credentials    []oid4vci.IssuedCredential
	NotificationID string

	// CredentialConfigurationID, BindingKeys and ExpiresAt are set when
	// RequestCredential defers (CredentialRequest.Defer): the
	// configuration to issue, the Wallet keys its proofs established —
	// one public JWK per Credential — and when the transaction lapses.
	// IssueDeferredCredential issues from them, and restarts ExpiresAt
	// so the Wallet has a full Limits.DeferredTransactionLifetime to
	// collect them. A transaction past ExpiresAt is answered as unknown;
	// zero means it never lapses, except under AssuranceProduction,
	// where a record without one is answered as lapsed. Nothing here deletes an expired
	// record: a production store should drop records some time after
	// their ExpiresAt.
	CredentialConfigurationID string
	BindingKeys               []json.RawMessage
	ExpiresAt                 time.Time

	// CredentialIdentifier is the credential_identifier the deferred
	// Credential Request named (§8.2), "" for one that named a
	// credential_configuration_id. RequestCredential sets it when it
	// defers. RequestDeferredCredential then answers only an access
	// token that still authorizes this identifier for
	// CredentialConfigurationID (§9: "valid for the issuance of the
	// Credential(s) previously requested"), not merely one granting the
	// configuration through another of its identifiers. A store must
	// persist it like any other field.
	CredentialIdentifier string

	// RequestedByConfigurationID marks a transaction whose deferred
	// Credential Request named a credential_configuration_id.
	// RequestCredential sets it when it defers one.
	// RequestDeferredCredential then answers only an access token the
	// Credential Endpoint would accept a credential_configuration_id
	// request from for CredentialConfigurationID: not one whose
	// authorization detail for it carries credential_identifiers, which
	// §8.2 says must be used instead. A record with neither it nor
	// CredentialIdentifier, saved before these fields existed or created
	// by a deployment itself, is refused as an unknown transaction: a
	// deployment creating records itself sets one or the other. A store
	// must persist it like any other field.
	RequestedByConfigurationID bool

	// KeyAttestations are the compact Key Attestation JWTs (Appendix D)
	// that attested BindingKeys, each once, when the request's proofs
	// carried any. IssueDeferredCredential verifies each again, its
	// signature, exp and, with Dependencies.AttestationStatus, its
	// status, so a key attestation that has expired or been revoked
	// while the transaction was pending stops the issuance. A record
	// without them, one saved before this field existed or for proofs
	// with no key attestation, has nothing to check again.
	KeyAttestations []string

	// KeyAttestationProofType is the proof type KeyAttestations arrived
	// under: oid4vci.ProofTypeJWT, in jwt proofs' key_attestation
	// headers, or oid4vci.ProofTypeAttestation. IssueDeferredCredential
	// verifies their signatures again by an algorithm that proof type's
	// proof_signing_alg_values_supported lists, as the request did, and
	// holds BindingKeys to what that proof type requires of them now:
	// the algorithms it takes, and its key_attestations_required. ""
	// without KeyAttestations, whose keys are held to the jwt proof
	// type, or in a record saved before this field existed, whose
	// attestations are verified by an algorithm any of the
	// configuration's proof types lists, and whose keys need meet only
	// one of the jwt and attestation proof types' requirements.
	KeyAttestationProofType string

	// ProofKeyHeaders, when the request's jwt proofs conveyed a binding
	// key by "kid" or "x5c" (Dependencies.ProofBindingKeys resolved it),
	// holds each such proof's JOSE header, in JSON, at its key's index
	// in BindingKeys, and null for a key conveyed otherwise; nil when
	// there was none. IssueDeferredCredential resolves each again with
	// ProofBindingKeys, as of then, so a key whose certificate has been
	// revoked, or is no longer trusted, while the transaction was pending
	// stops the issuance. A store must persist it like any other field:
	// a record without it has nothing to check again.
	ProofKeyHeaders []json.RawMessage

	// LastPolledAt is when a DeferredCredentialHandler last ran its
	// Resolve for this transaction. The handler sets it, through
	// Update, as it claims a poll for Resolve, and runs Resolve again
	// only for a poll arriving Limits.DeferredIssuancePollInterval or
	// more later: a sooner poll is answered from the record, as still
	// pending (§9.2's HTTP 202 with transaction_id and interval). §8.3
	// defines interval as the minimum time the Wallet SHOULD wait before
	// its next request, so a Wallet that keeps to it never meets this
	// limit; one that doesn't gets the same answer it would have, and
	// the deployment's Resolve runs at most once per interval. Zero
	// means no poll has run Resolve: in a record RequestCredential just
	// created, one saved before this field existed, or one a deployment
	// created itself, the next poll runs it. A store must persist it
	// like any other field.
	LastPolledAt time.Time

	// Reference is the deployment's own handle for the business
	// process behind the transaction (Deferral.Reference).
	Reference string
}

// DeferredTransactionStore persists Deferred Issuance transactions,
// keyed by their own opaque transaction_id. Under AssuranceProduction
// it must declare itself Durable, with AtomicConsume covering both
// Invalidate and Update.
// The production issuer reads back the client, subject and expiry when
// first supplied on a new transaction. Preserve the expiry instant across
// storage formats.
type DeferredTransactionStore interface {
	// Get retrieves the record identified by transactionID. It returns
	// an error wrapping ErrDeferredTransactionUnknown if transactionID
	// is unknown or invalidated, and any other error only when it
	// couldn't answer.
	Get(ctx context.Context, transactionID string) (DeferredTransactionRecord, error)

	// Invalidate retires transactionID as its Credentials are returned
	// to the Wallet (§9.1: "The Credential Issuer MUST invalidate the
	// transaction_id after the Credential for which it was meant has
	// been obtained by the Wallet"). Called only for a
	// DeferredTransactionIssued record, and the Credentials are served
	// only if it succeeds — so it MUST be atomic and MUST fail, with an
	// error wrapping ErrDeferredTransactionUnknown, if transactionID is
	// unknown or already invalidated: of concurrent
	// requests for one transaction_id, exactly one gets the Credentials.
	// RequestDeferredCredential already holds them from Get by then, so
	// Invalidate MUST drop the stored Credentials: the Wallet has them,
	// and nothing reads them from the store again.
	Invalidate(ctx context.Context, transactionID string) error

	// Create saves a new transaction; transactionID must be unused.
	Create(ctx context.Context, transactionID string, record DeferredTransactionRecord) error

	// Update loads transactionID's record, calls fn on it, and saves
	// the result, atomically: concurrent Updates of one transaction run
	// one after another. fn's error aborts the update, saving nothing,
	// and is returned. It fails for an unknown or invalidated
	// transaction with an error wrapping ErrDeferredTransactionUnknown.
	Update(ctx context.Context, transactionID string, fn func(*DeferredTransactionRecord) error) error
}
