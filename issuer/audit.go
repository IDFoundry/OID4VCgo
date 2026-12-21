package issuer

import (
	"context"
	"errors"
	"fmt"

	"go.idfoundry.dev/oid4vcgo/audittrail"
)

// AuditEventType identifies an issuer operation. Its numeric values are
// stable, and so are the names String gives them and the
// audittrail.Event Operations they map onto (Operation).
type AuditEventType uint8

const (
	_ AuditEventType = iota

	// AuditEventExchangePreAuthorizedCode records the outcome of an
	// ExchangePreAuthorizedCode call.
	AuditEventExchangePreAuthorizedCode

	// AuditEventRequestCredential records the outcome of a
	// RequestCredential call.
	AuditEventRequestCredential

	// AuditEventRequestDeferredCredential records the outcome of a
	// RequestDeferredCredential call.
	AuditEventRequestDeferredCredential

	// AuditEventIssueDeferredCredential and
	// AuditEventDenyDeferredCredential record the outcome of resolving
	// a deferred transaction.
	AuditEventIssueDeferredCredential
	AuditEventDenyDeferredCredential

	// AuditEventRedeemPreAuthorizedCode records the outcome of a
	// RedeemPreAuthorizedCode call.
	AuditEventRedeemPreAuthorizedCode

	// Reserved: an event type OID4VCgo v0.83.0 alone recorded, so that
	// no other takes its value in a log kept from then.
	_

	// AuditEventCreateCredentialOffer records the outcome of a
	// CreateCredentialOffer call.
	AuditEventCreateCredentialOffer

	// AuditEventGetCredentialOffer records the outcome of a
	// GetCredentialOffer call.
	AuditEventGetCredentialOffer

	// AuditEventRevokeCredentialOffer records the outcome of a
	// RevokeCredentialOffer call.
	AuditEventRevokeCredentialOffer

	// AuditEventCreatePreAuthorizedOffer records the outcome of a
	// CreatePreAuthorizedOffer call.
	AuditEventCreatePreAuthorizedOffer

	// AuditEventIssuePreAuthorizedCode records the outcome of an
	// IssuePreAuthorizedCode call.
	AuditEventIssuePreAuthorizedCode

	// AuditEventRequestNotification records the outcome of a
	// RequestNotification call.
	AuditEventRequestNotification
)

// String names the event type for logs: its constant's name in
// snake_case, so AuditEventCreateCredentialOffer is
// "create_credential_offer". A value this version doesn't know prints
// as AuditEventType(n).
func (t AuditEventType) String() string {
	switch t {
	case AuditEventExchangePreAuthorizedCode:
		return "exchange_pre_authorized_code"
	case AuditEventRequestCredential:
		return "request_credential"
	case AuditEventRequestDeferredCredential:
		return "request_deferred_credential"
	case AuditEventIssueDeferredCredential:
		return "issue_deferred_credential"
	case AuditEventDenyDeferredCredential:
		return "deny_deferred_credential"
	case AuditEventRedeemPreAuthorizedCode:
		return "redeem_pre_authorized_code"
	case AuditEventCreateCredentialOffer:
		return "create_credential_offer"
	case AuditEventGetCredentialOffer:
		return "get_credential_offer"
	case AuditEventRevokeCredentialOffer:
		return "revoke_credential_offer"
	case AuditEventCreatePreAuthorizedOffer:
		return "create_pre_authorized_offer"
	case AuditEventIssuePreAuthorizedCode:
		return "issue_pre_authorized_code"
	case AuditEventRequestNotification:
		return "request_notification"
	default:
		return fmt.Sprintf("AuditEventType(%d)", uint8(t))
	}
}

// Operation is the audittrail.Event.Operation an event of this type
// records: "issuer." and its name, so AuditEventRequestCredential's is
// "issuer.request_credential", beside the Verifier's "verifier.begin"
// and the Wallet Provider's "provider.register".
func (t AuditEventType) Operation() string {
	return "issuer." + t.String()
}

// audit records the outcome of an operation of eventType through
// deps.Audit — nil disables auditing entirely (refused under
// AssuranceProduction, see checkProductionAssurance's own sibling check
// in assurance.go). The event's Success is whether err is nil; on
// failure its Detail is auditDescription(err). Best-effort: a failure
// to record itself never fails the caller's own request — the audit
// trail is defense-in-depth, not the primary security boundary, the
// same stance FAPIgo's own server.audit takes.
func (iss *Issuer) audit(ctx context.Context, eventType AuditEventType, clientID string, err error) {
	if iss.deps.Audit == nil {
		return
	}
	event := audittrail.Event{
		Time:      iss.deps.Clock.Now(),
		Operation: eventType.Operation(),
		ClientID:  clientID,
		Success:   err == nil,
	}
	if err != nil {
		event.Detail = auditDescription(err)
	}
	audittrail.Emit(ctx, iss.deps.Audit, event)
}

// auditDescription maps err to a short, safe summary: this package's
// own *Error carries a closed ErrorCode safe to record verbatim;
// anything else (a plain fmt.Errorf, possibly wrapping a dependency's
// own internal error text) is never included as-is, since it could
// carry more detail than a security audit log should retain.
func auditDescription(err error) string {
	var issuerErr *Error
	if errors.As(err, &issuerErr) {
		return string(issuerErr.Code())
	}
	return "internal_error"
}
