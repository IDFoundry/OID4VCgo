package issuer

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.idfoundry.dev/oid4vcgo/audittrail"
)

// AuditEventType identifies an issuer operation. Its numeric values are stable.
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

	AuditEventCreateCredentialOffer
	AuditEventGetCredentialOffer
	AuditEventRevokeCredentialOffer
	AuditEventCreatePreAuthorizedOffer
	AuditEventIssuePreAuthorizedCode
	AuditEventRequestNotification
)

// AuditOutcome is a closed set of outcomes for an AuditEvent.
type AuditOutcome uint8

const (
	_ AuditOutcome = iota
	AuditOutcomeSuccess
	AuditOutcomeFailure
)

// AuditEvent is a structured, security-significant event. Description
// is a short, safe summary (an ErrorCode, on failure) — never a raw
// internal error or anything that could carry a token, key or proof
// value.
type AuditEvent struct {
	audittrail.Metadata
	Type        AuditEventType
	Time        time.Time
	ClientID    string // "" if the client could not be identified — see AuthorizedRequest.ClientIdentity's own doc comment
	Outcome     AuditOutcome
	Description string
}

// AuditSink records AuditEvents. Under AssuranceProduction, New
// requires one to be configured — the same requirement FAPIgo's own
// server.AssuranceProduction places on server.Dependencies.Audit.
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent) error
}

// audit records event via deps.Audit if configured — nil disables
// auditing entirely (rejected under AssuranceProduction, see
// checkProductionAssurance's own sibling check in assurance.go).
// Best-effort: a failure to record itself never fails the caller's own
// request — the audit trail is defense-in-depth, not the primary
// security boundary, the same stance FAPIgo's own server.audit takes.
func (iss *Issuer) audit(ctx context.Context, eventType AuditEventType, clientID string, err error) {
	if iss.deps.Audit == nil {
		return
	}
	outcome := AuditOutcomeSuccess
	description := ""
	if err != nil {
		outcome = AuditOutcomeFailure
		description = auditDescription(err)
	}
	event := AuditEvent{
		Metadata:    audittrail.FromContext(ctx),
		Type:        eventType,
		Time:        iss.deps.Clock.Now(),
		ClientID:    clientID,
		Outcome:     outcome,
		Description: description,
	}
	if sinkErr := iss.deps.Audit.Record(ctx, event); sinkErr != nil {
		if iss.deps.OnAuditError != nil {
			iss.deps.OnAuditError(ctx, event, sinkErr)
		} else {
			slog.ErrorContext(ctx, "issuer audit delivery failed", "event_type", event.Type)
		}
	}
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
