package issuer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.idfoundry.dev/oid4vcgo/audittrail"
)

// AuditEventType identifies an issuer operation. Its numeric values are
// stable, and so are the names String gives them.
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

// AuditOutcome is a closed set of outcomes for an AuditEvent.
type AuditOutcome uint8

const (
	_ AuditOutcome = iota

	// AuditOutcomeSuccess records an operation that completed.
	AuditOutcomeSuccess

	// AuditOutcomeFailure records an operation that was refused or
	// failed; AuditEvent.Description says how.
	AuditOutcomeFailure
)

// String names the outcome for logs, "success" or "failure". A value
// this version doesn't know prints as AuditOutcome(n).
func (o AuditOutcome) String() string {
	switch o {
	case AuditOutcomeSuccess:
		return "success"
	case AuditOutcomeFailure:
		return "failure"
	default:
		return fmt.Sprintf("AuditOutcome(%d)", uint8(o))
	}
}

// AuditEvent is a structured, security-significant event. Description
// is a short, safe summary (an ErrorCode, on failure) — never a raw
// internal error or anything that could carry a token, key or proof
// value. It logs as one slog group (LogValue), its type and outcome by
// name.
type AuditEvent struct {
	audittrail.Metadata

	// Type is the operation the event records.
	Type AuditEventType

	// Time is when the operation finished, by the Issuer's Clock.
	Time time.Time

	ClientID string // "" if the client could not be identified — see AuthorizedRequest.ClientIdentity's own doc comment

	// Outcome is whether the operation completed.
	Outcome AuditOutcome

	// Description is empty on success. On failure it is the ErrorCode
	// the operation failed with, or "internal_error" for any other
	// error, whose own text is never recorded.
	Description string
}

// LogValue renders the event as a group — type, time and outcome, the
// first and last by name, then whichever of client_id, description,
// correlation and actor are set — so a sink that logs an event as one
// attribute shows what happened rather than numbers:
//
//	slog.InfoContext(ctx, "issuer audit", "event", event)
func (e AuditEvent) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("type", e.Type.String()),
		slog.Time("time", e.Time),
		slog.String("outcome", e.Outcome.String()),
	}
	for _, field := range []struct{ key, value string }{
		{"client_id", e.ClientID}, {"description", e.Description},
		{"correlation", e.Correlation}, {"actor", e.Actor},
	} {
		if field.value != "" {
			attrs = append(attrs, slog.String(field.key, field.value))
		}
	}
	return slog.GroupValue(attrs...)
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
