// Package audittrail is the audit trail every role records to: one
// Recorder interface and one Event for the Credential Issuer
// (issuer.Dependencies.Audit), the Verifier
// (verifier.TransactionsConfig.Audit) and the Wallet Provider
// (walletprovider.Dependencies.Audit), so one sink serves them all.
// Under production assurance each role requires a Recorder. An Event
// records an operation's outcome without wallet or credential
// contents, raw identifiers or free text, and carries the correlators
// WithMetadata attaches to a context.
package audittrail

import (
	"context"
	"encoding/hex"
	"log/slog"
	"time"
)

// Metadata holds deployment-scoped identifiers. An empty field is unknown.
type Metadata struct {
	Correlation string `json:",omitempty"`
	Actor       string `json:",omitempty"`
}
type metadataKey struct{}

// WithMetadata attaches a server-generated trace ID and a pseudonym for an
// authenticated human or service actor. Zero omits a field. Generate a fresh
// trace per interaction and derive actor pseudonyms with a deployment key.
func WithMetadata(ctx context.Context, correlation, actor [16]byte) context.Context {
	return context.WithValue(ctx, metadataKey{}, Metadata{reference(correlation), reference(actor)})
}

// FromContext returns the metadata attached by WithMetadata.
func FromContext(ctx context.Context) Metadata {
	m, _ := ctx.Value(metadataKey{}).(Metadata)
	return m
}
func reference(id [16]byte) string {
	if id == [16]byte{} {
		return ""
	}
	return hex.EncodeToString(id[:])
}

// Event describes a completed operation: which, when, for whom and how
// it ended. It carries no wallet or credential contents, raw
// identifiers, free text or protocol material: Resource is a pseudonym
// and Detail a code. It logs as one slog group (LogValue).
type Event struct {
	Metadata

	// Time is when the operation finished, by the role's clock.
	Time time.Time

	// Operation names the operation, prefixed by its role: the
	// Credential Issuer's are an issuer.AuditEventType's Operation
	// ("issuer.request_credential"), the Verifier's "verifier.begin",
	// "verifier.presentation", "verifier.redeem", "verifier.close" and
	// "verifier.forget", the Wallet Provider's "provider.register",
	// "provider.wallet_attestation", "provider.key_attestation",
	// "provider.suspend", "provider.resume", "provider.revoke",
	// "provider.revoke_where", "provider.revoke_page",
	// "provider.revoke_matched", "provider.finish_transitions",
	// "provider.finish_page" and "provider.finish_transition".
	Operation string

	// Resource is the deployment's pseudonym for the resource the
	// operation acted on — a Wallet Provider instance or a Verifier
	// transaction — as the Recorder's Reference derives it
	// (Referencer). It is empty when the Recorder derives none or the
	// operation has no resource; the identifier itself never reaches
	// the trail.
	Resource string

	// ClientID is the OAuth 2.0 client_id of the client the operation
	// served, as the Authorization Server identified it. The Credential
	// Issuer alone sets it, and leaves it empty when the client could
	// not be identified: a pre-authorized_code grant redeemed without
	// client authentication, or a request refused before its access
	// token was verified.
	ClientID string

	// Success is whether the operation completed.
	Success bool

	// Detail says how a failed operation failed, as a stable code and
	// never free text: the Credential Issuer records its ErrorCode, or
	// "internal_error" for any other error, whose own text is never
	// recorded. Empty on success.
	Detail string

	// Count is the progress of bulk work, the work completed before a
	// failure included.
	Count int
}

// LogValue renders the event as one group — operation, time and outcome
// ("success" or "failure"), then whichever of count, resource,
// client_id, detail, correlation and actor are set — so a sink that
// logs an event as one attribute shows what happened:
//
//	slog.InfoContext(ctx, "audit", "event", event)
func (e Event) LogValue() slog.Value {
	outcome := "failure"
	if e.Success {
		outcome = "success"
	}
	attrs := []slog.Attr{
		slog.String("operation", e.Operation),
		slog.Time("time", e.Time),
		slog.String("outcome", outcome),
	}
	if e.Count != 0 {
		attrs = append(attrs, slog.Int("count", e.Count))
	}
	for _, field := range []struct{ key, value string }{
		{"resource", e.Resource}, {"client_id", e.ClientID}, {"detail", e.Detail},
		{"correlation", e.Correlation}, {"actor", e.Actor},
	} {
		if field.value != "" {
			attrs = append(attrs, slog.String(field.key, field.value))
		}
	}
	return slog.GroupValue(attrs...)
}

// Recorder receives each role's Events, synchronously, after the
// operation each records. Record must be safe for concurrent calls; a
// Recorder that takes long holds the operation's caller for that long,
// so bound its latency. An error from Record is a delivery failure:
// it never changes the operation's outcome, and reaches the Recorder's
// own OnError when it implements ErrorHandler, or a structured error
// log naming the operation alone. Monitor either. A Recorder may also
// implement Referencer. RecorderFuncs is one made of functions.
type Recorder interface {
	Record(ctx context.Context, e Event) error
}

// Referencer is implemented by a Recorder that derives the pseudonym an
// Event's Resource carries from the resource's identifier, for example
// with a role-scoped HMAC key, so operators can follow one instance or
// transaction between operations without the trail holding its
// identifier. A zero result leaves Resource empty. Without it, Resource
// is always empty.
type Referencer interface {
	Reference(ctx context.Context, id string) [16]byte
}

// ErrorHandler is implemented by a Recorder that is told of its own
// delivery failures: OnError receives the Event that could not be
// recorded and Record's error, for local monitoring, after the
// operation's outcome is known. Keep the error's details in restricted
// monitoring. Without it, a failure is logged at error level with the
// operation alone.
type ErrorHandler interface {
	OnError(ctx context.Context, e Event, err error)
}

// RecorderFuncs is a Recorder made of functions, for a sink without a
// type of its own. Record calls RecordFunc; a nil RecordFunc records
// nothing. It implements Referencer and ErrorHandler through
// ReferenceFunc and OnErrorFunc, each optional: without ReferenceFunc
// every Event's Resource is empty, and without OnErrorFunc a delivery
// failure is logged as Emit documents.
type RecorderFuncs struct {
	RecordFunc    func(context.Context, Event) error
	ReferenceFunc func(context.Context, string) [16]byte
	OnErrorFunc   func(context.Context, Event, error)
}

// Record implements Recorder.
func (f RecorderFuncs) Record(ctx context.Context, e Event) error {
	if f.RecordFunc == nil {
		return nil
	}
	return f.RecordFunc(ctx, e)
}

// Reference implements Referencer.
func (f RecorderFuncs) Reference(ctx context.Context, id string) [16]byte {
	if f.ReferenceFunc == nil {
		return [16]byte{}
	}
	return f.ReferenceFunc(ctx, id)
}

// OnError implements ErrorHandler.
func (f RecorderFuncs) OnError(ctx context.Context, e Event, err error) {
	if f.OnErrorFunc == nil {
		logDeliveryFailure(ctx, e)
		return
	}
	f.OnErrorFunc(ctx, e, err)
}

// Emit records e through r, after the operation it describes: outside
// store transactions and locks. It attaches the context's Metadata;
// replaces e.Resource, which the caller sets to the resource's
// identifier, with the pseudonym r derives for it (Referencer), or
// drops it when r derives none; and hands a delivery failure to r
// (ErrorHandler), or logs it at error level with the operation alone.
// A nil r records nothing.
func Emit(ctx context.Context, r Recorder, e Event) {
	if r == nil {
		return
	}
	e.Metadata = FromContext(ctx)
	if id := e.Resource; id != "" {
		e.Resource = ""
		if ref, ok := r.(Referencer); ok {
			e.Resource = reference(ref.Reference(ctx, id))
		}
	}
	if err := r.Record(ctx, e); err != nil {
		if h, ok := r.(ErrorHandler); ok {
			h.OnError(ctx, e, err)
		} else {
			logDeliveryFailure(ctx, e)
		}
	}
}

func logDeliveryFailure(ctx context.Context, e Event) {
	slog.ErrorContext(ctx, "audit event delivery failed", "operation", e.Operation)
}
