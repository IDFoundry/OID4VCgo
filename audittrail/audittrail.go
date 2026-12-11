// Package audittrail carries operation correlators and records Wallet Provider
// and Verifier outcomes without collecting wallet or credential contents.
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

// Event describes a completed call. Count is progress including partial bulk
// work. A verified presentation may still require a browser redirect.
type Event struct {
	Metadata
	Time      time.Time
	Operation string
	Resource  string // deployment pseudonym for a provider instance or verifier transaction
	Success   bool
	Count     int
}

// Recorder is an optional synchronous observer. Record and Reference must be
// safe for concurrent calls. A sink failure has no effect on the protocol
// outcome. Bound the sink's latency and monitor delivery failures.
type Recorder struct {
	Record func(context.Context, Event) error
	// Reference may derive a fixed-length pseudonym from a resource identifier,
	// for example using a role-specific HMAC key. The raw ID stays out of Event.
	Reference func(context.Context, string) [16]byte
	// OnError receives sink errors for local monitoring. By default a failed
	// delivery emits a structured error log containing only the operation.
	OnError func(context.Context, error)
}

// Emit records a completed operation. Call after its state change or refusal,
// outside store transactions and locks.
func (r Recorder) Emit(ctx context.Context, operation, resource string, when time.Time, count int, success bool) {
	if r.Record == nil {
		return
	}
	event := Event{Metadata: FromContext(ctx), Time: when, Operation: operation, Count: count, Success: success}
	if resource != "" && r.Reference != nil {
		event.Resource = reference(r.Reference(ctx, resource))
	}
	if err := r.Record(ctx, event); err != nil {
		if r.OnError != nil {
			r.OnError(ctx, err)
		} else {
			slog.ErrorContext(ctx, "audit event delivery failed", "operation", operation)
		}
	}
}
