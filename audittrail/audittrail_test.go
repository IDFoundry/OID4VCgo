package audittrail_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/audittrail"
)

// recorder is a Recorder with neither Referencer nor ErrorHandler.
type recorder struct {
	events []audittrail.Event
	err    error
}

func (r *recorder) Record(_ context.Context, e audittrail.Event) error {
	r.events = append(r.events, e)
	return r.err
}

// Emit attaches the context's metadata, keeps the resource's identifier
// out of the event — a pseudonym when the recorder derives one, nothing
// otherwise — and records nothing through a nil recorder.
func TestEmit(t *testing.T) {
	ctx := audittrail.WithMetadata(t.Context(), [16]byte{1}, [16]byte{2})
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	event := audittrail.Event{Time: at, Operation: "verifier.begin", Resource: "transaction-1", Success: true}

	plain := &recorder{}
	audittrail.Emit(ctx, plain, event)
	if len(plain.events) != 1 {
		t.Fatalf("recorded %d events, want 1", len(plain.events))
	}
	got := plain.events[0]
	if got.Resource != "" {
		t.Errorf("Resource = %q through a recorder deriving no pseudonym, want empty", got.Resource)
	}
	if got.Metadata != audittrail.FromContext(ctx) || got.Operation != "verifier.begin" || !got.Success || !got.Time.Equal(at) {
		t.Errorf("event = %+v", got)
	}

	var referenced []string
	pseudonymous := audittrail.RecorderFuncs{
		RecordFunc: func(_ context.Context, e audittrail.Event) error { plain.events = append(plain.events, e); return nil },
		ReferenceFunc: func(_ context.Context, id string) [16]byte {
			referenced = append(referenced, id)
			return [16]byte{3}
		},
	}
	audittrail.Emit(ctx, pseudonymous, event)
	if len(referenced) != 1 || referenced[0] != "transaction-1" {
		t.Errorf("Reference was given %q, want the identifier", referenced)
	}
	if got := plain.events[1].Resource; got != "03000000000000000000000000000000" {
		t.Errorf("Resource = %q, want the pseudonym", got)
	}

	// A zero pseudonym, and an event without a resource, leave Resource empty.
	zero := audittrail.RecorderFuncs{RecordFunc: pseudonymous.RecordFunc, ReferenceFunc: func(context.Context, string) [16]byte { return [16]byte{} }}
	audittrail.Emit(ctx, zero, event)
	audittrail.Emit(ctx, pseudonymous, audittrail.Event{Operation: "provider.finish_transitions", Count: 2})
	if plain.events[2].Resource != "" || plain.events[3].Resource != "" || plain.events[3].Count != 2 {
		t.Errorf("events = %+v", plain.events[2:])
	}

	audittrail.Emit(ctx, nil, event)
	audittrail.Emit(ctx, audittrail.RecorderFuncs{}, event)
	if len(plain.events) != 4 {
		t.Errorf("a nil recorder, or one without RecordFunc, recorded")
	}
}

// A delivery failure reaches the recorder's own OnError with the event
// and the error, or, when it has none, one error log naming the
// operation alone.
func TestEmit_DeliveryFailure(t *testing.T) {
	unavailable := errors.New("sink offline")
	var failed []audittrail.Event
	var errs []error
	handling := audittrail.RecorderFuncs{
		RecordFunc: func(context.Context, audittrail.Event) error { return unavailable },
		OnErrorFunc: func(_ context.Context, e audittrail.Event, err error) {
			failed = append(failed, e)
			errs = append(errs, err)
		},
	}
	audittrail.Emit(t.Context(), handling, audittrail.Event{Operation: "issuer.request_credential", Detail: "invalid_proof"})
	if len(failed) != 1 || failed[0].Operation != "issuer.request_credential" || failed[0].Detail != "invalid_proof" || len(errs) != 1 || !errors.Is(errs[0], unavailable) {
		t.Fatalf("OnError got %+v, %v", failed, errs)
	}

	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	for name, r := range map[string]audittrail.Recorder{
		"no ErrorHandler":     &recorder{err: unavailable},
		"RecorderFuncs alone": audittrail.RecorderFuncs{RecordFunc: handling.RecordFunc},
	} {
		buf.Reset()
		audittrail.Emit(t.Context(), r, audittrail.Event{Operation: "provider.register", Resource: "instance-1", ClientID: "wallet-1"})
		line := buf.String()
		if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, "audit event delivery failed") || !strings.Contains(line, "operation=provider.register") {
			t.Errorf("%s: logged %q", name, line)
		}
		for _, secret := range []string{"instance-1", "wallet-1", "sink offline"} {
			if strings.Contains(line, secret) {
				t.Errorf("%s: the log carries %q", name, secret)
			}
		}
	}
}

// A sink that hands slog the event as one attribute logs its operation
// and outcome by name, with the fields that are set.
func TestEvent_LogValue(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	logger.Info("audit", "event", audittrail.Event{
		Metadata: audittrail.Metadata{Correlation: "c0ffee", Actor: "a11ce"},
		Time:     at, Operation: "issuer.create_credential_offer", ClientID: "wallet-1",
		Success: false, Detail: "invalid_request",
	})
	logger.Info("audit", "event", audittrail.Event{Time: at, Operation: "verifier.begin", Resource: "03", Success: true})
	logger.Info("audit", "event", audittrail.Event{Time: at, Operation: "provider.revoke_page", Count: 7, Success: false})
	want := []string{
		`level=INFO msg=audit event.operation=issuer.create_credential_offer event.time=2026-01-02T03:04:05.000Z event.outcome=failure event.client_id=wallet-1 event.detail=invalid_request event.correlation=c0ffee event.actor=a11ce`,
		`level=INFO msg=audit event.operation=verifier.begin event.time=2026-01-02T03:04:05.000Z event.outcome=success event.resource=03`,
		`level=INFO msg=audit event.operation=provider.revoke_page event.time=2026-01-02T03:04:05.000Z event.outcome=failure event.count=7`,
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != len(want) {
		t.Fatalf("got %d lines:\n%s", len(lines), buf.String())
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d:\n got %s\nwant %s", i, lines[i], want[i])
		}
	}
}

func TestMetadata(t *testing.T) {
	if got := audittrail.FromContext(t.Context()); got != (audittrail.Metadata{}) {
		t.Errorf("a context without metadata gives %+v", got)
	}
	ctx := audittrail.WithMetadata(t.Context(), [16]byte{0xc0, 0xff, 0xee}, [16]byte{})
	if got := audittrail.FromContext(ctx); got.Correlation != "c0ffee00000000000000000000000000" || got.Actor != "" {
		t.Errorf("metadata = %+v", got)
	}
}
