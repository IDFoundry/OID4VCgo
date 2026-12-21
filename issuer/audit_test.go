package issuer_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func TestAudit_RequestDeferredCredential(t *testing.T) {
	store := newFakeDeferredTransactionStore()
	sink := newFakeAuditSink()
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.DeferredTransactions = store
	deps.Audit = sink
	iss := newTestIssuer(t, cfg, deps)

	store.put("txn-1", issuer.DeferredTransactionRecord{
		ClientID: "client-a", Status: issuer.DeferredTransactionIssued,
		CredentialConfigurationID: "IdentityCredential", RequestedByConfigurationID: true,
		Credentials: []oid4vci.IssuedCredential{{Credential: "signed-credential"}},
	})
	auth := issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a"), Scopes: []string{"identity_credential"}}
	if _, err := iss.RequestDeferredCredential(context.Background(), auth,
		issuer.DeferredCredentialRequest{TransactionID: "txn-1"},
	); err != nil {
		t.Fatalf("RequestDeferredCredential: %v", err)
	}

	events := sink.recorded()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	if events[0].Operation != issuer.AuditEventRequestDeferredCredential.Operation() {
		t.Errorf("Operation = %q, want AuditEventRequestDeferredCredential's", events[0].Operation)
	}
	if !events[0].Success || events[0].Detail != "" {
		t.Errorf("Success = %t, Detail = %q, want a success without detail", events[0].Success, events[0].Detail)
	}
	if events[0].ClientID != "client-a" {
		t.Errorf("ClientID = %q, want client-a", events[0].ClientID)
	}

	// A second attempt against the now-invalidated transaction must
	// still record exactly one more event, this time a failure.
	if _, err := iss.RequestDeferredCredential(context.Background(), auth,
		issuer.DeferredCredentialRequest{TransactionID: "txn-1"},
	); err == nil {
		t.Fatal("second RequestDeferredCredential = nil error, want error (transaction already invalidated)")
	}
	events = sink.recorded()
	if len(events) != 2 {
		t.Fatalf("got %d audit events, want 2", len(events))
	}
	if events[1].Success {
		t.Error("Success = true, want a failure")
	}
	if events[1].Detail == "" {
		t.Error("Detail is empty, want a safe error-code summary")
	}
}

func TestAudit_RequestCredential(t *testing.T) {
	sink := newFakeAuditSink()
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, deps *issuer.Dependencies) {
		deps.Audit = sink
	})
	nonce := f.issueNonce(t)
	proof := buildJWTProof(t, testP256Key(t), testIssuer, nonce)

	if _, err := f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-b"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID,
		Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: {proof}},
		SDJWTClaims:               testSDJWTClaims(),
	}); err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}

	events := sink.recorded()
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1", len(events))
	}
	if events[0].Operation != "issuer.request_credential" {
		t.Errorf("Operation = %q, want issuer.request_credential", events[0].Operation)
	}
	if !events[0].Success {
		t.Error("Success = false, want a success")
	}
	if events[0].ClientID != "client-b" {
		t.Errorf("ClientID = %q, want client-b", events[0].ClientID)
	}

	// A second, unrelated failure must still record exactly one more
	// event.
	if _, err := f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-b"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
		CredentialConfigurationID: "NoSuchConfig",
	}); err == nil {
		t.Fatal("second RequestCredential = nil error, want error (unknown credential_configuration_id)")
	}
	events = sink.recorded()
	if len(events) != 2 {
		t.Fatalf("got %d audit events, want 2", len(events))
	}
	if events[1].Success {
		t.Error("Success = true, want a failure")
	}
	if events[1].Detail != string(issuer.ErrorUnknownCredentialConfig) {
		t.Errorf("Detail = %q, want %q", events[1].Detail, issuer.ErrorUnknownCredentialConfig)
	}
}

func TestAudit_ExchangePreAuthorizedCode(t *testing.T) {
	sink := newFakeAuditSink()
	f := newPreAuthorizedCodeFixtureWith(t, func(_ *issuer.Config, deps *issuer.Dependencies) {
		deps.Audit = sink
	})
	f.issue(t, "code-1", issuer.PreAuthorizedCodeRecord{
		Scopes: []string{"identity_credential"}, ExpiresAt: f.now.Add(time.Minute),
	})

	if _, err := f.iss.ExchangePreAuthorizedCode(context.Background(), issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: "code-1", Verified: anonymousTokenRequest(),
	}); err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}

	events := sink.recorded()
	if len(events) != 2 {
		t.Fatalf("got %d audit events, want 2", len(events))
	}
	if events[0].Operation != issuer.AuditEventIssuePreAuthorizedCode.Operation() || !events[0].Success {
		t.Fatalf("issuing code: %+v", events[0])
	}
	if events[1].Operation != issuer.AuditEventExchangePreAuthorizedCode.Operation() {
		t.Errorf("Operation = %q, want AuditEventExchangePreAuthorizedCode's", events[1].Operation)
	}
	if !events[1].Success {
		t.Error("Success = false, want a success")
	}
	if events[1].ClientID != "" {
		t.Errorf("ClientID = %q, want empty (the pre-authorized_code grant never authenticates the client)", events[1].ClientID)
	}

	// Re-using the now-consumed code must still record exactly one
	// more event, this time a failure.
	if _, err := f.iss.ExchangePreAuthorizedCode(context.Background(), issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: "code-1", Verified: anonymousTokenRequest(),
	}); err == nil {
		t.Fatal("second ExchangePreAuthorizedCode = nil error, want error (code already consumed)")
	}
	events = sink.recorded()
	if len(events) != 3 {
		t.Fatalf("got %d audit events, want 3", len(events))
	}
	if events[2].Success {
		t.Error("Success = true, want a failure")
	}
}

func TestAudit_DisabledWhenNil(t *testing.T) {
	// deps.Audit deliberately left nil (validDependencies's own
	// default) — every operation must still work, exactly as before
	// this feature existed.
	f := newCredentialEndpointFixture(t)
	nonce := f.issueNonce(t)
	proof := buildJWTProof(t, testP256Key(t), testIssuer, nonce)
	if _, err := f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID,
		Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: {proof}},
		SDJWTClaims:               testSDJWTClaims(),
	}); err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
}

// A delivery failure reaches the recorder's own OnError with the event
// it could not record, and the issuer's events carry the context's
// metadata.
func TestOfferAndNotificationAuditDelivery(t *testing.T) {
	cfg, deps := validConfig(t), validDependencies(t)
	var events, failed []audittrail.Event
	unavailable := errors.New("sink offline")
	deps.Audit = audittrail.RecorderFuncs{
		RecordFunc: func(_ context.Context, e audittrail.Event) error { events = append(events, e); return unavailable },
		OnErrorFunc: func(_ context.Context, e audittrail.Event, err error) {
			if !errors.Is(err, unavailable) {
				t.Fatal(err)
			}
			failed = append(failed, e)
		},
	}
	iss := newTestIssuer(t, cfg, deps)
	ctx := audittrail.WithMetadata(t.Context(), [16]byte{1}, [16]byte{2})
	if _, err := iss.CreateCredentialOffer(ctx, issuer.CreateCredentialOfferRequest{CredentialConfigurationIDs: []string{testSDJWTConfigID}}); err != nil {
		t.Fatal(err)
	}
	if err := iss.RequestNotification(ctx, issuer.AuthorizedRequest{}, issuer.NotificationRequest{}); err == nil {
		t.Fatal("accepted an incomplete notification")
	}
	if len(failed) != 2 || len(events) != 2 || events[0].Operation != "issuer.create_credential_offer" || !events[0].Success || events[1].Operation != "issuer.request_notification" || events[1].Success {
		t.Fatalf("events: %+v, deliveries failed: %d", events, len(failed))
	}
	if failed[0].Operation != events[0].Operation || failed[1].Detail != events[1].Detail {
		t.Fatalf("OnError got %+v", failed)
	}
	if events[0].Metadata != audittrail.FromContext(ctx) || len(events[1].Actor) != 32 {
		t.Fatal("missing scoped metadata")
	}
}

// auditEventTypeNames is every AuditEventType constant and its name.
var auditEventTypeNames = map[issuer.AuditEventType]string{
	issuer.AuditEventExchangePreAuthorizedCode: "exchange_pre_authorized_code",
	issuer.AuditEventRequestCredential:         "request_credential",
	issuer.AuditEventRequestDeferredCredential: "request_deferred_credential",
	issuer.AuditEventIssueDeferredCredential:   "issue_deferred_credential",
	issuer.AuditEventDenyDeferredCredential:    "deny_deferred_credential",
	issuer.AuditEventRedeemPreAuthorizedCode:   "redeem_pre_authorized_code",
	issuer.AuditEventCreateCredentialOffer:     "create_credential_offer",
	issuer.AuditEventGetCredentialOffer:        "get_credential_offer",
	issuer.AuditEventRevokeCredentialOffer:     "revoke_credential_offer",
	issuer.AuditEventCreatePreAuthorizedOffer:  "create_pre_authorized_offer",
	issuer.AuditEventIssuePreAuthorizedCode:    "issue_pre_authorized_code",
	issuer.AuditEventRequestNotification:       "request_notification",
}

func TestAuditEventType_String(t *testing.T) {
	for eventType, want := range auditEventTypeNames {
		if got := eventType.String(); got != want {
			t.Errorf("AuditEventType(%d).String() = %q, want %q", uint8(eventType), got, want)
		}
	}
	// Only a constant has a name: the reserved value between them, and
	// any beyond the last, print as their number.
	for v := issuer.AuditEventType(0); v <= issuer.AuditEventRequestNotification+1; v++ {
		if _, named := auditEventTypeNames[v]; named {
			continue
		}
		if got, want := v.String(), fmt.Sprintf("AuditEventType(%d)", uint8(v)); got != want {
			t.Errorf("value %d prints %q, want %q", uint8(v), got, want)
		}
	}
}

// Every event type maps onto the audittrail.Event Operation of its
// name under the issuer's prefix, each distinct from the others'.
func TestAuditEventType_Operation(t *testing.T) {
	operations := map[string]issuer.AuditEventType{}
	for eventType, name := range auditEventTypeNames {
		got := eventType.Operation()
		if want := "issuer." + name; got != want {
			t.Errorf("AuditEventType(%d).Operation() = %q, want %q", uint8(eventType), got, want)
		}
		if other, taken := operations[got]; taken {
			t.Errorf("%v and %v share the operation %q", other, eventType, got)
		}
		operations[got] = eventType
	}
	if got, want := issuer.AuditEventType(0).Operation(), "issuer.AuditEventType(0)"; got != want {
		t.Errorf("an unknown value's operation is %q, want %q", got, want)
	}
}
