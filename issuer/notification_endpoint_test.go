package issuer_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/issuer"
)

func TestIssueNotificationID(t *testing.T) {
	store := newFakeNotificationStore()
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	iss := newTestIssuer(t, cfg, deps)

	id, err := iss.IssueNotificationID(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a")})
	if err != nil {
		t.Fatalf("IssueNotificationID: %v", err)
	}
	if id == "" {
		t.Fatalf("notification id is empty")
	}

	record, err := store.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if record.ClientID != "client-a" {
		t.Errorf("ClientID = %q, want %q", record.ClientID, "client-a")
	}
}

func TestIssueNotificationID_RejectsWhenNotConfigured(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.Notification = fapi.URL{}
	deps := validDependencies(t)
	deps.Notifications = nil
	iss := newTestIssuer(t, cfg, deps)

	if _, err := iss.IssueNotificationID(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}); err == nil {
		t.Fatalf("IssueNotificationID = nil error, want error")
	}
}

func TestRequestCredential_LeavesNotificationIDEmptyWhenNotConfigured(t *testing.T) {
	f := newCredentialEndpointFixture(t)
	nonce := f.issueNonce(t)
	proof := buildJWTProof(t, testP256Key(t), testIssuer, nonce)

	result, err := requestSDJWTWithProof(f, oid4vci.ProofTypeJWT, proof)
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	if result.NotificationID != "" {
		t.Errorf("NotificationID = %q, want empty (notifications not configured in this fixture)", result.NotificationID)
	}
}

func TestRequestCredential_SetsNotificationIDWhenConfigured(t *testing.T) {
	store := newFakeNotificationStore()
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	iss := newTestIssuer(t, cfg, deps)

	nonceResult, err := iss.RequestNonce(context.Background())
	if err != nil {
		t.Fatalf("RequestNonce: %v", err)
	}
	proof := buildJWTProof(t, testP256Key(t), testIssuer, nonceResult.CNonce)

	result, err := iss.RequestCredential(context.Background(),
		issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a"), Scopes: []string{"identity_credential"}},
		issuer.CredentialRequest{
			CredentialConfigurationID: "IdentityCredential",
			Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: {proof}},
			SDJWTClaims:               testSDJWTClaims(),
		},
	)
	if err != nil {
		t.Fatalf("RequestCredential: %v", err)
	}
	if result.NotificationID == "" {
		t.Fatalf("NotificationID is empty, want a fresh value")
	}
	record, err := store.Get(context.Background(), result.NotificationID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if record.ClientID != "client-a" {
		t.Errorf("ClientID = %q, want %q", record.ClientID, "client-a")
	}
}

func TestRequestNotification_Succeeds(t *testing.T) {
	store := newFakeNotificationStore()
	handler := &fakeNotificationHandler{}
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	deps.NotificationHandler = handler
	iss := newTestIssuer(t, cfg, deps)

	store.put("notif-1", issuer.NotificationRecord{ClientID: "client-a"})

	err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a")}, issuer.NotificationRequest{
		NotificationID:   "notif-1",
		Event:            oid4vci.NotificationEventCredentialAccepted,
		EventDescription: "stored ok",
	})
	if err != nil {
		t.Fatalf("RequestNotification: %v", err)
	}
	if len(handler.calls) != 1 {
		t.Fatalf("handler calls = %d, want 1", len(handler.calls))
	}
	call := handler.calls[0]
	if call.NotificationID != "notif-1" || call.Event != oid4vci.NotificationEventCredentialAccepted || call.Description != "stored ok" {
		t.Errorf("call = %+v", call)
	}
}

func TestRequestNotification_SucceedsWithoutHandler(t *testing.T) {
	store := newFakeNotificationStore()
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	iss := newTestIssuer(t, cfg, deps)

	store.put("notif-1", issuer.NotificationRecord{})

	err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}, issuer.NotificationRequest{
		NotificationID: "notif-1",
		Event:          oid4vci.NotificationEventCredentialAccepted,
	})
	if err != nil {
		t.Fatalf("RequestNotification: %v", err)
	}
}

func TestRequestNotification_IsIdempotent(t *testing.T) {
	store := newFakeNotificationStore()
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	iss := newTestIssuer(t, cfg, deps)

	store.put("notif-1", issuer.NotificationRecord{})

	req := issuer.NotificationRequest{NotificationID: "notif-1", Event: oid4vci.NotificationEventCredentialAccepted}
	for i := 0; i < 3; i++ {
		if err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}, req); err != nil {
			t.Fatalf("RequestNotification (call %d): %v", i, err)
		}
	}
}

func TestRequestNotification_RejectsInvalidRequest(t *testing.T) {
	store := newFakeNotificationStore()
	store.put("notif-1", issuer.NotificationRecord{})
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	iss := newTestIssuer(t, cfg, deps)

	cases := map[string]issuer.NotificationRequest{
		"missing notification_id": {Event: oid4vci.NotificationEventCredentialAccepted},
		"missing event":           {NotificationID: "notif-1"},
		"invalid event":           {NotificationID: "notif-1", Event: "bogus"},
		"event_description with quote": {
			NotificationID: "notif-1", Event: oid4vci.NotificationEventCredentialAccepted, EventDescription: `bad "quote"`,
		},
		"event_description with backslash": {
			NotificationID: "notif-1", Event: oid4vci.NotificationEventCredentialAccepted, EventDescription: `bad\path`,
		},
		"event_description with control character": {
			NotificationID: "notif-1", Event: oid4vci.NotificationEventCredentialAccepted, EventDescription: "bad\ndescription",
		},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}, req)
			assertIssuerError(t, err, issuer.ErrorInvalidNotificationRequest)
		})
	}
}

// TestRequestNotification_Expiry: with Limits.NotificationLifetime, a
// notification_id carries an ExpiresAt and is answered as unknown once
// past it; without, it never expires.
func TestRequestNotification_Expiry(t *testing.T) {
	ctx := context.Background()
	auth := issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a")}
	notify := func(iss *issuer.Issuer, id string) error {
		return iss.RequestNotification(ctx, auth, issuer.NotificationRequest{NotificationID: id, Event: oid4vci.NotificationEventCredentialAccepted})
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, lifetime := range []time.Duration{0, time.Hour} {
		store := newFakeNotificationStore()
		cfg := validConfig(t)
		cfg.Limits.NotificationLifetime = lifetime
		deps := validDependencies(t)
		deps.Notifications = store
		clock := now
		deps.Clock = issuer.ClockFunc(func() time.Time { return clock })
		iss := newTestIssuer(t, cfg, deps)

		id, err := iss.IssueNotificationID(ctx, auth)
		if err != nil {
			t.Fatalf("IssueNotificationID: %v", err)
		}
		record, err := store.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		var want time.Time
		if lifetime > 0 {
			want = now.Add(lifetime)
		}
		if !record.ExpiresAt.Equal(want) {
			t.Errorf("lifetime %s: ExpiresAt = %v, want %v", lifetime, record.ExpiresAt, want)
		}
		clock = now.Add(lifetime - time.Second)
		if err := notify(iss, id); err != nil {
			t.Errorf("lifetime %s: notification before expiry: %v", lifetime, err)
		}
		clock = now.Add(lifetime + 24*time.Hour)
		err = notify(iss, id)
		if lifetime == 0 && err != nil {
			t.Errorf("no lifetime: notification a day later: %v", err)
		}
		if lifetime > 0 {
			assertIssuerError(t, err, issuer.ErrorInvalidNotificationID)
		}
	}

	cfg := validConfig(t)
	cfg.Limits.NotificationLifetime = -time.Second
	if _, err := issuer.New(cfg, validDependencies(t)); err == nil || !strings.Contains(err.Error(), "notification_lifetime") {
		t.Errorf("New with a negative notification_lifetime = %v, want it refused", err)
	}
}

func TestRequestNotification_RejectsUnknownNotificationID(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}, issuer.NotificationRequest{
		NotificationID: "no-such-id",
		Event:          oid4vci.NotificationEventCredentialAccepted,
	})
	assertIssuerError(t, err, issuer.ErrorInvalidNotificationID)
}

// TestRequestNotification_RejectsMismatchedClient checks a notification_id
// issued to a client can't be used by another client, nor by an
// anonymous token (NoClientIdentity) that only knows the ID.
func TestRequestNotification_RejectsMismatchedClient(t *testing.T) {
	for name, identity := range map[string]issuer.ClientIdentity{
		"another client":  issuer.KnownClientID("client-b"),
		"anonymous token": issuer.NoClientIdentity{},
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeNotificationStore()
			store.put("notif-1", issuer.NotificationRecord{ClientID: "client-a"})
			cfg := validConfig(t)
			deps := validDependencies(t)
			deps.Notifications = store
			iss := newTestIssuer(t, cfg, deps)

			err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: identity}, issuer.NotificationRequest{
				NotificationID: "notif-1",
				Event:          oid4vci.NotificationEventCredentialAccepted,
			})
			assertIssuerError(t, err, issuer.ErrorInvalidNotificationID)
		})
	}
}

// TestRequestNotification_RejectsAnotherSubject: a HAIP client_id names
// a whole wallet solution, so a notification_id is bound to the access
// token's subject too — another installation of the same wallet, with
// its own subject, can't report on someone else's credential.
func TestRequestNotification_RejectsAnotherSubject(t *testing.T) {
	store := newFakeNotificationStore()
	store.put("notif-1", issuer.NotificationRecord{ClientID: "client-a", Subject: "holder-1"})
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	iss := newTestIssuer(t, cfg, deps)
	req := issuer.NotificationRequest{NotificationID: "notif-1", Event: oid4vci.NotificationEventCredentialDeleted}

	err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a"), Subject: "holder-2"}, req)
	assertIssuerError(t, err, issuer.ErrorInvalidNotificationID)
	if err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("client-a"), Subject: "holder-1"}, req); err != nil {
		t.Errorf("the subject it was issued to: %v", err)
	}
}

func TestRequestNotification_RejectsWhenNotConfigured(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.Notification = fapi.URL{}
	deps := validDependencies(t)
	deps.Notifications = nil
	iss := newTestIssuer(t, cfg, deps)

	err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}, issuer.NotificationRequest{
		NotificationID: "anything",
		Event:          oid4vci.NotificationEventCredentialAccepted,
	})
	if err == nil {
		t.Fatalf("RequestNotification = nil error, want error")
	}
}

func TestRequestNotification_PropagatesHandlerError(t *testing.T) {
	store := newFakeNotificationStore()
	store.put("notif-1", issuer.NotificationRecord{})
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Notifications = store
	deps.NotificationHandler = &fakeNotificationHandler{err: errHandlerFailed}
	iss := newTestIssuer(t, cfg, deps)

	err := iss.RequestNotification(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client")}, issuer.NotificationRequest{
		NotificationID: "notif-1",
		Event:          oid4vci.NotificationEventCredentialFailure,
	})
	if err == nil {
		t.Fatalf("RequestNotification = nil error, want error")
	}
	var ierr *issuer.Error
	if errors.As(err, &ierr) {
		t.Fatalf("RequestNotification returned an *issuer.Error (%v), want a plain error for a handler failure", ierr)
	}
	if !strings.Contains(err.Error(), "simulated handler failure") {
		t.Errorf("Error() = %q, want it to mention the handler failure", err.Error())
	}
}

const errHandlerFailed = fakeErr("simulated handler failure")
