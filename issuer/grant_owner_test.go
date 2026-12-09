package issuer_test

import (
	"context"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

type legacyNotificationStore struct{ *fakeNotificationStore }

func (s legacyNotificationStore) Issue(ctx context.Context, id string, record issuer.NotificationRecord) error {
	record.AuthorizationServer = ""
	return s.fakeNotificationStore.Issue(ctx, id, record)
}

func TestProductionMultiASStoreReadBack(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	first := mustAS(t, "https://as-one.example")
	cfg.AuthorizationServers = []fapi.URL{first, mustAS(t, "https://as-two.example")}
	deps.Notifications = assuredNotificationStore{legacyNotificationStore{newFakeNotificationStore()}, issuer.StoreCapabilities{Durable: true}}
	iss := newTestIssuer(t, cfg, deps)
	auth := issuer.AuthorizedRequest{
		AuthorizationServer: first.String(), ClientIdentity: issuer.KnownClientID("client-a"),
		Audience: []string{cfg.Issuer.String()},
	}
	for range 2 {
		id, err := iss.IssueNotificationID(t.Context(), auth)
		if id != "" || err == nil || !strings.Contains(err.Error(), "AuthorizationServer") {
			t.Fatalf("notification saved by a legacy store: id %q, error %v", id, err)
		}
	}
}

func TestDeferredGrantOwnerAcrossRestart(t *testing.T) {
	servers := []fapi.URL{mustAS(t, "https://as-one.example"), mustAS(t, "https://as-two.example")}
	var cfg issuer.Config
	var deps issuer.Dependencies
	f := newDeferralFixture(t, func(c *issuer.Config, d *issuer.Dependencies) {
		c.AuthorizationServers = servers
		cfg, deps = *c, *d
	})
	first, second := deferralAuth, deferralAuth
	first.AuthorizationServer, second.AuthorizationServer = servers[0].String(), servers[1].String()
	tx, _ := f.deferFor(t, first)
	record, err := f.store.Get(t.Context(), tx)
	if err != nil || record.AuthorizationServer != first.AuthorizationServer {
		t.Fatalf("deferred record AS %q, error %v", record.AuthorizationServer, err)
	}

	restarted := newTestIssuer(t, cfg, deps)
	poll := issuer.DeferredCredentialRequest{TransactionID: tx}
	_, err = restarted.RequestDeferredCredential(t.Context(), second, poll)
	assertIssuerError(t, err, issuer.ErrorInvalidTransactionID)
	if err := restarted.IssueDeferredCredential(t.Context(), tx, issuer.DeferredIssuance{SDJWTClaims: testSDJWTClaims()}); err != nil {
		t.Fatal(err)
	}
	result, err := restarted.RequestDeferredCredential(t.Context(), first, poll)
	if err != nil || len(result.Credentials) != 1 || result.NotificationID == "" {
		t.Fatalf("collect original grant after restart: %+v, %v", result, err)
	}
	event := issuer.NotificationRequest{NotificationID: result.NotificationID, Event: oid4vci.NotificationEventCredentialAccepted}
	assertIssuerError(t, restarted.RequestNotification(t.Context(), second, event), issuer.ErrorInvalidNotificationID)
	if err := restarted.RequestNotification(t.Context(), first, event); err != nil {
		t.Fatalf("notify under original grant: %v", err)
	}
}

func TestLegacyRecordAuthorizationServer(t *testing.T) {
	first, second := mustAS(t, "https://as-one.example"), mustAS(t, "https://as-two.example")
	cfg, deps := validConfig(t), validDependencies(t)
	deferred, notifications := newFakeDeferredTransactionStore(), newFakeNotificationStore()
	deps.DeferredTransactions, deps.Notifications = deferred, notifications
	auth := deferralAuth
	auth.AuthorizationServer = first.String()
	deferred.put("legacy", issuer.DeferredTransactionRecord{
		Owner: cfg.Issuer.String(), ClientID: auth.ClientID(), Subject: auth.Subject, Status: issuer.DeferredTransactionPending,
	})
	notifications.put("legacy", issuer.NotificationRecord{Owner: cfg.Issuer.String(), ClientID: auth.ClientID(), Subject: auth.Subject})
	poll := issuer.DeferredCredentialRequest{TransactionID: "legacy"}
	event := issuer.NotificationRequest{NotificationID: "legacy", Event: oid4vci.NotificationEventCredentialAccepted}

	cfg.AuthorizationServers = []fapi.URL{first}
	single := newTestIssuer(t, cfg, deps)
	if _, err := single.RequestDeferredCredential(t.Context(), auth, poll); err != nil {
		t.Fatalf("single-AS legacy transaction: %v", err)
	}
	if err := single.RequestNotification(t.Context(), auth, event); err != nil {
		t.Fatalf("single-AS legacy notification: %v", err)
	}
	cfg.AuthorizationServers = []fapi.URL{first, second}
	multiple := newTestIssuer(t, cfg, deps)
	_, err := multiple.RequestDeferredCredential(t.Context(), auth, poll)
	assertIssuerError(t, err, issuer.ErrorInvalidTransactionID)
	assertIssuerError(t, multiple.RequestNotification(t.Context(), auth, event), issuer.ErrorInvalidNotificationID)
	for _, as := range []string{"", "https://unconfigured.example"} {
		auth.AuthorizationServer = as
		_, err := multiple.IssueNotificationID(t.Context(), auth)
		assertIssuerError(t, err, issuer.ErrorInvalidToken)
	}
}

type notificationReadBack struct {
	issuer.NotificationStore
	adjust func(*string, *string, *time.Time)
}

func (s notificationReadBack) Get(ctx context.Context, id string) (issuer.NotificationRecord, error) {
	record, err := s.NotificationStore.Get(ctx, id)
	if err == nil {
		s.adjust(&record.ClientID, &record.Subject, &record.ExpiresAt)
	}
	return record, err
}

type deferredReadBack struct {
	issuer.DeferredTransactionStore
	adjust func(*string, *string, *time.Time)
}

func (s deferredReadBack) Get(ctx context.Context, id string) (issuer.DeferredTransactionRecord, error) {
	record, err := s.DeferredTransactionStore.Get(ctx, id)
	if err == nil {
		s.adjust(&record.ClientID, &record.Subject, &record.ExpiresAt)
	}
	return record, err
}

func TestProductionGrantStoreReadBack(t *testing.T) {
	for _, kind := range []string{"notification", "deferred"} {
		for _, field := range []string{"ClientID", "Subject", "ExpiresAt"} {
			t.Run(kind+"/"+field, func(t *testing.T) {
				cfg, deps := preAuthorizedCodeProductionConfig(t)
				cfg.Limits.NotificationLifetime = time.Hour
				reads := 0
				mismatch := true
				adjust := func(client, subject *string, expires *time.Time) {
					reads++
					*expires = expires.UTC()
					if mismatch {
						switch field {
						case "ClientID":
							*client = ""
						case "Subject":
							*subject = ""
						case "ExpiresAt":
							*expires = expires.Add(time.Second)
						}
					}
				}
				deps.Notifications = assuredNotificationStore{notificationReadBack{deps.Notifications, adjust}, issuer.StoreCapabilities{Durable: true}}
				deps.DeferredTransactions = assuredDeferredTransactionStore{deferredReadBack{deps.DeferredTransactions, adjust}, issuer.StoreCapabilities{Durable: true, AtomicConsume: true}}
				iss := newTestIssuer(t, cfg, deps)
				auth := deferralAuth
				auth.Audience = []string{cfg.Issuer.String()}
				issue := func(auth issuer.AuthorizedRequest) (string, error) {
					if kind == "notification" {
						return iss.IssueNotificationID(t.Context(), auth)
					}
					nonce, err := iss.RequestNonce(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					r, err := iss.RequestCredential(t.Context(), auth, issuer.CredentialRequest{
						CredentialConfigurationID: testSDJWTConfigID,
						Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: {buildJWTProof(t, testP256Key(t), cfg.Issuer.String(), nonce.CNonce)}},
						Defer:                     &issuer.Deferral{},
					})
					return r.TransactionID, err
				}
				// An unbound first record cannot certify a populated client or subject.
				if field == "ClientID" || field == "Subject" && kind == "notification" {
					anonymous := auth
					anonymous.ClientIdentity = issuer.NoClientIdentity{}
					if kind == "notification" {
						anonymous.Subject = ""
					}
					if id, err := issue(anonymous); err != nil || id == "" {
						t.Fatalf("anonymous grant: %q, %v", id, err)
					}
				}
				if id, err := issue(auth); err == nil || !strings.Contains(err.Error(), field) || id != "" {
					t.Fatalf("read back %s: id %q, error %v", field, id, err)
				}
				mismatch = false
				if id, err := issue(auth); err != nil || id == "" {
					t.Fatalf("corrected grant: %q, %v", id, err)
				}
				checked := reads
				if id, err := issue(auth); err != nil || id == "" || reads != checked {
					t.Fatalf("verified store: %q, %v, reads %d (was %d)", id, err, reads, checked)
				}
			})
		}
	}
}
