package issuer_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/issuer"
)

// TestDeferredCredentialHandler_ResolveOncePerInterval: the Deferred
// Credential Endpoint runs Resolve at most once per
// Limits.DeferredIssuancePollInterval per transaction, the interval it
// tells the Wallet to wait between requests (OpenID4VCI 1.0 §8.3), and
// answers a sooner poll as still pending (§9.2's HTTP 202 with
// transaction_id and interval) from the store. The poll that runs
// Resolve is recorded on the transaction.
func TestDeferredCredentialHandler_ResolveOncePerInterval(t *testing.T) {
	f := newDeferralFixture(t) // DeferredIssuancePollInterval: 5s
	ctx := context.Background()
	txID, _ := f.deferOne(t)
	calls := 0
	var seen issuer.DeferredTransactionRecord
	h, err := f.iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{
		ProtectedEndpointConfig: protectedEndpoint(t, &fakeTokens{grant: issuer.Grant{Subject: deferralAuth.Subject, Authorized: deferralAuth}}),
		Resolve: func(_ context.Context, _ issuer.Grant, _ string, tx issuer.DeferredTransactionRecord) error {
			calls++
			seen = tx
			return nil // still pending
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	poll := func(when string, wantCalls int) {
		t.Helper()
		w := postCredentialRequest(t, h, `{"transaction_id":"`+txID+`"}`)
		var pending struct {
			TransactionID string `json:"transaction_id"`
			Interval      int64  `json:"interval"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &pending); err != nil || w.Code != http.StatusAccepted || pending.TransactionID != txID || pending.Interval != 5 {
			t.Fatalf("%s: poll = %d %s, want 202 with the transaction_id and interval 5", when, w.Code, w.Body)
		}
		if calls != wantCalls {
			t.Fatalf("%s: Resolve ran %d times, want %d", when, calls, wantCalls)
		}
	}

	poll("first poll", 1)
	poll("second poll, at once", 1)
	record, err := f.store.Get(ctx, txID)
	if err != nil {
		t.Fatal(err)
	}
	if !record.LastPolledAt.Equal(f.clock.now) {
		t.Errorf("LastPolledAt = %v, want the first poll's instant %v", record.LastPolledAt, f.clock.now)
	}
	if !seen.LastPolledAt.Equal(f.clock.now) {
		t.Errorf("Resolve's record has LastPolledAt %v, want the poll's instant %v", seen.LastPolledAt, f.clock.now)
	}

	f.clock.now = f.clock.now.Add(4 * time.Second)
	poll("poll within the interval", 1)
	f.clock.now = f.clock.now.Add(time.Second)
	poll("poll an interval after the first", 2)
	poll("poll right after that", 2)
	if record, err = f.store.Get(ctx, txID); err != nil || !record.LastPolledAt.Equal(f.clock.now) {
		t.Errorf("LastPolledAt = %v, %v; want the second Resolve's instant %v", record.LastPolledAt, err, f.clock.now)
	}
}

// A poll that Resolve resolves is answered with what Resolve decided,
// as before: the interval limits how often Resolve runs, never what a
// poll running it gets back.
func TestDeferredCredentialHandler_ResolvedPollGetsTheCredential(t *testing.T) {
	f := newDeferralFixture(t)
	txID, _ := f.deferOne(t)
	h, err := f.iss.DeferredCredentialHandler(issuer.DeferredCredentialHandlerConfig{
		ProtectedEndpointConfig: protectedEndpoint(t, &fakeTokens{grant: issuer.Grant{Subject: deferralAuth.Subject, Authorized: deferralAuth}}),
		Resolve: func(ctx context.Context, _ issuer.Grant, txID string, tx issuer.DeferredTransactionRecord) error {
			if tx.LastPolledAt.IsZero() {
				t.Error("Resolve's record doesn't carry the poll's instant")
			}
			return f.iss.IssueDeferredCredential(ctx, txID, issuer.DeferredIssuance{SDJWTClaims: testSDJWTClaims()})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := postCredentialRequest(t, h, `{"transaction_id":"`+txID+`"}`); w.Code != http.StatusOK {
		t.Fatalf("poll = %d %s, want 200 with the credential", w.Code, w.Body)
	}
}
