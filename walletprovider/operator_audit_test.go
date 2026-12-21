package walletprovider_test

import (
	"context"
	"errors"
	"testing"

	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

func TestProviderAuditAcrossLifecycle(t *testing.T) {
	var events []audittrail.Event
	unavailable := errors.New("sink offline")
	failures := 0
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.Audit = audittrail.RecorderFuncs{
			RecordFunc:    func(_ context.Context, e audittrail.Event) error { events = append(events, e); return unavailable },
			ReferenceFunc: func(context.Context, string) [16]byte { return [16]byte{3} },
			OnErrorFunc: func(_ context.Context, e audittrail.Event, err error) {
				if !errors.Is(err, unavailable) || e.Operation == "" {
					t.Errorf("OnError got %+v, %v", e, err)
				}
				failures++
			},
		}
	})
	in, _ := h.register(kindStrongBox)
	ik := h.newInstanceKey(in.ID, kindStrongBox)
	_, err := h.walletAttestation(in.ID, &ik.PublicKey, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := audittrail.WithMetadata(t.Context(), [16]byte{1}, [16]byte{2})
	if err := h.p.Suspend(ctx, in.ID, "private operator note"); err != nil {
		t.Fatal(err)
	}
	if err := h.p.Resume(ctx, in.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.p.RevokeWherePage(ctx, walletprovider.RevocationBatch{Workers: 1}, func(i walletprovider.Instance) bool { return i.ID == in.ID }, "private operator note"); err != nil {
		t.Fatal(err)
	}
	if err := h.p.Resume(ctx, in.ID); err == nil {
		t.Fatal("revoked instance resumed")
	}
	if failures != len(events) {
		t.Fatalf("missing sink failure reports: %d of %d", failures, len(events))
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Operation] = true
		if e.Operation == "provider.suspend" && (!e.Success || len(e.Resource) != 32 || e.Metadata != audittrail.FromContext(ctx)) {
			t.Fatalf("suspension: %+v", e)
		}
	}
	for _, op := range []string{"provider.register", "provider.wallet_attestation", "provider.suspend", "provider.resume", "provider.revoke_matched", "provider.revoke_page"} {
		if !seen[op] {
			t.Errorf("missing %s", op)
		}
	}
	if events[len(events)-1].Success {
		t.Fatal("refusal recorded as success")
	}
}
