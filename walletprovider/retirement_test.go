package walletprovider_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/walletprovider"
)

func TestRetireInstanceWaitsForKeysAndTransitions(t *testing.T) {
	h := newHarness(t, withRetention)
	ctx := t.Context()
	in, _ := h.register(kindStrongBox)
	key := h.newInstanceKey(in.ID, kindStrongBox)
	retain := h.instanceKey(&key.PublicKey).RetainUntil
	if err := h.p.RetireInstance(ctx, in.ID); !errors.Is(err, walletprovider.ErrInstanceInUse) {
		t.Fatalf("retirement with a live attestation: %v", err)
	}
	h.clock.advance(retain.Sub(h.clock.now()))
	if err := h.p.RetireInstance(ctx, in.ID); !errors.Is(err, walletprovider.ErrInstanceInUse) {
		t.Fatalf("retirement at key retention deadline: %v", err)
	}
	h.clock.advance(time.Second)
	if err := h.p.Suspend(ctx, in.ID, "administrative hold"); err != nil {
		t.Fatal(err)
	}
	if err := h.p.RetireInstance(ctx, in.ID); !errors.Is(err, walletprovider.ErrInstanceInUse) {
		t.Fatalf("retirement of a suspended instance: %v", err)
	}
	if err := h.p.Resume(ctx, in.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.p.RetireInstance(ctx, in.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.deps.InstanceKeys.Get(ctx, h.thumbprint(&key.PublicKey)); !errors.Is(err, walletprovider.ErrNotFound) {
		t.Errorf("read key after retirement: %v", err)
	}
}

func TestRetirementHonorsIncidentRule(t *testing.T) {
	var blocked bool
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.RevocationRules = ruleCheck(func(walletprovider.Instance) (bool, error) { return blocked, nil })
	})
	in, key := h.register(kindStrongBox)
	h.clock.advance(2 * time.Hour)
	blocked = true
	if err := h.p.RetireInstance(t.Context(), in.ID); err != nil {
		t.Fatal(err)
	}
	blocked = false
	ch := h.challenge(walletprovider.PurposeRegistration)
	_, err := h.p.Register(t.Context(), walletprovider.RegisterRequest{
		RegistrationKey: &key.PublicKey, Challenge: ch, Evidence: evidence(t, kindStrongBox, ch, &key.PublicKey),
	})
	if !errors.Is(err, walletprovider.ErrInstanceKeyRegistered) {
		t.Fatalf("registration after retiring an instance matched by a rule: %v", err)
	}
}

type retiringInstances struct {
	*walletprovider.MemoryInstanceStore
	beforeRetire func(string) error
}

func (s *retiringInstances) Retire(ctx context.Context, id string, rev uint64) error {
	if err := s.beforeRetire(id); err != nil {
		return err
	}
	return s.MemoryInstanceStore.Retire(ctx, id, rev)
}

func TestRetireInactivePageResumesAfterInterruption(t *testing.T) {
	s := &retiringInstances{MemoryInstanceStore: &walletprovider.MemoryInstanceStore{}}
	h := newHarness(t, func(c *walletprovider.Config, d *walletprovider.Dependencies) {
		c.InstanceRetention, d.Instances = 4*time.Hour, s
	})
	ids := make([]string, 3)
	for i := range ids {
		in, _ := h.register(kindStrongBox)
		ids[i] = in.ID
	}
	slices.Sort(ids)
	ctx := t.Context()
	h.clock.advance(4*time.Hour - time.Nanosecond)
	if page, err := h.p.RetireInactivePage(ctx, "", 0); err != nil || page.Retired != 0 || !page.Done {
		t.Fatalf("page before the idle deadline = %+v, %v", page, err)
	}
	h.clock.advance(time.Nanosecond)
	s.beforeRetire = func(id string) error {
		if id == ids[1] {
			return errStoreHiccup
		}
		return nil
	}
	first, err := h.p.RetireInactivePage(ctx, "", 0)
	if !errors.Is(err, errStoreHiccup) || first.After != ids[0] || first.Retired != 1 || first.Done {
		t.Fatalf("interrupted page = %+v, %v", first, err)
	}
	s.beforeRetire = func(string) error { return nil }
	restarted, err := walletprovider.New(h.cfg, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	if end, err := restarted.RetireInactivePage(ctx, first.After, 0); err != nil || end.After != ids[2] || end.Retired != 2 || !end.Done {
		t.Fatalf("resumed page = %+v, %v", end, err)
	}
}

func TestRetireInstanceWhileAnotherReplicaIssues(t *testing.T) {
	s := &retiringInstances{MemoryInstanceStore: &walletprovider.MemoryInstanceStore{}}
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) { d.Instances = s })
	in, _ := h.register(kindStrongBox)
	h.clock.advance(2 * time.Hour)
	ctx := t.Context()
	if page, err := h.p.RetireInactivePage(ctx, "", 0); err != nil || page.Retired != 0 || !page.Done {
		t.Fatalf("default retention = %+v, %v", page, err)
	}
	maintenance, err := walletprovider.New(h.cfg, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	s.beforeRetire = func(string) error {
		h.newInstanceKey(in.ID, kindStrongBox)
		return nil
	}
	if err := maintenance.RetireInstance(ctx, in.ID); !errors.Is(err, walletprovider.ErrConflict) {
		t.Fatalf("retirement racing issuance: %v", err)
	}
	if err := maintenance.RetireInstance(ctx, in.ID); !errors.Is(err, walletprovider.ErrInstanceInUse) {
		t.Fatalf("retirement after issuance: %v", err)
	}
}

type keysDuringRetirement struct {
	*walletprovider.MemoryInstanceKeyStore
	beforeCreate func(walletprovider.InstanceKey)
}

func (s keysDuringRetirement) Create(ctx context.Context, k walletprovider.InstanceKey) error {
	s.beforeCreate(k)
	return s.MemoryInstanceKeyStore.Create(ctx, k)
}

func TestRetirementSeesKeyReservationBeforeKeyIsStored(t *testing.T) {
	keys := &keysDuringRetirement{MemoryInstanceKeyStore: &walletprovider.MemoryInstanceKeyStore{}}
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) { d.InstanceKeys = keys })
	in, _ := h.register(kindStrongBox)
	h.clock.advance(2 * time.Hour)
	maintenance, err := walletprovider.New(h.cfg, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	keys.beforeCreate = func(k walletprovider.InstanceKey) {
		called = true
		if err := maintenance.RetireInstance(t.Context(), k.InstanceID); !errors.Is(err, walletprovider.ErrInstanceInUse) {
			t.Fatalf("retirement while another replica is recording a key: %v", err)
		}
	}
	h.newInstanceKey(in.ID, kindStrongBox)
	if !called {
		t.Fatal("the issuing replica did not record the key")
	}
}
