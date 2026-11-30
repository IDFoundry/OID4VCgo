package walletprovider_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/walletprovider"
)

type testPersistentIndices struct{ statuslist.IndexStore }

func (testPersistentIndices) Durable() bool { return true }

type testPeriodStore struct{}

func (testPeriodStore) BindStatusListPeriod(context.Context, string, time.Duration) error { return nil }

type ruleCheck func(walletprovider.Instance) (bool, error)

func (c ruleCheck) RefusesInstance(_ context.Context, _ string, in walletprovider.Instance) (bool, error) {
	return c(in)
}

func TestRevocationRuleDuringRegistration(t *testing.T) {
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.RevocationRules = ruleCheck(func(in walletprovider.Instance) (bool, error) {
			return in.ID != "", nil // the shared rule was installed while Create was running
		})
	})
	if _, _, err := h.tryRegister(kindFake); !errors.Is(err, walletprovider.ErrPolicy) {
		t.Fatalf("registration racing a new rule: %v", err)
	}
	page, err := h.deps.Instances.List(t.Context(), "", 2)
	if err != nil || len(page) != 1 || page[0].State != walletprovider.StateRevoked {
		t.Fatalf("persisted registration after the rule: %+v, %v", page, err)
	}
}

func TestRevocationRuleReadFailure(t *testing.T) {
	var outage error
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.RevocationRules = ruleCheck(func(walletprovider.Instance) (bool, error) { return false, outage })
	})
	in, _ := h.register(kindFake)
	key := h.newInstanceKey(in.ID, kindFake)
	outage = errStoreHiccup
	if _, _, err := h.tryRegister(kindFake); !errors.Is(err, outage) {
		t.Fatalf("registration during rule store outage: %v", err)
	}
	if _, err := h.walletAttestation(in.ID, &key.PublicKey, ""); !errors.Is(err, outage) {
		t.Fatalf("wallet attestation during rule store outage: %v", err)
	}
	h.expectState(in.ID, walletprovider.StateActive, "")
}

func TestProductionStatusStorage(t *testing.T) {
	cfg, deps := baseConfig(), baseDeps(t, &clock{t: time.Now()})
	cfg.Assurance, cfg.UnsealedStores = walletprovider.AssuranceProduction, true
	deps.Evidence = withoutFakes(deps.Evidence)
	deps.StatusListPeriods = testPeriodStore{}
	if _, err := walletprovider.New(cfg, deps); err == nil {
		t.Fatal("accepted an in-memory status index")
	}
	deps.StatusIndices = testPersistentIndices{deps.StatusIndices}
	deps.StatusListPeriods = nil
	if _, err := walletprovider.New(cfg, deps); err == nil {
		t.Fatal("accepted status indices with no shared period binding")
	}
}

type failingRevocationInstances struct {
	walletprovider.InstanceStore
	failID string
}

func (s *failingRevocationInstances) Update(ctx context.Context, in walletprovider.Instance) error {
	if in.ID == s.failID {
		return errStoreHiccup
	}
	return s.InstanceStore.Update(ctx, in)
}

func TestRevocationPageResumesAtFirstFailure(t *testing.T) {
	var store *failingRevocationInstances
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		store = &failingRevocationInstances{InstanceStore: d.Instances}
		d.Instances = store
	})
	var ids []string
	for range 4 {
		in, _ := h.register(kindFake)
		ids = append(ids, in.ID)
	}
	slices.Sort(ids)
	store.failID = ids[1]
	match := func(walletprovider.Instance) bool { return true }
	batch := walletprovider.RevocationBatch{Limit: 3, Workers: 2}
	first, err := h.p.RevokeWherePage(t.Context(), batch, match, "incident")
	if !errors.Is(err, errStoreHiccup) || first.After != ids[0] || first.Revoked != 2 || first.Done {
		t.Fatalf("first page %+v, %v", first, err)
	}
	store.failID = ""
	batch.After = first.After
	second, err := h.p.RevokeWherePage(t.Context(), batch, match, "incident")
	if err != nil || second.After != ids[3] || second.Revoked != 2 || second.Done {
		t.Fatalf("retried page %+v, %v", second, err)
	}
	batch.After = second.After
	end, err := h.p.RevokeWherePage(t.Context(), batch, match, "incident")
	if err != nil || !end.Done || end.After != ids[3] || end.Revoked != 0 {
		t.Fatalf("end of store %+v, %v", end, err)
	}
	for _, id := range ids {
		h.expectState(id, walletprovider.StateRevoked, "incident")
	}
}
