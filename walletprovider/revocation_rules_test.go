package walletprovider_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

type testPersistentIndices struct{ statuslist.IndexStore }

func (testPersistentIndices) Durable() bool { return true }

type testPeriodStore struct{ periods sync.Map }

var errPeriodConflict = errors.New("status-list period already bound to a different value")

func (s *testPeriodStore) BindStatusListPeriod(_ context.Context, base string, period time.Duration) error {
	if bound, _ := s.periods.LoadOrStore(base, period); bound != period {
		return errPeriodConflict
	}
	return nil
}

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

func TestIncidentRuleGovernsSuspendedInstances(t *testing.T) {
	for _, action := range []string{"resume", "attest"} {
		t.Run(action, func(t *testing.T) {
			var blocked bool
			h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
				d.RevocationRules = ruleCheck(func(walletprovider.Instance) (bool, error) { return blocked, nil })
			})
			in, _ := h.register(kindFake)
			key := h.newInstanceKey(in.ID, kindFake)
			if err := h.p.Suspend(t.Context(), in.ID, "temporary hold"); err != nil {
				t.Fatal(err)
			}
			blocked = true
			var err error
			if action == "resume" {
				err = h.p.Resume(t.Context(), in.ID)
			} else {
				_, err = h.walletAttestation(in.ID, &key.PublicKey, "")
			}
			if !errors.Is(err, walletprovider.ErrPolicy) {
				t.Fatalf("matched instance: %v", err)
			}
			h.expectStatus(statuslist.StatusInvalid, key)
			blocked = false
			if err := h.p.Resume(t.Context(), in.ID); !errors.Is(err, walletprovider.ErrInstanceRevoked) {
				t.Fatalf("resume after lifting the incident rule: %v", err)
			}
		})
	}
}

func TestPostCommitRuleOutageLeavesNoActiveRegistrationOrResume(t *testing.T) {
	var outage bool
	var calls int
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.RevocationRules = ruleCheck(func(walletprovider.Instance) (bool, error) {
			if outage {
				calls++
				if calls == 2 {
					return false, errStoreHiccup
				}
			}
			return false, nil
		})
	})
	in, _ := h.register(kindFake)
	key := h.newInstanceKey(in.ID, kindFake)
	if err := h.p.Suspend(t.Context(), in.ID, "hold"); err != nil {
		t.Fatal(err)
	}
	outage = true
	if err := h.p.Resume(t.Context(), in.ID); !errors.Is(err, errStoreHiccup) {
		t.Fatalf("resume after final lookup failed: %v", err)
	}
	h.expectStatus(statuslist.StatusSuspended, key)
	calls = 0
	if _, _, err := h.tryRegister(kindFake); !errors.Is(err, errStoreHiccup) {
		t.Fatalf("registration after final lookup failed: %v", err)
	}
	page, err := h.deps.Instances.List(t.Context(), "", 3)
	if err != nil || len(page) != 2 {
		t.Fatalf("stored registrations %d: %v", len(page), err)
	}
	for _, candidate := range page {
		if candidate.ID != in.ID && candidate.State != walletprovider.StateRevoked {
			t.Fatalf("unacknowledged registration in state %s", candidate.State)
		}
	}
}

func TestResumeChecksRulesAfterPartialStatusWrite(t *testing.T) {
	var indices failingIndices
	var resuming bool
	h := newHarness(t, func(cfg *walletprovider.Config, d *walletprovider.Dependencies) {
		indices.install(cfg, d)
		d.RevocationRules = ruleCheck(func(walletprovider.Instance) (bool, error) {
			return resuming && indices.writes() > 0, nil
		})
	})
	in, _ := h.register(kindFake)
	first := h.newInstanceKey(in.ID, kindFake)
	second := h.newInstanceKey(in.ID, kindFake)
	if err := h.p.Suspend(t.Context(), in.ID, "hold"); err != nil {
		t.Fatal(err)
	}
	indices.writes()
	indices.failNext(1, 1)
	resuming = true
	err := h.p.Resume(t.Context(), in.ID)
	if !errors.Is(err, errStoreHiccup) || !errors.Is(err, walletprovider.ErrPolicy) {
		t.Fatalf("partial resume and incident rule: %v", err)
	}
	h.expectKeyStatusesFor(in.ID, walletprovider.StateRevoked)
	h.expectStatus(statuslist.StatusInvalid, first, second)
}

func TestProductionStatusStorage(t *testing.T) {
	cfg, deps := baseConfig(), baseDeps(t, &clock{t: time.Now()})
	cfg.Assurance, cfg.UnsealedStores = walletprovider.AssuranceProduction, true
	deps.Evidence = withoutFakes(deps.Evidence)
	deps.StatusListPeriods = &testPeriodStore{}
	deps.Audit = discardAudit
	instances, keys, indices := deps.Instances, deps.InstanceKeys, deps.StatusIndices
	deps.Instances = struct{ walletprovider.InstanceStore }{instances}
	deps.InstanceKeys = struct {
		walletprovider.InstanceKeyStore
	}{keys}
	deps.StatusIndices = struct{ statuslist.IndexStore }{indices}
	if _, err := walletprovider.New(cfg, deps); err != nil {
		t.Fatalf("custom stores with a shared period binding: %v", err)
	}
	for name, change := range map[string]func(*walletprovider.Dependencies){
		"Instances":    func(d *walletprovider.Dependencies) { d.Instances = instances },
		"InstanceKeys": func(d *walletprovider.Dependencies) { d.InstanceKeys = keys },
		"StatusIndices": func(d *walletprovider.Dependencies) {
			d.StatusIndices = struct{ *statuslist.MemoryIndexStore }{&statuslist.MemoryIndexStore{}}
		},
	} {
		changed := deps
		change(&changed)
		if _, err := walletprovider.New(cfg, changed); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("volatile %s: %v", name, err)
		}
	}
	deps.StatusListPeriods = nil
	if _, err := walletprovider.New(cfg, deps); err == nil {
		t.Fatal("accepted status indices with no shared period binding")
	}
}

type failingRevocationInstances struct {
	walletprovider.InstanceStore
	failID   string
	err      error
	cancel   context.CancelFunc
	attempts int
}

func (s *failingRevocationInstances) Update(ctx context.Context, in walletprovider.Instance) error {
	if in.ID == s.failID {
		s.attempts++
		if s.cancel != nil {
			s.cancel()
		}
		if s.err != nil {
			return s.err
		}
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
	if !errors.Is(err, errStoreHiccup) || first.After != ids[0] || first.Revoked != 2 || first.Done || store.attempts != 3 {
		t.Fatalf("first page %+v, %v after %d failed writes", first, err, store.attempts)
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

func TestBulkRevocationStopsRetrying(t *testing.T) {
	for _, mode := range []string{"page", "walk"} {
		for _, stop := range []error{walletprovider.ErrNotFound, context.Canceled} {
			t.Run(mode+"/"+stop.Error(), func(t *testing.T) {
				store := &failingRevocationInstances{}
				h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
					store.InstanceStore, d.Instances = d.Instances, store
				})
				in, _ := h.register(kindFake)
				store.failID = in.ID
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if stop == context.Canceled {
					store.cancel = cancel
				} else {
					store.err = stop
				}
				match := func(walletprovider.Instance) bool { return true }
				var err error
				if mode == "page" {
					var page walletprovider.RevocationPage
					page, err = h.p.RevokeWherePage(ctx, walletprovider.RevocationBatch{}, match, "incident")
					if page != (walletprovider.RevocationPage{}) {
						t.Fatalf("unexpected progress %+v", page)
					}
				} else {
					var n int
					n, err = h.p.RevokeWhere(ctx, match, "incident")
					if n != 0 {
						t.Fatalf("revoked %d instances", n)
					}
				}
				if !errors.Is(err, stop) || store.attempts != 1 {
					t.Fatalf("got %v after %d attempts, want %v after one", err, store.attempts, stop)
				}
			})
		}
	}
}

func TestRevocationPageRetriesOnlyThePageRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failures int
		cancel   bool
		reads    int
		wantErr  error
	}{
		{name: "temporary failure", failures: 1, reads: 2},
		{name: "persistent failure", failures: 4, reads: 3, wantErr: errStoreHiccup},
		{name: "cancelled after first read", failures: 1, cancel: true, reads: 1, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := &interruptedInstanceList{failures: tc.failures}
			h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
				list.InstanceStore = d.Instances
				d.Instances = list
			})
			first, _ := h.register(kindFake)
			second, _ := h.register(kindFake)
			ids := []string{first.ID, second.ID}
			slices.Sort(ids)
			batch := walletprovider.RevocationBatch{After: ids[0], Limit: 2}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancel {
				list.cancel = cancel
			}
			var matched []string
			got, err := h.p.RevokeWherePage(ctx, batch, func(in walletprovider.Instance) bool {
				matched = append(matched, in.ID)
				return true
			}, "incident")
			want := walletprovider.RevocationPage{After: batch.After}
			var wantMatched []string
			if tc.wantErr == nil {
				want = walletprovider.RevocationPage{After: ids[1], Revoked: 1, Done: true}
				wantMatched = ids[1:]
			}
			if !errors.Is(err, tc.wantErr) || got != want || !slices.Equal(matched, wantMatched) {
				t.Fatalf("page = %+v, %v, matched %v; want %+v, %v, matched %v", got, err, matched, want, tc.wantErr, wantMatched)
			}
			if wantReads := slices.Repeat([]string{batch.After}, tc.reads); !slices.Equal(list.cursors, wantReads) {
				t.Errorf("list cursors = %v, want %v", list.cursors, wantReads)
			}
		})
	}
}
