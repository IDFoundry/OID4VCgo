package walletprovider_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"slices"
	"testing"

	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/walletprovider"
)

type interruptedInstanceList struct {
	walletprovider.InstanceStore
	cursors  []string
	failures int
	cancel   context.CancelFunc
}

func (s *interruptedInstanceList) List(ctx context.Context, after string, limit int) ([]walletprovider.Instance, error) {
	s.cursors = append(s.cursors, after)
	if s.failures > 0 {
		s.failures--
		if s.cancel != nil {
			s.cancel()
		}
		return nil, errStoreHiccup
	}
	return s.InstanceStore.List(ctx, after, limit)
}

func TestFinishTransitionsPageResumesAtFirstUnfinishedInstance(t *testing.T) {
	list := &interruptedInstanceList{}
	updates := &failingRevocationInstances{}
	indices := &failingIndices{}
	h := newHarness(t, func(c *walletprovider.Config, d *walletprovider.Dependencies) {
		updates.InstanceStore = d.Instances
		list.InstanceStore = updates
		d.Instances = list
		indices.install(c, d)
	})
	ctx := t.Context()
	var ids []string
	var keys []*ecdsa.PrivateKey
	for range 3 {
		in, _ := h.register(kindStrongBox)
		ids = append(ids, in.ID)
		keys = append(keys, h.newInstanceKey(in.ID, kindStrongBox))
		indices.failNext(0, 1)
		if err := h.p.Suspend(ctx, in.ID, "lost"); !errors.Is(err, errStoreHiccup) {
			t.Fatalf("Suspend = %v, want a pending suspension", err)
		}
	}
	slices.Sort(ids)
	list.failures = 1
	updates.failID = ids[1]
	first, err := h.p.FinishTransitionsPage(ctx, "", 3)
	if !errors.Is(err, errStoreHiccup) || first != (walletprovider.TransitionPage{After: ids[0], Finished: 1}) {
		t.Fatalf("interrupted page = %+v, %v", first, err)
	}
	h.expectKeyStatusesFor(ids[0], walletprovider.StateSuspended)
	h.expectKeyStatusesFor(ids[1], walletprovider.StateActive)
	h.expectKeyStatusesFor(ids[2], walletprovider.StateActive)

	updates.failID = ""
	indices.failNext(0, 1) // the first resumed status write needs a retry
	second, err := h.p.FinishTransitionsPage(ctx, first.After, 2)
	if err != nil || second != (walletprovider.TransitionPage{After: ids[2], Finished: 2}) {
		t.Fatalf("resumed page = %+v, %v", second, err)
	}
	end, err := h.p.FinishTransitionsPage(ctx, second.After, 0)
	if err != nil || end != (walletprovider.TransitionPage{After: ids[2], Done: true}) {
		t.Fatalf("end of sweep = %+v, %v", end, err)
	}
	if !slices.Equal(list.cursors, []string{"", "", ids[0], ids[2]}) {
		t.Errorf("page reads started at %v", list.cursors)
	}
	for _, id := range ids {
		h.expectKeyStatusesFor(id, walletprovider.StateSuspended)
	}
	h.expectStatus(statuslist.StatusSuspended, keys...)
}

func TestFinishTransitionsPageKeepsCursorOnListFailure(t *testing.T) {
	list := &interruptedInstanceList{failures: 4}
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		list.InstanceStore = d.Instances
		d.Instances = list
	})
	const after = "checkpoint"
	want := walletprovider.TransitionPage{After: after}
	for _, limit := range []int{-1, 1001} {
		if got, err := h.p.FinishTransitionsPage(t.Context(), after, limit); err == nil || got != want || len(list.cursors) != 0 {
			t.Fatalf("limit %d = %+v, %v; reads = %v", limit, got, err, list.cursors)
		}
	}
	if got, err := h.p.FinishTransitionsPage(t.Context(), after, 1); !errors.Is(err, errStoreHiccup) || got != want || len(list.cursors) != 3 {
		t.Fatalf("persistent list failure = %+v, %v; reads = %v", got, err, list.cursors)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	list.cancel = cancel
	if got, err := h.p.FinishTransitionsPage(ctx, after, 1); !errors.Is(err, context.Canceled) || got != want || len(list.cursors) != 4 {
		t.Fatalf("cancelled retry = %+v, %v; reads = %v", got, err, list.cursors)
	}
}
