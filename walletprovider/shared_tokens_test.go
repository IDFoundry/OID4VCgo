package walletprovider_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist/statuslisttest"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// replica starts another provider with the same stores and signer.
func (h *harness) replica(c *clock) *harness {
	h.t.Helper()
	peer := *h
	peer.clock = c
	peer.deps.Clock = oid4vci.ClockFunc(c.now)
	p, err := walletprovider.NewContext(h.t.Context(), peer.cfg, peer.deps)
	if err != nil {
		h.t.Fatal(err)
	}
	peer.p = p
	return &peer
}

// A cancelled bulk walk must publish the changes it committed. Other
// replicas observe those changes through the shared token store on its next check.
func TestCancelledBulkRevocationReachesReplicas(t *testing.T) {
	tokens := statuslisttest.NewMemoryTokenStore()
	writer := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		d.StatusListTokens = tokens
	})
	reader := writer.replica(writer.clock)
	keys := make(map[string]*ecdsa.PrivateKey)
	for range 3 {
		instance, _ := writer.register(kindStrongBox)
		keys[instance.ID] = writer.newInstanceKey(instance.ID, kindStrongBox)
	}
	for _, key := range keys {
		writer.expectStatus(statuslist.StatusValid, key)
		reader.expectStatus(statuslist.StatusValid, key)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var first string
	n, err := writer.p.RevokeWhere(ctx, func(instance walletprovider.Instance) bool {
		if first == "" {
			first = instance.ID
			return true
		}
		// The SQL index store advances this version in the transaction that
		// wrote the first revocation. The in-memory token store models it here.
		tokens.Bump(writer.instanceKey(&keys[first].PublicKey).Status.URI)
		cancel()
		return false
	}, "retired")
	if n != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("bulk revocation = %d, %v", n, err)
	}
	writer.expectStatus(statuslist.StatusInvalid, keys[first])
	reader.clock.advance(statuslist.DefaultTokensCheck + time.Second)
	for id, key := range keys {
		want := statuslist.StatusValid
		if id == first {
			want = statuslist.StatusInvalid
		}
		reader.expectStatus(want, key)
	}
}

func TestBulkPageCancelledDuringSelection(t *testing.T) {
	h := newHarness(t, nil)
	in, _ := h.register(kindStrongBox)
	key := h.newInstanceKey(in.ID, kindStrongBox)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	page, err := h.p.RevokeWherePage(ctx, walletprovider.RevocationBatch{}, func(walletprovider.Instance) bool {
		cancel()
		return false
	}, "retired")
	if !errors.Is(err, context.Canceled) || page != (walletprovider.RevocationPage{}) {
		t.Fatalf("cancelled page = %+v, %v", page, err)
	}
	h.expectStatus(statuslist.StatusValid, key)
}

// TestStatusListsSharedTokens: two providers over one set of stores,
// sharing a TokenStore, serve the one token either signs, and a
// revocation through one is served by the other from its next check.
func TestStatusListsSharedTokens(t *testing.T) {
	tokens := statuslisttest.NewMemoryTokenStore()
	a := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) { d.StatusListTokens = tokens })
	b := a.replica(a.clock)

	in, _ := a.register(kindStrongBox)
	key := a.newInstanceKey(in.ID, kindStrongBox)
	ref := a.instanceKey(&key.PublicKey).Status
	path := strings.TrimPrefix(ref.URI, statusBase)
	codeA, tokenA := a.getStatusList(path, statuslist.TokenMediaType)
	codeB, tokenB := b.getStatusList(path, statuslist.TokenMediaType)
	if codeA != http.StatusOK || codeB != http.StatusOK {
		t.Fatalf("GET %s: %d and %d", path, codeA, codeB)
	}
	if !bytes.Equal(tokenA, tokenB) {
		t.Fatal("the providers serve different tokens: each signed its own")
	}
	if got := b.status(ref, false); got != statuslist.StatusValid {
		t.Fatalf("status before the revocation = %v, want VALID", got)
	}

	if err := a.p.Revoke(context.Background(), in.ID, "compromised"); err != nil {
		t.Fatal(err)
	}
	// The list's version rises with the status change, as sqlstore's
	// does in the same transaction; this store's rises only when told.
	tokens.Bump(ref.URI)
	if got := a.status(ref, false); got != statuslist.StatusInvalid {
		t.Fatalf("status the revoking provider serves = %v, want INVALID", got)
	}
	a.clock.advance(statuslist.DefaultTokensCheck + time.Second)
	if got := b.status(ref, false); got != statuslist.StatusInvalid {
		t.Fatalf("status the other provider serves after its next check = %v, want INVALID", got)
	}
	_, tokenA = a.getStatusList(path, statuslist.TokenMediaType)
	_, tokenB = b.getStatusList(path, statuslist.TokenMediaType)
	if !bytes.Equal(tokenA, tokenB) {
		t.Fatal("after the revocation, the providers serve different tokens")
	}
}

func TestRevocationReachesListStillServedBySlowerReplica(t *testing.T) {
	slow := newHarness(t, withPeriod)
	in, _ := slow.register(kindStrongBox)
	key := slow.newInstanceKey(in.ID, kindStrongBox)
	ref := slow.instanceKey(&key.PublicKey).Status

	boundary := time.Unix(slow.periodStart(), 0).Add(3 * slow.period())
	slow.clock.advance(boundary.Add(-time.Second).Sub(slow.clock.now()))
	fast := slow.replica(&clock{t: boundary.Add(time.Second)})
	if err := fast.p.Revoke(t.Context(), in.ID, "retired"); err != nil {
		t.Fatal(err)
	}
	if n, err := fast.p.SweepStatusLists(t.Context()); err != nil || n != 0 {
		t.Fatalf("sweep at the boundary = %d, %v", n, err)
	}
	if got := slow.status(ref, false); got != statuslist.StatusInvalid {
		t.Fatalf("slower replica's signed status = %v, want INVALID", got)
	}
}

func TestRevocationAcrossReplicaPeriodBoundary(t *testing.T) {
	const cacheTTL = 2 * time.Second
	slow := newHarness(t, func(c *walletprovider.Config, d *walletprovider.Dependencies) {
		withPeriod(c, d)
		c.StatusListTTL = cacheTTL
		d.StatusListPeriods = &testPeriodStore{}
	})
	boundary := time.Unix(slow.periodStart(), 0).Add(slow.period())
	slow.clock.advance(boundary.Add(-5 * time.Second).Sub(slow.clock.now()))
	fast := slow.replica(&clock{t: boundary.Add(time.Second)})

	conflicting := fast.cfg
	conflicting.StatusListPeriod *= 2
	if p, err := walletprovider.NewContext(t.Context(), conflicting, fast.deps); p != nil || !errors.Is(err, errPeriodConflict) {
		t.Fatalf("starting a replica with a different list period returned provider %p and error %v", p, err)
	}

	// Refresh one instance key on the faster replica, then use it for a
	// Key Attestation on the replica whose clock is still in the old period.
	in, _ := slow.register(kindStrongBox)
	key := newKey(t)
	first, err := slow.walletAttestation(in.ID, &key.PublicKey, kindStrongBox)
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := fast.walletAttestation(in.ID, &key.PublicKey, "")
	if err != nil {
		t.Fatal(err)
	}
	previous, current := walletAttestationStatus(t, first), walletAttestationStatus(t, refresh)
	if previous.URI == current.URI {
		t.Fatalf("expected the two periods to issue on different lists, both used %s", current.URI)
	}
	holder := newKey(t)
	att, err := slow.keyAttestation(in.ID, &key.PublicKey, []*ecdsa.PrivateKey{holder}, kindStrongBox)
	if err != nil {
		t.Fatal(err)
	}
	slow.verifyKeyAttestation(att, current, &holder.PublicKey)
	if ik := slow.instanceKey(&key.PublicKey); ik.Status != current || ik.PreviousStatus != previous {
		t.Fatalf("stored references = %+v, %+v, want issued references %+v, %+v", ik.Status, ik.PreviousStatus, current, previous)
	}

	checkStatus := func(want statuslist.StatusType) {
		t.Helper()
		for _, ref := range []statuslist.StatusListRef{previous, current} {
			if got, err := slow.deps.StatusIndices.Status(t.Context(), ref.URI, ref.Idx); err != nil || got != want {
				t.Fatalf("stored status at %+v = %v (error %v), want %v", ref, got, err, want)
			}
			for _, cwt := range []bool{false, true} {
				slowStatus, fastStatus := slow.status(ref, cwt), fast.status(ref, cwt)
				if slowStatus != want || fastStatus != want {
					t.Fatalf("published status at %+v (CWT %t) = slow %v, fast %v, want %v", ref, cwt, slowStatus, fastStatus, want)
				}
			}
		}
	}
	checkStatus(statuslist.StatusValid) // Warm both providers' signed list caches.
	retired := listURI(boundary.Add(-5*slow.period()).Unix(), 0)
	if err := slow.deps.StatusIndices.Reserve(t.Context(), retired, 0); err != nil {
		t.Fatal(err)
	}
	if err := fast.p.Revoke(t.Context(), in.ID, "retired"); err != nil {
		t.Fatal(err)
	}
	if n, err := fast.p.SweepStatusLists(t.Context()); err != nil || n != 1 {
		t.Fatalf("swept %d lists (error %v), want one retired list", n, err)
	}
	// The slower provider refreshes its cached lists while still in the old period.
	slow.clock.advance(cacheTTL + time.Second)
	checkStatus(statuslist.StatusInvalid)
}

func TestRevocationSkipsOnlyFullyRetiredLists(t *testing.T) {
	for _, live := range []bool{false, true} {
		h := newHarness(t, withPeriod)
		in, _ := h.register(kindStrongBox)
		key := h.newInstanceKey(in.ID, kindStrongBox)
		ref := h.instanceKey(&key.PublicKey).Status
		for range 3 {
			h.toNextPeriod()
		}
		if err := h.deps.StatusIndices.Delete(t.Context(), ref.URI); err != nil {
			t.Fatal(err)
		}
		if live {
			if err := h.deps.StatusIndices.Reserve(t.Context(), ref.URI, ref.Idx^1); err != nil {
				t.Fatal(err)
			}
		}
		err := h.p.Revoke(t.Context(), in.ID, "retired")
		if live && !errors.Is(err, statuslist.ErrIndexNotReserved) || !live && err != nil {
			t.Fatalf("revocation with another reservation %t returned %v", live, err)
		}
	}
}
