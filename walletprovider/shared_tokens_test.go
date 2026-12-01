package walletprovider_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/statuslist/statuslisttest"
	"github.com/idfoundry/oid4vcgo/walletprovider"
)

// TestStatusListsSharedTokens: two providers over one set of stores,
// sharing a TokenStore, serve the one token either signs, and a
// revocation through one is served by the other from its next check.
func TestStatusListsSharedTokens(t *testing.T) {
	tokens := statuslisttest.NewMemoryTokenStore()
	a := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) { d.StatusListTokens = tokens })
	pb, err := walletprovider.New(a.cfg, a.deps)
	if err != nil {
		t.Fatal(err)
	}
	b := &harness{t: t, p: pb, clock: a.clock, signer: a.signer, chain: a.chain, cfg: a.cfg, deps: a.deps}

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
	fastClock := &clock{t: boundary.Add(time.Second)}
	deps := slow.deps
	deps.Clock = fastClock.now
	fast, err := walletprovider.New(slow.cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := fast.Revoke(t.Context(), in.ID, "retired"); err != nil {
		t.Fatal(err)
	}
	if n, err := fast.SweepStatusLists(t.Context()); err != nil || n != 0 {
		t.Fatalf("sweep at the boundary = %d, %v", n, err)
	}
	if got := slow.status(ref, false); got != statuslist.StatusInvalid {
		t.Fatalf("slower replica's signed status = %v, want INVALID", got)
	}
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
