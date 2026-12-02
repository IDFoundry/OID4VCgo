package walletprovider

import (
	"testing"
	"time"
)

func TestAttestationExpiryBoundAcrossUpgradeAndRenewal(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	fresh := Instance{CreatedAt: now, LastSeenAt: now, AttestationExpiryBound: now}
	long := now.Add(2 * time.Hour)
	fresh.recordAttestationExpiry(now, long)
	fresh.recordAttestationExpiry(now.Add(-time.Minute), now.Add(time.Minute))
	if fresh.LastSeenAt != now || fresh.AttestationExpiryBound != long ||
		!mayHaveLiveAttestations(fresh, long.Add(liveAttestationMargin-time.Second)) ||
		mayHaveLiveAttestations(fresh, long.Add(liveAttestationMargin)) {
		t.Fatalf("reordered or shorter issuance changed the live window: %+v", fresh)
	}
	old := Instance{LastSeenAt: now}
	bound := now.Add(MaxAttestationTTL)
	if !mayHaveLiveAttestations(old, bound) || mayHaveLiveAttestations(old, bound.Add(liveAttestationMargin)) {
		t.Fatal("legacy read changed its conservative expiry")
	}
	old.recordAttestationExpiry(now.Add(time.Minute), now.Add(3*time.Minute))
	if old.AttestationExpiryBound != bound {
		t.Errorf("first new issuance shortened the legacy bound to %s", old.AttestationExpiryBound)
	}
	if !mayHaveLiveAttestations(Instance{}, now) {
		t.Error("unknown legacy timestamp allowed cleanup")
	}
}
