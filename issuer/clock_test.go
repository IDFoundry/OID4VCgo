package issuer_test

import (
	"context"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// issuer.Clock and issuer.ClockFunc are oid4vci's own, so the two
// spellings interchange at an old call site.
var (
	_ issuer.Clock  = oid4vci.ClockFunc(time.Now)
	_ oid4vci.Clock = issuer.ClockFunc(func() time.Time { return time.Time{} })
)

// A Dependencies.Clock drives every time the Issuer records, whichever
// package's name it was built under; left nil it is the system clock.
func TestDependenciesClock_DrivesOfferExpiry(t *testing.T) {
	cfg := validConfig(t)
	// Five minutes from now: distinct from the system clock, within the
	// test signer certificate's validity, which New checks at the clock.
	at := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	for name, clock := range map[string]issuer.Clock{
		"issuer.ClockFunc":  issuer.ClockFunc(func() time.Time { return at }),
		"oid4vci.ClockFunc": oid4vci.ClockFunc(func() time.Time { return at }),
		"nil":               nil,
	} {
		deps := validDependencies(t)
		offers := newFakeCredentialOfferStore()
		deps.CredentialOffers, deps.Clock = offers, clock
		iss, err := issuer.New(cfg, deps)
		if err != nil {
			t.Fatalf("%s: New: %v", name, err)
		}
		before := time.Now()
		if _, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
			CredentialConfigurationIDs: []string{"IdentityCredential"}, ByReference: true,
		}); err != nil {
			t.Fatalf("%s: CreateCredentialOffer: %v", name, err)
		}
		// The one record stored, under its derived key.
		var record issuer.CredentialOfferRecord
		offers.mu.Lock()
		for _, stored := range offers.records {
			record = stored
		}
		offers.mu.Unlock()
		want := at.Add(cfg.Limits.CredentialOfferLifetime)
		if clock == nil {
			// The system clock: within the test's own run.
			if record.ExpiresAt.Before(before.Add(cfg.Limits.CredentialOfferLifetime)) || record.ExpiresAt.After(time.Now().Add(cfg.Limits.CredentialOfferLifetime)) {
				t.Errorf("%s: offer expires at %v, want the system clock's %v plus %v", name, record.ExpiresAt, before, cfg.Limits.CredentialOfferLifetime)
			}
			continue
		}
		if !record.ExpiresAt.Equal(want) {
			t.Errorf("%s: offer expires at %v, want %v", name, record.ExpiresAt, want)
		}
	}
}
