package walletprovider_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// A provider that ages out the registration selected by the test.
type expiringRegistration struct {
	*recheckingVerifier
	expired atomic.Value
}

func (v *expiringRegistration) Recheck(ctx context.Context, instance walletprovider.Instance) error {
	if instance.ID == v.expired.Load() {
		return errors.Join(walletprovider.ErrEvidenceRejected, walletprovider.ErrEvidenceExpired)
	}
	return v.recheckingVerifier.Recheck(ctx, instance)
}

func TestFlowProviderRenewsWithFreshRegistration(t *testing.T) {
	v := &expiringRegistration{recheckingVerifier: &recheckingVerifier{}}
	h := newHarness(t, func(c *walletprovider.Config, d *walletprovider.Dependencies) {
		v.install(c, d)
		for i, verifier := range d.Evidence {
			if verifier.Kind() == v.Kind() {
				d.Evidence[i] = v
			}
		}
	})
	_, c := h.server("")
	slot := &flowRegistrationStore{lock: make(chan struct{}, 1)}
	p := newFlowProvider(t, c, slot, &flowEvidence{t: t, c: c})
	if _, err := p.WalletAttestation(t.Context(), clientID, newKey(t).Public()); err != nil {
		t.Fatal(err)
	}
	original := slot.active.InstanceID
	v.expired.Store(original)
	if jwt, err := p.WalletAttestation(t.Context(), clientID, newKey(t).Public()); err != nil || jwt == "" {
		t.Fatalf("fresh enrollment: %v", err)
	}
	if slot.enrolled != 2 || slot.forgotten != 1 || slot.active.InstanceID == original {
		t.Fatal("expected one replacement registration")
	}
}

func TestFlowProviderRequiresSignedEndpointRefusal(t *testing.T) {
	h := newHarness(t, nil)
	provider := h.p.Handler()
	var refuse atomic.Bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == walletprovider.ChallengePath && refuse.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": walletprovider.CodeRegistrationExpired})
			return
		}
		provider.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	c, err := walletprovider.NewClient(ts.URL, walletprovider.ClientOptions{HTTP: ts.Client(), Clock: oid4vci.ClockFunc(h.clock.now)})
	if err != nil {
		t.Fatal(err)
	}
	slot := &flowRegistrationStore{lock: make(chan struct{}, 1)}
	p := newFlowProvider(t, c, slot, &flowEvidence{t: t, c: c})
	key := newKey(t).Public()
	if _, err := p.WalletAttestation(t.Context(), clientID, key); err != nil {
		t.Fatal(err)
	}
	refuse.Store(true)
	_, err = p.WalletAttestation(t.Context(), clientID, key)
	if !errors.Is(err, walletprovider.ErrRefused) || errors.Is(err, walletprovider.ErrRegistrationExpired) || slot.forgotten != 0 {
		t.Fatalf("challenge refusal: %v, forgot %d", err, slot.forgotten)
	}
}
