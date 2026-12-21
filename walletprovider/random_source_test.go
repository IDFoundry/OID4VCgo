package walletprovider_test

import (
	"bytes"
	"crypto/rand"
	"io"
	mathrand "math/rand"
	randv2 "math/rand/v2"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

func TestProviderEntropyAssurance(t *testing.T) {
	h := newHarness(t, nil)
	cfg, d := h.cfg, h.deps
	cfg.Assurance = walletprovider.AssuranceProduction
	cfg.UnsealedStores = true
	d.Evidence = withoutFakes(d.Evidence)
	d.Instances = struct{ walletprovider.InstanceStore }{d.Instances}
	d.InstanceKeys = struct {
		walletprovider.InstanceKeyStore
	}{d.InstanceKeys}
	d.StatusIndices = testPersistentIndices{d.StatusIndices}
	d.StatusListPeriods = &testPeriodStore{}
	d.Audit = discardAudit
	for _, r := range []io.Reader{new(bytes.Buffer), new(bytes.Reader), strings.NewReader(""), new(mathrand.Rand), new(randv2.ChaCha8)} {
		d.Random = r
		if _, err := walletprovider.New(cfg, d); err == nil || !strings.Contains(err.Error(), "random source") {
			t.Fatalf("production accepted %T: %v", r, err)
		}
	}
	for _, r := range []io.Reader{nil, struct{ io.Reader }{rand.Reader}} {
		d.Random = r
		if _, err := walletprovider.New(cfg, d); err != nil {
			t.Fatalf("production %T: %v", r, err)
		}
	}
	cfg.Assurance = walletprovider.AssuranceDevelopment
	d.Random = new(bytes.Reader)
	if _, err := walletprovider.New(cfg, d); err != nil {
		t.Fatal(err)
	}
}
