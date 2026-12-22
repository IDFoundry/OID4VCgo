package sqlstore_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/walletprovidertest"
)

type revocationFleet struct {
	cfg  walletprovider.Config
	deps walletprovider.Dependencies
	now  time.Time
}

func newRevocationFleet(t *testing.T) *revocationFleet {
	t.Helper()
	id := &url.URL{Scheme: "https", Host: "provider.example"}
	ca, caKey := testcert.CA(t, "provider test CA")
	cert, signer := testcert.Issue(t, &x509.Certificate{URIs: []*url.URL{id}, KeyUsage: x509.KeyUsageDigitalSignature}, ca, caKey)
	f := &revocationFleet{now: time.Now().UTC()}
	f.cfg = walletprovider.Config{
		Assurance:  walletprovider.AssuranceDevelopment,
		Identifier: id.String(), ClientIDs: []string{"wallet"}, WalletName: "Wallet", WalletLink: "https://wallet.example",
		StatusListBaseURI: id.String() + "/status", StatusListSize: 1024, StatusListPeriod: 24 * time.Hour,
		Policy: walletprovider.Policy{Platforms: map[walletprovider.Platform]walletprovider.PlatformPolicy{
			walletprovidertest.FakePlatform: {SecurityLevels: []walletprovider.SecurityLevel{walletprovider.SecurityLevelSoftware}},
		}},
	}
	f.deps = walletprovider.Dependencies{
		Signer: signer, Chain: []*x509.Certificate{cert}, Random: rand.Reader,
		Evidence: []walletprovider.EvidenceVerifier{walletprovidertest.FakeVerifier{Result: walletprovider.VerifiedEvidence{AppID: "wallet.test", AppVersion: 7}}},
	}
	return f
}

func (f *revocationFleet) start(t *testing.T, db *sqlstore.DB) *walletprovider.Provider {
	t.Helper()
	p, err := walletprovider.NewContext(t.Context(), f.cfg, f.stores(db))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *revocationFleet) stores(db *sqlstore.DB) walletprovider.Dependencies {
	d := f.deps
	d.Clock = oid4vci.ClockFunc(func() time.Time { return f.now })
	d.Instances, d.InstanceKeys, d.Challenges = db.WalletProviderInstances(), db.WalletProviderInstanceKeys(), db.WalletProviderChallenges()
	d.StatusIndices, d.StatusListTokens = db.StatusIndices(), db.StatusListTokens()
	return d
}

func providerTestKey(t *testing.T) crypto.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

func providerEvidence(t *testing.T, p *walletprovider.Provider, purpose walletprovider.Purpose, key crypto.PublicKey) (string, walletprovider.Evidence) {
	t.Helper()
	ch, err := p.Challenge(t.Context(), purpose)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := walletprovidertest.FakeEvidence(walletprovidertest.FakeKind, ch.Value, key)
	if err != nil {
		t.Fatal(err)
	}
	return ch.Value, ev
}

func registerWithProvider(t *testing.T, p *walletprovider.Provider) (walletprovider.Instance, error) {
	t.Helper()
	key := providerTestKey(t)
	ch, ev := providerEvidence(t, p, walletprovider.PurposeRegistration, key)
	return p.Register(t.Context(), walletprovider.RegisterRequest{RegistrationKey: key, Challenge: ch, Evidence: ev})
}

func (f *revocationFleet) checkPublishedStatus(t *testing.T, p *walletprovider.Provider, ref statuslist.StatusListRef, want statuslist.StatusType) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, strings.TrimPrefix(ref.URI, f.cfg.StatusListBaseURI), nil)
	req.Header.Set("Accept", statuslist.TokenMediaType)
	rec := httptest.NewRecorder()
	p.StatusLists().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status list GET %d", rec.Code)
	}
	got, _, err := statuslist.Check(rec.Body.String(), f.deps.Signer.Public(), oid4vci.ES256, ref, statuslist.VerifyOptions{Clock: oid4vci.ClockFunc(func() time.Time { return f.now })})
	if err != nil || got != want {
		t.Fatalf("signed status %d, want %d: %v", got, want, err)
	}
}

func TestProviderRevocationSurvivesReplicaRestartAndSweep(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		open := e.storage()
		one, two := open(), open()
		f := newRevocationFleet(t)
		first, second := f.start(t, one), f.start(t, two)
		in, err := registerWithProvider(t, first)
		if err != nil {
			t.Fatal(err)
		}
		key := providerTestKey(t)
		ch, ev := providerEvidence(t, second, walletprovider.PurposeInstance, key)
		req := walletprovider.WalletAttestationRequest{InstanceID: in.ID, ClientID: "wallet", InstanceKey: key, Challenge: ch, Evidence: ev}
		if _, err := second.WalletAttestation(ctx, req); err != nil {
			t.Fatal(err)
		}
		keys, err := one.WalletProviderInstanceKeys().List(ctx, in.ID, "", 2)
		if err != nil || len(keys) != 1 {
			t.Fatalf("recorded keys %d: %v", len(keys), err)
		}
		ref := keys[0].Status
		f.checkPublishedStatus(t, first, ref, statuslist.StatusValid)
		v := uint64(7)
		rule := walletprovider.RevocationRule{EvidenceKind: walletprovidertest.FakeKind, AppID: "wallet.test", AppVersion: &v}
		if err := two.WalletProviderInstances().SetRevocationRule(ctx, f.cfg.Identifier, rule, true); err != nil {
			t.Fatal(err)
		}
		if _, err := registerWithProvider(t, first); !errors.Is(err, walletprovider.ErrPolicy) {
			t.Fatalf("registration on the other replica: %v", err)
		}
		if _, err := first.WalletAttestation(ctx, walletprovider.WalletAttestationRequest{InstanceID: in.ID, ClientID: "wallet", InstanceKey: key}); !errors.Is(err, walletprovider.ErrPolicy) {
			t.Fatalf("attestation under the shared rule: %v", err)
		}
		f.checkPublishedStatus(t, second, ref, statuslist.StatusInvalid)
		period := int64(f.cfg.StatusListPeriod / time.Second)
		retired := fmt.Sprintf("%s/%d/0", f.cfg.StatusListBaseURI, (f.now.Unix()/period-4)*period)
		if err := two.StatusIndices().Reserve(ctx, retired, 0); err != nil {
			t.Fatal(err)
		}
		e.closeAll()
		db := open()
		p := f.start(t, db)
		other := f.cfg
		other.StatusListPeriod /= 2
		if _, err := walletprovider.NewContext(ctx, other, f.stores(db)); err == nil {
			t.Fatal("accepted a conflicting period on restart")
		}
		if _, err := registerWithProvider(t, p); !errors.Is(err, walletprovider.ErrPolicy) {
			t.Fatalf("registration after restart: %v", err)
		}
		if n, err := p.SweepStatusLists(ctx); err != nil || n != 1 {
			t.Fatalf("swept %d retired lists: %v", n, err)
		}
		if _, err := p.FinishTransitions(ctx); err != nil {
			t.Fatal(err)
		}
		f.checkPublishedStatus(t, p, ref, statuslist.StatusInvalid)
		if err := db.WalletProviderInstances().SetRevocationRule(ctx, f.cfg.Identifier, rule, false); err != nil {
			t.Fatal(err)
		}
		if _, err := registerWithProvider(t, p); err != nil {
			t.Fatalf("registration after lifting the rule: %v", err)
		}
		f.checkPublishedStatus(t, p, ref, statuslist.StatusInvalid)
	})
}

func TestProviderRevocationRulesMatchVerifiedEvidence(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		s := e.db().WalletProviderInstances()
		for _, version := range []uint64{0, ^uint64(0)} {
			otherVersion := version ^ 1
			in := walletprovider.Instance{Evidence: walletprovider.EvidenceSummary{Kind: "hardware", AppID: "app", AppVersion: version}}
			for _, rule := range []walletprovider.RevocationRule{
				{EvidenceKind: "hardware"}, {EvidenceKind: "hardware", AppID: "app"},
				{EvidenceKind: "hardware", AppVersion: &version}, {EvidenceKind: "other"},
				{EvidenceKind: "hardware", AppVersion: &otherVersion},
				{EvidenceKind: "hardware", AppID: "different", AppVersion: &version},
			} {
				for _, active := range []bool{true, true, false, false} {
					if err := s.SetRevocationRule(ctx, "provider", rule, active); err != nil {
						t.Fatal(err)
					}
					for _, owner := range []string{"provider", "other-provider"} {
						got, err := s.RefusesInstance(ctx, owner, in)
						want := owner == "provider" && active && rule.Matches(in)
						if err != nil || got != want {
							t.Fatalf("owner %s, rule %+v, version %d, active %t: got %t, want %t, err %v", owner, rule, version, active, got, want, err)
						}
					}
				}
			}
		}
	})
}

func TestProviderStatusListRetirementAcrossReplicas(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		open := e.storage()
		writer, reader := open(), open()
		fast := newRevocationFleet(t)
		fast.cfg.StatusListPeriod = walletprovider.DefaultKeyAttestationTTL
		period := fast.cfg.StatusListPeriod
		boundary := fast.now.Truncate(period).Add(period)
		fast.now = boundary.Add(time.Second)
		slow := *fast
		slow.now = boundary.Add(-time.Second)
		sweeper, server := fast.start(t, writer), slow.start(t, reader)
		ref := statuslist.StatusListRef{URI: fmt.Sprintf("%s/%d/0", fast.cfg.StatusListBaseURI, boundary.Add(-3*period).Unix()), Idx: 1}
		indices := writer.StatusIndices()
		if err := indices.Reserve(ctx, ref.URI, ref.Idx); err != nil {
			t.Fatal(err)
		}
		if err := indices.SetStatus(ctx, ref.URI, ref.Idx, statuslist.StatusInvalid); err != nil {
			t.Fatal(err)
		}
		slow.checkPublishedStatus(t, server, ref, statuslist.StatusInvalid)
		if n, err := sweeper.SweepStatusLists(ctx); err != nil || n != 0 {
			t.Fatalf("sweep while the other replica serves the list = %d, %v", n, err)
		}
		slow.checkPublishedStatus(t, server, ref, statuslist.StatusInvalid)

		fast.now = fast.now.Add(period)
		if n, err := sweeper.SweepStatusLists(ctx); err != nil || n != 1 {
			t.Fatalf("sweep after the retention margin = %d, %v", n, err)
		}
		// A previously active replica returning with its old cache must
		// see the retirement before serving or regenerating a token.
		path := strings.TrimPrefix(ref.URI, fast.cfg.StatusListBaseURI)
		for _, media := range []string{statuslist.TokenMediaType, statuslist.CWTTokenMediaType} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Accept", media)
			rec := httptest.NewRecorder()
			server.StatusLists().ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("retired list (%s) = %d, want 404", media, rec.Code)
			}
		}
		if _, ok, err := reader.StatusListTokens().Token(ctx, ref.URI, statuslist.FormJWT); err != nil || ok {
			t.Fatalf("stored token after retirement = %t, %v", ok, err)
		}
	})
}

func TestConcurrentStatusListPeriodBinding(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		ctx := t.Context()
		open := e.storage()
		stores := []*sqlstore.StatusIndexStore{open().StatusIndices(), open().StatusIndices()}
		periods := []time.Duration{24 * time.Hour, 48 * time.Hour}
		const base = "https://provider.example/status"
		start := make(chan struct{})
		results := make([]error, len(stores))
		var wg sync.WaitGroup
		for i, store := range stores {
			wg.Go(func() {
				<-start
				results[i] = store.BindStatusListPeriod(ctx, base, periods[i])
			})
		}
		close(start)
		wg.Wait()
		if (results[0] == nil) == (results[1] == nil) {
			t.Fatalf("expected one period to bind: %v", results)
		}
		e.closeAll()
		reopened := open().StatusIndices()
		for i, period := range periods {
			err := reopened.BindStatusListPeriod(ctx, base, period)
			if (err == nil) != (results[i] == nil) {
				t.Fatalf("binding changed after reopening the database: %v, initially %v", err, results[i])
			}
		}
	})
}
