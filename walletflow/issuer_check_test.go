package walletflow_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/identifierlist"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// swappableCRLs is an IssuerRevocation whose lists a test replaces.
type swappableCRLs struct {
	lists atomic.Pointer[[]*x509.RevocationList]
}

func (s *swappableCRLs) set(lists ...*x509.RevocationList) { s.lists.Store(&lists) }

func (s *swappableCRLs) checker() certrevocation.CRLs {
	return certrevocation.CRLs{Lists: func(context.Context) ([]*x509.RevocationList, error) {
		if p := s.lists.Load(); p != nil {
			return *p, nil
		}
		return nil, nil
	}}
}

// revocationWallet is a wallet over f's issuer checking its issuer
// certificates against crls, with clock.
func revocationWallet(t *testing.T, f fixture, crls *swappableCRLs, clock oid4vci.Clock) *walletflow.Wallet {
	t.Helper()
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, Development: true,
		CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, IssuerRevocation: crls.checker(),
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// issuerCRL is f's issuer CA's CRL, listing its credentials' signer when
// revoked.
func issuerCRL(t *testing.T, f fixture, revoked bool) *x509.RevocationList {
	t.Helper()
	list, err := f.env.IssuerCRL(revoked)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// CheckStatus checks a credential's issuer certificate again: once a
// CRL lists its signer, every copy is unusable and the credential
// invalid, for that reason; it isn't final, so a later CRL without it
// makes it valid again; and with no current CRL it's unknown, not an
// error.
func TestCheckStatus_IssuerCertificateRevoked(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	crls := &swappableCRLs{}
	crls.set(issuerCRL(t, f, false))
	w := revocationWallet(t, f, crls, nil)
	held := receive(t, f, w, walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID)
	ctx := context.Background()
	check := func(step string, c walletflow.StoredCredential, value, reason string) walletflow.StoredCredential {
		t.Helper()
		checked, err := w.CheckStatus(ctx, c.ID)
		if err != nil || checked.Status.Value != value || checked.Status.Reason != reason || checked.Status.CheckedAt.IsZero() {
			t.Fatalf("%s: %s: CheckStatus = %+v, %v; want %s (%q)", step, c.Format, checked.Status, err, value, reason)
		}
		return checked
	}
	for _, c := range held {
		check("clean CRL", c, walletflow.StatusValid, "")
	}

	crls.set(issuerCRL(t, f, true))
	for _, c := range held {
		checked := check("signer revoked", c, walletflow.StatusInvalid, walletflow.ReasonIssuerCertificateRevoked)
		for i, cp := range checked.Copies {
			if !cp.IssuerUntrusted || cp.Revoked {
				t.Errorf("%s: copy %d: IssuerUntrusted %v, Revoked %v; want untrusted, not revoked", c.Format, i, cp.IssuerUntrusted, cp.Revoked)
			}
		}
		if checked.Presentable(time.Now()) {
			t.Errorf("%s: presentable with its signer revoked", c.Format)
		}
	}

	// No current CRL: unknown, and the copies stay as they were.
	crls.set()
	for _, c := range held {
		checked := check("no CRL", c, walletflow.StatusUnknown, walletflow.ReasonNoCurrentCRL)
		for i, cp := range checked.Copies {
			if !cp.IssuerUntrusted {
				t.Errorf("%s: copy %d trusted again without a CRL", c.Format, i)
			}
		}
	}

	// A newer CRL no longer listing it (a certificateHold lifted).
	crls.set(issuerCRL(t, f, false))
	for _, c := range held {
		checked := check("hold lifted", c, walletflow.StatusValid, "")
		for i, cp := range checked.Copies {
			if cp.IssuerUntrusted {
				t.Errorf("%s: copy %d still untrusted", c.Format, i)
			}
		}
		if !checked.Presentable(time.Now()) {
			t.Errorf("%s: not presentable once its signer passes again", c.Format)
		}
	}

	// A status list's revocation stays final: a clean CRL after it
	// doesn't make it valid.
	f.env.Revoke()
	var mu sync.Mutex
	now := time.Now().Add(statuslist.DefaultCacheMaxAge)
	later := revocationWallet(t, f, crls, oid4vci.ClockFunc(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }))
	for _, c := range held {
		if checked, err := later.CheckStatus(ctx, c.ID); err != nil || checked.Status.Value != walletflow.StatusInvalid || checked.Status.Reason != walletflow.ReasonStatusList {
			t.Fatalf("%s: revoked on its list: %+v, %v", c.Format, checked.Status, err)
		}
		crls.set(issuerCRL(t, f, false))
		if checked, err := later.CheckStatus(ctx, c.ID); err != nil || checked.Status.Value != walletflow.StatusInvalid || checked.Status.Reason != walletflow.ReasonStatusList {
			t.Errorf("%s: a status list revocation undone: %+v, %v", c.Format, checked.Status, err)
		}
	}
}

// A credential with neither a status nor an identifier list is checked
// too, now that its issuer certificate is: it was returned unchecked.
func TestCheckStatus_IssuerCertificateWithoutStatusList(t *testing.T) {
	iaca, iacaKey := testcert.CA(t, "IACA")
	ds, dsKey := testcert.DocumentSigner(t, "Document signer", iaca, iacaKey)
	roots := x509.NewCertPool()
	roots.AddCert(iaca)
	c := mdocCredential(t, time.Now().Add(time.Hour), issueUnder(t, ds, dsKey, func(*mdoc.Claims) {}))
	ctx := context.Background()
	for name, tc := range map[string]struct {
		revocation    certrevocation.Checker
		value, reason string
	}{
		"clean":               {testcert.CRLs(t, iaca, iacaKey), walletflow.StatusValid, ""},
		"revoked":             {testcert.CRLs(t, iaca, iacaKey, ds), walletflow.StatusInvalid, walletflow.ReasonIssuerCertificateRevoked},
		"no CRL":              {testcert.ListsOf(), walletflow.StatusUnknown, walletflow.ReasonNoCurrentCRL},
		"no revocation check": {nil, walletflow.StatusValid, ""},
	} {
		w := walletHoldingWith(t, walletflow.Config{Development: true, CredentialIssuers: []string{"https://issuer.example"}, MdocIssuerRoots: roots, IssuerRevocation: tc.revocation}, nil, c)
		checked, err := w.CheckStatus(ctx, c.ID)
		if err != nil || checked.Status.Value != tc.value || checked.Status.Reason != tc.reason || checked.Status.CheckedAt.IsZero() {
			t.Errorf("%s: CheckStatus = %+v, %v; want %s (%q)", name, checked.Status, err, tc.value, tc.reason)
		}
	}

	// Its issuer removed from the roots: untrusted, not final either.
	other, _ := testcert.CA(t, "Other IACA")
	otherRoots := x509.NewCertPool()
	otherRoots.AddCert(other)
	w := walletHoldingWith(t, walletflow.Config{Development: true, CredentialIssuers: []string{"https://issuer.example"}, MdocIssuerRoots: otherRoots}, nil, c)
	if checked, err := w.CheckStatus(ctx, c.ID); err != nil || checked.Status.Value != walletflow.StatusInvalid || checked.Status.Reason != walletflow.ReasonIssuerUntrusted {
		t.Errorf("issuer no longer trusted: CheckStatus = %+v, %v", checked.Status, err)
	}

	// A wallet with no roots for it has nothing to check, as before.
	w = walletHoldingWith(t, walletflow.Config{Development: true}, nil, c)
	if checked, err := w.CheckStatus(ctx, c.ID); err != nil || checked.Status.Value != "" {
		t.Errorf("no roots: CheckStatus = %+v, %v; want it unchecked", checked.Status, err)
	}
}

func TestCheckStatus_IssuerAnchorRemovedAndRestored(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 3})
	held := receive(t, f, f.w, walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID)
	next, _ := testcert.CA(t, "Next issuer CA")
	nextOnly := x509.NewCertPool()
	nextOnly.AddCert(next)
	overlap := f.env.IssuerRoots.Clone()
	overlap.AddCert(next)
	for _, step := range []struct {
		name, value, reason string
		roots               *x509.CertPool
	}{
		{"overlapping anchors", walletflow.StatusValid, "", overlap},
		{"old anchor removed", walletflow.StatusInvalid, walletflow.ReasonIssuerUntrusted, nextOnly},
		{"old anchor restored", walletflow.StatusValid, "", overlap},
	} {
		w := f.newWallet(t, step.roots)
		for _, c := range held {
			got, err := w.CheckStatus(t.Context(), c.ID)
			if err != nil || got.Status.Value != step.value || got.Status.Reason != step.reason || got.Status.CheckedAt.IsZero() {
				t.Fatalf("%s, %s: CheckStatus = %+v, %v", step.name, c.Format, got.Status, err)
			}
			saved, err := f.store.Get(t.Context(), c.ID)
			trusted := step.value == walletflow.StatusValid
			if err != nil || saved.Status != got.Status || saved.Presentable(time.Now()) != trusted {
				t.Fatalf("%s, %s: stored status = %+v, presentable = %v, err = %v", step.name, c.Format, saved.Status, saved.Presentable(time.Now()), err)
			}
			for _, cp := range saved.AllCopies() {
				if cp.IssuerUntrusted == trusted || cp.Revoked {
					t.Errorf("%s, %s: IssuerUntrusted = %v, Revoked = %v", step.name, c.Format, cp.IssuerUntrusted, cp.Revoked)
				}
			}
		}
	}
}

func TestCheckStatus_IdentifierListUnavailableDuringIssuerRollover(t *testing.T) {
	oldCA, oldKey := testcert.CA(t, "Old IACA")
	oldDS, oldDSKey := testcert.DocumentSigner(t, "Old document signer", oldCA, oldKey)
	nextCA, nextKey := testcert.CA(t, "Next IACA")
	nextDS, nextDSKey := testcert.DocumentSigner(t, "Next document signer", nextCA, nextKey)
	nextOnly := x509.NewCertPool()
	nextOnly.AddCert(nextCA)
	var published atomic.Pointer[[]byte]
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if token := published.Load(); token != nil {
			w.Header().Set("Content-Type", identifierlist.MediaType)
			_, _ = w.Write(*token)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	withList := func(c *mdoc.Claims) {
		c.IdentifierList = &mdoc.IdentifierListRef{ID: []byte{2}, URI: srv.URL}
	}
	until := time.Now().Add(time.Hour)
	old := mdocCredential(t, until, issueUnder(t, oldDS, oldDSKey, withList))
	next := mdocCredential(t, until, issueUnder(t, nextDS, nextDSKey, withList))
	cfg := walletflow.Config{Development: true, CredentialIssuers: []string{old.CredentialIssuer}, MdocIssuerRoots: nextOnly}
	t.Run("canceled while the issuer is untrusted", func(t *testing.T) {
		w := walletHoldingWith(t, cfg, srv.Client(), old)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := w.CheckStatus(ctx, old.ID); !errors.Is(err, context.Canceled) {
			t.Errorf("CheckStatus = %v, want context.Canceled", err)
		}
	})
	for _, tc := range []struct {
		name       string
		copies     []walletflow.CredentialCopy
		revocation certrevocation.Checker
		reason     string // Empty when the list error must reach the caller.
	}{
		{"retired signer", old.AllCopies(), nil, walletflow.ReasonIssuerUntrusted},
		{"current signer", next.AllCopies(), nil, ""},
		{"both signers", append(old.AllCopies(), next.AllCopies()...), nil, ""},
		{"current signer without a CRL", next.AllCopies(), testcert.ListsOf(), ""},
		{"current signer revoked", next.AllCopies(), testcert.CRLs(t, nextCA, nextKey, nextDS), walletflow.ReasonIssuerCertificateRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := old
			c.Copies, c.Credential = tc.copies, tc.copies[0].Credential
			c.Status = walletflow.CredentialStatus{Value: walletflow.StatusValid, CheckedAt: time.Now().Add(-time.Hour).UTC()}
			checkCfg := cfg
			checkCfg.IssuerRevocation = tc.revocation
			w := walletHoldingWith(t, checkCfg, srv.Client(), c)
			got, err := w.CheckStatus(t.Context(), c.ID)
			if tc.reason != "" {
				if err != nil || got.Status.Value != walletflow.StatusInvalid || got.Status.Reason != tc.reason || got.Presentable(time.Now()) {
					t.Errorf("CheckStatus = %+v, %v; want invalid (%s)", got.Status, err, tc.reason)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "503") {
				t.Fatalf("CheckStatus = %+v, %v; want the list's HTTP error", got.Status, err)
			}
			saved, err := w.Credentials(t.Context())
			if err != nil || len(saved) != 1 || saved[0].Status != c.Status {
				t.Errorf("list error changed the stored status, or store read failed: %v", err)
			}
		})
	}

	// After the rollover the new document signer and the list signer
	// both chain to the new IACA.
	leaf, key := testcert.Leaf(t, "Next list signer", nextCA, nextKey)
	signer := teststatuslist.Signer{CA: nextCA, Key: key, Chain: []*x509.Certificate{leaf}}
	list := signer.IdentifierList(t, srv.URL)
	published.Store(&list)
	w := walletHoldingWith(t, cfg, srv.Client(), next)
	got, err := w.CheckStatus(t.Context(), next.ID)
	if err != nil || got.Status.Value != walletflow.StatusValid || !got.Presentable(time.Now()) {
		t.Errorf("new document and list signers: CheckStatus = %+v, %v", got.Status, err)
	}
}

// A batch's copies, which carry one issuer chain, have it verified
// once per CheckStatus, not once per copy: its revocation lists are read
// as often for five copies as for one.
func TestCheckStatus_IssuerChainVerifiedOnce(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{BatchSize: 5})
	crls := &swappableCRLs{}
	crls.set(issuerCRL(t, f, false))
	var reads atomic.Int32
	counting := certrevocation.CRLs{Lists: func(ctx context.Context) ([]*x509.RevocationList, error) {
		reads.Add(1)
		return crls.checker().Lists(ctx)
	}}
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, Development: true,
		CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, IssuerRevocation: counting,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range receive(t, f, w, walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID) {
		if len(c.AllCopies()) < 3 {
			t.Fatalf("%s: %d copies, want a batch", c.Format, len(c.AllCopies()))
		}
		reads.Store(0)
		if _, err := w.CheckStatus(context.Background(), c.ID); err != nil {
			t.Fatal(err)
		}
		if got := reads.Load(); got >= int32(len(c.AllCopies())) {
			t.Errorf("%s: revocation lists read %d times for %d copies, want the shared chain verified once", c.Format, got, len(c.AllCopies()))
		}
	}
}
