package walletflow

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

type recordingVerifierTrust struct {
	wallet.VerifierTrust
	called time.Time
}

func (p *recordingVerifierTrust) Unwrap() wallet.VerifierTrust { return p.VerifierTrust }

func (p *recordingVerifierTrust) VerifyVerifierChainContext(ctx context.Context, chain [][]byte, now time.Time) (*x509.Certificate, error) {
	p.called = now
	return wallet.VerifyVerifierChainContext(ctx, p.VerifierTrust, chain, now)
}

type applicationVerifierTrust struct{ wallet.VerifierTrust }

type managedVerifierTrust struct{ wallet.X5CVerifierRoots }

func (p managedVerifierTrust) VerifierTrustPolicy() wallet.X5CVerifierRoots {
	return p.X5CVerifierRoots
}
func (p managedVerifierTrust) VerifyVerifierChainContext(ctx context.Context, chain [][]byte, now time.Time) (*x509.Certificate, error) {
	return wallet.VerifyVerifierChainContext(ctx, p.X5CVerifierRoots, chain, now)
}

func TestProductionVerifierTrustPolicy(t *testing.T) {
	ca, _ := testcert.CA(t, "shared CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	check := func(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
		return certchain.EKUInPath(leaf, chains, asn1.ObjectIdentifier{1, 2, 3, 4})
	}
	verifierCheck := func(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
		return certchain.EKUInPath(leaf, chains, asn1.ObjectIdentifier{1, 2, 3, 5})
	}
	policy := wallet.X5CVerifierRoots{Roots: pool, LeafPolicy: verifierCheck, Revocation: certrevocation.NoCheck{}}
	wrapped := &recordingVerifierTrust{VerifierTrust: &recordingVerifierTrust{VerifierTrust: policy}}
	roles := RoleSeparation{Issuer: true, Verifier: true}
	deps := Dependencies{Keys: durableKeyStore{NewMemoryKeyStore()}, Credentials: NewMemoryCredentialStore(), Authorizations: durableAuthorizations{NewMemoryAuthorizationStore()}}
	for _, trust := range []wallet.VerifierTrust{wrapped, managedVerifierTrust{policy}} {
		cfg := declined(Config{IssuerRoots: pool, IssuerLeafPolicy: check, VerifierTrust: trust})
		if _, err := New(cfg, deps); err == nil {
			t.Fatal("shared roots accepted without role declarations")
		}
		cfg.RoleSeparation = roles
		w, err := New(cfg, deps)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		_, _ = wallet.VerifyVerifierChainContext(t.Context(), w.cfg.VerifierTrust, nil, now)
		if trust == wrapped && !wrapped.called.Equal(now) {
			t.Fatal("request did not reach the configured wrapper with its verification time")
		}
	}
}

func TestProductionVerifierTrustWrapperConfiguration(t *testing.T) {
	cycle := &recordingVerifierTrust{}
	cycle.VerifierTrust = cycle
	for _, trust := range []wallet.VerifierTrust{
		applicationVerifierTrust{VerifierTrust: wallet.X5CVerifierRoots{}},
		&recordingVerifierTrust{}, cycle, (*recordingVerifierTrust)(nil),
		&recordingVerifierTrust{VerifierTrust: wallet.NoVerifierTrust{}},
		&recordingVerifierTrust{VerifierTrust: wallet.X5CVerifierRoots{Roots: x509.NewCertPool()}},
	} {
		if _, err := wallet.ProductionVerifierTrust(trust); err == nil {
			t.Errorf("accepted incomplete trust %T", trust)
		}
	}
}
