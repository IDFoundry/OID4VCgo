package walletprovider_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

type issuedPair struct {
	instance string
	wallet   server.VerifiedClientAttestation
	key      issuer.VerifiedKeyAttestation
}

func issuePair(t *testing.T, h *harness, roots *x509.CertPool) issuedPair {
	t.Helper()
	in, _ := h.register(kindStrongBox)
	instanceKey := newKey(t)
	walletJWT, err := h.walletAttestation(in.ID, &instanceKey.PublicKey, kindStrongBox)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := h.keyAttestation(in.ID, &instanceKey.PublicKey, []*ecdsa.PrivateKey{newKey(t)}, kindStrongBox)
	if err != nil {
		t.Fatal(err)
	}

	key, err := attestation.Parse(keys.JWT)
	if err != nil {
		t.Fatal(err)
	}
	resolver := issuer.X5CAttestationVerifier{Roots: roots, SingleWalletProvider: true}
	pub, alg, err := resolver.ResolveAttestationKey(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := key.Verify(pub, alg, attestation.VerifyOptions{Now: h.clock.now(), ExpectedNonce: "c-nonce"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(key.X5C(), h.x5c()) {
		t.Fatal("incorrect key attestation certificate chain")
	}

	header, payload, err := jose.Verify(alg, pub, walletJWT)
	if err != nil {
		t.Fatal(err)
	}
	if header["typ"] != attestation.WalletAttestationTypHeader {
		t.Fatalf("Wallet Attestation typ = %v", header["typ"])
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(h.chain[1])
	paths, err := h.chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: h.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	wallet := server.VerifiedClientAttestation{SignerKey: pub, SignerCertificates: paths[0]}
	if err := json.Unmarshal(payload, &wallet.Claims); err != nil {
		t.Fatal(err)
	}
	return issuedPair{in.ID, wallet, issuer.VerifiedKeyAttestation{SignerKey: pub, SignerCertificates: h.chain, Claims: claims}}
}

// Two Wallet Providers share the live stores and list URIs. Each replica
// publishes with its current key while both generations of attestations
// are still usable.
func TestStatusListsDuringSigningKeyRotation(t *testing.T) {
	var serving atomic.Pointer[walletprovider.Provider]
	lists := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serving.Load().StatusLists().ServeHTTP(w, r)
	}))
	t.Cleanup(lists.Close)
	root, rootKey := testcert.CA(t, "ecosystem root")
	providerCA, providerKey := testcert.Intermediate(t, "dedicated provider CA", root, rootKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	newSigner := func(d *walletprovider.Dependencies, label string) {
		leaf, key := testcert.Issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: label}, KeyUsage: x509.KeyUsageDigitalSignature,
			URIs: []*url.URL{{Scheme: "https", Host: "provider.example"}},
		}, providerCA, providerKey)
		d.Signer, d.Chain = key, []*x509.Certificate{leaf, providerCA}
	}
	old := newHarness(t, func(c *walletprovider.Config, d *walletprovider.Dependencies) {
		c.StatusListBaseURI, c.StatusListTTL = lists.URL, 5*time.Second
		newSigner(d, "old provider leaf")
	})
	deps := old.deps
	newSigner(&deps, "new provider leaf")
	p, err := walletprovider.New(old.cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	next := &harness{t: t, p: p, clock: old.clock, cfg: old.cfg, deps: deps, signer: deps.Signer.(*ecdsa.PrivateKey), chain: deps.Chain}

	a, b := issuePair(t, old, roots), issuePair(t, next, roots)
	checker := statuslist.Checker{Roots: roots, Fetcher: statuslist.Fetcher{HTTP: lists.Client(), AllowLoopback: true},
		Options: statuslist.VerifyOptions{Clock: oid4vci.ClockFunc(old.clock.now), Age: oid4vci.MaxAge(15 * time.Minute)}}
	check := func(pair issuedPair, revoked bool) {
		t.Helper()
		wallet := haip.WalletAttestationStatusList{Checker: checker, RequireStatus: true, ListSignerUnderAttesterCA: true}
		key := issuer.StatusListAttestationStatus{Checker: checker, RequireStatus: true, ListSignerUnderAttesterCA: true}
		werr := wallet.CheckClientAttestationStatus(t.Context(), pair.wallet)
		kerr := key.CheckAttestationStatus(t.Context(), pair.key)
		if revoked {
			if !errors.Is(werr, server.ErrClientAttestationRevoked) || !errors.Is(kerr, issuer.ErrKeyAttestationRevoked) {
				t.Fatalf("revoked instance: wallet %v, key %v", werr, kerr)
			}
		} else if werr != nil || kerr != nil {
			t.Fatalf("valid instance: wallet %v, key %v", werr, kerr)
		}
	}
	for _, replica := range []*walletprovider.Provider{old.p, next.p} {
		serving.Store(replica)
		check(a, false)
		check(b, false)
	}
	if err := next.p.Revoke(t.Context(), a.instance, "retired"); err != nil {
		t.Fatal(err)
	}
	old.clock.advance(6 * time.Second)
	for _, replica := range []*walletprovider.Provider{old.p, next.p} {
		serving.Store(replica)
		check(a, true)
		check(b, false)
	}
}
