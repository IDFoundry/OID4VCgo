package walletflow

import (
	"crypto/x509"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestWalletOwnsTrustConfiguration(t *testing.T) {
	first, _ := testcert.CA(t, "initial CA")
	next, _ := testcert.CA(t, "rollover CA")
	roots := x509.NewCertPool()
	roots.AddCert(first)
	original := roots.Clone()
	verifier := &wallet.X5CVerifierRoots{Roots: roots}
	cfg := Config{
		Development: true, CredentialIssuers: []string{"https://issuer.example"}, IssuerRoots: roots, IssuerMetadataRoots: roots,
		MdocIssuerRoots: roots, RegistrarRoots: roots, MdocReaderRoots: roots,
		IssuerRootsByVCT:         map[string]*x509.CertPool{"type": roots},
		MdocIssuerRootsByDocType: map[string]*x509.CertPool{"doc": roots},
		StatusIssuers:            map[string][]string{"issuer": {"status"}},
		VerifierTrust:            verifier, Locales: []string{"en"},
	}
	build := func() *Wallet {
		t.Helper()
		w, err := New(cfg, Dependencies{Keys: NewMemoryKeyStore(), Credentials: NewMemoryCredentialStore()})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	w := build()
	roots.AddCert(next)
	delete(cfg.IssuerRootsByVCT, "type")
	cfg.StatusIssuers["issuer"][0] = "next"
	cfg.Locales[0] = "fr"
	verifier.Roots = x509.NewCertPool()
	v, ok := x5cVerifierRoots(w.cfg.VerifierTrust)
	if !ok {
		t.Fatal("missing verifier roots")
	}
	for name, p := range map[string]*x509.CertPool{"issuer": w.cfg.IssuerRoots, "metadata": w.cfg.IssuerMetadataRoots,
		"mdoc": w.cfg.MdocIssuerRoots, "reader": w.cfg.MdocReaderRoots, "registrar": w.cfg.RegistrarRoots,
		"type": w.cfg.IssuerRootsByVCT["type"], "doc": w.cfg.MdocIssuerRootsByDocType["doc"], "verifier": v.Roots} {
		if p == nil || !p.Equal(original) {
			t.Errorf("%s lost its original trust", name)
		}
	}
	if w.cfg.StatusIssuers["issuer"][0] != "status" || w.cfg.Locales[0] != "en" {
		t.Fatal("wallet shares caller slices")
	}
	if !build().cfg.IssuerRoots.Equal(roots) {
		t.Fatal("new wallet did not adopt the rotated roots")
	}
}
