package mdoc_test

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/identifierlist"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

func TestIACARollover(t *testing.T) {
	old, oldKey := testcert.CAWithPathLenZero(t, "Issuing authority")
	next, nextKey := testcert.CA(t, old.Subject.CommonName)
	link := testcert.CrossCertify(t, next, old, oldKey)
	other, otherKey := testcert.CA(t, "Another authority")
	oldDS, _ := testcert.DocumentSigner(t, "previous signer", old, oldKey)
	newDS, _ := testcert.DocumentSigner(t, "current signer", next, nextKey)
	subordinate, subKey := testcert.Intermediate(t, "subordinate authority", old, oldKey)
	subDS, _ := testcert.DocumentSigner(t, "subordinate signer", subordinate, subKey)
	foreignDS, _ := testcert.DocumentSigner(t, "other issuer signer", other, otherKey)
	for _, cert := range []*x509.Certificate{nil, newDS, {}} {
		if _, err := mdoc.NewIACARootPool(cert); err == nil {
			t.Fatal("accepted invalid trust anchor")
		}
	}
	for name, anchors := range map[string][]*x509.Certificate{"previous": {old}, "overlap": {old, next}} {
		t.Run(name, func(t *testing.T) {
			roots, err := mdoc.NewIACARootPool(anchors...)
			if err != nil {
				t.Fatal(err)
			}
			r := verifier.X5ChainIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}
			for _, chain := range [][][]byte{{oldDS.Raw}, {newDS.Raw, link.Raw}} {
				if _, err := r.ResolveMdocIssuerChains(t.Context(), chain, "mDL"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.ResolveMdocIssuerChains(t.Context(), [][]byte{subDS.Raw, subordinate.Raw}, "mDL"); err == nil || !strings.Contains(err.Error(), "path length") {
				t.Errorf("ordinary subordinate: %v", err)
			}
			if _, err := r.ResolveMdocIssuerChains(t.Context(), [][]byte{foreignDS.Raw}, "mDL"); err == nil {
				t.Error("accepted unrelated authority")
			}
			if err := old.CheckSignatureFrom(old); err != nil || old.MaxPathLen != 0 {
				t.Fatal("input anchor changed")
			}
		})
	}

	const uri = "https://issuer.example/list"
	signer, key := testcert.Leaf(t, "list signer", next, nextKey)
	chain := []*x509.Certificate{signer, link}
	sl, err := statuslist.New(statuslist.Bits1, []uint8{1}, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	cwt, err := statuslist.IssueTokenCWTX5Chain(key, cose.ES256, statuslist.TokenClaims{Sub: uri, Iat: now, StatusList: sl}, chain)
	if err != nil {
		t.Fatal(err)
	}
	expiry := now + 3600
	ids, err := identifierlist.IssueToken(key, cose.ES256, identifierlist.TokenClaims{Sub: uri, Iat: now, Exp: &expiry, Identifiers: [][]byte{{1}}}, chain, identifierlist.IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, overlap := range []bool{false, true} {
		anchors := []*x509.Certificate{old, other}
		if overlap {
			anchors = append(anchors, next)
		}
		roots, err := mdoc.NewIACARootPool(anchors...)
		if err != nil {
			t.Fatal(err)
		}
		for name, tc := range map[string]struct {
			ds     []*x509.Certificate
			named  []byte
			accept bool
		}{
			"old document":                    {[]*x509.Certificate{oldDS, old}, nil, true},
			"old document without its anchor": {[]*x509.Certificate{oldDS}, nil, true},
			"named previous IACA":             {nil, old.Raw, true},
			"different document issuer":       {[]*x509.Certificate{foreignDS, other}, nil, false},
			"different named IACA":            {nil, other.Raw, false},
		} {
			trust, err := mdoc.StatusTrust(&mdoc.StatusListRef{Certificate: tc.named}, tc.ds)
			if err != nil {
				t.Fatal(err)
			}
			r := roots
			binding := trust.LeafPolicy
			if trust.Roots != nil {
				r = trust.Roots
				binding = statuslist.AnyListSigner
			}
			state, _, err := statuslist.CheckCWTX5ChainContext(t.Context(), cwt, r, statuslist.StatusListRef{URI: uri}, statuslist.VerifyOptions{UnboundSigner: binding})
			if (err == nil) != tc.accept || tc.accept && state != statuslist.StatusInvalid {
				t.Errorf("%s overlap=%v: status %v, %v", name, overlap, state, err)
			}
			revoked, _, err := identifierlist.Check(t.Context(), ids, roots, identifierlist.Ref{URI: uri, ID: []byte{1}, Certificate: tc.named}, tc.ds, identifierlist.VerifyOptions{})
			if (err == nil) != tc.accept || tc.accept && !revoked {
				t.Errorf("%s overlap=%v: revoked %v, %v", name, overlap, revoked, err)
			}
		}
	}
}
