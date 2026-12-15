package certchain

import (
	"crypto/x509"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

func FuzzPresentedCertificateValidity(f *testing.F) {
	ca, key := testcert.CA(f, "fixture CA")
	leaf, _ := testcert.Leaf(f, "fixture leaf", ca, key)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	chain := []*x509.Certificate{leaf}
	for _, delta := range []int32{-1, 0, 1} {
		f.Add(delta, true)
		f.Add(delta, false)
	}
	f.Fuzz(func(t *testing.T, seconds int32, atStart bool) {
		boundary := leaf.NotAfter
		if atStart {
			boundary = leaf.NotBefore
		}
		now := boundary.Add(time.Duration(seconds%86400) * time.Second)
		want := !now.Before(leaf.NotBefore) && !now.Before(ca.NotBefore) && !now.After(leaf.NotAfter) && !now.After(ca.NotAfter)
		paths, err := VerifyPresented(chain, x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if (err == nil) != want {
			t.Fatalf("valid at %s: got %v, want %t", now, err, want)
		}
		if want && (len(paths) == 0 || len(paths[0]) != 2 || !paths[0][0].Equal(leaf) || !paths[0][1].Equal(ca)) {
			t.Fatal("unexpected certificate path")
		}
	})
}
