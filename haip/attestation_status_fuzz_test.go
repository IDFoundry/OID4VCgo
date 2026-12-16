package haip_test

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

func FuzzWalletAttestationStatusPolicy(f *testing.F) {
	root, caKey := testcert.CA(f, "provider CA")
	leaf, key := testcert.Leaf(f, "attester", root, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	list := teststatuslist.ServeJWT(f)
	list.Publish(f, key, []*x509.Certificate{leaf}, 0, 1, 2)
	checker := statuslist.Checker{Roots: roots, Fetcher: list.Fetcher, Cache: statuslist.NewCache(statuslist.CacheOptions{})}
	f.Add(uint8(0), true, true)
	f.Add(uint8(1), true, false)
	f.Add(uint8(2), false, true)
	f.Fuzz(func(t *testing.T, selected uint8, present, required bool) {
		idx := int(selected % 3)
		att := server.VerifiedClientAttestation{SignerKey: key.Public(), SignerCertificates: []*x509.Certificate{leaf, root}}
		if present {
			raw, err := json.Marshal(list.Claim(idx))
			if err != nil {
				t.Fatal(err)
			}
			att.Claims = map[string]json.RawMessage{"status": raw}
		}
		policy := haip.WalletAttestationStatusList{Checker: checker, RequireStatus: required}
		err := policy.CheckClientAttestationStatus(t.Context(), att)
		allowed := (present && idx == 0) || (!present && !required)
		if allowed && err != nil || !allowed && !errors.Is(err, server.ErrClientAttestationRevoked) {
			t.Fatalf("index %d, present %t, required %t: %v", idx, present, required, err)
		}
	})
}
