package verifier_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"

	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/internal/testcert"
	"github.com/idfoundry/oid4vcgo/verifier"
)

func TestIssuerNamesBoundToVerifiedCAKeys(t *testing.T) {
	const first = "https://first.example"
	const second = "https://second.example"
	root, rootKey := testcert.CA(t, "Shared root")
	current, currentKey := testcert.Intermediate(t, "First issuer", root, rootKey)
	next, nextKey := testcert.Intermediate(t, "First issuer rollover", root, rootKey)
	other, otherKey := testcert.Intermediate(t, "Second issuer", root, rootKey)
	keyID := func(c *x509.Certificate) string {
		t.Helper()
		id, err := verifier.IssuerCAKeyID(c.Raw)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	r := verifier.X5CIssuerKeyResolver{
		Roots: certPool(root), Revocation: certrevocation.NoCheck{},
		IssuersByCA: map[string][]string{keyID(current): {first}, keyID(next): {first}, keyID(other): {second}},
	}
	if !r.BindsIssuerName() {
		t.Fatal("configured CA assignments must bind the issuer name")
	}
	for _, tc := range []struct {
		name, issuer string
		ca           *x509.Certificate
		key          *ecdsa.PrivateKey
		allowed      bool
	}{
		{"current", first, current, currentKey, true},
		{"during rollover", first, next, nextKey, true},
		{"second issuer", second, other, otherKey, true},
		{"unassigned issuer", first, other, otherKey, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.issuer)
			if err != nil {
				t.Fatal(err)
			}
			leaf, signingKey := testcert.Issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "signer"}, URIs: []*url.URL{u},
				KeyUsage: x509.KeyUsageDigitalSignature}, tc.ca, tc.key)
			header := x5cHeader(leaf, tc.ca)
			_, _, err = r.ResolveIssuerKey(t.Context(), header, map[string]any{"iss": tc.issuer})
			if (err == nil) != tc.allowed {
				t.Fatalf("resolve issuer: %v", err)
			}
			credential, holder := anchorTestCredential(t, anchorTestPID, tc.issuer, nil, leaf, signingKey, tc.ca)
			verified, err := verifyAnchorTestCredential(t, credential, holder, r, nil)
			if (err == nil) != tc.allowed {
				t.Fatalf("verify presentation: %v", err)
			}
			if tc.allowed {
				claims := verified.Credentials[0].Claims
				issuer, _ := claims["iss"].(string)
				subject, _ := claims["sub"].(string)
				accounts := map[[2]string]string{{first, "subject-42"}: "first account", {second, "subject-42"}: "second account"}
				want := "first account"
				if tc.issuer == second {
					want = "second account"
				}
				if got := accounts[[2]string{issuer, subject}]; got != want {
					t.Fatalf("resolved account %q, want %q", got, want)
				}
			}
			if _, err := r.ResolveIssuerChains(t.Context(), header); err == nil {
				t.Error("header alone does not identify the credential issuer")
			}
		})
	}
	// A reissued CA certificate with the same SPKI keeps its assignment.
	reissued := *current
	reissued.SerialNumber = big.NewInt(774)
	der, err := x509.CreateCertificate(rand.Reader, &reissued, root, &currentKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := verifier.IssuerCAKeyID(der); err != nil || id != keyID(current) || id == keyID(next) {
		t.Fatalf("CA key IDs across reissue and rollover: %s, %v", id, err)
	}
}
