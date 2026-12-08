package issuer_test

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func TestMetadataSigningChainRenewal(t *testing.T) {
	clock := &mutableClock{now: time.Now().Truncate(time.Second)}
	deps := validDependencies(t)
	deps.Clock = clock
	iss := newTestIssuer(t, validConfig(t), deps)
	root, rootKey := testcert.CA(t, "root")
	mid, midKey := testcert.Issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "metadata CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: clock.now.Add(time.Minute),
	}, root, rootKey)
	leaf, key := testcert.Leaf(t, "metadata", mid, midKey)
	s := issuer.MetadataSigner{Signer: key, Alg: oid4vci.ES256, Certificate: leaf, Intermediates: []*x509.Certificate{mid}}
	h, err := issuer.NewMetadataHandler(iss, &s)
	if err != nil {
		t.Fatal(err)
	}
	check := func(h http.Handler, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept", "application/jwt")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("signed metadata at %s: HTTP %d, want %d", clock.now, w.Code, want)
		}
	}
	clock.now = mid.NotAfter
	check(h, http.StatusOK)
	clock.now = clock.now.Add(time.Nanosecond)
	check(h, http.StatusInternalServerError)
	if _, err := issuer.NewMetadataHandler(iss, &s); err == nil {
		t.Fatal("new metadata handler accepted an expired intermediate")
	}
	s.Certificate, s.Signer = testcert.Leaf(t, "renewed metadata", root, rootKey)
	s.Intermediates = nil
	h, err = issuer.NewMetadataHandler(iss, &s)
	if err != nil {
		t.Fatal(err)
	}
	check(h, http.StatusOK)
}

func TestSDJWTSigningChainRenewal(t *testing.T) {
	ctx := context.Background()
	var cfg issuer.Config
	var deps issuer.Dependencies
	var intermediate *x509.Certificate
	f := newDeferralFixture(t, func(c *issuer.Config, d *issuer.Dependencies) {
		root, rootKey := testcert.CA(t, "root")
		mid, midKey := testcert.Issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: "issuing CA"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotAfter: d.Clock.Now().Add(10 * time.Second),
		}, root, rootKey)
		leaf, key := testcert.Leaf(t, "issuer", mid, midKey)
		d.SDJWTSigner = &issuer.SDJWTSigner{Signer: key, Alg: oid4vci.ES256, IssuerCertificate: leaf, IssuerIntermediates: []*x509.Certificate{mid}}
		cfg, deps, intermediate = *c, *d, mid
	})
	// Both requests use the same stores across certificate renewal.
	tx, _ := f.deferOne(t)
	const nonce = "immediate-issuance"
	if err := f.nonces.Issue(ctx, issuer.NonceIssuance{Owner: testIssuer, Nonce: nonce, ExpiresAt: f.clock.now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	req := issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID, SDJWTClaims: testSDJWTClaims(),
		Proofs: map[string][]string{oid4vci.ProofTypeJWT: {buildJWTProof(t, testP256Key(t), testIssuer, nonce)}},
	}
	f.clock.now = intermediate.NotAfter.Add(time.Nanosecond)
	if _, err := issuer.New(cfg, deps); err == nil {
		t.Fatal("New accepted an expired intermediate")
	}
	res, err := f.iss.RequestCredential(ctx, deferralAuth, req)
	requireSignerTimeError(t, err)
	if len(res.Credentials) != 0 {
		t.Fatal("received a credential after the signing intermediate expired")
	}
	content := issuer.DeferredIssuance{SDJWTClaims: testSDJWTClaims()}
	requireSignerTimeError(t, f.iss.IssueDeferredCredential(ctx, tx, content))
	if rec, err := f.store.Get(ctx, tx); err != nil || rec.Status != issuer.DeferredTransactionPending {
		t.Fatalf("deferred transaction after signer expiry = %v, %v", rec.Status, err)
	}
	deps.SDJWTSigner = testSDJWTSigner(t)
	renewed, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := renewed.RequestCredential(ctx, deferralAuth, req); err != nil || len(res.Credentials) != 1 {
		t.Fatalf("retry with original proof after renewal = %v, %v", res, err)
	}
	if err := renewed.IssueDeferredCredential(ctx, tx, content); err != nil {
		t.Fatalf("deferred issuance after renewal: %v", err)
	}
}

func TestSDJWTSigningTimeAfterPreparingClaims(t *testing.T) {
	f := newDeferralFixture(t)
	tx, _ := f.deferOne(t)
	err := f.iss.IssueDeferredCredential(context.Background(), tx, issuer.DeferredIssuance{
		SDJWTClaims: testSDJWTClaims(),
		PerCredential: func(context.Context, *issuer.CredentialInstance) error {
			f.clock.now = f.sdjwtSigner.IssuerCertificate.NotAfter.Add(time.Nanosecond)
			return nil
		},
	})
	requireSignerTimeError(t, err)
}

func requireSignerTimeError(t *testing.T, err error) {
	t.Helper()
	var clientError *issuer.Error
	if err == nil || errors.As(err, &clientError) || !strings.Contains(err.Error(), "signing certificate chain isn't valid now") {
		t.Fatalf("signer error = %v, want a retryable server error for certificate validity", err)
	}
}
