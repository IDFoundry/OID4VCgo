package issuer_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

func credentialSigningChain(t *testing.T, deps *issuer.Dependencies) (leaf, mid *x509.Certificate) {
	t.Helper()
	ca, caKey := testcert.CA(t, "issuer root")
	mid, midKey := testcert.Issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "issuing CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: deps.Clock.Now().Add(20 * time.Minute),
	}, ca, caKey)
	leaf, signer := testcert.Leaf(t, "credential signer", mid, midKey)
	deps.SDJWTSigner.Signer, deps.SDJWTSigner.IssuerCertificate = signer, leaf
	deps.SDJWTSigner.IssuerIntermediates = []*x509.Certificate{mid}
	deps.MdocSigner.Signer, deps.MdocSigner.X5Chain = signer, [][]byte{leaf.Raw, mid.Raw}
	return leaf, mid
}

func TestIssuerSigningCertificateReadiness(t *testing.T) {
	var leaf, mid *x509.Certificate
	var signer issuer.MetadataSigner
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, d *issuer.Dependencies) {
		leaf, mid = credentialSigningChain(t, d)
		signer = issuer.MetadataSigner{Signer: d.SDJWTSigner.Signer, Alg: oid4vci.ES256, Certificate: leaf, Intermediates: []*x509.Certificate{mid}}
	})
	metadata, err := f.iss.MetadataHandler(&signer)
	if err != nil {
		t.Fatal(err)
	}
	signer.Intermediates[0] = leaf // The mounted handler keeps its chain.
	list := &statuslist.Publisher{URI: "https://issuer.example/list", Chain: []*x509.Certificate{leaf, mid}}
	ready := func(at time.Time) error {
		return errors.Join(f.iss.CheckSigningCertificates(at), metadata.CheckSigningCertificate(at), list.CheckSigningCertificate(at))
	}
	if err := ready(mid.NotAfter); err != nil {
		t.Fatal(err)
	}
	err = ready(mid.NotAfter.Add(time.Nanosecond))
	for _, want := range []string{"dc+sd-jwt", "mso_mdoc", "metadata signer", list.URI, "certificate[1]", mid.NotAfter.Format(time.RFC3339)} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("readiness = %v, want %q", err, want)
		}
	}
	// A new deployment can use the same stores with its renewed signers.
	renewed := newCredentialEndpointFixture(t)
	if err := renewed.iss.CheckSigningCertificates(mid.NotAfter.Add(time.Minute)); err != nil {
		t.Fatalf("after renewal: %v", err)
	}
	jsonOnly, err := renewed.iss.MetadataHandler(nil)
	if err != nil || jsonOnly.CheckSigningCertificate(mid.NotAfter.Add(time.Hour)) != nil {
		t.Fatalf("JSON-only metadata readiness: %v", err)
	}
}

func TestCertificateBoundCredentialExpiry(t *testing.T) {
	for _, test := range []struct {
		name, id        string
		strict, missing bool
		offset          time.Duration
		wantError       bool
	}{
		{"SD-JWT boundary", testSDJWTConfigID, true, false, 0, false},
		{"SD-JWT late", testSDJWTConfigID, true, false, time.Second, true},
		{"SD-JWT missing", testSDJWTConfigID, true, true, 0, true},
		{"SD-JWT optional expiry", testSDJWTConfigID, false, true, 0, false},
		{"SD-JWT caller lifetime", testSDJWTConfigID, false, false, time.Hour, false},
		{"mdoc encoded boundary", testMdocConfigID, true, false, time.Nanosecond, false},
		{"mdoc late", testMdocConfigID, true, false, time.Second, true},
		{"mdoc caller lifetime", testMdocConfigID, false, false, time.Hour, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var mid *x509.Certificate
			f := newCredentialEndpointFixture(t, func(c *issuer.Config, d *issuer.Dependencies) {
				c.RequireCertificateBoundExpiry = test.strict
				_, mid = credentialSigningChain(t, d)
			})
			req := issuer.CredentialRequest{CredentialConfigurationID: test.id, Proofs: map[string][]string{
				oid4vci.ProofTypeJWT: {buildJWTProof(t, testP256Key(t), testIssuer, f.issueNonce(t))},
			}}
			end := mid.NotAfter.Add(test.offset)
			if test.id == testSDJWTConfigID {
				req.SDJWTClaims = testSDJWTClaims()
				if !test.missing {
					exp := end.Unix()
					req.SDJWTClaims.Exp = &exp
				}
			} else {
				req.MdocClaims = testMdocClaims(t)
				req.MdocClaims.ValidUntil = end
			}
			resp, err := f.iss.RequestCredential(t.Context(), grantingConfiguration(test.id), req)
			if test.wantError {
				if err == nil || !strings.Contains(err.Error(), "expiry") || len(resp.Credentials) != 0 {
					t.Fatalf("response = %+v, issue error = %v", resp, err)
				}
			} else if err != nil || len(resp.Credentials) != 1 {
				t.Fatalf("expected issued credential: %v", err)
			}
		})
	}
}

func TestCertificateBoundDeferredCredential(t *testing.T) {
	var mid *x509.Certificate
	f := newDeferralFixture(t, func(c *issuer.Config, d *issuer.Dependencies) {
		c.RequireCertificateBoundExpiry = true
		_, mid = credentialSigningChain(t, d)
	})
	tx, _ := f.deferOne(t)
	claims := testSDJWTClaims()
	exp := mid.NotAfter.Unix()
	claims.Exp = &exp
	content := issuer.DeferredIssuance{SDJWTClaims: claims, PerCredential: func(_ context.Context, c *issuer.CredentialInstance) error {
		late := exp + 1
		c.SDJWTClaims.Exp = &late
		return nil
	}}
	if err := f.iss.IssueDeferredCredential(t.Context(), tx, content); err == nil || !strings.Contains(err.Error(), "expiry") {
		t.Fatalf("prepared deferred expiry: %v", err)
	}
	content.PerCredential = nil
	if err := f.iss.IssueDeferredCredential(t.Context(), tx, content); err != nil {
		t.Fatalf("retry with allowed expiry: %v", err)
	}
}

func TestCertificateBoundExpiryNeedsCertificate(t *testing.T) {
	_, err := tryCredentialEndpointFixture(t, func(c *issuer.Config, d *issuer.Dependencies) {
		c.RequireCertificateBoundExpiry = true
		d.SDJWTSigner.IssuerCertificate = nil
	})
	if err == nil || !strings.Contains(err.Error(), "RequireCertificateBoundExpiry") {
		t.Fatalf("certificate-free signer with an expiry requirement: %v", err)
	}
}

func TestMdocIntermediateExpiryKeepsProofNonce(t *testing.T) {
	var clock fixedClock
	var intermediate *x509.Certificate
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, d *issuer.Dependencies) {
		clock.now = d.Clock.Now()
		d.Clock = &clock
		_, intermediate = credentialSigningChain(t, d)
	})
	nonce := f.issueNonce(t)
	req := issuer.CredentialRequest{
		CredentialConfigurationID: testMdocConfigID, MdocClaims: testMdocClaims(t),
		Proofs: map[string][]string{oid4vci.ProofTypeJWT: {buildJWTProof(t, testP256Key(t), testIssuer, nonce)}},
	}
	clock.now = intermediate.NotAfter.Add(time.Nanosecond)
	_, err := f.iss.RequestCredential(t.Context(), grantingConfiguration(testMdocConfigID), req)
	requireSignerTimeError(t, err)
	if _, err := f.nonces.Consume(t.Context(), issuer.NonceConsumption{Nonce: nonce, Owner: testIssuer}); err != nil {
		t.Fatalf("mdoc signer refusal spent the proof nonce: %v", err)
	}
}

type delayedCredentialSigner struct {
	crypto.Signer
	afterSign func()
}

func (s delayedCredentialSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.Signer.Sign(r, digest, opts)
	s.afterSign()
	return sig, err
}

func TestCredentialSigningCrossesIntermediateExpiry(t *testing.T) {
	var clock fixedClock
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, d *issuer.Dependencies) {
		clock.now = d.Clock.Now()
		d.Clock = &clock
		_, mid := credentialSigningChain(t, d)
		d.SDJWTSigner.Signer = delayedCredentialSigner{Signer: d.SDJWTSigner.Signer, afterSign: func() {
			clock.now = mid.NotAfter.Add(time.Nanosecond)
		}}
	})
	req := issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID, SDJWTClaims: testSDJWTClaims(),
		Proofs: map[string][]string{oid4vci.ProofTypeJWT: {buildJWTProof(t, testP256Key(t), testIssuer, f.issueNonce(t))}},
	}
	resp, err := f.iss.RequestCredential(t.Context(), grantingConfiguration(testSDJWTConfigID), req)
	requireSignerTimeError(t, err)
	if len(resp.Credentials) != 0 {
		t.Fatal("returned a credential after the signing intermediate expired")
	}
}
