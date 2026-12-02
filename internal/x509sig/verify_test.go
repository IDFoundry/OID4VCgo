package x509sig

import (
	"crypto/fips140"
	"crypto/x509"
	"testing"
)

func TestCertificateAndCRLAlgorithmPolicy(t *testing.T) {
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1} {
		if checkAlgorithm(alg, false) == nil || (checkAlgorithm(alg, true) != nil) != fips140.Enforced() {
			t.Errorf("unexpected certificate or CRL policy for %s", alg)
		}
	}
	for _, crl := range []bool{false, true} {
		if checkAlgorithm(x509.ECDSAWithSHA256, crl) != nil || checkAlgorithm(x509.MD5WithRSA, crl) == nil {
			t.Errorf("unexpected SHA-256 or MD5 policy for crl=%v", crl)
		}
	}
}
