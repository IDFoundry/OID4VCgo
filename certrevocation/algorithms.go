package certrevocation

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
)

// CheckCAKeyStrength checks the RSA minimum for the CA certificates in a
// verified path or a deployment's configured anchors and CRL issuers.
func CheckCAKeyStrength(certs ...*x509.Certificate) error {
	for _, cert := range certs {
		if cert == nil {
			return errors.New("certrevocation: missing certificate")
		}
		if key, ok := cert.PublicKey.(*rsa.PublicKey); cert.IsCA && ok && (key == nil || key.N == nil || key.N.BitLen() < 2048) {
			return fmt.Errorf("certrevocation: CA %q requires an RSA key of at least 2048 bits", cert.Subject)
		}
	}
	return nil
}

func strongCRLAlgorithm(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519:
		return true
	}
	return false
}
