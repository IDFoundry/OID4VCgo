// Package x509sig applies the certificate and CRL algorithm policy before
// invoking Go's low-level signature verification functions.
package x509sig

import (
	"crypto/fips140"
	"crypto/x509"
)

// checkAlgorithm keeps legacy CRL verification compatible outside enforced
// FIPS mode. Certificate signatures using SHA-1 are always refused.
func checkAlgorithm(alg x509.SignatureAlgorithm, crl bool) error {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		return x509.InsecureAlgorithmError(alg)
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		if !crl || fips140.Enforced() {
			return x509.InsecureAlgorithmError(alg)
		}
	}
	return nil
}

// CertificateFrom verifies child with the issuing-CA constraints of CheckSignatureFrom.
func CertificateFrom(child, issuer *x509.Certificate) error {
	if err := checkAlgorithm(child.SignatureAlgorithm, false); err != nil {
		return err
	}
	return child.CheckSignatureFrom(issuer)
}

// CertificateSignature checks the signature alone, as Certificate.CheckSignature does.
func CertificateSignature(child, issuer *x509.Certificate) error {
	if err := checkAlgorithm(child.SignatureAlgorithm, false); err != nil {
		return err
	}
	return issuer.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature)
}

// CRLFrom verifies both the CRL signature and the issuing-CA constraints.
func CRLFrom(list *x509.RevocationList, issuer *x509.Certificate) error {
	if err := checkAlgorithm(list.SignatureAlgorithm, true); err != nil {
		return err
	}
	return list.CheckSignatureFrom(issuer)
}

// CRLSignature checks a raw CRL signature before the full list is parsed.
func CRLSignature(issuer *x509.Certificate, alg x509.SignatureAlgorithm, tbs, signature []byte) error {
	if err := checkAlgorithm(alg, true); err != nil {
		return err
	}
	return issuer.CheckSignature(alg, tbs, signature)
}
