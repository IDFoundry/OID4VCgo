package certrevocation

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"
)

func TestStrongAlgorithmPolicy(t *testing.T) {
	for _, tc := range []struct {
		alg    x509.SignatureAlgorithm
		strong bool
	}{
		{x509.SHA256WithRSA, true}, {x509.SHA384WithRSAPSS, true}, {x509.ECDSAWithSHA256, true}, {x509.PureEd25519, true},
		{x509.SHA1WithRSA, false}, {x509.MD5WithRSA, false}, {x509.ECDSAWithSHA1, false}, {x509.UnknownSignatureAlgorithm, false},
	} {
		if got := strongCRLAlgorithm(tc.alg); got != tc.strong {
			t.Errorf("signature %s: %t", tc.alg, got)
		}
	}
	for _, bits := range []int{1024, 2047, 2048, 3072} {
		ca := &x509.Certificate{IsCA: true, PublicKey: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}}
		good := bits >= 2048
		if err := CheckCAKeyStrength(ca); (err == nil) != good {
			t.Errorf("%d bit anchor: %v", bits, err)
		}
	}
}
