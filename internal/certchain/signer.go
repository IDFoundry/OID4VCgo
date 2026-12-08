package certchain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// SignerChainDERs checks chain starts with signer's certificate and is
// ordered as HAIP 1.0 §6.1 requires of a status list signer. The
// deployment omits the intended relying party's trust anchor
// (CheckPresentedChain), and returns its DER encodings. Its errors
// carry no package prefix but CheckPresentedChain's, for the caller to
// add its own.
func SignerChainDERs(signer crypto.Signer, chain []*x509.Certificate) ([][]byte, error) {
	if len(chain) == 0 || chain[0] == nil || signer == nil {
		return nil, errors.New("a certificate chain is required")
	}
	pub, ok := chain[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(signer.Public()) {
		return nil, errors.New("the chain's first certificate isn't the signer's")
	}
	if err := CheckPresentedChain(chain[0], chain[1:]); err != nil {
		return nil, err
	}
	ders := make([][]byte, len(chain))
	for i, c := range chain {
		ders[i] = c.Raw
	}
	return ders, nil
}

// SignerChainDERsAt also checks that every presented certificate is valid at signing.
func SignerChainDERsAt(signer crypto.Signer, chain []*x509.Certificate, at time.Time) ([][]byte, error) {
	ders, err := SignerChainDERs(signer, chain)
	if err != nil {
		return nil, err
	}
	if err := SigningValidity(chain[0], chain[1:]).Check(at); err != nil {
		return nil, err
	}
	return ders, nil
}

// ValidityPeriod is the inclusive validity interval shared by a signing
// certificate and its presented intermediates (RFC 5280 §4.1.2.5).
type ValidityPeriod struct {
	notBefore, notAfter           time.Time
	notBeforeIndex, notAfterIndex int
}

// SigningValidity returns the intersection of the certificates' validity periods.
// An incomplete chain has no valid signing time.
func SigningValidity(leaf *x509.Certificate, intermediates []*x509.Certificate) ValidityPeriod {
	if leaf == nil {
		return ValidityPeriod{}
	}
	period := ValidityPeriod{notBefore: leaf.NotBefore, notAfter: leaf.NotAfter}
	for i, cert := range intermediates {
		if cert == nil {
			return ValidityPeriod{}
		}
		if cert.NotBefore.After(period.notBefore) {
			period.notBefore = cert.NotBefore
			period.notBeforeIndex = i + 1
		}
		if cert.NotAfter.Before(period.notAfter) {
			period.notAfter = cert.NotAfter
			period.notAfterIndex = i + 1
		}
	}
	return period
}

// NotAfter is the last instant when all certificates in the chain are valid.
func (p ValidityPeriod) NotAfter() time.Time { return p.notAfter }

// Check reports whether the signing chain can be used at the given time.
func (p ValidityPeriod) Check(at time.Time) error {
	switch {
	case p.notAfter.IsZero():
		return errors.New("the signing certificate chain is incomplete")
	case at.Before(p.notBefore):
		return fmt.Errorf("the signing certificate chain isn't valid now: certificate[%d] starts at %s", p.notBeforeIndex, p.notBefore.Format(time.RFC3339))
	case at.After(p.notAfter):
		return fmt.Errorf("the signing certificate chain isn't valid now: certificate[%d] expires at %s", p.notAfterIndex, p.notAfter.Format(time.RFC3339))
	}
	return nil
}

// SignerKeyIsEdDSA reports whether a JWT signer's key, pub, signs
// with EdDSA (Ed25519) rather than ES256 (ECDSA on P-256), the two algs
// this module signs JWTs with; any other key is an error, with no
// package prefix. A COSE token's signer takes cose.AlgForKey, which
// also has P-384 and P-521; a JWT verifier takes jose.AlgForKey, which
// has them too.
func SignerKeyIsEdDSA(pub crypto.PublicKey) (bool, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return false, fmt.Errorf("an ECDSA key on %s, but only P-256 (ES256) is supported", k.Curve.Params().Name)
		}
		return false, nil
	case ed25519.PublicKey:
		return true, nil
	default:
		return false, fmt.Errorf("unsupported key type %T", pub)
	}
}

// BothPolicies is a leaf policy passing only what first and second
// both pass, first checked first; a nil one passes everything.
func BothPolicies(first, second func(*x509.Certificate, [][]*x509.Certificate) error) func(*x509.Certificate, [][]*x509.Certificate) error {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return func(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
		if err := first(leaf, chains); err != nil {
			return err
		}
		return second(leaf, chains)
	}
}
