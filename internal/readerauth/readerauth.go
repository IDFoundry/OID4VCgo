// Package readerauth signs and verifies ISO/IEC 18013-5 mdoc reader
// authentication (§9.1.4): a COSE_Sign1 with a null payload over a
// detached ReaderAuthenticationBytes, the reader's certificate chain in
// its unprotected x5chain header. mdocdcapi (the Digital Credentials
// API's org-iso-mdoc) and proximity (device retrieval) share it.
package readerauth

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
)

// EKU is the extended key usage of an mdoc reader authentication
// certificate (OID 1.0.18013.5.1.6, ISO/IEC 18013-5:2021 Annex B.1.7).
var EKU = certchain.ReaderAuthenticationEKU()

var readerRole = certchain.LeafRole{
	Name: "the reader certificate", OtherISOEKUs: []asn1.ObjectIdentifier{certchain.MDLDocumentSignerEKU(), certchain.GenericDocumentSignerEKU()},
}

// RequireEKU is a Trust.LeafPolicy refusing a reader certificate
// without EKU, or whose every verified path has an intermediate CA
// whose own extended key usage excludes it (certchain.EKUInPath).
func RequireEKU(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
	if err := certchain.EKUInPath(leaf, chains, EKU); err != nil {
		return fmt.Errorf("the reader certificate isn't an mdoc reader authentication certificate (1.0.18013.5.1.6): %w", err)
	}
	return nil
}

// Trust is which mdoc readers a holder recognizes.
type Trust struct {
	// Roots are the trust anchors a reader's certificate must chain to;
	// a nil pool recognizes no reader (never the system's roots).
	Roots *x509.CertPool
	// LeafPolicy, if set, is run on the chain-verified reader
	// certificate and its verified paths, and can refuse it.
	LeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	// Revocation, if set, checks the reader's certificate chain for
	// revocation; nil checks none.
	Revocation certrevocation.Checker
	// Now is when the certificates must be valid; zero: the current
	// time.
	Now time.Time
}

// Sign signs detached, an encoded ReaderAuthentication(All), as the
// reader whose key signer is and whose certificate chain, leaf first,
// is chain: the leaf must certify signer's public key.
func Sign(signer crypto.Signer, chain []*x509.Certificate, detached []byte) ([]byte, error) {
	alg, err := CheckKey(signer, chain)
	if err != nil {
		return nil, err
	}
	ders := make([][]byte, len(chain))
	for i, c := range chain {
		ders[i] = c.Raw
	}
	return cose.SignDetached(alg, signer, cose.Headers{Alg: alg}, cose.Headers{X5Chain: ders}, detached, nil)
}

// CheckKey is the COSE algorithm signer signs with, after checking
// chain's leaf certifies its key.
func CheckKey(signer crypto.Signer, chain []*x509.Certificate) (cose.Alg, error) {
	if signer == nil || len(chain) == 0 || chain[0] == nil {
		return 0, errors.New("a signer and its certificate chain are required")
	}
	pub := signer.Public()
	if leaf, ok := chain[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !leaf.Equal(pub) {
		return 0, errors.New("the leaf certificate doesn't certify the signer's key")
	}
	return KeyAlg(pub)
}

// KeyAlg is the COSE algorithm a reader key signs with
// (cose.AlgForKey): ES256, ES384 or ES512 for P-256, P-384 or P-521,
// EdDSA for Ed25519 — every curve ISO/IEC 18013-5 §9.1.4 lists that
// Go's standard library has.
func KeyAlg(pub crypto.PublicKey) (cose.Alg, error) {
	alg, err := cose.AlgForKey(pub)
	if err != nil {
		return 0, fmt.Errorf("reader key: %w", err)
	}
	return alg, nil
}

// Chain is the certificate chain in sig's x5chain header, leaf first,
// unverified: both its DER encodings and the parsed certificates.
func Chain(sig []byte) ([][]byte, []*x509.Certificate, error) {
	protected, unprotected, _, err := cose.DecodeUnverified(sig)
	if err != nil {
		return nil, nil, fmt.Errorf("decode reader signature: %w", err)
	}
	chain := cose.X5ChainOf(protected, unprotected)
	if len(chain) == 0 {
		return nil, nil, errors.New("the reader signature carries no x5chain")
	}
	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return nil, nil, fmt.Errorf("reader certificate %d: %w", i, err)
		}
	}
	return chain, certs, nil
}

// VerifySignature checks sig over detached by leaf's key, the algorithm
// leaf's key's, not the signature's own header's.
func VerifySignature(sig, detached []byte, leaf *x509.Certificate) error {
	alg, err := KeyAlg(leaf.PublicKey)
	if err != nil {
		return err
	}
	if _, _, err := cose.VerifyDetached(alg, leaf.PublicKey, sig, detached, nil); err != nil {
		return fmt.Errorf("reader signature: %w", err)
	}
	return nil
}

// VerifyTrust checks ders, a chain leaf first, chains to t.Roots at
// t.Now on a path t.LeafPolicy approves and t.Revocation passes, and
// returns the leaf. Revocation checks receive ctx.
func VerifyTrust(ctx context.Context, ders [][]byte, t Trust) (*x509.Certificate, error) {
	policy := t.LeafPolicy
	if policy == nil {
		policy = readerRole.Check
	}
	leaf, _, err := certchain.VerifyTrustedChainsAt(ctx, ders, t.Roots, policy, t.Revocation, t.Now)
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

// Verify verifies sig over detached by the certificate in its x5chain,
// which must chain to t's roots and pass its LeafPolicy, and returns
// that certificate. The signature is checked first, with the presented
// leaf's key: one check, where path building costs more, so a reader
// whose signature fails costs no chain verification.
func Verify(ctx context.Context, sig, detached []byte, t Trust) (*x509.Certificate, error) {
	ders, certs, err := Chain(sig)
	if err != nil {
		return nil, err
	}
	if err := certchain.CheckKeySize(certs[0]); err != nil {
		return nil, fmt.Errorf("reader certificate: %w", err)
	}
	if err := VerifySignature(sig, detached, certs[0]); err != nil {
		return nil, err
	}
	return VerifyTrust(ctx, ders, t)
}
