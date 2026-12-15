package mdoc

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
)

// NewIACARootPool builds the reader's trust pool from configured issuing
// authorities. It supports a same-name IACA key rollover under an anchor
// with a path length constraint (RFC 5280 section 6.1.4). Pass the pool to
// the document, reader authentication or list verifier that trusts these
// authorities. Supply certificates obtained out of band. The pool uses the signed DER
// of each root. For a deployment with additional anchor constraints,
// keep using its own configured pool.
func NewIACARootPool(roots ...*x509.Certificate) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, root := range roots {
		if root == nil {
			return nil, errors.New("mdoc: an IACA trust anchor must be a CA certificate")
		}
		// Read the signed constraints even if root came from a previously
		// verified chain. Its in-memory path length may belong to a pool.
		cert, err := x509.ParseCertificate(root.Raw)
		if err != nil {
			return nil, fmt.Errorf("mdoc: parse IACA trust anchor: %w", err)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, errors.New("mdoc: an IACA trust anchor must be a CA certificate")
		}
		addStatusAnchor(pool, cert)
	}
	return pool, nil
}

// addStatusAnchor also handles an end-entity trust point explicitly named
// by a signed MSO. For constrained anchors, x509 verifies signatures,
// validity, name constraints and other extensions over the entire path.
// Its path length check counts every intermediate. Apply the anchor's own
// limit to non-self-issued intermediates as RFC 5280 section 6.1.4 specifies.
func addStatusAnchor(pool *x509.CertPool, root *x509.Certificate) {
	if !root.IsCA || !root.BasicConstraintsValid || root.MaxPathLen < 0 {
		pool.AddCert(root)
		return
	}
	limit := root.MaxPathLen
	anchor := *root
	anchor.MaxPathLen = -1
	anchor.MaxPathLenZero = false
	pool.AddCertWithConstraint(&anchor, func(path []*x509.Certificate) error {
		ordinary := 0
		// crypto/x509 passes the leaf and the intermediates below the
		// anchor. The leaf is the certificate being verified.
		for _, ca := range path[1:] {
			if !bytes.Equal(ca.RawSubject, ca.RawIssuer) {
				ordinary++
			}
		}
		if ordinary > limit {
			return fmt.Errorf("mdoc: IACA path length limit %d exceeded by %d non-self-issued intermediates", limit, ordinary)
		}
		return nil
	})
}
