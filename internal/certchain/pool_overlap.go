package certchain

import "crypto/x509"

// PoolsMayShareAnchor reports whether two configured pools could vouch for a
// CA with the same subject. Some platforms keep system roots outside the pool.
func PoolsMayShareAnchor(a, b *x509.CertPool) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Equal(b) {
		return true
	}
	//nolint:staticcheck // SA1019: an unlisted nonempty system pool is explicitly handled.
	return mayShareListed(a, b, (*x509.CertPool).Subjects)
}

func mayShareListed(a, b *x509.CertPool, subjects func(*x509.CertPool) [][]byte) bool {
	as, bs := subjects(a), subjects(b)
	empty := x509.NewCertPool()
	if len(as) == 0 && !a.Equal(empty) || len(bs) == 0 && !b.Equal(empty) {
		return true
	}
	seen := make(map[string]bool, len(as))
	for _, subject := range as {
		seen[string(subject)] = true
	}
	for _, subject := range bs {
		if seen[string(subject)] {
			return true
		}
	}
	return false
}
