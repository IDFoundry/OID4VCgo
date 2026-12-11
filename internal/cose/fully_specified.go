package cose

import "slices"

// ListsFullySpecifiedAlg reports whether the RFC 9864 identifier for alg and
// its usual curve is listed. The caller checks the signing key's curve.
func ListsFullySpecifiedAlg(allowed []int64, alg Alg) bool {
	var id int64
	switch alg {
	case ES256:
		id = -9
	case ES384:
		id = -51
	case ES512:
		id = -52
	case EdDSA:
		id = -19
	default:
		return false
	}
	return slices.Contains(allowed, id)
}
