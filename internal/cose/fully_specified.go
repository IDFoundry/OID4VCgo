package cose

import "slices"

// ListsAlgorithmAlias reports whether the list names the signature through
// an alternate identifier. The caller checks the signing key's curve.
func ListsAlgorithmAlias(allowed []int64, alg Alg) bool {
	var id int64
	switch alg {
	case ES256:
		id = -9
	case ES384:
		id = -51
	case ES512:
		id = -52
	case EdDSA:
		id = int64(Ed25519)
	case Ed25519:
		id = int64(EdDSA)
	default:
		return false
	}
	return slices.Contains(allowed, id)
}
