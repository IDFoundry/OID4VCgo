package jose

import "slices"

// ListsSignatureAlg matches the algorithms in OpenID4VP client metadata.
// EdDSA in this implementation uses Ed25519 exclusively.
func ListsSignatureAlg(list []string, alg Alg) bool {
	if slices.Contains(list, string(alg)) {
		return true
	}
	switch alg {
	case EdDSA:
		return slices.Contains(list, string(Ed25519))
	case Ed25519:
		return slices.Contains(list, string(EdDSA))
	default:
		return false
	}
}
