package jose

import "slices"

// ListsSignatureAlg matches the algorithms in OpenID4VP client metadata.
// EdDSA in this implementation uses Ed25519 exclusively.
func ListsSignatureAlg(list []string, alg Alg) bool {
	return slices.Contains(list, string(alg)) || (alg == EdDSA && slices.Contains(list, "Ed25519"))
}
