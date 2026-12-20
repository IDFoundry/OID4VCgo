package jose

import "slices"

// ListsSignatureAlg reports whether list, an advertised list of JWS
// algorithms (OpenID4VP client metadata's, an issuer's
// proof_signing_alg_values_supported), lists alg: by name, or, for
// Ed25519, under either of its identifiers, EdDSA (RFC 8037) and the
// fully specified Ed25519 (RFC 9864), which name one algorithm. EdDSA
// in this implementation uses Ed25519 exclusively.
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

// AlgAsHeaderSpells is alg, the algorithm a trusted key is vetted for,
// spelled as header's own alg spells it when both name Ed25519, and
// alg itself otherwise. Verify checks the header's alg exactly, so a
// caller verifying under a key it has already trusted (a
// certificate's, a cnf claim's, a resolver's) picks the identifier
// this way: the key, or its resolver, decides the algorithm, and the
// header only which of Ed25519's two names it goes by. A header naming
// any other algorithm changes nothing, and Verify then refuses it.
func AlgAsHeaderSpells(alg Alg, header map[string]any) Alg {
	headerAlg, _ := header["alg"].(string)
	switch {
	case alg == EdDSA && headerAlg == string(Ed25519):
		return Ed25519
	case alg == Ed25519 && headerAlg == string(EdDSA):
		return EdDSA
	default:
		return alg
	}
}
