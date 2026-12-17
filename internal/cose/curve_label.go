package cose

import (
	"fmt"
	"strconv"
)

// curveNames are the IANA COSE Elliptic Curves registry names used in mdoc
// diagnostics. Algorithm support is decided by the caller.
var curveNames = map[int64]string{
	1:   "P-256",
	2:   "P-384",
	3:   "P-521",
	4:   "X25519",
	5:   "X448",
	6:   "Ed25519",
	7:   "Ed448",
	8:   "secp256k1",
	256: "brainpoolP256r1",
	257: "brainpoolP320r1",
	258: "brainpoolP384r1",
	259: "brainpoolP512r1",
}

// CurveLabel formats a COSE crv identifier for an error. It includes the
// registered name when known and preserves the numeric value for every curve.
func CurveLabel(id int64) string {
	if name, ok := curveNames[id]; ok {
		return fmt.Sprintf("%d (%s)", id, name)
	}
	return strconv.FormatInt(id, 10)
}
