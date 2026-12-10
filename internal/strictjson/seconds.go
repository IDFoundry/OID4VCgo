package strictjson

import (
	"math"
	"strconv"
	"strings"
)

// SplitSeconds splits a nonnegative JSON number into whole seconds and
// whether a nonzero fraction remains. The whole part saturates at MaxInt64.
// The caller supplies a token whose JSON syntax has already been checked.
func SplitSeconds(raw []byte) (whole int64, fractional, ok bool) {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return 0, false, false
	}
	mantissa := string(raw)
	var exponent int64
	if i := strings.IndexAny(mantissa, "eE"); i >= 0 {
		// A saturated 32-bit exponent already moves the decimal point
		// farther than the size limit of either wire message.
		exponent, _ = strconv.ParseInt(mantissa[i+1:], 10, 32)
		mantissa = mantissa[:i]
	}
	integer, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(integer+fraction, "0")
	if digits == "" {
		return 0, false, true
	}
	width := int64(len(digits)-len(fraction)) + exponent
	if width <= 0 {
		return 0, true, true
	}
	if width < int64(len(digits)) {
		fractional = strings.Trim(digits[width:], "0") != ""
	}
	if width > 19 {
		return math.MaxInt64, fractional, true
	}
	prefix := digits[:min(len(digits), int(width))]
	prefix += strings.Repeat("0", int(width)-len(prefix))
	// ParseInt returns MaxInt64 for an overflowing 19-digit integer.
	whole, _ = strconv.ParseInt(prefix, 10, 64)
	return whole, fractional, true
}
