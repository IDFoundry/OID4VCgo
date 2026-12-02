package assurancecheck

import (
	"bytes"
	"errors"
	"fmt"
)

// RandomKey rejects keys with fewer than four distinct byte values or with
// a repeating pattern shorter than half the key. Callers enforce their
// minimum length separately.
//
// Neither test refuses a random key but with negligible probability,
// whether the key is raw random bytes, or hex or base64 text of random
// bytes taken as its bytes. In each form a byte is uniform over an
// alphabet of A values, independently of the others: 256 for raw
// bytes, 16 for hex, 64 for base64. For a key of n >= 32
// bytes:
//   - Fewer than 4 distinct values: every byte falls within some 3
//     values, with a probability of at most C(A,3)·(3/A)^n. At n = 32
//     that is 2^-68.1 for hex, 2^-125.9 for base64 and 2^-183.9 for raw
//     bytes, and it falls as n grows.
//   - A period p: each of the n-p bytes after the first p must equal
//     the byte p before it, with a probability of A^-(n-p). With
//     2p < n, n-p >= 17 for every n >= 32, so the sum over p is below
//     A^-17·A/(A-1): 2^-67.9 for hex, 2^-102.0 for base64 and 2^-136.0
//     for raw bytes, at any n.
//
// So a random key is refused with a probability below 2^-67 in each
// form, whatever its length. Base64's last character can take fewer
// values when the random bytes aren't a multiple of three; counting it
// as matching anything leaves both base64 rates below 2^-95. Padding
// lowers them: "=" is outside the alphabet, so a padded key repeats no
// pattern, and it adds a distinct value. A tighter test refuses random
// hex keys first: requiring 5 distinct values would refuse a
// 32-character one with a probability of 2^-53.2 (8 values, 2^-24.7),
// and a period of half the key alone, 2^-64.
func RandomKey(key []byte) error {
	if distinctBytes(key) < 4 {
		return errors.New("has fewer than 4 distinct byte values")
	}
	if p := repeatedPattern(key); p > 0 {
		return fmt.Errorf("repeats a pattern of %d bytes", p)
	}
	return nil
}

// distinctBytes is the number of distinct byte values in key.
func distinctBytes(key []byte) int {
	var seen [256]bool
	n := 0
	for _, b := range key {
		if !seen[b] {
			seen[b] = true
			n++
		}
	}
	return n
}

// repeatedPattern is the length of the shortest pattern shorter than
// half of key that key repeats (key[i] == key[i-p] for every i >= p),
// or 0 when it repeats none.
func repeatedPattern(key []byte) int {
	for p := 1; 2*p < len(key); p++ {
		if bytes.Equal(key[p:], key[:len(key)-p]) {
			return p
		}
	}
	return 0
}
