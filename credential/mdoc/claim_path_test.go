package mdoc

import "testing"

func TestHasClaimPath(t *testing.T) {
	type entry struct {
		Name string `cbor:"name"`
	}
	c := Claims{NameSpaces: map[string]map[string]any{"ns": {
		"keys":   map[any]any{0: "zero", -1: []entry{{"one"}}, "0": nil},
		"arrays": [][]string{{}, {"A"}},
		"mixed":  []any{[]any{"a"}, map[int]any{0: "b"}},
		"bytes":  []byte{1, 2}, "scalar": true,
	}}}
	for _, tc := range []struct {
		path []any
		want bool
	}{
		{[]any{"ns", "keys", -1, float64(0), "name"}, true}, {[]any{"ns", "keys", 0}, true}, {[]any{"ns", "keys", "0"}, true},
		{[]any{"ns", "keys", nil}, false}, {[]any{"ns", "keys", 1}, false}, {[]any{"ns", "arrays", nil, 0}, true},
		{[]any{"ns", "arrays", nil, 2}, false}, {[]any{"ns", "arrays", -1}, false}, {[]any{"ns", "mixed", nil, 0}, false},
		{[]any{"ns", "bytes", 0}, false}, {[]any{"ns", "scalar", "x"}, false}, {[]any{"ns", nil}, false},
	} {
		if got := c.HasClaimPath(tc.path); got != tc.want {
			t.Errorf("HasClaimPath(%v) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
