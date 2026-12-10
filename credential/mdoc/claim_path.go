package mdoc

import "math"

// HasClaimPath reports whether path selects at least one claim in the
// issuer's data elements under OpenID4VCI 1.0 Appendix C.2. Each data
// element is signed and selectively disclosed as a whole.
func (c Claims) HasClaimPath(path []any) bool {
	if len(path) < 2 {
		return false
	}
	ns, okNS := path[0].(string)
	id, okID := path[1].(string)
	value, found := c.NameSpaces[ns][id]
	if !okNS || !okID || !found {
		return false
	}
	if len(path) == 2 {
		return true
	}

	// Walk the CBOR representation that Issue signs, including struct
	// fields with CBOR tags, integer map keys, and byte strings as scalars.
	wire, err := encMode.Marshal(value)
	if err != nil {
		return false
	}
	var root any
	if err := decMode.Unmarshal(wire, &root); err != nil {
		return false
	}
	selected := []any{root}
	for _, selector := range path[2:] {
		selected = selectMdocChildren(selected, selector)
		if len(selected) == 0 {
			return false
		}
	}
	return true
}

func selectMdocChildren(values []any, selector any) []any {
	// C.2.1 requires the whole selection to consist of arrays or the
	// whole selection to consist of maps before applying a component.
	switch values[0].(type) {
	case []any:
		index, integer := mdocPathInteger(selector)
		if selector != nil && (!integer || index < 0) {
			return nil
		}
		var next []any
		for _, value := range values {
			array, ok := value.([]any)
			if !ok {
				return nil
			}
			if selector == nil {
				next = append(next, array...)
			} else if index < int64(len(array)) {
				next = append(next, array[index])
			}
		}
		return next
	case map[any]any:
		var key any
		if s, ok := selector.(string); ok {
			key = s
		} else if i, ok := mdocPathInteger(selector); ok {
			if i < 0 {
				key = i
			} else {
				key = uint64(i)
			}
		} else {
			return nil
		}
		var next []any
		for _, value := range values {
			m, ok := value.(map[any]any)
			if !ok {
				return nil
			}
			if child, found := m[key]; found {
				next = append(next, child)
			}
		}
		return next
	default:
		return nil
	}
}

func mdocPathInteger(value any) (int64, bool) {
	switch v := value.(type) {
	case int:
		return int64(v), true
	case float64:
		if v == math.Trunc(v) && math.Abs(v) <= 1<<53 {
			return int64(v), true
		}
	}
	return 0, false
}
