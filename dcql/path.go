package dcql

import (
	"encoding/json"
	"fmt"
	"slices"
)

// pathElementKind is PathElement's own closed set of forms (§7): a
// string object-member selector, a wildcard array selector (wire form
// JSON null), or a non-negative integer array-index selector.
type pathElementKind int

const (
	pathKey pathElementKind = iota
	pathWildcard
	pathIndex
)

// PathElement is one component of a Claims Path Pointer (§7) — exactly
// one of a string (select an object member), a wildcard (select every
// element of an array), or a non-negative integer (select one array
// index) is ever set. Build one with PathKey, PathIndex, or the
// package-level Wildcard value.
type PathElement struct {
	kind  pathElementKind
	key   string
	index int
}

// Wildcard selects every element of an array — the wire form's JSON
// null (§7.1).
var Wildcard = PathElement{kind: pathWildcard}

// PathKey builds a PathElement selecting object member key.
func PathKey(key string) PathElement { return PathElement{kind: pathKey, key: key} }

// PathIndex builds a PathElement selecting array index i — i must be
// non-negative (§7.1).
func PathIndex(i int) PathElement { return PathElement{kind: pathIndex, index: i} }

// IsKey reports whether p selects an object member — Key returns which
// one.
func (p PathElement) IsKey() bool { return p.kind == pathKey }

// IsWildcard reports whether p selects every element of an array.
func (p PathElement) IsWildcard() bool { return p.kind == pathWildcard }

// IsIndex reports whether p selects one array index — Index returns
// which one.
func (p PathElement) IsIndex() bool { return p.kind == pathIndex }

// Key is p's own object-member name. Only meaningful when IsKey.
func (p PathElement) Key() string { return p.key }

// Index is p's own array index. Only meaningful when IsIndex.
func (p PathElement) Index() int { return p.index }

// MarshalJSON encodes p as §7's own wire form: a JSON string, null, or
// non-negative integer.
func (p PathElement) MarshalJSON() ([]byte, error) {
	switch p.kind {
	case pathKey:
		return json.Marshal(p.key)
	case pathWildcard:
		return []byte("null"), nil
	case pathIndex:
		return json.Marshal(p.index)
	default:
		return nil, fmt.Errorf("dcql: path element: invalid kind %d", p.kind)
	}
}

// UnmarshalJSON decodes §7's own wire form: a JSON string, null, or
// non-negative integer.
func (p *PathElement) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*p = Wildcard
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*p = PathKey(s)
		return nil
	}
	var i int
	if err := json.Unmarshal(data, &i); err == nil {
		if i < 0 {
			return fmt.Errorf("dcql: path element: index must be non-negative, got %d", i)
		}
		*p = PathIndex(i)
		return nil
	}
	return fmt.Errorf("dcql: path element: must be a string, non-negative integer, or null")
}

// Path is a Claims Path Pointer (§7): a non-empty sequence of
// PathElement addressing a specific claim within a Credential. Select
// implements §7.1's own JSON-based evaluation semantics — the one
// shared low-level primitive both verifier (checking a returned
// Presentation actually carries what a Claims Query asked for, §8.6
// point 3) and the future wallet-presentation role (deciding which
// held credential satisfies a whole Query) need identically. The
// higher-level decision each of those makes with Select's own result —
// picking among several held credentials, or accepting/rejecting an
// entire multi-Credential response — stays role-specific, the same
// "shared primitive, role-specific workflow" split this package's own
// doc comment draws for the wire types. mdoc's §7.2 form has no
// equivalent Select here: MdocNamespaceAndElement already reports its
// only two possible components, and looking those up is a plain map
// access once a caller has decoded the mdoc's own namespace structure
// — nothing this package's own JSON-walking Select adds value to.
type Path []PathElement

// Validate checks p's own structural MUST: non-empty (§6.3's own
// "REQUIRED" on the parent Claims Query's "path").
func (p Path) Validate() error {
	if len(p) == 0 {
		return fmt.Errorf("dcql: path must be non-empty")
	}
	return nil
}

// Select evaluates p against root — the top-level JSON object of a
// JSON-based Credential (a "dc+sd-jwt"'s own resolved claims, e.g.
// credential/sdjwtvc.Verify's own return value) — per §7.1.1's exact
// processing rules: a key component selects that member of every
// currently-selected object, silently dropping an element where the
// key is absent; a Wildcard selects every element of every
// currently-selected array; an index component selects that index of
// every currently-selected array, silently dropping an array lacking
// it. Selecting a key/index/Wildcard against an element that isn't an
// object/array/array (respectively) is a hard processing error, not a
// silent drop — as is the selection becoming empty after any step.
func (p Path) Select(root any) ([]any, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	selection := []any{root}
	for _, elem := range p {
		next, err := elem.selectFrom(selection)
		if err != nil {
			return nil, err
		}
		if len(next) == 0 {
			return nil, fmt.Errorf("dcql: path: selection is empty")
		}
		selection = next
	}
	return selection, nil
}

// visitValues evaluates a holder's path and supplies the concrete array
// indices for each selected value. The callback may retain a copy of path.
func (p Path) visitValues(root any, visit func(Path, any)) error {
	if err := p.Validate(); err != nil {
		return err
	}
	found := false
	err := p.walkValues(root, 0, slices.Clone(p), func(path Path, value any) {
		found = true
		visit(path, value)
	})
	if err == nil && !found {
		return fmt.Errorf("dcql: path: selection is empty")
	}
	return err
}

func (p Path) walkValues(node any, at int, concrete Path, visit func(Path, any)) error {
	for ; at < len(p); at++ {
		elem := p[at]
		if elem.IsWildcard() {
			array, ok := node.([]any)
			if !ok {
				return fmt.Errorf("dcql: path: select wildcard: not an array")
			}
			for index, child := range array {
				concrete[at] = PathIndex(index)
				if err := p.walkValues(child, at+1, concrete, visit); err != nil {
					return err
				}
			}
			return nil
		}
		next, err := elem.selectFrom([]any{node})
		if err != nil || len(next) == 0 {
			return err
		}
		node = next[0]
	}
	visit(concrete, node)
	return nil
}

// selectFrom applies elem to every element of selection per §7.1.1,
// returning the union of matches. A key or index absent from a given
// element is silently dropped from the result (not an error); an
// element with the wrong shape for elem (not an object for a key, not
// an array for a Wildcard/index) is a hard processing error.
func (elem PathElement) selectFrom(selection []any) ([]any, error) {
	switch {
	case elem.IsKey():
		return selectKey(elem.Key(), selection)
	case elem.IsWildcard():
		return selectWildcard(selection)
	default:
		return selectIndex(elem.Index(), selection)
	}
}

func selectKey(key string, selection []any) ([]any, error) {
	var next []any
	for _, v := range selection {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("dcql: path: select %q: not an object", key)
		}
		if child, present := obj[key]; present {
			next = append(next, child)
		}
	}
	return next, nil
}

func selectWildcard(selection []any) ([]any, error) {
	var next []any
	for _, v := range selection {
		arr, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("dcql: path: select wildcard: not an array")
		}
		next = append(next, arr...)
	}
	return next, nil
}

// selectPresented is Select for a presentation, which holds only the
// array elements it discloses and can't say where in the Holder's
// credential they sat (SatisfiedBySDJWTVCPresentation): each index
// component selects every element, as a Wildcard does. The index
// named one element of the credential's array, which the Wallet
// walked, so an element the next component can't walk — a string
// where it names a member, say — is dropped from the selection rather
// than ending the evaluation with §7.1.1's error, which would refuse
// what the Wallet rightly presented. A Wildcard in p itself still
// meets that error, as in Select.
func (p Path) selectPresented(root any) ([]any, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	selection := []any{root}
	for i, elem := range p {
		var next []any
		var err error
		if elem.IsIndex() {
			next, err = selectWildcard(selection)
			if err == nil && i+1 < len(p) {
				next = walkableBy(p[i+1], next)
			}
		} else {
			next, err = elem.selectFrom(selection)
		}
		if err != nil {
			return nil, err
		}
		if len(next) == 0 {
			return nil, fmt.Errorf("dcql: path: selection is empty")
		}
		selection = next
	}
	return selection, nil
}

// walkableBy is the elements of selection elem can walk: the objects,
// for a key, and the arrays, for an index or a Wildcard.
func walkableBy(elem PathElement, selection []any) []any {
	var out []any
	for _, v := range selection {
		var ok bool
		if elem.IsKey() {
			_, ok = v.(map[string]any)
		} else {
			_, ok = v.([]any)
		}
		if ok {
			out = append(out, v)
		}
	}
	return out
}

func selectIndex(index int, selection []any) ([]any, error) {
	var next []any
	for _, v := range selection {
		arr, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("dcql: path: select index %d: not an array", index)
		}
		if index < len(arr) {
			next = append(next, arr[index])
		}
	}
	return next, nil
}

// Covers reports whether p selects everything q does, in any credential
// (§7.1.1): p is no longer than q, and each of p's components selects
// what q's does — the same member, the same index, or, a Wildcard,
// any index or every one. Selecting a value selects everything within
// it, so ["address"] covers ["address", "street_address"], and
// ["degrees", null] covers ["degrees", 1, "type"]; the reverse doesn't
// hold.
func (p Path) Covers(q Path) bool {
	if len(p) == 0 || len(p) > len(q) {
		return false
	}
	for i, a := range p {
		b := q[i]
		switch {
		case a.IsWildcard() && (b.IsWildcard() || b.IsIndex()):
		case a.IsKey() && b.IsKey() && a.Key() == b.Key():
		case a.IsIndex() && b.IsIndex() && a.Index() == b.Index():
		default:
			return false
		}
	}
	return true
}

// MdocNamespaceAndElement reports p's own two mdoc-specific
// components — the ISO 18013-5 namespace and data element identifier —
// when p is a valid mdoc-format Claims Path Pointer (§7.2: exactly two
// string components; mdoc has no wildcard/integer/nested-object
// addressing). ok is false otherwise.
func (p Path) MdocNamespaceAndElement() (namespace, element string, ok bool) {
	if len(p) != 2 || !p[0].IsKey() || !p[1].IsKey() {
		return "", "", false
	}
	return p[0].Key(), p[1].Key(), true
}
