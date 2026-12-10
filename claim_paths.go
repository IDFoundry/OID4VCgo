package oid4vci

import (
	"fmt"
	"math"
)

// Validate checks the wire components of a claims description (Appendix C).
func (c ClaimsDescription) Validate() error {
	if len(c.Path) == 0 {
		return fmt.Errorf("path must be non-empty")
	}
	for i, component := range c.Path {
		switch v := component.(type) {
		case string, nil:
		case int:
			if v < 0 && (i < 2 || !hasMdocPrefix(c.Path)) {
				return fmt.Errorf("path[%d]: a negative key requires an mdoc namespace and data element", i)
			}
		case float64:
			if v != math.Trunc(v) || math.Abs(v) > 1<<53 || (v < 0 && (i < 2 || !hasMdocPrefix(c.Path))) {
				return fmt.Errorf("path[%d]: invalid integer selector %v", i, v)
			}
		default:
			return fmt.Errorf("path[%d]: unsupported selector %T", i, component)
		}
	}
	return nil
}

func hasMdocPrefix(path []any) bool {
	if len(path) < 2 {
		return false
	}
	_, namespace := path[0].(string)
	_, element := path[1].(string)
	return namespace && element
}

type claimPathNode struct {
	children  map[any]*claimPathNode
	selectors uint8
	described bool
}

const (
	memberSelector uint8 = 1 << iota
	indexSelector
	wildcardSelector
)

// ValidateClaimPaths checks a set of claim descriptions for repeated or
// contradictory paths (Appendix B.3). An empty or unrecognized format applies
// only checks common to all formats. CBOR maps may have integer and text keys.
func ValidateClaimPaths(claims []ClaimsDescription, format string) error {
	var root claimPathNode
	jsonPaths := format == "dc+sd-jwt" || format == "jwt_vc_json" || format == "jwt_vc_json-ld" || format == "ldp_vc"
	for i, claim := range claims {
		if err := claim.Validate(); err != nil {
			return fmt.Errorf("claims[%d]: %w", i, err)
		}
		if format == "mso_mdoc" && !hasMdocPrefix(claim.Path) {
			return fmt.Errorf("claims[%d]: an mdoc path must begin with a namespace and data element", i)
		}
		if err := root.insert(claim.Path, jsonPaths); err != nil {
			return fmt.Errorf("claims[%d]: %w", i, err)
		}
	}
	return nil
}

func (n *claimPathNode) insert(path []any, jsonPaths bool) error {
	for i, component := range path {
		key, kind := component, memberSelector
		switch v := component.(type) {
		case nil:
			kind = wildcardSelector
		case int:
			key = int64(v)
		case float64:
			key = int64(v)
		}
		if number, ok := key.(int64); ok {
			if number >= 0 {
				kind = indexSelector
			} else if jsonPaths {
				return fmt.Errorf("path[%d]: negative array index", i)
			}
		}
		selectors := n.selectors | kind
		if (selectors&wildcardSelector != 0 && selectors != wildcardSelector) ||
			(jsonPaths && selectors == memberSelector|indexSelector) {
			return fmt.Errorf("path[%d]: contradictory selectors under the same prefix", i)
		}
		n.selectors = selectors
		if n.children == nil {
			n.children = make(map[any]*claimPathNode)
		}
		if n.children[key] == nil {
			n.children[key] = new(claimPathNode)
		}
		n = n.children[key]
	}
	if n.described {
		return fmt.Errorf("path %v is described twice (Appendix B.3)", path)
	}
	n.described = true
	return nil
}
