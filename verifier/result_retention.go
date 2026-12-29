package verifier

import (
	"maps"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
)

// typeAndIssuerClaims are the SD-JWT VC claims a minimized result keeps
// whether the query asks for them or not: the credential's types, which
// say what its other claims are and are what the query's vct_values
// matched, and its issuer.
var typeAndIssuerClaims = []string{"vct", "aka_vcts", "iss"}

// forRetention is r, an answer to query, or under minimize a copy with
// only what VerifyResponseRequest.MinimizeResult keeps. A policy hook can
// retain its own result without the subsequent minimization mutating it.
// Minimizing a minimized result again changes nothing.
func (r VerifyResponseResult) forRetention(minimize bool, query dcql.Query) VerifyResponseResult {
	if !minimize {
		return r
	}
	r.Credentials = slices.Clone(r.Credentials)
	for i := range r.Credentials {
		vc := &r.Credentials[i]
		vc.MdocStatus = nil
		vc.ValidFrom, vc.ValidUntil = time.Time{}, time.Time{}
		if vc.Format == sdjwtvc.CredentialFormat {
			var cq dcql.CredentialQuery
			if at := slices.IndexFunc(query.Credentials, func(c dcql.CredentialQuery) bool { return c.ID == vc.CredentialQueryID }); at >= 0 {
				cq = query.Credentials[at]
			}
			vc.Claims = requestedClaims(cq, vc.Claims)
		}
	}
	return r
}

// requestedClaims is a copy of an SD-JWT VC's claims with those cq asks
// for and typeAndIssuerClaims, without the status reference and holder
// key, which identify the credential, even when cq names them.
func requestedClaims(cq dcql.CredentialQuery, claims map[string]any) map[string]any {
	paths, err := cq.SatisfiedSDJWTVCPresentationPaths(claims)
	if err != nil {
		// The claims satisfied cq when they were verified. They no
		// longer do once minimized, if cq asks for status or cnf: go by
		// every path it names, so the rest stays.
		paths = nil
		for _, claim := range cq.Claims {
			paths = append(paths, claim.Path)
		}
	}
	kept := map[string]any{}
	if part, _ := selectedPart(claims, paths); part != nil {
		maps.Copy(kept, part.(map[string]any))
	}
	delete(kept, "status")
	delete(kept, "cnf")
	for _, name := range typeAndIssuerClaims {
		if value, ok := claims[name]; ok {
			kept[name] = value
		}
	}
	return kept
}

// selectedPart is the part of node that paths, relative to it, select,
// and whether they select any. It copies the objects and arrays it
// takes a part of. An index selects every element, since a presentation
// can't say where in the holder's credential an element sat
// (dcql.CredentialQuery.SatisfiedBySDJWTVCPresentation).
func selectedPart(node any, paths []dcql.Path) (any, bool) {
	if slices.ContainsFunc(paths, func(p dcql.Path) bool { return len(p) == 0 }) {
		return node, true
	}
	switch node := node.(type) {
	case map[string]any:
		kept := map[string]any{}
		for name, member := range node {
			if part, ok := selectedPart(member, pathsBelow(paths, func(e dcql.PathElement) bool { return e.IsKey() && e.Key() == name })); ok {
				kept[name] = part
			}
		}
		return kept, len(kept) > 0
	case []any:
		var kept []any
		below := pathsBelow(paths, func(e dcql.PathElement) bool { return !e.IsKey() })
		for _, element := range node {
			if part, ok := selectedPart(element, below); ok {
				kept = append(kept, part)
			}
		}
		return kept, len(kept) > 0
	}
	return nil, false
}

// pathsBelow is the rest of each of paths, none of them empty, whose
// first component matches.
func pathsBelow(paths []dcql.Path, matches func(dcql.PathElement) bool) []dcql.Path {
	var below []dcql.Path
	for _, p := range paths {
		if matches(p[0]) {
			below = append(below, p[1:])
		}
	}
	return below
}
