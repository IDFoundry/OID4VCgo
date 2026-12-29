package dcql

import (
	"encoding/json"
	"fmt"
	"slices"

	"go.idfoundry.dev/oid4vcgo/internal/mdocage"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// The Credential Format Identifiers whose meta this package knows.
const (
	formatSDJWTVC = "dc+sd-jwt"
	formatMdoc    = "mso_mdoc"
)

// SDJWTVCMeta is the "dc+sd-jwt" Credential Format's own
// format-specific parameter inside a Credential Query's "meta"
// (Appendix B.3.5) — the format this repo's credential/sdjwtvc
// package issues.
type SDJWTVCMeta struct {
	// VCTValues is REQUIRED: a non-empty array of allowed "vct"
	// values for the requested Credential.
	VCTValues []string `json:"vct_values"`
}

// MdocMeta is the "mso_mdoc" Credential Format's own format-specific
// parameter inside a Credential Query's "meta" (Appendix B.2.3) — the
// format this repo's credential/mdoc package issues.
type MdocMeta struct {
	// DoctypeValue is REQUIRED: the allowed ISO/IEC 18013-5 doctype.
	DoctypeValue string `json:"doctype_value"`
}

// NewSDJWTVCMeta marshals meta for use as a CredentialQuery's own
// Meta field, at most MaxMetaBytes long.
func NewSDJWTVCMeta(meta SDJWTVCMeta) (json.RawMessage, error) {
	if err := meta.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("dcql: marshal sd-jwt vc meta: %w", err)
	}
	return checkMetaSize("sd-jwt vc", raw)
}

// NewMdocMeta marshals meta for use as a CredentialQuery's own Meta
// field, at most MaxMetaBytes long.
func NewMdocMeta(meta MdocMeta) (json.RawMessage, error) {
	if meta.DoctypeValue == "" {
		return nil, fmt.Errorf("dcql: mdoc meta: doctype_value is required")
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("dcql: marshal mdoc meta: %w", err)
	}
	return checkMetaSize("mdoc", raw)
}

// checkMetaSize refuses a meta Query.Validate would.
func checkMetaSize(format string, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) > MaxMetaBytes {
		return nil, fmt.Errorf("dcql: %s meta: %d bytes, more than %d", format, len(raw), MaxMetaBytes)
	}
	return raw, nil
}

// validate checks m names at least one vct, none of them empty: without
// one, the query would accept a Credential of any type. It names at most
// MaxVCTValues, a bound on a query's size like those Query.Validate
// enforces.
func (m SDJWTVCMeta) validate() error {
	switch {
	case len(m.VCTValues) == 0:
		return fmt.Errorf("dcql: sd-jwt vc meta: vct_values must be a non-empty array")
	case len(m.VCTValues) > MaxVCTValues:
		return fmt.Errorf("dcql: sd-jwt vc meta: %d vct_values, more than %d", len(m.VCTValues), MaxVCTValues)
	}
	for _, v := range m.VCTValues {
		if v == "" {
			return fmt.Errorf("dcql: sd-jwt vc meta: vct_values must not contain an empty string")
		}
	}
	return nil
}

// SDJWTVCMeta decodes c's own Meta as the "dc+sd-jwt" format's
// meta shape (Appendix B.3.5).
func (c CredentialQuery) SDJWTVCMeta() (SDJWTVCMeta, error) {
	var m SDJWTVCMeta
	if err := strictjson.Unmarshal(c.Meta, &m); err != nil {
		return SDJWTVCMeta{}, fmt.Errorf("dcql: credential query %q: sd-jwt vc meta: %w", c.ID, err)
	}
	return m, nil
}

// MdocMeta decodes c's own Meta as the "mso_mdoc" format's meta shape
// (Appendix B.2.3).
func (c CredentialQuery) MdocMeta() (MdocMeta, error) {
	var m MdocMeta
	if err := strictjson.Unmarshal(c.Meta, &m); err != nil {
		return MdocMeta{}, fmt.Errorf("dcql: credential query %q: mdoc meta: %w", c.ID, err)
	}
	return m, nil
}

// SatisfiedBySDJWTVCClaims reports whether claims — a "dc+sd-jwt"
// credential's own already-resolved claims (RFC 9901's "Processed
// SD-JWT Payload") — satisfies c's own "dc+sd-jwt"-specific
// constraints (§8.6 point 3): the credential's own "vct" must be
// among SDJWTVCMeta's own VCTValues, when declared, and c's own
// Claims/ClaimSets must be satisfied per §6.4.1. It returns an error
// naming the first unmet constraint.
//
// This is the Wallet's check, on a credential it holds whole: whether
// it can satisfy a Credential Query at all. A Verifier checking what a
// presentation discloses uses SatisfiedBySDJWTVCPresentation, which
// differs only in array indices.
func (c CredentialQuery) SatisfiedBySDJWTVCClaims(claims map[string]any) error {
	if err := c.checkVCT(claims); err != nil {
		return err
	}
	_, err := c.selectedClaimPaths(presentPaths(func(p Path) ([]any, error) { return p.Select(claims) }))
	return err
}

// SelectedSDJWTVCClaimPaths returns the paths selected from the holder's
// credential by the first satisfiable claims option (OpenID4VP §6.4.1).
// A wildcard with values returns the concrete indices whose values match.
// Other paths retain their requested form.
func (c CredentialQuery) SelectedSDJWTVCClaimPaths(claims map[string]any) ([]Path, error) {
	if err := c.checkVCT(claims); err != nil {
		return nil, err
	}
	selectPath := presentPaths(func(p Path) ([]any, error) { return p.Select(claims) })
	return c.selectedClaimPaths(func(cl ClaimsQuery) ([]Path, error) {
		if len(cl.Values) == 0 || !slices.Contains(cl.Path, Wildcard) {
			return selectPath(cl)
		}
		var paths []Path
		err := cl.Path.visitValues(claims, func(path Path, value any) {
			if anyValueMatches([]any{value}, cl.Values) {
				paths = append(paths, slices.Clone(path))
			}
		})
		if err != nil {
			return nil, fmt.Errorf("claim at path %v is not present: %w", cl.Path, err)
		}
		if len(paths) == 0 {
			return nil, fmt.Errorf("claim at path %v has none of the requested values", cl.Path)
		}
		return paths, nil
	})
}

// checkVCT checks claims, an SD-JWT VC's, are of one of the types c's
// meta asks for, when it asks for any.
func (c CredentialQuery) checkVCT(claims map[string]any) error {
	meta, err := c.SDJWTVCMeta()
	if err != nil {
		return fmt.Errorf("meta: %w", err)
	}
	if len(meta.VCTValues) > 0 && !slices.ContainsFunc(credentialTypes(claims), func(t string) bool { return slices.Contains(meta.VCTValues, t) }) {
		vct, _ := claims["vct"].(string)
		return fmt.Errorf("credential's own vct %q, and its aka_vcts, are not among the requested vct_values %v", vct, meta.VCTValues)
	}
	return nil
}

// SatisfiedBySDJWTVCPresentation is SatisfiedBySDJWTVCClaims for what a
// Verifier receives: claims is a presented SD-JWT VC's Processed SD-JWT
// Payload, holding only the disclosures the Wallet sent. An array index
// in a claims path counts the elements of the Holder's credential
// (§7.1), but a presentation drops the array elements it doesn't
// disclose (RFC 9901 §7.1) and can't say where the ones it does sat.
// So each index component is evaluated here as a Wildcard: the claim
// is present when any disclosed element is, and its Values match when
// any disclosed element's value does. An element the rest of the path
// can't walk, such as a string beside the object the index named, is
// skipped rather than refusing the path as §7.1.1 does under a
// Wildcard: the Wallet's index may have pointed past it. A Verifier
// can't learn an element's position in the credential from a
// presentation, and must not rely on it.
func (c CredentialQuery) SatisfiedBySDJWTVCPresentation(claims map[string]any) error {
	_, err := c.SatisfiedSDJWTVCPresentationPaths(claims)
	return err
}

// SatisfiedSDJWTVCPresentationPaths is SatisfiedBySDJWTVCPresentation
// returning, on success, the claims paths the presentation may
// disclose: every one of c.Claims without claim_sets, and with them,
// those of each option the presentation satisfies, values filters
// included (satisfiedClaimPaths). §6.4.1 has the Wallet send no
// selectively disclosable claim outside the option it chose, so one
// outside every option the presentation satisfies, which may fail its
// own values filter, isn't one the query asked for.
func (c CredentialQuery) SatisfiedSDJWTVCPresentationPaths(claims map[string]any) ([]Path, error) {
	if err := c.checkVCT(claims); err != nil {
		return nil, err
	}
	return c.satisfiedClaimPaths(presentPaths(func(p Path) ([]any, error) {
		return p.selectPresented(claims)
	}))
}

// SatisfiedByMdocClaims reports whether docType/nameSpaces — an
// "mso_mdoc" credential's own document type and disclosed IssuerSigned
// namespaces (e.g. credential/mdoc.VerifiedMSO's own DocType/
// NameSpaces, from a prior credential/mdoc.Verify, or the equivalent
// derived from an unverified IssuerSigned a Wallet already holds)
// — satisfies c's own "mso_mdoc"-specific constraints (§8.6 point 3):
// docType must equal MdocMeta's own DoctypeValue, when declared, and
// c's Claims/ClaimSets must be satisfied per §6.4.1. Each claim has a
// two-component mdoc path (§7.2, see Path.MdocNamespaceAndElement). The same
// shared-check rationale as SatisfiedBySDJWTVCClaims applies.
//
// A claim the credential lacks can be answered by another element
// where its document type says so (OpenID4VP 1.0 Appendix B.2, "Data
// Element Selection Rules"): an mDL, or a Photo ID
// (org.iso.23220.photoid.1), without the age_over_NN asked for answers
// with the age_over_NN that settles the question, when it has one
// (ISO/IEC 18013-5:2021 §7.2.5, ISO/IEC TS 23220-2:2024 §6.3.2.2). Values are then matched against
// that element's value.
func (c CredentialQuery) SatisfiedByMdocClaims(docType string, nameSpaces map[string]map[string]any) error {
	_, err := c.SelectedMdocClaimPaths(docType, nameSpaces)
	return err
}

// SelectedMdocClaimPaths is SatisfiedByMdocClaims's own richer twin —
// see SelectedSDJWTVCClaimPaths's own doc comment for exactly what it
// returns and why. A claim another element answers is returned as that
// element's path, the one to disclose.
func (c CredentialQuery) SelectedMdocClaimPaths(docType string, nameSpaces map[string]map[string]any) ([]Path, error) {
	if err := c.checkDocType(docType); err != nil {
		return nil, err
	}
	return c.selectedClaimPaths(mdocElement(docType, nameSpaces))
}

// SatisfiedMdocClaimPaths is SatisfiedByMdocClaims for what a Verifier
// receives, returning on success the claims paths the presentation may
// disclose, as SatisfiedSDJWTVCPresentationPaths does: with
// claim_sets, those of each option the presentation satisfies. A claim
// another element answers (SatisfiedByMdocClaims) is returned as that
// element's path, the one disclosed.
func (c CredentialQuery) SatisfiedMdocClaimPaths(docType string, nameSpaces map[string]map[string]any) ([]Path, error) {
	if err := c.checkDocType(docType); err != nil {
		return nil, err
	}
	return c.satisfiedClaimPaths(mdocElement(docType, nameSpaces))
}

// checkDocType checks docType is the one c's meta asks for, when it
// asks for one.
func (c CredentialQuery) checkDocType(docType string) error {
	meta, err := c.MdocMeta()
	if err != nil {
		return fmt.Errorf("meta: %w", err)
	}
	if meta.DoctypeValue != "" && docType != meta.DoctypeValue {
		return fmt.Errorf("credential's own docType %q does not match the requested doctype_value %q", docType, meta.DoctypeValue)
	}
	return nil
}

// mdocElement selects a claim among nameSpaces, the data elements of an
// mdoc of type docType, by the path of the element that answers it.
func mdocElement(docType string, nameSpaces map[string]map[string]any) claimSelector {
	return func(cl ClaimsQuery) ([]Path, error) {
		namespace, element, ok := cl.Path.MdocNamespaceAndElement()
		if !ok {
			return nil, fmt.Errorf("claims path %v is not a valid mdoc-format path (exactly two string components)", cl.Path)
		}
		elements, ok := nameSpaces[namespace]
		if !ok {
			return nil, fmt.Errorf("claim at path %v is not present: namespace %q is not present", cl.Path, namespace)
		}
		answer := mdocage.Element(docType, namespace, element, elements)
		if answer == "" {
			return nil, fmt.Errorf("claim at path %v is not present: namespace %q element %q is not present", cl.Path, namespace, element)
		}
		if len(cl.Values) > 0 && !anyValueMatches([]any{elements[answer]}, cl.Values) {
			return nil, fmt.Errorf("claim at path %v has none of the requested values", cl.Path)
		}
		return []Path{{PathKey(namespace), PathKey(answer)}}, nil
	}
}

// selectedClaimPaths returns all selected paths without claim_sets, or the
// first fully satisfiable option's paths when there are alternatives
// (OpenID4VP §6.4.1), each path once: several claims can select one.
// selectClaim resolves each claim for this role.
func (c CredentialQuery) selectedClaimPaths(selectClaim claimSelector) ([]Path, error) {
	if len(c.ClaimSets) == 0 {
		paths := make([]Path, 0, len(c.Claims))
		for _, cl := range c.Claims {
			selected, err := selectClaim(cl)
			if err != nil {
				return nil, err
			}
			paths = append(paths, selected...)
		}
		return uniquePaths(paths), nil
	}

	byID, presentOnce := c.claimLookup(selectClaim)
	var lastErr error
	for _, option := range c.ClaimSets {
		paths, err := claimSetOptionPaths(option, byID, presentOnce)
		if err != nil {
			lastErr = err
			continue
		}
		return uniquePaths(paths), nil
	}
	return nil, fmt.Errorf("no claim_sets option is satisfied: %w", lastErr)
}

// satisfiedClaimPaths is selectedClaimPaths for what a Verifier
// receives: with claim_sets, it returns the paths of every option the
// presentation satisfies, each once, rather than the first option's
// alone. A Wallet sends one option's claims, the first it can satisfy;
// a presentation that satisfies several may carry any of them, and
// every claim of a satisfied option has passed its values filter.
func (c CredentialQuery) satisfiedClaimPaths(selectClaim claimSelector) ([]Path, error) {
	if len(c.ClaimSets) == 0 {
		return c.selectedClaimPaths(selectClaim)
	}
	byID, presentOnce := c.claimLookup(selectClaim)
	paths := []Path{}
	satisfied := false
	var lastErr error
	for _, option := range c.ClaimSets {
		selected, err := claimSetOptionPaths(option, byID, presentOnce)
		if err != nil {
			lastErr = err
			continue
		}
		satisfied = true
		paths = append(paths, selected...)
	}
	if !satisfied {
		return nil, fmt.Errorf("no claim_sets option is satisfied: %w", lastErr)
	}
	return uniquePaths(paths), nil
}

// uniquePaths is paths without repeats, in the order they first appear.
func uniquePaths(paths []Path) []Path {
	seen := make(map[string]bool, len(paths))
	return slices.DeleteFunc(paths, func(p Path) bool {
		key, err := json.Marshal(p)
		if err != nil {
			return false
		}
		repeated := seen[string(key)]
		seen[string(key)] = true
		return repeated
	})
}

// claimSelector returns the paths disclosed for one claim in this credential.
type claimSelector func(ClaimsQuery) ([]Path, error)

// claimLookup checks each claim once even when several options name it.
func (c CredentialQuery) claimLookup(selectClaim claimSelector) (map[string]ClaimsQuery, claimSelector) {
	byID := make(map[string]ClaimsQuery, len(c.Claims))
	for _, cl := range c.Claims {
		byID[cl.ID] = cl
	}
	type result struct {
		paths []Path
		err   error
	}
	checked := make(map[string]result, len(c.Claims))
	return byID, func(cl ClaimsQuery) ([]Path, error) {
		r, ok := checked[cl.ID]
		if !ok {
			r.paths, r.err = selectClaim(cl)
			checked[cl.ID] = r
		}
		return r.paths, r.err
	}
}

// claimSetOptionPaths checks one claim_sets option (a list of
// claims[].id values) with selectClaim, using byID to resolve each id
// to its own Path, returning those Paths on success.
func claimSetOptionPaths(option []string, byID map[string]ClaimsQuery, selectClaim claimSelector) ([]Path, error) {
	paths := make([]Path, 0, len(option))
	for _, id := range option {
		cl, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("references unknown claim id %q", id)
		}
		selected, err := selectClaim(cl)
		if err != nil {
			return nil, fmt.Errorf("claim %q: %w", id, err)
		}
		paths = append(paths, selected...)
	}
	return paths, nil
}

// presentPaths retains the query path when its selected values satisfy §6.3.
// It is shared by the verifier and unfiltered wallet paths of an SD-JWT VC.
func presentPaths(present func(Path) ([]any, error)) claimSelector {
	return func(cl ClaimsQuery) ([]Path, error) {
		selected, err := present(cl.Path)
		if err != nil {
			return nil, fmt.Errorf("claim at path %v is not present: %w", cl.Path, err)
		}
		if len(cl.Values) > 0 && !anyValueMatches(selected, cl.Values) {
			return nil, fmt.Errorf("claim at path %v has none of the requested values", cl.Path)
		}
		return []Path{cl.Path}, nil
	}
}

// credentialTypes are the types an SD-JWT VC is of: its vct, and each of
// its aka_vcts (SD-JWT VC draft-19 §2.2.2.2: "Holders and Verifiers can
// treat the SD-JWT VC as a credential of any of these types"), which is
// how a credential of a derived type answers a request for the general
// type it lists (OpenID4VP 1.0 §B.3.5). Matching a type isn't trusting
// the issuer for it: an Issuer's aka_vcts is no evidence it's authorized
// to issue that type (draft-19 §7.7).
func credentialTypes(claims map[string]any) []string {
	var types []string
	if vct, ok := claims["vct"].(string); ok && vct != "" {
		types = append(types, vct)
	}
	if aka, ok := claims["aka_vcts"].([]any); ok {
		for _, t := range aka {
			if s, ok := t.(string); ok && s != "" {
				types = append(types, s)
			}
		}
	}
	return types
}
