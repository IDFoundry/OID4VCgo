package verifier

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/dcql"
	"github.com/idfoundry/oid4vcgo/internal/certchain"
	"github.com/idfoundry/oid4vcgo/internal/jose"
)

// X5CIssuerKeyResolver implements SDJWTVCIssuerKeyResolver by
// validating a presented "dc+sd-jwt" credential's own "x5c" header
// (RFC 7515 §4.1.6) against Roots — HAIP 1.0 §5.3's own MUST for
// "dc+sd-jwt" issuer trust, which SDJWTVCIssuerKeyResolver's own doc
// comment names as a deployment policy decision but leaves
// unimplemented anywhere in this repo. Confirmed live against the
// OpenID Foundation conformance suite's own two checks on this exact
// requirement ("Credential MUST contain an x5c in the header", "Leaf
// certificate in x5c chain must not be self-signed" —
// cmd/conformance-wallet-vp's own README) — this resolver enforces
// both on the verifying side, not just the issuing side
// credential/sdjwtvc.IssueOptions.IssuerCertificate satisfies on the
// issuing side.
//
// SD-JWT VC has the x5c header's leaf certify the issuer's key; which
// issuer that is, the resolver can't tell from any name. An iss
// alongside x5c needn't correspond to a name in the leaf (SD-JWT VC
// §2.5, as the editors' copy now says outright), and issuers such as
// the EU reference PID issuer send a leaf with no subject alternative
// name at all, so by default iss is carried but not checked against
// it: a credential's iss is then only as trustworthy as every issuer
// under Roots. RequireIssuerName checks it, but a name in the leaf is
// only as trustworthy as every CA under Roots too: each can certify a
// leaf with any subject or subject alternative name that a name
// constraint of that name's own type doesn't exclude (a dNSName
// constraint doesn't confine a URI iss; see RequireIssuerName). Tell
// issuers apart by the trust anchor that verified their chain
// (VerifiedCredential.IssuerAnchor, IssuerAuthorization.IssuerAnchor),
// or by giving each type its own anchors (RootsByVCT).
//
// A self-signed leaf is always rejected, even if that exact
// certificate also happens to be present in Roots — see
// internal/certchain.VerifyLeaf's own doc comment for why.
//
// Revocation is checked on every verified path from the leaf to Roots
// that LeafPolicy approves: the credential is accepted only through a
// path on which no certificate is revoked, and that path is the issuer
// chain VerifyResponse reports.
type X5CIssuerKeyResolver struct {
	// Roots is the trust anchor set a presented x5c chain must
	// validate against, for a credential type RootsByVCT doesn't name.
	// Leave it nil, with RootsByVCT set, to accept only the types it
	// names. One of the two is REQUIRED.
	Roots *x509.CertPool

	// RootsByVCT, OPTIONAL, are the trust anchors for each credential
	// type, keyed on the vct in the Issuer-signed JWT: a credential of a
	// type it names must chain to that type's anchors, not to Roots.
	// Without it, every anchor in Roots may sign every type — a loyalty
	// club's CA a PID, say — so where the anchors are different
	// providers', name each one's types here. A type named with nil
	// anchors is refused. A type it doesn't name falls back to Roots,
	// when set: FallbackTypes reports which of a query's types do.
	//
	// A credential's aka_vcts are types it says it is of too, and can
	// answer a query through (dcql.CredentialQuery), but they're its
	// issuer's own claim (SD-JWT VC draft-19 §7.7). So with RootsByVCT
	// set, the credential's chain must validate against the anchors of
	// each of its aka_vcts as well: RootsByVCT's for a type it names,
	// else Roots, else the credential is refused. The issuer chain
	// reported is the one validated against its vct's anchors.
	//
	// ResolveIssuerChains, which isn't given the credential, can't tell
	// its type: with RootsByVCT set it refuses. VerifyResponse resolves
	// an X5CIssuerKeyResolver's key and chains together, with the
	// credential, and the chains of one a resolver of your own wraps
	// and Unwraps to (SDJWTVCIssuerKeyResolverWrapper) with the
	// credential too; one that implements ResolveIssuerChains by calling
	// it is refused there.
	RootsByVCT map[string]*x509.CertPool

	// IssuersByCA, when non-nil, selects the issuer identifiers each
	// verified CA key may certify. Keys are the identifiers returned by
	// IssuerCAKeyID for configured root or intermediate certificates.
	// For every required credential type, at least one verified path
	// must contain a CA assigned to the credential's iss. The signing
	// leaf must also name that issuer, as with RequireIssuerName.
	// An empty map admits no issuers. Keep it immutable while in use.
	IssuersByCA map[string][]string

	// LeafPolicy, if set, is run on the chain-verified leaf and its
	// verified paths, and can refuse it. Chain validation accepts a
	// leaf with any key usage, so a certificate issued for another role
	// under the same Roots (a relying party's, a wallet provider's)
	// would otherwise be accepted too: prefer Roots that anchor only
	// this role's certificates, and use LeafPolicy to require what
	// distinguishes them (an extended key usage, a certificate policy)
	// where the anchors are shared. nil means
	// DefaultSDJWTIssuerLeafPolicy, which refuses the certificates
	// whose key usage clearly denotes another role (a TLS server's, an
	// mdoc reader's, say). A LeafPolicy that's set replaces it: one
	// adding a requirement calls DefaultSDJWTIssuerLeafPolicy first, so
	// as not to drop those refusals, and AnyIssuerLeaf opts out of them
	// explicitly.
	LeafPolicy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	// Revocation decides whether a certificate on a verified path — the
	// issuer's own, or an intermediate CA's — has been revoked. A chain
	// that verifies says nothing about a certificate its CA has since
	// revoked: an issuer whose key was stolen would keep signing
	// accepted credentials until its certificate expired. REQUIRED,
	// with no default: pass certrevocation.CRLs{...} with your CAs'
	// current lists, your own certrevocation.Checker (OCSP, for
	// example), or certrevocation.NoCheck{} to decline — see its doc
	// comment for when that's acceptable.
	Revocation certrevocation.Checker
	// RequireIssuerName refuses a credential whose iss the leaf doesn't
	// name: a "dns:" iss must be one of its dNSName subject alternative
	// names, any other exactly one of its uniformResourceIdentifier
	// names; a credential without iss is refused. It's a relying
	// party's policy, not a requirement of SD-JWT VC: use it where one
	// root you trust for all of them certifies several issuers, so that
	// none of those issuers can sign in another's name. It holds only
	// where no other trusted CA can issue a certificate naming that
	// issuer: every CA under Roots can put any name in a leaf it
	// certifies, unless it, or a CA above it, is name-constrained for
	// that name's type. A URI iss is confined only by
	// uniformResourceIdentifier constraints, and only to a host: a
	// dNSName constraint doesn't apply to URI names (RFC 5280
	// §4.2.1.10, which crypto/x509 follows), so CAs each confined to
	// their own DNS domain still certify one another's https issuers. A
	// "dns:" iss is confined by dNSName constraints. Where Roots are
	// several providers', tell them apart by IssuerAnchor or RootsByVCT,
	// not by this, unless every provider's CA is constrained for its
	// issuers' names: "dns:" issuers under dNSName constraints, or
	// URIs under uniformResourceIdentifier ones. Without it,
	// IssuerAuthorization.Issuer is empty.
	RequireIssuerName bool
}

// Validate reports a resolver that can't verify anything as
// configured: one without Revocation, or whose Revocation is itself
// incomplete (a certrevocation.CRLs without Lists). VerifyResponse,
// NewTransactions and mdocdcapi.VerifyResponse call it on the
// resolvers they're given, so the mistake shows before any credential
// does; ResolveIssuerKey and ResolveIssuerChains refuse to resolve
// without it passing too.
func (r X5CIssuerKeyResolver) Validate() error {
	return validateRevocation("X5CIssuerKeyResolver", r.Revocation)
}

// leafPolicy is LeafPolicy, or DefaultSDJWTIssuerLeafPolicy.
func (r X5CIssuerKeyResolver) leafPolicy() func(*x509.Certificate, [][]*x509.Certificate) error {
	if r.LeafPolicy != nil {
		return r.LeafPolicy
	}
	return DefaultSDJWTIssuerLeafPolicy
}

// DefaultSDJWTIssuerLeafPolicy is the issuer certificate check
// X5CIssuerKeyResolver makes where no LeafPolicy is set. Chain
// validation alone accepts any certificate under Roots, so a TLS
// server's certificate from an ecosystem CA that also issues those
// would sign accepted credentials. It refuses a certificate whose key
// usage extension doesn't allow digital signatures, that is an OCSP
// signer, whose extended key usage includes ISO/IEC 18013-5's mdoc
// reader authentication (Annex B), or whose extended key usage lists
// only purposes that denote another role — TLS server or client
// authentication, code signing, email protection, time stamping,
// IPsec, mdoc reader authentication. It refuses the leaf, too, when
// every verified path in chains (leaf first, as a LeafPolicy receives
// them) has an intermediate CA whose extended key usage lists only such
// purposes: a CA restricted to issuing TLS certificates, say. It accepts
// a certificate without those extensions, or whose extended key usage
// lists any other purpose (anyExtendedKeyUsage, the mDL document
// signer's, or a private one): SD-JWT VC defines no issuer purpose to
// require. A deployment whose issuer certificates carry one sets
// LeafPolicy to require it, after calling this. The mDL document
// signer's extended key usage (mdoc.MDLDocumentSignerEKU) isn't another
// role's: an issuer may sign its SD-JWT VCs with its document signer's
// certificate.
//
// A wallet receiving an SD-JWT VC makes the same check where no
// IssuerLeafPolicy is set (wallet.VerifyIssuedCredentialParams,
// walletflow.Config).
//
// Without an extended key usage to require, it can't tell this role's
// certificates from another's that carry none, so walletflow.New
// doesn't count it as a leaf policy separating a trust pool from
// another role's that shares an anchor with it (walletflow.Config):
// there it's as if unset.
func DefaultSDJWTIssuerLeafPolicy(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
	return certchain.SDJWTIssuerRole.Check(leaf, chains)
}

func init() { certchain.RegisterNonSeparating(DefaultSDJWTIssuerLeafPolicy) }

// AnyIssuerLeaf is a LeafPolicy that accepts every chain-verified
// leaf: the explicit opt-out of DefaultSDJWTIssuerLeafPolicy (or of
// mdoc.DefaultDocumentSignerPolicy, for X5ChainIssuerKeyResolver), for
// Roots that anchor only issuers' certificates. A wallet opts out of
// the same defaults by setting it as its IssuerLeafPolicy
// (wallet.VerifyIssuedCredentialParams, walletflow.Config).
//
// It tells no role's certificates apart, so walletflow.New doesn't
// count it as a leaf policy separating a trust pool from another
// role's that shares an anchor with it (walletflow.Config): there
// it's as if unset.
func AnyIssuerLeaf(*x509.Certificate, [][]*x509.Certificate) error { return nil }

func init() { certchain.RegisterNonSeparating(AnyIssuerLeaf) }

// ResolveIssuerChains implements SDJWTVCIssuerChainResolver: the paths
// from the x5c header's leaf to Roots, as ResolveIssuerKey verifies it,
// that LeafPolicy approves each on its own (certchain.ApprovedChains)
// and Revocation passes: the issuer chain VerifyResponse reports is one
// of them. It requires a verified x5c path whose anchor was omitted,
// as ResolveIssuerKey does.
// With RootsByVCT set it refuses: the header doesn't say the
// credential's type, which chooses the anchors.
func (r X5CIssuerKeyResolver) ResolveIssuerChains(ctx context.Context, header map[string]any) ([][]*x509.Certificate, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if len(r.RootsByVCT) > 0 {
		return nil, errors.New("verifier: X5CIssuerKeyResolver with RootsByVCT can't resolve issuer chains without the credential's vct")
	}
	if r.IssuersByCA != nil {
		return nil, errors.New("verifier: X5CIssuerKeyResolver with IssuersByCA needs the credential's iss")
	}
	ders, err := certchain.X5CDERsFromHeader(header)
	if err != nil {
		return nil, err
	}
	_, chains, err := verifyTrustedChains(ctx, nil, "x5c", ders, r.Roots, r.leafPolicy(), r.Revocation, nil)
	return chains, err
}

// BindsIssuerName reports whether RequireIssuerName or IssuersByCA binds iss. A
// type embedding X5CIssuerKeyResolver whose own ResolveIssuerKey checks
// no name inherits it all the same: override it too (see
// IssuerNameBinding).
func (r X5CIssuerKeyResolver) BindsIssuerName() bool {
	return r.RequireIssuerName || r.IssuersByCA != nil
}

// ResolveIssuerKey implements SDJWTVCIssuerKeyResolver.
func (r X5CIssuerKeyResolver) ResolveIssuerKey(ctx context.Context, header, payload map[string]any) (crypto.PublicKey, oid4vci.JOSEAlg, error) {
	pub, alg, _, err := r.resolveIssuerKeyAndChains(ctx, nil, header, payload, nil)
	return pub, alg, err
}

// resolveIssuerKeyAndChains is ResolveIssuerKey, with the chains
// ResolveIssuerChains would return for the same header and ctx, from
// the one verification of them, memoized in memo when it isn't nil.
func (r X5CIssuerKeyResolver) resolveIssuerKeyAndChains(ctx context.Context, memo *chainMemo, header, payload map[string]any, signed leafSignature) (crypto.PublicKey, oid4vci.JOSEAlg, [][]*x509.Certificate, error) {
	if err := r.Validate(); err != nil {
		return nil, "", nil, err
	}
	ders, err := certchain.X5CDERsFromHeader(header)
	if err != nil {
		return nil, "", nil, err
	}
	roots, akaRoots, err := r.rootsFor(payload)
	if err != nil {
		return nil, "", nil, err
	}
	leaf, chains, err := verifyTrustedChains(ctx, memo, "x5c", ders, roots, r.leafPolicy(), r.Revocation, signed)
	if err != nil {
		return nil, "", nil, err
	}
	iss, isString := payload["iss"].(string)
	if r.BindsIssuerName() {
		// Required means present: a credential naming no issuer would
		// pass a check of the one it names.
		if _, present := payload["iss"]; !present {
			return nil, "", nil, errors.New("RequireIssuerName: the credential names no issuer (iss)")
		}
		if !isString {
			return nil, "", nil, errors.New("iss is not a string")
		}
		if err := certchain.CheckIssuerName(leaf, iss); err != nil {
			return nil, "", nil, err
		}
	}
	chains, err = r.issuerPaths(iss, chains)
	if err != nil {
		return nil, "", nil, err
	}
	for _, roots := range akaRoots {
		// The signature has already been checked. Authorize the issuer on
		// a path trusted for this alias as well.
		_, paths, err := verifyTrustedChains(ctx, memo, "x5c", ders, roots, r.leafPolicy(), r.Revocation, nil)
		if err == nil {
			_, err = r.issuerPaths(iss, paths)
		}
		if err != nil {
			return nil, "", nil, fmt.Errorf("the issuer isn't trusted for one of the credential's aka_vcts: %w", err)
		}
	}
	alg, err := jose.AlgForKey(leaf.PublicKey)
	if err != nil {
		return nil, "", nil, err
	}
	return leaf.PublicKey, alg, chains, nil
}

func (r X5CIssuerKeyResolver) issuerPaths(iss string, paths [][]*x509.Certificate) ([][]*x509.Certificate, error) {
	if r.IssuersByCA == nil {
		return paths, nil
	}
	var allowed [][]*x509.Certificate
	for _, path := range paths {
		for _, ca := range path[1:] {
			if ca.IsCA && slices.Contains(r.IssuersByCA[issuerCAKeyID(ca)], iss) {
				allowed = append(allowed, path)
				break
			}
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("verifier: no CA on a verified path is assigned to this issuer")
	}
	return allowed, nil
}

// rootsFor is the trust anchors a credential whose Issuer-signed JWT
// has payload must chain to: its vct's (typeRoots), and, with
// RootsByVCT set, each other set its aka_vcts' types have, once each.
func (r X5CIssuerKeyResolver) rootsFor(payload map[string]any) (*x509.CertPool, []*x509.CertPool, error) {
	if len(r.RootsByVCT) == 0 {
		if r.Roots == nil {
			return nil, nil, errors.New("verifier: X5CIssuerKeyResolver needs Roots or RootsByVCT")
		}
		return r.Roots, nil, nil
	}
	vct, ok := payload["vct"].(string)
	if !ok {
		return nil, nil, errors.New("verifier: the credential has no vct to choose its trust anchors by (RootsByVCT)")
	}
	roots, err := r.typeRoots(vct)
	if err != nil {
		return nil, nil, err
	}
	raw, present := payload["aka_vcts"]
	if !present {
		return roots, nil, nil
	}
	aka, ok := raw.([]any)
	if !ok {
		return nil, nil, errors.New("verifier: aka_vcts is not an array")
	}
	var akaRoots []*x509.CertPool
	for _, t := range aka {
		s, ok := t.(string)
		if !ok {
			return nil, nil, errors.New("verifier: aka_vcts has an entry that is not a string")
		}
		pool, err := r.typeRoots(s)
		if err != nil {
			return nil, nil, fmt.Errorf("aka_vcts: %w", err)
		}
		if pool != roots && !slices.Contains(akaRoots, pool) {
			akaRoots = append(akaRoots, pool)
		}
	}
	return roots, akaRoots, nil
}

// typeRoots is the trust anchors a credential of type vct must chain
// to: RootsByVCT's for a type it names, else Roots.
func (r X5CIssuerKeyResolver) typeRoots(vct string) (*x509.CertPool, error) {
	if roots, ok := r.RootsByVCT[vct]; ok {
		// A type named with no roots falls back to none: Roots weren't
		// chosen for it.
		if roots == nil {
			return nil, fmt.Errorf("verifier: no trust anchors for credential type %q", vct)
		}
		return roots, nil
	}
	if r.Roots == nil {
		return nil, fmt.Errorf("verifier: no trust anchors for credential type %q", vct)
	}
	return r.Roots, nil
}

// FallbackTypes is what q asks for that falls back to Roots, by
// credential query ID: each vct in a "dc+sd-jwt" credential query's
// vct_values that RootsByVCT doesn't name, in query order, when both
// RootsByVCT and Roots are set. Every anchor in Roots may sign a
// credential of such a type. Where Roots hold other providers' anchors
// than the type's issuers', name the type in RootsByVCT, each of a
// PID's vct values say, or check its issuers in
// VerifyResponseRequest.IssuerAuthorized.
//
// It's a warning, not a refusal: nothing calls it, and VerifyResponse
// trusts such a credential under Roots, as RootsByVCT says. Call it on
// the queries you send, at startup or in a test. Without RootsByVCT,
// Roots are every type's by design, and without Roots, a type
// RootsByVCT doesn't name is refused: neither falls back, so it
// reports none.
func (r X5CIssuerKeyResolver) FallbackTypes(q dcql.Query) map[string][]string {
	out := map[string][]string{}
	if len(r.RootsByVCT) == 0 || r.Roots == nil {
		return out
	}
	for _, cq := range q.Credentials {
		if cq.Format != sdjwtvc.CredentialFormat {
			continue
		}
		meta, err := cq.SDJWTVCMeta()
		if err != nil {
			continue
		}
		for _, vct := range meta.VCTValues {
			if _, named := r.RootsByVCT[vct]; !named {
				out[cq.ID] = append(out[cq.ID], vct)
			}
		}
	}
	return out
}

// anchorPools is every trust anchor set r verifies against: Roots and
// RootsByVCT's.
func (r X5CIssuerKeyResolver) anchorPools() []*x509.CertPool {
	pools := []*x509.CertPool{r.Roots}
	for _, roots := range r.RootsByVCT {
		pools = append(pools, roots)
	}
	return pools
}

// x5cResolver is keys as an X5CIssuerKeyResolver, when it's exactly
// one: a type embedding it may resolve keys or chains its own way.
func x5cResolver(keys SDJWTVCIssuerKeyResolver) (X5CIssuerKeyResolver, bool) {
	switch r := keys.(type) {
	case X5CIssuerKeyResolver:
		return r, true
	case *X5CIssuerKeyResolver:
		if r != nil {
			return *r, true
		}
	}
	return X5CIssuerKeyResolver{}, false
}

// Capabilities implements KeySourceAssurance: validating an
// already-presented certificate chain against an in-memory CertPool
// never touches the network.
func (r X5CIssuerKeyResolver) Capabilities() KeySourceCapabilities {
	return KeySourceCapabilities{LiveFetchHardened: true}
}
