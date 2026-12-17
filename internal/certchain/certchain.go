// Package certchain implements the one certificate-chain-trust
// primitive shared by every X5C/X5C-chain-shaped resolver this repo
// ships (verifier.X5CIssuerKeyResolver, verifier.X5ChainIssuerKeyResolver,
// issuer.X5CAttestationVerifier, issuer.X5CProofBindingKeyResolver):
// parse a leaf-first chain and verify it against a trust anchor set,
// rejecting a self-signed leaf even when that leaf is itself a
// configured root. Promoted here once a second package (issuer)
// needed the identical logic verifier already had — see
// ARCHITECTURE.md's own stance on not sharing code across a boundary
// until a second real consumer exists.
package certchain

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"

	"go.idfoundry.dev/oid4vcgo/internal/x509sig"
)

// MaxChainLength is the most certificates a presented chain may hold,
// leaf included. Real chains are two or three long; the bound keeps a
// chain an attacker sends from costing a parse per entry without
// limit. VerifyPresented anchors a chain at its top and checks it from
// there down, so an untrusted chain costs no more signature checks for
// being longer; it's kept above what HAIP and ISO/IEC 18013-5 chains
// need, for deeper PKIs. FAPIgo's Wallet Attestation check allows 10.
const MaxChainLength = 8

// MaxRSABits is the largest RSA modulus a presented certificate may
// carry. Checking a signature costs about the square of the modulus
// size, so an unbounded one would let a single check cost tens of
// milliseconds (a 65536-bit key, about 25 ms): real certificates use
// 2048 to 4096 bits, as FAPIgo's attestation chains are bounded.
const MaxRSABits = 4096

// CheckKeySize refuses a presented certificate whose RSA key is over
// MaxRSABits or has an exponent other than 65537, the only one in real
// use; other keys pass. Its error is for the caller to prefix.
func CheckKeySize(cert *x509.Certificate) error {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	switch {
	case !ok:
		return nil
	case pub.N.BitLen() > MaxRSABits:
		return fmt.Errorf("an RSA key of %d bits, over the %d allowed", pub.N.BitLen(), MaxRSABits)
	case pub.E != 65537:
		return fmt.Errorf("an RSA key with exponent %d, not 65537", pub.E)
	}
	return nil
}

// X5CDERsFromHeader extracts header's own "x5c" member (RFC 7515
// §4.1.6: a JSON array of standard-base64-encoded DER certificates,
// leaf first) as raw DER bytes, requiring at least one entry —
// promoted here (from a private copy verifier once kept to itself)
// once wallet needed the identical logic to check a held credential's
// own issuer chain against a Credential Query's own TrustedAuthorities
// — see ARCHITECTURE.md's own stance on not sharing code across a
// boundary until a second real consumer exists, the same reason
// VerifyLeaf/DERsFromBase64 already live here rather than in one role
// package.
func X5CDERsFromHeader(header map[string]any) ([][]byte, error) {
	raw, ok := header["x5c"]
	if !ok {
		return nil, fmt.Errorf("certchain: header has no x5c member")
	}
	entries, ok := raw.([]any)
	if !ok || len(entries) == 0 {
		return nil, fmt.Errorf("certchain: x5c header is not a non-empty array")
	}
	return DERsFromBase64(entries)
}

// VerifyLeaf parses ders (leaf first, then any intermediates — RFC
// 7515 §4.1.6's own "x5c" ordering, which RFC 9360 §2's own "x5chain"
// mirrors) and verifies the leaf against roots, rejecting a
// self-signed leaf even when that leaf is itself a configured root —
// HAIP's own trust model wants a leaf issued by a separate CA (so the
// leaf can be rotated/revoked without redistributing a new trust
// anchor to every relying party), not a leaf that doubles as its own
// anchor.
func VerifyLeaf(ders [][]byte, roots *x509.CertPool) (*x509.Certificate, error) {
	leaf, _, err := VerifyChains(ders, roots)
	return leaf, err
}

// VerifyLeafWithPolicy is VerifyLeaf, then policy (if non-nil) on the
// verified leaf and its verified paths — the role-specific check
// (extended key usage, certificate policy, issuer) chain validation
// alone doesn't make, since it accepts any key usage.
func VerifyLeafWithPolicy(ders [][]byte, roots *x509.CertPool, policy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error) (*x509.Certificate, error) {
	return VerifyLeafWithPolicyAt(ders, roots, policy, time.Time{})
}

// VerifyLeafWithPolicyAt is VerifyLeafWithPolicy, checking every
// certificate's validity period at now, the current time when zero.
func VerifyLeafWithPolicyAt(ders [][]byte, roots *x509.CertPool, policy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error, now time.Time) (*x509.Certificate, error) {
	leaf, chains, err := VerifyChainsAt(ders, roots, now)
	if err != nil {
		return nil, err
	}
	if policy != nil {
		if err := policy(leaf, chains); err != nil {
			return nil, fmt.Errorf("certchain: leaf certificate policy: %w", err)
		}
	}
	return leaf, nil
}

// ApprovedChains is chains, leaf's verified paths, narrowed to those
// policy approves on its own, after policy has approved them together.
// A policy over every path passes when one of them does (EKUInPath
// does), so the paths a caller goes on to rely on — the issuer chain it
// reports, authorizes and binds status to — would otherwise include
// ones the policy refused: through a CA certified twice, a path to an
// anchor that restricts it beside one to an anchor that doesn't. A nil
// policy approves every path.
func ApprovedChains(leaf *x509.Certificate, chains [][]*x509.Certificate, policy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error) ([][]*x509.Certificate, error) {
	if policy == nil {
		return chains, nil
	}
	if err := policy(leaf, chains); err != nil {
		return nil, fmt.Errorf("certchain: leaf certificate policy: %w", err)
	}
	approved := make([][]*x509.Certificate, 0, len(chains))
	lastErr := errors.New("no verified path")
	for _, chain := range chains {
		if lastErr = policy(leaf, [][]*x509.Certificate{chain}); lastErr == nil {
			approved = append(approved, chain)
		}
	}
	if len(approved) == 0 {
		return nil, fmt.Errorf("certchain: leaf certificate policy: no verified path passes it on its own: %w", lastErr)
	}
	return approved, nil
}

// CheckLeafSignature runs signed, if set, with the key of ders' leaf,
// not yet trusted: a credential whose signature doesn't verify with it
// is refused before its chain costs a check. A leaf that doesn't parse,
// or whose key the chain check would refuse, is left to that check.
func CheckLeafSignature(ders [][]byte, signed func(crypto.PublicKey) error) error {
	if signed == nil || len(ders) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil || CheckKeySize(leaf) != nil {
		return nil
	}
	return signed(leaf.PublicKey)
}

// VerifyTrustedChainsAt is VerifyChainsAt, then ApprovedChains with
// policy, then NotRevokedChains with revocation: the leaf, and the
// verified paths from it that policy approves each on its own and that
// pass revocation. The leaf is accepted when at least one path is left,
// and every path returned has passed both, so whatever a caller goes on
// to rely on — the issuer chain it reports, authorizes and binds status
// to — never runs through a certificate revocation refused. A nil
// policy approves every path; a nil revocation checks none.
func VerifyTrustedChainsAt(ctx context.Context, ders [][]byte, roots *x509.CertPool, policy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error, revocation certrevocation.Checker, now time.Time) (*x509.Certificate, [][]*x509.Certificate, error) {
	return verifyTrustedAt(ctx, ders, roots, policy, revocation, now, false)
}

// VerifyTrustedX5CAt verifies a HAIP JOSE x5c, then applies the role's
// certificate policy and revocation checker to its acceptable paths.
func VerifyTrustedX5CAt(ctx context.Context, ders [][]byte, roots *x509.CertPool, policy func(*x509.Certificate, [][]*x509.Certificate) error, revocation certrevocation.Checker, now time.Time) (*x509.Certificate, [][]*x509.Certificate, error) {
	return verifyTrustedAt(ctx, ders, roots, policy, revocation, now, true)
}

func verifyTrustedAt(ctx context.Context, ders [][]byte, roots *x509.CertPool, policy func(*x509.Certificate, [][]*x509.Certificate) error, revocation certrevocation.Checker, now time.Time, omitAnchor bool) (*x509.Certificate, [][]*x509.Certificate, error) {
	leaf, chains, err := verifyChainsAt(ders, roots, now, omitAnchor)
	if err != nil {
		return nil, nil, err
	}
	trusted, err := TrustedPaths(ctx, leaf, chains, policy, revocation, now)
	if err != nil {
		return nil, nil, err
	}
	return leaf, trusted, nil
}

// TrustedPaths applies the leaf policy to the verified paths, then checks
// revocation on the surviving paths at the same verification time.
func TrustedPaths(ctx context.Context, leaf *x509.Certificate, chains [][]*x509.Certificate, policy func(*x509.Certificate, [][]*x509.Certificate) error, revocation certrevocation.Checker, now time.Time) ([][]*x509.Certificate, error) {
	approved, err := ApprovedChains(leaf, chains, policy)
	if err != nil {
		return nil, err
	}
	return NotRevokedChains(ctx, approved, revocation, now)
}

// PathDER returns a verified path as a leaf-first chain and a separate trust
// anchor. A single certificate is both the chain and its anchor.
func PathDER(path []*x509.Certificate) (chain [][]byte, anchor []byte) {
	if len(path) > 0 {
		anchor = path[len(path)-1].Raw
	}
	if len(path) > 1 {
		path = path[:len(path)-1]
	}
	chain = make([][]byte, len(path))
	for i, cert := range path {
		chain[i] = cert.Raw
	}
	return chain, anchor
}

// ErrRevocationUndecided is wrapped by NotRevokedChains's error when no
// path passes and at least one was refused because its revocation
// couldn't be decided (an error not wrapping certrevocation.ErrRevoked,
// certrevocation.ErrNoCurrentCRL say) rather than for a revoked
// certificate: once the revocation information is available again,
// that path may pass.
var ErrRevocationUndecided = errors.New("certchain: revocation couldn't be decided")

// NotRevokedChains is chains narrowed to those revocation passes, each
// checked on its own at now (the current time when zero). Through a CA
// certified twice, one path may run through an intermediate that's
// been revoked beside another that hasn't; the leaf is on every path,
// so a revoked leaf leaves none. When none passes, the error wraps
// certrevocation.ErrRevoked, with the last path's error, only when
// every path was refused as revoked; otherwise it wraps
// ErrRevocationUndecided and the last undecided path's error, so
// errors.Is finds certrevocation.ErrNoCurrentCRL, say, through it. A
// nil revocation passes every path.
func NotRevokedChains(ctx context.Context, chains [][]*x509.Certificate, revocation certrevocation.Checker, now time.Time) ([][]*x509.Certificate, error) {
	if revocation == nil {
		return chains, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	good := make([][]*x509.Certificate, 0, len(chains))
	var revoked, undecided error
	for _, chain := range chains {
		err := revocation.CheckRevocation(ctx, certrevocation.Check{Chain: chain, Now: now})
		switch {
		case err == nil:
			good = append(good, chain)
		case errors.Is(err, certrevocation.ErrRevoked):
			revoked = err
		default:
			undecided = err
		}
	}
	switch {
	case len(good) != 0:
		return good, nil
	case undecided != nil:
		return nil, fmt.Errorf("certchain: revocation: no verified path passes it: %w: %w", ErrRevocationUndecided, undecided)
	case revoked != nil:
		return nil, fmt.Errorf("certchain: revocation: no verified path passes it: %w", revoked)
	default:
		return nil, errors.New("certchain: revocation: no verified path")
	}
}

// RevocationChoices is what a production configuration refusing a nil
// revocation Checker offers in its place.
const RevocationChoices = "pass certrevocation.CRLs{...} (a certrevocation.Refresher's Checker), your own certrevocation.Checker, or certrevocation.NoCheck{} to decline"

// ValidateRevocation reports a revocation Checker that says it can't
// check anything (certrevocation.CRLs.Validate), for a configuration
// whose revocation check is optional: a nil Checker, no check, passes.
func ValidateRevocation(revocation certrevocation.Checker) error {
	if v, ok := revocation.(interface{ Validate() error }); ok {
		return v.Validate()
	}
	return nil
}

// VerifyChains is VerifyLeaf, also returning every verified path from
// the leaf to a certificate in roots (leaf first, root last), as
// crypto/x509's own Verify builds them. What a verified path says
// about who issued what can be relied on; what a certificate merely
// states about its own issuer (its Authority Key Identifier extension)
// can't — chain building doesn't require it to match.
//
// roots must be set: crypto/x509 treats a nil pool as "the system's
// roots", which would trust any publicly trusted certificate. A leaf
// that's itself a CA certificate is refused too: every role here signs
// with an end-entity certificate, so a leaf whose key usage extension
// doesn't allow digitalSignature is refused as well.
func VerifyChains(ders [][]byte, roots *x509.CertPool) (*x509.Certificate, [][]*x509.Certificate, error) {
	return VerifyChainsAt(ders, roots, time.Time{})
}

// VerifyChainsAt is VerifyChains, checking every certificate's validity
// period at now instead of the current time — for a caller whose own
// API takes an explicit verification time (proximity's reader). A zero
// now means the current time.
//
// The chain is verified under VerifyPresented's policy: in its
// presented order, without repeated subject names or keys, anchored at
// its top and checked from there down, and with a costly intermediate
// key only where its anchor has one.
func VerifyChainsAt(ders [][]byte, roots *x509.CertPool, now time.Time) (*x509.Certificate, [][]*x509.Certificate, error) {
	return verifyChainsAt(ders, roots, now, false)
}

// VerifyX5CChainsAt returns the verified paths whose trust anchor was
// omitted from the presented JOSE chain, as HAIP requires.
func VerifyX5CChainsAt(ders [][]byte, roots *x509.CertPool, now time.Time) (*x509.Certificate, [][]*x509.Certificate, error) {
	return verifyChainsAt(ders, roots, now, true)
}

func verifyChainsAt(ders [][]byte, roots *x509.CertPool, now time.Time, omitAnchor bool) (*x509.Certificate, [][]*x509.Certificate, error) {
	if roots == nil {
		return nil, nil, fmt.Errorf("certchain: no trust anchors configured (a nil root pool would mean the system roots)")
	}
	switch {
	case len(ders) == 0:
		return nil, nil, fmt.Errorf("certchain: certificate chain is empty")
	case len(ders) > MaxChainLength:
		return nil, nil, fmt.Errorf("certchain: certificate chain has %d entries, more than %d", len(ders), MaxChainLength)
	}
	certs := make([]*x509.Certificate, 0, len(ders))
	for i, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("certchain: parse certificate chain entry %d: %w", i, err)
		}
		if err := CheckKeySize(cert); err != nil {
			return nil, nil, fmt.Errorf("certchain: certificate chain entry %d: %w", i, err)
		}
		certs = append(certs, cert)
	}
	leaf := certs[0]
	if IsSelfSigned(leaf) {
		return nil, nil, fmt.Errorf("certchain: leaf certificate must not be self-signed")
	}
	if leaf.BasicConstraintsValid && leaf.IsCA {
		return nil, nil, fmt.Errorf("certchain: leaf certificate must not be a CA certificate")
	}
	// Every leaf here signs: a key usage extension, when present, must
	// allow it (RFC 5280 §4.2.1.3), as ISO/IEC 18013-5 and HAIP's
	// certificate profiles also have it. One without the extension
	// isn't restricted.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, nil, fmt.Errorf("certchain: leaf certificate's key usage doesn't allow digitalSignature")
	}
	// A small-order Ed25519 key verifies a forged signature over any
	// message; jwk and COSE_Key parsing refuse one, and so must a
	// certificate.
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); ok && jwk.IsSmallOrderEd25519(pub) {
		return nil, nil, fmt.Errorf("certchain: leaf certificate's Ed25519 key is of small order")
	}

	chains, err := VerifyPresented(certs, x509.VerifyOptions{
		Roots:       roots,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: now,
	})
	if err != nil {
		return nil, nil, err
	}
	if omitAnchor && len(certs) > 1 {
		chains, err = x5cPaths(certs[1:], chains)
		if err != nil {
			return nil, nil, err
		}
	}
	return leaf, chains, nil
}

// IsSelfSigned reports whether cert's own signature was produced by
// its own public key (regardless of any IsCA/BasicConstraints
// extension) — deliberately not x509.Certificate.CheckSignatureFrom,
// which additionally enforces CA constraints that a self-signed *leaf*
// (the exact shape VerifyLeaf rejects) typically doesn't carry.
func IsSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		x509sig.CertificateSignature(cert, cert) == nil
}

// DERsFromBase64 decodes entries (RFC 7515 §4.1.6: a JSON array of
// standard-base64-encoded DER certificates, leaf first, e.g. a JOSE
// "x5c" header member already type-asserted to []any) into raw DER
// bytes suitable for VerifyLeaf.
func DERsFromBase64(entries []any) ([][]byte, error) {
	if len(entries) > MaxChainLength {
		return nil, fmt.Errorf("certchain: certificate chain has %d entries, more than %d", len(entries), MaxChainLength)
	}
	ders := make([][]byte, 0, len(entries))
	for i, e := range entries {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("certchain: entry %d is not a string", i)
		}
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("certchain: decode entry %d: %w", i, err)
		}
		ders = append(ders, der)
	}
	return ders, nil
}

// CheckPresentedChain checks a certificate chain a signer presents in
// x5c or x5chain, leaf first, as HAIP 1.0 requires it (§4.1, §5,
// §6.1.1): the leaf isn't self-signed, each intermediate signs the
// certificate before it, and the trust anchor isn't included (a
// self-signed intermediate is one). It also checks what every verifier
// of a presented chain here, and FAPIgo's, refuses before any signature
// (CheckPresentedOrder): no subject name or key repeated, as both
// certificates of a CA key rollover would be. A verifier then builds
// the path to its own anchors.
func CheckPresentedChain(leaf *x509.Certificate, intermediates []*x509.Certificate) error {
	if leaf == nil {
		return errors.New("certchain: no leaf certificate")
	}
	if err := CheckKeySize(leaf); err != nil {
		return fmt.Errorf("certchain: the leaf certificate: %w", err)
	}
	if IsSelfSigned(leaf) {
		return errors.New("certchain: the leaf certificate is self-signed; it must be issued by a CA")
	}
	child := leaf
	for i, parent := range intermediates {
		if parent == nil {
			return fmt.Errorf("certchain: intermediate %d is nil", i)
		}
		if err := CheckKeySize(parent); err != nil {
			return fmt.Errorf("certchain: intermediate %d: %w", i, err)
		}
		if err := x509sig.CertificateFrom(child, parent); err != nil {
			return fmt.Errorf("certchain: intermediate %d didn't sign the certificate before it: %w", i, err)
		}
		if IsSelfSigned(parent) {
			return fmt.Errorf("certchain: intermediate %d is self-signed: leave the trust anchor out of the chain", i)
		}
		child = parent
	}
	return CheckPresentedOrder(append([]*x509.Certificate{leaf}, intermediates...))
}

// CheckIssuerName checks that iss, an SD-JWT VC's issuer claim, names
// the end-entity certificate leaf its key came from (SD-JWT VC, the
// x5c header): a "dns:" URI's DNS name must be one of leaf's dNSName
// subject alternative names, compared in ASCII case only, as those are
// IA5Strings (RFC 5280 §4.2.1.6), so that no Unicode case fold, such
// as the Kelvin sign's onto "k", turns another name into one of them;
// and any other iss one of its uniformResourceIdentifier names,
// compared exactly. A certificate a trusted root issued to another
// issuer can then sign nothing in this issuer's name, nor can one that
// shares only its host.
//
// That holds only as far as no trusted CA can certify the name for
// another party. Name constraints confine each name type separately
// (RFC 5280 §4.2.1.10, which crypto/x509 follows): a URI only by
// uniformResourceIdentifier constraints, and then only its host; a
// "dns:" name by dNSName ones. A CA confined by dNSName constraints
// alone can certify any URI, so every caller binding a URI name
// documents that, and TestNameConstraints_EachTypeConfinesItsOwnNames
// pins it.
func CheckIssuerName(leaf *x509.Certificate, iss string) error {
	if strings.HasPrefix(iss, "dns:") {
		name := strings.TrimPrefix(strings.TrimPrefix(iss, "dns:"), "//")
		if name != "" && slices.ContainsFunc(leaf.DNSNames, func(d string) bool { return jose.EqualFoldASCII(d, name) }) {
			return nil
		}
		return fmt.Errorf("certchain: iss %q isn't a DNS name of the signing certificate", iss)
	}
	if iss != "" && slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool { return u.String() == iss }) {
		return nil
	}
	return fmt.Errorf("certchain: iss %q isn't a URI of the signing certificate", iss)
}

// x5cPaths applies HAIP §§4.1, 5 and 6.1.1 after VerifyPresented
// has bounded the chain and verified its order, key sizes and signatures.
// Only the last presented CA can be self-issued in that order. A rollover
// link can share its issuer's name and still verify under a different key.
func x5cPaths(presentedCAs []*x509.Certificate, chains [][]*x509.Certificate) ([][]*x509.Certificate, error) {
	if IsSelfSigned(presentedCAs[len(presentedCAs)-1]) {
		return nil, errors.New("certchain: the trust anchor must not be included in x5c (self-signed CA)")
	}
	allowed := chains[:0]
	for _, chain := range chains {
		anchor := chain[len(chain)-1]
		included := slices.ContainsFunc(presentedCAs, func(ca *x509.Certificate) bool {
			return bytes.Equal(ca.RawSubject, anchor.RawSubject) && bytes.Equal(ca.RawSubjectPublicKeyInfo, anchor.RawSubjectPublicKeyInfo)
		})
		if !included {
			allowed = append(allowed, chain)
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("certchain: the trust anchor must not be included in x5c")
	}
	return allowed, nil
}

// SameKey reports whether a and b are the same public key; false when
// either is nil.
func SameKey(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}
