package certchain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"go.idfoundry.dev/oid4vcgo/internal/x509ext"
	"go.idfoundry.dev/oid4vcgo/internal/x509sig"
)

// MaxPresentedRSABits is the largest RSA modulus a presented
// intermediate may carry when no trust anchor the chain reaches has an
// RSA key at least that large. Above it, as with a P-521 key, each
// signature check costs several times a P-256, P-384 or RSA-3072 one.
const MaxPresentedRSABits = 3072

// ErrChainBudget is wrapped by VerifyPresented's error when
// crypto/x509 gave up at its cap on signature checks rather than
// finding no path: a caller verifying more chains from the same sender
// can stop there. Over an ordered chain checked from its top down, it
// takes more configured anchors sharing one name than that cap.
var ErrChainBudget = errors.New("certchain: path building ran out of signature checks")

// signatureLimitText is how crypto/x509 reports its cap on signature
// checks per Verify; the error itself isn't exported.
const signatureLimitText = "signature check attempts limit reached"

// VerifyPresented verifies certs, a certificate chain an untrusted
// party presented leaf first (a JOSE x5c, a COSE x5chain, a reader's
// chain), against opts.Roots, under the policy this module applies to
// every presented chain it verifies with crypto/x509 (VerifyChainsAt
// adds MaxChainLength, CheckKeySize and its leaf checks; the Wallet
// Provider's androidkey and appattest verifiers, and FAPIgo's Wallet
// Attestation check, have policies of their own):
//
//   - the certificates are in their presented order (RFC 7515 §4.1.6,
//     RFC 9360 §2): each one's issuer name is the next one's subject;
//   - no two of them share a subject name or a SubjectPublicKeyInfo;
//   - the chain is anchored at one of its top two certificates: at the
//     last presented one when it is a trust anchor or is issued by one
//     and signed the one below it, if any; failing that, at the one
//     below it when that one is itself a trust anchor, whatever the
//     last one is (say, a root re-keyed under the name of the root that
//     issued that anchor), or is issued by an anchor with the last one's
//     subject and key (the last one is that anchor, re-issued or
//     cross-certified);
//   - an intermediate (any entry after the leaf) has a P-521 key, or an
//     RSA key over MaxPresentedRSABits, only when that anchor has a key
//     of that type and size;
//   - every path returned runs through the presented certificates in
//     order, up to the anchor it ends at.
//
// The first two are checked before any signature. The anchor is then
// found from the top with signature checks of configured anchors' keys
// alone, and each certificate below it is checked against the one above
// it, top down, stopping at the first that doesn't verify. A chain that
// doesn't verify costs at most one check of each configured anchor
// named as the top's issuer and one of each named as the top itself
// (two per anchor sharing a name with the top), at most one with each
// of the top two certificates' keys, and one per genuine link it
// replays below its anchor, whatever its length and keys.
// crypto/x509's path building then checks the rest (validity, name
// constraints, key usage) over certificates whose links verified, but
// for the top's, when the chain is anchored below it.
// The last presented certificate may be the anchor itself (an mdoc
// x5chain may include it). opts.Intermediates is replaced; opts.Roots
// must be set.
func VerifyPresented(certs []*x509.Certificate, opts x509.VerifyOptions) ([][]*x509.Certificate, error) {
	if opts.Roots == nil {
		return nil, errors.New("certchain: no trust anchors configured (a nil root pool would mean the system roots)")
	}
	if len(certs) == 0 {
		return nil, errors.New("certchain: certificate chain is empty")
	}
	if err := CheckPresentedOrder(certs); err != nil {
		return nil, err
	}
	if len(certs) > 1 {
		anchors, err := verifyFromTop(certs, opts)
		if err != nil {
			return nil, err
		}
		if err := checkPresentedKeys(certs, anchors); err != nil {
			return nil, err
		}
	}
	opts.Intermediates = x509.NewCertPool()
	for _, c := range certs[1:] {
		opts.Intermediates.AddCert(c)
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return nil, untrusted(err)
	}
	ordered := chains[:0]
	var extensionErr error
	for _, chain := range chains {
		if !inPresentedOrder(chain, certs) {
			continue
		}
		valid := true
		for _, c := range chain {
			if _, err := x509ext.NoRevAvail(c); err != nil {
				extensionErr = err
				valid = false
				break
			}
		}
		if valid {
			ordered = append(ordered, chain)
		}
	}
	if len(ordered) == 0 {
		if extensionErr != nil {
			return nil, extensionErr
		}
		return nil, errors.New("certchain: certificate chain verifies only through a path other than the one presented")
	}
	return ordered, nil
}

// untrusted is the error for a chain crypto/x509 didn't verify, err,
// wrapping ErrChainBudget when it gave up at its cap on signature
// checks.
func untrusted(err error) error {
	if strings.Contains(err.Error(), signatureLimitText) {
		err = fmt.Errorf("%w: %w", ErrChainBudget, err)
	}
	return fmt.Errorf("certchain: certificate chain does not verify against a trusted root: %w", err)
}

// verifyFromTop finds the trust anchor certs, an ordered chain of two
// or more, is anchored at, from its top (see VerifyPresented), then
// checks each certificate below the anchored one against the one above
// it, top down. It returns the anchors' public keys.
func verifyFromTop(certs []*x509.Certificate, opts x509.VerifyOptions) ([]any, error) {
	opts.Intermediates = nil
	n := len(certs)
	top := certs[n-1]
	// The top against the anchors alone: no signature check when it's
	// one of them, otherwise one per anchor named as its issuer. It
	// anchors the chain only if it signed the one below it.
	anchored := -1
	var anchors []any
	chains, topErr := top.Verify(opts)
	for _, chain := range chains {
		anchored = n - 1
		anchors = append(anchors, chain[len(chain)-1].PublicKey)
	}
	var linkErr error
	if anchored == n-1 {
		if err := x509sig.CertificateFrom(certs[n-2], top); err != nil {
			anchored, anchors, linkErr = -1, nil, notSignedBy(n-2, err)
		}
	}
	if anchored < 0 {
		// The one below it against the anchors alone: no signature
		// check when it's one of them, otherwise one per anchor with the
		// top's name. It's anchored when it's an anchor itself, or when
		// one with the top's key issued it.
		below, _ := certs[n-2].Verify(opts)
		for _, chain := range below {
			anchor := chain[len(chain)-1]
			if len(chain) == 1 || bytes.Equal(anchor.RawSubjectPublicKeyInfo, top.RawSubjectPublicKeyInfo) {
				anchored = n - 2
				anchors = append(anchors, anchor.PublicKey)
			}
		}
	}
	switch {
	case anchored < 0 && linkErr != nil:
		return nil, linkErr
	case anchored < 0:
		return nil, untrusted(topErr)
	}
	// Below the top, the link to it already checked, or below the
	// anchored certificate under it.
	for i := n - 3; i >= 0; i-- {
		if err := x509sig.CertificateFrom(certs[i], certs[i+1]); err != nil {
			return nil, notSignedBy(i, err)
		}
	}
	return anchors, nil
}

// notSignedBy is the error for a presented chain whose entry i isn't
// signed by entry i+1, err.
func notSignedBy(i int, err error) error {
	return fmt.Errorf("certchain: certificate chain does not verify against a trusted root: entry %d isn't signed by entry %d: %w", i, i+1, err)
}

// CheckPresentedOrder checks, without any signature check, that certs,
// a presented chain leaf first, is listed in order — each entry's
// issuer name the next one's subject — and that no two entries share a
// subject name or a SubjectPublicKeyInfo. Path building over such a
// chain has one presented candidate issuer per certificate at most.
func CheckPresentedOrder(certs []*x509.Certificate) error {
	subjects := make(map[string]int, len(certs))
	keys := make(map[string]int, len(certs))
	var prev *x509.Certificate
	for i, c := range certs {
		if c == nil {
			return fmt.Errorf("certchain: certificate chain entry %d is nil", i)
		}
		if j, dup := subjects[string(c.RawSubject)]; dup {
			return fmt.Errorf("certchain: certificate chain entries %d and %d have the same subject name", j, i)
		}
		if j, dup := keys[string(c.RawSubjectPublicKeyInfo)]; dup {
			return fmt.Errorf("certchain: certificate chain entries %d and %d have the same public key", j, i)
		}
		subjects[string(c.RawSubject)] = i
		keys[string(c.RawSubjectPublicKeyInfo)] = i
		if prev != nil && !bytes.Equal(prev.RawIssuer, c.RawSubject) {
			return fmt.Errorf("certchain: certificate chain entry %d doesn't name entry %d as its issuer: list the chain in order, leaf first", i-1, i)
		}
		prev = c
	}
	return nil
}

// checkPresentedKeys refuses an intermediate whose key is costlier to
// check signatures with than the usual ones (P-256, P-384, Ed25519,
// RSA up to MaxPresentedRSABits) unless an anchor the chain reaches
// has a key at least as costly of the same type: one of anchors, the
// keys of the anchors verifyFromTop found.
func checkPresentedKeys(certs []*x509.Certificate, anchors []any) error {
	for i, c := range certs[1:] {
		if costlyKey(c.PublicKey) && !coveredBy(c.PublicKey, anchors) {
			return fmt.Errorf("certchain: certificate chain entry %d has %s, and no trust anchor the chain reaches has one", i+1, describeKey(c.PublicKey))
		}
	}
	return nil
}

func costlyKey(pub any) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P521()
	case *rsa.PublicKey:
		return k.N.BitLen() > MaxPresentedRSABits
	}
	return false
}

// coveredBy reports whether one of anchors is a key of pub's type at
// least as costly: a P-521 key for a P-521 one, an RSA key of at least
// as many bits for an RSA one.
func coveredBy(pub any, anchors []any) bool {
	for _, a := range anchors {
		switch k := pub.(type) {
		case *ecdsa.PublicKey:
			if ak, ok := a.(*ecdsa.PublicKey); ok && ak.Curve == k.Curve {
				return true
			}
		case *rsa.PublicKey:
			if ak, ok := a.(*rsa.PublicKey); ok && ak.N.BitLen() >= k.N.BitLen() {
				return true
			}
		}
	}
	return false
}

func describeKey(pub any) string {
	if k, ok := pub.(*rsa.PublicKey); ok {
		return fmt.Sprintf("an RSA key of %d bits, over the %d allowed", k.N.BitLen(), MaxPresentedRSABits)
	}
	return "a P-521 key"
}

// inPresentedOrder reports whether chain, a verified path, runs through
// certs in their presented order until it reaches its anchor: every
// entry but the anchor is the presented certificate at its position,
// and the anchor is either the next presented one, one with the same
// subject and key, or follows the last presented one.
func inPresentedOrder(chain, certs []*x509.Certificate) bool {
	last := len(chain) - 1
	for i, c := range chain {
		switch {
		case i >= len(certs):
			return i == last
		case c.Equal(certs[i]):
		case i == last && bytes.Equal(c.RawSubject, certs[i].RawSubject) &&
			bytes.Equal(c.RawSubjectPublicKeyInfo, certs[i].RawSubjectPublicKeyInfo):
		default:
			return false
		}
	}
	return true
}
