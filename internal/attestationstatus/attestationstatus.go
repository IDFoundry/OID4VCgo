// Package attestationstatus checks an attestation's Token Status List
// "status" claim, and the claim an EUDI Wallet's carries instead, with
// the list's signer bound to the attestation's: the engine behind
// issuer.StatusListAttestationStatus (key attestations), and through it
// haip.WalletAttestationStatusList (Wallet Attestations), given the
// attestation's signer as each receives it and the error that says it's
// refused.
package attestationstatus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/statuspolicy"
	"go.idfoundry.dev/oid4vcgo/statuslist"

	"go.idfoundry.dev/oid4vcgo/internal/x509sig"
)

// Policy is how an attestation's status is checked.
type Policy struct {
	// Checker fetches and verifies the Status List Token. Its
	// Options.Issuer, IssuerKey and UnboundSigner are set from the
	// attestation by each check, so must be left unset. Its
	// Options.Age is the list's age limit, which production requires
	// set (oid4vci.MaxAge or oid4vci.AnyAge).
	Checker statuslist.Checker

	// RequireStatus refuses an attestation with neither a status claim
	// nor a Maintained one.
	RequireStatus bool

	// ListSignerUnderAttesterCA also accepts a list signed under the CA
	// that issued the attestation's signing certificate; otherwise only
	// a list signed with the attestation's own key is.
	ListSignerUnderAttesterCA bool
}

// Attestation is what a check is given of a verified attestation.
type Attestation struct {
	// Status is its "status" claim's value, decoded from JSON; HasStatus
	// says whether it has one.
	Status    any
	HasStatus bool

	// Maintained is its client_status or key_storage_status claim (EUDI
	// Wallet TS3); nil when it has none.
	Maintained *attestation.WalletUnitStatus

	// SignerKey is the key its signature verified with. Required.
	SignerKey crypto.PublicKey

	// SignerCertificates is its signer's certificate chain, leaf first
	// (holding SignerKey), with or without the trust anchor; nil when it
	// was verified by key alone.
	SignerCertificates []*x509.Certificate
}

// Validate refuses a policy that can't be used (a negative
// Options.Age among them), and under production one whose Fetcher
// may reach the deployment's own network, that hasn't decided its list
// signers' revocation or the list's age limit, or that would fetch the
// list afresh on every request. Errors name the field as Checker.
func (p Policy) Validate(production bool) error {
	return statuspolicy.Validate("Checker", p.Checker, production)
}

// Check checks a's status as p says, both of them when it has both: nil
// when it's VALID, or has no status and p doesn't require one; an error
// wrapping refused when its status isn't VALID (also wrapping the
// *statuslist.NotValidError), is missing where required, can't be read
// or, Maintained, is past its ExpiresAt; any other error when the status
// couldn't be determined and neither is refused.
func (p Policy) Check(ctx context.Context, a Attestation, refused error) error {
	if err := p.Validate(false); err != nil {
		return fmt.Errorf("attestation status: %w", err)
	}
	if a.SignerKey == nil {
		return errors.New("attestation status: the attestation's signer key is unknown, so its status list's signer can't be bound to it")
	}
	if !a.HasStatus && a.Maintained == nil {
		if p.RequireStatus {
			return fmt.Errorf("%w: the attestation carries no status claim, and one is required", refused)
		}
		return nil
	}
	var err error
	if a.HasStatus {
		if err = p.checkClaim(ctx, a, a.Status, refused); errors.Is(err, refused) {
			return err
		}
	}
	if a.Maintained == nil {
		return err
	}
	// A refusal is final, so it comes before a status that couldn't be
	// determined.
	if maintained := p.checkMaintained(ctx, a, refused); err == nil || errors.Is(maintained, refused) {
		return maintained
	}
	return err
}

// checkMaintained checks a's Maintained status.
func (p Policy) checkMaintained(ctx context.Context, a Attestation, refused error) error {
	if until := a.Maintained.ExpiresAt; until != nil && !clocks.Now(p.Checker.Options.Clock).Before(*until) {
		return fmt.Errorf("%w: the attestation's EUDI Wallet status claim: the Wallet Provider kept it up to date only until %s", refused, until.UTC().Format(time.RFC3339))
	}
	if err := p.checkClaim(ctx, a, a.Maintained.Status, refused); err != nil {
		return fmt.Errorf("EUDI Wallet status claim: %w", err)
	}
	return nil
}

// checkClaim checks status, one of a's status references.
func (p Policy) checkClaim(ctx context.Context, a Attestation, status any, refused error) error {
	claim, ok := status.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: the attestation's status claim is a %T, not an object", refused, status)
	}
	ref, err := statuslist.ParseStatusClaim(claim)
	if err != nil {
		return fmt.Errorf("%w: the attestation's status claim: %w", refused, err)
	}
	c := p.Checker
	if ca := p.issuingCA(a.SignerCertificates); ca != nil {
		c.Options.UnboundSigner = signedByKeyOrUnderCA(a.SignerKey, ca)
	} else {
		c.Options.IssuerKey = a.SignerKey
	}
	err = c.RequireValid(ctx, ref, false)
	if notValid := (*statuslist.NotValidError)(nil); errors.As(err, &notValid) {
		return fmt.Errorf("%w: %w", refused, err)
	}
	return err
}

// issuingCA is the certificate that issued chain's leaf, when p accepts
// lists signed under it and chain names it: its second certificate. A
// chain of the leaf alone names none; nor does one whose second
// certificate didn't sign the leaf.
func (p Policy) issuingCA(chain []*x509.Certificate) *x509.Certificate {
	if !p.ListSignerUnderAttesterCA || len(chain) < 2 || chain[0] == nil || chain[1] == nil {
		return nil
	}
	if x509sig.CertificateFrom(chain[0], chain[1]) != nil {
		return nil
	}
	return chain[1]
}

// signedByKeyOrUnderCA is a statuslist.VerifyOptions.UnboundSigner
// accepting a list signer that holds key, or whose verified path passes
// through ca: the same certificate, or the same CA certified again (the
// same subject and key, a renewal or cross-certificate).
func signedByKeyOrUnderCA(key crypto.PublicKey, ca *x509.Certificate) func(*x509.Certificate, [][]*x509.Certificate) error {
	isCA := func(cert *x509.Certificate) bool {
		return bytes.Equal(cert.Raw, ca.Raw) ||
			bytes.Equal(cert.RawSubject, ca.RawSubject) && bytes.Equal(cert.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo)
	}
	return func(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
		if certchain.SameKey(leaf.PublicKey, key) {
			return nil
		}
		for _, chain := range chains {
			if slices.ContainsFunc(chain, isCA) {
				return nil
			}
		}
		return fmt.Errorf("the status list's signer neither holds the attestation's key nor is under %q, the CA that issued the attestation's certificate", ca.Subject)
	}
}
