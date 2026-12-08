package issuer

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
)

// CheckSigningCertificates checks the signing leaf and intermediates of every
// credential format the issuer offers. A future time gives advance notice of
// expiry. A development signer without x5c has no certificate to check.
// Check separately configured metadata and status list signers alongside it.
func (iss *Issuer) CheckSigningCertificates(at time.Time) error {
	formats := make(map[string]bool)
	for _, c := range iss.cfg.CredentialConfigurationsSupported {
		formats[c.Format] = true
	}
	var errs []error
	for _, format := range slices.Sorted(maps.Keys(formats)) {
		if err := iss.deps.checkCredentialCertificate(format, at); err != nil {
			errs = append(errs, fmt.Errorf("issuer: %s credential signer: %w", format, err))
		}
	}
	return errors.Join(errs...)
}

func (d Dependencies) credentialSigningPeriod(format string) (*certchain.ValidityPeriod, error) {
	if format == sdjwtvc.CredentialFormat {
		s := d.SDJWTSigner
		if s.IssuerCertificate == nil {
			return nil, nil
		}
		period := certchain.SigningValidity(s.IssuerCertificate, s.IssuerIntermediates)
		return &period, nil
	}
	chain, err := d.MdocSigner.certificateChain()
	if err != nil {
		return nil, err
	}
	period := certchain.SigningValidity(chain[0], chain[1:])
	return &period, nil
}

func (d Dependencies) checkCredentialCertificate(format string, at time.Time) error {
	period, err := d.credentialSigningPeriod(format)
	if err != nil || period == nil {
		return err
	}
	return period.Check(at)
}

// checkPreparedValidity checks the signing instant and the final claims,
// including changes made by per-credential and deferred callbacks.
func (iss *Issuer) checkPreparedValidity(format string, exp *int64) error {
	period, err := iss.deps.credentialSigningPeriod(format)
	if err != nil {
		return err
	}
	if period != nil {
		if err := period.Check(iss.deps.Clock.Now()); err != nil {
			return err
		}
	}
	if iss.cfg.RequireCertificateBoundExpiry {
		if period == nil || exp == nil {
			return fmt.Errorf("issuer: %s requires a signing certificate and credential expiry", format)
		}
		if *exp > period.NotAfter().Unix() {
			return fmt.Errorf("issuer: %s credential expiry exceeds signing chain expiry %s", format, period.NotAfter().Format(time.RFC3339))
		}
	}
	return nil
}
