package issuer

import (
	"context"
	"encoding/json"
	"errors"

	"go.idfoundry.dev/fapigo/extension"
	oid4vci "go.idfoundry.dev/oid4vcgo"
)

// ConsentDatasets returns the opaque identifiers for the datasets the
// authenticated subject approved for this issuer and credential configuration.
// The deployment owns that binding and must enforce it again when loading
// each dataset at issuance. An error or an empty result denies the grant.
type ConsentDatasets func(ctx context.Context, issuerID, subject, configurationID string) ([]string, error)

// GrantAuthorizationDetails builds the openid_credential objects for an
// approved authorization-code interaction (OpenID4VCI §§5.1.1 and 6.2).
// Authenticate the subject and obtain consent to the objects, including
// their claims and extensions, before calling. Check AuthorizationResources
// and grant UndetailedScopes independently. Other RAR types require their
// own consent decision. A scope-only request produces no detail objects.
func (iss *Issuer) GrantAuthorizationDetails(ctx context.Context, subject string, requested extension.RARValues, datasets ConsentDatasets) ([]json.RawMessage, error) {
	entries, err := extension.RARGet(requested, authorizationDetailForm)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	if subject == "" || datasets == nil {
		return nil, errors.New("issuer: credential consent requires an authenticated subject and dataset selection")
	}
	details := make([]oid4vci.AuthorizationDetail, 0, len(entries))
	for _, entry := range entries {
		d := entry.Fields
		d.Type = oid4vci.AuthorizationDetailsTypeOpenIDCredential
		details = append(details, d)
	}
	if _, err := iss.requestedConfigurations(details); err != nil {
		return nil, err
	}
	granted := make([]json.RawMessage, 0, len(details))
	used := make(map[string]struct{})
	for _, d := range details {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		issuerID := iss.cfg.Issuer.String()
		if len(d.Locations) > 0 {
			d.Locations = []string{issuerID}
		}
		ids, err := datasets(ctx, issuerID, subject, d.CredentialConfigurationID)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return nil, errors.New("issuer: no credential dataset was approved")
		}
		d.CredentialIdentifiers = ids
		if err := authorizationDetailForm.Validate(d); err != nil {
			return nil, err
		}
		for _, id := range ids {
			if _, exists := used[id]; exists {
				return nil, errors.New("issuer: an identifier must name one approved dataset")
			}
			used[id] = struct{}{}
		}
		raw, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		granted = append(granted, raw)
	}
	return granted, nil
}
