package attestation

import (
	"errors"
	"fmt"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/jwtdate"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// WalletUnitStatus is the claim an EUDI Wallet's attestations carry
// their revocation status in, from version 1.5 of its TS3 (Wallet Unit
// Attestation): a Wallet Attestation's client_status (§2.3.1), the
// status of the Wallet Instance, and a key attestation's
// key_storage_status (§2.3.2), that of the key storage.
type WalletUnitStatus struct {
	// Status is a Token Status List reference, in the shape of a status
	// claim: statuslist.ParseStatusClaim reads it.
	Status map[string]any

	// ExpiresAt is until when the Wallet Provider keeps the status up to
	// date, often long after the attestation itself expires. TS3
	// requires it; nil when absent.
	ExpiresAt *time.Time
}

// UnmarshalJSON reads the claim's value, refusing one that isn't an
// object with a status object, null included, or whose exp isn't a date.
func (s *WalletUnitStatus) UnmarshalJSON(raw []byte) error {
	var in *struct {
		Status    map[string]any `json:"status"`
		ExpiresAt *float64       `json:"exp"`
	}
	if err := strictjson.Unmarshal(raw, &in); err != nil {
		return err
	}
	if in == nil || in.Status == nil {
		return errors.New("not an object with a status object")
	}
	out := WalletUnitStatus{Status: in.Status}
	if in.ExpiresAt != nil {
		exp, err := jwtdate.FromFloat(*in.ExpiresAt)
		if err != nil {
			return fmt.Errorf("exp: %w", err)
		}
		out.ExpiresAt = &exp
	}
	*s = out
	return nil
}
