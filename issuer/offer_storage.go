package issuer

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
)

// LegacyOfferStorage controls the transition from the v0.93.0 storage format.
// Set the same absolute ReadUntil on every replica. It covers the longest
// outstanding offer or code lifetime after the last legacy write. During
// deployment to the first generation of readers, also set Write. Clear Write
// once every replica can read the protected format.
type LegacyOfferStorage struct {
	ReadUntil time.Time
	Write     bool
}

func configureOfferStorage(cfg Config, deps *Dependencies) error {
	if legacy := deps.LegacyOfferStorage; legacy != nil {
		if legacy.ReadUntil.IsZero() {
			return errors.New("issuer: dependencies: legacy_offer_storage needs an absolute read deadline")
		}
		clone := *legacy
		deps.LegacyOfferStorage = &clone
	}
	keys := deps.OfferStorageKeys
	fromNonce := len(keys) == 0 && deps.PreAuthorizedCodes != nil
	if fromNonce {
		keys = deps.NonceKeys
	}
	if deps.PreAuthorizedCodes != nil && len(keys) == 0 && (cfg.Assurance == AssuranceProduction || deps.LegacyOfferStorage != nil) {
		return errors.New("issuer: dependencies: pre_authorized_codes requires offer_storage_keys or nonce_keys for production and for legacy storage migration; configure offer_storage_keys explicitly with nonce_macs")
	}
	if len(keys) > MaxNonceKeys {
		return fmt.Errorf("issuer: dependencies: offer storage accepts at most %d keys", MaxNonceKeys)
	}
	deps.OfferStorageKeys = make([][]byte, len(keys))
	for i, key := range keys {
		if len(key) < MinNonceKeyBytes {
			return fmt.Errorf("issuer: dependencies: offer storage key %d needs at least %d random bytes", i, MinNonceKeyBytes)
		}
		if cfg.Assurance == AssuranceProduction && assurancecheck.RandomKey(key) != nil {
			return fmt.Errorf("issuer: dependencies: offer storage key %d must contain random bytes", i)
		}
		if fromNonce {
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte("oid4vcgo/issuer/offer-storage-key/v1"))
			deps.OfferStorageKeys[i] = mac.Sum(nil)
		} else {
			deps.OfferStorageKeys[i] = bytes.Clone(key)
		}
	}
	return nil
}

func (iss *Issuer) legacyOfferReads() bool {
	legacy := iss.deps.LegacyOfferStorage
	return legacy != nil && iss.deps.Clock.Now().Before(legacy.ReadUntil)
}

func (iss *Issuer) legacyOfferWrite(expiresAt time.Time) (bool, error) {
	if !iss.legacyOfferReads() || !iss.deps.LegacyOfferStorage.Write {
		return false, nil
	}
	if expiresAt.After(iss.deps.LegacyOfferStorage.ReadUntil) {
		return false, errors.New("issuer: legacy offer or code would outlive its migration read deadline")
	}
	return true, nil
}

// CredentialOfferStoreKey derives the key a protected CredentialOfferStore
// record uses from the bearer reference returned to the issuer application.
// Operator tools can use it to address the record directly.
func CredentialOfferStoreKey(reference string) string {
	sum := sha256.Sum256([]byte("oid4vcgo/issuer/credential-offer/v1\x00" + reference))
	return "offer:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

func (iss *Issuer) storedOffer(ctx context.Context, reference string) (CredentialOfferRecord, error) {
	store := iss.deps.CredentialOffers
	record, err := store.Get(ctx, CredentialOfferStoreKey(reference))
	if err != nil {
		if !iss.legacyOfferReads() || ctx.Err() != nil || !validOfferReference(reference) {
			return CredentialOfferRecord{}, err
		}
		// The original store contract has no sentinel for an unknown offer.
		// Preserve both errors if neither lookup succeeds during the migration.
		var legacyErr error
		record, legacyErr = store.Get(ctx, reference)
		if legacyErr != nil {
			return CredentialOfferRecord{}, errors.Join(err, legacyErr)
		}
	}
	if record.Offer.CredentialIssuer != iss.storeOwner() {
		return CredentialOfferRecord{}, errors.New("offer does not belong to this issuer")
	}
	return record, nil
}

func validOfferReference(reference string) bool {
	if len(reference) != base64.RawURLEncoding.EncodedLen(credentialOfferReferenceEntropyBytes) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(reference)
	return err == nil && len(decoded) == credentialOfferReferenceEntropyBytes
}

func offerMAC(key []byte, purpose, owner, code, txCode string) string {
	mac := hmac.New(sha256.New, key)
	for _, part := range []string{purpose, owner, code, txCode} {
		_, _ = fmt.Fprintf(mac, "%d:%s", len(part), part)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Separate lookup keys select the verifier format before the store compares
// a PIN. Each submission can increment at most one row's attempt count.
func (iss *Issuer) offerCodeKeys(secret []byte, asID, code, txCode string) (string, string, error) {
	owner := iss.storeOwner()
	resolved := iss.authorizationServerID(asID)
	if resolved == "" {
		return "", "", ErrPreAuthorizedCodeUnknown
	}
	// Isolate retry counts as well as successful redemption when several
	// authorization servers use the same issuer and store. URLs have no NUL.
	if len(iss.cfg.AuthorizationServers) > 1 {
		owner += "\x00" + resolved
	}
	if len(secret) == 0 {
		// Production-generated legacy codes are 43 bytes. Go's FIPS-only
		// mode requires an HMAC key of at least 112 bits.
		if txCode != "" && len(code) < 14 && fips140.Enforced() {
			return "", "", ErrPreAuthorizedCodeUnknown
		}
		return preAuthorizedCodeKey(owner, code), txCodeHash(code, txCode), nil
	}
	key := offerMAC(secret, "pre-authorized-code/v1", owner, code, "")
	if txCode == "" {
		return key, "", nil
	}
	return key, offerMAC(secret, "transaction-code/v1", owner, code, txCode), nil
}

func (iss *Issuer) offerReadKeys() [][]byte {
	keys := iss.deps.OfferStorageKeys
	if len(keys) == 0 || iss.legacyOfferReads() {
		return append(slices.Clip(keys), nil)
	}
	return keys
}

func (iss *Issuer) consumeOfferCode(ctx context.Context, asID, code, txCode string, accept func(PreAuthorizedCodeRecord) error) (PreAuthorizedCodeRecord, int, string, error) {
	for _, secret := range iss.offerReadKeys() {
		key, verifier, err := iss.offerCodeKeys(secret, asID, code, txCode)
		if err != nil {
			return PreAuthorizedCodeRecord{}, 0, "", err
		}
		found := false
		record, attempts, err := iss.deps.PreAuthorizedCodes.Consume(ctx, key, verifier, iss.cfg.Limits.MaxTxCodeAttempts, func(r PreAuthorizedCodeRecord) error {
			found = true
			return accept(r)
		})
		if found || !errors.Is(err, ErrPreAuthorizedCodeUnknown) {
			return record, attempts, key, err
		}
	}
	return PreAuthorizedCodeRecord{}, 0, "", ErrPreAuthorizedCodeUnknown
}

func (iss *Issuer) invalidateOfferCode(ctx context.Context, asID, code string) error {
	var failures []error
	for _, secret := range iss.offerReadKeys() {
		key, _, err := iss.offerCodeKeys(secret, asID, code, "")
		if err == nil {
			err = iss.deps.PreAuthorizedCodes.Invalidate(ctx, key)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
