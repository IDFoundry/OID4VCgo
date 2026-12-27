package issuer_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/storage"
)

// An offer by reference is stored under a digest of its reference, which
// only the wallet's link carries: neither the reference in the store nor
// the store's key at the endpoint finds it, and another Credential Issuer
// sharing the store doesn't serve it.
func TestOfferStorageKeepsNoReference(t *testing.T) {
	ctx := t.Context()
	offers := newFakeCredentialOfferStore()
	issuerWith := func(edit func(*issuer.Config)) *issuer.Issuer {
		return newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
			deps.CredentialOffers, deps.OfferStorageKeys = offers, [][]byte{[]byte("0123456789abcdefghijklmnopqrstuv")}
			edit(cfg)
		}).iss
	}
	iss := issuerWith(func(*issuer.Config) {})
	other := issuerWith(func(cfg *issuer.Config) { cfg.Issuer = mustIssuerURL(t, "https://other-issuer.example") })
	result, err := iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		TxCode: "028741", Subject: "holder", Lifetime: time.Minute, ByReference: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := issuer.CredentialOfferStoreKey(result.Reference)
	if _, err := offers.Get(ctx, result.Reference); err == nil {
		t.Error("the offer is stored under its reference")
	}
	if stored, err := offers.Get(ctx, key); err != nil || stored.Reference != key {
		t.Errorf("the offer under its derived key = %q, %v", stored.Reference, err)
	}
	if _, err := iss.GetCredentialOffer(ctx, result.Reference); err != nil {
		t.Errorf("GetCredentialOffer with the reference: %v", err)
	}
	if _, err := iss.GetCredentialOffer(ctx, key); err == nil {
		t.Error("GetCredentialOffer took the store's key for a reference")
	}
	if _, err := other.GetCredentialOffer(ctx, result.Reference); err == nil {
		t.Error("another Credential Issuer sharing the store served the offer")
	}
}

func TestOfferStorageFIPSOnly(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("requires GODEBUG=fips140=only")
	}
	f := newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
		cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
		deps.OfferStorageKeys, deps.NonceKeys = nil, nil
	})
	_, err := f.iss.RedeemPreAuthorizedCode(t.Context(), issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: "unknown", TxCode: "028741",
		Verified: &issuer.VerifiedTokenRequest{ClientID: "wallet", DPoPThumbprint: "test-key"},
	})
	if !errors.Is(err, issuer.ErrPreAuthorizedCodeUnknown) {
		t.Fatalf("unknown code without offer storage keys: %v", err)
	}
}

func TestOfferStorageKeyRotation(t *testing.T) {
	ctx := t.Context()
	old := []byte("0123456789abcdefghijklmnopqrstuv")
	next := []byte("another high entropy test value!")
	codes := newFakePreAuthorizedCodeStore()
	offers := newFakeCredentialOfferStore()
	replica := func(keys ...[]byte) *issuer.Issuer {
		return newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
			cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
			deps.CredentialOffers, deps.PreAuthorizedCodes = offers, codes
			deps.OfferStorageKeys = keys
		}).iss
	}
	first, second := replica(old, next), replica(next, old)
	req := issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		TxCode: "028741", Subject: "holder", Lifetime: time.Minute, ByReference: true,
	}
	result, err := first.CreatePreAuthorizedOffer(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	code := result.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode
	unkeyed := hmac.New(sha256.New, []byte(code))
	unkeyed.Write([]byte(req.TxCode))
	for _, record := range codes.issued {
		if record.TxCodeHash == "" || record.TxCodeHash == base64.RawURLEncoding.EncodeToString(unkeyed.Sum(nil)) {
			t.Fatal("protected store kept a Transaction Code verifier derivable from the public code")
		}
	}
	tokenReq := issuer.ExchangePreAuthorizedCodeRequest{PreAuthorizedCode: code, TxCode: "123456", Verified: &issuer.VerifiedTokenRequest{ClientID: "wallet", DPoPThumbprint: "test-key"}}
	_, err = second.RedeemPreAuthorizedCode(ctx, tokenReq)
	if !errors.Is(err, issuer.ErrWrongTxCode) {
		t.Fatalf("wrong Transaction Code during rotation: %v", err)
	}
	for _, guesses := range codes.attempts {
		if guesses != 1 {
			t.Fatalf("one submission counted as %d attempts", guesses)
		}
	}
	if err := second.RevokeCredentialOffer(ctx, result.Reference); err != nil {
		t.Fatal(err)
	}
	tokenReq.TxCode = req.TxCode
	if _, err := first.RedeemPreAuthorizedCode(ctx, tokenReq); err == nil {
		t.Fatal("redeemed after cancellation across rotated keys")
	}
}

func TestOfferStorageConfiguration(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	for _, keys := range [][][]byte{nil, {[]byte("short")}, {bytes.Repeat([]byte{'x'}, 32)}, make([][]byte, issuer.MaxNonceKeys+1)} {
		deps.OfferStorageKeys = keys
		if _, err := issuer.New(cfg, deps); err == nil {
			t.Fatal("accepted unusable production offer keys")
		}
	}
	deps.OfferStorageKeys = [][]byte{[]byte("0123456789abcdefghijklmnopqrstuv")}
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("production issuer with an offer storage key: %v", err)
	}
	cfg.Assurance, deps.OfferStorageKeys = issuer.AssuranceDevelopment, nil
	if _, err := issuer.New(cfg, deps); err != nil {
		t.Fatalf("development issuer without offer storage keys: %v", err)
	}
}

func TestOfferStorageDerivedKeysAcrossReplicas(t *testing.T) {
	key := []byte("0123456789abcdefghijklmnopqrstuv")
	codes := newFakePreAuthorizedCodeStore()
	replica := func(dedicated bool) *issuer.Issuer {
		return newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, d *issuer.Dependencies) {
			cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
			d.PreAuthorizedCodes, d.Nonces, d.NonceKeys = codes, storage.NewNonceStore(), [][]byte{key}
			if dedicated {
				d.OfferStorageKeys = [][]byte{key}
			}
		}).iss
	}
	ctx := t.Context()
	offer, err := replica(false).CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		TxCode: "028741", Subject: "holder", Lifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: offer.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode, TxCode: "028741",
		Verified: &issuer.VerifiedTokenRequest{ClientID: "wallet", DPoPThumbprint: "test-key"},
	}
	if _, err := replica(true).RedeemPreAuthorizedCode(ctx, req); !errors.Is(err, issuer.ErrPreAuthorizedCodeUnknown) {
		t.Fatalf("direct nonce secret opened an offer protected with its derived key: %v", err)
	}
	if _, err := replica(false).RedeemPreAuthorizedCode(ctx, req); err != nil {
		t.Fatalf("replica with shared nonce keys: %v", err)
	}
}

func TestOfferStorageFailedWriteRetiresCode(t *testing.T) {
	offers := newFakeCredentialOfferStore()
	offers.storeErr = errors.New("offer write failed")
	f := newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, d *issuer.Dependencies) {
		cfg.Limits.CredentialOfferLifetime = time.Hour
		d.CredentialOffers = offers
		d.OfferStorageKeys = [][]byte{[]byte("0123456789abcdefghijklmnopqrstuv")}
	})
	_, err := f.iss.CreatePreAuthorizedOffer(t.Context(), issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder", Lifetime: time.Minute, ByReference: true,
	})
	if !errors.Is(err, offers.storeErr) || len(f.codes.issued) != 0 {
		t.Fatalf("failed offer write left %d codes: %v", len(f.codes.issued), err)
	}
}

type cancelAfterOfferWrite struct {
	*fakeCredentialOfferStore
	cancel context.CancelFunc
}

func (s cancelAfterOfferWrite) Store(ctx context.Context, record issuer.CredentialOfferRecord) error {
	if err := s.fakeCredentialOfferStore.Store(ctx, record); err != nil {
		return err
	}
	s.cancel()
	return ctx.Err()
}

type cleanupCodeStore struct {
	*fakePreAuthorizedCodeStore
	invalidations int
}

func (s *cleanupCodeStore) Invalidate(ctx context.Context, key string) error {
	s.invalidations++
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("code cleanup needs a deadline")
	}
	return s.fakePreAuthorizedCodeStore.Invalidate(ctx, key)
}

func TestCancelledOfferPublicationRetiresOnlyItsStoredCode(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	codes := &cleanupCodeStore{fakePreAuthorizedCodeStore: newFakePreAuthorizedCodeStore()}
	offers := cancelAfterOfferWrite{newFakeCredentialOfferStore(), cancel}
	f := newPreAuthorizedCodeFixtureWith(t, func(_ *issuer.Config, d *issuer.Dependencies) {
		d.CredentialOffers, d.PreAuthorizedCodes = offers, codes
		d.OfferStorageKeys = [][]byte{[]byte("0123456789abcdefghijklmnopqrstuv"), []byte("another high entropy test value!")}
	})
	_, err := f.iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder", Lifetime: time.Minute, ByReference: true,
	})
	if !errors.Is(err, context.Canceled) || len(offers.records) != 1 || codes.invalidations != 1 || len(codes.issued) != 0 {
		t.Fatalf("canceled publication: %d offers, %d invalidations, %d grants, err %v", len(offers.records), codes.invalidations, len(codes.issued), err)
	}
}
