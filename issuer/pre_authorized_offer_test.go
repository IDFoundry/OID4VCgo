package issuer_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func TestPreAuthorizedOfferPolicy(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	cfg.RequireExactPreAuthorizedGrants = true
	cfg.Limits.MaxNoTxCodeLifetime = time.Minute
	other := cfg.CredentialConfigurationsSupported["IdentityCredential"]
	other.VCT += "-other"
	cfg.CredentialConfigurationsSupported["OtherIdentity"] = other
	iss := newTestIssuer(t, cfg, deps)
	req := issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Subject: "holder",
		CredentialIdentifiers: true, NoTxCode: true, Lifetime: time.Minute, ByReference: true,
	}
	ctx := t.Context()
	for _, scope := range []string{other.Scope, "unrelated"} {
		req.Scopes = []string{scope}
		if _, err := iss.CreatePreAuthorizedOffer(ctx, req); err == nil || !strings.Contains(err.Error(), "scope") {
			t.Errorf("scope %q: %v", scope, err)
		}
	}
	req.Scopes = nil
	req.Lifetime += time.Nanosecond
	if _, err := iss.CreatePreAuthorizedOffer(ctx, req); err == nil || !strings.Contains(err.Error(), "lifetime") {
		t.Fatalf("above PIN-less maximum: %v", err)
	}
	req.Lifetime = time.Minute
	before := time.Now()
	offer, err := iss.CreatePreAuthorizedOffer(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	row, err := deps.CredentialOffers.Get(ctx, issuer.CredentialOfferStoreKey(offer.Reference))
	if err != nil || row.ExpiresAt.Before(before.Add(req.Lifetime)) || row.ExpiresAt.After(time.Now().Add(req.Lifetime)) {
		t.Fatalf("reference expiry %v, error %v", row.ExpiresAt, err)
	}
	result, err := iss.RedeemPreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: offer.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode,
		Verified:          &issuer.VerifiedTokenRequest{ClientID: "wallet", DPoPThumbprint: "key"},
	})
	if err != nil || len(result.Scope) != 0 || len(result.AuthorizationDetails) != 1 ||
		result.AuthorizationDetails[0].CredentialConfigurationID != "IdentityCredential" {
		t.Fatalf("redeemed offer returned scopes %v, details %v, error %v", result.Scope, result.AuthorizationDetails, err)
	}
	req.CredentialConfigurationIDs = append(req.CredentialConfigurationIDs, "OtherIdentity")
	req.Scopes = []string{other.Scope}
	req.NoTxCode, req.TxCode, req.Lifetime = false, "123456", time.Hour
	if _, err := iss.CreatePreAuthorizedOffer(ctx, req); err != nil {
		t.Fatalf("both shared-scope configurations with a transaction code: %v", err)
	}
	cfg.Limits.MaxNoTxCodeLifetime = -time.Second
	if _, err := issuer.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "max_no_tx_code_lifetime") {
		t.Errorf("negative maximum: %v", err)
	}
}

func TestGenerateTxCode(t *testing.T) {
	deps := validDependencies(t)
	// A six-digit draw must reject 1,000,000, then retain the leading zeroes of 7.
	deps.Random = bytes.NewReader([]byte{0x0f, 0x42, 0x40, 0, 0, 7, 9})
	iss := newTestIssuer(t, validConfig(t), deps)
	if code, err := iss.GenerateTxCode(6); err != nil || code != "000007" {
		t.Fatalf("GenerateTxCode(6) = %q, %v", code, err)
	}
	if code, err := iss.GenerateTxCode(1); err != nil || code != "9" {
		t.Fatalf("GenerateTxCode(1) = %q, %v", code, err)
	}
	deps.Random = errReader{}
	iss = newTestIssuer(t, validConfig(t), deps)
	if code, err := iss.GenerateTxCode(6); code != "" || !errors.Is(err, errReadFailed) {
		t.Errorf("entropy failure returned %q, %v", code, err)
	}
	for _, digits := range []int{-1, 0, 19} {
		if _, err := iss.GenerateTxCode(digits); err == nil || errors.Is(err, errReadFailed) {
			t.Errorf("GenerateTxCode(%d) should reject the length before reading randomness", digits)
		}
	}
}

func TestGenerateTxCode_Production(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	iss := newTestIssuer(t, cfg, deps)
	if _, err := iss.GenerateTxCode(issuer.MinProductionTxCodeLength - 1); err == nil {
		t.Fatal("accepted a short production Transaction Code")
	}
	for _, digits := range []int{issuer.MinProductionTxCodeLength, 18} {
		code, err := iss.GenerateTxCode(digits)
		if err != nil || len(code) != digits || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("GenerateTxCode(%d) returned a non-numeric code, a wrong length, or error %v", digits, err)
		}
		result, err := iss.CreatePreAuthorizedOffer(t.Context(), issuer.CreatePreAuthorizedOfferRequest{
			CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
			Subject: "holder-1", TxCode: code, Lifetime: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		grant := result.Offer.Grants.PreAuthorizedCode
		hint := grant.TxCode
		if hint == nil || hint.Length != digits || hint.InputMode != oid4vci.TxCodeInputModeNumeric {
			t.Fatalf("unexpected Transaction Code hint: %+v", hint)
		}
		_, err = iss.RedeemPreAuthorizedCode(t.Context(), issuer.ExchangePreAuthorizedCodeRequest{
			PreAuthorizedCode: grant.PreAuthorizedCode, TxCode: code,
			Verified: &issuer.VerifiedTokenRequest{ClientID: "wallet-1", DPoPThumbprint: "jkt-1"},
		})
		if err != nil {
			t.Fatalf("redeem with the generated Transaction Code: %v", err)
		}
	}
}

func TestRevokeCredentialOffer(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	iss := newTestIssuer(t, cfg, deps)
	ctx := t.Context()
	result, err := iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder-1", TxCode: "482193", Lifetime: 5 * time.Minute, ByReference: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fetched, err := iss.GetCredentialOffer(ctx, result.Reference)
	if err != nil {
		t.Fatal(err)
	}
	otherCfg := cfg
	otherCfg.Issuer = mustIssuerURL(t, "https://another-issuer.example")
	other := newTestIssuer(t, otherCfg, deps)
	if err := other.RevokeCredentialOffer(ctx, result.Reference); err == nil {
		t.Fatal("accepted cancellation by another issuer sharing the stores")
	}
	for range 2 {
		if err := iss.RevokeCredentialOffer(ctx, result.Reference); err != nil {
			t.Fatalf("revoke retained offer: %v", err)
		}
	}
	if _, err := iss.GetCredentialOffer(ctx, result.Reference); err != nil {
		t.Fatalf("repeat fetch of the stored offer: %v", err)
	}
	_, err = iss.RedeemPreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: fetched.Grants.PreAuthorizedCode.PreAuthorizedCode, TxCode: "482193",
		Verified: &issuer.VerifiedTokenRequest{ClientID: "wallet-1", DPoPThumbprint: "jkt-1"},
	})
	requireIssuerErrorCode(t, err, issuer.ErrorInvalidGrant)
}

func TestRevokeCredentialOffer_AfterFetchWindow(t *testing.T) {
	clock := &mutableClock{now: time.Now()}
	f := newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
		cfg.Limits.CredentialOfferLifetime = time.Minute
		deps.Clock = clock
	})
	ctx := t.Context()
	result, err := f.iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder-1", TxCode: "482193", Lifetime: 5 * time.Minute, ByReference: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(2 * time.Minute)
	if _, err := f.iss.GetCredentialOffer(ctx, result.Reference); err == nil {
		t.Fatal("offer should have expired")
	}
	f.codes.invalidateErr = errors.New("code store unavailable")
	if err := f.iss.RevokeCredentialOffer(ctx, result.Reference); !errors.Is(err, f.codes.invalidateErr) {
		t.Fatalf("revoke during a store outage: %v", err)
	}
	f.codes.invalidateErr = nil
	if err := f.iss.RevokeCredentialOffer(ctx, result.Reference); err != nil {
		t.Fatalf("revoke retained offer: %v", err)
	}
	_, err = f.iss.ExchangePreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: result.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode, TxCode: "482193",
		Verified: anonymousTokenRequest(),
	})
	requireIssuerErrorCode(t, err, issuer.ErrorInvalidGrant)
}

func TestRevokeCredentialOffer_RequiresAPreAuthorizedOffer(t *testing.T) {
	f := newPreAuthorizedCodeFixture(t)
	ctx := t.Context()
	for _, grants := range []*oid4vci.Grants{
		nil,
		{AuthorizationCode: &oid4vci.GrantAuthorizationCode{}},
		{AuthorizationCode: &oid4vci.GrantAuthorizationCode{}, PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "test-code"}},
	} {
		result, err := f.iss.CreateCredentialOffer(ctx, issuer.CreateCredentialOfferRequest{
			CredentialConfigurationIDs: []string{"IdentityCredential"}, Grants: grants, ByReference: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.iss.RevokeCredentialOffer(ctx, result.Reference); err == nil {
			t.Error("reported successful cancellation for an unsupported grant")
		}
	}
	if err := f.iss.RevokeCredentialOffer(ctx, ""); err == nil {
		t.Error("reported successful cancellation without a reference")
	}
	if err := f.iss.RevokeCredentialOffer(ctx, "unknown-reference"); !errors.Is(err, errCredentialOfferNotFound) {
		t.Errorf("unknown offer: got %v, want the store's error", err)
	}
	withoutCodes := newTestIssuer(t, validConfig(t), validDependencies(t))
	if err := withoutCodes.RevokeCredentialOffer(ctx, "ref"); err == nil {
		t.Error("reported successful cancellation without a code store")
	}
}

// The offer's tx_code comes from the stored record's Transaction Code,
// so the PIN the Wallet asks for is the one redemption checks; the code
// is generated, 256 bits.
func TestCreatePreAuthorizedOffer(t *testing.T) {
	f := newPreAuthorizedCodeFixtureWith(t, func(cfg *issuer.Config, deps *issuer.Dependencies) {
		cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	})
	ctx := context.Background()
	verified := &issuer.VerifiedTokenRequest{ClientID: "wallet-1", DPoPThumbprint: "jkt-1"}

	result, err := f.iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		CredentialIdentifiers: true, Subject: "holder-1", TxCode: "4821", TxCodeDescription: "sent by SMS",
		Lifetime: time.Minute,
	})
	if err != nil {
		t.Fatalf("CreatePreAuthorizedOffer: %v", err)
	}
	grant := result.Offer.Grants.PreAuthorizedCode
	if grant == nil || len(grant.PreAuthorizedCode) != 43 {
		t.Fatalf("grant = %+v, want a 256-bit code", grant)
	}
	if tx := grant.TxCode; tx == nil || tx.InputMode != oid4vci.TxCodeInputModeNumeric || tx.Length != 4 || tx.Description != "sent by SMS" {
		t.Errorf("tx_code = %+v, want numeric, 4 digits, the description", tx)
	}
	if result.URI == "" {
		t.Error("no offer URI")
	}
	redeem := func(code, txCode string) (issuer.RedeemedPreAuthorizedCode, error) {
		return f.iss.RedeemPreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{PreAuthorizedCode: code, TxCode: txCode, Verified: verified})
	}
	if _, err := redeem(grant.PreAuthorizedCode, ""); err == nil {
		t.Error("redeemed without the Transaction Code the offer asks for")
	}
	got, err := redeem(grant.PreAuthorizedCode, "4821")
	if err != nil {
		t.Fatalf("redeem with the Transaction Code: %v", err)
	}
	if got.Subject != "holder-1" || len(got.AuthorizationDetails) != 1 || got.Scope[0] != "identity_credential" {
		t.Errorf("redeemed %+v", got)
	}

	// Without a Transaction Code the offer has no tx_code object, and
	// the code redeems without one.
	plain, err := f.iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Subject: "holder-2", Lifetime: time.Minute,
	})
	if err != nil || plain.Offer.Grants.PreAuthorizedCode.TxCode != nil {
		t.Fatalf("offer without a Transaction Code = %+v, %v", plain.Offer.Grants, err)
	}
	if _, err := redeem(plain.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode, ""); err != nil {
		t.Errorf("redeem without a Transaction Code: %v", err)
	}
	if text, err := f.iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Subject: "holder-3", TxCode: "ab12", Lifetime: time.Minute,
	}); err != nil || text.Offer.Grants.PreAuthorizedCode.TxCode.InputMode != oid4vci.TxCodeInputModeText {
		t.Errorf("an alphanumeric Transaction Code: %+v, %v", text.Offer.Grants, err)
	}

	for name, req := range map[string]issuer.CreatePreAuthorizedOfferRequest{
		"no configurations":           {Lifetime: time.Minute},
		"no lifetime":                 {CredentialConfigurationIDs: []string{"IdentityCredential"}},
		"description without tx_code": {CredentialConfigurationIDs: []string{"IdentityCredential"}, Lifetime: time.Minute, TxCodeDescription: "x"},
		"unknown configuration":       {CredentialConfigurationIDs: []string{"Nope"}, Lifetime: time.Minute},
		// Every holder redeemed without one would share sub "".
		"no subject": {CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Lifetime: time.Minute},
		// The code would be spent, and every Credential Request refused.
		"grants nothing it offers": {CredentialConfigurationIDs: []string{"IdentityCredential"}, Subject: "holder-1", Lifetime: time.Minute},
	} {
		if _, err := f.iss.CreatePreAuthorizedOffer(ctx, req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Under production, a pre-authorized code grant goes through
// CreatePreAuthorizedOffer, so the offer's tx_code and the stored
// record's can't disagree; CreateCredentialOffer refuses one.
func TestCreateCredentialOffer_ProductionRefusesPreAuthorizedGrant(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	iss, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	_, err = iss.CreateCredentialOffer(ctx, issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		Grants: &oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
			PreAuthorizedCode: "caller-code", TxCode: &oid4vci.TxCode{InputMode: oid4vci.TxCodeInputModeNumeric, Length: 4},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "CreatePreAuthorizedOffer") {
		t.Errorf("CreateCredentialOffer with a pre-authorized grant under production: %v, want refused", err)
	}
	if _, err := iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder-1", TxCode: "482193", Lifetime: time.Minute,
	}); err != nil {
		t.Errorf("CreatePreAuthorizedOffer under production: %v", err)
	}
	// Under production, a Transaction Code too short to resist
	// guessing, or a code living longer than a week, is refused.
	for name, req := range map[string]issuer.CreatePreAuthorizedOfferRequest{
		"a 4-digit tx_code":  {CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Subject: "holder-1", TxCode: "4821", Lifetime: time.Minute},
		"a month's lifetime": {CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Subject: "holder-1", TxCode: "482193", Lifetime: 30 * 24 * time.Hour},
		// AnonymousPreAuthorizedCode authenticates no client: whoever
		// sees an offer without a Transaction Code redeems it.
		"no tx_code, anonymously redeemed": {CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Subject: "holder-1", Lifetime: time.Minute},
		"no_tx_code with a tx_code":        {CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"}, Subject: "holder-1", TxCode: "482193", NoTxCode: true, Lifetime: time.Minute},
	} {
		if _, err := iss.CreatePreAuthorizedOffer(ctx, req); err == nil {
			t.Errorf("%s under production: accepted", name)
		}
	}
	if _, err := iss.CreatePreAuthorizedOffer(ctx, issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder-1", NoTxCode: true, Lifetime: time.Minute,
	}); err != nil {
		t.Errorf("CreatePreAuthorizedOffer declaring no_tx_code under production: %v", err)
	}
	if _, err := iss.CreateCredentialOffer(ctx, issuer.CreateCredentialOfferRequest{CredentialConfigurationIDs: []string{"IdentityCredential"}}); err != nil {
		t.Errorf("CreateCredentialOffer without a pre-authorized grant: %v", err)
	}
	// IssuePreAuthorizedCode, for a code the caller made itself, is
	// refused likewise.
	err = iss.IssuePreAuthorizedCode(ctx, "caller-code", "482193", issuer.PreAuthorizedCodeRecord{ExpiresAt: time.Now().Add(time.Minute)})
	if err == nil || !strings.Contains(err.Error(), "CreatePreAuthorizedOffer") {
		t.Errorf("IssuePreAuthorizedCode under production: %v, want refused", err)
	}
}

func TestCreatePreAuthorizedOffer_VerifiedProductionTxCodeChoice(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	iss := newTestIssuer(t, cfg, deps)
	for _, tc := range []struct {
		name        string
		byReference bool
	}{{"by value", false}, {"by reference", true}} {
		t.Run(tc.name, func(t *testing.T) {
			req := issuer.CreatePreAuthorizedOfferRequest{
				CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
				Subject: "holder-1", Lifetime: time.Minute, ByReference: tc.byReference,
			}
			if _, err := iss.CreatePreAuthorizedOffer(t.Context(), req); err == nil || !strings.Contains(err.Error(), "no_tx_code") {
				t.Fatalf("omitted choice: got %v, want a transaction-code choice error", err)
			}
			req.NoTxCode = true
			result, err := iss.CreatePreAuthorizedOffer(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			grant := result.Offer.Grants.PreAuthorizedCode
			if grant.TxCode != nil {
				t.Fatal("offer with an explicit waiver requested a transaction code")
			}
			_, err = iss.RedeemPreAuthorizedCode(t.Context(), issuer.ExchangePreAuthorizedCodeRequest{
				PreAuthorizedCode: grant.PreAuthorizedCode,
				Verified:          &issuer.VerifiedTokenRequest{ClientID: "wallet-1", DPoPThumbprint: "jkt-1"},
			})
			if err != nil {
				t.Fatalf("redeem offer with explicit waiver: %v", err)
			}
		})
	}
}

func TestVerifiedProductionRedeemsOutstandingOfferWithoutTxCode(t *testing.T) {
	cfg, deps := preAuthorizedCodeProductionConfig(t)
	cfg.PreAuthorizedCodeClientAuthentication = issuer.VerifiedPreAuthorizedCode{}
	updated := newTestIssuer(t, cfg, deps)
	// The development writer accepts the same implicit choice as v0.95.0
	// and uses the same issuer identity, storage keys and persistence format.
	cfg.Assurance = issuer.AssuranceDevelopment
	writer := newTestIssuer(t, cfg, deps)
	result, err := writer.CreatePreAuthorizedOffer(t.Context(), issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder-1", Lifetime: time.Minute, ByReference: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	offer, err := updated.GetCredentialOffer(t.Context(), result.Reference)
	if err != nil {
		t.Fatalf("fetch outstanding offer: %v", err)
	}
	got, err := updated.RedeemPreAuthorizedCode(t.Context(), issuer.ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: offer.Grants.PreAuthorizedCode.PreAuthorizedCode,
		Verified:          &issuer.VerifiedTokenRequest{ClientID: "wallet-1", DPoPThumbprint: "jkt-1"},
	})
	if err != nil || got.Subject != "holder-1" {
		t.Fatalf("redeem outstanding offer: subject %q, error %v", got.Subject, err)
	}
}

// The store holds neither a code nor its Transaction Code, only their
// hashes: what it holds redeems nothing, and the code still redeems
// with its PIN.
func TestPreAuthorizedCodeStoreHoldsHashesOnly(t *testing.T) {
	f := newVerifiedPreAuthorizedCodeFixture(t, nil)
	result, err := f.iss.CreatePreAuthorizedOffer(context.Background(), issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "holder-1", TxCode: "482193", Lifetime: time.Minute,
	})
	if err != nil {
		t.Fatalf("CreatePreAuthorizedOffer: %v", err)
	}
	code := result.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode

	f.codes.mu.Lock()
	var key string
	for k, record := range f.codes.issued {
		key = k
		if strings.Contains(k, code) {
			t.Errorf("store key %q holds the code", k)
		}
		if record.TxCodeHash == "" || strings.Contains(record.TxCodeHash, "482193") {
			t.Errorf("TxCodeHash = %q, want a hash of the Transaction Code", record.TxCodeHash)
		}
	}
	f.codes.mu.Unlock()
	if key == "" {
		t.Fatal("nothing stored")
	}

	if _, err := redeemVerified(f, key, "482193", nil); err == nil {
		t.Error("the store's key redeemed the code")
	}
	if _, err := redeemVerified(f, code, "000000", nil); err == nil {
		t.Error("a wrong Transaction Code redeemed the code")
	}
	if _, err := redeemVerified(f, code, "482193", nil); err != nil {
		t.Errorf("redeem with the Transaction Code: %v", err)
	}
}
