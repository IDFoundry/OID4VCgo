package issuertest

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"testing"
	"time"

	fapi "github.com/idfoundry/fapigo"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/internal/testcert"
	"github.com/idfoundry/oid4vcgo/issuer"
)

// v093Offers contains the two records per offer written by an unmodified
// v0.93.0 CreatePreAuthorizedOffer with deterministic test randomness.
// Only the expiry times move when the fixtures are used.
//
//go:embed testdata/v093-offers.json
var v093Offers []byte

// TestOfferStoreMigration checks legacy and protected offers through an issuer
// using the supplied stores. Pass empty stores dedicated to this test.
func TestOfferStoreMigration(t *testing.T, offers issuer.CredentialOfferStore, codes issuer.PreAuthorizedCodeStore) {
	t.Helper()
	var fixtures []struct {
		CodeKey    string
		CodeRecord issuer.PreAuthorizedCodeRecord
		Offer      issuer.CredentialOfferRecord
	}
	if err := json.Unmarshal(v093Offers, &fixtures); err != nil || len(fixtures) != 2 {
		t.Fatalf("v0.93.0 fixtures: %v", err)
	}
	ctx := t.Context()
	now := time.Now()
	for _, f := range fixtures {
		f.CodeRecord.ExpiresAt = now.Add(time.Hour)
		f.Offer.ExpiresAt = now.Add(time.Hour)
		if err := codes.Issue(ctx, f.CodeKey, f.CodeRecord); err != nil {
			t.Fatal(err)
		}
		if err := offers.Store(ctx, f.Offer); err != nil {
			t.Fatal(err)
		}
	}
	cfg, deps := offerMigrationConfig(t, offers, codes)
	start := func(legacy *issuer.LegacyOfferStorage) *issuer.Issuer {
		t.Helper()
		deps.LegacyOfferStorage = legacy
		iss, err := issuer.New(cfg, deps)
		if err != nil {
			t.Fatal(err)
		}
		return iss
	}
	readers := start(&issuer.LegacyOfferStorage{ReadUntil: now.Add(2 * time.Hour), Write: true})
	writers := start(&issuer.LegacyOfferStorage{ReadUntil: now.Add(2 * time.Hour)})
	expired := start(&issuer.LegacyOfferStorage{ReadUntil: now.Add(-time.Minute), Write: true})
	final := start(nil)
	otherConfig := cfg
	otherID, err := fapi.ParseIssuerURL("https://other-issuer.example")
	if err != nil {
		t.Fatal(err)
	}
	otherConfig.Issuer = otherID
	deps.LegacyOfferStorage = &issuer.LegacyOfferStorage{ReadUntil: now.Add(2 * time.Hour)}
	other, err := issuer.New(otherConfig, deps)
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(iss *issuer.Issuer, code string) error {
		t.Helper()
		_, err := iss.RedeemPreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{
			PreAuthorizedCode: code, TxCode: "028741",
			Verified: &issuer.VerifiedTokenRequest{ClientID: "wallet", DPoPThumbprint: "test-key"},
		})
		return err
	}
	for i, f := range fixtures {
		ref := f.Offer.Reference
		if _, err := other.GetCredentialOffer(ctx, ref); err == nil {
			t.Fatal("another issuer sharing the store read a legacy offer")
		}
		for _, reader := range []*issuer.Issuer{expired, final} {
			if _, err := reader.GetCredentialOffer(ctx, ref); err == nil {
				t.Fatal("read a legacy record outside the migration window")
			}
		}
		got, err := writers.GetCredentialOffer(ctx, ref)
		if err != nil || got.Grants == nil || got.Grants.PreAuthorizedCode == nil {
			t.Fatalf("fetch v0.93.0 offer: %v", err)
		}
		code := got.Grants.PreAuthorizedCode.PreAuthorizedCode
		if i == 0 {
			if err := redeem(writers, code); err != nil {
				t.Fatalf("redeem v0.93.0 code: %v", err)
			}
		} else {
			if err := readers.RevokeCredentialOffer(ctx, ref); err != nil {
				t.Fatalf("cancel v0.93.0 offer: %v", err)
			}
			if err := redeem(writers, code); err == nil {
				t.Fatal("redeemed a cancelled v0.93.0 code")
			}
		}
	}
	req := issuer.CreatePreAuthorizedOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, Scopes: []string{"identity_credential"},
		Subject: "fixture-holder", TxCode: "028741", Lifetime: time.Hour, ByReference: true,
	}
	shortWindow := start(&issuer.LegacyOfferStorage{ReadUntil: now.Add(5 * time.Minute), Write: true})
	if _, err := shortWindow.CreatePreAuthorizedOffer(ctx, req); err == nil {
		t.Fatal("issued a legacy code that would outlive the read deadline")
	}
	old, err := readers.CreatePreAuthorizedOffer(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offers.Get(ctx, old.Reference); err != nil {
		t.Fatalf("v0.93.0 lookup during the readers-first deployment: %v", err)
	}
	if err := redeem(writers, old.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode); err != nil {
		t.Fatalf("redeem a legacy writer's code after switching writers: %v", err)
	}
	newOffer, err := writers.CreatePreAuthorizedOffer(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	raw := newOffer.Reference
	if _, err := other.GetCredentialOffer(ctx, raw); err == nil {
		t.Fatal("another issuer sharing the store read a protected offer")
	}
	storeKey := issuer.CredentialOfferStoreKey(raw)
	if _, err := offers.Get(ctx, raw); err == nil {
		t.Fatal("protected record persisted under the wire reference")
	}
	stored, err := offers.Get(ctx, storeKey)
	if err != nil || stored.Reference != storeKey {
		t.Fatalf("protected record under its derived key: %v", err)
	}
	for _, reader := range []*issuer.Issuer{readers, writers, final} {
		if _, err := reader.GetCredentialOffer(ctx, raw); err != nil {
			t.Fatalf("fetch protected offer: %v", err)
		}
		if _, err := reader.GetCredentialOffer(ctx, storeKey); err == nil {
			t.Fatal("accepted an internal store key as a wire reference")
		}
	}
	if err := redeem(final, newOffer.Offer.Grants.PreAuthorizedCode.PreAuthorizedCode); err != nil {
		t.Fatalf("redeem protected offer after cutover: %v", err)
	}
}

func offerMigrationConfig(t *testing.T, offers issuer.CredentialOfferStore, codes issuer.PreAuthorizedCodeStore) (issuer.Config, issuer.Dependencies) {
	t.Helper()
	base, err := fapi.ParseIssuerURL("https://issuer.example.com")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(path string) fapi.URL {
		t.Helper()
		u, parseErr := fapi.ParseEndpointURL(base.String() + path)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		return u
	}
	ca, caKey := testcert.CA(t, "offer migration CA")
	leaf, signer := testcert.Leaf(t, "offer migration issuer", ca, caKey)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return issuer.Config{
			Assurance: issuer.AssuranceDevelopment, Issuer: base, Endpoints: issuer.Endpoints{Credential: endpoint("/credential")},
			CredentialOfferEndpoint: endpoint("/offers"), PreAuthorizedCodeClientAuthentication: issuer.VerifiedPreAuthorizedCode{},
			Limits: issuer.Limits{MaxProofAge: time.Minute, CredentialOfferLifetime: time.Hour, AccessTokenLifetime: time.Minute, MaxTxCodeAttempts: 3},
			CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
				"IdentityCredential": {
					Format: "dc+sd-jwt", VCT: "https://credentials.example.com/id", Scope: "identity_credential",
					CryptographicBindingMethodsSupported: []string{"jwk"}, CredentialSigningAlgValuesSupported: []string{"ES256"},
					ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
						oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
					},
				},
			},
		}, issuer.Dependencies{
			Random: rand.Reader, SDJWTSigner: &issuer.SDJWTSigner{Signer: signer, Alg: "ES256", IssuerCertificate: leaf},
			CredentialOffers: offers, PreAuthorizedCodes: codes, OfferStorageKeys: [][]byte{key},
		}
}
