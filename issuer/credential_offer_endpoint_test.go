package issuer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

func TestCredentialOfferResult_RedactsLogs(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	for _, byReference := range []bool{false, true} {
		result, err := iss.CreateCredentialOffer(t.Context(), issuer.CreateCredentialOfferRequest{
			CredentialConfigurationIDs: []string{"IdentityCredential"}, ByReference: byReference,
			Grants: &oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "private-offer-code"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		wantID := ""
		wantText := "CredentialOfferResult{redacted}"
		if byReference {
			digest := sha256.Sum256([]byte(result.Reference))
			wantID = "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
			wantText = "CredentialOfferResult{offer_id=" + wantID + "}"
			if _, err := iss.GetCredentialOffer(t.Context(), wantID); err == nil {
				t.Fatal("the logging identifier retrieved the offer")
			}
		}
		if result.OfferID() != wantID {
			t.Fatal("wrong logging identifier")
		}
		for _, value := range []any{result, &result} {
			for _, format := range []string{"%v", "%+v", "%#v", "%q", "%x", "%d"} {
				if fmt.Sprintf(format, value) != fmt.Sprintf(format, wantText) {
					t.Errorf("byReference=%t, format %s did not use the redacted representation", byReference, format)
				}
			}
			var buf bytes.Buffer
			slog.New(slog.NewJSONHandler(&buf, nil)).Info("created", "offer", value)
			var logged struct{ Offer json.RawMessage }
			if err := json.Unmarshal(buf.Bytes(), &logged); err != nil {
				t.Fatal(err)
			}
			wantJSON, _ := json.Marshal(wantText)
			if byReference {
				wantJSON, _ = json.Marshal(map[string]string{"offer_id": wantID})
			}
			if !bytes.Equal(logged.Offer, wantJSON) {
				t.Errorf("byReference=%t, structured log did not use the redacted representation", byReference)
			}
		}
	}
}

func newTestIssuer(t *testing.T, cfg issuer.Config, deps issuer.Dependencies) *issuer.Issuer {
	t.Helper()
	iss, err := issuer.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return iss
}

func TestCredentialOfferIDFromRequest(t *testing.T) {
	cfg := validConfig(t)
	cfg.CredentialOfferEndpoint = mustEndpointURL(t, testIssuer+"/tenant/offers/")
	iss := newTestIssuer(t, cfg, validDependencies(t))
	result, err := iss.CreateCredentialOffer(t.Context(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"}, ByReference: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := result.Reference
	for _, path := range []string{
		"/tenant/offers/" + ref,
		"/tenant/offers/" + ref + "?view=wallet",
		fmt.Sprintf("/tenant/offers/%%%02X%s", ref[0], ref[1:]),
	} {
		if id := iss.CredentialOfferIDFromRequest(httptest.NewRequest(http.MethodGet, path, nil)); id != result.OfferID() {
			t.Error("fetch and creation have different logging identifiers")
		}
	}
	for _, path := range []string{
		"/other/" + ref, "/tenant/offers-extra/" + ref, "/tenant/offers/", "/tenant/offers/" + ref + "/",
		"/tenant/offers/invalid", "/tenant/offers/" + result.OfferID(), "/tenant/offers/" + ref[:42] + "B",
		"/tenant/offers/" + ref[:42] + "%2F", "/tenant%2Foffers/" + ref,
	} {
		if id := iss.CredentialOfferIDFromRequest(httptest.NewRequest(http.MethodGet, path, nil)); id != "" {
			t.Error("reported a logging identifier for a different or malformed path")
		}
	}
	// Correlation is available to a handler even before any lookup succeeds.
	cfg.CredentialOfferEndpoint = mustEndpointURL(t, testIssuer)
	otherStore := validDependencies(t)
	otherStore.CredentialOffers = newFakeCredentialOfferStore()
	atRoot := newTestIssuer(t, cfg, otherStore)
	if id := atRoot.CredentialOfferIDFromRequest(httptest.NewRequest(http.MethodGet, "/"+ref, nil)); id != result.OfferID() {
		t.Error("root endpoint could not correlate a request without a stored offer")
	}
	withoutEndpoint := validConfig(t)
	withoutEndpoint.CredentialOfferEndpoint = fapi.URL{}
	other := newTestIssuer(t, withoutEndpoint, validDependencies(t))
	if other.CredentialOfferIDFromRequest(httptest.NewRequest(http.MethodGet, "/"+ref, nil)) != "" ||
		iss.CredentialOfferIDFromRequest(nil) != "" || iss.CredentialOfferIDFromRequest(&http.Request{}) != "" {
		t.Error("reported an identifier without a request URL or a configured endpoint")
	}
}

func decodeOfferURI(t *testing.T, uri, param string) oid4vci.CredentialOffer {
	t.Helper()
	if !strings.HasPrefix(uri, "openid-credential-offer://?") {
		t.Fatalf("URI = %q, want openid-credential-offer:// scheme", uri)
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", uri, err)
	}
	raw := parsed.Query().Get(param)
	if raw == "" {
		t.Fatalf("URI %q has no %q query parameter", uri, param)
	}
	var offer oid4vci.CredentialOffer
	if err := json.Unmarshal([]byte(raw), &offer); err != nil {
		t.Fatalf("unmarshal %q: %v", param, err)
	}
	return offer
}

func TestCreateCredentialOffer_ByValue(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))

	result, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
	})
	if err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}
	if result.Reference != "" {
		t.Errorf("Reference = %q, want empty for a by-value offer", result.Reference)
	}
	if result.Offer.CredentialIssuer != testIssuer {
		t.Errorf("CredentialIssuer = %q, want %q", result.Offer.CredentialIssuer, testIssuer)
	}

	got := decodeOfferURI(t, result.URI, "credential_offer")
	if got.CredentialIssuer != result.Offer.CredentialIssuer {
		t.Errorf("decoded CredentialIssuer = %q, want %q", got.CredentialIssuer, result.Offer.CredentialIssuer)
	}
	if len(got.CredentialConfigurationIDs) != 1 || got.CredentialConfigurationIDs[0] != "IdentityCredential" {
		t.Errorf("decoded CredentialConfigurationIDs = %v", got.CredentialConfigurationIDs)
	}
}

func TestCreateCredentialOffer_ByReference(t *testing.T) {
	now := time.Now()
	cfg := validConfig(t)
	deps := validDependencies(t)
	deps.Clock = fixedClock{now: now}
	iss := newTestIssuer(t, cfg, deps)

	result, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		ByReference:                true,
	})
	if err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}
	if result.Reference == "" {
		t.Fatalf("Reference is empty for a by-reference offer")
	}

	if !strings.HasPrefix(result.URI, "openid-credential-offer://?") {
		t.Fatalf("URI = %q, want openid-credential-offer:// scheme", result.URI)
	}
	parsed, err := url.Parse(result.URI)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	offerURL := parsed.Query().Get("credential_offer_uri")
	if !strings.HasSuffix(offerURL, "/"+result.Reference) {
		t.Errorf("offer URL = %q, want suffix %q", offerURL, "/"+result.Reference)
	}
	if !strings.HasPrefix(offerURL, testCredentialOfferEndpoint) {
		t.Errorf("offer URL = %q, want prefix %q", offerURL, testCredentialOfferEndpoint)
	}

	fetched, err := iss.GetCredentialOffer(context.Background(), result.Reference)
	if err != nil {
		t.Fatalf("GetCredentialOffer: %v", err)
	}
	if fetched.CredentialIssuer != result.Offer.CredentialIssuer {
		t.Errorf("fetched CredentialIssuer = %q, want %q", fetched.CredentialIssuer, result.Offer.CredentialIssuer)
	}
}

func TestCreateCredentialOffer_ByReferenceRequiresEndpoint(t *testing.T) {
	cfg := validConfig(t)
	cfg.CredentialOfferEndpoint = fapi.URL{}
	cfg.Limits.CredentialOfferLifetime = 0
	deps := validDependencies(t)
	deps.CredentialOffers = nil
	iss := newTestIssuer(t, cfg, deps)

	_, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		ByReference:                true,
	})
	if err == nil {
		t.Fatalf("CreateCredentialOffer = nil error, want error")
	}
}

func TestCreateCredentialOffer_RejectsInvalidRequest(t *testing.T) {
	cases := map[string]issuer.CreateCredentialOfferRequest{
		"empty configuration ids": {
			CredentialConfigurationIDs: nil,
		},
		"unknown configuration id": {
			CredentialConfigurationIDs: []string{"NoSuchConfig"},
		},
		"duplicate configuration ids": {
			CredentialConfigurationIDs: []string{"IdentityCredential", "IdentityCredential"},
		},
		"empty grants": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants:                     &oid4vci.Grants{},
		},
		"authorization_code with authorization_server": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{
				AuthorizationCode: &oid4vci.GrantAuthorizationCode{AuthorizationServer: "https://as.example.com"},
			},
		},
		"pre-authorized_code missing code": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants:                     &oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{}},
		},
		"pre-authorized_code with authorization_server": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{
				PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
					PreAuthorizedCode:   "abc123",
					AuthorizationServer: "https://as.example.com",
				},
			},
		},
		"tx_code description too long": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{
				PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
					PreAuthorizedCode: "abc123",
					TxCode:            &oid4vci.TxCode{Description: strings.Repeat("x", 301)},
				},
			},
		},
		"tx_code invalid input_mode": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{
				PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
					PreAuthorizedCode: "abc123",
					TxCode:            &oid4vci.TxCode{InputMode: "hex"},
				},
			},
		},
		"tx_code negative length": {
			CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{
				PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
					PreAuthorizedCode: "abc123",
					TxCode:            &oid4vci.TxCode{Length: -1},
				},
			},
		},
	}

	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := iss.CreateCredentialOffer(context.Background(), req); err == nil {
				t.Fatalf("CreateCredentialOffer(%s) = nil error, want error", name)
			}
		})
	}
}

func TestCreateCredentialOffer_AcceptsPreAuthorizedCodeWithTxCode(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))

	result, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		Grants: &oid4vci.Grants{
			PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
				PreAuthorizedCode: "oaKazRN8I0IbtZ0C7JuMn5",
				TxCode: &oid4vci.TxCode{
					Length:      4,
					InputMode:   oid4vci.TxCodeInputModeNumeric,
					Description: "Please provide the one-time code that was sent via e-mail",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}

	encoded, err := json.Marshal(result.Offer)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(encoded), `"urn:ietf:params:oauth:grant-type:pre-authorized_code"`) {
		t.Errorf("encoded offer = %s, want the pre-authorized_code grant type URN as a key", encoded)
	}
	if !strings.Contains(string(encoded), `"pre-authorized_code":"oaKazRN8I0IbtZ0C7JuMn5"`) {
		t.Errorf("encoded offer = %s, want pre-authorized_code value", encoded)
	}
}

func TestCreateCredentialOffer_AcceptsAuthorizationCodeGrant(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))

	result, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		Grants: &oid4vci.Grants{
			AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: "opaque-state"},
		},
	})
	if err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}
	if result.Offer.Grants == nil || result.Offer.Grants.AuthorizationCode == nil {
		t.Fatalf("Offer.Grants.AuthorizationCode is nil")
	}
	if result.Offer.Grants.AuthorizationCode.IssuerState != "opaque-state" {
		t.Errorf("IssuerState = %q, want %q", result.Offer.Grants.AuthorizationCode.IssuerState, "opaque-state")
	}
}

func TestCreateCredentialOffer_IssuerStateLimit(t *testing.T) {
	const limit = oid4vci.MaxIssuerStateBytes
	for _, tc := range []struct {
		name  string
		state string
		fits  bool
	}{
		{"empty", "", true},
		{"at limit", strings.Repeat("x", limit-2), true},
		{"over limit", strings.Repeat("x", limit-1), false},
		{"escaped at limit", strings.Repeat("x", limit-8) + "&", true},
		{"escaped over limit", strings.Repeat("x", limit-7) + "&", false},
		{"large input", strings.Repeat("x", 2*limit), false},
	} {
		for _, byReference := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reference=%t", tc.name, byReference), func(t *testing.T) {
				var params extension.Values
				if err := extension.Set(&params, oid4vci.IssuerStateParameter(), tc.state); (err == nil) != tc.fits {
					t.Fatalf("wallet issuer_state extension: %v", err)
				}
				store := newFakeCredentialOfferStore()
				deps := validDependencies(t)
				deps.CredentialOffers = store
				iss := newTestIssuer(t, validConfig(t), deps)
				result, err := iss.CreateCredentialOffer(t.Context(), issuer.CreateCredentialOfferRequest{
					CredentialConfigurationIDs: []string{"IdentityCredential"}, ByReference: byReference,
					Grants: &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: tc.state}},
				})
				if !tc.fits {
					if err == nil || !strings.Contains(err.Error(), "issuer_state") || result.URI != "" || len(store.records) != 0 {
						t.Fatalf("expected refusal before delivery or storage, got %v, %v, %d records", result, err, len(store.records))
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				var delivered oid4vci.CredentialOffer
				if byReference {
					delivered, err = iss.GetCredentialOffer(t.Context(), result.Reference)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					delivered = decodeOfferURI(t, result.URI, "credential_offer")
				}
				if delivered.Grants.AuthorizationCode.IssuerState != tc.state {
					t.Error("delivered offer changed issuer_state")
				}
			})
		}
	}
}

func TestGetCredentialOffer_RejectsUnknownReference(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	if _, err := iss.GetCredentialOffer(context.Background(), "no-such-reference"); err == nil {
		t.Fatalf("GetCredentialOffer = nil error, want error")
	}
}

func TestGetCredentialOffer_RejectsExpiredReference(t *testing.T) {
	now := time.Now()
	store := newFakeCredentialOfferStore()
	cfg := validConfig(t)
	cfg.Limits.CredentialOfferLifetime = time.Minute

	createDeps := validDependencies(t)
	createDeps.CredentialOffers = store
	createDeps.Clock = fixedClock{now: now}
	creator := newTestIssuer(t, cfg, createDeps)

	result, err := creator.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		ByReference:                true,
	})
	if err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}

	laterDeps := validDependencies(t)
	laterDeps.CredentialOffers = store
	laterDeps.Clock = fixedClock{now: now.Add(2 * time.Minute)}
	later := newTestIssuer(t, cfg, laterDeps)

	if _, err := later.GetCredentialOffer(context.Background(), result.Reference); err == nil {
		t.Fatalf("GetCredentialOffer = nil error, want error (expired)")
	}
}

func TestGetCredentialOffer_RejectsWhenNotConfigured(t *testing.T) {
	cfg := validConfig(t)
	cfg.CredentialOfferEndpoint = fapi.URL{}
	cfg.Limits.CredentialOfferLifetime = 0
	deps := validDependencies(t)
	deps.CredentialOffers = nil
	iss := newTestIssuer(t, cfg, deps)

	if _, err := iss.GetCredentialOffer(context.Background(), "anything"); err == nil {
		t.Fatalf("GetCredentialOffer = nil error, want error")
	}
}

func TestCredentialOffer_WriteJSON(t *testing.T) {
	iss := newTestIssuer(t, validConfig(t), validDependencies(t))
	result, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"IdentityCredential"},
	})
	if err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}

	rec := httptest.NewRecorder()
	issuer.WriteCredentialOfferJSON(rec, result.Offer)
	if rec.Code != 200 {
		t.Errorf("HTTP status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	// An offer can carry a pre-authorized_code, a bearer secret.
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var got oid4vci.CredentialOffer
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal response body: %v", err)
	}
	if got.CredentialIssuer != result.Offer.CredentialIssuer {
		t.Errorf("CredentialIssuer = %q, want %q", got.CredentialIssuer, result.Offer.CredentialIssuer)
	}
}
