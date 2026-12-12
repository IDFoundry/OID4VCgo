package wallet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func testOffer() oid4vci.CredentialOffer {
	return oid4vci.CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"IdentityCredential"},
	}
}

// jsonResponse builds an *http.Response with body, a 200 status, and
// an application/json Content-Type.
func jsonResponse(body []byte) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(string(body))),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}
}

func newTestWallet(t *testing.T, do func(*http.Request) (*http.Response, error)) *wallet.Wallet {
	t.Helper()
	w, err := wallet.New(validConfig(), wallet.Dependencies{
		HTTP:  fakeHTTPClient{do: do},
		Clock: wallet.ClockFunc(time.Now),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return w
}

func TestResolveCredentialOffer_ByValue(t *testing.T) {
	offer := testOffer()
	const state = "case 14 + copies"
	offer.Grants = &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: state}}
	encoded, err := json.Marshal(offer)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	formURI := "openid-credential-offer://?credential_offer=" + url.QueryEscape(string(encoded))
	uri, err := offer.AppendToURL("openid-credential-offer://")
	if err != nil {
		t.Fatal(err)
	}

	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call for a by-value offer")
		return nil, nil
	})

	for _, link := range []string{uri, formURI} {
		got, err := w.ResolveCredentialOffer(t.Context(), link)
		if err != nil {
			t.Fatalf("ResolveCredentialOffer: %v", err)
		}
		if got.CredentialIssuer != offer.CredentialIssuer || got.Grants == nil || got.Grants.AuthorizationCode == nil || got.Grants.AuthorizationCode.IssuerState != state {
			t.Errorf("decoded offer = %+v, want issuer %q and issuer_state %q", got, offer.CredentialIssuer, state)
		}
	}
}

func TestResolveCredentialOffer_ByReference(t *testing.T) {
	offer := testOffer()
	encoded, err := json.Marshal(offer)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	offerURL := "http://localhost/credential-offer/abc123"
	uri := "openid-credential-offer://?credential_offer_uri=" + url.QueryEscape(offerURL)

	var calledURL string
	w := newTestWallet(t, func(req *http.Request) (*http.Response, error) {
		calledURL = req.URL.String()
		return jsonResponse(encoded), nil
	})

	got, err := w.ResolveCredentialOffer(context.Background(), uri)
	if err != nil {
		t.Fatalf("ResolveCredentialOffer: %v", err)
	}
	if got.CredentialIssuer != offer.CredentialIssuer {
		t.Errorf("CredentialIssuer = %q, want %q", got.CredentialIssuer, offer.CredentialIssuer)
	}
	if calledURL != offerURL {
		t.Errorf("fetched URL = %q, want %q", calledURL, offerURL)
	}
}

func TestResolveCredentialOffer_RejectsBothPresent(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	uri := "openid-credential-offer://?credential_offer=%7B%7D&credential_offer_uri=http://localhost/x"
	if _, err := w.ResolveCredentialOffer(context.Background(), uri); err == nil {
		t.Fatalf("ResolveCredentialOffer = nil error, want error")
	}
}

func TestResolveCredentialOffer_RejectsNeitherPresent(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	if _, err := w.ResolveCredentialOffer(context.Background(), "openid-credential-offer://?"); err == nil {
		t.Fatalf("ResolveCredentialOffer = nil error, want error")
	}
}

func TestResolveCredentialOffer_RejectsMalformedURI(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	if _, err := w.ResolveCredentialOffer(context.Background(), "://not a uri"); err == nil {
		t.Fatalf("ResolveCredentialOffer = nil error, want error")
	}
}

func TestResolveCredentialOffer_RejectsInvalidJSON(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	uri := "openid-credential-offer://?credential_offer=" + url.QueryEscape("not json")
	if _, err := w.ResolveCredentialOffer(context.Background(), uri); err == nil {
		t.Fatalf("ResolveCredentialOffer = nil error, want error")
	}
}

// An offer parsers would read differently is refused: a member given
// twice (encoding/json keeps the last, other parsers the first), or
// named in another case than the specification's.
func TestResolveCredentialOffer_RejectsAmbiguousJSON(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	for name, offer := range map[string]string{
		"duplicate member": `{"credential_issuer":"https://issuer.example.com","credential_issuer":"https://other.example.com","credential_configuration_ids":["IdentityCredential"]}`,
		"case variant":     `{"credential_issuer":"https://issuer.example.com","Credential_Issuer":"https://other.example.com","credential_configuration_ids":["IdentityCredential"]}`,
	} {
		uri := "openid-credential-offer://?credential_offer=" + url.QueryEscape(offer)
		if _, err := w.ResolveCredentialOffer(context.Background(), uri); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestResolveCredentialOffer_RejectsStructurallyInvalidOffer(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call")
		return nil, nil
	})
	// credential_configuration_ids is empty — fails oid4vci.CredentialOffer.Validate.
	invalid := `{"credential_issuer":"https://issuer.example.com","credential_configuration_ids":[]}`
	uri := "openid-credential-offer://?credential_offer=" + url.QueryEscape(invalid)
	if _, err := w.ResolveCredentialOffer(context.Background(), uri); err == nil {
		t.Fatalf("ResolveCredentialOffer = nil error, want error")
	}
}

func TestResolveCredentialOffer_PropagatesFetchError(t *testing.T) {
	offerURL := "http://localhost/credential-offer/abc123"
	uri := "openid-credential-offer://?credential_offer_uri=" + url.QueryEscape(offerURL)

	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("simulated network failure")
	})
	if _, err := w.ResolveCredentialOffer(context.Background(), uri); err == nil {
		t.Fatalf("ResolveCredentialOffer = nil error, want error")
	}
}

// An offer whose grants are empty, or name only grant types the Wallet
// doesn't know, is resolved as one with none (OpenID4VCI 1.0 §4.1.1:
// "If grants is not present or is empty, the Wallet MUST determine the
// Grant Types ... using the respective metadata").
func TestResolveCredentialOffer_EmptyGrantsAreAbsent(t *testing.T) {
	w := newTestWallet(t, func(*http.Request) (*http.Response, error) {
		t.Fatalf("unexpected HTTP call for a by-value offer")
		return nil, nil
	})
	for _, grants := range []string{`{}`, `{"urn:example:unknown-grant":{"code":"x"}}`} {
		raw := `{"credential_issuer":"https://issuer.example.com","credential_configuration_ids":["IdentityCredential"],"grants":` + grants + `}`
		got, err := w.ResolveCredentialOffer(context.Background(), "openid-credential-offer://?credential_offer="+url.QueryEscape(raw))
		if err != nil {
			t.Fatalf("grants %s: ResolveCredentialOffer: %v", grants, err)
		}
		if got.Grants != nil {
			t.Errorf("grants %s: Grants = %+v, want none", grants, got.Grants)
		}
		if _, err := wallet.PlanAuthorization(got, testMetadata(t, got.CredentialIssuer)); err != nil {
			t.Errorf("grants %s: PlanAuthorization: %v", grants, err)
		}
	}
}

func TestOfflineOfferPreview(t *testing.T) {
	ref, err := wallet.ParseCredentialOfferLink("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Foffers.example%3A8443%2Fopaque")
	if err != nil || ref.Host != "offers.example:8443" || ref.Reference == nil || ref.Offer != nil {
		t.Fatalf("reference preview: %v, %v", ref, err)
	}
	b, err := json.Marshal(testOffer())
	if err != nil {
		t.Fatal(err)
	}
	value, err := wallet.ParseCredentialOfferLink("openid-credential-offer://?credential_offer=" + url.QueryEscape(string(b)))
	if err != nil || value.Host == "" || value.Reference != nil || value.Offer == nil {
		t.Fatalf("embedded preview: %v", err)
	}
}
