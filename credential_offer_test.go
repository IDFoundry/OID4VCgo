package oid4vci_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo"
)

func TestTxCode_Validate(t *testing.T) {
	cases := map[string]struct {
		tc      oid4vci.TxCode
		wantErr bool
	}{
		"empty is valid":         {tc: oid4vci.TxCode{}, wantErr: false},
		"numeric input_mode":     {tc: oid4vci.TxCode{InputMode: oid4vci.TxCodeInputModeNumeric}, wantErr: false},
		"text input_mode":        {tc: oid4vci.TxCode{InputMode: oid4vci.TxCodeInputModeText}, wantErr: false},
		"invalid input_mode":     {tc: oid4vci.TxCode{InputMode: "hex"}, wantErr: true},
		"negative length":        {tc: oid4vci.TxCode{Length: -1}, wantErr: true},
		"description at limit":   {tc: oid4vci.TxCode{Description: strings.Repeat("x", 300)}, wantErr: false},
		"description over limit": {tc: oid4vci.TxCode{Description: strings.Repeat("x", 301)}, wantErr: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := c.tc.Validate()
			if (err != nil) != c.wantErr {
				t.Errorf("Validate() = %v, wantErr %v", err, c.wantErr)
			}
		})
	}
}

func TestGrantPreAuthorizedCode_Validate(t *testing.T) {
	cases := map[string]struct {
		g       oid4vci.GrantPreAuthorizedCode
		wantErr bool
	}{
		"valid":        {g: oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "abc123"}, wantErr: false},
		"missing code": {g: oid4vci.GrantPreAuthorizedCode{}, wantErr: true},
		"invalid tx_code": {
			g:       oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "abc123", TxCode: &oid4vci.TxCode{Length: -1}},
			wantErr: true,
		},
		"valid tx_code": {
			g:       oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "abc123", TxCode: &oid4vci.TxCode{Length: 4}},
			wantErr: false,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := c.g.Validate()
			if (err != nil) != c.wantErr {
				t.Errorf("Validate() = %v, wantErr %v", err, c.wantErr)
			}
		})
	}
}

func TestGrants_Validate(t *testing.T) {
	cases := map[string]struct {
		g       oid4vci.Grants
		wantErr bool
	}{
		"empty grants":         {g: oid4vci.Grants{}, wantErr: false},
		"authorization_code":   {g: oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{}}, wantErr: false},
		"valid pre-authorized": {g: oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "abc"}}, wantErr: false},
		"invalid pre-authorized": {
			g:       oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{}},
			wantErr: true,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := c.g.Validate()
			if (err != nil) != c.wantErr {
				t.Errorf("Validate() = %v, wantErr %v", err, c.wantErr)
			}
		})
	}
}

func TestCredentialOffer_Validate(t *testing.T) {
	valid := oid4vci.CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"IdentityCredential"},
	}
	if err := valid.Validate(); err != nil {
		t.Errorf("Validate() = %v, want nil", err)
	}

	cases := map[string]func(*oid4vci.CredentialOffer){
		"missing credential_issuer": func(o *oid4vci.CredentialOffer) { o.CredentialIssuer = "" },
		"empty configuration ids":   func(o *oid4vci.CredentialOffer) { o.CredentialConfigurationIDs = nil },
		"duplicate configuration ids": func(o *oid4vci.CredentialOffer) {
			o.CredentialConfigurationIDs = []string{"A", "A"}
		},
		"invalid grants": func(o *oid4vci.CredentialOffer) {
			o.Grants = &oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := valid
			mutate(&o)
			if err := o.Validate(); err == nil {
				t.Errorf("Validate(%s) = nil, want error", name)
			}
		})
	}
}

func TestCredentialOffer_AppendToURL(t *testing.T) {
	offer := oid4vci.CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		Grants: &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{
			IssuerState: "A + B&C=D",
		}},
	}

	uri, err := offer.AppendToURL("openid-credential-offer://")
	if err != nil {
		t.Fatalf("AppendToURL: %v", err)
	}
	if !strings.HasPrefix(uri, "openid-credential-offer://?credential_offer=") {
		t.Errorf("AppendToURL = %q, want the openid-credential-offer:// scheme with a credential_offer query parameter", uri)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.TrimPrefix(u.RawQuery, "credential_offer=")
	want, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	// Generic URI consumers percent-decode '+' literally. Form decoders
	// interpret '+' as a space. Both must recover the exact same offer.
	if got, err := url.PathUnescape(raw); err != nil || got != string(want) {
		t.Errorf("percent-decoded offer = %q, %v; want %s", got, err, want)
	}
	if got := u.Query().Get("credential_offer"); got != string(want) {
		t.Errorf("form-decoded offer = %q, want %s", got, want)
	}

	uriWithExistingQuery, err := offer.AppendToURL("https://wallet.example.com/offer?session=abc")
	if err != nil {
		t.Fatalf("AppendToURL: %v", err)
	}
	if !strings.Contains(uriWithExistingQuery, "?session=abc&credential_offer=") {
		t.Errorf("AppendToURL = %q, want the existing query preserved and credential_offer appended with '&'", uriWithExistingQuery)
	}
}

// The description's 300 limit counts characters, not bytes (§4.1.1):
// 300 in a non-Latin script fit, 301 don't.
func TestTxCode_DescriptionCountsCharacters(t *testing.T) {
	if err := (oid4vci.TxCode{Description: strings.Repeat("認", 300)}).Validate(); err != nil {
		t.Errorf("300 characters: %v", err)
	}
	if err := (oid4vci.TxCode{Description: strings.Repeat("認", 301)}).Validate(); err == nil {
		t.Error("301 characters accepted")
	}
}

// A Credential Offer's credential_issuer is an absolute URL with no
// query or fragment (OpenID4VCI 1.0 §12.2.1).
func TestCredentialOffer_ValidateIssuerIdentifier(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://issuer.example":          true,
		"https://issuer.example/tenant":   true,
		"https://issuer.example?tenant=a": false,
		"https://issuer.example#x":        false,
		"https://issuer.example?":         false,
		"issuer.example":                  false,
	} {
		o := oid4vci.CredentialOffer{CredentialIssuer: issuer, CredentialConfigurationIDs: []string{"pid"}}
		if err := o.Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", issuer, err)
		}
	}
}
