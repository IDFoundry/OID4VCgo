package wallet_test

import (
	"testing"

	"go.idfoundry.dev/fapigo/extension"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestBuildAuthorizationRequest_SetsScope(t *testing.T) {
	req, err := wallet.BuildAuthorizationRequest(oid4vci.CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"IdentityCredential"},
	}, []string{"identity_credential"})
	if err != nil {
		t.Fatalf("BuildAuthorizationRequest: %v", err)
	}
	if len(req.Scope) != 1 || req.Scope[0] != "identity_credential" {
		t.Errorf("Scope = %v, want [identity_credential]", req.Scope)
	}
}

func TestBuildAuthorizationRequest_RejectsEmptyScopes(t *testing.T) {
	_, err := wallet.BuildAuthorizationRequest(oid4vci.CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"IdentityCredential"},
	}, nil)
	if err == nil {
		t.Fatalf("BuildAuthorizationRequest = nil error, want error")
	}
}

func TestBuildAuthorizationRequest_AttachesIssuerState(t *testing.T) {
	offer := oid4vci.CredentialOffer{
		CredentialIssuer:           "https://issuer.example.com",
		CredentialConfigurationIDs: []string{"IdentityCredential"},
		Grants: &oid4vci.Grants{
			AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: "opaque-state"},
		},
	}
	req, err := wallet.BuildAuthorizationRequest(offer, []string{"identity_credential"})
	if err != nil {
		t.Fatalf("BuildAuthorizationRequest: %v", err)
	}

	got, ok := extension.Get(req.Extensions, oid4vci.IssuerStateExtension)
	if !ok {
		t.Fatalf("issuer_state extension is not set")
	}
	if got != "opaque-state" {
		t.Errorf("issuer_state = %q, want %q", got, "opaque-state")
	}
}

func TestBuildAuthorizationRequest_OmitsIssuerStateWhenAbsent(t *testing.T) {
	cases := map[string]oid4vci.CredentialOffer{
		"nil grants": {
			CredentialIssuer: "https://issuer.example.com", CredentialConfigurationIDs: []string{"IdentityCredential"},
		},
		"authorization_code grant with no issuer_state": {
			CredentialIssuer: "https://issuer.example.com", CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{}},
		},
		"pre-authorized_code grant only": {
			CredentialIssuer: "https://issuer.example.com", CredentialConfigurationIDs: []string{"IdentityCredential"},
			Grants: &oid4vci.Grants{PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{PreAuthorizedCode: "abc"}},
		},
	}
	for name, offer := range cases {
		t.Run(name, func(t *testing.T) {
			req, err := wallet.BuildAuthorizationRequest(offer, []string{"identity_credential"})
			if err != nil {
				t.Fatalf("BuildAuthorizationRequest: %v", err)
			}
			if _, ok := extension.Get(req.Extensions, oid4vci.IssuerStateExtension); ok {
				t.Errorf("issuer_state extension is set, want absent")
			}
		})
	}
}

// The authorization request names the Credential Issuer as its resource
// (OpenID4VCI §5.1.2, RFC 8707), so an Authorization Server serving
// more than one can restrict the token to it.
func TestBuildAuthorizationRequest_AttachesResource(t *testing.T) {
	req, err := wallet.BuildAuthorizationRequest(oid4vci.CredentialOffer{
		CredentialIssuer: "https://issuer.example.com", CredentialConfigurationIDs: []string{"IdentityCredential"},
	}, []string{"identity_credential"})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Resource) != 1 || req.Resource[0] != "https://issuer.example.com" {
		t.Errorf("Resource = %v, want the Credential Issuer", req.Resource)
	}
	// A resource extension would reach only the pushed request, and
	// fapigo/client refuses one beside Resource.
	resourceExtension := extension.Definition[string]{
		Name: "resource", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter | extension.SourceRequestObject, MaxBytes: 2048,
	}
	if _, ok := extension.Get(req.Extensions, resourceExtension); ok {
		t.Error("resource is also set as an extension, which fapigo/client refuses alongside Resource")
	}
}
