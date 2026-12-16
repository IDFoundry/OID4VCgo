package oid4vci_test

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo"
)

func TestMetadataURLs(t *testing.T) {
	const host = "https://issuer.example"
	for _, tc := range []struct{ path, asPath string }{
		{"", ""}, {"/", ""}, {"/tenant", "/tenant"}, {"/tenant/", "/tenant"},
		{"/dept%2Fteam/", "/dept%2Fteam"}, {"/dept%2F", "/dept%2F"},
		{"/M%C3%BCnchen/", "/M%C3%BCnchen"},
	} {
		issuer, err := oid4vci.CredentialIssuerMetadataURL(host + tc.path)
		if err != nil || issuer.String() != host+"/.well-known/openid-credential-issuer"+tc.path {
			t.Errorf("issuer metadata for %q = %v, %v", tc.path, issuer, err)
		}
		as, err := oid4vci.AuthorizationServerMetadataURL(host + tc.path)
		if err != nil || as.String() != host+"/.well-known/oauth-authorization-server"+tc.asPath {
			t.Errorf("AS metadata for %q = %v, %v", tc.path, as, err)
		}
	}
	for _, invalid := range []string{"/tenant", host + "?a=1", host + "#", host + "/%zz"} {
		if _, err := oid4vci.CredentialIssuerMetadataURL(invalid); err == nil {
			t.Errorf("accepted invalid issuer %q", invalid)
		}
	}
}
