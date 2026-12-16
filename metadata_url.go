package oid4vci

import (
	"fmt"
	"net/url"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
)

// CredentialIssuerMetadataURL returns the discovery URL for a Credential
// Issuer (OpenID4VCI §12.2.2). It preserves the issuer's escaped path and
// any trailing slash. EscapedPath gives the route to mount on the host.
// Loopback HTTP identifiers are accepted for development.
func CredentialIssuerMetadataURL(issuer string) (*url.URL, error) {
	return metadataURL(issuer, "/.well-known/openid-credential-issuer", false)
}

// AuthorizationServerMetadataURL returns the discovery URL for an authorization
// server (RFC 8414 §3.1). It removes one terminating slash before inserting
// the well-known name. Loopback HTTP identifiers are accepted for development.
func AuthorizationServerMetadataURL(issuer string) (*url.URL, error) {
	return metadataURL(issuer, "/.well-known/oauth-authorization-server", true)
}

func metadataURL(issuer, prefix string, trimSlash bool) (*url.URL, error) {
	id, err := fapi.ParseIssuerURL(issuer, fapi.AllowLoopbackHTTP())
	if err != nil {
		return nil, fmt.Errorf("oid4vci: metadata URL: %w", err)
	}
	u := id.URL()
	if trimSlash && strings.HasSuffix(u.EscapedPath(), "/") {
		u.Path = strings.TrimSuffix(u.Path, "/")
		u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	}
	if u.RawPath != "" {
		u.RawPath = prefix + u.RawPath
	}
	u.Path = prefix + u.Path
	return &u, nil
}
