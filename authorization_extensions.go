package oid4vci

import "go.idfoundry.dev/fapigo/extension"

// MaxIssuerStateBytes is the largest JSON encoding of an issuer_state string
// accepted by offer creation, the wallet and the authorization server.
const MaxIssuerStateBytes = 2048

// IssuerStateExtension declares the issuer_state authorization
// parameter (OID4VCI 1.0 §4.1.1) to fapigo's own extension.Definition
// mechanism — a plain opaque string neither role here interprets, only
// passes through, so there is no Validate beyond the wire-shape/size
// checks extension.Set/a Registry already apply. 2048 bytes is
// generous headroom for a value the spec places no length limit on.
//
// This lives here, not in wallet or issuer, because both sides of the
// Authorization Code Flow need the exact same extension.Definition[string]
// value: wallet's own BuildAuthorizationRequest attaches it to an
// outbound client.BeginAuthorizationRequest via extension.Set, and a
// deployment pairing issuer with a real fapigo/server.Server registers
// it in that Server's own Config.Extensions so a Pushed Authorization
// Request carrying issuer_state isn't rejected as an unregistered
// parameter. Two independently-declared copies of this Definition
// would risk drifting apart (a different Cardinality or MaxBytes on
// each side is a real interop bug, not a cosmetic one) — the same
// "shared public value types only where semantics match" reasoning
// that moved CredentialOffer and friends here.
//
// It's Sensitive: an issuer can use issuer_state as the handle on a
// pending issuance (the passport-vdc example's unguessable transaction
// ID), and it decides whose Credential is issued, so it's kept out of
// log lines and error messages.
// Use IssuerStateParameter when a fresh definition is needed.
var IssuerStateExtension = IssuerStateParameter()

// IssuerStateParameter returns the definition used by the wallet and HAIP server.
func IssuerStateParameter() extension.Definition[string] {
	return extension.Definition[string]{
		Name:           "issuer_state",
		Cardinality:    extension.Single,
		AllowedSources: extension.SourcePlainParameter | extension.SourceRequestObject,
		MaxBytes:       MaxIssuerStateBytes,
		Sensitivity:    extension.Sensitive,
	}
}

// ResourceExtension declares the resource authorization parameter (RFC
// 8707 §2): the Credential Issuer's identifier, which OpenID4VCI §5.1.2
// has a Wallet send so an Authorization Server serving more than one
// Credential Issuer can tell them apart, and restrict the token to the
// one it's for.
//
// Deprecated: set fapigo/client's BeginAuthorizationRequest.Resource
// instead, as wallet.BuildAuthorizationRequest does: an extension
// reaches only the pushed request, not the code exchange or a refresh,
// which RFC 8707 §2.2 has name it again, and fapigo/client refuses a
// request that sets both.
var ResourceExtension = extension.Definition[string]{
	Name:           "resource",
	Cardinality:    extension.Single,
	AllowedSources: extension.SourcePlainParameter | extension.SourceRequestObject,
	MaxBytes:       2048,
}
