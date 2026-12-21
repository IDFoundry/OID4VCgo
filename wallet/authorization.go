package wallet

import (
	"encoding/json"
	"fmt"

	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/extension"

	"go.idfoundry.dev/oid4vcgo"
)

// BuildAuthorizationRequest translates a resolved Credential Offer and
// the caller's own chosen scope(s) into a client.BeginAuthorizationRequest
// — ready to pass directly to (*client.Client).BeginAuthorization,
// fapigo/client's own entry point into the Authorization Code Flow.
// This is OID4VCI's own Authorization Code Flow (§4) — not to be
// confused with ParseAuthorizationRequestContext (authorization_request.go),
// this package's unrelated OID4VP Authorization Request parser; the
// two share a noun because both specs do, not because they're the
// same exchange.
//
// This package deliberately doesn't wrap BeginAuthorization,
// HandleAuthorizationResponse or ExchangeCode themselves: driving that
// flow, and turning its result into a sender-constrained client via
// (*client.Client).ProtectedResource, is squarely fapigo/client's own
// public API, the same way issuer never wraps fapigo/server's
// Authorization/Token Endpoints. Once ExchangeCode returns a
// client.TokenSet, pass fapiClient.ProtectedResource(tokenSet) as
// RequestCredential's own resource parameter.
//
// scopes is the caller's own resolved scope value(s) for the Credential
// Configuration(s) it wants — typically each
// credential_configurations_supported[id].scope from the Issuer's own
// Metadata (§5.1.2: "Using Scope Parameter"). PlanAuthorization works
// them out from the offer and FetchCredentialIssuerMetadata's result.
//
// If offer carries an authorization_code grant with a non-empty
// IssuerState, it's attached as the issuer_state extension parameter
// per §4.1.1's own MUST: "If the Wallet decides to use the
// Authorization Code Flow and received a value for this parameter, it
// MUST include it in the subsequent Authorization Request to the
// Authorization Server as the issuer_state parameter value."
func BuildAuthorizationRequest(offer oid4vci.CredentialOffer, scopes []string) (client.BeginAuthorizationRequest, error) {
	if len(scopes) == 0 {
		return client.BeginAuthorizationRequest{}, fmt.Errorf("wallet: build authorization request: at least one scope is required")
	}
	return buildAuthorizationRequest(offer, scopes)
}

// buildAuthorizationRequest is BuildAuthorizationRequest without its
// check for a scope.
func buildAuthorizationRequest(offer oid4vci.CredentialOffer, scopes []string) (client.BeginAuthorizationRequest, error) {
	req := client.BeginAuthorizationRequest{Scope: scopes}
	if offer.CredentialIssuer != "" {
		// OpenID4VCI §5.1.2, RFC 8707: the token is for this Credential
		// Issuer. fapigo/client sends it on the pushed request, again on
		// the code exchange, and keeps it for refreshes.
		req.Resource = []string{offer.CredentialIssuer}
	}

	if offer.Grants == nil || offer.Grants.AuthorizationCode == nil || offer.Grants.AuthorizationCode.IssuerState == "" {
		return req, nil
	}
	if err := extension.Set(&req.Extensions, oid4vci.IssuerStateParameter(), offer.Grants.AuthorizationCode.IssuerState); err != nil {
		return client.BeginAuthorizationRequest{}, fmt.Errorf("wallet: build authorization request: attach issuer_state: %w", err)
	}
	return req, nil
}

// BuildAuthorizationRequestForPlan is BuildAuthorizationRequest for
// plan: its scopes, and its authorization_details for the offered
// configurations without a scope (RFC 9396, OpenID4VCI §5.1.1).
func BuildAuthorizationRequestForPlan(offer oid4vci.CredentialOffer, plan AuthorizationPlan) (client.BeginAuthorizationRequest, error) {
	if len(plan.Scopes) == 0 && len(plan.AuthorizationDetails) == 0 {
		return client.BeginAuthorizationRequest{}, fmt.Errorf("wallet: build authorization request: the plan requests nothing")
	}
	req, err := buildAuthorizationRequest(offer, plan.Scopes)
	if err != nil {
		return client.BeginAuthorizationRequest{}, err
	}
	for i, d := range plan.AuthorizationDetails {
		raw, err := json.Marshal(d)
		if err != nil {
			return client.BeginAuthorizationRequest{}, fmt.Errorf("wallet: build authorization request: authorization_details[%d]: %w", i, err)
		}
		req.AuthorizationDetails = append(req.AuthorizationDetails, raw)
	}
	return req, nil
}
