package issuer

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"go.idfoundry.dev/fapigo/extension"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// This file is mostly documentation: its one function,
// AuthorizationResources, is the consent step's resource decision (see
// "Restricting access tokens to this Credential Issuer" below). See the
// package doc comment's own "Status" section for why: this
// package deliberately doesn't wrap fapigo/server's own Authorization/
// Token Endpoints (mirrors wallet's own "never wraps fapigo/client's
// BeginAuthorization/ExchangeCode" stance — see wallet/authorization.go's
// doc comment). A deployment that wants its Credential Issuer to also
// act as the FAPI 2.0 Authorization Server OID4VCI 1.0 §5/HAIP 1.0 §4
// describe constructs and drives a *fapigo/server.Server directly,
// using its own public API exactly as any other fapigo/server caller
// would. What follows is the integration recipe for doing that
// alongside an *Issuer, not new production code.
//
// Publish the AS metadata using Metadata.WriteJSON at the RFC 8414 URL.
// Drop a trailing slash from the AS identifier's path and insert
// /.well-known/oauth-authorization-server between the host and the path.
// Mount [NewMetadataHandler] separately for the Credential Issuer, whose
// discovery route keeps its identifier's trailing slash (§12.2.2).
//
// # Registering issuer_state
//
// OID4VCI 1.0 §4.1.1's own issuer_state authorization parameter should
// be registered in the Authorization Server's own
// server.Config.Extensions (fapigo/extension.Registry) — an
// unregistered authorization request parameter no longer fails the
// whole Pushed Authorization Request (RFC 6749 §3.1/RFC 9126 §2.1
// require tolerating one, fixed in FAPIgo's own
// fix!: ignore unrecognized authorization request parameters at
// PAR/CIBA), but fapigo/extension.Registry.Parse still deletes an
// unregistered parameter's value as it goes rather than forwarding it
// anywhere — so skipping registration no longer produces a loud
// rejection at PAR time, it silently drops issuer_state instead,
// which is a worse failure mode to discover later, not a better one to
// skip. Use oid4vci.IssuerStateParameter(), exported specifically so
// both sides of this handshake share one canonical
// extension.Definition[string] value rather than risking two
// independently-declared copies drifting apart:
//
//	extensions, err := extension.NewRegistry(oid4vci.IssuerStateParameter() /* , any others this deployment needs */)
//	cfg := server.Config{ /* ... */ Extensions: extensions}
//
// haip.RecommendedAuthorizationServerConfig returns a server.Config
// with this registry and the rest of HAIP's Authorization Server
// settings already set.
//
// wallet.BuildAuthorizationRequest already attaches issuer_state to the
// Wallet's own outbound Authorization Request using this exact
// Definition (via fapigo/extension.Set) whenever a resolved Credential
// Offer's authorization_code grant carries one (§4.1.1's own MUST).
//
// # Reading issuer_state at the consent step
//
// Once registered, issuer_state is readable at the interaction step:
// (*server.Server).BeginAuthorization's InteractionRequired.Interaction
// (a server.InteractionRequest) carries the request's registered
// extension values in Extensions, whether the Wallet sent them as
// plain PAR parameters or inside a signed request object:
//
//	state, ok := extension.Get(action.Interaction.Extensions, oid4vci.IssuerStateParameter())
//
// That's where a Credential Issuer correlates the authorization back to
// the Credential Offer that started it — to show the resource owner
// what's being issued, or to look up the pending issuance — with no
// need to capture the value off the PAR request itself.
//
// The Wallet sends whatever issuer_state its offer carried, and a
// Credential Offer can reach anyone, so issuer_state only says which
// offer: it doesn't authenticate the End-User. Authenticate them at the
// consent step and check they're the one the offer was made for before
// issuing their Credential, and make issuer_state an unguessable value
// (CreateCredentialOffer doesn't choose it).
//
// BeginAuthorization returns the InteractionRequest once, and the
// consent step needs it back, with the handle, when the holder submits.
// fapigo/server/interactioncookie carries both in one AES-256-GCM-sealed
// cookie on the browser that began the authorization: Set it with
// BeginAuthorization's InteractionRequired before rendering the consent
// page, put the tag Set returns in the form (interactioncookie.FormField),
// Read it with that tag when the form comes back (issuer_state is in the
// restored request's Extensions, as above), and Clear it once
// CompleteAuthorization has run. The tag stops a form from a page whose
// interaction another tab replaced from completing the replacement. Sealed, the request can't be altered —
// which matters, because issuer_state decides whose Credential is
// issued, and CompleteAuthorization checks only the grant's scopes
// against the request the server stored — and the approval can only be
// submitted from that browser. Any instance holding the cookie's key can
// finish the interaction. The cookie isn't a CSRF defence: refuse a
// consent form posted from another origin too. If you keep the state
// elsewhere instead (InteractionRequest.MarshalText, restored with
// server.ParseInteractionRequest and server.ParseInteractionHandle),
// keep it where only your application can write it, for the same
// reason. examples/passport-vdc's issuer uses the cookie.
//
// # Restricting access tokens to this Credential Issuer
//
// An Authorization Server serving several Credential Issuers issues
// each one's tokens with the same "iss", and a Subject that's
// meaningful to one issuer only, so a token must be addressed to the
// Credential Issuer whose consent step authorized it. The Wallet's RFC
// 8707 resource chooses the token's audience. List each Credential
// Issuer the Authorization Server serves in its
// server.Config.Resources, and have each one's consent step grant only
// that Credential Issuer, with AuthorizationResources:
//
//	resources, err := iss.AuthorizationResources(action.Interaction.Resources)
//	if err != nil {
//		result = server.Deny("the request names another resource")
//	} else {
//		result = server.Authorize(subject, authCtx, server.GrantedAuthorization{
//			Scope: granted, Resources: resources,
//		})
//	}
//
// Register AuthorizationDetailRARDefinition in the Authorization
// Server's Config.RAR: it refuses a token request that leaves a granted
// openid_credential object out while the token keeps the scope of the
// object's configuration, which would then grant it whole. A consent
// step granting such objects grants, beside them, only the scopes of
// configurations they don't name (UndetailedScopes), so that a Wallet
// asking for a token for one of them can still leave the others out.
//
// For an approved interaction, GrantAuthorizationDetails turns the requested
// credential objects into §6.2 token-response objects. Resolve each identifier
// from the datasets this subject consented to for this issuer. When the wallet
// used authorization_details, issue identifiers for those datasets. A request
// using scopes alone can issue by credential_configuration_id and need not
// introduce authorization_details. Keep the approved claims at issuance.
//
//
// Leaving GrantedAuthorization.Resources nil grants every resource the
// request named: a Wallet whose request names another Credential
// Issuer, and whose consent step here signs in this Credential Issuer's
// user-42, would get a token the other one takes for its own user-42.
// Narrowing the grant to this Credential Issuer is refused when the
// request didn't name it, so such a request must be denied. Verify the
// tokens at the Credential Endpoint for the same identifier
// (fapigo/serverresource's Options.Resource), and restrict the
// pre-authorized code grant's tokens to it too
// (RedeemedPreAuthorizedCode.Resource), and their refresh tokens (see
// "Refreshing credentials" below).
//
// A token issued without a resource is addressed to the Authorization
// Server itself, and a Credential Issuer whose identifier is the
// Authorization Server's own (Config.AuthorizationServers empty) takes
// every such token as its own, whichever Credential Issuer's grant it
// came from: one refreshed from a refresh token issued without
// Resources, one from a consent step that grants a request naming no
// resource without asking AuthorizationResources, or one from a grant
// made before the tokens were restricted. So a Credential Issuer must
// not share its identifier with an Authorization Server that serves
// other Credential Issuers too. Give the Authorization Server an
// identifier of its own, listed in each Credential Issuer's
// Config.AuthorizationServers and in none's
// Config.AcceptedAccessTokenAudiences: a token addressed to it is then
// refused by every one. Where the identifier can't change, confine
// every wallet client to the Credential Issuers it serves, listing each
// (fapigo's storage.RegisteredClientConfig.AllowedResources, and
// server.Config.AutomaticRegistration.AllowedResources for
// automatically registered clients): the Authorization Server then
// issues no token addressed to itself, and refuses with invalid_target
// a request, refresh or embedder-issued token that names none of them,
// including the refresh of a grant made without resources. The
// co-hosted Credential Issuer's own Wallets must then name it as their
// resource too, though its metadata lists no authorization_servers.
// New can't tell whether its Authorization Server serves others, so it
// checks neither.
//
// # Credential Endpoint access tokens
//
// A Wallet presents whatever access token the paired Authorization
// Server issued (via (*server.Server).ExchangeAuthorizationCode or
// RefreshAccessToken) back to the Credential Endpoint. Verifying that
// presented token is fapigo/resource.Verifier.Verify's own job, not
// this package's or fapigo/server's — see AuthorizedRequest's own doc
// comment for how its result is adapted into RequestCredential's own
// input. fapigo/server and fapigo/resource are independent fapigo
// packages for exactly this reason: issuing a token and verifying one
// presented later are different roles with different request-context
// needs (RFC 9449 DPoP proof/mTLS certificate at verification time),
// the same client/server split this repo's own ARCHITECTURE.md
// describes for FAPIgo generally.
//
// # Refreshing credentials
//
// A refresh token (OpenID4VCI 1.0 §13.5) lets a Wallet get fresh
// credentials — a new batch, for new holder keys — with no holder
// present. Issue one only when the issuer will issue again from data it
// keeps, and:
//   - Keep the token's lifetime (server.Config.Limits.
//     RefreshTokenLifetime) no longer than the data is kept, and delete
//     the data when the grant ends.
//   - Bind it to the Wallet instance: with Wallet Attestation,
//     fapigo/server binds it to the attestation's key, so another
//     installation of the same wallet can't redeem it.
//   - Serve token revocation (RFC 7009, server.Server.RevokeToken), so a
//     Wallet deleting the credential ends the grant; RevokeToken reports
//     which grant ended, to delete what was kept for it.
//   - Bound how often one grant is redeemed: each refresh takes new
//     status list indices, which are shared by every credential.
//
// For the pre-authorized code grant, redeem the code with
// RedeemPreAuthorizedCode, and issue both tokens with fapigo/server
// under one GrantID: the access token with server.Server.IssueAccessToken,
// and the refresh token with server.Server.IssueRefreshToken, so that
// revoking the grant ends both. ExchangePreAuthorizedCode's access
// token, minted through Dependencies.AccessTokens, names no grant:
// revoking the grant ends a refresh token issued for it
// (ExchangePreAuthorizedCodeResult.RefreshToken), but not that access
// token, which stays usable until it expires. AssuranceProduction
// keeps its lifetime (Config.Limits.AccessTokenLifetime) to at most
// MaxProductionAccessTokenLifetime, with no opt-out: tokens that must
// live longer are the Authorization Server's to issue. Restrict the
// refresh token to this Credential Issuer, as the access token is
// (RedeemedPreAuthorizedCode.Resource, which is Config.Issuer):
//
//	refresh, err := srv.IssueRefreshToken(ctx, server.IssueRefreshTokenRequest{
//		GrantType: grantType, Client: attested, Binding: binding, Subject: subject,
//		Scope: redeemed.Scope, GrantID: grantID,
//		Resources: []string{redeemed.Resource},
//	})
//
// Without Resources, each access token it refreshes into is addressed
// to the Authorization Server: refused here unless this Credential
// Issuer shares the Authorization Server's identifier or lists it in
// Config.AcceptedAccessTokenAudiences, and taken by a Credential Issuer
// sharing it for its own.
//
// Refresh tokens issued before the access tokens were restricted carry
// no resources either. Where the Authorization Server has an identifier
// of its own, their access tokens are now refused at the Credential
// Endpoint with invalid_token, and the Wallet must authorize again;
// revoke them to have it learn so at the Token Endpoint instead. Where
// a Credential Issuer shares the Authorization Server's identifier
// while it serves others, end them before the upgrade goes live:
// confine the wallet clients as above, which refuses their refresh with
// invalid_target, or revoke them.

// UndetailedScopes returns scopes without the Scope of each of this
// Credential Issuer's credential configurations that one of details —
// the "openid_credential" authorization_details a consent step grants
// — names: the scopes to grant beside them (server.GrantedAuthorization's
// Scope and AuthorizationDetails). A Wallet may ask for a configuration
// by both (OpenID4VCI 1.0 §5.1.2), and the authorization_details object
// is what holds then: the consent step may narrow it to fewer claims,
// and to credential_identifiers it mints. Granting the configuration's
// scope beside it would undo that: a token request may leave a granted
// object out (authorization_details=[], RFC 9396 §6.1), and the scope
// alone would then authorize the configuration by
// credential_configuration_id, for every claim.
// AuthorizationDetailRARDefinition refuses such a token request; without
// the scope in the grant, the Wallet may leave the object out. A scope
// several configurations share goes when a
// detail names any of them: grant the others by authorization_details
// too. A detail that doesn't parse, or isn't for this Credential
// Issuer, is passed by.
//
// It may leave none of the scope values a request asked for: the Wallet
// asked for the configuration by its object and its scope alone.
// fapigo/server's CompleteAuthorization refuses an empty Scope then, as
// a token response can't say nothing was granted. Grant the object as
// requested beside the scope, unnarrowed, since the scope grants the
// configuration whole anyway, or deny the request.
func (iss *Issuer) UndetailedScopes(scopes []string, details []json.RawMessage) []string {
	detailed := map[string]bool{}
	for _, raw := range details {
		var d oid4vci.AuthorizationDetail
		if strictjson.Unmarshal(raw, &d) != nil || !iss.credentialDetail(d) {
			continue
		}
		if cc, ok := iss.cfg.CredentialConfigurationsSupported[d.CredentialConfigurationID]; ok && cc.Scope != "" {
			detailed[cc.Scope] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return detailed[s] })
}

// AuthorizationDetailRARDefinition is
// oid4vci.AuthorizationDetailRARDefinition for the Authorization Server
// of the Credential Issuer cfg configures, with a ValidateOmission hook
// (fapigo's extension.RARDefinition): a token request narrowing a grant
// (RFC 9396 §6.1) that leaves out a granted openid_credential object for
// this Credential Issuer is refused, with invalid_authorization_details,
// while the access token keeps the Scope of the object's credential
// configuration. The object governs a configuration that a scope and an
// object both authorize (OpenID4VCI 1.0 §5.1.2). Without it the scope
// alone would authorize the configuration by credential_configuration_id,
// for every claim, and the claims consent kept and the
// credential_identifiers the Authorization Server minted would be lost.
// Every other omission is allowed: a token for one of two granted
// credentials, an object left out at a refresh whose scope parameter
// leaves its scope out too, an object for another Credential Issuer.
//
// Register it in the Authorization Server's Config.RAR in place of
// oid4vci.AuthorizationDetailRARDefinition, with the same maxObjects and
// maxBytesPerObject. cfg is the Config New is given. Only its Issuer,
// AuthorizationServers and the configurations' IDs, formats and scopes are read, when
// this is called, so the definition can be built before the
// Authorization Server the Issuer's Dependencies need.
func AuthorizationDetailRARDefinition(cfg Config, maxObjects, maxBytesPerObject int) extension.RARDefinition[oid4vci.AuthorizationDetail] {
	type configuration struct{ scope, format string }
	configs := make(map[string]configuration, len(cfg.CredentialConfigurationsSupported))
	for id, cc := range cfg.CredentialConfigurationsSupported {
		configs[id] = configuration{cc.Scope, cc.Format}
	}
	issuerID, listsAuthorizationServers := cfg.Issuer.String(), len(cfg.AuthorizationServers) > 0
	def := oid4vci.AuthorizationDetailRARDefinition(maxObjects, maxBytesPerObject)
	validate := def.Validate
	def.Validate = func(d oid4vci.AuthorizationDetail) error {
		if err := validate(d); err != nil {
			return err
		}
		if cc, ok := configs[d.CredentialConfigurationID]; ok && detailForIssuer(d, issuerID, listsAuthorizationServers) {
			return oid4vci.ValidateClaimPaths(d.Claims, cc.format)
		}
		return nil
	}
	validateRequest := def.ValidateRequest
	def.ValidateRequest = func(d oid4vci.AuthorizationDetail) error {
		if err := validateRequest(d); err != nil {
			return err
		}
		if detailForIssuer(d, issuerID, listsAuthorizationServers) {
			if _, ok := configs[d.CredentialConfigurationID]; !ok {
				return fmt.Errorf("issuer: unsupported credential_configuration_id %q", d.CredentialConfigurationID)
			}
		}
		return nil
	}
	def.ValidateOmission = func(granted oid4vci.AuthorizationDetail, scope []string) error {
		cc, ok := configs[granted.CredentialConfigurationID]
		s := cc.scope
		if !ok || s == "" || !slices.Contains(scope, s) || !detailForIssuer(granted, issuerID, listsAuthorizationServers) {
			return nil
		}
		return fmt.Errorf("issuer: the access token keeps scope %q, so it can't leave out the openid_credential object for %q, which governs it (OpenID4VCI 1.0 §5.1.2)", s, granted.CredentialConfigurationID)
	}
	return def
}

// ErrResourceNotThisIssuer is wrapped by AuthorizationResources' error:
// the authorization request named RFC 8707 resources, none of them this
// Credential Issuer, or it named none where its token would then be
// addressed to an Authorization Server this Credential Issuer doesn't
// accept.
var ErrResourceNotThisIssuer = errors.New("issuer: the authorization request doesn't name this Credential Issuer as its resource")

// AuthorizationResources is the RFC 8707 resources the consent step of
// an authorization for this Credential Issuer grants (fapigo/server's
// GrantedAuthorization.Resources), from the ones the request named
// (InteractionRequest.Resources): exactly Config.Issuer, when requested
// includes it. When requested names resources but not Config.Issuer, it
// returns an error wrapping ErrResourceNotThisIssuer, and the consent
// step must Deny the request: granting it would give the Wallet a token
// for another resource, under a Subject this Credential Issuer's
// consent step authenticated.
//
// A request that named no resource gets a token addressed to the
// Authorization Server itself. It's granted (nil, nil) when this
// Credential Issuer takes such a token: when it's its own Authorization
// Server (Config.AuthorizationServers is empty, so the Authorization
// Server's identifier is Config.Issuer), or when
// Config.AcceptedAccessTokenAudiences lists one. Otherwise it's refused
// as a foreign resource is: OpenID4VCI 1.0 §5.1.2 has a Wallet send the
// Credential Issuer's identifier as its resource when the metadata
// lists authorization_servers.
//
// See "Restricting access tokens to this Credential Issuer" above.
func (iss *Issuer) AuthorizationResources(requested []string) ([]string, error) {
	own := iss.cfg.Issuer.String()
	switch {
	case slices.Contains(requested, own):
		return []string{own}, nil
	case len(requested) > 0:
		return nil, fmt.Errorf("%w: it names %q", ErrResourceNotThisIssuer, requested)
	case len(iss.cfg.AuthorizationServers) == 0 || len(iss.cfg.AcceptedAccessTokenAudiences) > 0:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: it names none, and a token addressed to the Authorization Server isn't accepted here (config.accepted_access_token_audiences)", ErrResourceNotThisIssuer)
	}
}
