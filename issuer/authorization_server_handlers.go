package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/oid4vcgo"
)

// AuthorizationServerHandlers serves OAuth discovery and the Token Endpoint
// for an issuer paired with FAPIgo. Mount PAR and authorization on the same
// server and supply the application's consent and end-user authentication.
type AuthorizationServerHandlers struct {
	Metadata http.Handler
	Token    http.Handler
}

// AuthorizationServerHandlers uses the FAPIgo server's client authentication,
// replay protection, nonce policy and supported grants. Register
// oid4vci.PreAuthorizedCodeGrantType in server.Config.AdditionalGrantTypes
// when PreAuthorizedCodes is configured. The verified grant uses Wallet
// Attestation and DPoP. The anonymous grant uses DPoP and requires an
// AccessTokens adapter capable of issuing tokens without a client ID.
func (iss *Issuer) AuthorizationServerHandlers(srv *server.Server) (AuthorizationServerHandlers, error) {
	if srv == nil {
		return AuthorizationServerHandlers{}, errors.New("issuer: authorization server is required")
	}
	metadata := srv.Metadata(context.Background())
	asID := metadata.Issuer.String()
	if iss.authorizationServerID(asID) == "" {
		return AuthorizationServerHandlers{}, errors.New("issuer: paired authorization server must be listed by the credential issuer")
	}
	preAuthorized := iss.deps.PreAuthorizedCodes != nil
	if preAuthorized != slices.Contains(metadata.GrantTypesSupported, oid4vci.PreAuthorizedCodeGrantType) {
		return AuthorizationServerHandlers{}, errors.New("issuer: configure both the pre-authorized code store and the authorization server's pre-authorized grant")
	}
	for _, grant := range metadata.GrantTypesSupported {
		switch grant {
		case "authorization_code", "refresh_token", "client_credentials", server.CIBAGrantType, oid4vci.PreAuthorizedCodeGrantType:
		default:
			return AuthorizationServerHandlers{}, fmt.Errorf("issuer: token handler does not serve the configured grant %q", grant)
		}
	}
	_, verified := iss.cfg.PreAuthorizedCodeClientAuthentication.(VerifiedPreAuthorizedCode)
	anonymous := preAuthorized && !verified
	if anonymous && iss.deps.AccessTokens == nil {
		return AuthorizationServerHandlers{}, errors.New("issuer: anonymous pre-authorized grant requires an AccessTokens adapter")
	}
	return AuthorizationServerHandlers{
		Metadata: asMetadataHandler(srv, anonymous),
		Token:    issuerTokenEndpoint{iss: iss, srv: srv, asID: asID, grants: metadata.GrantTypesSupported, anonymous: anonymous},
	}, nil
}

func asMetadataHandler(srv *server.Server, anonymous bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(struct {
				server.Metadata
				Anonymous bool `json:"pre-authorized_grant_anonymous_access_supported,omitempty"`
			}{srv.Metadata(r.Context()), anonymous})
		}
	})
}

type issuerTokenEndpoint struct {
	iss       *Issuer
	srv       *server.Server
	asID      string
	grants    []string
	anonymous bool
}

func (h issuerTokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		server.NewError(server.ErrorInvalidRequest, http.StatusMethodNotAllowed, "method not allowed").WriteJSON(w)
		return
	}
	result, err := h.token(r)
	if err != nil {
		var ie *Error
		if errors.As(err, &ie) {
			ie.WriteJSON(w)
		} else {
			server.WriteError(w, err)
		}
		return
	}
	result.WriteJSON(w)
}

type tokenResponse interface{ WriteJSON(http.ResponseWriter) }

func (h issuerTokenEndpoint) token(r *http.Request) (tokenResponse, error) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	if slices.Contains(h.grants, req.GrantType()) {
		switch req.GrantType() {
		case oid4vci.PreAuthorizedCodeGrantType:
			return h.preAuthorizedToken(r, req)
		case "authorization_code":
			return h.srv.ExchangeAuthorizationCode(ctx, req.AuthorizationCodeExchange())
		case "refresh_token":
			return h.srv.RefreshAccessToken(ctx, req.RefreshToken())
		case "client_credentials":
			return h.srv.RequestClientCredentialsToken(ctx, req.ClientCredentials())
		case server.CIBAGrantType:
			return h.srv.ExchangeBackchannelAuthentication(ctx, req.BackchannelTokenExchange())
		}
	}
	return nil, server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "unsupported grant_type")
}

func preAuthorizedExchange(req server.TokenEndpointRequest, params map[string]string, verified VerifiedTokenRequest) (ExchangePreAuthorizedCodeRequest, error) {
	details, err := ParseAuthorizationDetails(params["authorization_details"])
	if err != nil {
		return ExchangePreAuthorizedCodeRequest{}, err
	}
	return ExchangePreAuthorizedCodeRequest{
		PreAuthorizedCode: params["pre-authorized_code"], TxCode: params["tx_code"],
		Resources: req.Resources(), AuthorizationDetails: details, Verified: &verified,
	}, nil
}

func (h issuerTokenEndpoint) preAuthorizedToken(r *http.Request, req server.TokenEndpointRequest) (tokenResponse, error) {
	params, err := req.Parameters()
	if err != nil {
		return nil, err
	}
	if h.anonymous {
		return h.anonymousToken(r, req, params)
	}
	ctx := r.Context()
	client, err := h.srv.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
	if err != nil {
		return nil, err
	}
	binding, err := h.srv.VerifyTokenRequestBinding(ctx, client.Client(), req)
	if err != nil {
		return nil, err
	}
	if binding.SenderConstrain() != storage.SenderConstrainDPoP {
		return nil, server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, "this grant requires DPoP")
	}
	exchange, err := preAuthorizedExchange(req, params, VerifiedTokenRequest{AuthorizationServer: h.asID, ClientID: client.Client().ID().String(), DPoPThumbprint: binding.Thumbprint(), NextDPoPNonce: binding.NextDPoPNonce()})
	if err != nil {
		return nil, err
	}
	redeemed, err := h.iss.RedeemPreAuthorizedCode(ctx, exchange)
	if err != nil {
		return nil, err
	}
	subject, err := server.NewSubjectID(redeemed.Subject)
	if err != nil {
		return nil, err
	}
	var raw []json.RawMessage
	for _, d := range redeemed.AuthorizationDetails {
		item, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		raw = append(raw, item)
	}
	return h.srv.IssueAccessToken(ctx, server.IssueAccessTokenRequest{
		GrantType: oid4vci.PreAuthorizedCodeGrantType, Client: client, Binding: binding, Subject: subject,
		Scope: redeemed.Scope, AuthorizationDetails: raw, Resources: []string{redeemed.Resource},
	})
}

func (h issuerTokenEndpoint) anonymousToken(r *http.Request, req server.TokenEndpointRequest, params map[string]string) (tokenResponse, error) {
	auth := req.AttestedClientAuthentication()
	if len(auth.ClientAttestations) > 0 || len(auth.ClientAttestationPoPs) > 0 ||
		len(r.Header.Values("Authorization")) > 0 || params["client_secret"] != "" ||
		params["client_assertion_type"] != "" || params["client_assertion"] != "" || server.PeerCertificateFromHTTP(r) != nil {
		return nil, server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, "this grant takes no client authentication")
	}
	b, err := h.srv.VerifyTokenRequestDPoP(r.Context(), req)
	if err != nil {
		return nil, err
	}
	exchange, err := preAuthorizedExchange(req, params, VerifiedTokenRequest{AuthorizationServer: h.asID, DPoPThumbprint: b.Thumbprint, NextDPoPNonce: b.NextDPoPNonce})
	if err != nil {
		return nil, err
	}
	return h.iss.ExchangePreAuthorizedCode(r.Context(), exchange)
}
