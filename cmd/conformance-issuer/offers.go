package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// The Pre-Authorized Code Flow (OID4VCI 1.0 §3.5) and Credential Offers
// (§4.1), on when Config.Offers is set: see its doc comment.

// credentialOfferPath is the Credential Offer Endpoint (§4.1.3) under
// the Credential Issuer's identifier: a by-reference offer's
// credential_offer_uri is this plus the offer's reference.
const credentialOfferPath = "/credential-offer" //nolint:gosec // G101 false positive: an endpoint path, not a credential

// offerLifetime bounds both an offer's pre-authorized code and how long
// a by-reference offer stays fetchable.
const offerLifetime = 10 * time.Minute

// maxTxCodeAttempts is how many wrong Transaction Codes a
// pre-authorized code survives.
const maxTxCodeAttempts = 3

// Bounds on the openid_credential authorization_details a pre-authorized
// code's token carries: one entry per offered configuration. Depth 6
// takes claims (5 deep) and their display (6): RedeemPreAuthorizedCode
// accepts and mints both, and spends the code before the Authorization
// Server parses what it minted.
const (
	maxCredentialAuthorizationDetails = 2
	maxAuthorizationDetailBytes       = 4 << 10
	maxAuthorizationDetailsBytes      = maxCredentialAuthorizationDetails * maxAuthorizationDetailBytes
	maxAuthorizationDetailsDepth      = 6
)

// credentialAuthorizationDetails registers openid_credential
// authorization_details with the Authorization Server, for the tokens
// that carry them (§6.2): a pre-authorized code's, minted with
// credential_identifiers or redeemed with a Token Request naming
// configurations in authorization_details (§6.1.1), and, under
// Config.AuthorizationDetails, an authorization code's whose PAR
// requested them (§5.1.1). fapigo/server issues no token carrying a
// type Config.RAR doesn't register. A token request leaving out a
// granted object while the token keeps its configuration's scope is
// refused (issuer.AuthorizationDetailRARDefinition): the configurations'
// scopes are cfg's, as the Credential Issuer's are.
func credentialAuthorizationDetails(cfg Config, issuerURL fapi.URL) (*extension.RARRegistry, error) {
	scopes := issuer.Config{Issuer: issuerURL, CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
		cfg.CredentialConfigurationID: {Scope: cfg.Scope},
	}}
	if cfg.Mdoc != nil {
		scopes.CredentialConfigurationsSupported[cfg.Mdoc.CredentialConfigurationID] = issuer.CredentialConfiguration{Scope: cfg.Mdoc.Scope}
	}
	return extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: maxAuthorizationDetailsBytes, MaxDepth: maxAuthorizationDetailsDepth},
		issuer.AuthorizationDetailRARDefinition(scopes, maxCredentialAuthorizationDetails, maxAuthorizationDetailBytes))
}

// offerRequest is what POST /offers takes.
type offerRequest struct {
	// Grant is "pre-authorized_code" or "authorization_code".
	Grant string `json:"grant"`
	// CredentialConfigurationIDs are the offered configurations.
	CredentialConfigurationIDs []string `json:"credential_configuration_ids"`
	// TxCode, for a pre-authorized code, is the Transaction Code it's
	// redeemed with: none when empty.
	TxCode string `json:"tx_code,omitempty"`
	// CredentialIdentifiers, for a pre-authorized code, has its token
	// carry a credential_identifier per configuration (§6.2).
	CredentialIdentifiers bool `json:"credential_identifiers,omitempty"`
	// ByReference serves the offer at the Credential Offer Endpoint and
	// returns a credential_offer_uri (§4.1.3) instead of the offer by
	// value.
	ByReference bool `json:"by_reference,omitempty"`
}

// offerResponse is what POST /offers answers.
type offerResponse struct {
	// URI is the openid-credential-offer:// deep link (§4.1.2).
	URI string `json:"uri"`
	// IssuerState is an authorization code offer's issuer_state.
	IssuerState string `json:"issuer_state,omitempty"`
}

// hasUnknownMembers reports whether body, a JSON offerRequest, has a
// member offerRequest doesn't define: a misspelled option is refused,
// not ignored.
func hasUnknownMembers(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(&offerRequest{}) != nil
}

// maxOfferRequestBytes bounds a POST /offers body.
const maxOfferRequestBytes = 4 << 10

// offersHandler mints Credential Offers on POST /offers, standing in for
// the issuer's own business process (a counter, an enrolment portal) a
// real issuer would offer credentials from. It's served on its own
// loopback listener (Config.Offers.ListenAddr), never with the
// Credential Issuer's endpoints: whoever reaches it gets an offer.
func offersHandler(iss *issuer.Issuer, cfg Config) http.Handler {
	scopes := map[string]string{cfg.CredentialConfigurationID: cfg.Scope}
	if cfg.Mdoc != nil {
		scopes[cfg.Mdoc.CredentialConfigurationID] = cfg.Mdoc.Scope
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /offers", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOfferRequestBytes))
		var req offerRequest
		if err != nil || strictjson.Unmarshal(body, &req) != nil || hasUnknownMembers(body) {
			http.Error(w, "malformed offer request", http.StatusBadRequest)
			return
		}
		resp, err := mintOffer(r, iss, scopes, req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(resp)
	})
	if cfg.lists != nil {
		mux.HandleFunc("POST /status", cfg.lists.statusHandler)
	}
	return mux
}

// mintOffer creates the offer req asks for.
func mintOffer(r *http.Request, iss *issuer.Issuer, scopes map[string]string, req offerRequest) (offerResponse, error) {
	if len(req.CredentialConfigurationIDs) == 0 {
		return offerResponse{}, errors.New("credential_configuration_ids is required")
	}
	var offerScopes []string
	for _, id := range req.CredentialConfigurationIDs {
		scope, ok := scopes[id]
		if !ok {
			return offerResponse{}, fmt.Errorf("unknown credential_configuration_id %q", id)
		}
		offerScopes = append(offerScopes, scope)
	}
	switch req.Grant {
	case "pre-authorized_code":
		subject, err := randomValue()
		if err != nil {
			return offerResponse{}, err
		}
		result, err := iss.CreatePreAuthorizedOffer(r.Context(), issuer.CreatePreAuthorizedOfferRequest{
			CredentialConfigurationIDs: req.CredentialConfigurationIDs, Scopes: offerScopes,
			CredentialIdentifiers: req.CredentialIdentifiers, Subject: subject,
			TxCode: req.TxCode, NoTxCode: req.TxCode == "", Lifetime: offerLifetime, ByReference: req.ByReference,
		})
		if err != nil {
			return offerResponse{}, err
		}
		return offerResponse{URI: result.URI}, nil
	case "authorization_code":
		if req.TxCode != "" || req.CredentialIdentifiers {
			return offerResponse{}, errors.New("tx_code and credential_identifiers are for a pre-authorized code")
		}
		state, err := randomValue()
		if err != nil {
			return offerResponse{}, err
		}
		result, err := iss.CreateCredentialOffer(r.Context(), issuer.CreateCredentialOfferRequest{
			CredentialConfigurationIDs: req.CredentialConfigurationIDs,
			Grants:                     &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: state}},
			ByReference:                req.ByReference,
		})
		if err != nil {
			return offerResponse{}, err
		}
		return offerResponse{URI: result.URI, IssuerState: state}, nil
	default:
		return offerResponse{}, errors.New(`grant must be "pre-authorized_code" or "authorization_code"`)
	}
}

// randomValue is 128 random bits, hex-encoded: a pre-authorized code's
// subject, or an offer's issuer_state.
func randomValue() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
