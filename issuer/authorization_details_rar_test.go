package issuer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// withCredentialAuthorizationDetails has the test Authorization Server
// take openid_credential authorization_details at PAR, as
// issuer.AuthorizationDetailRARDefinition declares them for the
// fixture's identity credential (scope identity_credential), from a
// client registered for the type.
func withCredentialAuthorizationDetails(t *testing.T) func(*server.Config, *server.Dependencies, *storage.RegisteredClientConfig) {
	t.Helper()
	credentialIssuer := issuer.Config{
		Issuer: mustIssuerURL(t, testIssuer),
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			testSDJWTConfigID: {Scope: "identity_credential"},
		},
	}
	registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 8 << 10, MaxDepth: 6}, issuer.AuthorizationDetailRARDefinition(credentialIssuer, 2, 4<<10))
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	return func(cfg *server.Config, deps *server.Dependencies, client *storage.RegisteredClientConfig) {
		cfg.RAR = registry
		deps.AuthorizationCodeRARPolicy = server.AllowRequestedAuthorizationDetails{}
		client.AuthorizationDetailsTypes = []string{oid4vci.AuthorizationDetailsTypeOpenIDCredential}
	}
}

func TestCredentialConfigurationAtPAR(t *testing.T) {
	cfg := issuer.Config{
		Issuer:                            mustIssuerURL(t, testIssuer),
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{"unscoped": {}},
	}
	registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 8192, MaxDepth: 6}, issuer.AuthorizationDetailRARDefinition(cfg, 2, 4096))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, issuer string
		accepted   bool
	}{
		{"unscoped", testIssuer, true},
		{"unknown", testIssuer, false},
		{"foreign", "https://other-issuer.example", true},
	} {
		raw, err := json.Marshal([]oid4vci.AuthorizationDetail{{Type: oid4vci.AuthorizationDetailsTypeOpenIDCredential, CredentialConfigurationID: tc.id, Locations: []string{tc.issuer}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := registry.ParseRequest(raw); (err == nil) != tc.accepted {
			t.Errorf("PAR configuration %s at %s: %v", tc.id, tc.issuer, err)
		}
		if _, err := registry.Parse(raw); err != nil {
			t.Errorf("read previously granted configuration %s: %v", tc.id, err)
		}
	}
}

func TestConsentDatasetsBelongToSubjectAndIssuer(t *testing.T) {
	cfg := validConfig(t)
	iss := newTestIssuer(t, cfg, validDependencies(t))
	registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 8192, MaxDepth: 6}, issuer.AuthorizationDetailRARDefinition(cfg, 2, 4096))
	if err != nil {
		t.Fatal(err)
	}
	parse := func(locations []string) extension.RARValues {
		t.Helper()
		raw, err := json.Marshal([]oid4vci.AuthorizationDetail{{Type: oid4vci.AuthorizationDetailsTypeOpenIDCredential, CredentialConfigurationID: testSDJWTConfigID, Locations: locations}})
		if err != nil {
			t.Fatal(err)
		}
		v, err := registry.ParseRequest(raw)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	called := 0
	selectDataset := func(_ context.Context, issuerID, subject, config string) ([]string, error) {
		called++
		if issuerID != cfg.Issuer.String() || subject != "holder" || config != testSDJWTConfigID {
			return nil, errors.New("no approved dataset")
		}
		return []string{"record-42"}, nil
	}
	requested := parse([]string{testIssuer, "https://other.example"})
	raw, err := iss.GrantAuthorizationDetails(t.Context(), "holder", requested, selectDataset)
	if err != nil || len(raw) != 1 {
		t.Fatalf("consent: %s, %v", raw, err)
	}
	var d oid4vci.AuthorizationDetail
	if err := json.Unmarshal(raw[0], &d); err != nil || len(d.Locations) != 1 || d.Locations[0] != testIssuer || len(d.CredentialIdentifiers) != 1 || d.CredentialIdentifiers[0] != "record-42" {
		t.Fatalf("grant: %v %v", d, err)
	}
	if _, err := iss.GrantAuthorizationDetails(t.Context(), "another", requested, selectDataset); err == nil {
		t.Fatal("granted a dataset for another subject")
	}
	if _, err := iss.GrantAuthorizationDetails(t.Context(), "holder", parse([]string{"https://other.example"}), selectDataset); err == nil {
		t.Fatal("granted a foreign credential configuration")
	}
	if raw, err := iss.GrantAuthorizationDetails(t.Context(), "holder", extension.RARValues{}, selectDataset); err != nil || len(raw) != 0 {
		t.Fatalf("scope-only: %s, %v", raw, err)
	}
	if called != 2 {
		t.Fatalf("dataset lookups = %d, want 2", called)
	}
}

// credentialASFlow is one authorization at a test Authorization Server
// taking openid_credential authorization_details.
type credentialASFlow struct {
	srv       *server.Server
	clientKey *ecdsa.PrivateKey
	now       time.Time
}

// pushCredentialAuthorizationDetails pushes an authorization request
// carrying details as its authorization_details, and asking for
// extraScopes beside the configuration's scope, to a fresh test
// Authorization Server taking them.
func pushCredentialAuthorizationDetails(t *testing.T, details string, extraScopes ...string) (credentialASFlow, server.PushAuthorizationResult, error) {
	t.Helper()
	allowExtra := func(_ *server.Config, _ *server.Dependencies, client *storage.RegisteredClientConfig) {
		client.AllowedScopes = append(client.AllowedScopes, extraScopes...)
	}
	srv, clientKey, now := newTestAuthorizationServer(t, nil, withCredentialAuthorizationDetails(t), allowExtra)
	params := pushedAuthorizationParameters(buildClientAssertion(t, clientKey, now), "state")
	for i := range params {
		if params[i].Name == "scope" {
			params[i].Value = strings.Join(append([]string{params[i].Value}, extraScopes...), " ")
		}
	}
	params = append(params, server.FormParameter{Name: "authorization_details", Value: details})
	result, err := srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: params}})
	return credentialASFlow{srv: srv, clientKey: clientKey, now: now}, result, err
}

// A Wallet's pushed authorization request naming its own
// credential_identifiers is refused with invalid_authorization_details
// (OpenID4VCI 1.0 §6.2: they're the Authorization Server's to issue), so
// none it chose reaches a grant, a token or the Credential Endpoint's
// Prepare.
func TestAuthorizationServerRefusesClientCredentialIdentifiers(t *testing.T) {
	_, _, err := pushCredentialAuthorizationDetails(t,
		`[{"type":"openid_credential","credential_configuration_id":"IdentityCredential","credential_identifiers":["victim-dataset"]}]`)
	requireInvalidAuthorizationDetails(t, "PushAuthorizationRequest", err)
}

// A Wallet's authorization_details stand on their own when the
// Authorization Server knows none of the scope values sent beside them:
// OpenID4VCI 1.0 §5.1.2 has it ignore unknown ones. Consent and the token
// then have no scope. Without the details, nothing is asked for.
func TestAuthorizationServerIgnoresUnknownScopeBesideDetails(t *testing.T) {
	const details = `[{"type":"openid_credential","credential_configuration_id":"IdentityCredential"}]`
	push := func(details string) (credentialASFlow, server.PushAuthorizationResult, error) {
		srv, clientKey, now := newTestAuthorizationServer(t, nil, withCredentialAuthorizationDetails(t),
			func(cfg *server.Config, _ *server.Dependencies, _ *storage.RegisteredClientConfig) {
				cfg.IgnoreUnregisteredPARScopes = true
			})
		params := pushedAuthorizationParameters(buildClientAssertion(t, clientKey, now), "state")
		for i := range params {
			if params[i].Name == "scope" {
				params[i].Value = "unknown_credential"
			}
		}
		if details != "" {
			params = append(params, server.FormParameter{Name: "authorization_details", Value: details})
		}
		result, err := srv.PushAuthorizationRequest(t.Context(), server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: params}})
		return credentialASFlow{srv: srv, clientKey: clientKey, now: now}, result, err
	}

	_, _, err := push("")
	var serr *server.Error
	if !errors.As(err, &serr) || serr.Code() != server.ErrorInvalidScope {
		t.Fatalf("unknown scope alone: %v, want invalid_scope", err)
	}

	flow, result, err := push(details)
	if err != nil {
		t.Fatalf("unknown scope beside authorization_details: %v", err)
	}
	code := completeCredentialAuthorization(t, flow, result, []string{"minted-1"}, func(scope []string, _ []json.RawMessage) []string {
		if len(scope) != 0 {
			t.Errorf("scope at consent = %v, want none", scope)
		}
		return scope
	})
	token, err := flow.exchange(t, code, "")
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	var granted []oid4vci.AuthorizationDetail
	if err := json.Unmarshal(token.AuthorizationDetails, &granted); err != nil {
		t.Fatal(err)
	}
	if token.Scope != "" || len(granted) != 1 || granted[0].CredentialConfigurationID != testSDJWTConfigID {
		t.Errorf("token: scope %q, authorization_details %s; want no scope and the one requested", token.Scope, token.AuthorizationDetails)
	}
}

// requireInvalidAuthorizationDetails fails t unless err is fapigo's
// invalid_authorization_details.
func requireInvalidAuthorizationDetails(t *testing.T, call string, err error) {
	t.Helper()
	var serr *server.Error
	if !errors.As(err, &serr) || serr.Code() != server.ErrorInvalidAuthorizationDetails {
		t.Fatalf("%s = %v, want invalid_authorization_details", call, err)
	}
}

// authorizeCredentialDetails pushes a request for one openid_credential
// object without credential_identifiers, and has consent grant it with
// mint as its identifiers (none for nil). It returns the flow and the
// authorization code issued.
func authorizeCredentialDetails(t *testing.T, mint []string) (credentialASFlow, string) {
	t.Helper()
	return authorizeCredentialDetailsGranting(t, mint, nil)
}

// authorizeCredentialDetailsGranting is authorizeCredentialDetails for
// a request asking for extraScopes too, whose consent step grants
// grantScope(the requested scope, the granted authorization_details),
// or the requested scope for nil.
func authorizeCredentialDetailsGranting(t *testing.T, mint []string, grantScope func([]string, []json.RawMessage) []string, extraScopes ...string) (credentialASFlow, string) {
	t.Helper()
	flow, result, err := pushCredentialAuthorizationDetails(t,
		`[{"type":"openid_credential","credential_configuration_id":"IdentityCredential"}]`, extraScopes...)
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	return flow, completeCredentialAuthorization(t, flow, result, mint, grantScope)
}

// completeCredentialAuthorization has consent grant the pushed request
// result, as authorizeCredentialDetailsGranting describes, and returns
// the authorization code.
func completeCredentialAuthorization(t *testing.T, flow credentialASFlow, result server.PushAuthorizationResult, mint []string, grantScope func([]string, []json.RawMessage) []string) string {
	t.Helper()
	ctx := context.Background()
	action, err := flow.srv.BeginAuthorization(ctx, server.BeginAuthorizationRequest{RequestURI: result.RequestURI.String(), ClientID: testASClientID})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	interaction, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("BeginAuthorization action = %T, want server.InteractionRequired", action)
	}
	requested, err := extension.RARGet(interaction.Interaction.AuthorizationDetails, oid4vci.AuthorizationDetailRARDefinition(2, 4<<10))
	if err != nil || len(requested) != 1 {
		t.Fatalf("requested authorization_details = %+v, %v", requested, err)
	}
	granted := requested[0].Fields
	granted.Type = oid4vci.AuthorizationDetailsTypeOpenIDCredential
	granted.CredentialIdentifiers = mint
	raw, err := json.Marshal(granted)
	if err != nil {
		t.Fatal(err)
	}
	if len(mint) > 0 {
		iss := newTestIssuer(t, validConfig(t), validDependencies(t))
		details, err := iss.GrantAuthorizationDetails(ctx, "holder", interaction.Interaction.AuthorizationDetails, func(context.Context, string, string, string) ([]string, error) { return mint, nil })
		if err != nil || len(details) != 1 {
			t.Fatalf("credential consent: %s, %v", details, err)
		}
		raw = details[0]
	}
	subjectID, err := server.NewSubjectID("holder")
	if err != nil {
		t.Fatal(err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatal(err)
	}
	authCtx, err := server.NewAuthenticationContext(flow.now, "urn:example:test", nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := interaction.Interaction.Scope
	if grantScope != nil {
		scope = grantScope(scope, []json.RawMessage{raw})
	}
	done, err := flow.srv.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: interaction.Handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{
			Scope: scope, AuthorizationDetails: []json.RawMessage{raw},
		}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization with identifiers %v: %v", mint, err)
	}
	redirect, ok := done.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("CompleteAuthorization = %T, want an AuthorizationRedirect", done)
	}
	destination := redirect.Destination().URL()
	code := destination.Query().Get("code")
	if code == "" {
		t.Fatalf("CompleteAuthorization redirected to %s, without a code", redirect.Destination().String())
	}
	return code
}

// exchange redeems code at the flow's token endpoint, asking for
// details as its authorization_details (none for "").
func (f credentialASFlow) exchange(t *testing.T, code, details string) (server.TokenResult, error) {
	t.Helper()
	params := []server.FormParameter{
		{Name: "grant_type", Value: "authorization_code"},
		{Name: "code", Value: code},
		{Name: "redirect_uri", Value: string(testASRedirectURI)},
		// RFC 7636 Appendix B's verifier for pushedAuthorizationParameters's challenge.
		{Name: "code_verifier", Value: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
		{Name: "client_assertion", Value: buildClientAssertion(t, f.clientKey, f.now)},
		{Name: "client_assertion_type", Value: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
	}
	if details != "" {
		params = append(params, server.FormParameter{Name: "authorization_details", Value: details})
	}
	return f.srv.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP: server.FormRequest{Parameters: params}, DPoPProofs: []string{f.tokenDPoPProof(t)},
	})
}

// tokenDPoPProof builds an RFC 9449 §4.2 DPoP proof for a token request
// at the flow's Authorization Server, with a fresh key.
func (f credentialASFlow) tokenDPoPProof(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Marshal(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"jti": rand.Text(), "htm": "POST", "htu": testASIssuer + "/token", "iat": f.now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := jose.Sign(jose.ES256, key, map[string]any{"typ": "dpop+jwt", "jwk": pub}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// Without credential_identifiers, the request is pushed, and the
// Authorization Server's consent may grant the object with identifiers
// it mints — and only then.
func TestAuthorizationServerGrantsMintedCredentialIdentifiers(t *testing.T) {
	authorizeCredentialDetails(t, []string{"minted-1"})
}

// A token request narrowing its grant (S-31) may not add
// credential_identifiers to a grant that holds none: the code exchange
// is refused with invalid_authorization_details. Exchanging it for the
// grant as it is still works.
func TestAuthorizationServerRefusesTokenRequestCredentialIdentifiers(t *testing.T) {
	flow, code := authorizeCredentialDetails(t, nil)
	_, err := flow.exchange(t, code,
		`[{"type":"openid_credential","credential_configuration_id":"IdentityCredential","credential_identifiers":["victim-dataset"]}]`)
	requireInvalidAuthorizationDetails(t, "ExchangeAuthorizationCode adding credential_identifiers", err)

	flow, code = authorizeCredentialDetails(t, nil)
	if _, err := flow.exchange(t, code, `[{"type":"openid_credential","credential_configuration_id":"IdentityCredential"}]`); err != nil {
		t.Fatalf("ExchangeAuthorizationCode for the grant as it is: %v", err)
	}
}

// A token request may keep some of the identifiers its grant holds, but
// neither drop them all nor name one the grant doesn't hold.
func TestAuthorizationServerNarrowsGrantedCredentialIdentifiers(t *testing.T) {
	for name, tc := range map[string]struct {
		details string
		ok      bool
	}{
		"kept in part":  {`[{"type":"openid_credential","credential_configuration_id":"IdentityCredential","credential_identifiers":["minted-2"]}]`, true},
		"dropped":       {`[{"type":"openid_credential","credential_configuration_id":"IdentityCredential"}]`, false},
		"none narrowed": {"", true},
		"another added": {`[{"type":"openid_credential","credential_configuration_id":"IdentityCredential","credential_identifiers":["minted-1","victim-dataset"]}]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			flow, code := authorizeCredentialDetails(t, []string{"minted-1", "minted-2"})
			_, err := flow.exchange(t, code, tc.details)
			if tc.ok {
				if err != nil {
					t.Fatalf("ExchangeAuthorizationCode: %v", err)
				}
				return
			}
			requireInvalidAuthorizationDetails(t, "ExchangeAuthorizationCode", err)
		})
	}
}
