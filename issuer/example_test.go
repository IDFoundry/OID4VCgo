package issuer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	fapistorage "go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
	"go.idfoundry.dev/oid4vcgo/haip"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/issuer/fapiresource"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/storage"
)

// randomState is a 256-bit random issuer_state, base64url encoded.
func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func exampleURL(parse func(string, ...fapi.URLOption) (fapi.URL, error), raw string) fapi.URL {
	u, err := parse(raw)
	if err != nil {
		panic(err)
	}
	return u
}

// A Credential Issuer of one SD-JWT VC, with the endpoints it publishes
// and the stores it keeps, making a Credential Offer for the
// authorization code flow, its c_nonces stateless (NonceKeys). In
// production, set Assurance to AssuranceProduction, which also requires
// durable stores (sqlstore's), a signer certificate issued by a CA
// (unless Config.AllowUnanchoredSDJWTVC), an Audit sink, and a status
// check on key attestations; DEPLOYING.md has the checklist for several
// replicas.
// See sqlstore.ExampleDB_productionIssuer for executable production wiring.
func ExampleNew() {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	// Unguessable, and kept with the holder it's for: issuer_state names
	// the offer, but anyone the offer reaches can send it, so the
	// consent step authenticates the holder and checks it's this one.
	issuerState, err := randomState()
	if err != nil {
		panic(err)
	}
	// From a secret manager, the same on every replica.
	nonceKey := make([]byte, issuer.MinNonceKeyBytes)
	if _, err := rand.Read(nonceKey); err != nil {
		panic(err)
	}
	const identifier = "https://issuer.example.com/tenant/"
	iss, err := issuer.New(issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    exampleURL(fapi.ParseIssuerURL, identifier),
		Endpoints: issuer.Endpoints{
			Credential: exampleURL(fapi.ParseEndpointURL, "https://issuer.example.com/credential"),
			Nonce:      exampleURL(fapi.ParseEndpointURL, "https://issuer.example.com/nonce"),
		},
		PreAuthorizedCodeClientAuthentication: issuer.VerifiedPreAuthorizedCode{},
		CredentialOfferEndpoint:               exampleURL(fapi.ParseEndpointURL, "https://issuer.example.com/offers"),
		Limits:                                issuer.Limits{NonceLifetime: time.Minute, CredentialOfferLifetime: time.Hour, AccessTokenLifetime: 5 * time.Minute, MaxTxCodeAttempts: 3},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"pid": {
				Format: sdjwtvc.CredentialFormat, Scope: "pid", VCT: "urn:eudi:pid:1",
				CryptographicBindingMethodsSupported: []string{"jwk"},
				CredentialSigningAlgValuesSupported:  []string{"ES256"},
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
					oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
				},
			},
		},
	}, issuer.Dependencies{
		Random:      rand.Reader, // and a nil Clock, the system's
		SDJWTSigner: &issuer.SDJWTSigner{Signer: signer, Alg: oid4vci.ES256},
		Nonces:      storage.NewNonceStore(), NonceKeys: [][]byte{nonceKey}, CredentialOffers: storage.NewCredentialOfferStore(), PreAuthorizedCodes: storage.NewPreAuthorizedCodeStore(),
		DeferredTransactions: storage.NewDeferredTransactionStore(), Notifications: storage.NewNotificationStore(),
	})
	if err != nil {
		panic(err)
	}

	// The well-known prefix comes before the issuer's path. A route
	// ending in /, as this identifier's does, needs {$}, or the ServeMux
	// pattern would also match every path under it; an origin-only
	// identifier's route (/.well-known/openid-credential-issuer) has no
	// trailing slash and matches that path alone as it is — {$} after
	// it is a pattern error.
	metadata, err := issuer.NewMetadataHandler(iss, nil)
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	issuerRoute, err := oid4vci.CredentialIssuerMetadataURL(identifier)
	if err != nil {
		panic(err)
	}
	pattern := "GET " + issuerRoute.EscapedPath()
	if strings.HasSuffix(pattern, "/") {
		pattern += "{$}"
	}
	mux.Handle(pattern, metadata)
	nonce, err := iss.NonceHandler()
	if err != nil {
		panic(err)
	}
	offers, err := iss.CredentialOfferHandler()
	if err != nil {
		panic(err)
	}
	mux.Handle("/nonce", nonce)
	mux.Handle("/offers/", offers)
	as, err := iss.AuthorizationServerHandlers(exampleAuthorizationServer())
	if err != nil {
		panic(err)
	}
	mux.Handle("/token", as.Token)
	asRoute, err := oid4vci.AuthorizationServerMetadataURL(identifier)
	if err != nil {
		panic(err)
	}
	mux.Handle("GET "+asRoute.EscapedPath(), as.Metadata)
	discovery := httptest.NewRecorder()
	mux.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server/tenant", nil))
	var asMetadata struct {
		GrantTypesSupported []string `json:"grant_types_supported"`
	}
	if err := json.Unmarshal(discovery.Body.Bytes(), &asMetadata); err != nil {
		panic(err)
	}
	if !slices.Contains(asMetadata.GrantTypesSupported, oid4vci.PreAuthorizedCodeGrantType) {
		panic("missing pre-authorized grant")
	}

	recNonce := httptest.NewRecorder()
	mux.ServeHTTP(recNonce, httptest.NewRequest(http.MethodPost, "/nonce", nil))
	if recNonce.Code != http.StatusOK {
		panic("nonce request failed")
	}

	offer, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"pid"},
		Grants:                     &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: issuerState}},
		ByReference:                true,
	})
	if err != nil {
		panic(err)
	}
	offerResponse := httptest.NewRecorder()
	mux.ServeHTTP(offerResponse, httptest.NewRequest(http.MethodGet, "/offers/"+offer.Reference, nil))
	if offerResponse.Code != http.StatusOK {
		panic("offer fetch failed")
	}
	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer/tenant/", nil)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, req)
	var published oid4vci.Metadata
	if err := json.NewDecoder(response.Body).Decode(&published); err != nil {
		panic(err)
	}
	fmt.Println(strings.SplitN(offer.URI, "?", 2)[0], published.CredentialIssuer)
	// Output: openid-credential-offer:// https://issuer.example.com/tenant/
}

// exampleAuthorizationServer builds the in-memory AS used by ExampleNew.
// A deployment configures its registered wallets and attester trust anchors
// and supplies shared storage and signing keys as described in DEPLOYING.md.
func exampleAuthorizationServer() *server.Server {
	cfg, err := haip.RecommendedAuthorizationServerConfig()
	if err != nil {
		panic(err)
	}
	const base = "https://issuer.example.com"
	cfg.Assurance = server.AssuranceDevelopment
	cfg.Issuer = exampleURL(fapi.ParseIssuerURL, base+"/tenant/")
	cfg.Endpoints.Authorization = exampleURL(fapi.ParseEndpointURL, base+"/authorize")
	cfg.Endpoints.PushedAuthorizationRequest = exampleURL(fapi.ParseEndpointURL, base+"/par")
	cfg.Endpoints.Token = exampleURL(fapi.ParseEndpointURL, base+"/token")
	cfg.Endpoints.JWKS = exampleURL(fapi.ParseEndpointURL, base+"/jwks")
	cfg.AdditionalGrantTypes = []string{oid4vci.PreAuthorizedCodeGrantType}
	cfg.Limits.MaxClientAttestationLifetime = time.Hour
	signers, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.AccessTokenSigning: fapi.ES256})
	if err != nil {
		panic(err)
	}
	clientKeys, err := ephemeral.NewClientKeySource(nil, nil)
	if err != nil {
		panic(err)
	}
	srv, err := server.New(cfg, server.Dependencies{
		Clients: memstore.NewClientRepository([]fapistorage.RegisteredClient{}), Transactions: memstore.NewTransactionStore(), Grants: memstore.NewGrantStore(),
		Replay: memstore.NewReplayStore(), Revocation: memstore.NewRevocationStore(), ClientKeys: clientKeys, Keys: signers,
		AccessTokens: server.JWTAccessTokens{Keys: signers, Algorithm: fapi.ES256}, Clock: server.SystemClock{}, Random: rand.Reader,
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		AttesterTrust:          server.X5CAttesterChain{TrustAnchors: server.StaticAttesterTrustAnchors{Roots: x509.NewCertPool()}, IssuerBinding: server.AttesterIssuerInCertificate, Revocation: server.NoClientCertificateRevocationCheck{}},
	})
	if err != nil {
		panic(err)
	}
	return srv
}

// The Credential Endpoint: tokens checks each request's access token
// and its DPoP proof, here with a fapigo resource verifier sharing the
// Authorization Server's keys (fapiresource.New). Prepare decides what
// to issue for the token's subject, and keeps only the claims the
// token's authorization detail asks for. The handler's URL is the
// Credential Endpoint Config.Endpoints publishes.
func ExampleIssuer_CredentialHandler() {
	var iss *issuer.Issuer            // from issuer.New, as in ExampleNew
	var tokens *fapiresource.Verifier // from fapiresource.New
	lookup := func(subject string) (string, bool) { return "Jean", subject != "" }

	handler, err := iss.CredentialHandler(issuer.CredentialHandlerConfig{
		Tokens: tokens,
		Prepare: func(_ context.Context, grant issuer.Grant, req *issuer.CredentialRequest) (func(bool), error) {
			givenName, ok := lookup(grant.Subject)
			if !ok {
				return nil, issuer.NewError(issuer.ErrorCredentialRequestDenied, "no credential for this holder")
			}
			claims := &sdjwtvc.Claims{
				VCT:        "urn:eudi:pid:1",
				Additional: map[string]any{"given_name": sdjwtvc.SD(givenName)},
			}
			var err error
			req.SDJWTClaims, req.MdocClaims, err = iss.NarrowToAuthorizedClaims(req.ResolvedConfigurationID, req.AuthorizedClaims, claims, nil)
			return nil, err
		},
	})
	if err != nil {
		panic(err)
	}
	http.Handle("POST /credential", handler)
}

// Key attestations checked against their Wallet Providers' Token Status
// Lists: an attestation whose entry isn't VALID, or that has no status
// claim (RequireStatus), is refused as invalid_proof; a list that can't
// be fetched or verified now is a server error the Wallet retries. One
// statuslist.Cache serves the process, so each Wallet Provider's list
// is fetched once per its ttl rather than once per Credential Request,
// and the list signers' certificates are checked against CRLs a
// certrevocation.Refresher keeps current. AssuranceProduction requires
// both, and a hardened Fetcher.
func ExampleStatusListAttestationStatus() {
	var walletProviderRoots *x509.CertPool                        // the CAs of the Wallet Providers' list signers
	var crls *certrevocation.Refresher                            // from certrevocation.NewRefresher, kept current by its Run
	statusCache := statuslist.NewCache(statuslist.CacheOptions{}) // one for the process

	deps := issuer.Dependencies{
		AttestationStatus: issuer.StatusListAttestationStatus{
			Checker: statuslist.Checker{
				Fetcher: statuslist.Fetcher{}, // public https addresses only: the uri is the attestation's
				Roots:   walletProviderRoots,
				Options: statuslist.VerifyOptions{Revocation: crls.Checker(), Age: oid4vci.MaxAge(15 * time.Minute)},
				Cache:   statusCache,
			},
			RequireStatus: true,
		},
		// ... the rest of the issuer's dependencies, as in ExampleNew.
	}
	_ = deps
}
