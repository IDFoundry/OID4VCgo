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
	"strings"
	"time"

	fapi "github.com/idfoundry/fapigo"

	oid4vci "github.com/idfoundry/oid4vcgo"
	"github.com/idfoundry/oid4vcgo/certrevocation"
	"github.com/idfoundry/oid4vcgo/credential/sdjwtvc"
	"github.com/idfoundry/oid4vcgo/issuer"
	"github.com/idfoundry/oid4vcgo/issuer/fapiresource"
	"github.com/idfoundry/oid4vcgo/statuslist"
	"github.com/idfoundry/oid4vcgo/storage"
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
// durable stores (sqlstore's), a signer certificate issued by a CA, an
// Audit sink, and a status check on key attestations; DEPLOYING.md has
// the checklist for several replicas.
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
	iss, err := issuer.New(issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    exampleURL(fapi.ParseIssuerURL, "https://issuer.example.com/tenant/"),
		Endpoints: issuer.Endpoints{
			Credential: exampleURL(fapi.ParseEndpointURL, "https://issuer.example.com/credential"),
			Nonce:      exampleURL(fapi.ParseEndpointURL, "https://issuer.example.com/nonce"),
		},
		Limits: issuer.Limits{NonceLifetime: time.Minute, CredentialOfferLifetime: time.Hour},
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
		Nonces:      storage.NewNonceStore(), NonceKeys: [][]byte{nonceKey}, CredentialOffers: storage.NewCredentialOfferStore(),
		DeferredTransactions: storage.NewDeferredTransactionStore(), Notifications: storage.NewNotificationStore(),
	})
	if err != nil {
		panic(err)
	}

	// The well-known prefix comes before the issuer's path. {$} makes
	// this ServeMux pattern match the exact path with its trailing slash.
	metadata, err := issuer.NewMetadataHandler(iss, nil)
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/openid-credential-issuer/tenant/{$}", metadata)

	offer, err := iss.CreateCredentialOffer(context.Background(), issuer.CreateCredentialOfferRequest{
		CredentialConfigurationIDs: []string{"pid"},
		Grants:                     &oid4vci.Grants{AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: issuerState}},
	})
	if err != nil {
		panic(err)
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
				Options: statuslist.VerifyOptions{Revocation: crls.Checker(), MaxAge: 15 * time.Minute},
				Cache:   statusCache,
			},
			RequireStatus: true,
		},
		// ... the rest of the issuer's dependencies, as in ExampleNew.
	}
	_ = deps
}
