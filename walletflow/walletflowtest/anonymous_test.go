package walletflowtest_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// newPublicClient is a fapigo/client PublicClient for the Authorization
// Server asMeta describes, signing DPoP proofs with dpopKey and taking
// only DPoP-bound tokens: what redeems a pre-authorized code with no
// client authentication, and then presents the access token.
func newPublicClient(t *testing.T, env *walletflowtest.Env, asMeta wallet.AuthorizationServerMetadata, dpopKey crypto.Signer) *client.PublicClient {
	t.Helper()
	issuer, endpoints, err := asMeta.TokenClientEndpoints(fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatal(err)
	}
	km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
	})
	if err != nil {
		t.Fatal(err)
	}
	public, err := client.NewPublicClient(client.PublicClientConfig{
		Issuer: issuer, Endpoints: client.Endpoints{Token: endpoints.Token, Revocation: endpoints.Revocation},
		Algorithms: client.Algorithms{DPoP: fapi.ES256}, BearerTokens: client.BearerTokensRefused,
		Limits:    client.Limits{HTTPTimeout: 10 * time.Second, MaxHTTPResponseBytes: 1 << 20},
		Assurance: client.AssuranceDevelopment,
	}, client.PublicClientDependencies{Keys: km, HTTP: env.HTTP, Clock: client.SystemClock{}, Random: rand.Reader})
	if err != nil {
		t.Fatal(err)
	}
	return public
}

// An Anonymous issuer is one a wallet provisions from as OpenID4VCI 1.0
// allows outside HAIP: its pre-authorized code is redeemed with only a
// DPoP proof, no client authentication, and its credentials requested
// with jwt proofs, no key attestation. This is the sequence for it with
// the wallet package and fapigo/client's PublicClient, as walletflow
// drives them, with or without a nonce endpoint.
func TestAnonymous(t *testing.T) {
	for _, noNonce := range []bool{false, true} {
		env, err := walletflowtest.New(walletflowtest.Options{Anonymous: true, NoNonceEndpoint: noNonce})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(env.Close)
		ctx := context.Background()
		w, err := wallet.New(wallet.Config{
			Assurance: wallet.AssuranceDevelopment, ProofSigningAlg: oid4vci.ES256,
			Fetch: fapihttp.FetcherConfig{MaxResponseBytes: 1 << 20, RequestTimeout: 10 * time.Second, AllowLoopbackHTTP: true},
		}, wallet.Dependencies{HTTP: env.HTTP, Clock: wallet.ClockFunc(time.Now), Random: rand.Reader})
		if err != nil {
			t.Fatal(err)
		}

		uri, err := env.PreAuthorizedOffer("", walletflowtest.MdocConfigurationID)
		if err != nil {
			t.Fatal(err)
		}
		offer, err := w.ResolveCredentialOffer(ctx, uri)
		if err != nil {
			t.Fatal(err)
		}
		metadata, err := w.FetchCredentialIssuerMetadata(ctx, offer.CredentialIssuer)
		if err != nil {
			t.Fatal(err)
		}
		if (metadata.NonceEndpoint == nil) != noNonce {
			t.Fatalf("nonce endpoint %v; want none: %v", metadata.NonceEndpoint, noNonce)
		}
		if _, ok := metadata.CredentialConfigurationsSupported[walletflowtest.MdocConfigurationID].ProofTypesSupported[oid4vci.ProofTypeJWT]; !ok {
			t.Fatal("the jwt proof type isn't supported")
		}
		if offer.Grants.PreAuthorizedCode.TxCode != nil {
			t.Error("the offer asks for a PIN")
		}
		plan, err := wallet.PlanPreAuthorizedCode(offer, metadata)
		if err != nil {
			t.Fatal(err)
		}
		asMeta, err := w.FetchAuthorizationServerMetadata(ctx, plan.AuthorizationServer)
		if err != nil {
			t.Fatal(err)
		}
		if asMeta.AuthorizationEndpoint != "" || asMeta.PushedAuthorizationRequestEndpoint != "" {
			t.Errorf("authorization endpoints %q, %q; want none", asMeta.AuthorizationEndpoint, asMeta.PushedAuthorizationRequestEndpoint)
		}

		dpopKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		public := newPublicClient(t, env, asMeta, dpopKey)
		token, err := public.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{PreAuthorizedCode: fapi.NewSecret(plan.PreAuthorizedCode)})
		if err != nil {
			t.Fatalf("anonymous token request: %v", err)
		}
		var details []oid4vci.AuthorizationDetail
		if len(token.AuthorizationDetails) > 0 {
			if err := json.Unmarshal(token.AuthorizationDetails, &details); err != nil {
				t.Fatal(err)
			}
		}
		var nonce string
		if metadata.NonceEndpoint != nil {
			n, err := w.RequestNonce(ctx, *metadata.NonceEndpoint)
			if err != nil {
				t.Fatal(err)
			}
			nonce = n.CNonce
		}
		holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		req := wallet.CredentialRequest{Keys: []crypto.Signer{holder}, CredentialIssuer: offer.CredentialIssuer, Nonce: nonce}
		if len(details) == 1 && len(details[0].CredentialIdentifiers) > 0 {
			req.CredentialIdentifier = details[0].CredentialIdentifiers[0]
		} else {
			req.CredentialConfigurationID = walletflowtest.MdocConfigurationID
		}
		result, err := w.RequestCredential(ctx, public.ProtectedResource(token), metadata.CredentialEndpoint, req)
		if err != nil || len(result.Credentials) != 1 {
			t.Fatalf("RequestCredential = %+v, %v", result, err)
		}
		if _, err := wallet.VerifyIssuedCredential(ctx, wallet.VerifyIssuedCredentialParams{
			Configuration: metadata.CredentialConfigurationsSupported[walletflowtest.MdocConfigurationID],
			Credential:    result.Credentials[0].Credential, HolderKey: &holder.PublicKey, IssuerRoots: env.IssuerRoots,
		}); err != nil {
			t.Errorf("VerifyIssuedCredential: %v", err)
		}
	}
}
