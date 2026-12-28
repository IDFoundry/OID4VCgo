package wallet_test

import (
	"context"
	"crypto/rand"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// Two Credential Issuers share an Authorization Server. The offer's
// Credential Issuer selects the client used for its token request.
func Example_perCredentialIssuer() {
	ctx := context.Background()
	env, err := walletflowtest.New(walletflowtest.Options{})
	if err != nil {
		panic(err)
	}
	defer env.Close()
	metadata := wallet.AuthorizationServerMetadata{
		Issuer:        env.IssuerURL,
		TokenEndpoint: env.IssuerURL + "/token",
	}
	as, endpoints, err := metadata.TokenClientEndpoints()
	if err != nil {
		panic(err)
	}
	cfg := client.Config{
		Issuer:                         as,
		Endpoints:                      endpoints,
		ClientID:                       walletflowtest.ClientID,
		RedirectURI:                    walletflowtest.RedirectURI,
		Profile:                        client.ProfileFAPISecurity,
		Assurance:                      client.AssuranceDevelopment,
		OAuthOnly:                      true,
		ClientAuthMethod:               storage.ClientAuthMethodAttestation,
		AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
		Algorithms:                     client.Algorithms{DPoP: fapi.ES256, ClientAttestationPoP: fapi.ES256},
		Limits:                         client.RecommendedLimits(),
	}

	const north = "https://id.example/north"
	const south = "https://id.example/south"
	clients := make(map[string]*client.Client)
	publicKeys := make(map[string]string)
	for _, credentialIssuer := range []string{north, south} {
		// This example uses in-memory keys and a test Wallet Provider.
		// A deployed wallet asks its platform keystore and its own Wallet Provider.
		km, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
			keys.ClientAttestationPoPSigning: fapi.ES256,
			keys.DPoPProofSigning:            fapi.ES256,
		})
		if err != nil {
			panic(err)
		}
		instanceKey, err := km.PublicKey(ctx, keys.ClientAttestationPoPSigning, fapi.ES256)
		if err != nil {
			panic(err)
		}
		publicJWK, err := attestation.AttestedKey(instanceKey.PublicKey)
		if err != nil {
			panic(err)
		}
		publicKeys[credentialIssuer] = string(publicJWK)
		jwt, err := env.Provider.WalletAttestation(ctx, string(cfg.ClientID), instanceKey.PublicKey)
		if err != nil {
			panic(err)
		}
		clients[credentialIssuer], err = client.New(cfg, client.Dependencies{
			Keys:        km,
			Attestation: client.StaticAttestation(jwt),
			Sessions:    memstore.NewSessionStore(),
			HTTP:        env.HTTP,
			Clock:       client.SystemClock{},
			Random:      rand.Reader,
		})
		if err != nil {
			panic(err)
		}
	}

	offers := []oid4vci.CredentialOffer{{CredentialIssuer: north}, {CredentialIssuer: south}}
	attestations := make(map[string]string)
	for _, offer := range offers {
		c, ok := clients[offer.CredentialIssuer]
		if !ok {
			panic("no Wallet Attestation for the offered Credential Issuer")
		}
		// This client's ExchangePreAuthorizedCode sends its attestation and
		// a fresh PoP with the token request, as it would these.
		headers, err := c.ClientAttestationHeaders(ctx)
		if err != nil {
			panic(err)
		}
		attestations[offer.CredentialIssuer] = headers.Get("OAuth-Client-Attestation")
	}
	fmt.Println("distinct Client Instance Keys:", publicKeys[north] != publicKeys[south])
	fmt.Println("distinct Wallet Attestations:", attestations[north] != attestations[south])
	// Output:
	// distinct Client Instance Keys: true
	// distinct Wallet Attestations: true
}
