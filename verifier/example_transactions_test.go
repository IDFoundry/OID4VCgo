package verifier_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// A Verifier deployment on Transactions: it builds each request, serves
// its Request Object and response_uri, verifies the answer, and binds
// the result to the browser that asked. Here a wallet answers in
// process; in a deployment it fetches the request_uri and posts to
// response_uri over HTTP, through the two handlers.
func ExampleNewTransactions() {
	issuerCA, issuerCAKey := exampleCA("example-issuer-ca")
	issuerCert, issuerKey := exampleLeaf("example-issuer", issuerCA, issuerCAKey)
	verifierCA, verifierCAKey := exampleCA("example-verifier-ca")
	verifierCert, verifierKey := exampleLeaf("example-verifier", verifierCA, verifierCAKey)
	responseURI, err := fapi.ParseEndpointURL("https://verifier.example.com/response")
	if err != nil {
		panic(err)
	}
	v, err := verifier.New(verifier.Config{
		Assurance: verifier.AssuranceDevelopment, ClientCertificate: verifierCert, ResponseURI: responseURI,
		SigningAlg: oid4vci.ES256, EncValuesSupported: []oid4vci.JWEEnc{oid4vci.A128GCM},
		VPFormatsSupported: map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []string{"ES256"}}},
	}, verifier.Dependencies{Signer: verifierKey, Random: rand.Reader})
	if err != nil {
		panic(err)
	}

	// The issuers this deployment trusts, and what every answer gets
	// checked with: its signature and type, then its revocation status
	// (Status), then the deployment's own checks (Accept).
	issuerRoots := x509.NewCertPool()
	issuerRoots.AddCert(issuerCA)
	txs, err := verifier.NewTransactions(v, storage.NewVerifierTransactionStore(), verifier.TransactionsConfig{
		RequestURIBase: "https://verifier.example.com/request",
		Verify: verifier.VerifyResponseRequest{
			// NoCheck keeps the example short: a deployment passes
			// certrevocation.CRLs with its CAs' current lists.
			IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: issuerRoots, Revocation: certrevocation.NoCheck{}}, MaxKeyBindingAge: 5 * time.Minute,
			// Which issuers may issue which types: here only the PID
			// issuer, known by its certificate, and only PIDs. Under
			// AssuranceProduction this, or AnyIssuerForAnyType, is
			// required.
			IssuerAuthorized: func(_ context.Context, a verifier.IssuerAuthorization) error {
				if len(a.IssuerChain) == 0 || !bytes.Equal(a.IssuerChain[0], issuerCert.Raw) {
					return errors.New("not the PID issuer")
				}
				for _, typ := range a.MatchedTypes {
					if typ != "urn:eudi:pid:1" {
						return fmt.Errorf("the PID issuer doesn't issue %q", typ)
					}
				}
				return nil
			},
		},
		// Each credential's status list, signed by its issuer under
		// issuerRoots (this example's credential carries none, so
		// there's nothing to fetch). Under AssuranceProduction, Status
		// or NoStatusCheck is required. One Cache per process, shared by
		// every Checker, so a list is fetched and verified once.
		Status: &verifier.StatusPolicy{Checker: statuslist.Checker{
			Roots: issuerRoots, Options: statuslist.VerifyOptions{Revocation: certrevocation.NoCheck{}},
			Cache: statuslist.NewCache(statuslist.CacheOptions{}),
		}},
		// Audit: an audittrail.Recorder writing each operation to the
		// security log, the one the Credential Issuer and the Wallet
		// Provider take. Under AssuranceProduction it's required.
	})
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /request/{id}", txs.RequestObjectHandler())
	mux.Handle("POST /response", txs.ResponseHandler())

	// A browser asks: the binding is a random token kept in its session,
	// which Lookup checks, so only it can read the result.
	ctx := context.Background()
	binding := rand.Text()
	begun, err := txs.BeginWith(ctx, verifier.BeginOptions{
		Query: dcql.Query{Credentials: []dcql.CredentialQuery{
			dcql.SDJWTVCQuery("pid", "urn:eudi:pid:1", dcql.KeyPath("given_name")),
		}},
		BrowserBinding: binding,
	})
	if err != nil {
		panic(err)
	}
	// begun.Link is the openid4vp:// link (or QR code) for the wallet.

	// The wallet's side, in process.
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	holderJWK, err := attestation.AttestedKey(&holderKey.PublicKey)
	if err != nil {
		panic(err)
	}
	credential, _, err := sdjwtvc.Issue(issuerKey, oid4vci.ES256, sdjwtvc.Claims{
		VCT: "urn:eudi:pid:1", CNF: map[string]any{"jwk": holderJWK},
		Additional: map[string]any{"given_name": sdjwtvc.SD("Jean")},
	}, sdjwtvc.IssueOptions{IssuerCertificate: issuerCert})
	if err != nil {
		panic(err)
	}
	requestObject, err := txs.RequestObject(ctx, begun.ID)
	if err != nil {
		panic(err)
	}
	verifierRoots := x509.NewCertPool()
	verifierRoots.AddCert(verifierCA)
	req, err := wallet.ParseAuthorizationRequestContext(ctx, wallet.ParseAuthorizationRequestParams{
		RequestObject: requestObject, ClientID: v.ClientID(), VerifierTrust: wallet.X5CVerifierRoots{Roots: verifierRoots},
	})
	if err != nil {
		panic(err)
	}
	vpToken, err := wallet.PresentCredentials(ctx, wallet.PresentationRequest{
		Query: req.Query, Audience: req.ClientID, Nonce: req.Nonce,
		Credentials: []wallet.HeldCredential{{Format: sdjwtvc.CredentialFormat, Credential: credential, HolderKey: holderKey, HolderKeyAlg: oid4vci.ES256}},
	})
	if err != nil {
		panic(err)
	}
	answer, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
		VPToken: vpToken, State: req.State, EncryptionKey: req.ResponseEncryptionKey,
		EncryptionKeyID: req.ResponseEncryptionKeyID, EncryptionEnc: req.ResponseEncryptionEnc,
	})
	if err != nil {
		panic(err)
	}
	// What ResponseHandler does with the posted response.
	if _, err := txs.HandleResponse(ctx, answer); err != nil {
		panic(err)
	}

	// The browser that asked reads the result.
	view, err := txs.Lookup(ctx, begun.ID, binding)
	if err != nil {
		panic(err)
	}
	fmt.Println(view.Status == verifier.TransactionDone, view.Result.Credentials[0].Claims["given_name"])
	// Output: true Jean
}
