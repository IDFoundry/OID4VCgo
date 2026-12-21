//go:build mobiletest

package mobile

import (
	"context"
	"encoding/pem"
	"os"
	"sync"

	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/mobile/internal/devjwk"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// TestEnv is an in-process HAIP issuer, Wallet Provider and OpenID4VP
// Verifier (walletflowtest), for the Swift package's end-to-end tests.
// It's only in a framework built with the mobiletest build tag, never in
// one an app ships; while one runs, every Wallet trusts its TLS
// certificate, and takes its WalletProvider to attest key batches, as
// the TestEnv's does (a Go WalletProvider implementing
// walletflow.BatchKeyAttester says for itself).
type TestEnv struct {
	env *walletflowtest.Env
	v   *walletflowtest.Verifier
	// rv is a Verifier the registrar registered for family_name.
	rv *walletflowtest.Verifier

	mu    sync.Mutex
	dcapi map[string]*walletflowtest.DCAPIRequest
}

// TestBoundaryFailure simulates a recoverable internal failure for the
// Swift and Kotlin error adapters. Only the test framework exposes it.
func TestBoundaryFailure() (err error) {
	defer recoverMobileError(&err)
	panic("simulated private callback detail")
}

// StartTestEnv starts a TestEnv; deferIssuance has the issuer defer
// every credential until Decide.
func StartTestEnv(deferIssuance bool) (*TestEnv, error) {
	return StartBatchTestEnv(deferIssuance, 0)
}

// StartBatchTestEnv is StartTestEnv with an issuer offering batches of up
// to batchSize copies of a credential (none below 2).
func StartBatchTestEnv(deferIssuance bool, batchSize int) (*TestEnv, error) {
	return startTestEnv(walletflowtest.Options{Defer: deferIssuance, BatchSize: batchSize})
}

// StartTestEnvWithoutMdocStatus issues mdocs without a revocation reference
// for native proximity reader policy tests.
func StartTestEnvWithoutMdocStatus() (*TestEnv, error) {
	return startTestEnv(walletflowtest.Options{AlterBatch: func(batch []*issuer.CredentialInstance) {
		for _, instance := range batch {
			if instance.MdocClaims != nil {
				instance.MdocClaims.Status = nil
			}
		}
	}})
}

// StartAnonymousTestEnv starts a TestEnv whose issuer is outside HAIP,
// as the in-house mdoc issuer is (walletflowtest.Options.Anonymous): a
// pre-authorized code redeemed with no client authentication, at a
// server with no authorization endpoints, jwt proofs, and refresh
// tokens for the public client.
func StartAnonymousTestEnv() (*TestEnv, error) {
	return startTestEnv(walletflowtest.Options{Anonymous: true, AnonymousRefresh: true})
}

func startTestEnv(opts walletflowtest.Options) (*TestEnv, error) {
	env, err := walletflowtest.New(opts)
	if err != nil {
		return nil, newError(CodeInternal, err)
	}
	v, err := env.StartVerifier()
	if err != nil {
		env.Close()
		return nil, newError(CodeInternal, err)
	}
	rv, err := env.StartRegisteredVerifier(dcql.Path{dcql.PathKey("family_name")}, dcql.Path{dcql.PathKey(walletflowtest.NameSpace), dcql.PathKey("family_name")})
	if err != nil {
		env.Close()
		return nil, newError(CodeInternal, err)
	}
	testHTTP.Store(env.HTTP)
	testKeyBatches.Add(1)
	return &TestEnv{env: env, v: v, rv: rv, dcapi: map[string]*walletflowtest.DCAPIRequest{}}, nil
}

// Close stops the TestEnv.
func (e *TestEnv) Close() {
	testHTTP.Store(nil)
	testKeyBatches.Add(-1)
	e.env.Close()
}

// ConfigJSON is a NewWallet configuration for the TestEnv.
func (e *TestEnv) ConfigJSON() string {
	text, _ := marshal(config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI,
		IssuerRoots:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.env.IssuerCA.Raw})),
		CredentialIssuers: []string{e.env.IssuerURL},
		VerifierRoots: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.v.CA.Raw})) +
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.rv.CA.Raw})),
		RegistrarRoots: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.env.RegistrarCA.Raw})),
		Development:    true,
		// The test issuer issues refresh tokens for offline_access.
		RequestRefresh: true,
	})
	return text
}

// IssuerCRL returns, as PEM, a Certificate Revocation List from the
// issuer's CA, current for an hour, listing the credentials' signing
// certificate when revokeSigner is set: "crls" or SetCRLs for a wallet
// whose "revocation" names "issuer".
func (e *TestEnv) IssuerCRL(revokeSigner bool) (string, error) {
	list, err := e.env.IssuerCRL(revokeSigner)
	if err != nil {
		return "", wrapTest(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: list.Raw})), nil
}

// Provider is the TestEnv's Wallet Provider.
func (e *TestEnv) Provider() WalletProvider { return testProvider{e.env.Provider} }

// AuthorizationCodeOffer returns an offer of both credentials (SD-JWT VC
// and mdoc) through the authorization code grant.
func (e *TestEnv) AuthorizationCodeOffer() (string, error) {
	uri, err := e.env.AuthorizationCodeOffer(walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID)
	return uri, wrapTest(err)
}

// MultiDocumentOffer returns an offer, through the authorization code
// grant, of mdocs of two document types, "org.example.test.1" and
// "org.example.test.2", each with its elements in the namespace of its
// type's name: for a request of several documents.
func (e *TestEnv) MultiDocumentOffer() (string, error) {
	uri, err := e.env.AuthorizationCodeOffer(walletflowtest.MdocConfigurationID, walletflowtest.MdocConfigurationID2)
	return uri, wrapTest(err)
}

// PreAuthorizedOffer returns an offer of the SD-JWT VC through the
// pre-authorized code grant, redeemed with pin.
func (e *TestEnv) PreAuthorizedOffer(pin string) (string, error) {
	uri, err := e.env.PreAuthorizedOffer(pin, walletflowtest.SDJWTConfigurationID)
	return uri, wrapTest(err)
}

// AnonymousOffer returns an offer of the mdoc through the
// pre-authorized code grant, with no PIN: what an Anonymous TestEnv
// issues.
func (e *TestEnv) AnonymousOffer() (string, error) {
	uri, err := e.env.PreAuthorizedOffer("", walletflowtest.MdocConfigurationID)
	return uri, wrapTest(err)
}

// Approve opens authorizationURL as the holder's browser, and returns
// the redirect back to the wallet: the issuer approves at once.
func (e *TestEnv) Approve(authorizationURL string) (string, error) {
	redirect, err := e.env.Approve(context.Background(), authorizationURL)
	return redirect, wrapTest(err)
}

// Decide approves or denies every deferred credential, and passes the
// issuer's poll interval, so the wallet's next poll, however soon, gets
// the decision (walletflowtest.Env.Decide).
func (e *TestEnv) Decide(approve bool) { e.env.Decide(approve) }

// Revoke revokes every credential the issuer has issued: its status
// list then says so, and the lists Wallets and readers kept are
// dropped, so their next check sees it.
func (e *TestEnv) Revoke() {
	e.env.Revoke()
	purgeStatusCaches()
}

// RevokeGrants revokes every authorization code grant so far: their
// refresh tokens are refused, and RefreshCredential is then
// reissue_required.
func (e *TestEnv) RevokeGrants() { e.env.RevokeGrants() }

// Request has the Verifier ask for family_name from an SD-JWT VC
// ("dc+sd-jwt"), an mdoc ("mso_mdoc"), or either ("") and returns
// {"id", "link"}.
func (e *TestEnv) Request(format string) (string, error) {
	sdjwt, err := e.env.SDJWTQuery("pid", "family_name")
	if err != nil {
		return "", wrapTest(err)
	}
	mdoc, err := walletflowtest.MdocQuery("mdl", "family_name")
	if err != nil {
		return "", wrapTest(err)
	}
	var q dcql.Query
	switch format {
	case "dc+sd-jwt":
		q.Credentials = []dcql.CredentialQuery{sdjwt}
	case "mso_mdoc":
		q.Credentials = []dcql.CredentialQuery{mdoc}
	default:
		q.Credentials = []dcql.CredentialQuery{mdoc, sdjwt}
		q.CredentialSets = []dcql.CredentialSetQuery{{Options: [][]string{{"mdl"}, {"pid"}}}}
	}
	id, link, err := e.v.Begin(q)
	if err != nil {
		return "", wrapTest(err)
	}
	return marshal(map[string]string{"id": id, "link": link})
}

// RefusedRequest has the Verifier ask for family_name from an SD-JWT
// VC in a request the wallet refuses, one carrying transaction_data,
// and answer the wallet's error response with redirectURI as the
// redirect_uri. It returns the request's link.
func (e *TestEnv) RefusedRequest(redirectURI string) (string, error) {
	sdjwt, err := e.env.SDJWTQuery("pid", "family_name")
	if err != nil {
		return "", wrapTest(err)
	}
	link, err := e.v.BeginRefused(dcql.Query{Credentials: []dcql.CredentialQuery{sdjwt}}, redirectURI)
	if err != nil {
		return "", wrapTest(err)
	}
	return link, nil
}

// RegisteredRequest is Request from a Verifier registered (with a
// registrar registrar_roots trusts) for family_name only, asking for
// family_name and also extra, if set: a claim beyond its registration.
func (e *TestEnv) RegisteredRequest(format, extra string) (string, error) {
	claims := []string{"family_name"}
	if extra != "" {
		claims = append(claims, extra)
	}
	var q dcql.Query
	if format == "mso_mdoc" {
		mdoc, err := walletflowtest.MdocQuery("mdl", claims...)
		if err != nil {
			return "", wrapTest(err)
		}
		q.Credentials = []dcql.CredentialQuery{mdoc}
	} else {
		sdjwt, err := e.env.SDJWTQuery("pid", claims...)
		if err != nil {
			return "", wrapTest(err)
		}
		q.Credentials = []dcql.CredentialQuery{sdjwt}
	}
	id, link, err := e.rv.Begin(q)
	if err != nil {
		return "", wrapTest(err)
	}
	return marshal(map[string]string{"id": id, "link": link})
}

// RequestResult returns the Verifier's view of request id: {"status":
// "pending" | "done", "claims": {…}, "last_error"}.
func (e *TestEnv) RequestResult(id string) (string, error) {
	view, err := e.v.Lookup(id)
	if err != nil {
		return "", wrapTest(err)
	}
	out := map[string]any{"status": "pending", "last_error": view.LastError}
	if view.Result != nil && len(view.Result.Credentials) > 0 {
		out["status"], out["claims"] = "done", view.Result.Credentials[0].Claims
	}
	return marshal(out)
}

func wrapTest(err error) error {
	if err == nil {
		return nil
	}
	return newError(CodeInternal, err)
}

// testProvider is walletflowtest's Wallet Provider as a WalletProvider.
// Like it, it attests all of an issuance's holder keys in one Key
// Attestation; a test of the one-copy path the Swift and Kotlin
// providers take wraps it in a type that is a
// walletflow.BatchKeyAttester reporting false, since a TestEnv's run
// has every other provider attest batches (testKeyBatches).
type testProvider struct{ p *walletflowtest.Provider }

// AttestsKeyBatches implements walletflow.BatchKeyAttester, as the
// walletflowtest Provider does.
func (t testProvider) AttestsKeyBatches() bool { return t.p.AttestsKeyBatches() }

func (t testProvider) WalletAttestation(clientID string, instanceKeyJWK []byte) ([]byte, error) {
	key, err := devjwk.ParseP256(instanceKeyJWK)
	if err != nil {
		return nil, err
	}
	jwt, err := t.p.WalletAttestation(context.Background(), clientID, key)
	return []byte(jwt), err
}

func (t testProvider) KeyAttestation(instanceKeyJWK, keysJWK []byte, nonce string) ([]byte, error) {
	instanceKey, err := devjwk.ParseP256(instanceKeyJWK)
	if err != nil {
		return nil, err
	}
	keys, err := devjwk.ParseP256Set(keysJWK)
	if err != nil {
		return nil, err
	}
	jwt, err := t.p.KeyAttestation(context.Background(), instanceKey, keys, nonce)
	return []byte(jwt), err
}

// CertDirectories is SSL_CERT_DIR as Go sees it: where it reads CA
// certificates on Android, for the Kotlin tests to check.
func CertDirectories() string { return os.Getenv("SSL_CERT_DIR") }
