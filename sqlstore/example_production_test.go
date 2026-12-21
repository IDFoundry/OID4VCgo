package sqlstore_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	fapisqlstore "go.idfoundry.dev/fapigo/sqlstore"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/appattest"
)

const exampleVCT = "urn:example:identity"

// A Credential Issuer and its OAuth Authorization Server use distinct stores
// in the same database. Both validate their production configuration. The
// application supplies login and consent at the authorization endpoint.
func ExampleDB_productionIssuer() {
	ctx := context.Background()
	env := openExampleDeployment()
	defer env.close()
	const id = "https://issuer.example.com"
	credential := env.identity(id)
	iss := exampleMust(issuer.New(issuer.Config{
		Assurance: issuer.AssuranceProduction,
		Issuer:    exampleMust(fapi.ParseIssuerURL(id)),
		Endpoints: issuer.Endpoints{
			Credential: exampleMust(fapi.ParseEndpointURL(id + "/credential")),
			Nonce:      exampleMust(fapi.ParseEndpointURL(id + "/nonce")),
		},
		Limits: issuer.Limits{NonceLifetime: time.Minute},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"identity": {
				Format:                               sdjwtvc.CredentialFormat,
				Scope:                                "identity",
				VCT:                                  exampleVCT,
				CryptographicBindingMethodsSupported: []string{"jwk"},
				CredentialSigningAlgValuesSupported:  []string{"ES256"},
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
					oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
				},
			},
		},
	}, issuer.Dependencies{
		Nonces:    env.store.Nonces(),
		NonceKeys: [][]byte{env.secret("nonce", issuer.MinNonceKeyBytes)},
		SDJWTSigner: &issuer.SDJWTSigner{
			Signer: credential.signer, IssuerCertificate: credential.leaf, Alg: oid4vci.ES256,
		},
		Random: rand.Reader,
		Audit:  exampleAudit{},
	}))
	as := env.authorizationServer(id)
	nonce := exampleMust(iss.RequestNonce(ctx))
	fmt.Println("token endpoint", as.Metadata(ctx).TokenEndpoint)
	fmt.Println("credential nonce issued", nonce.CNonce != "")
	// Output:
	// token endpoint https://issuer.example.com/token
	// credential nonce issued true
}

// A verifier trusts one issuer CA for a particular credential type. The
// transaction store seals the pending request and its ephemeral response key.
func ExampleDB_productionVerifier() {
	env := openExampleDeployment()
	defer env.close()
	id := env.identity("https://verifier.example.com")
	issuerAuthority := env.identity("https://issuer.example.com")
	v := exampleMust(verifier.New(verifier.Config{
		Assurance:          verifier.AssuranceProduction,
		ClientCertificate:  id.leaf,
		ResponseURI:        exampleMust(fapi.ParseEndpointURL("https://verifier.example.com/response")),
		SigningAlg:         oid4vci.ES256,
		EncValuesSupported: []oid4vci.JWEEnc{oid4vci.A128GCM, oid4vci.A256GCM},
		VPFormatsSupported: map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []string{"ES256"}}},
	}, verifier.Dependencies{Signer: id.signer, Random: rand.Reader}))
	store := env.store.Transactions(verifier.TransactionCodec{Sealer: env.sealer})
	txs := exampleMust(verifier.NewTransactions(v, store, verifier.TransactionsConfig{
		RequestURIBase: "https://verifier.example.com/requests",
		Audit:          exampleAudit{},
		Verify: verifier.VerifyResponseRequest{
			IssuerKeys: verifier.X5CIssuerKeyResolver{
				Roots:      issuerAuthority.roots,
				Revocation: issuerAuthority.revocation,
			},
			IssuerAuthorized: func(_ context.Context, a verifier.IssuerAuthorization) error {
				if !verifier.AnchorIs(a.IssuerAnchor, issuerAuthority.ca) {
					return errors.New("credential did not chain to the identity issuer's CA")
				}
				if a.Format != sdjwtvc.CredentialFormat || a.Type != exampleVCT || !slices.Equal(a.MatchedTypes, []string{exampleVCT}) {
					return errors.New("identity issuer is not authorized for this credential type")
				}
				return nil
			},
			MaxKeyBindingAge: 5 * time.Minute,
		},
		Status: &verifier.StatusPolicy{Checker: issuerAuthority.statusChecker()},
	}))
	query := dcql.Query{Credentials: []dcql.CredentialQuery{dcql.SDJWTVCQuery("identity", exampleVCT, dcql.KeyPath("given_name"))}}
	begun := exampleMust(txs.Begin(context.Background(), query, rand.Text(), false))
	fmt.Println("presentation request created", begun.Link != "")
	// Output: presentation request created true
}

// A native-app wallet stores holder keys and credentials under a sealing key.
// Each certificate role has its own trust roots and revocation policy.
func ExampleDB_productionWallet() {
	env := openExampleDeployment()
	defer env.close()
	issuers := env.identity("https://issuer.example.com")
	verifiers := env.identity("https://verifier.example.com")
	w := exampleMust(walletflow.New(walletflow.Config{
		ClientID:          "https://wallet.example.com",
		RedirectURI:       "com.example.wallet:/callback",
		CredentialIssuers: []string{"https://issuer.example.com"},
		IssuerRoots:       issuers.roots,
		IssuerRevocation:  issuers.revocation,
		StatusRevocation:  issuers.revocation,
		StatusAge:         oid4vci.MaxAge(time.Hour),
		VerifierTrust:     wallet.X5CVerifierRoots{Roots: verifiers.roots, Revocation: verifiers.revocation},
	}, walletflow.Dependencies{
		Keys:           exampleMust(env.store.Keys()),
		Credentials:    env.store.Credentials(),
		Authorizations: env.store.Authorizations(),
		Grants:         env.store.Grants(),
		Deferred:       env.store.Deferred(),
	}))
	stored := exampleMust(w.Credentials(context.Background()))
	fmt.Println("stored credentials", len(stored))
	// Output: stored credentials 0
}

// A Wallet Provider uses App Attest for its registered iOS app and shares
// challenge, instance and status-list state across requests.
func ExampleDB_productionWalletProvider() {
	env := openExampleDeployment()
	defer env.close()
	const id = "https://provider.example.com"
	signer := env.identity(id)
	p := exampleMust(walletprovider.New(walletprovider.Config{
		Assurance:         walletprovider.AssuranceProduction,
		Identifier:        id,
		ClientIDs:         []string{"https://wallet.example.com"},
		StatusListBaseURI: id + "/status",
		Policy: walletprovider.Policy{Platforms: map[walletprovider.Platform]walletprovider.PlatformPolicy{
			walletprovider.PlatformIOS: {SecurityLevels: []walletprovider.SecurityLevel{walletprovider.SecurityLevelSecureEnclave}},
		}},
	}, walletprovider.Dependencies{
		Signer:           signer.signer,
		Audit:            exampleAudit{},
		Chain:            []*x509.Certificate{signer.leaf},
		Instances:        env.store.WalletProviderInstances(),
		InstanceKeys:     env.store.WalletProviderInstanceKeys(),
		Challenges:       env.store.WalletProviderChallenges(),
		StatusIndices:    env.store.StatusIndices(),
		StatusListTokens: env.store.StatusListTokens(),
		Evidence: []walletprovider.EvidenceVerifier{
			appattest.EvidenceVerifier{Verifier: &appattest.Verifier{Apps: []string{"ABCDE12345.com.example.wallet"}}},
		},
	}))
	challenge := exampleMust(p.Challenge(context.Background(), walletprovider.PurposeRegistration))
	fmt.Println("registration challenge issued", challenge.Value != "")
	// Output: registration challenge issued true
}

type exampleDeployment struct {
	dir    string
	db     *sql.DB
	store  *sqlstore.DB
	sealer sealing.Sealer
}

func exampleMust[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func openExampleDeployment() *exampleDeployment {
	dir := exampleMust(os.MkdirTemp("", "oid4vc-production-"))
	db := exampleMust(sql.Open("sqlite", "file:"+filepath.Join(dir, "roles.db")+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"))
	env := &exampleDeployment{dir: dir, db: db}
	env.sealer = exampleMust(sealing.AESGCMSealer(env.secret("records", 32)))
	env.store = exampleMust(sqlstore.New(db, sqlstore.SQLite, sqlstore.Options{Sealer: env.sealer}))
	if err := env.store.Migrate(context.Background()); err != nil {
		panic(err)
	}
	return env
}

func (e *exampleDeployment) close() {
	_ = e.db.Close()
	_ = os.RemoveAll(e.dir)
}

type exampleIdentity struct {
	signer     *ecdsa.PrivateKey
	ca         *x509.Certificate
	leaf       *x509.Certificate
	roots      *x509.CertPool
	revocation certrevocation.CRLs
}

// The example provisions distinct CAs and current CRLs locally. Deployments
// load their ecosystem trust anchors and refresh CA-signed CRLs before expiry.
func (e *exampleDeployment) identity(id string) exampleIdentity {
	u := exampleMust(url.Parse(id))
	now := time.Now()
	caKey := exampleMust(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: u.Host + " CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER := exampleMust(x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey))
	ca := exampleMust(x509.ParseCertificate(caDER))
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	signer := e.signer(u.Host)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: u.Host},
		URIs: []*url.URL{u}, DNSNames: []string{u.Host},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER := exampleMust(x509.CreateCertificate(rand.Reader, leafTemplate, ca, &signer.PublicKey, caKey))
	leaf := exampleMust(x509.ParseCertificate(leafDER))
	crlDER := exampleMust(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour),
	}, ca, caKey))
	crl := exampleMust(x509.ParseRevocationList(crlDER))
	revocation := certrevocation.CRLs{Lists: func(context.Context) ([]*x509.RevocationList, error) {
		return []*x509.RevocationList{crl}, nil
	}}
	return exampleIdentity{signer: signer, ca: ca, leaf: leaf, roots: roots, revocation: revocation}
}

// This single-instance example provisions keys once in its private temporary
// directory. A deployment persists the keys outside the database across restarts.
func (e *exampleDeployment) keyFile(name string, provision func() []byte) []byte {
	path := filepath.Join(e.dir, name)
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key = provision()
		err = os.WriteFile(path, key, 0600)
	}
	if err != nil {
		panic(err)
	}
	return key
}

func (e *exampleDeployment) secret(name string, size int) []byte {
	return e.keyFile(name+".key", func() []byte { return secret(size) })
}

func (e *exampleDeployment) signer(name string) *ecdsa.PrivateKey {
	der := e.keyFile(name+".der", func() []byte {
		key := exampleMust(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		return exampleMust(x509.MarshalECPrivateKey(key))
	})
	return exampleMust(x509.ParseECPrivateKey(der))
}

func (i exampleIdentity) statusChecker() statuslist.Checker {
	return statuslist.Checker{
		Roots:   i.roots,
		Options: statuslist.VerifyOptions{Revocation: i.revocation, Age: oid4vci.MaxAge(time.Hour)},
		Cache:   statuslist.NewCache(statuslist.CacheOptions{}),
	}
}

// exampleAudit is the one audittrail.Recorder the Credential Issuer, the
// Verifier and the Wallet Provider share; production requires one.
type exampleAudit struct{}

func (exampleAudit) Record(ctx context.Context, event audittrail.Event) error {
	slog.InfoContext(ctx, "audit", "event", event)
	return nil
}

type exampleServerAudit struct{}

func (exampleServerAudit) Record(ctx context.Context, event server.AuditEvent) error {
	slog.InfoContext(ctx, "authorization server", "event", event.Type, "outcome", event.Outcome)
	return nil
}

func (e *exampleDeployment) authorizationServer(id string) *server.Server {
	cfg := exampleMust(haip.RecommendedAuthorizationServerConfig())
	cfg.Assurance, cfg.Deployment = server.AssuranceProduction, server.DeploymentSingleInstance
	cfg.Issuer = exampleMust(fapi.ParseIssuerURL(id))
	cfg.Endpoints.Authorization = exampleMust(fapi.ParseEndpointURL(id + "/authorize"))
	cfg.Endpoints.Token = exampleMust(fapi.ParseEndpointURL(id + "/token"))
	cfg.Endpoints.PushedAuthorizationRequest = exampleMust(fapi.ParseEndpointURL(id + "/par"))
	cfg.Endpoints.JWKS = exampleMust(fapi.ParseEndpointURL(id + "/jwks"))
	cfg.Limits.MaxClientAttestationLifetime = time.Hour
	db := exampleMust(fapisqlstore.New(e.db, fapisqlstore.SQLite, fapisqlstore.Options{Sealer: e.sealer, ClientIssuer: cfg.Issuer}))
	if err := db.Migrate(context.Background()); err != nil {
		panic(err)
	}
	// The signing key remains in this instance's protected key directory.
	signers := exampleMust(keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
		Purpose:   keys.AccessTokenSigning,
		Algorithm: fapi.ES256,
		Signer:    keys.HoldSigner(e.signer("access-token")),
	}}, keys.DeclareCustody(keys.KeyCustody{Durable: true})))
	attesters := e.identity("https://provider.example.com")
	return exampleMust(server.New(cfg, server.Dependencies{
		Clients:                db.Clients(),
		ClientKeys:             exampleMust(db.ClientKeys(nil)),
		Transactions:           db.Transactions(),
		Grants:                 db.BatchingGrants(),
		PushedRequestLookup:    db.PushedRequestLookup(),
		Replay:                 db.Replay(),
		Revocation:             db.BatchingRevocation(),
		Nonces:                 db.Nonces(),
		Keys:                   signers,
		AccessTokens:           exampleMust(server.NewJWTAccessTokens(signers, fapi.ES256)),
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
		Audit:                  exampleServerAudit{},
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		AttesterTrust: server.X5CAttesterChain{
			TrustAnchors:  server.StaticAttesterTrustAnchors{Roots: attesters.roots},
			IssuerBinding: server.AttesterIssuerInCertificate,
			Revocation:    server.ClientCertificateCRLs{Lists: attesters.revocation.Lists},
		},
		ClientAttestationStatus: haip.WalletAttestationStatusList{Checker: attesters.statusChecker()},
	}))
}
