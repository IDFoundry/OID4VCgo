package walletflow

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/identifierlist"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/proximity"
	"go.idfoundry.dev/oid4vcgo/registration"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// durableKeyStore is a MemoryKeyStore declaring durable custody, as a
// production KeyStore (the Secure Enclave's, kept in the Keychain) does.
type durableKeyStore struct{ *MemoryKeyStore }

func (durableKeyStore) KeyCustody() keys.KeyCustody { return keys.KeyCustody{Durable: true} }

// productionDeps supplies sealed, durable stores for production issuance.
// A test that requests refresh must also supply a durable GrantStore.
func productionDeps() Dependencies {
	stores := newDBStores(true)
	return Dependencies{
		Keys: durableKeyStore{NewMemoryKeyStore()}, Credentials: stores, Deferred: stores,
		Provider: attestingProvider{}, Authorizations: stores,
	}
}

// attestingProvider is a WalletProvider the client never calls here.
type attestingProvider struct{}

func (attestingProvider) WalletAttestation(context.Context, string, crypto.PublicKey) (string, error) {
	return "", nil
}

func (attestingProvider) KeyAttestation(context.Context, crypto.PublicKey, []*ecdsa.PublicKey, string) (string, error) {
	return "", nil
}

// productionWallet is a production wallet over deps' stores.
func productionWallet(t *testing.T, deps Dependencies) *Wallet {
	t.Helper()
	w, err := New(declined(Config{ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", IssuerRoots: x509.NewCertPool()}), deps)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// At production assurance, an issuance's fapigo/client builds — over a
// durable AuthorizationStore and KeyStore — and receiving credentials is
// refused, saying why, without them.
func TestProductionAssurance(t *testing.T) {
	ctx := context.Background()
	durable := productionDeps()
	w := productionWallet(t, durable)
	if err := w.checkIssuance(); err != nil {
		t.Fatalf("checkIssuance: %v", err)
	}
	s := &Issuance{w: w, offer: oid4vci.CredentialOffer{CredentialIssuer: "https://issuer.example"}}
	var err error
	if s.instanceKey, err = newKey(ctx, w.deps.Keys, KeyPurposeInstance); err != nil {
		t.Fatal(err)
	}
	if s.dpopKey, err = w.newDPoPKey(ctx); err != nil {
		t.Fatal(err)
	}
	issuer, endpoints, err := wallet.AuthorizationServerMetadata{
		Issuer: "https://as.example", AuthorizationEndpoint: "https://as.example/authorize",
		TokenEndpoint: "https://as.example/token", PushedAuthorizationRequestEndpoint: "https://as.example/par",
	}.ClientEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.oauthClient(issuer, endpoints, "https://as.example", client.StaticAttestation("eyJ.attestation.jwt")); err != nil {
		t.Fatalf("the OAuth client doesn't build at production assurance: %v", err)
	}

	for name, change := range map[string]func(*Dependencies){
		"custody": func(d *Dependencies) { d.Keys = NewMemoryKeyStore() },
		"StoreKey": func(d *Dependencies) {
			d.StatusCache = statuslist.NewCache(statuslist.CacheOptions{StoreKey: []byte(strings.Repeat("demo", 8))})
		},
		"crypto/rand.Reader": func(d *Dependencies) { d.Random = strings.NewReader("not random") },
		"system clock":       func(d *Dependencies) { d.Clock = oid4vci.ClockFunc(time.Now) },
	} {
		deps := durable
		change(&deps)
		// Refused by New, not first when a holder tries to receive one.
		if _, err := New(declined(Config{ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", IssuerRoots: x509.NewCertPool()}), deps); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: New = %v", name, err)
		}
	}
	// A Durable Authorizations store is the authorization code grant's
	// alone: nothing else keeps an authorization across a suspension. A
	// wallet with a RedirectURI is refused one in New; one without
	// receives only pre-authorized codes.
	deps := durable
	deps.Authorizations = NewMemoryAuthorizationStore()
	if _, err := New(declined(Config{ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", IssuerRoots: x509.NewCertPool()}), deps); err == nil || !strings.Contains(err.Error(), "Durable") {
		t.Errorf("an authorization code wallet without a Durable Authorizations: New = %v", err)
	}
	w, err = New(declined(Config{ClientID: "wallet", IssuerRoots: x509.NewCertPool()}), deps)
	if err != nil {
		t.Fatalf("a pre-authorized code wallet without a Durable Authorizations: New = %v", err)
	}
	if err := w.checkIssuance(); err != nil {
		t.Errorf("a pre-authorized code wallet without a Durable Authorizations: checkIssuance = %v", err)
	}
	if err := w.checkAuthorizationCode(); err == nil {
		t.Error("checkAuthorizationCode passed without a RedirectURI")
	}
}

// At production assurance, the client that presents a stored access token
// builds for a DPoP-bound one with its key and for a Bearer one with
// none, and is refused when the two disagree: a DPoP-bound token never
// goes without a proof, nor a Bearer one the wallet hasn't agreed to. It
// refuses an endpoint on a loopback host before sending anything.
func TestProductionResourceClient(t *testing.T) {
	ctx := context.Background()
	w := productionWallet(t, productionDeps())
	key, err := newKey(ctx, w.deps.Keys, KeyPurposeDPoP)
	if err != nil {
		t.Fatal(err)
	}
	loopback, err := fapi.ParseEndpointURL("https://localhost/deferred")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key       Key
		tokenType string
		refused   bool
	}{
		"DPoP-bound":                      {key: key, tokenType: wallet.TokenTypeDPoP},
		"stored before the type was kept": {key: key},
		"Bearer":                          {tokenType: wallet.TokenTypeBearer},
		"DPoP-bound without its key":      {tokenType: wallet.TokenTypeDPoP, refused: true},
		"Bearer with a key":               {key: key, tokenType: wallet.TokenTypeBearer, refused: true},
	} {
		resource, err := w.resourceClient(c.key, client.TokenSet{AccessToken: fapi.NewSecret("at-1"), TokenType: c.tokenType})
		if (err != nil) != c.refused {
			t.Errorf("%s: resourceClient = %v, want refused %v", name, err, c.refused)
		}
		if err != nil {
			continue
		}
		_, err = w.core.RequestDeferredCredential(ctx, resource, loopback, wallet.DeferredCredentialRequest{TransactionID: "tx-1"})
		var refused *client.Error
		if !errors.As(err, &refused) || refused.Code() != client.ErrorInvalidRequest {
			t.Errorf("%s: a request to a loopback host = %v, want %s", name, err, client.ErrorInvalidRequest)
		}
	}
}

// durableGrants is a MemoryGrantStore claiming to be Durable and to
// seal its records.
type durableGrants struct{ *MemoryGrantStore }

func (durableGrants) Durable() bool      { return true }
func (durableGrants) SealsRecords() bool { return true }

// At production assurance, asking for refresh tokens needs a durable
// GrantStore: a refresh token kept only in memory is lost on a restart.
func TestProductionAssurance_RefreshNeedsDurableGrants(t *testing.T) {
	deps := productionDeps()
	cfg := declined(Config{ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", IssuerRoots: x509.NewCertPool(), RequestRefresh: true})
	if _, err := New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Durable Dependencies.Grants") {
		t.Errorf("with a memory GrantStore: New = %v", err)
	}
	deps.Grants = durableGrants{NewMemoryGrantStore()}
	w, err := New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.checkIssuance(); err != nil {
		t.Errorf("with a durable GrantStore: checkIssuance = %v", err)
	}
}

// dbStores stand in for a database's wallet stores, one of each kind,
// declaring they seal their records or not as sealed says: sqlstore's
// with a Sealer, or without one.
type dbStores struct {
	*MemoryCredentialStore
	*MemoryDeferredStore
	*MemoryGrantStore
	*MemoryAuthorizationStore
	sealed bool
}

func newDBStores(sealed bool) dbStores {
	return dbStores{NewMemoryCredentialStore(), NewMemoryDeferredStore(), NewMemoryGrantStore(), NewMemoryAuthorizationStore(), sealed}
}

func (dbStores) Durable() bool        { return true }
func (s dbStores) SealsRecords() bool { return s.sealed }

// Even a pre-authorized offer with no refresh grant can yield either
// an issued credential or a pending transaction. Both must persist.
func TestProductionAssurance_ReceivingNeedsDurableStores(t *testing.T) {
	for _, redirect := range []string{"", "com.example.wallet:/cb"} {
		cfg := declined(Config{ClientID: "wallet", RedirectURI: redirect, IssuerRoots: x509.NewCertPool()})
		for name, tc := range map[string]struct {
			change func(*Dependencies)
			want   string
		}{
			"memory credentials":     {func(d *Dependencies) { d.Credentials = NewMemoryCredentialStore() }, "Credentials"},
			"memory deferred":        {func(d *Dependencies) { d.Deferred = NewMemoryDeferredStore() }, "Deferred"},
			"default deferred":       {func(d *Dependencies) { d.Deferred = nil }, "Deferred"},
			"undeclared credentials": {func(d *Dependencies) { d.Credentials = struct{ CredentialStore }{d.Credentials} }, "Credentials"},
			"undeclared deferred":    {func(d *Dependencies) { d.Deferred = struct{ DeferredStore }{d.Deferred} }, "Deferred"},
		} {
			deps := productionDeps()
			tc.change(&deps)
			for _, unsealed := range []bool{false, true} {
				cfg.UnsealedStores = unsealed
				_, err := New(cfg, deps)
				if err == nil || !strings.Contains(err.Error(), "Durable Dependencies."+tc.want) {
					t.Errorf("%s, redirect %q, UnsealedStores %t: New = %v", name, redirect, unsealed, err)
				}
			}
		}
	}
	deps := productionDeps()
	deps.Credentials, deps.Deferred = NewMemoryCredentialStore(), nil
	cfg := declined(Config{IssuerRoots: x509.NewCertPool()})
	if _, err := New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Dependencies.Credentials") || !strings.Contains(err.Error(), "Dependencies.Deferred") {
		t.Errorf("New = %v, want both non-durable stores reported", err)
	}
	cfg.Development = true
	if _, err := New(cfg, deps); err != nil {
		t.Errorf("development with memory stores: %v", err)
	}
}

type changingStores struct {
	dbStores
	durable bool
}

func (s *changingStores) Durable() bool { return s.durable }

func TestProductionAssurance_RechecksStoresAtIssuance(t *testing.T) {
	deps := productionDeps()
	stores := &changingStores{dbStores: newDBStores(true), durable: true}
	deps.Credentials, deps.Deferred = stores, stores
	w := productionWallet(t, deps)
	stores.durable = false
	if err := w.checkIssuance(); err == nil || !strings.Contains(err.Error(), "Dependencies.Credentials") || !strings.Contains(err.Error(), "Dependencies.Deferred") {
		t.Errorf("checkIssuance = %v, want both non-durable stores reported", err)
	}
}

// Outside Development, New refuses a store holding the holder's
// credentials or tokens that doesn't declare it seals its records,
// naming it and Config.UnsealedStores, whether the wallet receives
// credentials or only presents them: each store may hold what an earlier
// Config stored. It takes them with UnsealedStores, or in Development,
// and takes walletflow's memory stores for presentation alone.
func TestProductionAssurance_SealedStores(t *testing.T) {
	sealed, unsealed := newDBStores(true), newDBStores(false)
	durable := Dependencies{Keys: durableKeyStore{NewMemoryKeyStore()}, Credentials: sealed, Deferred: sealed, Grants: sealed, Authorizations: sealed}
	for name, cfg := range map[string]Config{
		"receiving":       declined(Config{ClientID: "wallet", RedirectURI: "com.example.wallet:/cb", IssuerRoots: x509.NewCertPool(), RequestRefresh: true}),
		"presenting only": {},
	} {
		if _, err := New(cfg, durable); err != nil {
			t.Errorf("%s, every store sealed: New = %v", name, err)
		}
		for store, unseal := range map[string]func(*Dependencies){
			"Credentials":    func(d *Dependencies) { d.Credentials = unsealed },
			"Deferred":       func(d *Dependencies) { d.Deferred = unsealed },
			"Grants":         func(d *Dependencies) { d.Grants = unsealed },
			"Authorizations": func(d *Dependencies) { d.Authorizations = unsealed },
		} {
			deps := durable
			unseal(&deps)
			if _, err := New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Dependencies."+store+" ") || !strings.Contains(err.Error(), "Config.UnsealedStores") {
				t.Errorf("%s, %s unsealed: New = %v, want it refused, naming it and Config.UnsealedStores", name, store, err)
			}
			for opt, accept := range map[string]func(*Config){
				"UnsealedStores": func(c *Config) { c.UnsealedStores = true },
				"Development":    func(c *Config) { c.Development = true },
			} {
				c := cfg
				accept(&c)
				if _, err := New(c, deps); err != nil {
					t.Errorf("%s, %s unsealed, with %s: New = %v", name, store, opt, err)
				}
			}
		}
	}
	memory := Dependencies{Keys: durableKeyStore{NewMemoryKeyStore()}, Credentials: NewMemoryCredentialStore(), Deferred: NewMemoryDeferredStore()}
	if _, err := New(Config{}, memory); err != nil {
		t.Errorf("presentation only with memory stores: New = %v", err)
	}
}

// A Config value with no meaning is refused, not taken as the default.
func TestNew_RefusesMeaninglessChoices(t *testing.T) {
	deps := Dependencies{Keys: NewMemoryKeyStore(), Credentials: NewMemoryCredentialStore()}
	for name, cfg := range map[string]Config{
		"issuance profile":            {IssuanceProfile: 9, Development: true},
		"copy policy":                 {CopyPolicy: 9, Development: true},
		"batch size":                  {BatchSize: -3, Development: true},
		"pending deferred per issuer": {MaxPendingDeferredPerIssuer: -1, Development: true},
		"pending deferred":            {MaxPendingDeferred: -1, Development: true},
	} {
		if _, err := New(cfg, deps); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A typed-nil *wallet.X5CVerifierRoots, which would panic at the first
// request, is refused, not taken as no VerifierTrust.
func TestNew_RefusesNilVerifierTrustPointer(t *testing.T) {
	deps := Dependencies{Keys: NewMemoryKeyStore(), Credentials: NewMemoryCredentialStore()}
	if _, err := New(Config{Development: true, VerifierTrust: (*wallet.X5CVerifierRoots)(nil)}, deps); err == nil || !strings.Contains(err.Error(), "nil *X5CVerifierRoots") {
		t.Errorf("New with a nil *X5CVerifierRoots: error = %v, want it refused", err)
	}
}

func testRoleSeparation() RoleSeparation {
	return RoleSeparation{Issuer: true, MdocIssuer: true, IssuerMetadata: true, Registrar: true, MdocReader: true, Verifier: true}
}

// In production, two roles whose pools may share an anchor need a leaf
// policy on each: otherwise a Verifier's certificate could sign
// credentials, or an issuer's pass for a Verifier.
func TestNew_RoleSeparation(t *testing.T) {
	deps := productionDeps()
	issuerCA, _ := testcert.CA(t, "issuer CA")
	verifierCA, _ := testcert.CA(t, "verifier CA")
	otherIssuerCA, _ := testcert.CA(t, "another issuer CA")
	reissuedIssuerCA, _ := testcert.CA(t, "issuer CA")
	shared, verifiers := x509.NewCertPool(), x509.NewCertPool()
	shared.AddCert(issuerCA)
	verifiers.AddCert(verifierCA)
	// issuers holds shared's anchor and one more; reissued holds a
	// certificate with the same subject as shared's, under another key.
	issuers, reissued, sharedCopy := x509.NewCertPool(), x509.NewCertPool(), x509.NewCertPool()
	issuers.AddCert(issuerCA)
	issuers.AddCert(otherIssuerCA)
	reissued.AddCert(reissuedIssuerCA)
	sharedCopy.AddCert(issuerCA)
	policy := func(*x509.Certificate, [][]*x509.Certificate) error { return nil }
	for name, tc := range map[string]struct {
		cfg Config
		ok  bool
	}{
		"one pool for issuers and Verifiers":       {Config{IssuerRoots: shared, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared}}, false},
		"one pool, only the issuer narrowed":       {Config{IssuerRoots: shared, IssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared}}, false},
		"one pool, both narrowed":                  {Config{IssuerRoots: shared, IssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, true},
		"one pool, Verifiers' by pointer":          {Config{IssuerRoots: shared, VerifierTrust: &wallet.X5CVerifierRoots{Roots: shared}}, false},
		"one pool by pointer, both narrowed":       {Config{IssuerRoots: shared, IssuerLeafPolicy: policy, VerifierTrust: &wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, true},
		"separate pools":                           {Config{IssuerRoots: shared, VerifierTrust: wallet.X5CVerifierRoots{Roots: verifiers}}, true},
		"one pool for issuers and readers, in dev": {Config{IssuerRoots: shared, MdocReaderRoots: shared, Development: true}, true},
		"one pool for metadata and Verifiers":      {Config{IssuerRoots: verifiers, IssuerMetadataRoots: shared, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, false},
		"one pool for credentials and metadata":    {Config{IssuerRoots: shared, IssuerLeafPolicy: policy, IssuerMetadataRoots: shared}, false},
		"one pool for metadata, both narrowed":     {Config{IssuerRoots: shared, IssuerLeafPolicy: policy, IssuerMetadataRoots: shared, IssuerMetadataLeafPolicy: policy}, true},
		"separate metadata pool":                   {Config{IssuerRoots: shared, IssuerMetadataRoots: verifiers}, true},
		"overlapping pools":                        {Config{IssuerRoots: issuers, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared}}, false},
		"overlapping pools, only one narrowed":     {Config{IssuerRoots: issuers, IssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared}}, false},
		"overlapping pools, both narrowed":         {Config{IssuerRoots: issuers, IssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, true},
		"overlapping registrar pool":               {Config{IssuerRoots: verifiers, RegistrarRoots: issuers, MdocReaderRoots: shared, MdocReaderLeafPolicy: policy}, false},
		"equal pools built twice":                  {Config{IssuerRoots: shared, IssuerMetadataRoots: sharedCopy}, false},
		"a reissued anchor's subject":              {Config{IssuerRoots: shared, VerifierTrust: wallet.X5CVerifierRoots{Roots: reissued}}, false},
		"overlapping pools, in dev":                {Config{IssuerRoots: issuers, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared}, Development: true}, true},
		"one pool for both credential formats":     {Config{IssuerRoots: shared, MdocIssuerRoots: shared, MdocIssuerRootsByDocType: map[string]*x509.CertPool{"a": shared}}, true},
		"one pool for mdoc issuers and Verifiers":  {Config{IssuerRoots: verifiers, MdocIssuerRoots: shared, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, false},
		"one pool for mdoc issuers, both narrowed": {Config{MdocIssuerRoots: shared, MdocIssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, true},
		"a document type's pool and readers":       {Config{IssuerRoots: verifiers, MdocIssuerRootsByDocType: map[string]*x509.CertPool{"a": issuers}, MdocReaderRoots: shared, MdocReaderLeafPolicy: policy}, false},
		"one pool for issuers and a vct's":         {Config{IssuerRoots: shared, IssuerRootsByVCT: map[string]*x509.CertPool{"a": shared}}, true},
		"a vct's pool and Verifiers":               {Config{IssuerRoots: verifiers, IssuerRootsByVCT: map[string]*x509.CertPool{"a": issuers}, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, false},
		"a vct's pool, both narrowed":              {Config{IssuerRootsByVCT: map[string]*x509.CertPool{"a": shared}, IssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: policy}}, true},
	} {
		tc.cfg.RoleSeparation = testRoleSeparation()
		_, err := New(declined(tc.cfg), deps)
		refused := err != nil && strings.Contains(err.Error(), "may share a trust anchor")
		if refused == tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The library's accept-every-leaf opt-outs, and its role defaults that
// refuse only another role's evident certificates, tell no role's
// certificates apart, so on pools that share an anchor they count as
// unset: New refuses them, as it does no policy, while a policy that
// narrows, mdoc.DefaultDocumentSignerPolicy among them, or one of them
// on pools with nothing in common, is still accepted.
func TestNew_RoleSeparationOptOuts(t *testing.T) {
	deps := productionDeps()
	sharedCA, _ := testcert.CA(t, "shared CA")
	otherCA, _ := testcert.CA(t, "other CA")
	shared, other := x509.NewCertPool(), x509.NewCertPool()
	shared.AddCert(sharedCA)
	other.AddCert(otherCA)
	narrowing := func(*x509.Certificate, [][]*x509.Certificate) error { return nil }
	optOuts := map[string]func(*x509.Certificate, [][]*x509.Certificate) error{
		"verifier.AnyIssuerLeaf":        verifier.AnyIssuerLeaf,
		"registration.AnyRegistrarLeaf": registration.AnyRegistrarLeaf,
		"proximity.AnyDocumentSigner":   proximity.AnyDocumentSigner,
		"issuer.AnyAttestationLeaf":     issuer.AnyAttestationLeaf,
		"statuslist.AnyListSigner":      statuslist.AnyListSigner,
		"identifierlist.AnyListSigner":  identifierlist.AnyListSigner,
		// The defaults that refuse only another role's evident
		// certificates count as unset too.
		"verifier.DefaultSDJWTIssuerLeafPolicy":   verifier.DefaultSDJWTIssuerLeafPolicy,
		"registration.DefaultRegistrarLeafPolicy": registration.DefaultRegistrarLeafPolicy,
		"issuer.DefaultAttestationLeafPolicy":     issuer.DefaultAttestationLeafPolicy,
		"mdoc.LenientDocumentSignerPolicy":        mdoc.LenientDocumentSignerPolicy,
		// So does the SD-JWT VC default wallet.IssuerLeafPolicyFor
		// returns, the policy receipt applies where none is set.
		"wallet.IssuerLeafPolicyFor(dc+sd-jwt, nil)": wallet.IssuerLeafPolicyFor(sdjwtvc.CredentialFormat, nil),
	}
	for optOutName, optOut := range optOuts {
		for name, tc := range map[string]struct {
			cfg Config
			ok  bool
		}{
			"issuers' opt-out, one pool":      {Config{IssuerRoots: shared, IssuerLeafPolicy: optOut, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: narrowing}}, false},
			"mdoc issuers' opt-out, one pool": {Config{MdocIssuerRoots: shared, MdocIssuerLeafPolicy: optOut, MdocReaderRoots: shared, MdocReaderLeafPolicy: narrowing}, false},
			// With MdocIssuerRoots unset, mdocs are received under
			// IssuerRoots with MdocIssuerLeafPolicy, however narrowly
			// IssuerLeafPolicy recognises SD-JWT VC issuers.
			"mdoc issuers' opt-out under IssuerRoots":          {Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, MdocIssuerLeafPolicy: optOut, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: narrowing}}, false},
			"mdoc issuers' opt-out under separate IssuerRoots": {Config{IssuerRoots: other, IssuerLeafPolicy: narrowing, MdocIssuerLeafPolicy: optOut, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: narrowing}}, true},
			"registrars' opt-out, one pool":                    {Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, RegistrarRoots: shared, RegistrarLeafPolicy: optOut}, false},
			"metadata's opt-out, one pool":                     {Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, IssuerMetadataRoots: shared, IssuerMetadataLeafPolicy: optOut}, false},
			"readers' opt-out, one pool":                       {Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, MdocReaderRoots: shared, MdocReaderLeafPolicy: optOut}, false},
			"Verifiers' opt-out, one pool":                     {Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, VerifierTrust: &wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: optOut}}, false},
			"opt-outs on both, one pool":                       {Config{IssuerRoots: shared, IssuerLeafPolicy: optOut, RegistrarRoots: shared, RegistrarLeafPolicy: optOut}, false},
			"issuers' opt-out, separate pools":                 {Config{IssuerRoots: shared, IssuerLeafPolicy: optOut, VerifierTrust: wallet.X5CVerifierRoots{Roots: other}}, true},
			"registrars' opt-out, separate":                    {Config{IssuerRoots: other, RegistrarRoots: shared, RegistrarLeafPolicy: optOut}, true},
			"both narrowed, one pool":                          {Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, RegistrarRoots: shared, RegistrarLeafPolicy: narrowing}, true},
			"issuers' opt-out, one pool in dev":                {Config{IssuerRoots: shared, IssuerLeafPolicy: optOut, RegistrarRoots: shared, RegistrarLeafPolicy: narrowing, Development: true}, true},
		} {
			tc.cfg.RoleSeparation = testRoleSeparation()
			_, err := New(declined(tc.cfg), deps)
			refused := err != nil && strings.Contains(err.Error(), "may share a trust anchor")
			if refused == tc.ok {
				t.Errorf("%s, %s: %v", optOutName, name, err)
			}
		}
	}
	// The mDL document signer's extended key usage, which the mdoc
	// default requires, tells a document signer from a reader.
	cfg := Config{MdocIssuerRoots: shared, MdocIssuerLeafPolicy: mdoc.DefaultDocumentSignerPolicy, MdocReaderRoots: shared, MdocReaderLeafPolicy: narrowing}
	cfg.RoleSeparation = testRoleSeparation()
	if _, err := New(declined(cfg), deps); err != nil {
		t.Errorf("mdoc.DefaultDocumentSignerPolicy, one pool: %v", err)
	}
	cfg = Config{IssuerRoots: shared, IssuerLeafPolicy: narrowing, MdocIssuerLeafPolicy: mdoc.DefaultDocumentSignerPolicy, VerifierTrust: wallet.X5CVerifierRoots{Roots: shared, LeafPolicy: narrowing}}
	cfg.RoleSeparation = testRoleSeparation()
	if _, err := New(declined(cfg), deps); err != nil {
		t.Errorf("mdoc.DefaultDocumentSignerPolicy under IssuerRoots, one pool: %v", err)
	}
}

// A system pool whose roots the platform keeps, unlisted, may hold any
// role's anchor, so another role beside it needs a leaf policy on each.
func TestNew_RoleSeparationSystemPool(t *testing.T) {
	system, err := x509.SystemCertPool()
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" && runtime.GOOS != "windows" {
		t.Skip("platform enumerates system roots")
	}
	if err != nil {
		t.Fatal(err)
	}
	deps := productionDeps()
	verifierCA, _ := testcert.CA(t, "verifier CA")
	verifiers := x509.NewCertPool()
	verifiers.AddCert(verifierCA)
	policy := func(*x509.Certificate, [][]*x509.Certificate) error { return nil }
	if _, err := New(declined(Config{IssuerRoots: system, VerifierTrust: wallet.X5CVerifierRoots{Roots: verifiers}}), deps); err == nil || !strings.Contains(err.Error(), "may share a trust anchor") {
		t.Errorf("system IssuerRoots beside VerifierTrust: %v", err)
	}
	if _, err := New(declined(Config{RoleSeparation: testRoleSeparation(), IssuerRoots: system, IssuerLeafPolicy: policy, VerifierTrust: wallet.X5CVerifierRoots{Roots: verifiers, LeafPolicy: policy}}), deps); err != nil {
		t.Errorf("system IssuerRoots, both narrowed: %v", err)
	}
}

// In production, New takes only a native app's redirect URI, the only
// kind a resumed issuance's fapigo/client accepts at production
// assurance: an https one would fail only once ResumeIssuance runs.
func TestProductionRedirectURI(t *testing.T) {
	deps := productionDeps()
	for uri, ok := range map[string]bool{
		"com.example.wallet:/cb":    true,
		"http://127.0.0.1/cb":       true,
		"http://[::1]:8080/cb":      true,
		"https://wallet.example/cb": false,
		"http://wallet.example/cb":  false,
		"http://localhost/cb":       false,
		"/cb":                       false,
	} {
		w, err := New(declined(Config{ClientID: "wallet", RedirectURI: uri, IssuerRoots: x509.NewCertPool()}), deps)
		switch {
		case ok && err != nil:
			t.Errorf("New(RedirectURI %q) = %v, want it taken", uri, err)
		case !ok && (err == nil || !strings.Contains(err.Error(), "Config.RedirectURI")):
			t.Errorf("New(RedirectURI %q) = %v, want it refused", uri, err)
		}
		if w == nil {
			continue
		}
		// Every redirect New takes, a resumed issuance's client takes too.
		if err := issuanceClient(t, w, true); err != nil {
			t.Errorf("RedirectURI %q: a resumed issuance's client doesn't build: %v", uri, err)
		}
	}
	dev, err := New(Config{ClientID: "wallet", RedirectURI: "https://wallet.example/cb", IssuerRoots: x509.NewCertPool(), CredentialIssuers: []string{testIssuer}, Development: true}, deps)
	if err != nil || dev == nil {
		t.Fatalf("New(Development, https RedirectURI) = %v, want it taken", err)
	}
}
