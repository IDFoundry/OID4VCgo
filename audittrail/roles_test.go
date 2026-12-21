package audittrail_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"net/url"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
	"go.idfoundry.dev/oid4vcgo/walletprovider/walletprovidertest"
)

// sharedRecorder is one audit sink serving every role.
type sharedRecorder struct {
	mu     sync.Mutex
	events []audittrail.Event
}

func (r *sharedRecorder) Record(_ context.Context, e audittrail.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

// One Recorder serves the Credential Issuer, the Verifier and the Wallet
// Provider: each role's events arrive through the same Record, named by
// their role, with the context's metadata.
func TestOneRecorderForEveryRole(t *testing.T) {
	recorder := &sharedRecorder{}
	ctx := audittrail.WithMetadata(t.Context(), [16]byte{1}, [16]byte{2})

	iss := newIssuer(t, recorder)
	if _, err := iss.CreateCredentialOffer(ctx, issuer.CreateCredentialOfferRequest{CredentialConfigurationIDs: []string{"identity"}}); err != nil {
		t.Fatalf("CreateCredentialOffer: %v", err)
	}

	txs := newTransactions(t, recorder)
	query := dcql.Query{Credentials: []dcql.CredentialQuery{dcql.SDJWTVCQuery("pid", "urn:eudi:pid:1", dcql.KeyPath("given_name"))}}
	if _, err := txs.Begin(ctx, query, "browser-binding-0123456789", false); err != nil {
		t.Fatalf("Begin: %v", err)
	}

	p := newProvider(t, recorder)
	if _, err := p.FinishTransitions(ctx); err != nil {
		t.Fatalf("FinishTransitions: %v", err)
	}

	want := []string{issuer.AuditEventCreateCredentialOffer.Operation(), "verifier.begin", "provider.finish_transitions"}
	if len(recorder.events) != len(want) {
		t.Fatalf("recorded %d events, want %d: %+v", len(recorder.events), len(want), recorder.events)
	}
	for i, e := range recorder.events {
		if e.Operation != want[i] || !e.Success || e.Metadata != audittrail.FromContext(ctx) || e.Time.IsZero() {
			t.Errorf("event %d = %+v, want a successful %q with the context's metadata", i, e, want[i])
		}
	}
}

func newIssuer(t *testing.T, audit audittrail.Recorder) *issuer.Issuer {
	t.Helper()
	const id = "https://issuer.example.com"
	ca, caKey := testcert.CA(t, "issuer CA")
	cert, key := testcert.Leaf(t, "issuer", ca, caKey)
	iss, err := issuer.New(issuer.Config{
		Assurance: issuer.AssuranceDevelopment,
		Issuer:    mustIssuerURL(t, id),
		Endpoints: issuer.Endpoints{
			Credential: mustEndpointURL(t, id+"/credential"),
			Nonce:      mustEndpointURL(t, id+"/nonce"),
		},
		Limits: issuer.Limits{NonceLifetime: time.Minute, CredentialOfferLifetime: time.Hour},
		CredentialConfigurationsSupported: map[string]issuer.CredentialConfiguration{
			"identity": {
				Format: sdjwtvc.CredentialFormat, Scope: "identity", VCT: "urn:example:identity",
				CryptographicBindingMethodsSupported: []string{"jwk"},
				CredentialSigningAlgValuesSupported:  []string{"ES256"},
				ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
					oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
				},
			},
		},
		CredentialOfferEndpoint: mustEndpointURL(t, id+"/offers"),
	}, issuer.Dependencies{
		Nonces:           storage.NewNonceStore(),
		CredentialOffers: storage.NewCredentialOfferStore(),
		SDJWTSigner:      &issuer.SDJWTSigner{Signer: key, IssuerCertificate: cert, Alg: oid4vci.ES256},
		Random:           rand.Reader,
		Audit:            audit,
	})
	if err != nil {
		t.Fatalf("issuer.New: %v", err)
	}
	return iss
}

func newTransactions(t *testing.T, audit audittrail.Recorder) *verifier.Transactions {
	t.Helper()
	verifierCA, verifierCAKey := testcert.CA(t, "verifier CA")
	verifierCert, verifierKey := testcert.Leaf(t, "verifier", verifierCA, verifierCAKey)
	v, err := verifier.New(verifier.Config{
		Assurance: verifier.AssuranceDevelopment, ClientCertificate: verifierCert,
		ResponseURI: mustEndpointURL(t, "https://verifier.example.com/response"),
		SigningAlg:  oid4vci.ES256, EncValuesSupported: []oid4vci.JWEEnc{oid4vci.A128GCM},
		VPFormatsSupported: verifier.SDJWTVCFormatSupport([]string{"ES256"}, []string{"ES256"}),
	}, verifier.Dependencies{Signer: verifierKey, Random: rand.Reader})
	if err != nil {
		t.Fatalf("verifier.New: %v", err)
	}
	issuerCA, _ := testcert.CA(t, "credential issuer CA")
	roots := x509.NewCertPool()
	roots.AddCert(issuerCA)
	txs, err := verifier.NewTransactions(v, storage.NewVerifierTransactionStore(), verifier.TransactionsConfig{
		RequestURIBase: "https://verifier.example.com/request",
		Verify: verifier.VerifyResponseRequest{
			IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}, MaxKeyBindingAge: time.Minute,
		},
		Audit: audit,
	})
	if err != nil {
		t.Fatalf("verifier.NewTransactions: %v", err)
	}
	return txs
}

func newProvider(t *testing.T, audit audittrail.Recorder) *walletprovider.Provider {
	t.Helper()
	const id = "https://provider.example.com"
	identifier, err := url.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := testcert.CA(t, "provider CA")
	leaf, key := testcert.Issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "Wallet Provider"}, KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{identifier},
	}, ca, caKey)
	p, err := walletprovider.New(walletprovider.Config{
		Assurance: walletprovider.AssuranceDevelopment, Identifier: id, ClientIDs: []string{"https://wallet.example.com"},
		StatusListBaseURI: id + "/status", StatusListSize: 1024,
		Policy: walletprovider.Policy{Platforms: map[walletprovider.Platform]walletprovider.PlatformPolicy{
			walletprovidertest.FakePlatform: {SecurityLevels: []walletprovider.SecurityLevel{walletprovider.SecurityLevelSoftware}},
		}},
	}, walletprovider.Dependencies{
		Signer: key, Chain: []*x509.Certificate{leaf},
		Instances: &walletprovider.MemoryInstanceStore{}, InstanceKeys: &walletprovider.MemoryInstanceKeyStore{},
		Challenges: &walletprovider.MemoryChallengeStore{}, StatusIndices: &statuslist.MemoryIndexStore{},
		Evidence: []walletprovider.EvidenceVerifier{walletprovidertest.FakeVerifier{}},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:    audit,
	})
	if err != nil {
		t.Fatalf("walletprovider.New: %v", err)
	}
	return p
}

func mustIssuerURL(t *testing.T, raw string) fapi.URL {
	t.Helper()
	u, err := fapi.ParseIssuerURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustEndpointURL(t *testing.T, raw string) fapi.URL {
	t.Helper()
	u, err := fapi.ParseEndpointURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
