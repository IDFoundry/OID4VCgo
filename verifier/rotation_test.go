package verifier_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// A renewed leaf can keep the same signing key while its client ID changes.
func renewedVerifier(t *testing.T, f *txFixture) (*verifier.Verifier, *x509.Certificate) {
	t.Helper()
	root, rootKey := testcert.CA(t, "renewal CA")
	cfg := f.vcfg
	cfg.ClientCertificate = testcert.LeafFor(t, "renewed verifier", f.vdeps.Signer.Public(), root, rootKey)
	cfg.ClientCertificateChain = nil
	v, err := verifier.New(cfg, f.vdeps)
	if err != nil {
		t.Fatal(err)
	}
	return v, cfg.ClientCertificate
}

func TestRedirectCertificateRenewal(t *testing.T) {
	for _, scope := range []string{"", "first-tenant"} {
		t.Run("scope="+scope, func(t *testing.T) {
			var cfg verifier.TransactionsConfig
			f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
				c.Scope, c.RequestURIMethodPost = scope, true
				cfg = *c
			})
			old := f.begin(testBinding, true)
			answer := f.answer(old, nil)
			original, err := f.store.Get(t.Context(), old.ID)
			if err != nil {
				t.Fatal(err)
			}
			// Restore the record from the existing sealed wire format with a
			// fresh verifier, transaction service and store.
			codec := verifier.TransactionCodec{Sealer: testSealer(t)}
			wire, err := codec.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			recovered, err := codec.Unmarshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			store := storage.NewVerifierTransactionStore()
			if err := store.Create(t.Context(), recovered); err != nil {
				t.Fatal(err)
			}
			current, currentCert := renewedVerifier(t, f)
			until := f.now.Add(5 * time.Minute)
			cfg.PreviousRequestSigners = []verifier.PreviousRequestSigner{{Verifier: f.v, Until: until}}
			restarted, err := verifier.NewTransactions(current, store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			f.txs = restarted
			checkPost := func(id string, v *verifier.Verifier, cert *x509.Certificate) {
				t.Helper()
				raw, err := restarted.RequestObjectPost(t.Context(), id, verifier.RequestURIPost{WalletNonce: "wallet-nonce"})
				if err != nil {
					t.Fatal(err)
				}
				header, body, err := jose.Verify(jose.ES256, cert.PublicKey, raw)
				if err != nil {
					t.Fatal(err)
				}
				var claims struct {
					ClientID    string `json:"client_id"`
					WalletNonce string `json:"wallet_nonce"`
				}
				chain, ok := header["x5c"].([]any)
				if !ok || len(chain) == 0 || chain[0] != base64.StdEncoding.EncodeToString(cert.Raw) {
					t.Fatal("POST signing chain does not match the transaction")
				}
				if err := json.Unmarshal(body, &claims); err != nil || claims.ClientID != v.ClientID() || claims.WalletNonce != "wallet-nonce" {
					t.Fatalf("POST claims = %+v, %v", claims, err)
				}
			}
			checkPost(old.ID, f.v, f.vcfg.ClientCertificate)
			fresh := f.begin(testBinding, false)
			checkPost(fresh.ID, current, currentCert)
			if _, err := restarted.HandleResponse(t.Context(), f.answer(fresh, nil)); err != nil {
				t.Fatalf("new presentation: %v", err)
			}
			res, err := restarted.HandleResponse(t.Context(), answer)
			if err != nil {
				t.Fatalf("original presentation: %v", err)
			}
			redirect, err := url.Parse(res.RedirectURI)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.Redeem(t.Context(), redirect.Query().Get("response_code"), testBinding); err != nil {
				t.Fatalf("original browser redemption: %v", err)
			}
			other := cfg
			if scope == "" {
				other.RequestURIBase = txBase + "/another-tenant"
			} else {
				other.Scope = "other-tenant"
			}
			tenant, err := verifier.NewTransactions(current, store, other)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tenant.RequestObject(t.Context(), old.ID); !errors.Is(err, verifier.ErrTransactionUnknown) {
				t.Fatalf("different tenant could read the old request: %v", err)
			}
			f.now = until
			if _, err := restarted.RequestObjectPost(t.Context(), old.ID, verifier.RequestURIPost{}); !errors.Is(err, verifier.ErrTransactionUnknown) {
				t.Fatalf("old request at cutoff: %v", err)
			}
			checkPost(fresh.ID, current, currentCert)
		})
	}
}

func TestMdocRedirectCertificateRenewal(t *testing.T) {
	for _, scope := range []string{"", "first-tenant"} {
		t.Run("scope="+scope, func(t *testing.T) {
			document := testmdoc.Issue(t)
			var cfg verifier.TransactionsConfig
			f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
				c.Scope = scope
				c.Verify.MdocIssuerKeys = fixedMdocIssuerKeyResolver{pub: &document.IssuerKey.PublicKey, alg: cose.ES256}
				cfg = *c
			})
			f.query = testmdoc.FullQuery(t)
			old := f.begin(testBinding, false)
			tx, err := f.store.Get(t.Context(), old.ID)
			if err != nil {
				t.Fatal(err)
			}
			response := f.answerWith(old, nil, func(req wallet.AuthorizationRequest) (map[string][]string, error) {
				vp := testmdoc.Present(t, document, oid4vpmdoc.HandoverParams{
					ClientID: req.ClientID, Nonce: req.Nonce, ResponseURI: f.vcfg.ResponseURI.String(),
					ResponseEncryptionJWKThumbprint: testmdoc.ResponseEncryptionThumbprint(t, tx.ResponseDecryptionKey.PublicKey()),
				})
				return map[string][]string{"mdl": {vp}}, nil
			})
			current, _ := renewedVerifier(t, f)
			cfg.PreviousRequestSigners = []verifier.PreviousRequestSigner{{Verifier: f.v, Until: f.now.Add(time.Minute)}}
			service, err := verifier.NewTransactions(current, f.store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.HandleResponse(t.Context(), response); err != nil {
				t.Fatalf("mdoc handover for the original verifier identity: %v", err)
			}
		})
	}
}

// TestDCAPICertificateRenewal: a Digital Credentials API request begun
// before the request-signing certificate was renewed completes
// afterwards while PreviousRequestSigners names the signer that began
// it, under the derived scope too: nothing of a signer's identity
// verifies its answer, so the active Verifier completes it. Without
// the entry, or past its deadline, a derived-scope request is unknown.
func TestDCAPICertificateRenewal(t *testing.T) {
	for _, scope := range []string{"", "tenant-a"} {
		t.Run("scope="+scope, func(t *testing.T) {
			ctx := t.Context()
			var cfg verifier.TransactionsConfig
			f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
				c.Scope, c.Origins = scope, []string{dcapiOrigin}
				cfg = *c
			})
			begun := f.beginDCAPI(testBinding)
			answer := f.dcapiAnswer(begun, dcapiOrigin)
			late := f.beginDCAPI(testBinding)
			current, _ := renewedVerifier(t, f)
			without, err := verifier.NewTransactions(current, f.store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := without.Lookup(ctx, begun.ID, testBinding); scope == "" && !errors.Is(err, verifier.ErrTransactionUnknown) {
				t.Fatalf("without the previous signer: %v, want ErrTransactionUnknown", err)
			}
			until := f.now.Add(5 * time.Minute)
			cfg.PreviousRequestSigners = []verifier.PreviousRequestSigner{{Verifier: f.v, Until: until}}
			restarted, err := verifier.NewTransactions(current, f.store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if view, err := restarted.Lookup(ctx, begun.ID, testBinding); err != nil || view.Status != verifier.TransactionPending {
				t.Fatalf("Lookup after renewal: %+v, %v", view, err)
			}
			view, err := restarted.HandleDCAPIResponse(ctx, begun.ID, testBinding, answer)
			if err != nil || view.Status != verifier.TransactionDone || view.Result == nil {
				t.Fatalf("HandleDCAPIResponse after renewal: %+v, %v", view, err)
			}
			f.txs = restarted
			fresh := f.beginDCAPI(testBinding)
			if _, err := restarted.HandleDCAPIResponse(ctx, fresh.ID, testBinding, f.dcapiAnswer(fresh, dcapiOrigin)); err != nil {
				t.Fatalf("a request begun with the renewed identity: %v", err)
			}
			f.now = until
			if _, err := restarted.Lookup(ctx, late.ID, testBinding); scope == "" && !errors.Is(err, verifier.ErrTransactionUnknown) {
				t.Fatalf("the previous signer's request at its deadline: %v, want ErrTransactionUnknown", err)
			}
		})
	}
}

func TestVerifierSigningCertificateReadiness(t *testing.T) {
	cfg, deps := validConfig(t)
	cfg.Assurance = verifier.AssuranceProduction
	anchor, anchorKey := testcert.CA(t, "verifier CA")
	now := time.Now()
	for _, tt := range []struct {
		name       string
		start, end time.Time
		valid      bool
	}{
		{"current", now.Add(-time.Hour), now.Add(time.Hour), true},
		{"expired", now.Add(-2 * time.Hour), now.Add(-time.Hour), false},
		{"upcoming", now.Add(time.Hour), now.Add(2 * time.Hour), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			intermediate, key := testcert.Issue(t, &x509.Certificate{
				Subject: pkix.Name{CommonName: "intermediate"}, IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign, NotBefore: tt.start, NotAfter: tt.end,
			}, anchor, anchorKey)
			cfg.ClientCertificate, deps.Signer = testcert.Leaf(t, "verifier", intermediate, key)
			cfg.ClientCertificateChain = []*x509.Certificate{intermediate}
			v, err := verifier.New(cfg, deps)
			if !tt.valid {
				if err == nil {
					t.Fatal("constructed a production verifier outside its chain's validity")
				}
				cfg.ClientCertificateChain = nil
				cfg.ClientCertificate, deps.Signer = testcert.Issue(t, &x509.Certificate{NotBefore: tt.start, NotAfter: tt.end}, anchor, anchorKey)
				if _, err := verifier.New(cfg, deps); err == nil {
					t.Fatal("constructed a production verifier outside its leaf's validity")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := v.CheckSigningCertificate(intermediate.NotAfter); err != nil {
				t.Fatalf("inclusive certificate boundary: %v", err)
			}
			if v.CheckSigningCertificate(intermediate.NotAfter.Add(time.Nanosecond)) == nil {
				t.Fatal("readiness passed beyond the intermediate expiry")
			}
		})
	}
}

func TestPreviousRequestSignerCertificateExpiry(t *testing.T) {
	var cfg verifier.TransactionsConfig
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
		c.Scope, c.RequestURIMethodPost = "tenant", true
		cfg = *c
	})
	ca, caKey := testcert.CA(t, "previous verifier CA")
	leaf, previousKey := testcert.Issue(t, &x509.Certificate{NotAfter: f.now.Add(5 * time.Second)}, ca, caKey)
	prevCfg, prevDeps := f.vcfg, f.vdeps
	prevCfg.ClientCertificate, prevDeps.Signer = leaf, previousKey
	previous, err := verifier.New(prevCfg, prevDeps)
	if err != nil {
		t.Fatal(err)
	}
	f.txs, err = verifier.NewTransactions(previous, f.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	old := f.begin(testBinding, false)
	cfg.PreviousRequestSigners = []verifier.PreviousRequestSigner{{Verifier: previous, Until: f.now.Add(time.Minute)}}
	service, err := verifier.NewTransactions(f.v, f.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.now = leaf.NotAfter
	raw, err := service.RequestObjectPost(t.Context(), old.ID, verifier.RequestURIPost{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := jose.Verify(jose.ES256, leaf.PublicKey, raw); err != nil {
		t.Fatalf("previous key at certificate boundary: %v", err)
	}
	f.now = leaf.NotAfter.Add(time.Nanosecond)
	if _, err := service.RequestObject(t.Context(), old.ID); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Fatalf("cached request after certificate expiry: %v", err)
	}
	if _, err := service.RequestObjectPost(t.Context(), old.ID, verifier.RequestURIPost{}); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Fatalf("POST after certificate expiry: %v", err)
	}
}

func TestLegacyRedirectCertificateRenewal(t *testing.T) {
	for _, scope := range []string{"", "tenant"} {
		t.Run("scope="+scope, func(t *testing.T) {
			var cfg verifier.TransactionsConfig
			f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
				c.Scope = scope
				cfg = *c
			})
			begun := f.begin(testBinding, false)
			if err := f.store.Update(t.Context(), begun.ID, func(tx *verifier.Transaction) error {
				// The v1 and v2 sealed codecs omit the unbound Request Object
				// from the decoded record and keep its bound Owner.
				tx.RequestObject = ""
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			current, _ := renewedVerifier(t, f)
			cfg.PreviousRequestSigners = []verifier.PreviousRequestSigner{{Verifier: f.v, Until: f.now.Add(time.Minute)}}
			service, err := verifier.NewTransactions(current, f.store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := service.RequestObject(t.Context(), begun.ID)
			if scope != "" {
				if !errors.Is(err, verifier.ErrTransactionUnknown) {
					t.Fatalf("ambiguous legacy signer: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := wallet.ParseAuthorizationRequestContext(t.Context(), wallet.ParseAuthorizationRequestParams{
				RequestObject: raw, ClientID: f.v.ClientID(), VerifierTrust: wallet.NoVerifierTrust{},
			}); err != nil {
				t.Fatalf("legacy request signed with the original identity: %v", err)
			}
		})
	}
}

func TestPreviousRequestSignerConfiguration(t *testing.T) {
	var cfg verifier.TransactionsConfig
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) { cfg = *c })
	current, _ := renewedVerifier(t, f)
	uri, err := fapi.ParseEndpointURL("https://other.example/response")
	if err != nil {
		t.Fatal(err)
	}
	otherCfg := f.vcfg
	otherCfg.ResponseURI = uri
	other, err := verifier.New(otherCfg, f.vdeps)
	if err != nil {
		t.Fatal(err)
	}
	until := f.now.Add(time.Minute)
	entry := verifier.PreviousRequestSigner{Verifier: f.v, Until: until}
	for name, entries := range map[string][]verifier.PreviousRequestSigner{
		"missing verifier":     {{Until: until}},
		"missing deadline":     {{Verifier: f.v}},
		"over retention":       {{Verifier: f.v, Until: f.now.Add(21 * time.Minute)}},
		"current signer":       {{Verifier: current, Until: until}},
		"duplicate":            {entry, entry},
		"another response URI": {{Verifier: other, Until: until}},
	} {
		cfg.PreviousRequestSigners = entries
		if _, err := verifier.NewTransactions(current, f.store, cfg); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
