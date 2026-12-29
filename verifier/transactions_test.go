package verifier_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/storage"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

const txBase = "https://verifier.example.com/request-objects"

// txFixture is a verifier with Transactions, and a wallet holding one
// SD-JWT VC it can answer with.
type txFixture struct {
	t     *testing.T
	v     *verifier.Verifier
	txs   *verifier.Transactions
	store *storage.VerifierTransactionStore
	query dcql.Query
	held  wallet.HeldCredential
	now   time.Time

	// vcfg and vdeps built v; verify is the Transactions' Verify.
	vcfg   verifier.Config
	vdeps  verifier.Dependencies
	verify verifier.VerifyResponseRequest
}

func newTxFixture(t *testing.T, tweak func(*verifier.TransactionsConfig)) *txFixture {
	t.Helper()
	return newTxFixtureWithStatus(t, nil, tweak)
}

func newTxFixtureWithStatus(t *testing.T, status map[string]any, tweak func(*verifier.TransactionsConfig)) *txFixture {
	t.Helper()
	return newTxFixtureWithClaims(t, func(c *sdjwtvc.Claims) { c.Status = status }, tweak)
}

// newTxFixtureWithClaims is newTxFixture, its credential's claims changed
// by alter before it's issued.
func newTxFixtureWithClaims(t *testing.T, alter func(*sdjwtvc.Claims), tweak func(*verifier.TransactionsConfig)) *txFixture {
	t.Helper()
	ca, caKey := testcert.CA(t, "tx issuer CA")
	issuerCert, issuerKey := testcert.Leaf(t, "tx issuer", ca, caKey)
	holderKey := testP256Key(t)
	holderJWK, err := jwk.Marshal(&holderKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	claims := sdjwtvc.Claims{
		VCT: "urn:tx:1", CNF: map[string]any{"jwk": holderJWK},
		Additional: map[string]any{"given_name": sdjwtvc.SD("Jean")},
	}
	alter(&claims)
	cred, _, err := sdjwtvc.Issue(issuerKey, jose.ES256, claims, sdjwtvc.IssueOptions{IssuerCertificate: issuerCert})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{"urn:tx:1"}})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	vcfg, vdeps, v := newTestVerifierWithConfig(t)
	f := &txFixture{
		t: t, v: v, vcfg: vcfg, vdeps: vdeps, now: time.Now(),
		query: dcql.Query{Credentials: []dcql.CredentialQuery{{
			ID: "cred", Format: sdjwtvc.CredentialFormat, Meta: meta,
			Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("given_name")}}},
		}}},
		held: wallet.HeldCredential{Format: sdjwtvc.CredentialFormat, Credential: cred, HolderKey: holderKey, HolderKeyAlg: jose.ES256},
	}
	cfg := verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1",
		Verify: verifier.VerifyResponseRequest{
			IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}}, MaxKeyBindingAge: time.Hour,
			// f.now is fixed, so the wallet's Key Binding JWTs, signed
			// later, may be dated after it.
			Clock: oid4vci.ClockFunc(func() time.Time { return f.now }), MaxClockSkew: time.Minute,
		},
	}
	if tweak != nil {
		tweak(&cfg)
	}
	f.verify = cfg.Verify
	f.store = storage.NewVerifierTransactionStore()
	if f.txs, err = verifier.NewTransactions(f.v, f.store, cfg); err != nil {
		t.Fatalf("NewTransactions: %v", err)
	}
	return f
}

// answer is the wallet's direct_post.jwt answer to begun, optionally
// altered before it's encrypted.
func (f *txFixture) answer(begun verifier.Begun, alter func(*wallet.AuthorizationRequest)) string {
	f.t.Helper()
	return f.answerWith(begun, alter, func(req wallet.AuthorizationRequest) (map[string][]string, error) {
		return wallet.PresentCredentials(context.Background(), wallet.PresentationRequest{
			Query: req.Query, Credentials: []wallet.HeldCredential{f.held}, Audience: req.ClientID, Nonce: req.Nonce,
		})
	})
}

// answerWith is answer, with the VP Token present makes for the
// request.
func (f *txFixture) answerWith(begun verifier.Begun, alter func(*wallet.AuthorizationRequest), present func(wallet.AuthorizationRequest) (map[string][]string, error)) string {
	f.t.Helper()
	object, err := f.txs.RequestObject(context.Background(), begun.ID)
	if err != nil {
		f.t.Fatalf("RequestObject: %v", err)
	}
	link, err := url.Parse(begun.Link)
	if err != nil {
		f.t.Fatal(err)
	}
	if want := txBase + "/" + begun.ID; link.Query().Get("request_uri") != want {
		f.t.Fatalf("request_uri = %q, want %q", link.Query().Get("request_uri"), want)
	}
	req, err := wallet.ParseAuthorizationRequestContext(f.t.Context(), wallet.ParseAuthorizationRequestParams{
		RequestObject: object, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.NoVerifierTrust{},
	})
	if err != nil {
		f.t.Fatalf("ParseAuthorizationRequestContext: %v", err)
	}
	if alter != nil {
		alter(&req)
	}
	vpToken, err := present(req)
	if err != nil {
		f.t.Fatalf("present: %v", err)
	}
	jwe, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
		VPToken: vpToken, State: req.State, EncryptionKey: req.ResponseEncryptionKey,
		EncryptionKeyID: req.ResponseEncryptionKeyID, EncryptionEnc: req.ResponseEncryptionEnc,
	})
	if err != nil {
		f.t.Fatalf("BuildDirectPostResponse: %v", err)
	}
	return jwe
}

// errorAnswer is a Wallet error response to begun (OpenID4VP §8.5) —
// which anyone holding the request's public key can send.
func (f *txFixture) errorAnswer(begun verifier.Begun, code, description string) string {
	f.t.Helper()
	return f.errorAnswerWithState(begun, code, description, nil)
}

// errorAnswerWithState is errorAnswer, with state replaced by
// setState's result when it's set.
func (f *txFixture) errorAnswerWithState(begun verifier.Begun, code, description string, setState func(string) string) string {
	f.t.Helper()
	object, err := f.txs.RequestObject(context.Background(), begun.ID)
	if err != nil {
		f.t.Fatalf("RequestObject: %v", err)
	}
	link, _ := url.Parse(begun.Link)
	req, err := wallet.ParseAuthorizationRequestContext(f.t.Context(), wallet.ParseAuthorizationRequestParams{
		RequestObject: object, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.NoVerifierTrust{},
	})
	if err != nil {
		f.t.Fatalf("ParseAuthorizationRequestContext: %v", err)
	}
	state := req.State
	if setState != nil {
		state = setState(state)
	}
	payload, err := json.Marshal(map[string]string{"error": code, "error_description": description, "state": state})
	if err != nil {
		f.t.Fatal(err)
	}
	compact, err := jwe.EncryptTo(req.ResponseEncryptionKey, jwe.Enc(req.ResponseEncryptionEnc), payload, jwe.EncryptOptions{KeyID: req.ResponseEncryptionKeyID})
	if err != nil {
		f.t.Fatalf("Encrypt: %v", err)
	}
	return compact
}

func (f *txFixture) begin(binding string, sameDevice bool) verifier.Begun {
	f.t.Helper()
	begun, err := f.txs.BeginWith(context.Background(), verifier.BeginOptions{Query: f.query, BrowserBinding: binding, SameDevice: sameDevice})
	if err != nil {
		f.t.Fatalf("BeginWith: %v", err)
	}
	return begun
}

func TestPresentationAuditAfterCommit(t *testing.T) {
	var events []audittrail.Event
	f := newTxFixture(t, func(cfg *verifier.TransactionsConfig) {
		cfg.Audit = audittrail.RecorderFuncs{RecordFunc: func(_ context.Context, e audittrail.Event) error { events = append(events, e); return nil }}
	})
	begun := f.begin("browser-binding-A", false)
	ctx := audittrail.WithMetadata(t.Context(), [16]byte{1}, [16]byte{})
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err != nil {
		t.Fatal(err)
	}
	if err := f.txs.Forget(ctx, begun.ID); err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Operation != "verifier.begin" || events[1].Operation != "verifier.presentation" || !events[1].Success || events[1].Resource != "" || events[1].Metadata != audittrail.FromContext(ctx) || events[2].Operation != "verifier.forget" {
		t.Fatalf("transaction events: %+v", events)
	}
}

func TestTransactions_CrossDevice(t *testing.T) {
	f := newTxFixture(t, nil)
	ctx := context.Background()
	begun := f.begin("browser-binding-A", false)
	if view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A"); err != nil || view.Status != verifier.TransactionPending {
		t.Fatalf("Lookup before answer = %+v, %v", view, err)
	}

	jwe := f.answer(begun, nil)
	answered, err := f.txs.HandleResponse(ctx, jwe)
	if err != nil || answered.ID != begun.ID || answered.RedirectURI != "" {
		t.Fatalf("HandleResponse = %+v, %v", answered, err)
	}
	view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
	if err != nil || view.Status != verifier.TransactionDone || view.Result == nil || view.Result.Credentials[0].Claims["given_name"] != "Jean" {
		t.Fatalf("Lookup after answer = %+v, %v", view, err)
	}
	if _, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-B"); !errors.Is(err, verifier.ErrWrongBrowser) {
		t.Errorf("Lookup from another browser: %v, want ErrWrongBrowser", err)
	}
	if _, err := f.txs.HandleResponse(ctx, jwe); !errors.Is(err, verifier.ErrTransactionAnswered) {
		t.Errorf("replayed answer: %v, want ErrTransactionAnswered", err)
	}
	// Still served, as for a pending request: a request_uri that stopped
	// answering would tell anyone holding the QR code that the holder
	// had presented.
	if _, err := f.txs.RequestObject(ctx, begun.ID); err != nil {
		t.Errorf("the request object after the request completed: %v", err)
	}
}

func TestTransactions_SameDevice(t *testing.T) {
	ctx := context.Background()
	redirectCode := func(t *testing.T, f *txFixture, begun verifier.Begun) string {
		t.Helper()
		answered, err := f.txs.HandleResponse(ctx, f.answer(begun, nil))
		if err != nil {
			t.Fatalf("HandleResponse: %v", err)
		}
		u, err := url.Parse(answered.RedirectURI)
		if err != nil || !strings.HasPrefix(answered.RedirectURI, "https://verifier.example.com/continue?") || u.Query().Get("x") != "1" {
			t.Fatalf("redirect_uri %q doesn't extend TransactionsConfig.RedirectURI", answered.RedirectURI)
		}
		return u.Query().Get("response_code")
	}

	t.Run("released to the browser that asked, once", func(t *testing.T) {
		f := newTxFixture(t, nil)
		begun := f.begin("browser-binding-A", true)
		code := redirectCode(t, f, begun)
		if view, _ := f.txs.Lookup(ctx, begun.ID, "browser-binding-A"); view.Status != verifier.TransactionAwaitingRedirect || view.Result != nil {
			t.Fatalf("before redeem: %+v, want awaiting redirect and no result", view)
		}
		view, err := f.txs.Redeem(ctx, code, "browser-binding-A")
		if err != nil || view.Status != verifier.TransactionDone || view.Result == nil {
			t.Fatalf("Redeem = %+v, %v", view, err)
		}
		if _, err := f.txs.Redeem(ctx, code, "browser-binding-A"); !errors.Is(err, verifier.ErrTransactionUnknown) {
			t.Errorf("second Redeem: %v, want ErrTransactionUnknown", err)
		}
	})
	t.Run("another browser closes it", func(t *testing.T) {
		f := newTxFixture(t, nil)
		begun := f.begin("browser-binding-A", true)
		code := redirectCode(t, f, begun)
		if _, err := f.txs.Redeem(ctx, code, "attacker-browser"); !errors.Is(err, verifier.ErrWrongBrowser) {
			t.Fatalf("Redeem from another browser: %v, want ErrWrongBrowser", err)
		}
		view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
		if err != nil || view.Status != verifier.TransactionClosed || view.Result != nil || view.LastError == "" {
			t.Errorf("after a wrong-browser redirect: %+v, %v; want closed with no result", view, err)
		}
		if _, err := f.txs.Redeem(ctx, code, "browser-binding-A"); err == nil {
			t.Error("the code redeemed after a wrong-browser attempt")
		}
	})
	t.Run("needs a binding and a redirect URI", func(t *testing.T) {
		f := newTxFixture(t, nil)
		for _, sameDevice := range []bool{false, true} {
			if _, err := f.txs.Begin(ctx, f.query, "", sameDevice); err == nil {
				t.Errorf("a request (same-device %v) began without a browser binding", sameDevice)
			}
			// A guessable binding — a user ID, a short session number —
			// would give away the result to anyone who saw the request ID.
			if _, err := f.txs.Begin(ctx, f.query, "user-42", sameDevice); err == nil {
				t.Errorf("a request (same-device %v) began with a short browser binding", sameDevice)
			}
			if _, err := f.txs.BeginWith(ctx, verifier.BeginOptions{Query: f.query, BrowserBinding: "user-42", SameDevice: sameDevice}); err == nil {
				t.Errorf("BeginWith: a request (same-device %v) began with a short browser binding", sameDevice)
			}
		}
		g := newTxFixture(t, func(c *verifier.TransactionsConfig) { c.RedirectURI = "" })
		if _, err := g.txs.Begin(ctx, g.query, "browser-binding-B", true); err == nil || !strings.Contains(err.Error(), "RedirectURI") {
			t.Errorf("a same-device request without a RedirectURI: %v, want refused for it", err)
		}
		if _, err := g.txs.BeginWith(ctx, verifier.BeginOptions{Query: g.query, BrowserBinding: "browser-binding-B", SameDevice: true}); err == nil || !strings.Contains(err.Error(), "RedirectURI") {
			t.Errorf("BeginWith: a same-device request without a RedirectURI: %v, want refused for it", err)
		}
	})
}

// TestTransactions_RefusedAnswersLeaveItOpen: a wrong nonce, a wrong
// state, the Wallet's error response and an Accept refusal are all
// recorded, and the request can still be answered.
func TestTransactions_RefusedAnswersLeaveItOpen(t *testing.T) {
	ctx := context.Background()
	var refuse bool
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
		c.Accept = func(context.Context, string, verifier.VerifyResponseResult) error {
			if refuse {
				return errors.New("revoked")
			}
			return nil
		}
	})
	begun := f.begin("browser-binding-A", false)

	refusals := map[string]string{
		"wrong nonce": f.answer(begun, func(r *wallet.AuthorizationRequest) { r.Nonce = "not-the-nonce" }),
		"wrong state": f.answer(begun, func(r *wallet.AuthorizationRequest) { r.State = "not-the-state" }),
	}
	for name, jwe := range refusals {
		if _, err := f.txs.HandleResponse(ctx, jwe); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	refuse = true
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("Accept refusal: %v", err)
	}
	view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
	if err != nil || view.Status != verifier.TransactionPending || !strings.Contains(view.LastError, "revoked") {
		t.Fatalf("after refusals: %+v, %v; want still pending, with the last reason", view, err)
	}
	refuse = false
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err != nil {
		t.Fatalf("a valid answer after refusals: %v", err)
	}
}

func TestTransactions_ExpiryAndClose(t *testing.T) {
	ctx := context.Background()
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) { c.Lifetime = time.Minute })
	expired := f.begin("browser-binding-A", false)
	jwe := f.answer(expired, nil)
	f.now = f.now.Add(2 * time.Minute)
	if _, err := f.txs.HandleResponse(ctx, jwe); !errors.Is(err, verifier.ErrTransactionExpired) {
		t.Errorf("answer after expiry: %v, want ErrTransactionExpired", err)
	}
	if view, _ := f.txs.Lookup(ctx, expired.ID, "browser-binding-A"); view.Status != verifier.TransactionExpired {
		t.Errorf("Lookup after expiry: %v, want expired", view.Status)
	}

	f.now = time.Now()
	closed := f.begin("browser-binding-A", false)
	jwe = f.answer(closed, nil)
	if err := f.txs.Close(ctx, closed.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.txs.HandleResponse(ctx, jwe); !errors.Is(err, verifier.ErrTransactionClosed) {
		t.Errorf("answer after Close: %v, want ErrTransactionClosed", err)
	}
}

// A transaction tells its store to keep it as long as Lookup may still
// report its result: a Lifetime past its expiry.
func TestTransactions_RetainUntil(t *testing.T) {
	const lifetime = 30 * time.Minute
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) { c.Lifetime = lifetime })
	begun := f.begin("browser-binding-A", false)
	tx, err := f.store.Get(context.Background(), begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !tx.ExpiresAt.Equal(f.now.Add(lifetime)) || !tx.RetainUntil.Equal(tx.ExpiresAt.Add(lifetime)) {
		t.Errorf("ExpiresAt %v, RetainUntil %v; want now+%v and ExpiresAt+%v", tx.ExpiresAt, tx.RetainUntil, lifetime, lifetime)
	}
}

// TestTransactions_CompletesOnce: of concurrent valid answers to one
// request, exactly one completes it.
func TestTransactions_CompletesOnce(t *testing.T) {
	f := newTxFixture(t, nil)
	begun := f.begin("browser-binding-A", false)
	answers := make([]string, 8)
	for i := range answers {
		answers[i] = f.answer(begun, nil)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	completed := 0
	for _, jwe := range answers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.txs.HandleResponse(context.Background(), jwe); err == nil {
				mu.Lock()
				completed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if completed != 1 {
		t.Errorf("%d concurrent answers completed the request, want exactly 1", completed)
	}
}

func TestTransactions_Handlers(t *testing.T) {
	f := newTxFixture(t, nil)
	mux := http.NewServeMux()
	mux.Handle("GET /request-objects/{id}", f.txs.RequestObjectHandler())
	mux.Handle("POST /response", f.txs.ResponseHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	begun := f.begin("browser-binding-A", true)
	resp, err := http.Get(srv.URL + "/request-objects/" + begun.ID)
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/oauth-authz-req+jwt" {
		t.Fatalf("GET request object: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	if resp, _ := http.Get(srv.URL + "/request-objects/unknown"); resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown request object: %v, want 404", resp)
	}

	post := func(jwe string) (int, map[string]string) {
		resp, err := http.PostForm(srv.URL+"/response", url.Values{"response": {jwe}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var body map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}
	status, body := post(f.answer(begun, func(r *wallet.AuthorizationRequest) { r.Nonce = "wrong" }))
	if status != http.StatusBadRequest || body["error"] != "invalid_request" || strings.Contains(body["error_description"], "nonce") {
		t.Errorf("refused answer: %d %v; want 400 with a generic description", status, body)
	}
	status, body = post(f.answer(begun, nil))
	if status != http.StatusOK || !strings.Contains(body["redirect_uri"], "response_code=") {
		t.Errorf("valid answer: %d %v; want a redirect_uri with a response_code", status, body)
	}
}

func TestNewTransactions_Validates(t *testing.T) {
	v := newTestVerifier(t)
	store := storage.NewVerifierTransactionStore()
	for name, cfg := range map[string]verifier.TransactionsConfig{
		"relative request_uri base": {RequestURIBase: "/request-objects"},
		"http request_uri base":     {RequestURIBase: "http://verifier.example.com/r"},
		"http redirect_uri":         {RequestURIBase: txBase, RedirectURI: "http://verifier.example.com/c"},
		"request_uri base query":    {RequestURIBase: txBase + "?tenant=a"},
		"request_uri base empty ?":  {RequestURIBase: txBase + "?"},
		"request_uri base fragment": {RequestURIBase: txBase + "#"},
		"redirect_uri fragment":     {RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/c#done"},
		"redirect_uri empty #":      {RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/c#"},
		"request_uri base userinfo": {RequestURIBase: "https://user:pw@verifier.example.com/r"},
		"request_uri base empty @":  {RequestURIBase: "https://@verifier.example.com/r"},
		"request_uri base IDN host": {RequestURIBase: "https://vérifier.example/r"},
		"redirect_uri userinfo":     {RequestURIBase: txBase, RedirectURI: "https://user@verifier.example.com/c"},
		"redirect_uri IDN host":     {RequestURIBase: txBase, RedirectURI: "https://vérifier.example/c"},
		"negative lifetime":         {RequestURIBase: txBase, Lifetime: -time.Second},
		"per-request fields set":    {RequestURIBase: txBase, Verify: verifier.VerifyResponseRequest{ExpectedNonce: "n"}},
	} {
		if _, err := verifier.NewTransactions(v, store, cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := verifier.NewTransactions(v, store, verifier.TransactionsConfig{RequestURIBase: "http://127.0.0.1:9443/r"}); err != nil {
		t.Errorf("loopback http under development: %v", err)
	}

	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	cfg.Assurance = verifier.AssuranceProduction
	prod, err := verifier.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.NewTransactions(prod, store, verifier.TransactionsConfig{RequestURIBase: txBase}); err == nil {
		t.Error("an in-memory store was accepted under AssuranceProduction")
	}

	// Under production, a status check (Status) or an explicit
	// NoStatusCheck: a Verifier that forgot Status would take revoked
	// credentials, and an Accept checking business rules doesn't count.
	assured := assuredTransactionStore{store}
	verify := verifier.VerifyResponseRequest{MaxKeyBindingAge: time.Minute, IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: x509.NewCertPool(), Revocation: certrevocation.NoCheck{}}}
	if _, err := verifier.NewTransactions(prod, assured, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: verify}); err == nil || !strings.Contains(err.Error(), "NoStatusCheck") {
		t.Errorf("no Status and no NoStatusCheck under AssuranceProduction: %v", err)
	}
	businessOnly := func(context.Context, string, verifier.VerifyResponseResult) error { return nil }
	if _, err := verifier.NewTransactions(prod, assured, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: verify, Accept: businessOnly}); err == nil || !strings.Contains(err.Error(), "NoStatusCheck") {
		t.Errorf("an Accept alone under AssuranceProduction: %v", err)
	}
	// And which issuers may issue which types (IssuerAuthorized), or an
	// explicit AnyIssuerForAnyType: otherwise any trusted issuer would be
	// accepted for any type.
	if _, err := verifier.NewTransactions(prod, assured, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: verify, NoStatusCheck: true}); err == nil || !strings.Contains(err.Error(), "any_issuer_for_any_type") {
		t.Errorf("no IssuerAuthorized and no AnyIssuerForAnyType under AssuranceProduction: %v", err)
	}
	scoped := verify
	scoped.IssuerKeys = sdJWTVCWrapper{inner: verifier.X5CIssuerKeyResolver{RootsByVCT: map[string]*x509.CertPool{"identity": x509.NewCertPool()}, Revocation: certrevocation.NoCheck{}}}
	if _, err := verifier.NewTransactions(prod, assured, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: scoped, NoStatusCheck: true, Audit: discardAudit}); err != nil {
		t.Fatalf("per-type issuer roots: %v", err)
	}
	verify.AnyIssuerForAnyType = true
	for name, cfg := range map[string]verifier.TransactionsConfig{
		"status":          {RequestURIBase: txBase, Verify: verify, Status: productionStatus(), Accept: businessOnly, Audit: discardAudit},
		"no_status_check": {RequestURIBase: txBase, Verify: verify, NoStatusCheck: true, Audit: discardAudit},
	} {
		if _, err := verifier.NewTransactions(prod, assured, cfg); err != nil {
			t.Errorf("%s under AssuranceProduction: %v", name, err)
		}
	}
	// The store seals what it keeps, or the config says it needn't; and
	// a request isn't answerable, nor its claims kept, for long.
	sound := verifier.TransactionsConfig{RequestURIBase: txBase, Verify: verify, NoStatusCheck: true, Audit: discardAudit}
	offset := sound
	offset.Verify.Clock = oid4vci.ClockFunc(func() time.Time { return time.Now().Add(2 * time.Minute) })
	if _, err := verifier.NewTransactions(prod, assured, offset); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("offset verification clock at startup: %v", err)
	}
	for name, s := range map[string]verifier.TransactionStore{"unsealed": unsealedTransactionStore{store}, "not saying": struct {
		verifier.TransactionStore
		verifier.StoreAssurance
	}{store, assured}} {
		if _, err := verifier.NewTransactions(prod, s, sound); err == nil || !strings.Contains(err.Error(), "unsealed_store") {
			t.Errorf("%s store under AssuranceProduction: %v", name, err)
		}
		allowed := sound
		allowed.UnsealedStore = true
		if _, err := verifier.NewTransactions(prod, s, allowed); err != nil {
			t.Errorf("%s store with UnsealedStore: %v", name, err)
		}
	}
	// A store may say it seals as a sealing.Store does, too.
	if _, err := verifier.NewTransactions(prod, recordSealingTransactionStore{store, assured, true}, sound); err != nil {
		t.Errorf("a store declaring sealing.Store: %v", err)
	}
	if _, err := verifier.NewTransactions(prod, recordSealingTransactionStore{store, assured, false}, sound); err == nil {
		t.Error("a store declaring sealing.Store's SealsRecords false: accepted")
	}
	long := sound
	long.Lifetime = verifier.MaxProductionTransactionLifetime + time.Second
	if _, err := verifier.NewTransactions(prod, assured, long); err == nil || !strings.Contains(err.Error(), "lifetime") {
		t.Errorf("lifetime past the production cap: %v", err)
	}
	// Status is decided on the transactions config, not per request.
	withVerifyStatus := verify
	withVerifyStatus.NoStatusCheck = true
	if _, err := verifier.NewTransactions(prod, assured, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: withVerifyStatus, NoStatusCheck: true}); err == nil {
		t.Error("verify.no_status_check accepted on a transactions config")
	}
}

// assuredTransactionStore declares the capabilities a production
// Transactions needs.
type assuredTransactionStore struct{ verifier.TransactionStore }

func (assuredTransactionStore) Capabilities() verifier.StoreCapabilities {
	return verifier.StoreCapabilities{Durable: true, AtomicUpdate: true}
}

func (assuredTransactionStore) SealsTransactions() bool { return true }

// unsealedTransactionStore is durable and atomic, but keeps its
// transactions unsealed.
type unsealedTransactionStore struct{ verifier.TransactionStore }

func (unsealedTransactionStore) Capabilities() verifier.StoreCapabilities {
	return verifier.StoreCapabilities{Durable: true, AtomicUpdate: true}
}

func (unsealedTransactionStore) SealsTransactions() bool { return false }

// recordSealingTransactionStore declares whether it seals as a
// sealing.Store, not a verifier.SealingStore.
type recordSealingTransactionStore struct {
	verifier.TransactionStore
	verifier.StoreAssurance
	seals bool
}

func (s recordSealingTransactionStore) SealsRecords() bool { return s.seals }

// declaredCodecStore is durable and atomic, declares it seals
// transactions (SealingStore), and reports the TransactionCodec it
// would keep them with (CodecStore), whether or not that has a Sealer.
type declaredCodecStore struct {
	verifier.TransactionStore
	codec verifier.TransactionCodec
}

func (declaredCodecStore) Capabilities() verifier.StoreCapabilities {
	return verifier.StoreCapabilities{Durable: true, AtomicUpdate: true}
}

func (declaredCodecStore) SealsTransactions() bool { return true }

func (s declaredCodecStore) TransactionCodec() verifier.TransactionCodec { return s.codec }

// recordSealingCodecStore is a declaredCodecStore that seals its records
// whole, as a sealing.Store, whatever its codec does.
type recordSealingCodecStore struct{ declaredCodecStore }

func (recordSealingCodecStore) SealsRecords() bool { return true }

// A store that reports the TransactionCodec it keeps transactions with
// is checked by that codec under AssuranceProduction, not by its word
// alone: one declaring it seals around a codec without a Sealer is
// refused, unless UnsealedStore says the store is as protected as the
// Verifier's keys, or the store seals its records itself. Development
// accepts them all.
func TestNewTransactions_CodecStoreSealer(t *testing.T) {
	store := storage.NewVerifierTransactionStore()
	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	cfg.Assurance = verifier.AssuranceProduction
	prod, err := verifier.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	dev := newTestVerifier(t)
	verify := verifier.VerifyResponseRequest{MaxKeyBindingAge: time.Minute, IssuerKeys: verifier.X5CIssuerKeyResolver{Roots: x509.NewCertPool(), Revocation: certrevocation.NoCheck{}}, AnyIssuerForAnyType: true}
	sound := verifier.TransactionsConfig{RequestURIBase: txBase, Verify: verify, NoStatusCheck: true, Audit: discardAudit}
	unsealed := sound
	unsealed.UnsealedStore = true
	plain, sealed := verifier.TransactionCodec{}, verifier.TransactionCodec{Sealer: testSealer(t)}
	for name, tc := range map[string]struct {
		v      *verifier.Verifier
		store  verifier.TransactionStore
		cfg    verifier.TransactionsConfig
		refuse string
	}{
		"production, declares sealing, no Sealer":     {prod, declaredCodecStore{store, plain}, sound, "Sealer"},
		"production, declares sealing, a Sealer":      {prod, declaredCodecStore{store, sealed}, sound, ""},
		"production, no Sealer, unsealed_store":       {prod, declaredCodecStore{store, plain}, unsealed, ""},
		"production, no Sealer, seals records itself": {prod, recordSealingCodecStore{declaredCodecStore{store, plain}}, sound, ""},
		"development, declares sealing, no Sealer":    {dev, declaredCodecStore{store, plain}, sound, ""},
	} {
		_, err := verifier.NewTransactions(tc.v, tc.store, tc.cfg)
		switch {
		case tc.refuse == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.refuse != "" && (err == nil || !strings.Contains(err.Error(), tc.refuse)):
			t.Errorf("%s: %v, want refused naming %s", name, err, tc.refuse)
		}
	}
}

func TestTransactions_HandlerEdges(t *testing.T) {
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) { c.Verify.Clock = nil }) // the real clock
	reqObj := httptest.NewServer(f.txs.RequestObjectHandler())                          // no {id} pattern: last path segment
	defer reqObj.Close()
	resp := httptest.NewServer(f.txs.ResponseHandler())
	defer resp.Close()

	begun := f.begin("browser-binding-A", false)
	if r, err := http.Get(reqObj.URL + "/any/prefix/" + begun.ID); err != nil || r.StatusCode != http.StatusOK {
		t.Errorf("request object by last path segment: %v %v", r, err)
	}
	if r, err := http.Post(reqObj.URL+"/"+begun.ID, "text/plain", nil); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST to the request object handler: %v %v", r, err)
	}
	if r, err := http.Get(resp.URL); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET to the response handler: %v %v", r, err)
	}
	if r, err := http.Post(resp.URL, "application/x-www-form-urlencoded", strings.NewReader("%zz")); err != nil || r.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed form: %v %v", r, err)
	}

	jwe := f.answer(begun, nil)
	for i, want := range []int{http.StatusOK, http.StatusBadRequest} {
		r, err := http.PostForm(resp.URL, url.Values{"response": {jwe}})
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = r.Body.Close()
		if r.StatusCode != want {
			t.Errorf("answer %d: status %d, want %d", i+1, r.StatusCode, want)
		}
		if i == 1 && body["error_description"] != "the response was not accepted" {
			t.Errorf("replayed answer: %v", body)
		}
	}
	if _, err := f.txs.Lookup(context.Background(), "unknown", ""); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Errorf("Lookup of an unknown request: %v", err)
	}
	if _, err := f.txs.Redeem(context.Background(), "", ""); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Errorf("Redeem with no code: %v", err)
	}
	if _, err := f.txs.HandleResponse(context.Background(), "not-a-jwe"); err == nil {
		t.Error("a non-JWE answer was accepted")
	}
}

// TestTransactions_LookupNeedsTheBinding: the request's ID is public —
// it's in the request_uri — so a result is released only with the
// binding the request began with.
func TestTransactions_LookupNeedsTheBinding(t *testing.T) {
	ctx := context.Background()
	f := newTxFixture(t, nil)
	begun := f.begin("browser-binding-A", false)
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err != nil {
		t.Fatalf("HandleResponse: %v", err)
	}
	for _, binding := range []string{"", "browser-binding-B"} {
		if view, err := f.txs.Lookup(ctx, begun.ID, binding); !errors.Is(err, verifier.ErrWrongBrowser) || view.Result != nil {
			t.Errorf("Lookup(binding %q) = %+v, %v; want ErrWrongBrowser and no result", binding, view, err)
		}
	}
	if view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A"); err != nil || view.Result == nil {
		t.Errorf("Lookup with the binding = %+v, %v; want the result", view, err)
	}
}

// TestTransactions_LastErrorFromAWalletErrorIsItsCodeOnly: an error
// response's description is the sender's text, so LastError keeps only
// its error code, and only one a specification defines.
func TestTransactions_LastErrorFromAWalletErrorIsItsCodeOnly(t *testing.T) {
	ctx := context.Background()
	f := newTxFixture(t, nil)
	begun := f.begin("browser-binding-A", false)
	for _, c := range []struct{ code, want string }{
		{"access_denied", "an error response arrived: access_denied"},
		{"Call +1 555 0100 <b>now</b>", "an error response arrived: unrecognized_error"},
	} {
		if _, err := f.txs.HandleResponse(ctx, f.errorAnswer(begun, c.code, "Your account is locked, call +1 555 0100")); err == nil {
			t.Fatal("an error response was accepted")
		}
		view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
		if err != nil || view.Status != verifier.TransactionPending || view.LastError != c.want {
			t.Errorf("code %q: LastError = %q (%+v, %v); want %q and still pending", c.code, view.LastError, view, err, c.want)
		}
	}
}

// TestTransactions_LastErrorIsShortAndPrintable: a refusal's text is
// cut to a bounded length and unprintable characters are replaced.
func TestTransactions_LastErrorIsShortAndPrintable(t *testing.T) {
	ctx := context.Background()
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
		c.Accept = func(context.Context, string, verifier.VerifyResponseResult) error {
			return errors.New("line one\nline two\x00" + strings.Repeat("x", 1000))
		}
	})
	begun := f.begin("browser-binding-A", false)
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err == nil {
		t.Fatal("refused answer was accepted")
	}
	view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
	if err != nil {
		t.Fatal(err)
	}
	if len(view.LastError) > 300 || strings.ContainsAny(view.LastError, "\n\x00") || !strings.HasPrefix(view.LastError, "line one?line two?") {
		t.Errorf("LastError = %q (%d bytes), want at most ~256 printable bytes", view.LastError, len(view.LastError))
	}
}

// TestTransactions_ResponseHandlerAcceptsAWalletErrorResponse: a
// Wallet's error response for a pending request is processed and
// answered with 200 and a JSON object (OpenID4VP §8.2), recorded as
// LastError with the request left open; one whose state isn't the
// request's is refused with 400.
func TestTransactions_ResponseHandlerAcceptsAWalletErrorResponse(t *testing.T) {
	f := newTxFixture(t, nil)
	resp := httptest.NewServer(f.txs.ResponseHandler())
	defer resp.Close()
	post := func(jwe string) (int, map[string]string) {
		t.Helper()
		r, err := http.PostForm(resp.URL, url.Values{"response": {jwe}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("body: %v", err)
		}
		return r.StatusCode, body
	}

	begun := f.begin("browser-binding-A", false)
	if status, body := post(f.errorAnswer(begun, "access_denied", "")); status != http.StatusOK || len(body) != 0 {
		t.Errorf("error response: status %d, body %v; want 200 and {}", status, body)
	}
	view, err := f.txs.Lookup(context.Background(), begun.ID, "browser-binding-A")
	if err != nil || view.Status != verifier.TransactionPending || view.LastError != "an error response arrived: access_denied" {
		t.Errorf("after the error response: %+v, %v; want it recorded and still pending", view, err)
	}

	other := f.begin("browser-binding-A", false)
	wrongState := f.errorAnswerWithState(other, "access_denied", "", func(s string) string { return s + "x" })
	if status, _ := post(wrongState); status != http.StatusBadRequest {
		t.Errorf("error response with another state: status %d, want 400", status)
	}
	view, err = f.txs.Lookup(context.Background(), other.ID, "browser-binding-A")
	if err != nil || !strings.Contains(view.LastError, "state") {
		t.Errorf("after the mismatched error response: %+v, %v", view, err)
	}
}

// A Wallet's error response to a same-device request is answered with
// the Verifier's redirect_uri, carrying the error code, so the holder's
// browser returns to the Verifier (HAIP 1.0 §5.1); a cross-device one
// with {}. An unencrypted error response, which a Wallet that can't
// encrypt may send (OpenID4VP §8.3.1), is answered 200 (§8.2).
func TestTransactions_ErrorResponses(t *testing.T) {
	f := newTxFixture(t, nil)
	resp := httptest.NewServer(f.txs.ResponseHandler())
	defer resp.Close()
	post := func(form url.Values) (int, map[string]string) {
		t.Helper()
		r, err := http.PostForm(resp.URL, form)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		return r.StatusCode, body
	}

	same := f.begin("browser-binding-A", true)
	status, body := post(url.Values{"response": {f.errorAnswer(same, "access_denied", "the holder declined")}})
	u, err := url.Parse(body["redirect_uri"])
	if status != http.StatusOK || err != nil || !strings.HasPrefix(body["redirect_uri"], "https://verifier.example.com/continue?") || u.Query().Get("error") != "access_denied" {
		t.Errorf("same-device decline: %d %v, want 200 with a redirect_uri carrying error=access_denied", status, body)
	}
	odd := f.begin("browser-binding-A", true)
	if _, body := post(url.Values{"response": {f.errorAnswer(odd, "Not-A-Code", "")}}); !strings.Contains(body["redirect_uri"], "error=unrecognized_error") {
		t.Errorf("an error code no specification defines: %v, want error=unrecognized_error", body)
	}

	cross := f.begin("browser-binding-A", false)
	if status, body := post(url.Values{"response": {f.errorAnswer(cross, "access_denied", "")}}); status != http.StatusOK || len(body) != 0 {
		t.Errorf("cross-device decline: %d %v, want 200 {}", status, body)
	}

	if status, body := post(url.Values{"error": {"access_denied"}, "state": {"any"}}); status != http.StatusOK || len(body) != 0 {
		t.Errorf("unencrypted error response naming no request: %d %v, want 200 {}", status, body)
	}

	// An unencrypted error response is tied to its request by state: a
	// same-device one gets its redirect_uri (HAIP 1.0 §5.1), and the
	// request records the error but stays pending, since anyone who saw
	// the Request Object could send one.
	plain := f.begin("browser-binding-A", true)
	state := f.stateOf(plain)
	if _, body := post(url.Values{"error": {"access_denied"}, "state": {state + "x"}}); len(body) != 0 {
		t.Errorf("unencrypted error with a wrong state: %v, want {}", body)
	}
	status, body = post(url.Values{"error": {"access_denied"}, "state": {state}})
	if u, err := url.Parse(body["redirect_uri"]); status != http.StatusOK || err != nil || u.Query().Get("error") != "access_denied" {
		t.Errorf("unencrypted same-device error: %d %v, want a redirect_uri carrying error=access_denied", status, body)
	}
	if view, err := f.txs.Lookup(context.Background(), plain.ID, "browser-binding-A"); err != nil || view.Status != verifier.TransactionPending || !strings.Contains(view.LastError, "access_denied") {
		t.Errorf("after the unencrypted error: %+v, %v; want still pending, with the error recorded", view, err)
	}
}

func TestWalletErrorCodeRedemption(t *testing.T) {
	f := newTxFixture(t, nil)
	ctx := context.Background()
	const browser = "browser-binding-A"
	tx := f.begin(browser, true)
	state := f.stateOf(tx)
	codeOf := func(answer verifier.Answered) string {
		t.Helper()
		u, err := url.Parse(answer.RedirectURI)
		if err != nil || len(u.Query().Get("response_code")) != 32 {
			t.Fatalf("expected a fresh response code in %q", answer.RedirectURI)
		}
		return u.Query().Get("response_code")
	}
	first := codeOf(f.txs.HandleUnencryptedError(ctx, "access_denied", state))
	repeated, err := f.txs.HandleResponse(ctx, f.errorAnswer(tx, "access_denied", ""))
	if !errors.As(err, new(*verifier.ResponseError)) {
		t.Fatal(err)
	}
	if codeOf(repeated) != first {
		t.Fatalf("the same error repeated: code %q, want %q again", codeOf(repeated), first)
	}
	current := codeOf(f.txs.HandleUnencryptedError(ctx, "invalid_request", state))
	if _, err := f.txs.Redeem(ctx, first, browser); first == current || !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Fatalf("superseded error code: %v", err)
	}
	if _, err := f.txs.Redeem(ctx, current, "another browser"); !errors.Is(err, verifier.ErrWrongBrowser) {
		t.Fatalf("wrong browser: %v", err)
	}
	view, err := f.txs.Redeem(ctx, current, browser)
	if err != nil || view.Status != verifier.TransactionPending || view.Result != nil || !strings.Contains(view.LastError, "invalid_request") {
		t.Fatalf("redeemed error: %+v %v", view, err)
	}
	if _, err := f.txs.Redeem(ctx, current, browser); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Fatalf("redeemed error twice: %v", err)
	}
	success, err := f.txs.HandleResponse(ctx, f.answer(tx, nil))
	if err != nil {
		t.Fatal(err)
	}
	late := codeOf(f.txs.HandleUnencryptedError(ctx, "access_denied", state))
	if _, err := f.txs.Redeem(ctx, late, browser); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Fatalf("late error gained access to a result: %v", err)
	}
	view, err = f.txs.Redeem(ctx, codeOf(success), browser)
	if err != nil || view.Result == nil {
		t.Fatalf("successful result: %+v %v", view, err)
	}
}

// TestTransactions_RepeatedWalletErrorCostsOneWrite: a same-device
// request's error redirect carries one response_code per error, so
// the same error repeated — as an unauthenticated flood repeats it,
// anyone holding the Request Object able to send one — returns the
// same redirect and costs no store write, as a repeated refusal
// does, and the code the holder's browser is following isn't
// superseded by a repeat of it. A different error supersedes it, as
// LastError records the latest; once redeemed, an identical error
// arms the same code again.
func TestTransactions_RepeatedWalletErrorCostsOneWrite(t *testing.T) {
	ctx := context.Background()
	f := newTxFixture(t, nil)
	store := &countingStore{TransactionStore: f.store}
	txs, err := verifier.NewTransactions(f.v, store, verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: f.verify,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.txs = txs
	codeOf := func(redirectURI string) string {
		t.Helper()
		u, err := url.Parse(redirectURI)
		if err != nil || len(u.Query().Get("response_code")) != 32 {
			t.Fatalf("expected a response code in %q", redirectURI)
		}
		return u.Query().Get("response_code")
	}

	same := f.begin(testBinding, true)
	state := f.stateOf(same)
	before := store.saved
	var redirects []string
	for range 3 {
		redirects = append(redirects, f.txs.HandleUnencryptedError(ctx, "access_denied", state).RedirectURI)
	}
	for range 3 {
		answered, err := f.txs.HandleResponse(ctx, f.errorAnswer(same, "access_denied", ""))
		if !errors.As(err, new(*verifier.ResponseError)) {
			t.Fatalf("encrypted error response: %v", err)
		}
		redirects = append(redirects, answered.RedirectURI)
	}
	if store.saved-before != 1 {
		t.Errorf("six identical wallet errors: %d store writes, want 1", store.saved-before)
	}
	for _, redirect := range redirects[1:] {
		if redirect != redirects[0] {
			t.Errorf("identical wallet errors: redirects %q and %q, want the same", redirects[0], redirect)
		}
	}
	first := codeOf(redirects[0])

	// A different error supersedes the recorded one.
	before = store.saved
	other := codeOf(f.txs.HandleUnencryptedError(ctx, "invalid_request", state).RedirectURI)
	if store.saved-before != 1 || other == first {
		t.Errorf("a different wallet error: %d store writes and code %q after %q, want 1 and another code", store.saved-before, other, first)
	}
	if _, err := f.txs.Redeem(ctx, first, testBinding); !errors.Is(err, verifier.ErrTransactionUnknown) {
		t.Errorf("the superseded code: %v, want ErrTransactionUnknown", err)
	}
	if view, err := f.txs.Redeem(ctx, other, testBinding); err != nil || view.Status != verifier.TransactionPending || !strings.Contains(view.LastError, "invalid_request") {
		t.Fatalf("the latest error's code: %+v, %v", view, err)
	}

	// Once redeemed, the same error arms the same code again, once.
	before = store.saved
	again := codeOf(f.txs.HandleUnencryptedError(ctx, "invalid_request", state).RedirectURI)
	f.txs.HandleUnencryptedError(ctx, "invalid_request", state)
	if store.saved-before != 1 || again != other {
		t.Errorf("the same error after its code was redeemed: %d store writes and code %q after %q, want 1 and the same code", store.saved-before, again, other)
	}
	if _, err := f.txs.Redeem(ctx, again, testBinding); err != nil {
		t.Errorf("the re-armed code: %v", err)
	}

	// A cross-device request records a repeated error once, as before.
	cross := f.begin(testBinding, false)
	crossState := f.stateOf(cross)
	before = store.saved
	for range 3 {
		f.txs.HandleUnencryptedError(ctx, "access_denied", crossState)
	}
	if store.saved-before != 1 {
		t.Errorf("cross-device, three identical wallet errors: %d store writes, want 1", store.saved-before)
	}
}

// stateOf is begun's state, as its Request Object carries it.
func (f *txFixture) stateOf(begun verifier.Begun) string {
	f.t.Helper()
	object, err := f.txs.RequestObject(context.Background(), begun.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	link, _ := url.Parse(begun.Link)
	req, err := wallet.ParseAuthorizationRequestContext(f.t.Context(), wallet.ParseAuthorizationRequestParams{
		RequestObject: object, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.NoVerifierTrust{},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return req.State
}

func TestTransactionStatus_String(t *testing.T) {
	for status, want := range map[verifier.TransactionStatus]string{
		verifier.TransactionPending:          "pending",
		verifier.TransactionAwaitingRedirect: "awaiting_redirect",
		verifier.TransactionDone:             "done",
		verifier.TransactionClosed:           "closed",
		verifier.TransactionExpired:          "expired",
		verifier.TransactionStatus(0):        "TransactionStatus(0)",
		verifier.TransactionStatus(6):        "TransactionStatus(6)",
	} {
		if got := status.String(); got != want {
			t.Errorf("TransactionStatus(%d).String() = %q, want %q", uint8(status), got, want)
		}
	}
}
