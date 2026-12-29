package verifier_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/keys"

	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/verifier/verifiertest"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// heldKeys is a ResponseKeys that records what it's asked, and can be
// made to fail or to misbehave.
type heldKeys struct {
	*verifiertest.MemoryResponseKeys

	mu        sync.Mutex
	notAfter  []time.Time
	agreed    int
	failAgree error
	// give, if set, is what NewResponseKey returns instead of a new key.
	give *keys.PublicKeyInfo
}

func newHeldKeys() *heldKeys {
	return &heldKeys{MemoryResponseKeys: verifiertest.NewMemoryResponseKeys()}
}

func (h *heldKeys) NewResponseKey(ctx context.Context, notAfter time.Time) (keys.PublicKeyInfo, error) {
	h.mu.Lock()
	h.notAfter = append(h.notAfter, notAfter)
	give := h.give
	h.mu.Unlock()
	if give != nil {
		return *give, nil
	}
	return h.MemoryResponseKeys.NewResponseKey(ctx, notAfter)
}

func (h *heldKeys) AgreeSharedSecret(ctx context.Context, keyID string, epk *ecdh.PublicKey) ([]byte, error) {
	h.mu.Lock()
	h.agreed++
	fail := h.failAgree
	h.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	return h.MemoryResponseKeys.AgreeSharedSecret(ctx, keyID, epk)
}

func (h *heldKeys) agreements() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.agreed
}

func (h *heldKeys) fail(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failAgree = err
}

// newHeldTxFixture is a txFixture whose requests' response decryption
// keys are held by the returned provider.
func newHeldTxFixture(t *testing.T, tweak func(*verifier.TransactionsConfig)) (*txFixture, *heldKeys) {
	t.Helper()
	held := newHeldKeys()
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) {
		c.ResponseKeys = held
		if tweak != nil {
			tweak(c)
		}
	})
	return f, held
}

// heldTransaction is the stored transaction id, checked to be one whose
// key the provider holds.
func heldTransaction(t *testing.T, store verifier.TransactionStore, id string) verifier.Transaction {
	t.Helper()
	tx, err := store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if tx.ResponseDecryptionKey != nil {
		t.Fatalf("the transaction holds its response decryption key: it is the provider's to hold")
	}
	if tx.ResponseKeyRef == "" || tx.ResponseEncryptionKey == nil || len(tx.Secret) != 32 {
		t.Fatalf("transaction = ref %q, public key set: %t, secret of %d bytes; want the held key's ID, its public half and a 32-byte secret", tx.ResponseKeyRef, tx.ResponseEncryptionKey != nil, len(tx.Secret))
	}
	if tx.ResponseKeyCallsLeft < 0 {
		t.Fatalf("transaction has %d calls left", tx.ResponseKeyCallsLeft)
	}
	return tx
}

func TestResponseKeys_MemoryContract(t *testing.T) {
	verifiertest.TestResponseKeysContract(t, func() verifier.ResponseKeys { return verifiertest.NewMemoryResponseKeys() })
}

// TestTransactions_ResponseKeys_CrossDevice: with ResponseKeys, a
// request's key is created by the provider for the request's lifetime,
// the transaction records what names it, never the key, and the answer
// is decrypted with one agreement.
func TestTransactions_ResponseKeys_CrossDevice(t *testing.T) {
	f, held := newHeldTxFixture(t, nil)
	ctx := context.Background()
	begun := f.begin("browser-binding-A", false)
	tx := heldTransaction(t, f.store, begun.ID)
	if len(held.notAfter) != 1 || !held.notAfter[0].Equal(tx.ExpiresAt) {
		t.Errorf("NewResponseKey was asked for keys until %v; want one, until the request's expiry %v", held.notAfter, tx.ExpiresAt)
	}
	// The request names its key by the public key's thumbprint, not by
	// the provider's ID.
	publicJWK, err := jwk.Marshal(tx.ResponseEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	if thumbprint, err := publicJWK.Thumbprint(); err != nil || tx.KeyID != thumbprint || tx.KeyID == tx.ResponseKeyRef {
		t.Errorf("KeyID = %q, ref = %q; want the thumbprint %q (%v)", tx.KeyID, tx.ResponseKeyRef, thumbprint, err)
	}
	object, err := f.txs.RequestObject(ctx, begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	if payload := decodeJWTPayload(t, object); strings.Contains(payload, tx.ResponseKeyRef) {
		t.Errorf("the Request Object carries the provider's key ID %q", tx.ResponseKeyRef)
	}

	answered, err := f.txs.HandleResponse(ctx, f.answer(begun, nil))
	if err != nil || answered.ID != begun.ID {
		t.Fatalf("HandleResponse = %+v, %v", answered, err)
	}
	if got := held.agreements(); got != 1 {
		t.Errorf("%d agreements for one answer, want 1", got)
	}
	view, err := f.txs.Lookup(ctx, begun.ID, "browser-binding-A")
	if err != nil || view.Status != verifier.TransactionDone || view.Result == nil || view.Result.Credentials[0].Claims["given_name"] != "Jean" {
		t.Fatalf("Lookup after the answer = %+v, %v", view, err)
	}
}

func decodeJWTPayload(t *testing.T, compact string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

// TestTransactions_ResponseKeys_SameDevice: the same-device flow's
// redirects work without a key in the transaction: an answer's
// response_code redeems, and an error response's code, derived from the
// request's Secret, is the same for the same error and another for
// another.
func TestTransactions_ResponseKeys_SameDevice(t *testing.T) {
	f, _ := newHeldTxFixture(t, nil)
	ctx := context.Background()

	refused := f.begin("browser-binding-A", true)
	first, err := f.txs.HandleResponse(ctx, f.errorAnswer(refused, "access_denied", ""))
	var walletErr *verifier.ResponseError
	if !errors.As(err, &walletErr) || first.RedirectURI == "" {
		t.Fatalf("error response = %+v, %v; want a ResponseError with a redirect_uri", first, err)
	}
	again, _ := f.txs.HandleResponse(ctx, f.errorAnswer(refused, "access_denied", ""))
	other, _ := f.txs.HandleResponse(ctx, f.errorAnswer(refused, "invalid_request", ""))
	code := func(redirect string) string {
		u, err := url.Parse(redirect)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("response_code")
	}
	if code(first.RedirectURI) == "" || code(again.RedirectURI) != code(first.RedirectURI) {
		t.Errorf("the same error's response_code changed: %q then %q", code(first.RedirectURI), code(again.RedirectURI))
	}
	if code(other.RedirectURI) == code(first.RedirectURI) {
		t.Error("another error got the same response_code")
	}
	elsewhere := f.begin("browser-binding-A", true)
	onOther, _ := f.txs.HandleResponse(ctx, f.errorAnswer(elsewhere, "access_denied", ""))
	if code(onOther.RedirectURI) == code(first.RedirectURI) {
		t.Error("another request's error got the same response_code")
	}

	begun := f.begin("browser-binding-A", true)
	answered, err := f.txs.HandleResponse(ctx, f.answer(begun, nil))
	if err != nil || answered.RedirectURI == "" {
		t.Fatalf("HandleResponse = %+v, %v; want a redirect_uri", answered, err)
	}
	view, err := f.txs.Redeem(ctx, code(answered.RedirectURI), "browser-binding-A")
	if err != nil || view.Result == nil || view.Result.Credentials[0].Claims["given_name"] != "Jean" {
		t.Fatalf("Redeem = %+v, %v", view, err)
	}
}

// TestTransactions_ResponseKeys_ProviderFailure: an agreement that
// fails is the Verifier's failure. The answer's sender gets a server
// error, nothing is recorded against the request, and the same answer
// completes it once the provider is back.
func TestTransactions_ResponseKeys_ProviderFailure(t *testing.T) {
	var reported []error
	f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) {
		c.OnError = func(_ context.Context, err error) { reported = append(reported, err) }
		c.OnRefused = func(context.Context, string, error) { t.Error("OnRefused was called for a provider failure") }
	})
	ctx := context.Background()
	srv := httptest.NewServer(f.txs.ResponseHandler())
	defer srv.Close()
	begun := f.begin("browser-binding-A", false)
	answer := f.answer(begun, nil)

	outage := errors.New("the key service is unreachable")
	held.fail(outage)
	var refusal *verifier.Error
	if _, err := f.txs.HandleResponse(ctx, answer); !errors.Is(err, outage) {
		t.Fatalf("HandleResponse during the outage: %v; want the provider's error", err)
	} else if errors.As(err, &refusal) {
		t.Errorf("the provider's failure was reported as the answer's refusal: %v", err)
	}
	if got := postResponse(t, srv.URL, url.Values{"response": {answer}}); got.status != http.StatusInternalServerError {
		t.Errorf("the response endpoint answered %d during the outage, want 500", got.status)
	}
	if len(reported) == 0 || !errors.Is(reported[len(reported)-1], outage) {
		t.Errorf("OnError got %v; want the provider's error", reported)
	}
	if tx, err := f.store.Get(ctx, begun.ID); err != nil || tx.Status != verifier.TransactionPending || tx.LastError != "" {
		t.Fatalf("after the outage the request is %v with LastError %q (%v); want pending and none", tx.Status, tx.LastError, err)
	}

	held.fail(nil)
	if _, err := f.txs.HandleResponse(ctx, answer); err != nil {
		t.Fatalf("the same answer once the provider is back: %v", err)
	}
}

// TestTransactions_ResponseKeys_AfterTheAnswer: what is sent to a
// completed request is still decrypted, as for a request whose key the
// transaction holds, so the endpoint's replies don't tell a completed
// request from a pending one; past its expiry, the provider, which may
// have deleted the key, isn't asked.
func TestTransactions_ResponseKeys_AfterTheAnswer(t *testing.T) {
	f, held := newHeldTxFixture(t, nil)
	ctx := context.Background()
	begun := f.begin("browser-binding-A", false)
	denied := f.errorAnswer(begun, "access_denied", "")
	if _, err := f.txs.HandleResponse(ctx, f.answer(begun, nil)); err != nil {
		t.Fatal(err)
	}
	before := held.agreements()
	var walletErr *verifier.ResponseError
	if _, err := f.txs.HandleResponse(ctx, denied); !errors.As(err, &walletErr) || !errors.Is(err, verifier.ErrTransactionAnswered) {
		t.Fatalf("an error response to the completed request: %v; want it acknowledged as the request's", err)
	}
	if got := held.agreements(); got != before+1 {
		t.Errorf("%d agreements for what was sent to the completed request, want 1", got-before)
	}

	f.now = f.now.Add(time.Hour)
	before = held.agreements()
	if _, err := f.txs.HandleResponse(ctx, denied); !errors.Is(err, verifier.ErrTransactionAnswered) && !errors.Is(err, verifier.ErrTransactionExpired) {
		t.Fatalf("an error response past the request's expiry: %v", err)
	}
	if got := held.agreements(); got != before {
		t.Errorf("the provider was asked %d times past the request's expiry, want 0", got-before)
	}
}

// TestTransactions_ResponseKeys_RefusesAProvidersBadKey: Begin checks
// what the provider returns, and refuses a key another waiting request
// uses, since an answer is routed to its request by its key.
func TestTransactions_ResponseKeys_RefusesAProvidersBadKey(t *testing.T) {
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, give := range map[string]keys.PublicKeyInfo{
		"no ID":            {PublicKey: p256.PublicKey()},
		"an ID too long":   {KeyID: strings.Repeat("k", verifier.MaxResponseKeyIDLength+1), PublicKey: p256.PublicKey()},
		"an ID not UTF-8":  {KeyID: "key-\xff", PublicKey: p256.PublicKey()},
		"no key":           {KeyID: "key-1"},
		"a P-384 key":      {KeyID: "key-1", PublicKey: p384.PublicKey()},
		"a private key":    {KeyID: "key-1", PublicKey: p256},
		"a nil ECDSA key":  {KeyID: "key-1", PublicKey: (*ecdsa.PublicKey)(nil)},
		"an RSA-style any": {KeyID: "key-1", PublicKey: "a key"},
	} {
		t.Run(name, func(t *testing.T) {
			f, held := newHeldTxFixture(t, nil)
			held.give = &give
			if _, err := f.txs.BeginWith(context.Background(), verifier.BeginOptions{Query: f.query, BrowserBinding: "browser-binding-A"}); err == nil || !strings.Contains(err.Error(), "response keys") {
				t.Errorf("BeginWith = %v; want the provider's key refused", err)
			}
		})
	}

	t.Run("an ECDSA public key is taken", func(t *testing.T) {
		f, held := newHeldTxFixture(t, nil)
		info, err := held.MemoryResponseKeys.NewResponseKey(context.Background(), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		signing, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), info.PublicKey.(*ecdh.PublicKey).Bytes())
		if err != nil {
			t.Fatal(err)
		}
		held.give = &keys.PublicKeyInfo{KeyID: info.KeyID, PublicKey: signing}
		begun := f.begin("browser-binding-A", false)
		if _, err := f.txs.HandleResponse(context.Background(), f.answer(begun, nil)); err != nil {
			t.Fatalf("HandleResponse: %v", err)
		}
	})

	t.Run("a key another request uses", func(t *testing.T) {
		f, held := newHeldTxFixture(t, nil)
		info, err := held.MemoryResponseKeys.NewResponseKey(context.Background(), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		held.give = &info
		f.begin("browser-binding-A", false)
		if _, err := f.txs.BeginWith(context.Background(), verifier.BeginOptions{Query: f.query, BrowserBinding: "browser-binding-B"}); err == nil || !strings.Contains(err.Error(), "another request") {
			t.Errorf("a second request with the first one's key: %v; want it refused", err)
		}
	})
}

// TestTransactions_ResponseKeys_MixedInstances: a Transactions with
// ResponseKeys still answers a request whose transaction holds its key,
// without asking the provider, and one without ResponseKeys can't
// answer a request whose key the provider holds: it fails as the
// Verifier's own fault, leaving the request open.
func TestTransactions_ResponseKeys_MixedInstances(t *testing.T) {
	ctx := context.Background()
	f, held := newHeldTxFixture(t, nil)
	without, err := verifier.NewTransactions(f.v, f.store, verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: f.verify,
	})
	if err != nil {
		t.Fatal(err)
	}
	with := f.txs

	f.txs = without
	own := f.begin("browser-binding-A", false)
	if tx, err := f.store.Get(ctx, own.ID); err != nil || tx.ResponseDecryptionKey == nil || tx.ResponseKeyRef != "" {
		t.Fatalf("a request begun without ResponseKeys doesn't hold its key (%v)", err)
	}
	ownAnswer := f.answer(own, nil)
	if _, err := with.HandleResponse(ctx, ownAnswer); err != nil {
		t.Fatalf("the instance with ResponseKeys, answering a request that holds its key: %v", err)
	}
	if got := held.agreements(); got != 0 {
		t.Errorf("the provider was asked %d times for a key it doesn't hold", got)
	}
	if tx, err := f.store.Get(ctx, own.ID); err != nil || tx.Status != verifier.TransactionDone || tx.ResponseKeyCallsLeft != 0 {
		t.Errorf("the completed request is %v with %d calls left (%v); want it done, and nothing counted for a key it holds", tx.Status, tx.ResponseKeyCallsLeft, err)
	}

	f.txs = with
	provided := f.begin("browser-binding-A", false)
	providedAnswer := f.answer(provided, nil)
	srv := httptest.NewServer(without.ResponseHandler())
	defer srv.Close()
	if got := postResponse(t, srv.URL, url.Values{"response": {providedAnswer}}); got.status != http.StatusInternalServerError {
		t.Errorf("the instance without ResponseKeys answered %d, want 500", got.status)
	}
	if tx, err := f.store.Get(ctx, provided.ID); err != nil || tx.Status != verifier.TransactionPending || tx.LastError != "" {
		t.Fatalf("the request is %v with LastError %q (%v); want pending and none", tx.Status, tx.LastError, err)
	}
	if _, err := with.HandleResponse(ctx, providedAnswer); err != nil {
		t.Fatalf("the instance with ResponseKeys: %v", err)
	}
}

// TestTransactions_ResponseKeys_RequestURIPost: a Request Object signed
// for a request_uri POST carries the held key, under the request's kid.
func TestTransactions_ResponseKeys_RequestURIPost(t *testing.T) {
	f, _ := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) { c.RequestURIMethodPost = true })
	ctx := context.Background()
	begun := f.begin("browser-binding-A", false)
	tx := heldTransaction(t, f.store, begun.ID)
	object, err := f.txs.RequestObjectPost(ctx, begun.ID, verifier.RequestURIPost{WalletNonce: "wallet-nonce-1"})
	if err != nil {
		t.Fatalf("RequestObjectPost: %v", err)
	}
	link, _ := url.Parse(begun.Link)
	req, err := wallet.ParseAuthorizationRequestContext(ctx, wallet.ParseAuthorizationRequestParams{
		RequestObject: object, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.NoVerifierTrust{}, WalletNonce: "wallet-nonce-1",
	})
	if err != nil {
		t.Fatalf("ParseAuthorizationRequestContext: %v", err)
	}
	if req.ResponseEncryptionKeyID != tx.KeyID || !req.ResponseEncryptionKey.Equal(tx.ResponseEncryptionKey) {
		t.Errorf("the posted Request Object's key is %q; want the held key %q", req.ResponseEncryptionKeyID, tx.KeyID)
	}
}

// TestTransactions_ResponseKeys_DCAPI: both Digital Credentials API
// requests work with a held key, and a provider failure leaves each
// open.
func TestTransactions_ResponseKeys_DCAPI(t *testing.T) {
	ctx := context.Background()
	outage := errors.New("the key service is unreachable")

	t.Run("openid4vp", func(t *testing.T) {
		f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) { c.Origins = []string{dcapiOrigin} })
		begun := f.beginDCAPI(testBinding)
		heldTransaction(t, f.store, begun.ID)
		answer := f.dcapiAnswer(begun, dcapiOrigin)

		held.fail(outage)
		if _, err := f.txs.HandleDCAPIResponse(ctx, begun.ID, testBinding, answer); !errors.Is(err, outage) {
			t.Fatalf("HandleDCAPIResponse during the outage: %v", err)
		}
		if tx, err := f.store.Get(ctx, begun.ID); err != nil || tx.Status != verifier.TransactionPending || tx.LastError != "" {
			t.Fatalf("after the outage the request is %v with LastError %q (%v)", tx.Status, tx.LastError, err)
		}
		held.fail(nil)
		view, err := f.txs.HandleDCAPIResponse(ctx, begun.ID, testBinding, answer)
		if err != nil || view.Status != verifier.TransactionDone || view.Result.Credentials[0].Claims["given_name"] != "Jean" {
			t.Fatalf("HandleDCAPIResponse = %+v, %v", view, err)
		}
	})

	t.Run("org-iso-mdoc", func(t *testing.T) {
		held := newHeldKeys()
		f := newMdocTxFixture(t, mdocTxOptions{tweak: func(c *verifier.TransactionsConfig) { c.ResponseKeys = held }})
		begun := f.begin(testBinding)
		tx := heldTransaction(t, f.store, begun.ID)
		if tx.MdocEncryptionInfo == "" {
			t.Fatal("the transaction has no EncryptionInfo")
		}
		answer := f.answer(begun, dcapiOrigin)

		held.fail(outage)
		if _, err := f.txs.HandleMdocDCAPIResponse(ctx, begun.ID, testBinding, answer); !errors.Is(err, outage) {
			t.Fatalf("HandleMdocDCAPIResponse during the outage: %v", err)
		}
		if tx, err := f.store.Get(ctx, begun.ID); err != nil || tx.Status != verifier.TransactionPending || tx.LastError != "" {
			t.Fatalf("after the outage the request is %v with LastError %q (%v)", tx.Status, tx.LastError, err)
		}
		held.fail(nil)
		view, err := f.txs.HandleMdocDCAPIResponse(ctx, begun.ID, testBinding, answer)
		if err != nil || view.Status != verifier.TransactionDone || len(view.Result.Credentials) != 1 {
			t.Fatalf("HandleMdocDCAPIResponse = %+v, %v", view, err)
		}
		if got := held.agreements(); got != 2 {
			t.Errorf("%d agreements, want one for each attempt", got)
		}
	})
}

// TestTransactions_ResponseKeys_StoreMustKeepTheHeldKey: a store that
// drops what names a held key is refused when the first such request
// begins, though it keeps a request that holds its own key.
func TestTransactions_ResponseKeys_StoreMustKeepTheHeldKey(t *testing.T) {
	for _, field := range []string{"ResponseKeyRef", "ResponseEncryptionKey", "Secret", "ResponseKeyCallsLeft"} {
		t.Run(field, func(t *testing.T) {
			f, _ := newHeldTxFixture(t, nil)
			lossy := &heldKeyDroppingStore{TransactionStore: f.store, drop: field}
			without, err := verifier.NewTransactions(f.v, lossy, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: f.verify})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := without.BeginWith(context.Background(), verifier.BeginOptions{Query: f.query, BrowserBinding: "browser-binding-A"}); err != nil {
				t.Fatalf("a request that holds its key: %v", err)
			}
			with, err := verifier.NewTransactions(f.v, lossy, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: f.verify, ResponseKeys: newHeldKeys()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := with.BeginWith(context.Background(), verifier.BeginOptions{Query: f.query, BrowserBinding: "browser-binding-A"}); err == nil || !strings.Contains(err.Error(), field) {
				t.Errorf("BeginWith over a store that drops %s: %v; want it refused, naming the field", field, err)
			}
		})
	}
}

// heldKeyDroppingStore loses one of the fields of a held key on Create.
type heldKeyDroppingStore struct {
	verifier.TransactionStore
	drop string
}

func (s *heldKeyDroppingStore) Create(ctx context.Context, tx verifier.Transaction) error {
	switch s.drop {
	case "ResponseKeyRef":
		tx.ResponseKeyRef = ""
	case "ResponseEncryptionKey":
		tx.ResponseEncryptionKey = nil
	case "Secret":
		tx.Secret = nil
	case "ResponseKeyCallsLeft":
		tx.ResponseKeyCallsLeft = 0
	}
	return s.TransactionStore.Create(ctx, tx)
}

// TestTransactionCodec_HeldKey: a sealed record of a request whose key
// is held elsewhere carries its secret sealed, and binds the key's ID
// and public half: a store can't have the request answered with
// another key, nor strip the record of what binds it.
func TestTransactionCodec_HeldKey(t *testing.T) {
	ctx := context.Background()
	codec := verifier.TransactionCodec{Sealer: testSealer(t)}
	store := newCodecStore(codec)
	f, held := newHeldTxFixture(t, nil)
	txs, err := verifier.NewTransactions(f.v, store, verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue", Verify: f.verify, ResponseKeys: held,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.txs = txs
	begun := f.begin("browser-binding-A", true)
	other := f.begin("browser-binding-A", true)
	tx := heldTransaction(t, store, begun.ID)
	otherTx := heldTransaction(t, store, other.ID)

	row := store.rows[begun.ID]
	if strings.Contains(string(row), base64.StdEncoding.EncodeToString(tx.Secret)) {
		t.Error("the sealed record carries the request's secret in clear")
	}
	var fields map[string]any
	if err := json.Unmarshal(row, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["response_key_ref"] != tx.ResponseKeyRef || fields["response_decryption_key"] != nil {
		t.Errorf("record = ref %v, decryption key %v; want the held key's ID and no key", fields["response_key_ref"], fields["response_decryption_key"])
	}
	var otherFields map[string]any
	if err := json.Unmarshal(store.rows[other.ID], &otherFields); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(map[string]any){
		"another key's ID":   func(m map[string]any) { m["response_key_ref"] = otherTx.ResponseKeyRef },
		"no ID":              func(m map[string]any) { delete(m, "response_key_ref") },
		"another public key": func(m map[string]any) { m["response_encryption_key"] = otherFields["response_encryption_key"] },
		"another record's key": func(m map[string]any) {
			m["response_key_ref"], m["response_encryption_key"] = otherFields["response_key_ref"], otherFields["response_encryption_key"]
		},
		"another record's seal":  func(m map[string]any) { m["secret"] = otherFields["secret"] },
		"an older version":       func(m map[string]any) { m["v"] = 2 },
		"a secret not sealed":    func(m map[string]any) { m["secret"] = tx.Secret },
		"a changed nonce":        func(m map[string]any) { m["nonce"] = "another-nonce" },
		"more calls":             func(m map[string]any) { m["response_key_calls_left"] = 1000 },
		"fewer calls":            func(m map[string]any) { m["response_key_calls_left"] = 1 },
		"no count of calls":      func(m map[string]any) { delete(m, "response_key_calls_left") },
		"a changed same_device":  func(m map[string]any) { delete(m, "same_device") },
		"a record of both kinds": func(m map[string]any) { m["response_decryption_key"] = otherFields["secret"] },
	} {
		var changed map[string]any
		if err := json.Unmarshal(row, &changed); err != nil {
			t.Fatal(err)
		}
		change(changed)
		data, _ := json.Marshal(changed)
		if _, err := codec.Unmarshal(data); err == nil {
			t.Errorf("%s: the sealed record opened", name)
		}
	}

	// Stripped of its sealed secret, the record opens, with nothing
	// checked: Transactions refuses it.
	var stripped map[string]any
	if err := json.Unmarshal(row, &stripped); err != nil {
		t.Fatal(err)
	}
	delete(stripped, "secret")
	store.rows[begun.ID], _ = json.Marshal(stripped)
	if _, err := txs.RequestObject(ctx, begun.ID); err == nil || !strings.Contains(err.Error(), "no response decryption key") {
		t.Errorf("a record stripped of its secret: %v; want it refused", err)
	}
	store.rows[begun.ID] = row

	// Kept through the codec, an answer's call is counted, and the
	// request completes, its completing answer's call given back.
	var walletErr *verifier.ResponseError
	if _, err := txs.HandleResponse(ctx, f.errorAnswer(begun, "access_denied", "")); !errors.As(err, &walletErr) {
		t.Fatalf("an error response: %v; want it decrypted", err)
	}
	if after, err := store.Get(ctx, begun.ID); err != nil || after.ResponseKeyCallsLeft != tx.ResponseKeyCallsLeft-1 {
		t.Errorf("%d calls left after one answer, of %d (%v)", after.ResponseKeyCallsLeft, tx.ResponseKeyCallsLeft, err)
	}
	answered, err := txs.HandleResponse(ctx, f.answer(begun, nil))
	if err != nil || answered.RedirectURI == "" {
		t.Fatalf("HandleResponse = %+v, %v", answered, err)
	}
	if after, err := store.Get(ctx, begun.ID); err != nil || after.ResponseKeyCallsLeft != tx.ResponseKeyCallsLeft-1 {
		t.Errorf("%d calls left once completed, of %d (%v); want one fewer, for the answer that was refused", after.ResponseKeyCallsLeft, tx.ResponseKeyCallsLeft, err)
	}
	// A record whose calls are used up leaves the count out, and a
	// store can't put one back.
	spent := tx
	spent.ResponseKeyCallsLeft = 0
	spentRow, err := codec.Marshal(spent)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := codec.Unmarshal(spentRow); err != nil || back.ResponseKeyCallsLeft != 0 {
		t.Fatalf("a record with no calls left: %v", err)
	}
	var refilled map[string]any
	if err := json.Unmarshal(spentRow, &refilled); err != nil {
		t.Fatal(err)
	}
	refilled["response_key_calls_left"] = 16
	data, _ := json.Marshal(refilled)
	if _, err := codec.Unmarshal(data); err == nil {
		t.Error("a sealed record given its calls back opened")
	}

	// An unsealed codec keeps the same fields, in clear.
	plain := verifier.TransactionCodec{}
	data, err = plain.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	back, err := plain.Unmarshal(data)
	if err != nil || back.ResponseKeyRef != tx.ResponseKeyRef || !back.ResponseEncryptionKey.Equal(tx.ResponseEncryptionKey) || string(back.Secret) != string(tx.Secret) || back.ResponseDecryptionKey != nil || back.ResponseKeyCallsLeft != tx.ResponseKeyCallsLeft {
		t.Errorf("an unsealed round trip: %v; fields kept: %t", err, err == nil)
	}
}

// opaqueKey is a P-256 key as one held in a hardware module is given
// to this package: able to agree, and nothing else.
type opaqueKey struct {
	private *ecdh.PrivateKey
	fail    error
	calls   int
}

func (k *opaqueKey) PublicKey() *ecdh.PublicKey { return k.private.PublicKey() }
func (k *opaqueKey) Curve() ecdh.Curve          { return k.private.Curve() }
func (k *opaqueKey) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	k.calls++
	if k.fail != nil {
		return nil, k.fail
	}
	return k.private.ECDH(remote)
}

// TestVerifier_RequestForAKeyHeldElsewhere: the request builders take
// the public half of a key held elsewhere, and the response is
// decrypted with that key's agreement alone.
func TestVerifier_RequestForAKeyHeldElsewhere(t *testing.T) {
	f := newTxFixture(t, nil)
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := &opaqueKey{private: private}
	built, err := f.v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: f.query, State: "state-0123456789abcdef", ResponseEncryptionKey: key.PublicKey()})
	if err != nil {
		t.Fatalf("BuildAuthorizationRequest: %v", err)
	}
	if built.ResponseDecryptionKey != nil || built.ResponseEncryptionKeyID == "" {
		t.Fatalf("built = decryption key set: %t, kid %q; want no key and the held key's kid", built.ResponseDecryptionKey != nil, built.ResponseEncryptionKeyID)
	}
	req, err := wallet.ParseAuthorizationRequestContext(t.Context(), wallet.ParseAuthorizationRequestParams{
		RequestObject: built.RequestObject, ClientID: built.ClientID, VerifierTrust: wallet.NoVerifierTrust{},
	})
	if err != nil {
		t.Fatalf("ParseAuthorizationRequestContext: %v", err)
	}
	if !req.ResponseEncryptionKey.Equal(key.PublicKey()) || req.ResponseEncryptionKeyID != built.ResponseEncryptionKeyID {
		t.Fatal("the request doesn't carry the held key")
	}
	vpToken, err := wallet.PresentCredentials(t.Context(), wallet.PresentationRequest{
		Query: req.Query, Credentials: []wallet.HeldCredential{f.held}, Audience: req.ClientID, Nonce: req.Nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	response, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
		VPToken: vpToken, State: req.State, EncryptionKey: req.ResponseEncryptionKey,
		EncryptionKeyID: req.ResponseEncryptionKeyID, EncryptionEnc: req.ResponseEncryptionEnc,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := f.v.ParseDirectPostJWTResponseWithKey(response, key)
	if err != nil || parsed.State != "state-0123456789abcdef" || len(parsed.VPToken) != 1 || key.calls != 1 {
		t.Fatalf("ParseDirectPostJWTResponseWithKey = %v after %d agreements; state %q", err, key.calls, parsed.State)
	}
	// The same response opens with the key itself, held here.
	if again, err := f.v.ParseDirectPostJWTResponseWithKey(response, private); err != nil || again.State != parsed.State {
		t.Errorf("with the *ecdh.PrivateKey: %v", err)
	}

	// The key's failure isn't the response's.
	key.fail = errors.New("the hardware module is busy")
	var refusal *verifier.Error
	if _, err := f.v.ParseDirectPostJWTResponseWithKey(response, key); !errors.Is(err, key.fail) || errors.As(err, &refusal) {
		t.Errorf("a failed agreement: %v; want the key's error, and no *Error", err)
	}
	key.fail = nil
	// A response that isn't for the key is the response's.
	stranger, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.ParseDirectPostJWTResponseWithKey(response, &opaqueKey{private: stranger}); !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonMalformed {
		t.Errorf("a response to another key: %v; want ReasonMalformed", err)
	}
	if _, err := f.v.ParseDirectPostJWTResponseWithKey(response, nil); err == nil {
		t.Error("no key: want an error")
	}
	if _, err := f.v.ParseDirectPostJWTResponseWithKey(response, (*ecdh.PrivateKey)(nil)); err == nil {
		t.Error("a nil *ecdh.PrivateKey: want an error")
	}

	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: f.query, State: "state-0123456789abcdef", ResponseEncryptionKey: p384.PublicKey()}); err == nil {
		t.Error("a P-384 key: want BuildAuthorizationRequest to refuse it")
	}
	if _, err := f.v.ParseDirectPostJWTResponseWithKey(response, &opaqueKey{private: p384}); err == nil || errors.As(err, &refusal) {
		t.Errorf("a P-384 key: %v; want the key refused, not the response", err)
	}

	dcapi, err := f.v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
		Query: f.query, ExpectedOrigins: []string{dcapiOrigin}, ResponseEncryptionKey: key.PublicKey(),
	})
	if err != nil || dcapi.ResponseDecryptionKey != nil {
		t.Fatalf("BuildDCAPIAuthorizationRequest = %v; decryption key set: %t", err, dcapi.ResponseDecryptionKey != nil)
	}
	if !strings.Contains(decodeJWTPayload(t, dcapi.RequestObject), built.ResponseEncryptionKeyID) {
		t.Error("the Digital Credentials API request doesn't carry the held key's kid")
	}
	if _, err := f.v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
		Query: f.query, ExpectedOrigins: []string{dcapiOrigin}, ResponseEncryptionKey: p384.PublicKey(),
	}); err == nil {
		t.Error("a P-384 key: want BuildDCAPIAuthorizationRequest to refuse it")
	}
}

// TestTransactions_ResponseKeys_CallsPerRequest: a request costs the
// provider at most TransactionsConfig.ResponseKeyCalls agreements,
// counted in its transaction, so whichever instances its answers
// reach, and one more for the answer that completes it. Past them an
// answer is refused without a call, the holder's own among them;
// another request has its own.
func TestTransactions_ResponseKeys_CallsPerRequest(t *testing.T) {
	ctx := context.Background()
	f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) { c.ResponseKeyCalls = 3 })
	second, err := verifier.NewTransactions(f.v, f.store, verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: f.verify,
		ResponseKeys: held, ResponseKeyCalls: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	flooded := f.begin("browser-binding-A", false)
	if tx := heldTransaction(t, f.store, flooded.ID); tx.ResponseKeyCallsLeft != 3 {
		t.Fatalf("a new request has %d calls left, want 3", tx.ResponseKeyCallsLeft)
	}
	genuine := f.answer(flooded, nil)
	// Anyone who has seen the request can send it answers: each is
	// decrypted before it can be told from the holder's. Two reach one
	// instance, one another.
	for i, instance := range []*verifier.Transactions{f.txs, second, f.txs} {
		var walletErr *verifier.ResponseError
		if _, err := instance.HandleResponse(ctx, f.errorAnswer(flooded, "access_denied", "")); !errors.As(err, &walletErr) {
			t.Fatalf("answer %d: %v; want it decrypted", i+1, err)
		}
	}
	if tx := heldTransaction(t, f.store, flooded.ID); held.agreements() != 3 || tx.ResponseKeyCallsLeft != 0 {
		t.Fatalf("%d agreements for 3 answers, %d calls left", held.agreements(), tx.ResponseKeyCallsLeft)
	}
	var refusal *verifier.Error
	for _, instance := range []*verifier.Transactions{f.txs, second, f.txs, second} {
		if _, err := instance.HandleResponse(ctx, genuine); !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonTooManyAnswers {
			t.Fatalf("an answer past the request's calls: %v; want ReasonTooManyAnswers", err)
		}
	}
	if got := held.agreements(); got != 3 {
		t.Errorf("%d agreements; the request's 3 calls were exceeded", got)
	}
	tx, err := f.store.Get(ctx, flooded.ID)
	if err != nil || tx.Status != verifier.TransactionPending || !strings.Contains(tx.LastError, "too_many_answers") {
		t.Errorf("the request is %v with LastError %q (%v); want it pending, saying why", tx.Status, tx.LastError, err)
	}

	// Another request isn't affected. The answer that completes it
	// gives its call back, so the request has what it began with. What
	// is sent to it from then on counts, and past its calls is refused
	// as before, without a call.
	other := f.begin("browser-binding-A", false)
	before := held.agreements()
	if _, err := f.txs.HandleResponse(ctx, f.answer(other, nil)); err != nil {
		t.Fatalf("another request's answer: %v", err)
	}
	if tx := heldTransaction(t, f.store, other.ID); tx.ResponseKeyCallsLeft != 3 {
		t.Errorf("the completed request has %d calls left; want the 3 it began with, its completing answer's given back", tx.ResponseKeyCallsLeft)
	}
	for range 5 {
		if _, err := second.HandleResponse(ctx, f.errorAnswer(other, "access_denied", "")); !errors.Is(err, verifier.ErrTransactionAnswered) {
			t.Fatalf("an error response to the completed request: %v", err)
		}
	}
	if got := held.agreements() - before; got != 4 {
		t.Errorf("%d agreements for the request; want 4: the one that completed it and its 3 calls", got)
	}
	if view, err := f.txs.Lookup(ctx, other.ID, "browser-binding-A"); err != nil || view.Status != verifier.TransactionDone || view.Result == nil {
		t.Errorf("the completed request's result after its calls were used up: %+v, %v", view, err)
	}

	if _, err := verifier.NewTransactions(f.v, f.store, verifier.TransactionsConfig{RequestURIBase: txBase, Verify: f.verify, ResponseKeyCalls: -1}); err == nil {
		t.Error("NewTransactions took a negative ResponseKeyCalls")
	}
}

// TestTransactions_ResponseKeys_CallsAreCountedOnce: answers arriving
// together at two instances are still within the request's calls.
func TestTransactions_ResponseKeys_CallsAreCountedOnce(t *testing.T) {
	ctx := context.Background()
	const calls, answers = 5, 40
	f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) { c.ResponseKeyCalls = calls })
	second, err := verifier.NewTransactions(f.v, f.store, verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: f.verify,
		ResponseKeys: held, ResponseKeyCalls: calls,
	})
	if err != nil {
		t.Fatal(err)
	}
	begun := f.begin("browser-binding-A", false)
	denied := f.errorAnswer(begun, "access_denied", "")
	var wg sync.WaitGroup
	for i := range answers {
		instance := f.txs
		if i%2 == 1 {
			instance = second
		}
		wg.Go(func() { _, _ = instance.HandleResponse(ctx, denied) })
	}
	wg.Wait()
	if got := held.agreements(); got != calls {
		t.Errorf("%d agreements for %d answers sent together; want the request's %d", got, answers, calls)
	}
}

// TestTransactions_ResponseKeys_UncountedCallIsNotMade: when the store
// can't count a call, the provider isn't asked, and the failure is the
// Verifier's: the request stays open, and its calls aren't spent.
func TestTransactions_ResponseKeys_UncountedCallIsNotMade(t *testing.T) {
	ctx := context.Background()
	f, held := newHeldTxFixture(t, nil)
	down := errors.New("the database is unreachable")
	flaky := &failingUpdateStore{TransactionStore: f.store}
	txs, err := verifier.NewTransactions(f.v, flaky, verifier.TransactionsConfig{
		RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: f.verify, ResponseKeys: held,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.txs = txs
	begun := f.begin("browser-binding-A", false)
	answer := f.answer(begun, nil)
	srv := httptest.NewServer(txs.ResponseHandler())
	defer srv.Close()

	flaky.fail = down
	var refusal *verifier.Error
	if _, err := txs.HandleResponse(ctx, answer); !errors.Is(err, down) || errors.As(err, &refusal) {
		t.Fatalf("HandleResponse while the store is down: %v; want the store's error, and no refusal", err)
	}
	if got := postResponse(t, srv.URL, url.Values{"response": {answer}}); got.status != http.StatusInternalServerError {
		t.Errorf("the response endpoint answered %d, want 500", got.status)
	}
	if got := held.agreements(); got != 0 {
		t.Errorf("the provider was asked %d times for calls that weren't counted", got)
	}
	flaky.fail = nil
	if tx := heldTransaction(t, f.store, begun.ID); tx.ResponseKeyCallsLeft != verifier.DefaultResponseKeyCalls || tx.LastError != "" {
		t.Fatalf("the request has %d calls left and LastError %q; want all of them and none", tx.ResponseKeyCallsLeft, tx.LastError)
	}
	if _, err := txs.HandleResponse(ctx, answer); err != nil {
		t.Fatalf("the same answer once the store is back: %v", err)
	}
}

// failingUpdateStore fails every Update with fail while it's set.
type failingUpdateStore struct {
	verifier.TransactionStore
	fail error
}

func (s *failingUpdateStore) Update(ctx context.Context, id string, fn func(*verifier.Transaction) error) error {
	if s.fail != nil {
		return s.fail
	}
	return s.TransactionStore.Update(ctx, id, fn)
}

// TestTransactions_ResponseKeys_DefaultCalls: without ResponseKeyCalls,
// a request gets DefaultResponseKeyCalls.
func TestTransactions_ResponseKeys_DefaultCalls(t *testing.T) {
	ctx := context.Background()
	f, held := newHeldTxFixture(t, nil)
	begun := f.begin("browser-binding-A", false)
	denied := f.errorAnswer(begun, "access_denied", "")
	for range verifier.DefaultResponseKeyCalls + 4 {
		_, _ = f.txs.HandleResponse(ctx, denied)
	}
	if got := held.agreements(); got != verifier.DefaultResponseKeyCalls {
		t.Errorf("%d agreements for one request; want DefaultResponseKeyCalls, %d", got, verifier.DefaultResponseKeyCalls)
	}
}

// TestTransactions_ResponseKeys_CallsPerDCAPIRequest: the Digital
// Credentials API requests have the same bound.
func TestTransactions_ResponseKeys_CallsPerDCAPIRequest(t *testing.T) {
	ctx := context.Background()
	var refusal *verifier.Error

	t.Run("openid4vp", func(t *testing.T) {
		f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) {
			c.Origins, c.ResponseKeyCalls = []string{dcapiOrigin}, 2
		})
		begun := f.beginDCAPI(testBinding)
		// An answer bound to another origin decrypts and is refused.
		elsewhere := f.dcapiAnswer(begun, "https://elsewhere.example.com")
		for range 2 {
			if _, err := f.txs.HandleDCAPIResponse(ctx, begun.ID, testBinding, elsewhere); err == nil {
				t.Fatal("an answer bound to another origin completed the request")
			}
		}
		if _, err := f.txs.HandleDCAPIResponse(ctx, begun.ID, testBinding, f.dcapiAnswer(begun, dcapiOrigin)); !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonTooManyAnswers {
			t.Fatalf("an answer past the request's calls: %v; want ReasonTooManyAnswers", err)
		}
		if got := held.agreements(); got != 2 {
			t.Errorf("%d agreements, want 2", got)
		}

		// The answer that completes a request gives its call back.
		completed := f.beginDCAPI(testBinding)
		if _, err := f.txs.HandleDCAPIResponse(ctx, completed.ID, testBinding, f.dcapiAnswer(completed, "https://elsewhere.example.com")); err == nil {
			t.Fatal("an answer bound to another origin completed the request")
		}
		if _, err := f.txs.HandleDCAPIResponse(ctx, completed.ID, testBinding, f.dcapiAnswer(completed, dcapiOrigin)); err != nil {
			t.Fatalf("the request's second answer: %v", err)
		}
		if tx := heldTransaction(t, f.store, completed.ID); tx.ResponseKeyCallsLeft != 1 {
			t.Errorf("the completed request has %d calls left; want 1: 2, less the refused answer's", tx.ResponseKeyCallsLeft)
		}
	})

	t.Run("org-iso-mdoc", func(t *testing.T) {
		held := newHeldKeys()
		f := newMdocTxFixture(t, mdocTxOptions{tweak: func(c *verifier.TransactionsConfig) {
			c.ResponseKeys, c.ResponseKeyCalls = held, 2
		}})
		begun := f.begin(testBinding)
		elsewhere := f.answer(begun, "https://elsewhere.example.com")
		for range 2 {
			if _, err := f.txs.HandleMdocDCAPIResponse(ctx, begun.ID, testBinding, elsewhere); err == nil {
				t.Fatal("an answer bound to another origin completed the request")
			}
		}
		if _, err := f.txs.HandleMdocDCAPIResponse(ctx, begun.ID, testBinding, f.answer(begun, dcapiOrigin)); !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonTooManyAnswers {
			t.Fatalf("an answer past the request's calls: %v; want ReasonTooManyAnswers", err)
		}
		if got := held.agreements(); got != 2 {
			t.Errorf("%d agreements, want 2", got)
		}

		completed := f.begin(testBinding)
		if _, err := f.txs.HandleMdocDCAPIResponse(ctx, completed.ID, testBinding, f.answer(completed, "https://elsewhere.example.com")); err == nil {
			t.Fatal("an answer bound to another origin completed the request")
		}
		if _, err := f.txs.HandleMdocDCAPIResponse(ctx, completed.ID, testBinding, f.answer(completed, dcapiOrigin)); err != nil {
			t.Fatalf("the request's second answer: %v", err)
		}
		if tx := heldTransaction(t, f.store, completed.ID); tx.ResponseKeyCallsLeft != 1 {
			t.Errorf("the completed request has %d calls left; want 1: 2, less the refused answer's", tx.ResponseKeyCallsLeft)
		}
	})
}

// TestTransactions_ResponseKeys_CallsDontTellCompletion: anyone who has
// seen a request can count the calls it has left, by sending it answers
// until one is refused. The count mustn't tell them whether the holder
// has presented: a completed request acknowledges and refuses what it
// would have while pending.
func TestTransactions_ResponseKeys_CallsDontTellCompletion(t *testing.T) {
	ctx := context.Background()
	token := regexp.MustCompile("response_code=[A-Za-z0-9_-]{32}")
	for _, sameDevice := range []bool{false, true} {
		f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) { c.ResponseKeyCalls = 3 })
		srv := httptest.NewServer(f.txs.ResponseHandler())
		probe := func(begun verifier.Begun) []reply {
			denied := url.Values{"response": {f.errorAnswer(begun, "access_denied", "")}}
			var got []reply
			for range 5 {
				r := postResponse(t, srv.URL, denied)
				r.body = token.ReplaceAllString(r.body, "response_code=REDACTED")
				got = append(got, r)
			}
			return got
		}
		pending := probe(f.begin("browser-binding-A", sameDevice))
		for i, r := range pending {
			if want := map[bool]int{true: http.StatusOK, false: http.StatusBadRequest}[i < 3]; r.status != want {
				t.Fatalf("sameDevice %v: the pending request's reply %d is %+v, want status %d", sameDevice, i+1, r, want)
			}
		}

		completed := f.begin("browser-binding-A", sameDevice)
		before := held.agreements()
		if _, err := f.txs.HandleResponse(ctx, f.answer(completed, nil)); err != nil {
			t.Fatal(err)
		}
		if got := probe(completed); !slices.Equal(got, pending) {
			t.Errorf("sameDevice %v: the completed request's replies\n%+v\nwant the pending request's\n%+v", sameDevice, got, pending)
		}
		if got := held.agreements() - before; got != 4 {
			t.Errorf("sameDevice %v: %d agreements for the completed request; want 4, its 3 calls and the completing answer's", sameDevice, got)
		}
		srv.Close()
	}
}

// TestTransactions_ResponseKeys_FaultsDontTellCompletion: a failure of
// the Verifier's own in decrypting what is sent to a completed request
// is a server error reported to OnError, as it is for a pending
// request, so that an outage neither tells the two apart nor goes
// unseen.
func TestTransactions_ResponseKeys_FaultsDontTellCompletion(t *testing.T) {
	ctx := context.Background()
	outage, down := errors.New("the key service is unreachable"), errors.New("the database is unreachable")
	for name, breakIt := range map[string]func(held *heldKeys, store *failingUpdateStore) (useInstanceWithout bool, want error){
		"provider outage":               func(held *heldKeys, _ *failingUpdateStore) (bool, error) { held.fail(outage); return false, outage },
		"store can't count the call":    func(_ *heldKeys, store *failingUpdateStore) (bool, error) { store.fail = down; return false, down },
		"instance without ResponseKeys": func(*heldKeys, *failingUpdateStore) (bool, error) { return true, nil },
	} {
		t.Run(name, func(t *testing.T) {
			var reported []error
			onError := func(_ context.Context, err error) { reported = append(reported, err) }
			f, held := newHeldTxFixture(t, nil)
			store := &failingUpdateStore{TransactionStore: f.store}
			config := verifier.TransactionsConfig{
				RequestURIBase: txBase, RedirectURI: "https://verifier.example.com/continue?x=1", Verify: f.verify,
				OnError: onError,
			}
			without, err := verifier.NewTransactions(f.v, store, config)
			if err != nil {
				t.Fatal(err)
			}
			config.ResponseKeys = held
			with, err := verifier.NewTransactions(f.v, store, config)
			if err != nil {
				t.Fatal(err)
			}
			f.txs = with
			pending, completed := f.begin("browser-binding-A", false), f.begin("browser-binding-A", false)
			toPending := url.Values{"response": {f.errorAnswer(pending, "access_denied", "")}}
			toCompleted := url.Values{"response": {f.errorAnswer(completed, "access_denied", "")}}
			if _, err := with.HandleResponse(ctx, f.answer(completed, nil)); err != nil {
				t.Fatal(err)
			}

			useInstanceWithout, wantErr := breakIt(held, store)
			instance := with
			if useInstanceWithout {
				instance = without
			}
			srv := httptest.NewServer(instance.ResponseHandler())
			defer srv.Close()
			reported = nil
			want := postResponse(t, srv.URL, toPending)
			if want.status != http.StatusInternalServerError || len(reported) != 1 {
				t.Fatalf("the pending request: %+v, %d errors reported; want 500 and 1", want, len(reported))
			}
			got := postResponse(t, srv.URL, toCompleted)
			if got != want {
				t.Errorf("the completed request: %+v; want the pending request's %+v", got, want)
			}
			if len(reported) != 2 {
				t.Fatalf("%d errors reported for the two answers, want 2: %v", len(reported), reported)
			}
			if wantErr != nil && !errors.Is(reported[1], wantErr) {
				t.Errorf("OnError got %v for the completed request; want %v", reported[1], wantErr)
			}
			store.fail = nil
			if tx, err := f.store.Get(ctx, completed.ID); err != nil || tx.Status != verifier.TransactionDone || tx.LastError != "" {
				t.Errorf("the completed request is %v with LastError %q (%v); want it as it was", tx.Status, tx.LastError, err)
			}
		})
	}
}

// TestTransactions_ResponseKeys_FailedCallsCount: a call the provider
// fails is one of the request's, so that a failing provider is asked
// no more than a working one. Answers resent through an outage can
// therefore use a request's calls up.
func TestTransactions_ResponseKeys_FailedCallsCount(t *testing.T) {
	ctx := context.Background()
	f, held := newHeldTxFixture(t, func(c *verifier.TransactionsConfig) { c.ResponseKeyCalls = 3 })
	begun := f.begin("browser-binding-A", false)
	answer := f.answer(begun, nil)

	outage := errors.New("the key service is unreachable")
	held.fail(outage)
	for i := range 3 {
		if _, err := f.txs.HandleResponse(ctx, answer); !errors.Is(err, outage) {
			t.Fatalf("answer %d during the outage: %v; want the provider's error", i+1, err)
		}
	}
	if tx := heldTransaction(t, f.store, begun.ID); tx.ResponseKeyCallsLeft != 0 || tx.Status != verifier.TransactionPending || tx.LastError != "" {
		t.Fatalf("after 3 failed calls the request has %d left, is %v with LastError %q; want 0, pending and none", tx.ResponseKeyCallsLeft, tx.Status, tx.LastError)
	}
	// A fourth isn't asked of the failing provider.
	var refusal *verifier.Error
	if _, err := f.txs.HandleResponse(ctx, answer); !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonTooManyAnswers {
		t.Fatalf("an answer past the request's calls, during the outage: %v; want ReasonTooManyAnswers", err)
	}
	held.fail(nil)
	if _, err := f.txs.HandleResponse(ctx, answer); !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonTooManyAnswers {
		t.Fatalf("the answer once the provider is back: %v; want ReasonTooManyAnswers", err)
	}
	if got := held.agreements(); got != 3 {
		t.Errorf("%d agreements; the request's 3 calls were exceeded", got)
	}

	// A new request is answered.
	again := f.begin("browser-binding-A", false)
	if _, err := f.txs.HandleResponse(ctx, f.answer(again, nil)); err != nil {
		t.Fatalf("a new request's answer: %v", err)
	}
}
