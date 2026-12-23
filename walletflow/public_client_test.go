package walletflow_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// bearerWalletWith is bearerWallet keeping its pending deferred
// credentials in deferred.
func (f fixture) bearerWalletWith(t *testing.T, deferred walletflow.DeferredStore) *walletflow.Wallet {
	t.Helper()
	w, err := walletflow.New(walletflow.Config{
		CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true, AllowBearerAccessTokens: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, HTTP: f.env.HTTP, Deferred: deferred})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A deferred credential obtained with a Bearer access token is kept
// without a DPoP key, and polled after a restart with the token alone: a
// wallet that takes Bearer tokens receives it, and makes no key to poll
// with. One OID4VCgo v0.108.0 kept names the DPoP key its token request
// presented: it's polled the same way, that key found or not, and the
// key goes with the pending record.
func TestDeferred_BearerTokenPolledAfterARestart(t *testing.T) {
	for name, dpopKeyID := range map[string]func(t *testing.T, f fixture) string{
		"kept without a key": nil,
		"kept with a key": func(t *testing.T, f fixture) string {
			t.Helper()
			key, err := f.keys.NewKey(context.Background(), walletflow.KeyPurposeDPoP)
			if err != nil {
				t.Fatal(err)
			}
			return key.ID()
		},
		"kept with a key since lost": func(*testing.T, fixture) string { return "lost" },
	} {
		t.Run(name, func(t *testing.T) { pollBearerAfterARestart(t, dpopKeyID) })
	}
}

// pollBearerAfterARestart polls a deferred credential kept with a Bearer
// access token, whose record names the DPoP key dpopKeyID returns when
// it's set, from a new wallet over the same stores.
func pollBearerAfterARestart(t *testing.T, dpopKeyID func(*testing.T, fixture) string) {
	f := newFixture(t, walletflowtest.Options{Anonymous: true, BearerTokens: true, Defer: true})
	ctx := context.Background()
	store := walletflow.NewMemoryDeferredStore()
	s, err := f.bearerWalletWith(t, store).StartIssuance(ctx, f.env.PreAuthorizedOffer(t, "", walletflowtest.MdocConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RedeemPreAuthorizedCode(ctx, ""); err != nil {
		t.Fatal(err)
	}
	result, err := s.RequestCredentials(ctx)
	if err != nil || len(result.Deferred) != 1 {
		t.Fatalf("RequestCredentials = %+v, %v", result, err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	kept, err := store.ListDeferred(ctx)
	if err != nil || len(kept) != 1 || kept[0].TokenType != wallet.TokenTypeBearer || kept[0].DPoPKeyID != "" {
		t.Fatalf("stored = %+v, %v; want a Bearer record with no DPoP key", kept, err)
	}
	if f.keys.Len() != 1 {
		t.Errorf("keys held after Close = %d, want the holder key", f.keys.Len())
	}
	// The wallet that received it polls on, though the DPoP key of its
	// token request is gone.
	if stored, err := result.Deferred[0].Poll(ctx); stored != nil || err != nil {
		t.Fatalf("Poll after Close = %v, %v", stored, err)
	}
	if dpopKeyID != nil {
		kept[0].DPoPKeyID = dpopKeyID(t, f)
		if err := store.PutDeferred(ctx, kept[0]); err != nil {
			t.Fatal(err)
		}
	}
	held := f.keys.Len()

	pending, err := f.bearerWalletWith(t, store).Deferred(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("Deferred after a restart = %v, %v", pending, err)
	}
	if stored, err := pending[0].Poll(ctx); stored != nil || err != nil {
		t.Fatalf("Poll before a decision = %v, %v", stored, err)
	}
	if polled, err := store.ListDeferred(ctx); err != nil || len(polled) != 1 || polled[0].DPoPKeyID != kept[0].DPoPKeyID {
		t.Errorf("polled record = %+v, %v; want its DPoP key ID still %q", polled, err, kept[0].DPoPKeyID)
	}
	if f.keys.Len() != held {
		t.Errorf("keys held after a poll = %d, want the %d before it", f.keys.Len(), held)
	}
	f.env.Decide(true)
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stored, err := pending[0].Wait(waitCtx)
	if err != nil || stored.DocType != walletflowtest.DocType {
		t.Fatalf("Wait = %+v, %v", stored, err)
	}
	if f.keys.Len() != 1 {
		t.Errorf("keys held = %d, want the credential's holder key", f.keys.Len())
	}
}

// A public client's grant stored without its DPoP key — a Bearer
// grant's refresh token the Authorization Server bound to no key — is
// given a fresh key at its next refresh, which presents a proof from it
// through fapigo/client, and keeps the key for every later refresh; its
// revocation goes through fapigo/client too, with a key that goes with
// the request.
func TestRefreshCredential_GrantStoredWithoutItsDPoPKey(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, walletflowtest.Options{Anonymous: true, AnonymousRefresh: true, BearerTokens: true})
	grants := walletflow.NewMemoryGrantStore()
	w := f.bearerWallet(t, grants)
	c := receivePreAuthorized(t, f, w, walletflowtest.MdocConfigurationID)[0]
	g, err := grants.GetGrant(ctx, c.GrantID)
	if err != nil || g.ClientAuth != walletflow.GrantAuthNone || g.DPoPKeyID == "" {
		t.Fatalf("grant = %+v, %v", g, err)
	}
	// As the server would have issued the refresh token to a token
	// request carrying no proof, and a wallet kept it then.
	f.env.UnbindGrants()
	forgetKey := func() {
		t.Helper()
		g, err := grants.GetGrant(ctx, c.GrantID)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.keys.DeleteKey(ctx, g.DPoPKeyID); err != nil {
			t.Fatal(err)
		}
		g.DPoPKeyID = ""
		if err := grants.PutGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	forgetKey()
	holders := f.keys.Len()

	refreshed, _, err := w.RefreshCredential(ctx, c.ID)
	if err != nil || refreshed.ID != c.ID {
		t.Fatalf("RefreshCredential = %+v, %v", refreshed, err)
	}
	g, err = grants.GetGrant(ctx, c.GrantID)
	if err != nil || g.DPoPKeyID == "" {
		t.Fatalf("grant after the refresh = %+v, %v; want a DPoP key recorded", g, err)
	}
	if _, err := f.keys.Key(ctx, g.DPoPKeyID); err != nil {
		t.Errorf("the grant's new DPoP key: %v", err)
	}
	if f.keys.Len() != holders+1 {
		t.Errorf("keys held = %d, want the holder keys and the grant's", f.keys.Len())
	}
	// The key the grant now records is the one every later refresh
	// presents.
	if _, _, err := w.RefreshCredential(ctx, c.ID); err != nil {
		t.Fatalf("second RefreshCredential: %v", err)
	}
	if again, _ := grants.GetGrant(ctx, c.GrantID); again.DPoPKeyID != g.DPoPKeyID {
		t.Errorf("grant after the second refresh records key %q, want %q kept", again.DPoPKeyID, g.DPoPKeyID)
	}

	// Revoking a grant never refreshed since: the token is revoked, and
	// no key is left.
	forgetKey()
	if err := w.DeleteCredential(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if n := f.env.Revocations(); n != 1 {
		t.Errorf("refresh tokens revoked = %d, want 1", n)
	}
	if _, err := grants.GetGrant(ctx, c.GrantID); !errors.Is(err, walletflow.ErrNotFound) {
		t.Errorf("the grant is kept: %v", err)
	}
	if f.keys.Len() != 0 {
		t.Errorf("%d keys left, want none", f.keys.Len())
	}
}

// dpopNonces records the nonce claim of the DPoP proof of each request
// presenting an access token, by the request's origin.
type dpopNonces struct {
	base http.RoundTripper

	mu     sync.Mutex
	nonces map[string][]string
}

func (d *dpopNonces) RoundTrip(r *http.Request) (*http.Response, error) {
	if proof := r.Header.Get("DPoP"); proof != "" && strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") {
		var claims struct {
			Nonce string `json:"nonce"`
		}
		if parts := strings.Split(proof, "."); len(parts) == 3 {
			if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				_ = json.Unmarshal(payload, &claims)
			}
		}
		d.mu.Lock()
		if d.nonces == nil {
			d.nonces = map[string][]string{}
		}
		origin := r.URL.Scheme + "://" + r.URL.Host
		d.nonces[origin] = append(d.nonces[origin], claims.Nonce)
		d.mu.Unlock()
	}
	return d.base.RoundTrip(r)
}

// sent is the nonces presented at origin, in order.
func (d *dpopNonces) sent(origin string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.nonces[origin]...)
}

// A DPoP nonce a Credential Issuer's protected endpoint hands the wallet
// (RFC 9449 §9) is presented there again — at its notification
// endpoint, and across issuances — and never to another issuer's: the
// wallet's public clients keep a nonce per resource origin, through
// fapigo/client's cache. Neither issuer has a nonce endpoint, so only
// its credential endpoint's challenge supplies a nonce.
func TestIssuance_DPoPNoncesScopedToEachResourceOrigin(t *testing.T) {
	ctx := context.Background()
	first := newFixture(t, walletflowtest.Options{Anonymous: true, NoNonceEndpoint: true})
	second := newEnv(t, walletflowtest.Options{Anonymous: true, NoNonceEndpoint: true})

	// One wallet reaching both issuers: trusting both servers' TLS
	// certificates, and both issuers' credential signers.
	hc := *first.env.HTTP
	transport, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the test server's client transport is a %T", hc.Transport)
	}
	transport = transport.Clone()
	transport.TLSClientConfig.RootCAs.AddCert(second.TLSCertificate)
	recorded := &dpopNonces{base: transport}
	hc.Transport = recorded
	roots := x509.NewCertPool()
	roots.AddCert(first.env.IssuerCA)
	roots.AddCert(second.IssuerCA)
	w, err := walletflow.New(walletflow.Config{
		CredentialIssuers: []string{first.env.IssuerURL, second.IssuerURL}, IssuerRoots: roots, Development: true,
	}, walletflow.Dependencies{Keys: first.keys, Credentials: first.store, HTTP: &hc})
	if err != nil {
		t.Fatal(err)
	}
	receive := func(e testEnv) {
		t.Helper()
		s, err := w.StartIssuance(ctx, e.PreAuthorizedOffer(t, "", walletflowtest.MdocConfigurationID))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close(ctx) }()
		if err := s.RedeemPreAuthorizedCode(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if result, err := s.RequestCredentials(ctx); err != nil || len(result.Credentials) != 1 {
			t.Fatalf("RequestCredentials from %s = %+v, %v", e.IssuerURL, result, err)
		}
	}

	// challenged checks the nonces presented at an issuer in its first
	// issuance: none, since the wallet has no nonce of its yet, then the
	// one its challenge supplied on every later request (the retry, and
	// the notification), and returns that nonce.
	challenged := func(sent []string, issuer string) string {
		t.Helper()
		if len(sent) < 3 || sent[0] != "" || sent[1] == "" {
			t.Fatalf("nonces presented at %s = %q; want none, then the challenge's", issuer, sent)
		}
		for _, nonce := range sent[2:] {
			if nonce != sent[1] {
				t.Fatalf("nonces presented at %s = %q; want the challenge's %q on every later request", issuer, sent, sent[1])
			}
		}
		return sent[1]
	}
	receive(first.env)
	atFirst := recorded.sent(first.env.IssuerURL)
	firstNonce := challenged(atFirst, "the first issuer")
	receive(second)
	secondNonce := challenged(recorded.sent(second.IssuerURL), "the second issuer")
	if secondNonce == firstNonce {
		t.Fatalf("the second issuer's challenge supplied the first's nonce %q", firstNonce)
	}
	// The first issuer's nonce is presented there at once, across
	// issuances: no challenge this time.
	receive(first.env)
	again := recorded.sent(first.env.IssuerURL)
	if len(again) <= len(atFirst) || again[len(atFirst)] != firstNonce {
		t.Fatalf("nonces presented at the first issuer again = %q; want its own %q presented at once", again[len(atFirst):], firstNonce)
	}
	if n := first.env.NonceRetries() + second.NonceRetries(); n != 2 {
		t.Errorf("nonce challenges = %d, want one per issuer", n)
	}
}
