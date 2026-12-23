package walletflow_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/client"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

type fixture struct {
	env   testEnv
	w     *walletflow.Wallet
	keys  *walletflow.MemoryKeyStore
	store *walletflow.MemoryCredentialStore
}

func newFixture(t *testing.T, opts walletflowtest.Options) fixture {
	t.Helper()
	env := newEnv(t, opts)
	f := fixture{env: env, keys: walletflow.NewMemoryKeyStore(), store: walletflow.NewMemoryCredentialStore()}
	f.w = f.newWallet(t, env.IssuerRoots)
	return f
}

func (f fixture) newWallet(t *testing.T, roots *x509.CertPool) *walletflow.Wallet {
	t.Helper()
	return f.newWalletTrusting(t, roots, nil)
}

func (f fixture) newWalletTrusting(t *testing.T, roots *x509.CertPool, verifiers wallet.VerifierTrust) *walletflow.Wallet {
	t.Helper()
	return f.newWalletOver(t, roots, verifiers, nil)
}

// newWalletWith is a wallet keeping its pending deferred credentials in
// deferred.
func (f fixture) newWalletWith(t *testing.T, deferred walletflow.DeferredStore) *walletflow.Wallet {
	t.Helper()
	return f.newWalletOver(t, f.env.IssuerRoots, nil, deferred)
}

func (f fixture) newWalletOver(t *testing.T, roots *x509.CertPool, verifiers wallet.VerifierTrust, deferred walletflow.DeferredStore) *walletflow.Wallet {
	t.Helper()
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: roots,
		VerifierTrust: verifiers, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Deferred: deferred})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// authorize runs the authorization code grant's two steps.
func authorize(t *testing.T, f fixture, s *walletflow.Issuance) {
	t.Helper()
	ctx := context.Background()
	authURL, err := s.BeginAuthorization(ctx)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := f.env.Approve(ctx, authURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAuthorization(ctx, redirect); err != nil {
		t.Fatal(err)
	}
}

func TestIssuance_AuthorizationCode(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	offer := s.Offer()
	if offer.Grant != walletflow.GrantAuthorizationCode || offer.CredentialIssuer != f.env.IssuerURL || len(offer.Credentials) != 2 {
		t.Fatalf("Offer = %+v", offer)
	}
	if offer.Credentials[0].Format != "dc+sd-jwt" || offer.Credentials[1].DocType != walletflowtest.DocType {
		t.Fatalf("offered credentials = %+v", offer.Credentials)
	}
	authorize(t, f, s)
	result, err := s.RequestCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) != 2 || len(result.Deferred) != 0 {
		t.Fatalf("result = %+v", result)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}

	held, err := f.w.Credentials(ctx)
	if err != nil || len(held) != 2 {
		t.Fatalf("Credentials = %d, %v", len(held), err)
	}
	for _, c := range held {
		if c.CredentialIssuer != f.env.IssuerURL || c.Credential == "" || c.HolderKeyID == "" {
			t.Errorf("stored credential = %+v", c)
		}
		switch c.Format {
		case "dc+sd-jwt":
			if c.Claims["family_name"] != walletflowtest.FamilyName {
				t.Errorf("SD-JWT VC claims = %v", c.Claims)
			}
		case "mso_mdoc":
			if ns, _ := c.Claims[walletflowtest.NameSpace].(map[string]any); ns["given_name"] != walletflowtest.GivenName {
				t.Errorf("mdoc claims = %v", c.Claims)
			}
		}
		if _, err := f.keys.Key(ctx, c.HolderKeyID); err != nil {
			t.Errorf("holder key: %v", err)
		}
	}
	// Close deleted the instance and DPoP keys: only holder keys remain.
	if f.keys.Len() != 2 {
		t.Errorf("keys held = %d, want the 2 holder keys", f.keys.Len())
	}
	if got := f.env.Notifications(); len(got) != 2 || got[0] != oid4vci.NotificationEventCredentialAccepted {
		t.Errorf("notifications = %v", got)
	}
	if f.env.Provider.KeyAttestations() != 2 {
		t.Errorf("key attestations = %d, want one per credential", f.env.Provider.KeyAttestations())
	}

	if err := f.w.DeleteCredential(ctx, held[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.keys.Key(ctx, held[0].HolderKeyID); !errors.Is(err, walletflow.ErrNotFound) {
		t.Errorf("deleted credential's holder key: %v", err)
	}
	if err := f.w.DeleteCredential(ctx, held[0].ID); !errors.Is(err, walletflow.ErrNotFound) {
		t.Errorf("deleting it again = %v, want ErrNotFound", err)
	}
}

// A wallet listening on a loopback port picked for the authorization
// sends that port, and gets its redirect there; the token request names
// the same redirect URI.
func TestIssuance_LoopbackRedirectPort(t *testing.T) {
	const loopback = "http://127.0.0.1/callback"
	f := newFixture(t, walletflowtest.Options{RedirectURIs: []string{loopback}})
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: loopback, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(ctx) }()
	authURL, err := s.BeginAuthorizationWith(ctx, walletflow.AuthorizationOptions{RedirectPort: 49152})
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := f.env.Approve(ctx, authURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(redirect, "http://127.0.0.1:49152/callback?") {
		t.Fatalf("redirect %q isn't to the port asked for", redirect)
	}
	if err := s.CompleteAuthorization(ctx, redirect); err != nil {
		t.Fatal(err)
	}
	result, err := s.RequestCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Credentials) == 0 {
		t.Fatal("no credentials")
	}
}

// RedirectPort needs a loopback redirect URI.
func TestIssuance_RedirectPortNeedsLoopback(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(ctx) }()
	if _, err := s.BeginAuthorizationWith(ctx, walletflow.AuthorizationOptions{RedirectPort: 49152}); err == nil {
		t.Fatal("a port was sent with an https redirect URI")
	}
}

func TestIssuance_PreAuthorizedCodeWithPIN(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.PreAuthorizedOffer(t, "493536", walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(ctx) }()
	if offer := s.Offer(); offer.Grant != walletflow.GrantPreAuthorizedCode || offer.TxCode == nil || offer.TxCode.Length != 6 {
		t.Fatalf("Offer = %+v", offer)
	}
	if _, err := s.BeginAuthorization(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Fatalf("BeginAuthorization on a pre-authorized offer = %v, want ErrWrongStep", err)
	}
	err = s.RedeemPreAuthorizedCode(ctx, "000000")
	var refused *client.Error
	if !errors.Is(err, walletflow.ErrTxCodeRefused) || !errors.As(err, &refused) {
		t.Fatalf("a wrong PIN: %v, want ErrTxCodeRefused wrapping the token endpoint's invalid_grant", err)
	}
	if resp, ok := refused.ServerResponse(); !ok || resp.Code != "invalid_grant" {
		t.Fatalf("a wrong PIN: %v, want the token endpoint's invalid_grant", err)
	}
	if err := s.RedeemPreAuthorizedCode(ctx, "493536"); err != nil {
		t.Fatalf("the right PIN after a wrong one: %v", err)
	}
	result, err := s.RequestCredentials(ctx)
	if err != nil || len(result.Credentials) != 1 {
		t.Fatalf("RequestCredentials = %+v, %v", result, err)
	}
	// The Nonce Response's DPoP-Nonce header gave the Wallet the
	// Credential Endpoint's nonce up front.
	if n := f.env.NonceRetries(); n != 0 {
		t.Fatalf("Credential Requests refused for a DPoP nonce = %d, want 0", n)
	}
}

func TestIssuance_Deferred(t *testing.T) {
	for _, approve := range []bool{true, false} {
		f := newFixture(t, walletflowtest.Options{Defer: true})
		ctx := context.Background()
		s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.MdocConfigurationID))
		if err != nil {
			t.Fatal(err)
		}
		authorize(t, f, s)
		result, err := s.RequestCredentials(ctx)
		if err != nil || len(result.Credentials) != 0 || len(result.Deferred) != 1 {
			t.Fatalf("RequestCredentials = %+v, %v", result, err)
		}
		d := result.Deferred[0]
		if d.ConfigurationID() != walletflowtest.MdocConfigurationID || d.Interval() <= 0 {
			t.Fatalf("deferred = %s, interval %v", d.ConfigurationID(), d.Interval())
		}
		if stored, err := d.Poll(ctx); stored != nil || err != nil {
			t.Fatalf("Poll before a decision = %v, %v", stored, err)
		}
		f.env.Decide(approve)
		waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		stored, err := d.Wait(waitCtx)
		cancel()
		if approve {
			if err != nil || stored.DocType != walletflowtest.DocType {
				t.Fatalf("Wait after approval = %+v, %v", stored, err)
			}
		} else if !errors.Is(err, walletflow.ErrCredentialDenied) {
			t.Fatalf("Wait after denial = %v, want ErrCredentialDenied", err)
		}
		if _, err := d.Poll(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
			t.Errorf("Poll once done = %v, want ErrWrongStep", err)
		}
		if err := s.Close(ctx); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1, false: 0}[approve]; f.keys.Len() != want {
			t.Errorf("approve=%v: keys held = %d, want %d", approve, f.keys.Len(), want)
		}
	}
}

// deferUntilClosed has a wallet over deferred receive a credential the
// issuer defers, by grant, and closes the issuance; it returns the
// pending Deferred's ID.
func deferUntilClosed(t *testing.T, f fixture, deferred walletflow.DeferredStore, grant walletflow.Grant) string {
	t.Helper()
	ctx := context.Background()
	w := f.newWalletWith(t, deferred)
	offer := f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID)
	if grant == walletflow.GrantPreAuthorizedCode {
		offer = f.env.PreAuthorizedOffer(t, "493536", walletflowtest.SDJWTConfigurationID)
	}
	s, err := w.StartIssuance(ctx, offer)
	if err != nil {
		t.Fatal(err)
	}
	if grant == walletflow.GrantPreAuthorizedCode {
		if err := s.RedeemPreAuthorizedCode(ctx, "493536"); err != nil {
			t.Fatal(err)
		}
	} else {
		authorize(t, f, s)
	}
	result, err := s.RequestCredentials(ctx)
	if err != nil || len(result.Deferred) != 1 {
		t.Fatalf("RequestCredentials = %+v, %v", result, err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if f.keys.Len() != 2 {
		t.Errorf("keys held after Close = %d, want the DPoP and holder keys", f.keys.Len())
	}
	return result.Deferred[0].ID()
}

// A deferred credential outlives its Issuance and the wallet: a new
// Wallet over the same stores — the app relaunched — polls it with the
// kept access token and DPoP key, whichever grant obtained the token.
func TestDeferred_SurvivesARestart(t *testing.T) {
	for _, grant := range []walletflow.Grant{walletflow.GrantAuthorizationCode, walletflow.GrantPreAuthorizedCode} {
		t.Run(string(grant), func(t *testing.T) { surviveARestart(t, grant) })
	}
}

func surviveARestart(t *testing.T, grant walletflow.Grant) {
	f := newFixture(t, walletflowtest.Options{Defer: true})
	ctx := context.Background()
	store := walletflow.NewMemoryDeferredStore()
	id := deferUntilClosed(t, f, store, grant)

	relaunched := f.newWalletWith(t, store)
	pending, err := relaunched.Deferred(ctx)
	if err != nil || len(pending) != 1 || pending[0].ID() != id {
		t.Fatalf("Deferred after a restart = %v, %v", pending, err)
	}
	if inUse, err := relaunched.KeysInUse(ctx); err != nil || len(inUse) != 2 {
		t.Errorf("KeysInUse = %v, %v; want the DPoP and holder keys", inUse, err)
	}
	if again, _ := relaunched.Deferred(ctx); again[0] != pending[0] {
		t.Error("a pending credential is a different *Deferred each time")
	}
	if stored, err := pending[0].Poll(ctx); stored != nil || err != nil {
		t.Fatalf("Poll before a decision = %v, %v", stored, err)
	}
	f.env.Decide(true)
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if stored, err := pending[0].Wait(waitCtx); err != nil || stored.VCT == "" {
		t.Fatalf("Wait = %+v, %v", stored, err)
	}
	if left, _ := relaunched.Deferred(ctx); len(left) != 0 {
		t.Errorf("%d still pending once issued", len(left))
	}
	if f.keys.Len() != 1 {
		t.Errorf("keys held = %d, want the credential's holder key", f.keys.Len())
	}
}

// A deferred credential kept with a Bearer access token, by a wallet
// that took one, isn't polled after a restart by a wallet that doesn't
// (Config.AllowBearerAccessTokens): the token isn't sent, and the
// credential stays pending.
func TestDeferred_BearerTokenRefusedAfterARestart(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{Defer: true})
	ctx := context.Background()
	store := walletflow.NewMemoryDeferredStore()
	deferUntilClosed(t, f, store, walletflow.GrantAuthorizationCode)
	kept, err := store.ListDeferred(ctx)
	if err != nil || len(kept) != 1 {
		t.Fatalf("stored = %+v, %v", kept, err)
	}
	// As a wallet taking Bearer tokens keeps one.
	kept[0].TokenType, kept[0].DPoPKeyID = wallet.TokenTypeBearer, ""
	if err := store.PutDeferred(ctx, kept[0]); err != nil {
		t.Fatal(err)
	}
	relaunched := f.newWalletWith(t, store)
	pending, err := relaunched.Deferred(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("Deferred = %v, %v", pending, err)
	}
	f.env.Decide(true)
	if stored, err := pending[0].Poll(ctx); stored != nil || !errors.Is(err, walletflow.ErrBearerAccessToken) {
		t.Fatalf("Poll = %v, %v; want ErrBearerAccessToken", stored, err)
	}
	if left, _ := relaunched.Deferred(ctx); len(left) != 1 {
		t.Errorf("%d pending; want it kept", len(left))
	}
}

// A deferred credential's DPoP-bound access token is presented only with
// the key it's bound to: when that key is gone, or the record names
// none, the credential isn't polled after a restart. No other key is
// made for it, and it stays pending.
func TestDeferred_DPoPKeyMissingAfterARestart(t *testing.T) {
	ctx := context.Background()
	for _, named := range []bool{true, false} {
		f := newFixture(t, walletflowtest.Options{Defer: true})
		store := walletflow.NewMemoryDeferredStore()
		deferUntilClosed(t, f, store, walletflow.GrantAuthorizationCode)
		kept, err := store.ListDeferred(ctx)
		if err != nil || len(kept) != 1 || kept[0].DPoPKeyID == "" {
			t.Fatalf("stored = %+v, %v; want its DPoP key named", kept, err)
		}
		if err := f.keys.DeleteKey(ctx, kept[0].DPoPKeyID); err != nil {
			t.Fatal(err)
		}
		if !named {
			kept[0].DPoPKeyID = ""
			if err := store.PutDeferred(ctx, kept[0]); err != nil {
				t.Fatal(err)
			}
		}
		relaunched := f.newWalletWith(t, store)
		pending, err := relaunched.Deferred(ctx)
		if err != nil || len(pending) != 1 {
			t.Fatalf("named %v: Deferred = %v, %v", named, pending, err)
		}
		f.env.Decide(true)
		if stored, err := pending[0].Poll(ctx); stored != nil || !errors.Is(err, walletflow.ErrNotFound) {
			t.Errorf("named %v: Poll = %v, %v; want ErrNotFound for its DPoP key", named, stored, err)
		}
		if f.keys.Len() != 1 {
			t.Errorf("named %v: keys held = %d, want the holder key", named, f.keys.Len())
		}
		if left, _ := relaunched.Deferred(ctx); len(left) != 1 {
			t.Errorf("named %v: %d pending; want it kept", named, len(left))
		}
	}
}

// A deferred credential keeps the type it was requested as: polled
// after a restart, when the issuer's configuration now issues another
// type, it's refused (ErrReissueRequired) and not kept.
func TestDeferred_RefusesAnotherTypeAfterARestart(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{Defer: true})
	ctx := context.Background()
	store := walletflow.NewMemoryDeferredStore()
	id := deferUntilClosed(t, f, store, walletflow.GrantAuthorizationCode)
	kept, err := store.ListDeferred(ctx)
	if err != nil || len(kept) != 1 || kept[0].ID != id || kept[0].Format != "dc+sd-jwt" || kept[0].VCT == "" {
		t.Fatalf("stored = %+v, %v; want its type kept", kept, err)
	}
	// As if the issuer had remapped the configuration meanwhile.
	kept[0].VCT = "https://vct.example/loyalty-card"
	if err := store.PutDeferred(ctx, kept[0]); err != nil {
		t.Fatal(err)
	}
	relaunched := f.newWalletWith(t, store)
	pending, err := relaunched.Deferred(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("Deferred = %v, %v", pending, err)
	}
	f.env.Decide(true)
	if stored, err := pending[0].Poll(ctx); stored != nil || !errors.Is(err, walletflow.ErrReissueRequired) {
		t.Fatalf("Poll = %v, %v; want ErrReissueRequired", stored, err)
	}
	if left, _ := relaunched.Deferred(ctx); len(left) != 0 {
		t.Errorf("%d still pending; want it settled", len(left))
	}
	if held, _ := relaunched.Credentials(ctx); len(held) != 0 {
		t.Errorf("credentials = %d; want none kept", len(held))
	}
}

// cappedWallet is a wallet asking for refresh tokens, its pending
// deferred credentials kept in deferred and bounded at perIssuer from
// one issuer and total in all.
func (f fixture) cappedWallet(t *testing.T, deferred walletflow.DeferredStore, perIssuer, total int) *walletflow.Wallet {
	t.Helper()
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		Development: true, RequestRefresh: true, MaxPendingDeferredPerIssuer: perIssuer, MaxPendingDeferred: total,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Deferred: deferred, Grants: walletflow.NewMemoryGrantStore()})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A wallet takes no offer from an issuer with as many deferred
// credentials pending as Config.MaxPendingDeferredPerIssuer, nor from
// any while it has Config.MaxPendingDeferred pending in all, and
// refreshes none of the issuer's credentials then: ErrTooManyDeferred.
// Zero means DefaultMaxPendingDeferredPerIssuer and
// DefaultMaxPendingDeferred. Nothing is lost: once the pending ones are
// gone, the refresh is taken. A pending one whose access token has
// expired counts until it leaves the store.
func TestStartIssuance_TooManyDeferred(t *testing.T) {
	const other = "https://other-issuer.example"
	for name, c := range map[string]struct {
		perIssuer, total      int
		fromIssuer, fromOther int
		// tokenExpiry is when each pending one's access token expires,
		// from now: zero for one the Token Response gave no expiry.
		tokenExpiry time.Duration
		refused     bool
	}{
		"under the bound per issuer":   {perIssuer: 2, fromIssuer: 1},
		"at the bound per issuer":      {perIssuer: 2, fromIssuer: 2, refused: true},
		"another issuer at its bound":  {perIssuer: 2, fromOther: 2},
		"at the bound in all":          {total: 3, fromIssuer: 1, fromOther: 2, refused: true},
		"under the default per issuer": {fromIssuer: walletflow.DefaultMaxPendingDeferredPerIssuer - 1},
		"at the default per issuer":    {fromIssuer: walletflow.DefaultMaxPendingDeferredPerIssuer, refused: true},
		"at the default in all":        {fromOther: walletflow.DefaultMaxPendingDeferred, refused: true},
		"tokens still valid count":     {perIssuer: 2, fromIssuer: 2, tokenExpiry: time.Hour, refused: true},
		"expired tokens count":         {perIssuer: 2, fromIssuer: 2, tokenExpiry: -time.Second, refused: true},
		"expired tokens count in all":  {total: 3, fromIssuer: 1, fromOther: 2, tokenExpiry: -time.Second, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{})
			ctx := context.Background()
			store := walletflow.NewMemoryDeferredStore()
			w := f.cappedWallet(t, store, c.perIssuer, c.total)
			held := receive(t, f, w, walletflowtest.SDJWTConfigurationID)[0]
			var expiresAt time.Time
			if c.tokenExpiry != 0 {
				expiresAt = time.Now().Add(c.tokenExpiry)
			}
			for issuer, n := range map[string]int{f.env.IssuerURL: c.fromIssuer, other: c.fromOther} {
				for i := range n {
					if err := store.PutDeferred(ctx, walletflow.PendingDeferred{ID: issuer + "#" + strconv.Itoa(i), CredentialIssuer: issuer, AccessTokenExpiresAt: expiresAt}); err != nil {
						t.Fatal(err)
					}
				}
			}
			s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
			if err == nil {
				_ = s.Close(ctx)
			}
			_, _, refreshErr := w.RefreshCredential(ctx, held.ID)
			if refused := errors.Is(err, walletflow.ErrTooManyDeferred); refused != c.refused || !refused && err != nil {
				t.Fatalf("StartIssuance = %v, want refused %t", err, c.refused)
			}
			if refused := errors.Is(refreshErr, walletflow.ErrTooManyDeferred); refused != c.refused || !refused && refreshErr != nil {
				t.Fatalf("RefreshCredential = %v, want refused %t", refreshErr, c.refused)
			}
			if !c.refused {
				return
			}
			pending, err := store.ListDeferred(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range pending {
				if err := store.DeleteDeferred(ctx, p.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := w.RefreshCredential(ctx, held.ID); err != nil {
				t.Errorf("RefreshCredential once none is pending = %v", err)
			}
		})
	}
}

// A credential the issuer deferred counts: with one pending from it and
// a bound of one, its next offer is refused, the pending one is still
// issued, and then the issuer's offers are taken again.
func TestStartIssuance_TakesOffersOnceDeferredSettle(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{Defer: true})
	ctx := context.Background()
	store := walletflow.NewMemoryDeferredStore()
	deferUntilClosed(t, f, store, walletflow.GrantAuthorizationCode)
	w := f.cappedWallet(t, store, 1, 0)
	offer := f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID)
	if _, err := w.StartIssuance(ctx, offer); !errors.Is(err, walletflow.ErrTooManyDeferred) {
		t.Fatalf("StartIssuance with one pending = %v, want ErrTooManyDeferred", err)
	}
	pending, err := w.Deferred(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("Deferred = %v, %v", pending, err)
	}
	if _, err := waitIssued(t, f, pending[0]); err != nil {
		t.Fatalf("the pending credential, once issued: %v", err)
	}
	s, err := w.StartIssuance(ctx, offer)
	if err != nil {
		t.Fatalf("StartIssuance once it's issued = %v", err)
	}
	_ = s.Close(ctx)
}

// newWalletAuthorizing is a wallet keeping its authorizations in auth,
// on clock.
func (f fixture) newWalletAuthorizing(t *testing.T, auth walletflow.AuthorizationStore, clock oid4vci.Clock) *walletflow.Wallet {
	t.Helper()
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Authorizations: auth, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// beginThenQuit begins an authorization on a wallet over auth and
// "quits" — the Issuance is dropped, unclosed — returning the issuer's
// redirect back, as the browser would deliver it to a relaunched app.
func beginThenQuit(t *testing.T, f fixture, auth walletflow.AuthorizationStore) string {
	t.Helper()
	ctx := context.Background()
	w := f.newWalletAuthorizing(t, auth, nil)
	s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	authURL, err := s.BeginAuthorization(ctx)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := f.env.Approve(ctx, authURL)
	if err != nil {
		t.Fatal(err)
	}
	return redirect
}

// The redirect completes an authorization begun before the app quit: a
// new Wallet over the same stores resumes it, with the same keys, and
// receives the credential. The redirect can't be used again.
func TestResumeIssuance(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	auth := walletflow.NewMemoryAuthorizationStore()
	redirect := beginThenQuit(t, f, auth)

	relaunched := f.newWalletAuthorizing(t, auth, nil)
	if inUse, err := relaunched.KeysInUse(ctx); err != nil || len(inUse) != 2 {
		t.Errorf("KeysInUse = %v, %v; want the authorization's instance and DPoP keys", inUse, err)
	}
	s, err := relaunched.ResumeIssuance(ctx, redirect)
	if err != nil {
		t.Fatalf("ResumeIssuance: %v", err)
	}
	if s.Offer().Grant != walletflow.GrantAuthorizationCode || len(s.Offer().Credentials) != 1 {
		t.Errorf("resumed offer = %+v", s.Offer())
	}
	result, err := s.RequestCredentials(ctx)
	if err != nil || len(result.Credentials) != 1 {
		t.Fatalf("RequestCredentials = %+v, %v", result, err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if f.keys.Len() != 1 {
		t.Errorf("keys held = %d, want the credential's holder key", f.keys.Len())
	}
	if _, err := relaunched.ResumeIssuance(ctx, redirect); !errors.Is(err, walletflow.ErrNoAuthorization) {
		t.Errorf("the redirect again = %v, want ErrNoAuthorization", err)
	}
	if _, err := relaunched.ResumeIssuance(ctx, "org.example.wallet:/cb?code=x&state=not-ours"); !errors.Is(err, walletflow.ErrNoAuthorization) {
		t.Errorf("an unknown state = %v, want ErrNoAuthorization", err)
	}
}

// An authorization older than its session's lifetime can't be resumed,
// and is forgotten with its keys.
func TestResumeIssuance_Expired(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	auth := walletflow.NewMemoryAuthorizationStore()
	redirect := beginThenQuit(t, f, auth)
	later := oid4vci.ClockFunc(func() time.Time { return time.Now().Add(time.Hour) })
	relaunched := f.newWalletAuthorizing(t, auth, later)
	if _, err := relaunched.ResumeIssuance(ctx, redirect); !errors.Is(err, walletflow.ErrNoAuthorization) {
		t.Fatalf("ResumeIssuance after expiry = %v, want ErrNoAuthorization", err)
	}
	if f.keys.Len() != 0 {
		t.Errorf("keys held = %d, want none", f.keys.Len())
	}
}

// Closing an issuance mid-authorization forgets the authorization.
func TestClose_ForgetsAnAuthorization(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	auth := walletflow.NewMemoryAuthorizationStore()
	w := f.newWalletAuthorizing(t, auth, nil)
	s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginAuthorization(ctx); err != nil {
		t.Fatal(err)
	}
	if all, _ := auth.ListAuthorizations(ctx); len(all) != 1 {
		t.Fatalf("%d authorizations kept after BeginAuthorization, want 1", len(all))
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if all, _ := auth.ListAuthorizations(ctx); len(all) != 0 || f.keys.Len() != 0 {
		t.Errorf("after Close: %d authorizations, %d keys; want none", len(all), f.keys.Len())
	}
}

// Abandoning a deferred credential forgets it and deletes its keys.
func TestDeferred_Abandon(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{Defer: true})
	ctx := context.Background()
	store := walletflow.NewMemoryDeferredStore()
	deferUntilClosed(t, f, store, walletflow.GrantAuthorizationCode)
	w := f.newWalletWith(t, store)
	pending, err := w.Deferred(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("Deferred = %v, %v", pending, err)
	}
	if err := pending[0].Abandon(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pending[0].Abandon(ctx); err != nil {
		t.Errorf("second Abandon: %v", err)
	}
	if _, err := pending[0].Poll(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("Poll once abandoned = %v, want ErrWrongStep", err)
	}
	if left, _ := w.Deferred(ctx); len(left) != 0 || f.keys.Len() != 0 {
		t.Errorf("after Abandon: %d pending, %d keys; want none", len(left), f.keys.Len())
	}
}

func TestIssuance_RefusesACredentialFromAnUntrustedIssuer(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	other := newEnv(t, walletflowtest.Options{})
	w := f.newWallet(t, other.IssuerRoots)
	ctx := context.Background()
	s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	authorize(t, f, s)
	if _, err := s.RequestCredentials(ctx); err == nil {
		t.Fatal("a credential from an untrusted issuer was accepted")
	}
	_ = s.Close(ctx)
	if held, _ := w.Credentials(ctx); len(held) != 0 {
		t.Errorf("stored %d credentials", len(held))
	}
	if f.keys.Len() != 0 {
		t.Errorf("keys held = %d, want 0", f.keys.Len())
	}
	if got := f.env.Notifications(); len(got) != 1 || got[0] != oid4vci.NotificationEventCredentialFailure {
		t.Errorf("notifications = %v", got)
	}
}

func TestIssuance_AuthorizationDenied(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(ctx) }()
	authURL, err := s.BeginAuthorization(ctx)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := f.env.Approve(ctx, authURL)
	if err != nil {
		t.Fatal(err)
	}
	// The same redirect, but with the holder declining.
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Del("code")
	q.Set("error", "access_denied")
	err = s.CompleteAuthorization(ctx, q.Encode())
	var denied *walletflow.AuthorizationDeniedError
	if !errors.As(err, &denied) || denied.Code != "access_denied" {
		t.Fatalf("CompleteAuthorization = %v, want access_denied", err)
	}
	if _, err := s.RequestCredentials(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("RequestCredentials after denial = %v, want ErrWrongStep", err)
	}
}

func TestIssuance_StepsOutOfTurn(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	s, err := f.w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAuthorization(ctx, "code=x"); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("CompleteAuthorization first = %v", err)
	}
	if err := s.RedeemPreAuthorizedCode(ctx, ""); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("RedeemPreAuthorizedCode on an authorization code offer = %v", err)
	}
	if _, err := s.RequestCredentials(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("RequestCredentials first = %v", err)
	}
	authorize(t, f, s)
	if _, err := s.BeginAuthorization(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("BeginAuthorization twice = %v", err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RequestCredentials(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("RequestCredentials after Close = %v", err)
	}
}

func TestNew_RequiresConfiguration(t *testing.T) {
	deps := walletflow.Dependencies{
		Keys: walletflow.NewMemoryKeyStore(), Credentials: walletflow.NewMemoryCredentialStore(), Provider: &walletflowtest.Provider{},
	}
	good := walletflow.Config{ClientID: "c", RedirectURI: "https://wallet.example/cb", CredentialIssuers: []string{"https://issuer.example"}, IssuerRoots: x509.NewCertPool(), Development: true}
	if _, err := walletflow.New(good, deps); err != nil {
		t.Fatalf("New(development config) = %v", err)
	}
	// In production, memory keys and stores are refused when the wallet
	// is made, not when a holder first tries to receive a credential.
	production := good
	production.Development = false
	if _, err := walletflow.New(production, deps); err == nil {
		t.Error("New(production config over memory stores) succeeded")
	}
	for name, d := range map[string]walletflow.Dependencies{
		"no key store": {Credentials: deps.Credentials},
		"no store":     {Keys: deps.Keys},
	} {
		if _, err := walletflow.New(good, d); err == nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
	// A wallet that only presents needs none of issuance's settings,
	// which StartIssuance asks for: the issuer roots always, and under
	// ProfileHAIP a Wallet Provider and client_id too. What a grant
	// needs beyond them is asked for once the offer's grant is known.
	haip := func(c *walletflow.Config) { c.IssuanceProfile = walletflow.ProfileHAIP }
	for name, mutate := range map[string]func(*walletflow.Config, *walletflow.Dependencies){
		"no issuer roots":          func(c *walletflow.Config, _ *walletflow.Dependencies) { c.IssuerRoots = nil },
		"HAIP without a client_id": func(c *walletflow.Config, _ *walletflow.Dependencies) { haip(c); c.ClientID = "" },
		"HAIP without a provider":  func(c *walletflow.Config, d *walletflow.Dependencies) { haip(c); d.Provider = nil },
	} {
		c, d := good, deps
		mutate(&c, &d)
		w, err := walletflow.New(c, d)
		if err != nil {
			t.Fatalf("%s: New = %v", name, err)
		}
		if _, err := w.StartIssuance(context.Background(), "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Fo"); err == nil || !strings.Contains(err.Error(), "required to receive") {
			t.Errorf("%s: StartIssuance = %v", name, err)
		}
	}
}

// failingProvider refuses every attestation.
type failingProvider struct{}

func (failingProvider) WalletAttestation(context.Context, string, crypto.PublicKey) (string, error) {
	return "", errors.New("no")
}

func (failingProvider) KeyAttestation(context.Context, crypto.PublicKey, []*ecdsa.PublicKey, string) (string, error) {
	return "", errors.New("no")
}

// p384Keys hands out P-384 keys, which walletflow refuses.
type p384Keys struct{ *walletflow.MemoryKeyStore }

type p384Key struct{ *ecdsa.PrivateKey }

func (p384Key) ID() string { return "p384" }

func (p384Keys) NewKey(context.Context, walletflow.KeyPurpose) (walletflow.Key, error) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return p384Key{k}, err
}

func TestIssuance_PlatformFailures(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	ctx := context.Background()
	for name, deps := range map[string]walletflow.Dependencies{
		"provider refuses": {Keys: f.keys, Credentials: f.store, Provider: failingProvider{}, HTTP: f.env.HTTP},
		"not a P-256 key":  {Keys: p384Keys{walletflow.NewMemoryKeyStore()}, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP},
	} {
		w, err := walletflow.New(walletflow.Config{
			ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
		}, deps)
		if err != nil {
			t.Fatal(err)
		}
		s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.BeginAuthorization(ctx); err == nil {
			t.Errorf("%s: BeginAuthorization succeeded", name)
		}
		_ = s.Close(ctx)
	}
	if _, err := f.w.StartIssuance(ctx, "openid-credential-offer://?credential_offer_uri=https%3A%2F%2F127.0.0.1%3A1%2Fnone"); err == nil {
		t.Error("StartIssuance with an unreachable offer succeeded")
	}
}

func TestAuthorizationDeniedError(t *testing.T) {
	for _, tc := range []struct {
		err  walletflow.AuthorizationDeniedError
		want string
	}{
		{walletflow.AuthorizationDeniedError{Code: "access_denied"}, "walletflow: authorization denied: access_denied"},
		{walletflow.AuthorizationDeniedError{Code: "access_denied", Description: "no"}, "walletflow: authorization denied: access_denied: no"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
	}
}

// TestIssuance_RefusesAnOfferNamingAnotherAuthorizationServer: someone
// holding a victim's pre-authorized code builds an offer naming the real
// issuer but their own Authorization Server, to have the wallet send
// them the code and the holder's PIN. The offer is refused before the
// holder is shown it, and that server hears nothing.
func TestIssuance_RefusesAnOfferNamingAnotherAuthorizationServer(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	var hits atomic.Int32
	evil := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer evil.Close()

	genuine, err := url.Parse(f.env.PreAuthorizedOffer(t, "493536", walletflowtest.SDJWTConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	var offer map[string]any
	if err := json.Unmarshal([]byte(genuine.Query().Get("credential_offer")), &offer); err != nil {
		t.Fatal(err)
	}
	grants := offer["grants"].(map[string]any)
	grants["urn:ietf:params:oauth:grant-type:pre-authorized_code"].(map[string]any)["authorization_server"] = evil.URL
	raw, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	forged := "openid-credential-offer://?" + url.Values{"credential_offer": {string(raw)}}.Encode()

	if _, err := f.w.StartIssuance(context.Background(), forged); err == nil || !strings.Contains(err.Error(), "names authorization server") {
		t.Fatalf("StartIssuance = %v, want the offer refused", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the offer's authorization server got %d requests", n)
	}
	if f.keys.Len() != 0 {
		t.Errorf("keys held = %d, want none", f.keys.Len())
	}
}

// flakyProvider fails its n-th Key Attestation, once.
type flakyProvider struct {
	walletflow.WalletProvider
	failAt int
	calls  atomic.Int32
}

func (p *flakyProvider) KeyAttestation(ctx context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	if int(p.calls.Add(1)) == p.failAt {
		return "", errors.New("the Wallet Provider is unavailable")
	}
	return p.WalletProvider.KeyAttestation(ctx, instanceKey, keys, nonce)
}

// TestIssuance_RequestCredentialsRetries: a request failing partway
// returns what was obtained with the error, and a retry requests only the
// rest, returning everything.
func TestIssuance_RequestCredentialsRetries(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	provider := &flakyProvider{WalletProvider: f.env.Provider, failAt: 2}
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := w.StartIssuance(ctx, f.env.AuthorizationCodeOffer(t, walletflowtest.SDJWTConfigurationID, walletflowtest.MdocConfigurationID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close(ctx) }()
	authorize(t, f, s)

	first, err := s.RequestCredentials(ctx)
	if err == nil || len(first.Credentials) != 1 {
		t.Fatalf("first RequestCredentials = %d credentials, %v; want 1 and an error", len(first.Credentials), err)
	}
	second, err := s.RequestCredentials(ctx)
	if err != nil || len(second.Credentials) != 2 {
		t.Fatalf("retry = %d credentials, %v; want both", len(second.Credentials), err)
	}
	if second.Credentials[0].ID != first.Credentials[0].ID {
		t.Error("the retry requested the first credential again")
	}
	if held, _ := w.Credentials(ctx); len(held) != 2 {
		t.Errorf("stored %d credentials, want 2", len(held))
	}
	if _, err := s.RequestCredentials(ctx); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("RequestCredentials after success = %v, want ErrWrongStep", err)
	}
}

// countingTransport counts the requests for a path.
type countingTransport struct {
	next  http.RoundTripper
	path  string
	count atomic.Int32
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasPrefix(r.URL.Path, c.path) {
		c.count.Add(1)
	}
	return c.next.RoundTrip(r)
}

// An issuance fetches its Authorization Server's metadata once: the
// client it builds uses the metadata the grant was planned with.
func TestIssuance_FetchesASMetadataOnce(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	next := f.env.HTTP.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	counter := &countingTransport{next: next, path: "/.well-known/oauth-authorization-server"}
	httpClient := *f.env.HTTP
	httpClient.Transport = counter
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots, Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: &httpClient})
	if err != nil {
		t.Fatal(err)
	}
	receive(t, f, w, walletflowtest.SDJWTConfigurationID)
	if got := counter.count.Load(); got != 1 {
		t.Errorf("authorization server metadata fetched %d times, want once", got)
	}
}
