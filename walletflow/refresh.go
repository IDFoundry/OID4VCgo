package walletflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// RefreshGrant is what an issuance keeps to refresh its credentials
// later without the holder signing in (OpenID4VCI 1.0 §14.5): the
// refresh token the Authorization Server issued, and how the wallet
// authenticated when it did, which every refresh must do again. With a
// Wallet Attestation that's the wallet instance key the attestation was
// bound to (draft-ietf-oauth-attestation-based-client-auth-07 §10.3);
// with no client authentication, a public client's refresh token is
// bound to the DPoP key instead (RFC 9449 §5). It's a secret, like a
// credential.
type RefreshGrant struct {
	ID string
	// CredentialIssuer and AuthorizationServer are where the credentials
	// came from, and where the refresh token is redeemed.
	CredentialIssuer    string
	AuthorizationServer string
	// ConfigurationID is a credential configuration the grant was for:
	// what revoking it checks the issuer still names its Authorization
	// Server for, once no credential does. Empty for a grant stored
	// before it was kept, which is then forgotten without revoking.
	ConfigurationID string
	RefreshToken    fapi.Secret
	// InstanceKeyID names the wallet instance key, kept in the KeyStore
	// while the grant is: a ClientAuth "attestation" grant's.
	InstanceKeyID string
	CreatedAt     time.Time
	// ClientAuth is how the refresh authenticates: GrantAuthAttestation,
	// the empty value, with a Wallet Attestation bound to InstanceKeyID;
	// GrantAuthNone with none. Empty for a grant stored before it was
	// kept: those all authenticated with a Wallet Attestation.
	ClientAuth GrantAuth
	// DPoPKeyID names the DPoP key a GrantAuthNone grant's refresh token
	// may be bound to — the key of the token request that obtained it,
	// whatever the access tokens' TokenType — kept in the KeyStore while
	// the grant is.
	DPoPKeyID string
	// TokenType is the access tokens' type: "" for DPoP (and every grant
	// stored before it was kept), or "Bearer" (wallet.TokenTypeBearer).
	TokenType string

	// Redemption identifies the refresh redeeming RefreshToken, and
	// RedemptionExpiresAt when its claim lapses: while one is under way,
	// no other Wallet sharing the GrantStore redeems the token, which an
	// Authorization Server that rotates refresh tokens would take for a
	// replay. "" and zero when none is. They're walletflow's own.
	Redemption          string
	RedemptionExpiresAt time.Time
}

// GrantAuth is how a refresh grant's refreshes authenticate.
type GrantAuth string

const (
	// GrantAuthAttestation authenticates with a Wallet Attestation bound
	// to RefreshGrant.InstanceKeyID. It's the empty value.
	GrantAuthAttestation GrantAuth = ""
	// GrantAuthNone authenticates no client: the refresh token is held
	// to RefreshGrant.DPoPKeyID instead.
	GrantAuthNone GrantAuth = "none"
)

// keyIDs are the keys g keeps in the KeyStore.
func (g RefreshGrant) keyIDs() []string {
	if g.ClientAuth == GrantAuthNone {
		return []string{g.DPoPKeyID}
	}
	return []string{g.InstanceKeyID}
}

// GrantStore keeps refresh grants. Several Wallets — in several
// processes — may share one: walletflow changes a stored grant only
// through UpdateGrant, which the store makes atomic across all of them,
// to claim a refresh token before redeeming it. Replicas must keep their
// clocks synchronized well within the 15-second redemption margin. A refresh token is a
// secret: outside Development, New refuses a store that doesn't declare
// it seals its records (sealing.Store), as for the CredentialStore,
// unless Config.UnsealedStores accepts it.
type GrantStore interface {
	// PutGrant stores g, replacing any with its ID.
	PutGrant(ctx context.Context, g RefreshGrant) error
	// GetGrant returns the one id names, or an error wrapping
	// ErrNotFound.
	GetGrant(ctx context.Context, id string) (RefreshGrant, error)
	// UpdateGrant loads the one id names, calls fn on it, and stores the
	// result, atomically, as CredentialStore.Update does a credential:
	// an error wrapping ErrNotFound for one the store doesn't hold; fn's
	// error aborts, storing nothing, and is returned; fn may be called
	// again on the grant as it is then, and never changes its ID.
	UpdateGrant(ctx context.Context, id string, fn func(*RefreshGrant) error) error
	// ListGrants returns every one.
	ListGrants(ctx context.Context) ([]RefreshGrant, error)
	// DeleteGrant deletes the one id names; deleting one that doesn't
	// exist isn't an error.
	DeleteGrant(ctx context.Context, id string) error
	// Durable reports whether what's stored survives a restart.
	Durable() bool
}

// MemoryGrantStore is a GrantStore in memory, for development and
// tests: not Durable.
type MemoryGrantStore struct {
	mu     sync.Mutex
	grants map[string]RefreshGrant
}

// NewMemoryGrantStore returns an empty MemoryGrantStore.
func NewMemoryGrantStore() *MemoryGrantStore {
	return &MemoryGrantStore{grants: map[string]RefreshGrant{}}
}

// PutGrant implements GrantStore.
func (s *MemoryGrantStore) PutGrant(_ context.Context, g RefreshGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[g.ID] = g
	return nil
}

// GetGrant implements GrantStore.
func (s *MemoryGrantStore) GetGrant(_ context.Context, id string) (RefreshGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return RefreshGrant{}, fmt.Errorf("walletflow: refresh grant %q: %w", id, ErrNotFound)
	}
	return g, nil
}

// UpdateGrant implements GrantStore, calling fn once.
func (s *MemoryGrantStore) UpdateGrant(_ context.Context, id string, fn func(*RefreshGrant) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return updateRecord(s.grants, id, "refresh grant", func(g RefreshGrant) RefreshGrant { return g }, func(g RefreshGrant) string { return g.ID }, fn)
}

// ListGrants implements GrantStore.
func (s *MemoryGrantStore) ListGrants(context.Context) ([]RefreshGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RefreshGrant, 0, len(s.grants))
	for _, g := range s.grants {
		out = append(out, g)
	}
	return out, nil
}

// DeleteGrant implements GrantStore.
func (s *MemoryGrantStore) DeleteGrant(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.grants, id)
	return nil
}

// Durable implements GrantStore.
func (s *MemoryGrantStore) Durable() bool { return false }

// offlineAccess is the scope that asks the Authorization Server for a
// refresh token.
const offlineAccess = "offline_access"

// grantFor returns the ID of the issuance's refresh grant, choosing it
// the first time: "" when the issuance has no refresh token. The grant
// itself is stored once a credential naming it is (storeGrant).
func (s *Issuance) grantFor() (string, error) {
	if s.grantID != "" || s.refreshToken.Reveal() == "" {
		return s.grantID, nil
	}
	id, err := randomID(s.w.deps.Random)
	if err != nil {
		return "", err
	}
	s.grantID = id
	// In use while the issuance is open, whatever happens to the
	// credentials it has stored so far.
	s.w.holdGrant(id, true)
	return id, nil
}

// storeGrant stores the issuance's refresh grant once a credential
// naming it is stored, and keeps the instance key with it. It's best
// effort: without it, the credential can't be refreshed
// (ErrReissueRequired).
func (s *Issuance) storeGrant(ctx context.Context) {
	if s.grantID == "" || s.grantStored {
		return
	}
	g := RefreshGrant{
		ID: s.grantID, CredentialIssuer: s.offer.CredentialIssuer, AuthorizationServer: s.authorizationServer,
		ConfigurationID: s.offer.CredentialConfigurationIDs[0],
		RefreshToken:    s.refreshToken, CreatedAt: s.w.deps.Clock.Now().UTC(),
	}
	if s.tokenType == wallet.TokenTypeBearer {
		g.TokenType = wallet.TokenTypeBearer
	}
	if s.auth == clientAuthAttestation {
		g.InstanceKeyID = s.instanceKey.ID()
	} else {
		// Kept even with a Bearer access token: the token request sent a
		// DPoP proof, and the server may have bound the refresh token to
		// its key all the same (RFC 9449 §5).
		g.ClientAuth, g.DPoPKeyID = GrantAuthNone, s.dpopKey.ID()
	}
	if err := s.w.deps.Grants.PutGrant(ctx, g); err == nil {
		s.grantStored = true
	}
}

// grantLock serializes the refreshes of one grant; users counts the
// refreshes holding or waiting for it, and the last to unlock it drops
// it from Wallet.grantLocks.
type grantLock struct {
	sync.Mutex
	users int
}

// lockGrant serializes refreshes with grant id, and returns the unlock.
func (w *Wallet) lockGrant(id string) func() {
	w.grantMu.Lock()
	m, ok := w.grantLocks[id]
	if !ok {
		m = &grantLock{}
		w.grantLocks[id] = m
	}
	m.users++
	w.grantMu.Unlock()
	m.Lock()
	return func() {
		m.Unlock()
		w.grantMu.Lock()
		defer w.grantMu.Unlock()
		if m.users--; m.users == 0 {
			delete(w.grantLocks, id)
		}
	}
}

// RefreshCredential replaces the copies of the credential id names with
// a fresh batch, without the holder signing in (OpenID4VCI 1.0 §14.5):
// it redeems the refresh token its issuance kept (Config.RequestRefresh),
// with the same wallet instance key, and requests the credential again,
// each copy bound to a new holder key, proved as at issuance: a KeyStore
// requiring user presence for holder keys asks the holder then. The
// credential keeps its ID; the old copies, and their holder keys, are
// gone. Use it when CopiesLeft runs low, so each presentation can still
// use a copy no Verifier has seen.
//
// It returns an error wrapping ErrReissueRequired when the credential
// can't be refreshed: it came without a refresh token, the
// Authorization Server no longer accepts it (invalid_grant), the Wallet
// Provider no longer attests the grant's instance key (its evidence
// expired, or the wallet registered again as a new instance; the grant
// is forgotten too), or the wallet can't ask for the same Credential
// Dataset again: its grant covers several of its configuration, and the
// token no longer grants its credential_identifier, or which one it
// holds wasn't kept. Receive it again from a new Credential Offer then.
// A credential whose issuer Config.CredentialIssuers no longer lists is
// refused, wrapping ErrUntrustedIssuer, and kept with its grant; so is
// one whose issuer has Config.MaxPendingDeferredPerIssuer deferred
// credentials pending, or while the wallet has Config.MaxPendingDeferred
// in all, wrapping ErrTooManyDeferred.
//
// If the issuer defers the new credential, the old one stays as it is
// and the Deferred is returned to poll: once settled, its credential
// replaces the old one, as a refresh does, keeping the grant — unless
// the old one was deleted meanwhile, when it isn't kept.
func (w *Wallet) RefreshCredential(ctx context.Context, id string) (StoredCredential, *Deferred, error) {
	if err := w.checkIssuance(); err != nil {
		return StoredCredential{}, nil, err
	}
	old, err := w.deps.Credentials.Get(ctx, id)
	if err != nil {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: %w", err)
	}
	// Before its grant is claimed: an issuer the Config no longer lists
	// leaves the credential and its grant as they are.
	if err := w.checkCredentialIssuer(old.CredentialIssuer); err != nil {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: %w", err)
	}
	if old.GrantID == "" {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: it came without a refresh token: %w", ErrReissueRequired)
	}
	// The refresh may be deferred too.
	if err := w.checkPendingDeferred(ctx, old.CredentialIssuer, nil); err != nil {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: %w", err)
	}
	// One refresh with a grant at a time: an Authorization Server that
	// rotates refresh tokens refuses the old one once the new is issued.
	// Here they wait their turn; in another Wallet sharing the
	// GrantStore, they find the grant claimed (ErrRefreshInProgress).
	defer w.lockGrant(old.GrantID)()
	g, grantKey, err := w.loadGrant(ctx, old)
	if err != nil {
		return StoredCredential{}, nil, err
	}
	defer w.releaseGrant(context.WithoutCancel(ctx), g)
	metadata, err := w.planGrant(ctx, g, old.ConfigurationID)
	if err != nil {
		return StoredCredential{}, nil, err
	}
	// The issuer may have changed since the credential was received: a
	// HAIP wallet refreshes only from an issuer that still follows HAIP.
	if err := w.checkProfile(metadata, []string{old.ConfigurationID}); err != nil {
		return StoredCredential{}, nil, err
	}
	// Nor one that no longer binds it to a key the wallet can hold.
	conf, ok := metadata.CredentialConfigurationsSupported[old.ConfigurationID]
	if !ok {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: the issuer no longer offers it: %w", ErrReissueRequired)
	}
	if err := checkBindable(conf); err != nil {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: %w: %w", ErrReissueRequired, err)
	}
	// Nor one that now issues another kind of credential under the same
	// configuration: a refresh is the same credential, updated (§14.5),
	// and the holder agreed to this one's type.
	if got, want := typeOf(conf), (credentialType{Format: old.Format, VCT: old.VCT, DocType: old.DocType}); got != want {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: refresh credential: the configuration now issues %s, not %s: %w", got, want, ErrReissueRequired)
	}
	s := &Issuance{
		w: w, metadata: metadata, grantID: g.ID, grantStored: true, replace: old.ID, grant: GrantAuthorizationCode,
		authorizationServer: g.AuthorizationServer,
		offer:               oid4vci.CredentialOffer{CredentialIssuer: old.CredentialIssuer, CredentialConfigurationIDs: []string{old.ConfigurationID}},
	}
	if g.ClientAuth == GrantAuthNone {
		s.auth, s.dpopKey = clientAuthNone, grantKey
	} else {
		s.auth, s.instanceKey = clientAuthAttestation, grantKey
	}
	defer s.endRefresh(context.WithoutCancel(ctx))
	if err := s.redeemGrant(ctx, g); err != nil {
		return StoredCredential{}, nil, err
	}
	requestEnc, responseEnc, err := wallet.EncryptionFromMetadata(metadata)
	if err != nil {
		return StoredCredential{}, nil, fmt.Errorf("walletflow: %w", err)
	}
	identifier, err := w.refreshIdentifier(ctx, old, s.identifiers[old.ConfigurationID])
	if err != nil {
		return StoredCredential{}, nil, err
	}
	stored, deferred, err := s.request(ctx, old.ConfigurationID, identifier, requestEnc, responseEnc)
	if err != nil {
		// The Wallet Provider call it makes for the grant's instance key
		// is the Key Attestation of the new holder keys, after the
		// refresh's Wallet Attestation attested that key.
		return StoredCredential{}, nil, w.retiredInstanceKey(ctx, g, err, atKeyAttestation)
	}
	if deferred != nil {
		return old, deferred, nil
	}
	return stored, nil, nil
}

// refreshIdentifier is the credential_identifier a refresh of old asks
// for, of granted, those the refreshed token granted for its
// configuration; "" to ask by the configuration, where the token granted
// none (OpenID4VCI 1.0 §8.2). One grant may cover several Credential
// Datasets of a configuration (§6.2), each stored as its own credential:
// a refresh asks for the dataset old holds, and never guesses, as
// asking for another would replace old with it. It's ErrReissueRequired
// when the token no longer grants old's dataset, or when the wallet
// can't tell which dataset old holds: it was stored before its
// credential_identifier was kept, or the token names none, and the grant
// issued more than one.
func (w *Wallet) refreshIdentifier(ctx context.Context, old StoredCredential, granted []string) (string, error) {
	if old.CredentialIdentifier != "" && len(granted) > 0 {
		if !slices.Contains(granted, old.CredentialIdentifier) {
			return "", fmt.Errorf("walletflow: refresh credential: the refreshed token no longer grants its credential_identifier: %w", ErrReissueRequired)
		}
		return old.CredentialIdentifier, nil
	}
	ambiguous := len(granted) > 1
	if !ambiguous {
		var err error
		if ambiguous, err = w.sharesGrant(ctx, old); err != nil {
			return "", fmt.Errorf("walletflow: refresh credential: %w", err)
		}
	}
	switch {
	case ambiguous:
		return "", fmt.Errorf("walletflow: refresh credential: its grant covers several credentials of its configuration, and which it is wasn't kept: %w", ErrReissueRequired)
	case len(granted) == 1:
		return granted[0], nil
	}
	return "", nil
}

// sharesGrant reports whether another stored credential has c's grant
// and configuration: another Credential Dataset its issuance obtained.
func (w *Wallet) sharesGrant(ctx context.Context, c StoredCredential) (bool, error) {
	all, err := w.deps.Credentials.List(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(all, func(o StoredCredential) bool {
		return o.ID != c.ID && o.GrantID == c.GrantID && o.ConfigurationID == c.ConfigurationID
	}), nil
}

// loadGrant is the refresh grant of credential c, with the key its
// refreshes need — its instance key, or for a GrantAuthNone grant its
// DPoP key, nil for a Bearer one: ErrReissueRequired when either is
// gone, or the grant is another issuer's, and ErrProfileViolation for
// one ProfileHAIP doesn't allow. It returns the grant claimed for this
// refresh (claimGrant), to release once done (releaseGrant). Called with
// the grant's lock held.
func (w *Wallet) loadGrant(ctx context.Context, c StoredCredential) (RefreshGrant, Key, error) {
	g, err := w.claimGrant(ctx, c.GrantID)
	if errors.Is(err, ErrNotFound) {
		return RefreshGrant{}, nil, fmt.Errorf("walletflow: refresh credential: its refresh grant is gone: %w", ErrReissueRequired)
	}
	if err != nil {
		return RefreshGrant{}, nil, fmt.Errorf("walletflow: refresh credential: %w", err)
	}
	key, err := w.checkGrant(ctx, c, g)
	if err != nil {
		w.releaseGrant(context.WithoutCancel(ctx), g)
		return RefreshGrant{}, nil, err
	}
	return g, key, nil
}

// checkGrant checks g, credential c's refresh grant, as loadGrant
// does, and returns the key its refreshes need.
func (w *Wallet) checkGrant(ctx context.Context, c StoredCredential, g RefreshGrant) (Key, error) {
	if g.CredentialIssuer != c.CredentialIssuer {
		return nil, fmt.Errorf("walletflow: refresh credential: its refresh grant is another issuer's: %w", ErrReissueRequired)
	}
	if w.cfg.IssuanceProfile == ProfileHAIP && (g.ClientAuth == GrantAuthNone || g.TokenType == wallet.TokenTypeBearer) {
		return nil, fmt.Errorf("walletflow: refresh credential: %w: its grant authenticates no client, or isn't DPoP-bound", ErrProfileViolation)
	}
	if g.TokenType == wallet.TokenTypeBearer {
		if err := w.acceptBearer(); err != nil {
			return nil, fmt.Errorf("walletflow: refresh credential: its grant was kept with a Bearer access token: %w", err)
		}
	}
	keyID := g.keyIDs()[0]
	if keyID == "" {
		return nil, nil
	}
	key, err := w.deps.Keys.Key(ctx, keyID)
	if errors.Is(err, ErrNotFound) {
		w.forgetGrant(context.WithoutCancel(ctx), g)
		return nil, fmt.Errorf("walletflow: refresh credential: its key is gone: %w", ErrReissueRequired)
	}
	if err != nil {
		return nil, fmt.Errorf("walletflow: refresh credential: %w", err)
	}
	return key, nil
}

// redemptionLease is how long a refresh's claim on its grant lasts
// (RefreshGrant.Redemption). The token request is cancelled
// redemptionMargin before it lapses, so another Wallet can't redeem the
// token while it's still being redeemed — only after a Wallet that
// claimed it stopped before releasing it.
const (
	redemptionLease  = 2 * time.Minute
	redemptionMargin = 15 * time.Second
)

// claimGrant claims the refresh grant id names for one refresh's
// redemption of its token, in the GrantStore, and returns it as stored
// then, claimed: an error wrapping ErrRefreshInProgress while another
// refresh's claim holds, and ErrNotFound when it's gone.
func (w *Wallet) claimGrant(ctx context.Context, id string) (RefreshGrant, error) {
	claim, err := randomID(w.deps.Random)
	if err != nil {
		return RefreshGrant{}, err
	}
	now := w.deps.Clock.Now()
	var claimed RefreshGrant
	err = w.deps.Grants.UpdateGrant(ctx, id, func(g *RefreshGrant) error {
		if g.Redemption != "" && now.Before(g.RedemptionExpiresAt) {
			return fmt.Errorf("walletflow: refresh grant %q: %w", id, ErrRefreshInProgress)
		}
		g.Redemption, g.RedemptionExpiresAt = claim, now.Add(redemptionLease).UTC()
		claimed = *g
		return nil
	})
	return claimed, err
}

// settleGrant ends claimed's redemption, storing rotated as its refresh
// token unless that's nil — so long as the claim is still claimed's: a
// claim that lapsed meanwhile isn't this refresh's to settle, and the
// token it obtained isn't kept.
func (w *Wallet) settleGrant(ctx context.Context, claimed RefreshGrant, rotated *fapi.Secret) error {
	if claimed.Redemption == "" {
		return nil
	}
	return w.deps.Grants.UpdateGrant(ctx, claimed.ID, func(g *RefreshGrant) error {
		if g.Redemption != claimed.Redemption {
			return fmt.Errorf("walletflow: refresh grant %q: the refresh's claim on it lapsed", claimed.ID)
		}
		if rotated != nil {
			g.RefreshToken = *rotated
		}
		g.Redemption, g.RedemptionExpiresAt = "", time.Time{}
		return nil
	})
}

// releaseGrant ends claimed's redemption without changing its token,
// best effort: once settled, or with the grant gone, there's nothing to
// release.
func (w *Wallet) releaseGrant(ctx context.Context, claimed RefreshGrant) {
	_ = w.settleGrant(ctx, claimed, nil)
}

// planGrant fetches g's issuer's metadata, and checks the issuer still
// lists g's Authorization Server, as at issuance, for configuration
// configID: the refresh token goes nowhere else. A server no longer
// listed is ErrReissueRequired; an issuer Config.CredentialIssuers no
// longer lists, ErrUntrustedIssuer, before anything is fetched.
func (w *Wallet) planGrant(ctx context.Context, g RefreshGrant, configID string) (oid4vci.Metadata, error) {
	if err := w.checkCredentialIssuer(g.CredentialIssuer); err != nil {
		return oid4vci.Metadata{}, err
	}
	metadata, err := w.core.FetchCredentialIssuerMetadata(ctx, g.CredentialIssuer)
	if err != nil {
		return oid4vci.Metadata{}, fmt.Errorf("walletflow: issuer metadata: %w", err)
	}
	// The grant exists already: what matters is that the issuer still
	// names its Authorization Server and publishes its configuration,
	// not whether that has a scope, which a pre-authorized code's needn't.
	if _, err := wallet.AuthorizationServerFor(g.CredentialIssuer, metadata, g.AuthorizationServer); err != nil {
		return oid4vci.Metadata{}, fmt.Errorf("walletflow: refresh credential: the issuer no longer names its authorization server: %w: %w", ErrReissueRequired, err)
	}
	if _, ok := metadata.CredentialConfigurationsSupported[configID]; !ok {
		return oid4vci.Metadata{}, fmt.Errorf("walletflow: refresh credential: the issuer no longer publishes credential %q: %w", configID, ErrReissueRequired)
	}
	return metadata, nil
}

// redeemGrant redeems g's refresh token for an access token, keeping a
// rotated refresh token: with a Wallet Attestation through
// fapigo/client, or for a GrantAuthNone grant as a public client. The
// grant is refused, ErrReissueRequired, where its Authorization Server
// no longer takes how it authenticates, or the wallet can no longer
// give a Wallet Attestation; and where the server refuses the refresh
// token, when it's forgotten too. g is claimed for the refresh
// (claimGrant), and its claim ends once the token response is in.
func (s *Issuance) redeemGrant(ctx context.Context, g RefreshGrant) error {
	res, err := s.redeem(ctx, g)
	if err != nil {
		return err
	}
	tokenType, accessToken, details := res.tokenType, res.accessToken, res.details
	expiresIn, hasExpiry := res.expiresIn, res.hasExpiresIn
	if err := s.keepRotatedRefreshToken(ctx, g, res); err != nil {
		return err
	}
	if s.tokenType, err = s.w.tokenType(tokenType); err != nil {
		return err
	}
	if g.ClientAuth == GrantAuthNone && s.tokenType == wallet.TokenTypeDPoP && s.dpopKey == nil {
		// A Bearer grant's refresh sent no DPoP proof to bind it to.
		return fmt.Errorf("walletflow: refresh credential: a DPoP access token for a refresh with no DPoP key: %w", ErrReissueRequired)
	}
	if g.ClientAuth == GrantAuthNone {
		s.resource = s.w.resourceClient(accessToken, s.tokenType, s.dpopKey)
	}
	s.accessToken = accessToken
	if s.identifiers, err = credentialIdentifiers(details); err != nil {
		return fmt.Errorf("walletflow: token response: %w", err)
	}
	if hasExpiry {
		s.accessExpiresAt = s.w.deps.Clock.Now().Add(expiresIn)
	}
	return nil
}

// redeem sends g's token request, within its claim: cancelled
// redemptionMargin before the claim lapses.
func (s *Issuance) redeem(ctx context.Context, g RefreshGrant) (refreshResult, error) {
	if err := ctx.Err(); err != nil {
		return refreshResult{}, err
	}
	remaining := g.RedemptionExpiresAt.Sub(s.w.deps.Clock.Now()) - redemptionMargin
	if remaining <= 0 {
		return refreshResult{}, fmt.Errorf("walletflow: refresh grant redemption deadline: %w", context.DeadlineExceeded)
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	asMeta, err := s.w.core.FetchAuthorizationServerMetadata(ctx, g.AuthorizationServer)
	if err != nil {
		return refreshResult{}, fmt.Errorf("walletflow: authorization server metadata: %w", err)
	}
	if g.ClientAuth != GrantAuthNone && !takesAttestation(asMeta) {
		// Never a silent switch to no client authentication.
		return refreshResult{}, fmt.Errorf("walletflow: refresh credential: the authorization server no longer takes a Wallet Attestation: %w", ErrReissueRequired)
	}
	s.asMeta, s.asMetaFor = asMeta, g.AuthorizationServer
	if g.ClientAuth == GrantAuthNone {
		return s.refreshAsPublicClient(ctx, g, asMeta)
	}
	return s.refreshWithAttestation(ctx, g)
}

// keepRotatedRefreshToken ends g's claim, storing the refresh token res
// rotated g's to, if it did.
func (s *Issuance) keepRotatedRefreshToken(ctx context.Context, g RefreshGrant, res refreshResult) error {
	var rotated *fapi.Secret
	if res.hasRefreshToken && res.refreshToken.Reveal() != g.RefreshToken.Reveal() {
		rotated = &res.refreshToken
	}
	if err := s.w.settleGrant(ctx, g, rotated); err != nil {
		return fmt.Errorf("walletflow: store refresh grant: %w", err)
	}
	return nil
}

// refreshResult is what a refresh's token response gave.
type refreshResult struct {
	refreshToken    fapi.Secret
	hasRefreshToken bool
	tokenType       string
	accessToken     fapi.Secret
	details         json.RawMessage
	expiresIn       time.Duration
	hasExpiresIn    bool
}

// refreshAsPublicClient redeems a GrantAuthNone grant's refresh token
// at asMeta's token endpoint through fapigo/client's PublicClient, with
// a DPoP proof from the grant's DPoP key, to which the server bound the
// refresh token (RFC 9449 §5). The grant's own authorization server,
// so the client refuses to send its refresh token to any other, and its
// Credential Issuer as the resource (RFC 8707), as the redemption
// named.
func (s *Issuance) refreshAsPublicClient(ctx context.Context, g RefreshGrant, asMeta wallet.AuthorizationServerMetadata) (refreshResult, error) {
	if s.dpopKey == nil {
		return s.refreshKeylessGrant(ctx, g, asMeta)
	}
	public, err := s.w.publicClient(asMeta, s.dpopKey)
	if err != nil {
		return refreshResult{}, err
	}
	tokens, err := public.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: client.TokenSet{
		RefreshToken: g.RefreshToken, HasRefreshToken: true, Issuer: g.AuthorizationServer,
		Resource: []string{g.CredentialIssuer},
	}})
	if err != nil {
		return refreshResult{}, s.refreshFailed(ctx, g, err)
	}
	return refreshResult{
		refreshToken: tokens.RefreshToken, hasRefreshToken: tokens.HasRefreshToken,
		tokenType: tokens.TokenType, accessToken: tokens.AccessToken, details: tokens.AuthorizationDetails,
		expiresIn: tokens.ExpiresIn, hasExpiresIn: tokens.HasExpiresIn,
	}, nil
}

// refreshKeylessGrant redeems the refresh token of a GrantAuthNone grant
// stored before its DPoP key was kept (a Bearer grant's), with no DPoP
// proof, through the wallet package: fapigo/client's PublicClient signs
// every request with a DPoP key.
func (s *Issuance) refreshKeylessGrant(ctx context.Context, g RefreshGrant, asMeta wallet.AuthorizationServerMetadata) (refreshResult, error) {
	tokenEndpoint, err := fapi.ParseEndpointURL(asMeta.TokenEndpoint, s.w.urlOptions()...)
	if err != nil {
		return refreshResult{}, fmt.Errorf("walletflow: token endpoint: %w", err)
	}
	req := wallet.RefreshTokenRequest{RefreshToken: g.RefreshToken, Resource: []string{g.CredentialIssuer}}
	res, err := s.w.core.RequestRefreshToken(ctx, tokenEndpoint, req)
	if err != nil {
		return refreshResult{}, s.refreshFailed(ctx, g, err)
	}
	details, err := json.Marshal(res.AuthorizationDetails)
	if err != nil {
		return refreshResult{}, fmt.Errorf("walletflow: token response: %w", err)
	}
	return refreshResult{
		refreshToken: res.RefreshToken, hasRefreshToken: res.RefreshToken.Reveal() != "",
		tokenType: res.TokenType, accessToken: res.AccessToken, details: details,
		expiresIn: res.ExpiresIn, hasExpiresIn: res.HasExpiresIn,
	}, nil
}

// refreshWithAttestation redeems g's refresh token through fapigo/client,
// authenticating with a Wallet Attestation, and keeps the protected
// resource client for the new tokens.
func (s *Issuance) refreshWithAttestation(ctx context.Context, g RefreshGrant) (refreshResult, error) {
	if err := s.newClient(ctx, g.AuthorizationServer, false); err != nil {
		if errors.Is(err, ErrClientAuthUnsupported) {
			// A wallet without its Wallet Provider now.
			return refreshResult{}, fmt.Errorf("walletflow: refresh credential: %w: %w", ErrReissueRequired, err)
		}
		return refreshResult{}, s.w.retiredInstanceKey(ctx, g, err, atWalletAttestation)
	}
	// The grant's own authorization server, so fapigo/client refuses to
	// send its refresh token to any other, and its Credential Issuer as
	// the resource (RFC 8707), as the authorization asked for.
	tokens, err := s.client.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: client.TokenSet{
		RefreshToken: g.RefreshToken, HasRefreshToken: true, Issuer: g.AuthorizationServer,
		Resource: []string{g.CredentialIssuer},
	}})
	if err != nil {
		return refreshResult{}, s.refreshFailed(ctx, g, err)
	}
	s.resource = s.client.ProtectedResource(tokens)
	return refreshResult{
		refreshToken: tokens.RefreshToken, hasRefreshToken: tokens.HasRefreshToken,
		tokenType: tokens.TokenType, accessToken: tokens.AccessToken, details: tokens.AuthorizationDetails,
		expiresIn: tokens.ExpiresIn, hasExpiresIn: tokens.HasExpiresIn,
	}, nil
}

// providerStep is the Wallet Provider call a refresh failed at, which
// decides what a refusal says about the grant's instance key
// (instanceKeyRetired).
type providerStep int

const (
	// atWalletAttestation is the Wallet Attestation that authenticates
	// the refresh, for the grant's instance key.
	atWalletAttestation providerStep = iota
	// atKeyAttestation is the Key Attestation of the refresh's new
	// holder keys, for the same instance key, asked for once the Wallet
	// Attestation was given.
	atKeyAttestation
)

// instanceKeyRetired reports whether err is the Wallet Provider refusing
// for good to attest a refresh grant's instance key
// (mobile/WALLET_PROVIDER.md): the key's own evidence expired
// (walletprovider.ErrInstanceKeyExpired), when only a new instance key,
// with fresh evidence, is attested; the registration of the instance it
// was recorded for expired (ErrRegistrationExpired), when the wallet
// registers again, as a new instance; or it's recorded for an instance
// the wallet no longer is (ErrInstanceKeyRegistered), as after
// registering again; or the provider has no record of the key
// (ErrUnknownInstanceKey), at either step: it was never recorded for
// the instance the wallet now is, or its record, unused for its
// retention, was deleted, which a Key Attestation naming it is answered
// with, and a Wallet Attestation for a key deleted while it was asked;
// or, when step is the Wallet Attestation, the provider has deleted its
// record of the key, unused for its retention, and needs evidence for
// it again (ErrEvidenceRequired), which the provider client couldn't
// give: a client that can make fresh evidence for an existing key (App
// Attest's assertions can) sends it before giving up, and one whose
// evidence is the key's own attestation over a challenge (Android Key
// Attestation) can't. At the Key Attestation, ErrEvidenceRequired
// retires nothing: the provider answers it there for a request carrying
// no evidence for the holder keys, before it looks at the instance key,
// whose record the refresh's Wallet Attestation has just used, so it
// says only that the client sent none. Nor does
// walletprovider.ErrRateLimited, at either step: the provider's limit
// on the instance's requests refused this one for now. A
// walletprovider.Client's refusal matches, at the status the provider
// answers it with (walletprovider.CodeStatus), as does a native
// provider's that oid4vcgo/mobile marks with walletprovider.CodeError.
func instanceKeyRetired(err error, step providerStep) bool {
	return errors.Is(err, walletprovider.ErrInstanceKeyExpired) ||
		errors.Is(err, walletprovider.ErrRegistrationExpired) ||
		errors.Is(err, walletprovider.ErrInstanceKeyRegistered) ||
		errors.Is(err, walletprovider.ErrUnknownInstanceKey) ||
		step == atWalletAttestation && errors.Is(err, walletprovider.ErrEvidenceRequired)
}

// retiredInstanceKey is err, a refresh's failure with grant g, unless
// it's the Wallet Provider refusing for good to attest g's instance key
// (instanceKeyRetired), at the Wallet Attestation that authenticates the
// refresh or at the Key Attestation of its new holder keys, which is for
// the same instance key: then no refresh will be attested with it again,
// so g and its instance key are forgotten, and the refresh is
// ErrReissueRequired — a new issuance makes a new instance key. step is
// the one the refresh failed at. A GrantAuthNone grant has no instance
// key: a Key Attestation's, made for the refresh alone
// (attestationInstanceKey), isn't the grant's, so the refusal is
// returned as is, and the next refresh makes another.
func (w *Wallet) retiredInstanceKey(ctx context.Context, g RefreshGrant, err error, step providerStep) error {
	if g.ClientAuth == GrantAuthNone || !instanceKeyRetired(err, step) {
		return err
	}
	w.forgetGrant(context.WithoutCancel(ctx), g)
	return fmt.Errorf("walletflow: refresh credential: the Wallet Provider no longer attests its instance key: %w: %w", ErrReissueRequired, err)
}

// refreshFailed is a refresh's failure: ErrReissueRequired, with the
// grant forgotten, where the Authorization Server refused the refresh
// token itself.
func (s *Issuance) refreshFailed(ctx context.Context, g RefreshGrant, err error) error {
	if invalidGrant(err) {
		s.w.forgetRefusedGrant(context.WithoutCancel(ctx), g)
		return fmt.Errorf("walletflow: refresh credential: %w: %w", ErrReissueRequired, err)
	}
	return fmt.Errorf("walletflow: refresh token: %w", err)
}

// replaceStored stores stored in place of the credential it replaces,
// if that still exists and still uses grantID — it may have been
// deleted while it was refreshed — and deletes the replaced copies'
// holder keys.
func (w *Wallet) replaceStored(ctx context.Context, stored StoredCredential, grantID string) error {
	var cur StoredCredential
	err := w.deps.Credentials.Update(ctx, stored.ID, func(c *StoredCredential) error {
		if c.GrantID != grantID {
			return ErrNotFound // replaced by another credential since
		}
		cur, *c = *c, stored
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return fmt.Errorf("walletflow: credential %q is gone: %w", stored.ID, ErrNotFound)
	}
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, cp := range stored.AllCopies() {
		kept[cp.HolderKeyID] = true
	}
	for _, cp := range cur.AllCopies() {
		if !kept[cp.HolderKeyID] {
			_ = w.deps.Keys.DeleteKey(context.WithoutCancel(ctx), cp.HolderKeyID)
		}
	}
	return nil
}

// endRefresh releases a refresh's DPoP key, and never its instance key,
// which the grant keeps; it deletes an instance key made for its Key
// Attestation (attestationInstanceKey), which no grant keeps.
func (s *Issuance) endRefresh(ctx context.Context) {
	_ = s.deleteKeyAttestationKey(ctx)
	if s.dpopKey == nil {
		return
	}
	s.w.unholdKey(s.dpopKey.ID())
	_ = s.w.releaseDPoPKey(ctx, s.dpopKey.ID())
}

// invalidGrant reports whether err is the Authorization Server refusing
// the refresh token itself: expired, revoked or unknown.
func invalidGrant(err error) bool {
	// A public client's refresh fails with a *wallet.Error, fapigo/client's
	// with a *client.Error.
	var we *wallet.Error
	if errors.As(err, &we) {
		return we.Code == "invalid_grant"
	}
	var ce *client.Error
	if !errors.As(err, &ce) {
		return false
	}
	r, ok := ce.ServerResponse()
	return ok && r.Code == "invalid_grant"
}

// forgetGrant deletes g and its instance key, best effort. Credentials
// still naming it can't be refreshed any more (ErrReissueRequired).
func (w *Wallet) forgetGrant(ctx context.Context, g RefreshGrant) {
	_ = w.deps.Grants.DeleteGrant(ctx, g.ID)
	w.deleteGrantKeys(ctx, g)
}

// deleteGrantKeys deletes the keys g kept, best effort, once g itself
// is deleted: a GrantAuthNone grant's DPoP key only once nothing else
// holds it.
func (w *Wallet) deleteGrantKeys(ctx context.Context, g RefreshGrant) {
	if g.ClientAuth == GrantAuthNone {
		_ = w.releaseDPoPKey(ctx, g.DPoPKeyID)
		return
	}
	_ = w.deps.Keys.DeleteKey(ctx, g.InstanceKeyID)
}

// forgetRefusedGrant forgets g after the Authorization Server refused
// its refresh token — unless the grant now holds another token, which a
// refresh elsewhere stored after this one read it.
func (w *Wallet) forgetRefusedGrant(ctx context.Context, g RefreshGrant) {
	cur, err := w.deps.Grants.GetGrant(ctx, g.ID)
	if err != nil || cur.RefreshToken.Reveal() != g.RefreshToken.Reveal() {
		return
	}
	w.forgetGrant(ctx, cur)
}

// unusedGrant returns the grant id names when no stored credential,
// pending deferred credential or open issuance uses it, nil otherwise or
// when there's none.
func (w *Wallet) unusedGrant(ctx context.Context, id string) (*RefreshGrant, error) {
	if id == "" || w.grantHeld(id) {
		return nil, nil
	}
	creds, err := w.deps.Credentials.List(ctx)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(creds, func(c StoredCredential) bool { return c.GrantID == id }) {
		return nil, nil
	}
	pending, err := w.deps.Deferred.ListDeferred(ctx)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(pending, func(p PendingDeferred) bool { return p.GrantID == id }) {
		return nil, nil
	}
	g, err := w.deps.Grants.GetGrant(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// releaseUnusedGrant ends the grant grantID names once nothing uses it
// — no stored or pending deferred credential, and no open issuance: it
// revokes the refresh token (revokeGrant), then deletes the grant and
// its instance key. It decides holding the grant's lock, and its claim
// (claimGrant), on the grant as it is then, so no refresh — here or in
// another Wallet sharing the GrantStore — changes it in between; one
// under way elsewhere leaves it be. configID is a configuration the
// grant was for.
func (w *Wallet) releaseUnusedGrant(ctx context.Context, grantID, configID string) error {
	if grantID == "" {
		return nil
	}
	defer w.lockGrant(grantID)()
	unused, err := w.unusedGrant(ctx, grantID)
	if err != nil || unused == nil {
		return err
	}
	g, err := w.claimGrant(ctx, grantID)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrRefreshInProgress) {
		return nil
	}
	if err != nil {
		return err
	}
	w.revokeGrant(ctx, g, configID)
	if err := w.deps.Grants.DeleteGrant(ctx, g.ID); err != nil {
		w.releaseGrant(context.WithoutCancel(ctx), g)
		return err
	}
	w.deleteGrantKeys(ctx, g)
	return nil
}

// holdGrant marks grant id in use by an open issuance, or with held
// false no longer.
func (w *Wallet) holdGrant(id string, held bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if held {
		w.openGrants[id] = true
	} else {
		delete(w.openGrants, id)
	}
}

func (w *Wallet) grantHeld(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.openGrants[id]
}

// revokeGrant asks the Authorization Server to revoke g's refresh token
// (RFC 7009), authenticating with g's instance key, as a refresh does;
// configID is a configuration the grant was for.
// It's best effort: a server without a revocation endpoint, an
// unreachable one, an issuer no longer naming it, or one
// Config.CredentialIssuers no longer lists leaves the token to expire
// there, and it's forgotten here all the same.
func (w *Wallet) revokeGrant(ctx context.Context, g RefreshGrant, configID string) {
	if g.ClientAuth == GrantAuthNone {
		w.revokePublicGrant(ctx, g, configID)
		return
	}
	if w.deps.Provider == nil || w.cfg.ClientID == "" {
		return
	}
	instanceKey, err := w.deps.Keys.Key(ctx, g.InstanceKeyID)
	if err != nil {
		return
	}
	metadata, err := w.planGrant(ctx, g, configID)
	if err != nil {
		return
	}
	s := &Issuance{w: w, metadata: metadata, instanceKey: instanceKey, offer: oid4vci.CredentialOffer{CredentialIssuer: g.CredentialIssuer}}
	defer s.endRefresh(context.WithoutCancel(ctx))
	if err := s.newClient(ctx, g.AuthorizationServer, false); err != nil {
		return
	}
	// The grant's own authorization server, as for a refresh.
	_ = s.client.RevokeToken(ctx, client.TokenSet{
		RefreshToken: g.RefreshToken, HasRefreshToken: true, Issuer: g.AuthorizationServer,
	})
}

// revokePublicGrant revokes a GrantAuthNone grant's refresh token as a
// public client (RFC 7009 §5), best effort, as revokeGrant does: through
// fapigo/client's PublicClient, built with the grant's DPoP key (the
// revocation itself carries no proof), or, for a grant stored before
// its DPoP key was kept, through the wallet package.
func (w *Wallet) revokePublicGrant(ctx context.Context, g RefreshGrant, configID string) {
	if _, err := w.planGrant(ctx, g, configID); err != nil {
		return
	}
	asMeta, err := w.core.FetchAuthorizationServerMetadata(ctx, g.AuthorizationServer)
	if err != nil || asMeta.RevocationEndpoint == "" {
		return
	}
	if g.DPoPKeyID != "" {
		dpopKey, err := w.deps.Keys.Key(ctx, g.DPoPKeyID)
		if err != nil {
			return
		}
		public, err := w.publicClient(asMeta, dpopKey)
		if err != nil {
			return
		}
		// The grant's own authorization server, as for a refresh.
		_ = public.RevokeToken(ctx, client.TokenSet{RefreshToken: g.RefreshToken, HasRefreshToken: true, Issuer: g.AuthorizationServer})
		return
	}
	endpoint, err := fapi.ParseEndpointURL(asMeta.RevocationEndpoint, w.urlOptions()...)
	if err != nil {
		return
	}
	_ = w.core.RevokeToken(ctx, endpoint, g.RefreshToken, "refresh_token")
}
