package walletflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"time"

	"go.idfoundry.dev/fapigo/storage"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// ErrNoAuthorization is returned by ResumeIssuance for a redirect that
// matches no authorization in progress — one this wallet didn't begin,
// already completed, or that has expired.
var ErrNoAuthorization = errors.New("walletflow: no authorization in progress for this redirect")

// PendingAuthorization is an issuance's authorization in progress — the
// holder at the issuer's pages, between BeginAuthorization and the
// redirect back — as an AuthorizationStore keeps it, so the redirect can
// complete it after the app was suspended and relaunched
// (Wallet.ResumeIssuance).
type PendingAuthorization struct {
	// State is the authorization request's state parameter, which the
	// redirect carries back: the key it's found by.
	State string
	// Session is fapigo/client's own record of the authorization (its
	// PKCE verifier among it), kept as is. It's no use without the DPoP
	// key the authorization code is bound to, and the instance key the
	// client authenticates with, which never leave the KeyStore.
	Session   json.RawMessage
	ExpiresAt time.Time
	// Offer is the resolved Credential Offer, and AuthorizationServer
	// the server the authorization is at.
	Offer               oid4vci.CredentialOffer
	AuthorizationServer string
	InstanceKeyID       string
	DPoPKeyID           string
	CreatedAt           time.Time
	// OfferedTypes are the kind of credential each of Offer's
	// configurations issued when the authorization began: what the
	// holder was shown and agreed to. ResumeIssuance fetches the
	// issuer's metadata again, and refuses (ErrReissueRequired),
	// forgetting the authorization, one that now issues another kind.
	// Empty in one stored before they were kept: not checked then.
	OfferedTypes []OfferedType
}

// OfferedType is the kind of credential one of an offer's
// configurations issues.
type OfferedType struct {
	ConfigurationID string `json:"configuration_id"`
	Format          string `json:"format"`
	VCT             string `json:"vct,omitempty"`
	DocType         string `json:"doctype,omitempty"`
}

// offeredTypes are the kinds of credential metadata says each of
// offer's configurations issues.
func offeredTypes(offer oid4vci.CredentialOffer, metadata oid4vci.Metadata) []OfferedType {
	types := make([]OfferedType, 0, len(offer.CredentialConfigurationIDs))
	for _, id := range offer.CredentialConfigurationIDs {
		t := typeOf(metadata.CredentialConfigurationsSupported[id])
		types = append(types, OfferedType{ConfigurationID: id, Format: t.Format, VCT: t.VCT, DocType: t.DocType})
	}
	return types
}

// checkOfferedTypes refuses metadata whose configuration now issues
// another kind of credential than types, those the holder was shown,
// say.
func checkOfferedTypes(types []OfferedType, metadata oid4vci.Metadata) error {
	for _, shown := range types {
		want := credentialType{Format: shown.Format, VCT: shown.VCT, DocType: shown.DocType}
		if got := typeOf(metadata.CredentialConfigurationsSupported[shown.ConfigurationID]); got != want {
			return fmt.Errorf("walletflow: configuration %q now issues %s, not the %s the holder was shown: %w", shown.ConfigurationID, got, want, ErrReissueRequired)
		}
	}
	return nil
}

// AuthorizationStore keeps the authorizations in progress, under the
// platform's data protection. A production wallet needs a Durable one:
// the authorization's state must survive the app being suspended while
// the holder is at the issuer's pages. MemoryAuthorizationStore isn't.
// Each holds the resolved Credential Offer, with any pre-authorized
// code it carried, and the PKCE verifier: outside Development, New
// refuses a store that doesn't declare it seals its records
// (sealing.Store), as for the CredentialStore, unless
// Config.UnsealedStores accepts it.
//
// ResumeIssuance needs it to hold only this wallet's own authorizations —
// a native app's on-device storage — never one shared between users or
// browsers: the redirect's state alone then finds the authorization it
// completes (fapigo's client.CallbackBindingDeviceLocalStore). A wallet
// serving several browsers must not call ResumeIssuance. Outside
// Config.Development, fapigo takes that binding only for a native app's
// redirect, so ResumeIssuance needs Config.RedirectURI to be a
// private-use URI scheme or loopback http to 127.0.0.1 or [::1] (RFC
// 8252 §7.1, §7.3), not an https claimed link: New refuses one.
type AuthorizationStore interface {
	// PutAuthorization stores a, replacing any with its State.
	PutAuthorization(ctx context.Context, a PendingAuthorization) error
	// GetAuthorization returns the one state names, or an error wrapping
	// ErrNotFound.
	GetAuthorization(ctx context.Context, state string) (PendingAuthorization, error)
	// ConsumeAuthorization returns the one state names and deletes it,
	// atomically: of concurrent calls for one state — from every Wallet
	// sharing the store — exactly one gets it, and the others an error
	// wrapping ErrNotFound, as does a call for one the store doesn't
	// hold. A database's DELETE … RETURNING, say.
	ConsumeAuthorization(ctx context.Context, state string) (PendingAuthorization, error)
	// ListAuthorizations returns every one.
	ListAuthorizations(ctx context.Context) ([]PendingAuthorization, error)
	// DeleteAuthorization deletes the one state names; deleting one that
	// doesn't exist isn't an error.
	DeleteAuthorization(ctx context.Context, state string) error
	// Durable reports whether what's stored survives a restart.
	Durable() bool
}

// MemoryAuthorizationStore is an AuthorizationStore in memory, for
// development and tests: not Durable.
type MemoryAuthorizationStore struct {
	mu   sync.Mutex
	auth map[string]PendingAuthorization
}

// NewMemoryAuthorizationStore returns an empty MemoryAuthorizationStore.
func NewMemoryAuthorizationStore() *MemoryAuthorizationStore {
	return &MemoryAuthorizationStore{auth: map[string]PendingAuthorization{}}
}

// PutAuthorization implements AuthorizationStore.
func (s *MemoryAuthorizationStore) PutAuthorization(_ context.Context, a PendingAuthorization) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auth[a.State] = a
	return nil
}

// GetAuthorization implements AuthorizationStore.
func (s *MemoryAuthorizationStore) GetAuthorization(_ context.Context, state string) (PendingAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.auth[state]
	if !ok {
		return PendingAuthorization{}, fmt.Errorf("walletflow: authorization: %w", ErrNotFound)
	}
	return a, nil
}

// ConsumeAuthorization implements AuthorizationStore.
func (s *MemoryAuthorizationStore) ConsumeAuthorization(_ context.Context, state string) (PendingAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.auth[state]
	if !ok {
		return PendingAuthorization{}, fmt.Errorf("walletflow: authorization: %w", ErrNotFound)
	}
	delete(s.auth, state)
	return a, nil
}

// ListAuthorizations implements AuthorizationStore.
func (s *MemoryAuthorizationStore) ListAuthorizations(context.Context) ([]PendingAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PendingAuthorization, 0, len(s.auth))
	for _, a := range s.auth {
		out = append(out, a)
	}
	return out, nil
}

// DeleteAuthorization implements AuthorizationStore.
func (s *MemoryAuthorizationStore) DeleteAuthorization(_ context.Context, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.auth, state)
	return nil
}

// Durable implements AuthorizationStore: a MemoryAuthorizationStore isn't.
func (s *MemoryAuthorizationStore) Durable() bool { return false }

// sessionStore is an issuance's fapigo/client SessionStore over the
// wallet's AuthorizationStore: Create records the authorization with
// what resuming it needs, Consume retrieves and retires it.
type sessionStore struct {
	w *Wallet
	// What Create records alongside fapigo's session.
	offer               oid4vci.CredentialOffer
	authorizationServer string
	instanceKeyID       string
	dpopKeyID           string
	types               []OfferedType
	// state is the authorization in progress's, once Create has recorded
	// it (or the one ResumeIssuance resumes).
	state string
}

var (
	_ storage.SessionStore   = (*sessionStore)(nil)
	_ storage.StoreAssurance = (*sessionStore)(nil)
)

func (s *sessionStore) Create(ctx context.Context, n storage.NewSession) error {
	if s.state != "" && s.state != n.State {
		// An authorization begun again replaces the earlier one: its
		// redirect must not complete it, by ResumeIssuance or otherwise.
		// Only its record goes — the new one uses the same keys.
		err := s.w.deps.Authorizations.DeleteAuthorization(ctx, s.state)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("walletflow: forget the earlier authorization: %w", err)
		}
	}
	s.state = n.State
	return s.w.deps.Authorizations.PutAuthorization(ctx, PendingAuthorization{
		State: n.State, Session: n.Record, ExpiresAt: n.ExpiresAt,
		Offer: s.offer, AuthorizationServer: s.authorizationServer,
		InstanceKeyID: s.instanceKeyID, DPoPKeyID: s.dpopKeyID, CreatedAt: s.w.deps.Clock.Now().UTC(),
		OfferedTypes: s.types,
	})
}

func (s *sessionStore) Consume(ctx context.Context, c storage.SessionConsumption) (storage.ConsumedSession, error) {
	// The store consumes it atomically, so two callbacks for one state —
	// even to two Wallets sharing it — can't both retrieve it.
	a, err := s.w.deps.Authorizations.ConsumeAuthorization(ctx, c.State)
	if err != nil {
		return storage.ConsumedSession{}, err
	}
	return storage.ConsumedSession{Record: a.Session, ExpiresAt: a.ExpiresAt}, nil
}

// Capabilities implements storage.StoreAssurance: Durable as the
// AuthorizationStore is, and Consume is atomic, as
// AuthorizationStore.ConsumeAuthorization is.
func (s *sessionStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: s.w.deps.Authorizations.Durable(), AtomicConsume: true}
}

// ResumeIssuance completes an authorization begun before the app was
// suspended and relaunched: redirect is the redirect back to
// RedirectURI, the whole URL. It finds the authorization the redirect's
// state names, rebuilds its issuance — fetching the issuer's metadata
// again, with the same instance and DPoP keys and a fresh Wallet
// Attestation — and completes it, returning the Issuance ready for
// RequestCredentials. It returns ErrNoAuthorization when nothing is in
// progress for the redirect, and an *AuthorizationDeniedError as
// CompleteAuthorization does. An authorization whose issuer
// Config.CredentialIssuers no longer lists is refused, wrapping
// ErrUntrustedIssuer, and kept. So is one whose resume fails before the
// redirect is used — the Authorization Server's metadata or the Wallet
// Attestation couldn't be fetched: call ResumeIssuance again with the
// same redirect. Close the Issuance when done, as usual.
// Outside Config.Development it needs a native app's redirect URI (see
// AuthorizationStore).
func (w *Wallet) ResumeIssuance(ctx context.Context, redirect string) (*Issuance, error) {
	if err := w.checkIssuance(); err != nil {
		return nil, err
	}
	u, err := url.Parse(redirect)
	if err != nil {
		return nil, fmt.Errorf("walletflow: redirect: %w", err)
	}
	state := u.Query().Get("state")
	if state == "" {
		return nil, ErrNoAuthorization
	}
	// One resume of a redirect at a time: a second, delivered twice or
	// from two entry points, would rebuild the issuance over the same
	// keys, lose the race to consume the authorization, and close.
	w.mu.Lock()
	busy := w.resuming[state]
	w.resuming[state] = true
	w.mu.Unlock()
	if busy {
		return nil, fmt.Errorf("walletflow: the authorization is already being resumed: %w", ErrNoAuthorization)
	}
	defer func() {
		w.mu.Lock()
		delete(w.resuming, state)
		w.mu.Unlock()
	}()
	a, err := w.deps.Authorizations.GetAuthorization(ctx, state)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoAuthorization
	}
	if err != nil {
		return nil, fmt.Errorf("walletflow: authorization: %w", err)
	}
	if !w.deps.Clock.Now().Before(a.ExpiresAt) {
		_ = w.forgetAuthorization(ctx, a)
		return nil, ErrNoAuthorization
	}
	s, err := w.rebuild(ctx, a)
	if err != nil {
		return nil, err
	}
	// No session handle: the client was built with
	// CallbackBindingDeviceLocalStore (rebuild), so fapigo takes the
	// session from the callback itself.
	if err := s.CompleteAuthorization(ctx, redirect); err != nil {
		var denied *AuthorizationDeniedError
		if !errors.As(err, &denied) {
			// The session is consumed: nothing more can complete it.
			_ = s.Close(ctx)
		}
		return nil, err
	}
	return s, nil
}

// rebuild is the issuance a, at the authorization step: the offer's
// metadata fetched again, its keys loaded, and its client built.
func (w *Wallet) rebuild(ctx context.Context, a PendingAuthorization) (*Issuance, error) {
	// The Config may no longer list the issuer the authorization began
	// with: nothing goes to it then, and the authorization is kept.
	if err := w.checkCredentialIssuer(a.Offer.CredentialIssuer); err != nil {
		return nil, err
	}
	metadata, err := w.core.FetchCredentialIssuerMetadata(ctx, a.Offer.CredentialIssuer)
	if err != nil {
		return nil, fmt.Errorf("walletflow: issuer metadata: %w", err)
	}
	// The issuer's metadata may have changed since the authorization
	// began: it's held to the same checks StartIssuance applied.
	if err := w.checkOffered(metadata, a.Offer.CredentialConfigurationIDs); err != nil {
		return nil, err
	}
	// Nor may a configuration now issue another kind of credential than
	// the holder was shown, and agreed to, before the redirect: the
	// authorization is then of no use, and goes.
	if err := checkOfferedTypes(a.OfferedTypes, metadata); err != nil {
		_ = w.forgetAuthorization(ctx, a)
		return nil, err
	}
	plan, err := wallet.PlanAuthorization(a.Offer, metadata)
	if err != nil {
		return nil, fmt.Errorf("walletflow: %w", err)
	}
	if plan.AuthorizationServer != a.AuthorizationServer {
		return nil, errors.New("walletflow: the issuer no longer names the authorization server the authorization began at")
	}
	s := &Issuance{w: w, offer: a.Offer, metadata: metadata, step: stepAuthorizing, grant: GrantAuthorizationCode, auth: clientAuthAttestation}
	s.details = describeOffer(a.Offer, metadata, GrantAuthorizationCode, w.cfg.Locales, w.deps.SVGRenderer)
	if s.instanceKey, err = w.deps.Keys.Key(ctx, a.InstanceKeyID); err != nil {
		return nil, fmt.Errorf("walletflow: the authorization's instance key: %w", err)
	}
	if s.dpopKey, err = w.deps.Keys.Key(ctx, a.DPoPKeyID); err != nil {
		return nil, fmt.Errorf("walletflow: the authorization's DPoP key: %w", err)
	}
	w.holdKey(a.InstanceKeyID)
	w.holdKey(a.DPoPKeyID)
	s.sessions = &sessionStore{
		w: w, offer: a.Offer, authorizationServer: a.AuthorizationServer,
		instanceKeyID: a.InstanceKeyID, dpopKeyID: a.DPoPKeyID, state: a.State, types: a.OfferedTypes,
	}
	s.resumed = true
	if err := s.newClient(ctx, a.AuthorizationServer, true); err != nil {
		// Nothing has been sent to the Authorization Server, nor the
		// redirect used: the server's metadata unreachable, or the
		// Wallet Provider down, the authorization and its keys are kept
		// for another ResumeIssuance with the same redirect. Only the
		// holds this rebuild took go; Close would forget them all.
		s.abandonRebuild()
		return nil, err
	}
	return s, nil
}

// abandonRebuild gives up an issuance rebuild loaded but couldn't
// complete, keeping its authorization and keys for another resume: it
// releases the holds rebuild took on the keys, and nothing else.
func (s *Issuance) abandonRebuild() {
	s.w.unholdKey(s.instanceKey.ID())
	s.w.unholdKey(s.dpopKey.ID())
	s.instanceKey, s.dpopKey = nil, nil
	s.step = stepClosed
}

// forgetAuthorization deletes a, and its keys.
func (w *Wallet) forgetAuthorization(ctx context.Context, a PendingAuthorization) error {
	errs := []error{w.deps.Authorizations.DeleteAuthorization(ctx, a.State)}
	// Not an instance key an open issuance holds: a resumed one's.
	if !w.keyHeld(a.InstanceKeyID) {
		errs = append(errs, w.deps.Keys.DeleteKey(ctx, a.InstanceKeyID))
	}
	return errors.Join(append(errs, w.releaseDPoPKey(ctx, a.DPoPKeyID))...)
}

// pendingAuthorizations are the authorizations still in progress,
// oldest first; it forgets, with their keys, those that have expired.
func (w *Wallet) pendingAuthorizations(ctx context.Context) ([]PendingAuthorization, error) {
	all, err := w.deps.Authorizations.ListAuthorizations(ctx)
	if err != nil {
		return nil, fmt.Errorf("walletflow: list authorizations: %w", err)
	}
	now := w.deps.Clock.Now()
	var live []PendingAuthorization
	for _, a := range all {
		if !now.Before(a.ExpiresAt) {
			_ = w.forgetAuthorization(ctx, a)
			continue
		}
		live = append(live, a)
	}
	sort.Slice(live, func(i, j int) bool { return live[i].CreatedAt.Before(live[j].CreatedAt) })
	return live, nil
}
