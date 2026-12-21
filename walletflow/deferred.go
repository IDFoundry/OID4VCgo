package walletflow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"sync"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// minPollInterval is the shortest wait between Wait's polls, whatever
// interval the issuer asks for.
const minPollInterval = time.Second

// DefaultMaxPendingDeferredPerIssuer is how many deferred credentials a
// Credential Issuer may have pending before the wallet takes no more
// from it, when Config.MaxPendingDeferredPerIssuer is zero: 64, twice
// the most one issuance defers (MaxCredentialRequests), so an issuer
// that deferred the largest offer can have another taken before it
// issues the first. An issuer defers what it can't issue at once, a
// manual check say, and a holder has a few pending from it at most.
const DefaultMaxPendingDeferredPerIssuer = 2 * MaxCredentialRequests

// DefaultMaxPendingDeferred is how many deferred credentials the wallet
// keeps pending in all, when Config.MaxPendingDeferred is zero: 256,
// four issuers at DefaultMaxPendingDeferredPerIssuer. It bounds the
// holder keys, Key Attestations and access tokens that offers from many
// issuers — under Config.AllowAnyCredentialIssuer, any issuer — can have
// the wallet keep, as the bound per issuer can't.
const DefaultMaxPendingDeferred = 4 * DefaultMaxPendingDeferredPerIssuer

// PendingDeferred is a deferred credential (OpenID4VCI 1.0 §9) as a
// DeferredStore keeps it: what polling it needs after the wallet
// restarts. A DPoP access token is bound to the DPoP key (RFC 9449),
// which never leaves the KeyStore, so it's no use to anyone without that
// key; a Bearer one (TokenType) is usable by whoever holds it, so a
// DeferredStore must keep it "in a secure manner" (OpenID4VCI 1.0
// §13.10), as it does credentials.
type PendingDeferred struct {
	ID               string
	CredentialIssuer string
	ConfigurationID  string
	TransactionID    string
	// Format, VCT and DocType are the kind of credential the
	// configuration issued when it was requested. A Poll after a restart
	// fetches the issuer's metadata again, and refuses
	// (ErrReissueRequired) a configuration that now issues another kind.
	// Empty in one stored before they were kept: not checked then.
	Format, VCT, DocType string
	// CredentialIdentifier is the credential_identifier it was requested
	// by, "" for none (StoredCredential.CredentialIdentifier).
	CredentialIdentifier string
	// AccessToken is the issuance's access token, which the Deferred
	// Credential Endpoint takes.
	AccessToken fapi.Secret
	// AccessTokenExpiresAt is the issuer-reported access-token expiry,
	// or zero for an unspecified lifetime. The record still counts
	// toward the wallet's limits until collected or abandoned.
	AccessTokenExpiresAt time.Time
	// DPoPKeyID names the DPoP key the access token is bound to — or, for
	// a Bearer one (TokenType), the key the token request presented,
	// which the client that presents the token after a restart is built
	// with, though no proof accompanies it; "" in a Bearer one stored
	// before that key was kept, which is given a fresh key at its first
	// poll after a restart. HolderKeyIDs are the keys the credential's
	// copies will be bound to.
	DPoPKeyID    string
	HolderKeyIDs []string
	// Interval is how long the issuer asked the wallet to wait between
	// polls.
	Interval   time.Duration
	DeferredAt time.Time
	// GrantID names the RefreshGrant the credential, once issued, can be
	// refreshed with (Config.RequestRefresh); Replaces, for a deferred
	// refresh, the stored credential it replaces.
	GrantID  string
	Replaces string
	// TokenType is the access token's type: "" or "DPoP"
	// (wallet.TokenTypeDPoP), or "Bearer" (wallet.TokenTypeBearer).
	TokenType string
}

// DeferredStore keeps the wallet's pending deferred credentials, so they
// can be polled after the wallet restarts: under the platform's data
// protection, like the CredentialStore, since each holds an access
// token, and sealed as it is (sealing.Store): outside Development, New
// refuses one that doesn't declare it seals its records, unless
// Config.UnsealedStores accepts it. MemoryDeferredStore keeps them only
// for the process's life, and nothing at rest.
type DeferredStore interface {
	// PutDeferred stores p, replacing any with its ID.
	PutDeferred(ctx context.Context, p PendingDeferred) error
	// ListDeferred returns every pending deferred credential.
	ListDeferred(ctx context.Context) ([]PendingDeferred, error)
	// DeleteDeferred deletes the one id names; deleting one that doesn't
	// exist isn't an error.
	DeleteDeferred(ctx context.Context, id string) error
}

// MemoryDeferredStore is a DeferredStore in memory: what's pending is
// lost when the process ends. It's the default.
type MemoryDeferredStore struct {
	mu      sync.Mutex
	pending map[string]PendingDeferred
}

// NewMemoryDeferredStore returns an empty MemoryDeferredStore.
func NewMemoryDeferredStore() *MemoryDeferredStore {
	return &MemoryDeferredStore{pending: map[string]PendingDeferred{}}
}

// PutDeferred implements DeferredStore.
func (s *MemoryDeferredStore) PutDeferred(_ context.Context, p PendingDeferred) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[p.ID] = p
	return nil
}

// ListDeferred implements DeferredStore.
func (s *MemoryDeferredStore) ListDeferred(context.Context) ([]PendingDeferred, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PendingDeferred, 0, len(s.pending))
	for _, p := range s.pending {
		out = append(out, p)
	}
	return out, nil
}

// DeleteDeferred implements DeferredStore.
func (s *MemoryDeferredStore) DeleteDeferred(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, id)
	return nil
}

// Deferred is a credential the issuer will issue later (OpenID4VCI 1.0
// §9), polled with its issuance's access token. It's kept in the
// DeferredStore until it's settled, so it outlives its Issuance and,
// with a persistent store, the process: Wallet.Deferred returns the
// pending ones.
type Deferred struct {
	w *Wallet

	mu            sync.Mutex
	p             PendingDeferred
	metadata      *oid4vci.Metadata // fetched on the first poll after a restart
	resource      *client.ResourceClient
	requestEnc    *wallet.RequestEncryption
	responseEnc   *wallet.ResponseEncryption
	done          bool
	deletePending bool // issuer work is finished; durable cleanup can be retried by Abandon
	// received is the credential the issuer handed over, kept until the
	// wallet has stored it: a store that failed is retried by the next
	// Poll, since the issuer won't hand it over again.
	received *wallet.CredentialResult
}

// ID identifies the Deferred in the DeferredStore.
func (d *Deferred) ID() string { return d.p.ID }

// ConfigurationID is the credential configuration deferred.
func (d *Deferred) ConfigurationID() string { return d.p.ConfigurationID }

// CredentialIssuer is the issuer that deferred it.
func (d *Deferred) CredentialIssuer() string { return d.p.CredentialIssuer }

// DeferredAt is when the issuer deferred it.
func (d *Deferred) DeferredAt() time.Time { return d.p.DeferredAt }

// AccessTokenExpiresAt returns the issuer-reported expiry, or zero for an
// unspecified lifetime. A poll determines whether the issuer accepts the token.
func (d *Deferred) AccessTokenExpiresAt() time.Time { return d.p.AccessTokenExpiresAt }

// Done reports whether the Deferred is settled — issued, denied,
// refused by the wallet's checks, or abandoned: polling it again returns
// ErrWrongStep.
func (d *Deferred) Done() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.done
}

// Interval is how long the issuer asked the wallet to wait between
// polls. If an older wallet stored a negative delay, Interval returns
// zero and Poll returns ErrReissueRequired.
func (d *Deferred) Interval() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return max(0, d.p.Interval)
}

// ask polls the issuer, setting d.received once the credential is
// issued; while it's pending it leaves it nil, noting the issuer's new
// interval. A denial settles the Deferred: ErrCredentialDenied.
func (d *Deferred) ask(ctx, cleanup context.Context) error {
	result, err := d.w.core.RequestDeferredCredential(ctx, d.resource, *d.metadata.DeferredCredentialEndpoint, wallet.DeferredCredentialRequest{
		TransactionID: d.p.TransactionID, RequestEncryption: d.requestEnc, ResponseEncryption: d.responseEnc,
	})
	var werr *wallet.Error
	switch {
	case errors.As(err, &werr) && werr.Code == "credential_request_denied":
		_ = d.settle(cleanup, true)
		return ErrCredentialDenied
	case err != nil:
		return fmt.Errorf("walletflow: deferred credential %q: %w", d.p.ConfigurationID, err)
	case len(result.Credentials) == 0:
		if result.Interval > 0 && result.Interval != d.p.Interval {
			d.p.Interval = result.Interval
			_ = d.w.deps.Deferred.PutDeferred(ctx, d.p) // best effort: only the next wait's length
		}
		return nil
	}
	d.received = &result
	return nil
}

// holderKeys are the keys the deferred credential's copies are bound
// to.
func (d *Deferred) holderKeys(ctx context.Context) ([]Key, error) {
	holders := make([]Key, 0, len(d.p.HolderKeyIDs))
	for _, id := range d.p.HolderKeyIDs {
		holder, err := d.w.deps.Keys.Key(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("walletflow: deferred credential %q's holder key: %w", d.p.ConfigurationID, err)
		}
		holders = append(holders, holder)
	}
	return holders, nil
}

// Poll asks the issuer once. It returns the credential once issued
// (checked, stored, and the issuer notified), nil while it's still
// pending, or ErrCredentialDenied. Once it has returned the credential,
// ErrCredentialDenied, or an issued credential failing the wallet's
// checks, the Deferred is done (Done), and Poll returns ErrWrongStep;
// after any other error — a request that failed — it can be polled
// again. That includes ErrUntrustedIssuer, for one resumed after a
// restart whose issuer Config.CredentialIssuers no longer lists: it
// isn't asked, and the Deferred stays pending. A negative delay saved
// by an older wallet returns ErrReissueRequired before contacting the
// issuer. Abandon that record and start issuance again.
func (d *Deferred) Poll(ctx context.Context) (*StoredCredential, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done {
		return nil, ErrWrongStep
	}
	if d.p.Interval < 0 {
		return nil, fmt.Errorf("walletflow: deferred credential %q has a negative stored polling interval: %w", d.p.ConfigurationID, ErrReissueRequired)
	}
	if err := d.prepare(ctx); err != nil {
		return nil, err
	}
	// Cleanup runs even when ctx is cancelled; it's best effort: what it
	// leaves behind, a key sweep (KeysInUse) or Abandon removes later.
	cleanup := context.WithoutCancel(ctx)
	if d.received == nil {
		if err := d.ask(ctx, cleanup); err != nil || d.received == nil {
			return nil, err
		}
	}
	result := *d.received
	holders, err := d.holderKeys(ctx)
	if err != nil {
		return nil, err
	}
	c := issued{
		issuer: d.p.CredentialIssuer, metadata: *d.metadata, resource: d.resource,
		configID: d.p.ConfigurationID, identifier: d.p.CredentialIdentifier, holders: holders, result: result,
		grantID: d.p.GrantID, replace: d.p.Replaces,
	}
	if d.p.Format != "" {
		// One deferred before the type was kept has none to hold to.
		c.want = &credentialType{Format: d.p.Format, VCT: d.p.VCT, DocType: d.p.DocType}
	}
	stored, err := d.w.accept(ctx, c)
	if errors.Is(err, errInvalidCredential) || errors.Is(err, ErrReissueRequired) || d.p.Replaces != "" && errors.Is(err, ErrNotFound) {
		// Invalid, now of another type than requested, or a refresh of
		// a credential deleted meanwhile: the new copies aren't kept.
		_ = d.settle(cleanup, true)
		return nil, err
	}
	if err != nil {
		// Storing it failed: the next Poll tries again, with what the
		// issuer handed over.
		return nil, err
	}
	_ = d.settle(cleanup, false)
	d.w.deleteUnused(cleanup, d.p.HolderKeyIDs, stored)
	return &stored, nil
}

// prepare readies a Deferred resumed after a restart: the issuer's
// metadata, a fapigo/client resource client for its access token and
// DPoP key (Wallet.resourceClient), and fresh encryption.
func (d *Deferred) prepare(ctx context.Context) error {
	if d.metadata != nil {
		return nil
	}
	// The Config may no longer list the issuer: it isn't asked, and the
	// Deferred stays pending.
	if err := d.w.checkCredentialIssuer(d.p.CredentialIssuer); err != nil {
		return err
	}
	metadata, err := d.w.core.FetchCredentialIssuerMetadata(ctx, d.p.CredentialIssuer)
	if err != nil {
		return fmt.Errorf("walletflow: issuer metadata: %w", err)
	}
	if metadata.DeferredCredentialEndpoint == nil {
		return fmt.Errorf("walletflow: the issuer no longer advertises a deferred credential endpoint")
	}
	if d.requestEnc, d.responseEnc, err = wallet.EncryptionFromMetadata(metadata); err != nil {
		return fmt.Errorf("walletflow: %w", err)
	}
	if d.p.TokenType == wallet.TokenTypeBearer {
		// Kept by a wallet that took Bearer tokens: it stays pending
		// unless this one does too.
		if err := d.w.acceptBearer(); err != nil {
			return fmt.Errorf("walletflow: deferred credential %q: %w", d.p.ConfigurationID, err)
		}
	}
	dpop, err := d.dpopKey(ctx)
	if err != nil {
		return err
	}
	// fapigo/client presents a Bearer token with no proof, and any
	// other, "" from a record stored before the type was kept included,
	// with DPoP proofs from the key.
	tokens := client.TokenSet{AccessToken: d.p.AccessToken, TokenType: d.p.TokenType}
	if d.resource, err = d.w.resourceClient(metadata, dpop, tokens); err != nil {
		return err
	}
	d.metadata = &metadata
	return nil
}

// dpopKey is the DPoP key the deferred credential's token request
// presented (PendingDeferred.DPoPKeyID), or, for a Bearer one stored
// before that key was kept, a fresh key, recorded with it now: the
// client that presents the token is built with one, though it signs
// nothing for a Bearer token. The key goes when the Deferred settles,
// as the kept one does.
func (d *Deferred) dpopKey(ctx context.Context) (Key, error) {
	if d.p.DPoPKeyID != "" {
		key, err := d.w.deps.Keys.Key(ctx, d.p.DPoPKeyID)
		if err != nil {
			return nil, fmt.Errorf("walletflow: deferred credential %q's DPoP key: %w", d.p.ConfigurationID, err)
		}
		return key, nil
	}
	key, err := newKey(ctx, d.w.deps.Keys, KeyPurposeDPoP)
	if err != nil {
		return nil, err
	}
	d.p.DPoPKeyID = key.ID()
	if err := d.w.deps.Deferred.PutDeferred(ctx, d.p); err != nil {
		// Not recorded, so not kept: the next Poll makes another.
		d.p.DPoPKeyID = ""
		_ = d.w.deps.Keys.DeleteKey(context.WithoutCancel(ctx), key.ID())
		return nil, fmt.Errorf("walletflow: store deferred credential %q: %w", d.p.ConfigurationID, err)
	}
	return key, nil
}

// Abandon gives up on the Deferred: it's deleted from the DeferredStore
// with its holder key, and the issuer is never asked again. Use it when
// the issuer can no longer be polled — the access token has expired,
// say — or the holder no longer wants the credential. Retry if the store
// could not delete the record.
func (d *Deferred) Abandon(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.done && !d.deletePending {
		return nil
	}
	return d.settle(ctx, true)
}

// settle ends the Deferred: it leaves the DeferredStore, its holder key
// goes unless the credential was stored, and its DPoP key goes once no
// other pending one shares it. Unless the credential was stored, its
// refresh grant goes too once nothing else uses it. A holder key or
// grant a stored credential uses stays whatever deleteHolder says.
func (d *Deferred) settle(ctx context.Context, deleteHolder bool) error {
	d.done = true
	// Settled before it leaves the store, so a Wallet.Deferred listing
	// it meanwhile doesn't hand it out again.
	d.w.markSettled(d.p.ID)
	if err := d.w.deps.Deferred.DeleteDeferred(ctx, d.p.ID); err != nil {
		// Keep this same handle discoverable so Abandon can retry without
		// asking the issuer again. Its record still owns its keys and quota.
		d.deletePending = true
		d.w.mu.Lock()
		delete(d.w.settled, d.p.ID)
		d.w.mu.Unlock()
		return fmt.Errorf("walletflow: delete deferred credential: %w", err)
	}
	d.deletePending = false
	d.w.markDeleted(d.p.ID)
	var errs []error
	if deleteHolder {
		errs = append(errs, d.w.deleteHolderKeys(ctx, d.p.HolderKeyIDs))
	}
	errs = append(errs, d.w.releaseDPoPKey(ctx, d.p.DPoPKeyID))
	if deleteHolder {
		// Not stored: its refresh grant goes too, once nothing else uses
		// it.
		errs = append(errs, d.w.releaseUnusedGrant(ctx, d.p.GrantID, d.p.ConfigurationID))
	}
	d.w.forgetDeferred(d.p.ID)
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("walletflow: settle deferred credential: %w", err)
	}
	return nil
}

// Wait polls, at the issuer's interval, until the credential is issued
// or denied, or ctx is done.
func (d *Deferred) Wait(ctx context.Context) (StoredCredential, error) {
	for {
		stored, err := d.Poll(ctx)
		if err != nil {
			return StoredCredential{}, err
		}
		if stored != nil {
			return *stored, nil
		}
		select {
		case <-ctx.Done():
			return StoredCredential{}, fmt.Errorf("walletflow: waiting for deferred credential %q: %w", d.p.ConfigurationID, ctx.Err())
		case <-time.After(max(d.Interval(), minPollInterval)):
		}
	}
}

// Deferred returns the wallet's pending deferred credentials, oldest
// first — after a restart, the ones a persistent DeferredStore kept. A
// pending one is the same *Deferred each time, however it was obtained.
// Listing them makes no network calls: a resumed one fetches the
// issuer's metadata on its first Poll.
func (w *Wallet) Deferred(ctx context.Context) ([]*Deferred, error) {
	w.mu.Lock()
	w.listings++
	w.mu.Unlock()
	pending, err := w.deps.Deferred.ListDeferred(ctx)
	sort.Slice(pending, func(i, j int) bool {
		if !pending[i].DeferredAt.Equal(pending[j].DeferredAt) {
			return pending[i].DeferredAt.Before(pending[j].DeferredAt)
		}
		return pending[i].ID < pending[j].ID
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.endListing()
	if err != nil {
		return nil, fmt.Errorf("walletflow: list deferred credentials: %w", err)
	}
	out := make([]*Deferred, 0, len(pending))
	for _, p := range pending {
		if _, settling := w.settled[p.ID]; settling {
			// Settled since it was listed.
			continue
		}
		d, ok := w.deferred[p.ID]
		if !ok {
			d = &Deferred{w: w, p: p}
			w.deferred[p.ID] = d
		}
		out = append(out, d)
	}
	return out, nil
}

// endListing ends a Wallet.Deferred listing; w.mu is held. Once none is
// in flight, the marks of the settled ones that have left the store go:
// every later listing begins after they left.
func (w *Wallet) endListing() {
	w.listings--
	if w.listings == 0 {
		maps.DeleteFunc(w.settled, func(_ string, deleted bool) bool { return deleted })
	}
}

// checkPendingDeferred checks the durable store and in-flight credential requests.
// A non-nil request reserves one place before contacting the issuer. Its
// session releases the place on completion or transfers it to a stored record.
func (w *Wallet) checkPendingDeferred(ctx context.Context, credentialIssuer string, request *Issuance) error {
	w.deferredMu.Lock()
	defer w.deferredMu.Unlock()
	perIssuer, total := w.cfg.MaxPendingDeferredPerIssuer, w.cfg.MaxPendingDeferred
	if perIssuer == 0 {
		perIssuer = DefaultMaxPendingDeferredPerIssuer
	}
	if total == 0 {
		total = DefaultMaxPendingDeferred
	}
	pending, err := w.deps.Deferred.ListDeferred(ctx)
	if err != nil {
		return fmt.Errorf("walletflow: list deferred credentials: %w", err)
	}
	fromIssuer := 0
	for _, p := range pending {
		if p.CredentialIssuer == credentialIssuer {
			fromIssuer++
		}
	}
	for _, issuer := range w.deferredRequests {
		if issuer == credentialIssuer {
			fromIssuer++
		}
	}
	switch {
	case fromIssuer >= perIssuer:
		return fmt.Errorf("walletflow: %w: %d from %q, the most the wallet keeps from one issuer", ErrTooManyDeferred, fromIssuer, credentialIssuer)
	case len(pending)+len(w.deferredRequests) >= total:
		return fmt.Errorf("walletflow: %w: %d, the most the wallet keeps", ErrTooManyDeferred, total)
	}
	if request != nil {
		w.deferredRequests[request] = credentialIssuer
	}
	return nil
}

func (w *Wallet) releaseDeferredRequest(request *Issuance) {
	w.deferredMu.Lock()
	defer w.deferredMu.Unlock()
	delete(w.deferredRequests, request)
}

// keepDeferred stores p as pending, already prepared to poll with its
// issuance's metadata and resource client, and returns its Deferred.
func (s *Issuance) keepDeferred(ctx context.Context, p PendingDeferred, metadata oid4vci.Metadata, resource *client.ResourceClient,
	requestEnc *wallet.RequestEncryption, responseEnc *wallet.ResponseEncryption) (*Deferred, error) {
	w := s.w
	// Deferred lists the durable store. Install its handle before the new
	// row can be observed, including while PutDeferred is returning.
	d := &Deferred{w: w, p: p, metadata: &metadata, resource: resource, requestEnc: requestEnc, responseEnc: responseEnc}
	w.mu.Lock()
	w.deferred[p.ID] = d
	w.mu.Unlock()
	w.deferredMu.Lock()
	err := w.deps.Deferred.PutDeferred(ctx, p)
	delete(w.deferredRequests, s)
	w.deferredMu.Unlock()
	if err != nil {
		w.forgetDeferred(p.ID)
		return nil, fmt.Errorf("walletflow: store deferred credential %q: %w", p.ConfigurationID, err)
	}
	return d, nil
}

func (w *Wallet) forgetDeferred(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.deferred, id)
}

// markSettled records that the deferred credential id names is
// settled, for Wallet.Deferred.
func (w *Wallet) markSettled(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.settled == nil {
		w.settled = map[string]bool{}
	}
	w.settled[id] = false
}

// markDeleted records that the settled deferred credential id names has
// left the DeferredStore: a listing begun since won't return it, so its
// mark goes once none begun before is in flight.
func (w *Wallet) markDeleted(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.listings == 0 {
		delete(w.settled, id)
		return
	}
	w.settled[id] = true
}

// deleteHolderKeys deletes the holder keys ids names that no stored
// credential or pending deferral holds. When either store can't be listed
// it deletes none: a key sweep (KeysInUse) removes them later.
func (w *Wallet) deleteHolderKeys(ctx context.Context, ids []string) error {
	creds, err := w.deps.Credentials.List(ctx)
	if err != nil {
		return err
	}
	used := keySet{}
	for _, c := range creds {
		for _, cp := range c.AllCopies() {
			used.add(cp.HolderKeyID)
		}
	}
	pending, err := w.deps.Deferred.ListDeferred(ctx)
	if err != nil {
		return err
	}
	for _, p := range pending {
		used.add(p.HolderKeyIDs...)
	}
	var errs []error
	for _, id := range ids {
		if !used[id] {
			errs = append(errs, w.deps.Keys.DeleteKey(ctx, id))
		}
	}
	return errors.Join(errs...)
}

// releaseDPoPKey deletes the DPoP key id names unless an open issuance
// holds it, a pending deferred credential still polls with it, or a
// refresh grant's refresh token is bound to it (GrantAuthNone).
func (w *Wallet) releaseDPoPKey(ctx context.Context, id string) error {
	if id == "" || w.keyHeld(id) {
		return nil
	}
	pending, err := w.deps.Deferred.ListDeferred(ctx)
	if err != nil {
		return err
	}
	for _, p := range pending {
		if p.DPoPKeyID == id {
			return nil
		}
	}
	grants, err := w.deps.Grants.ListGrants(ctx)
	if err != nil {
		return err
	}
	for _, g := range grants {
		if g.ClientAuth == GrantAuthNone && g.DPoPKeyID == id {
			return nil
		}
	}
	return w.deps.Keys.DeleteKey(ctx, id)
}

// KeysInUse are the IDs of the keys the wallet still needs: its
// credentials' holder keys, every copy's, each pending deferred credential's holder
// and DPoP keys, each authorization in progress's instance and DPoP
// keys (ResumeIssuance), and each refresh grant's instance key. It
// revokes and forgets refresh grants no stored credential uses, with
// their keys.
// Sweep other keys only when no issuance or refresh is in progress: their
// keys aren't stored yet. Any other key in the KeyStore — when no
// issuance is open — is left over from one that never finished. It
// forgets, with their keys, authorizations that have expired.
func (w *Wallet) KeysInUse(ctx context.Context) ([]string, error) {
	creds, err := w.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := w.deps.Deferred.ListDeferred(ctx)
	if err != nil {
		return nil, fmt.Errorf("walletflow: list deferred credentials: %w", err)
	}
	keys := keySet{}
	for _, c := range creds {
		for _, cp := range c.AllCopies() {
			keys.add(cp.HolderKeyID)
		}
	}
	for _, p := range pending {
		keys.add(p.HolderKeyIDs...)
		keys.add(p.DPoPKeyID)
	}
	authorizing, err := w.pendingAuthorizations(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range authorizing {
		keys.add(a.InstanceKeyID, a.DPoPKeyID)
	}
	grantKeys, err := w.grantKeysInUse(ctx, creds, pending)
	if err != nil {
		return nil, err
	}
	keys.add(grantKeys...)
	return keys.sorted(), nil
}

// grantKeysInUse is the instance keys of the refresh grants a stored or
// pending credential uses, or that are held. It revokes and forgets the
// others, with their keys: a deletion or an issuance that failed part
// way left them, and nothing can use them — but their refresh tokens
// would stay live at the Authorization Server.
func (w *Wallet) grantKeysInUse(ctx context.Context, creds []StoredCredential, pending []PendingDeferred) ([]string, error) {
	grants, err := w.deps.Grants.ListGrants(ctx)
	if err != nil {
		return nil, fmt.Errorf("walletflow: list refresh grants: %w", err)
	}
	named := map[string]bool{}
	for _, c := range creds {
		named[c.GrantID] = true
	}
	for _, p := range pending {
		named[p.GrantID] = true
	}
	var out []string
	for _, g := range grants {
		if !named[g.ID] && !w.grantHeld(g.ID) {
			if g.ConfigurationID != "" {
				w.revokeGrant(ctx, g, g.ConfigurationID)
			}
			w.forgetGrant(ctx, g)
			continue
		}
		out = append(out, g.keyIDs()...)
	}
	return out, nil
}

// keySet is a set of key IDs, ignoring empty ones.
type keySet map[string]bool

func (k keySet) add(ids ...string) {
	for _, id := range ids {
		if id != "" {
			k[id] = true
		}
	}
}

func (k keySet) sorted() []string {
	out := make([]string, 0, len(k))
	for id := range k {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// newDPoPKey creates an issuance's DPoP key, held until it's closed.
func (w *Wallet) newDPoPKey(ctx context.Context) (Key, error) {
	k, err := newKey(ctx, w.deps.Keys, KeyPurposeDPoP)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.liveKeys[k.ID()]++
	return k, nil
}

// deleteUnused deletes the holder keys among ids that stored's copies
// aren't bound to: the issuer issued fewer copies than requested.
func (w *Wallet) deleteUnused(ctx context.Context, ids []string, stored StoredCredential) {
	used := map[string]bool{}
	for _, cp := range stored.AllCopies() {
		used[cp.HolderKeyID] = true
	}
	for _, id := range ids {
		if !used[id] {
			_ = w.deps.Keys.DeleteKey(ctx, id)
		}
	}
}
