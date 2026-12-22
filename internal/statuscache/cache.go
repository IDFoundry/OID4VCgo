// Package statuscache is the engine behind statuslist.Cache, which
// identifierlist's Checker uses too: a bounded cache, keyed by uri and
// media type, of what a caller's verification of a status list token
// found that depends on the token's bytes alone, kept only once a
// caller has verified the token in full, from which every later caller
// checks it again against its own trust.
package statuscache

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
)

// Defaults for Options' zero values.
const (
	DefaultMaxEntries    = 256
	DefaultMaxBytes      = 64 << 20
	DefaultMaxAge        = 5 * time.Minute
	DefaultMaxFailureAge = 30 * time.Second
)

// RollbackTolerance is how much older than the newest token a Cache has
// verified for a uri a token fetched from it afterwards may be, when
// neither token's ttl is longer, before the check refuses it with
// ErrRolledBack: the clock differences and signing intervals of a
// Status Provider's replicas, which each sign their own token unless
// they share one, keep the tokens they serve within their ttl of one
// another.
const RollbackTolerance = 5 * time.Minute

// floorAgeWithoutExp is how long the floor a token without exp raises
// is kept: a token without exp is refused that long after its iat
// anyway (statuslist.DefaultMaxAgeWithoutExp).
const floorAgeWithoutExp = 24 * time.Hour

// ErrRolledBack is a check's error for a token fetched from a uri that
// was issued earlier, by more than RollbackTolerance and either token's
// ttl, than one the Cache has already verified for it, while that one
// hasn't expired: whoever serves the uri has gone back to an older
// list, which a Status Provider never does, so a revocation the newer
// list carried isn't undone by replaying the older one. The floor is
// this process's: another process's Cache starts without it.
var ErrRolledBack = errors.New("statuscache: the token is older than one already verified for its uri")

// Options bounds a Cache; a zero or negative field means its default.
type Options struct {
	// MaxEntries bounds the verified entries, and, apart from them, the
	// failures: a failure never evicts an entry.
	MaxEntries int
	// MaxBytes bounds the entries' and failures' bytes together, the
	// failures evicted first.
	MaxBytes int64
	MaxAge   time.Duration
	// MaxFailureAge is how long a failure is kept; never longer than
	// MaxAge.
	MaxFailureAge time.Duration
	// Clock is the clock entries expire by; nil means time.Now.
	Clock oid4vci.Clock
	// Store, when set, keeps the tokens the cache verified across
	// processes (statuslist.CacheStore), to revalidate rather than
	// download them again.
	Store Store
	// StoreKey, when set, authenticates the records Store keeps
	// (HMAC-SHA256): one that doesn't verify is dropped. Without it, a
	// record is trusted on a 304 only within MaxAge of its token's iat
	// (storedUsable).
	StoreKey []byte
}

// Store keeps named records across processes; statuslist.CacheStore
// documents it.
type Store interface {
	Load(name string) ([]byte, error)
	Save(name string, record []byte) error
	Remove(name string) error
}

// ContextStore extends Store for remote cache persistence.
type ContextStore interface {
	Store
	LoadContext(ctx context.Context, name string) ([]byte, error)
	SaveContext(ctx context.Context, name string, record []byte) error
	RemoveContext(ctx context.Context, name string) error
}

// Verified is what a caller's verification of a token tells the cache:
// the token's iat, exp and ttl, which bound how long it's kept, and a
// memo of what the verification found that depends on the token's
// bytes alone, which later callers Recheck, with its size in bytes.
type Verified struct {
	Iat      int64
	Exp, TTL *int64
	// PreferSignedFreshness gives a Token Status List's signed exp or
	// ttl precedence over HTTP freshness (draft-14 §8.2).
	PreferSignedFreshness bool
	Memo                  any
	MemoBytes             int
}

// Verify verifies token as the calling checker would without a cache.
type Verify func(token []byte) (Verified, error)

// Recheck checks the token another caller's Verify made memo of as the
// calling checker would check those bytes without a cache: it redoes
// every check that depends on the caller — its trust, options and
// clock — and skips only what depends on the bytes alone, which memo
// holds.
type Recheck func(memo any) error

// Validators are what a token was fetched with that a later fetch can
// revalidate it by (RFC 9110 §8.8): its response's ETag and
// Last-Modified, each empty when it had none.
type Validators struct{ ETag, LastModified string }

// Fetched is a fetch's outcome.
type Fetched struct {
	// Token is the token's bytes; nil when NotModified.
	Token []byte
	// NotModified is a 304 to a conditional fetch: the token held is
	// still the one served.
	NotModified bool
	// Validators are the response's, for the next fetch.
	Validators Validators
	// MaxAge is how long the response says it's fresh for (its
	// Cache-Control max-age less its Age), when it says.
	MaxAge *time.Duration
}

// Fetch fetches a token. With held validators that aren't zero it
// fetches conditionally, and a 304 is Fetched.NotModified; with zero
// ones a 304 is an error.
type Fetch func(ctx context.Context, held Validators) (Fetched, error)

type key struct{ uri, mediaType string }

type flightKey struct {
	key
	// policy names the fetcher's configuration: callers with different
	// fetch policies don't share a fetch, or its failure.
	policy string
}

// entry is a verified token's memo, under key, or a failure, under
// failure: a fetch's error, or bytes a check refused.
type entry struct {
	key     key
	failure *flightKey
	digest  [sha256.Size]byte
	memo    any
	err     error
	// token is the refused bytes, kept for other checks to verify
	// without fetching them again; nil when they're the verified
	// entry's under key, whose Recheck stands.
	token []byte
	// iat, exp and ttl are the verified token's, which bound how long a
	// fetch that finds it unchanged keeps it.
	iat                   int64
	exp, ttl              *int64
	preferSignedFreshness bool
	fetchMeta
	at      time.Time
	size    int64
	expires time.Time
	elem    *list.Element
}

// fetchMeta is what a fetch's response says about its token beyond its
// bytes.
type fetchMeta struct {
	validators Validators
	maxAge     *time.Duration
}

type flight struct {
	storeCancel context.CancelFunc // cancels a remote store read when its last waiter leaves
	done        chan struct{}
	token       []byte
	digest      [sha256.Size]byte
	at          time.Time
	err         error
	fetchMeta
	// prior is the expired entry the fetch revalidated, and
	// notModified that the response found it unchanged.
	prior       *entry
	notModified bool
	// held are the validators the fetch revalidated prior by.
	held Validators
	// stored is the token Options.Store kept, which the fetch
	// revalidated instead, with no prior, and fromStore that the
	// response found it unchanged: token is then stored.Token, verified
	// in full as a fetched one.
	stored    *record
	fromStore bool

	// turn is held by the caller verifying token, so that callers
	// sharing the fetch verify it once: the first whose Verify passes
	// sets memo, and the rest Recheck that.
	turn chan struct{}
	memo any
	ok   bool

	// Guarded by Cache.mu.
	fetched bool
	users   int
}

// floor is the latest iat of the tokens verified for key, with its
// ttl, kept until that token expires: a token older than it by more
// than RollbackTolerance and either ttl is refused (ErrRolledBack). It
// outlives the entry, which its ttl or an eviction may end sooner.
type floor struct {
	key     key
	iat     int64
	ttl     int64
	expires time.Time
	elem    *list.Element
}

// Cache is safe for concurrent use.
type Cache struct {
	opts        Options
	storeKeyErr error

	mu         sync.Mutex
	entries    map[key]*entry
	failures   map[flightKey]*entry
	lru        *list.List // of the entries, most recently used first
	failureLRU *list.List // of the failures, most recently used first
	bytes      int64      // of entries and failures together
	flights    map[flightKey]*flight
	floors     map[key]*floor
	floorLRU   *list.List // of *floor, most recently raised or confirmed first
}

// ValidateForProduction checks the configured cache clock and the
// strength of a supplied authentication key for persistent records.
func (c *Cache) ValidateForProduction(allowClockOffset bool) error {
	if c == nil {
		return errors.New("status cache must be initialized")
	}
	if c.storeKeyErr != nil {
		return c.storeKeyErr
	}
	_, err := assurancecheck.Clock(c.opts.Clock, true, allowClockOffset)
	return err
}

// ValidateStoreKey checks a supplied persistent-record authentication key.
// An empty key retains the separate unkeyed revalidation behavior.
func ValidateStoreKey(key []byte) error {
	if len(key) == 0 {
		return nil
	}
	if len(key) < 32 {
		return errors.New("status cache StoreKey needs at least 32 random bytes")
	}
	if err := assurancecheck.RandomKey(key); err != nil {
		return fmt.Errorf("status cache StoreKey %w", err)
	}
	return nil
}

// New returns an empty Cache bounded by opts.
func New(opts Options) *Cache {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}
	if opts.MaxFailureAge <= 0 {
		opts.MaxFailureAge = DefaultMaxFailureAge
	}
	opts.MaxFailureAge = min(opts.MaxFailureAge, opts.MaxAge)
	if opts.Clock == nil {
		opts.Clock = oid4vci.ClockFunc(time.Now)
	}
	opts.StoreKey = slices.Clone(opts.StoreKey)
	return &Cache{
		opts: opts, storeKeyErr: ValidateStoreKey(opts.StoreKey), entries: map[key]*entry{}, failures: map[flightKey]*entry{},
		lru: list.New(), failureLRU: list.New(), flights: map[flightKey]*flight{}, floors: map[key]*floor{}, floorLRU: list.New(),
	}
}

// Unwrap is the engine behind a *statuslist.Cache, nil for a nil one.
// statuslist sets it: identifierlist can't reach the Cache's
// unexported field, and an exported accessor would let any caller
// store a memo no check verified.
var Unwrap func(cache any) *Cache

// FetchConditional fetches uri as a statuslist.Fetcher, fetcher, would,
// asking for mediaType, and revalidates by held when they aren't zero.
// statuslist sets it, so that identifierlist's Checker can fetch
// conditionally without statuslist exporting it.
var FetchConditional func(ctx context.Context, fetcher any, uri, mediaType string, held Validators) (Fetched, error)

// FetchPolicy names a statuslist.Fetcher's fetch policy, by content:
// Check's policy, under which checks whose Fetchers would fetch alike
// share a fetch and its failure. statuslist sets it, so that
// identifierlist keys its checks as statuslist does.
var FetchPolicy func(fetcher any) string

// errStale has a check fetch afresh bytes a failure kept past what
// they allow.
var errStale = errors.New("statuscache: stale")

// errStoredUnusable has a check fetch afresh a token Options.Store kept
// that a 304 can't vouch for (storedUsable).
var errStoredUnusable = errors.New("statuscache: the kept token is too old to revalidate")

// Check runs recheck on the memo cached for uri and mediaType, if one
// is and hasn't expired, and returns nil when it passes. Otherwise —
// nothing cached, the entry expired, or recheck refused it — it
// fetches the token (one fetch for concurrent callers with the same
// policy), and verifies it: the first of those callers whose verify
// passes stores its memo, which the others recheck. An expired entry
// is never used: a failed refetch fails the check.
//
// A cached memo recheck refuses is fetched afresh rather than refused
// outright, since the list may have been reissued since: the cache
// never fails a check that would pass without it, beyond what its
// MaxAge allows, and its MaxFailureAge for a failure. A failed fetch
// fails every check with its policy for MaxFailureAge, and bytes a
// check refused are verified again by each check in that time instead
// of fetched, or, if they're the cached entry's, refused with its
// recheck's error.
func (c *Cache) Check(ctx context.Context, uri, mediaType, policy string, fetch Fetch, verify Verify, recheck Recheck) error {
	// A check whose caller has given up fails, as a fetch would, also
	// when the token is cached.
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.opts.Store != nil && c.storeKeyErr != nil {
		return c.storeKeyErr
	}
	k := key{uri, mediaType}
	fk := flightKey{k, policy}
	hit, memo, stale := c.lookup(k)
	var hitErr error
	if hit != nil {
		if hitErr = recheck(memo); hitErr == nil {
			return nil
		}
	}
	if failed := c.failure(fk); failed != nil {
		switch {
		case failed.err != nil:
			return failed.err
		case hit != nil && hit.digest == failed.digest:
			// The cached bytes, fetched again since and refused.
			return hitErr
		case failed.token != nil:
			if err := c.verifyKept(k, failed, verify); !errors.Is(err, errStale) {
				return err
			}
		}
	}
	err := c.fetchAndSettle(ctx, k, fk, fetch, stale, true, verify, recheck)
	if errors.Is(err, errStoredUnusable) {
		// Fetched again without the store's token: unconditionally.
		err = c.fetchAndSettle(ctx, k, fk, fetch, nil, false, verify, recheck)
	}
	return err
}

func (c *Cache) fetchAndSettle(ctx context.Context, k key, fk flightKey, fetch Fetch, stale *entry, useStore bool, verify Verify, recheck Recheck) error {
	f, err := c.fetch(ctx, fk, fetch, stale, useStore)
	if err != nil {
		return err
	}
	defer c.leave(fk, f)
	return c.settle(ctx, k, fk, f, verify, recheck)
}

// storedUsable reports whether the token Options.Store kept, verified
// as v, may be used on a 304 to the validators its record names. With
// Options.StoreKey the record was authenticated when it was loaded, so
// it may. Without one, anyone able to write the store could pair an
// older token, validly signed, with the validators the server serves
// now, which are public: the token is then used only within MaxAge of
// its iat (and its iat plus ttl, if shorter), as long as one a fetch
// just returned could be kept.
func (c *Cache) storedUsable(v Verified) bool {
	if len(c.opts.StoreKey) > 0 {
		return true
	}
	iat := time.Unix(v.Iat, 0)
	limit := v.limitByTTL(iat.Add(c.opts.MaxAge))
	return c.opts.Clock.Now().Before(limit)
}

// lookup is the unexpired entry under k, and its memo, or else the
// expired one a fetch may revalidate, stale. An expired entry without
// validators is removed; one with them is kept, unused, until a fetch
// finds it unchanged or replaces it.
func (c *Cache) lookup(k key) (hit *entry, memo any, stale *entry) {
	now := c.opts.Clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok {
		return nil, nil, nil
	}
	if !now.Before(e.expires) {
		if e.validators == (Validators{}) {
			c.remove(e)
			return nil, nil, nil
		}
		return nil, nil, e
	}
	c.lru.MoveToFront(e.elem)
	return e, e.memo, nil
}

// failure is the unexpired failure under fk; an expired one is
// removed. Its fields don't change once it's stored.
func (c *Cache) failure(fk flightKey) *entry {
	now := c.opts.Clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.failures[fk]
	if !ok {
		return nil
	}
	if !now.Before(f.expires) {
		c.remove(f)
		return nil
	}
	c.failureLRU.MoveToFront(f.elem)
	return f
}

// verifyKept verifies the bytes a failure kept, and stores them once
// verify passes. It returns errStale when they're older than they may
// be used: a fresh fetch's are then needed. Bytes older than the uri's
// floor are refused (ErrRolledBack), and that failure replaces them.
func (c *Cache) verifyKept(k key, failed *entry, verify Verify) error {
	v, err := verify(failed.token)
	if err != nil {
		return err
	}
	if !c.opts.Clock.Now().Before(c.expiry(v, failed.at, failed.maxAge)) {
		return errStale
	}
	if err := c.store(k, failed.digest, v, failed.at, failed.fetchMeta); err != nil {
		c.fail(*failed.failure, failed.at, err)
		return err
	}
	return nil
}

// fetch runs fetch once for every concurrent caller with fk, and
// returns its flight once the fetch is done; the caller then settles
// it, and leaves it. The flight that starts it revalidates stale, when
// set, by its validators. The fetch doesn't end with the context of the
// caller that started it, so that caller's cancellation doesn't fail
// the others: each waits for it or for its own ctx. The fetcher's HTTP
// timeout bounds it. A failed fetch is kept, as a failure, for
// MaxFailureAge. With useStore false, a token Options.Store kept isn't
// revalidated: the fetch is unconditional, unless stale is set.
func (c *Cache) fetch(ctx context.Context, fk flightKey, fetch Fetch, stale *entry, useStore bool) (*flight, error) {
	c.mu.Lock()
	f, ok := c.flights[fk]
	if !ok {
		f = &flight{done: make(chan struct{}), turn: make(chan struct{}, 1)}
		var held Validators
		if stale != nil {
			// Read under c.mu, which store changes them under.
			f.prior, held = stale, stale.validators
			f.held = held
		}
		c.flights[fk] = f
		shared := context.WithoutCancel(ctx)
		if _, contextual := c.opts.Store.(ContextStore); contextual && useStore {
			shared, f.storeCancel = context.WithCancel(shared)
		}
		go c.fly(shared, fk, f, fetch, held, useStore)
	}
	f.users++
	c.mu.Unlock()
	select {
	case <-f.done:
		if f.err != nil {
			c.leave(fk, f)
			return nil, f.err
		}
		return f, nil
	case <-ctx.Done():
		c.leave(fk, f)
		return nil, ctx.Err()
	}
}

// fly is flight f's fetch, with held the validators of the entry it
// refreshes (none if none), or of the stored record when useStore and
// there's no entry; it settles f and closes f.done.
func (c *Cache) fly(ctx context.Context, fk flightKey, f *flight, fetch Fetch, held Validators, useStore bool) {
	if f.storeCancel != nil {
		defer f.storeCancel()
	}
	defer func() {
		if recover() != nil {
			c.mu.Lock()
			f.err = errors.New("statuscache: background operation panicked")
			c.endFlight(fk, f)
			c.mu.Unlock()
		}
		close(f.done)
	}()
	if f.prior == nil && useStore {
		if f.stored = c.load(ctx, fk.key); f.stored != nil {
			held = f.stored.validators()
		}
	}
	res, err := callFetch(ctx, fetch, held)
	at := c.opts.Clock.Now()
	res, digest, fromStore, err := settleFetched(res, err, f.stored, f.prior, held)
	c.mu.Lock()
	defer c.mu.Unlock()
	f.token, f.digest, f.at, f.err, f.fetched = res.Token, digest, at, err, true
	f.notModified, f.fromStore, f.fetchMeta = res.NotModified, fromStore, fetchMeta{validators: res.Validators, maxAge: res.MaxAge}
	if err != nil && (f.storeCancel == nil || f.users > 0) {
		c.storeFailure(&entry{failure: &fk, err: err, at: at}, at)
	}
	if err != nil || f.users == 0 {
		c.endFlight(fk, f)
	}
}

// callFetch is fetch(ctx, held), a panic returned as its error: fly
// runs on a goroutine of its own, where a panic would end the process,
// rather than fail the checks waiting on the flight.
func callFetch(ctx context.Context, fetch Fetch, held Validators) (res Fetched, err error) {
	defer func() {
		if recover() != nil {
			res, err = Fetched{}, errors.New("statuscache: the fetch panicked")
		}
	}()
	if err := ctx.Err(); err != nil {
		return Fetched{}, err
	}
	return fetch(ctx, held)
}

// settleFetched makes what fetch answered, with held the validators it
// was sent, into the token to verify and its digest: for a 304, the
// stored or prior token (fromStore when the stored one), with held when
// the 304 repeats no validators.
func settleFetched(res Fetched, err error, stored *record, prior *entry, held Validators) (Fetched, [sha256.Size]byte, bool, error) {
	var digest [sha256.Size]byte
	fromStore := false
	switch {
	case err != nil:
	case res.NotModified && stored != nil:
		// The stored token is still the one served: verified in
		// full, as a fetched one.
		res.Token, res.NotModified, fromStore = stored.Token, false, true
		if res.Validators == (Validators{}) {
			res.Validators = held
		}
		digest = sha256.Sum256(res.Token)
	case res.NotModified && prior == nil:
		err = errors.New("statuscache: a 304 to an unconditional fetch")
	case res.NotModified:
		digest = prior.digest
		if res.Validators == (Validators{}) {
			// A 304 needn't repeat them (RFC 9110 §15.4.5).
			res.Validators = held
		}
	default:
		digest = sha256.Sum256(res.Token)
	}
	return res, digest, fromStore, err
}

// settle verifies f's token for the caller: with verify if no caller
// sharing f has passed it yet, storing its memo once it does, and with
// recheck on that memo otherwise. Bytes a check refuses are kept as a
// failure. New callers join f until its first verification ends, so
// that a token is verified once however many checks wait for it.
func (c *Cache) settle(ctx context.Context, k key, fk flightKey, f *flight, verify Verify, recheck Recheck) error {
	select {
	case f.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if f.ok {
		memo := f.memo
		<-f.turn
		if err := recheck(memo); err != nil {
			c.refuse(fk, f)
			return err
		}
		return nil
	}
	// This caller verifies f. However that ends, a panic in verify or
	// recheck included, f ends with it, so later callers fetch afresh,
	// and the turn passes to the next caller waiting on f, which
	// verifies it again if this one didn't pass it, rather than wait for
	// a turn that's never given back.
	defer func() {
		c.mu.Lock()
		c.endFlight(fk, f)
		c.mu.Unlock()
		<-f.turn
	}()
	if f.notModified {
		return c.settleNotModified(ctx, k, fk, f, recheck)
	}
	v, err := verify(f.token)
	if err == nil && f.fromStore && !c.storedUsable(v) {
		// Unauthenticated, and too old for a 304 to vouch for it: a
		// 304 confirms the validators the record names, not the bytes
		// kept with them. The caller downloads the token instead.
		c.unsave(ctx, k)
		err = errStoredUnusable
	}
	if err == nil {
		err = c.store(k, f.digest, v, f.at, f.fetchMeta)
	}
	switch {
	case err == nil:
		f.memo, f.ok = v.Memo, true
		c.save(ctx, k, f)
	case errors.Is(err, ErrRolledBack):
		// An older token than the uri has served, however it verifies:
		// kept as a failed fetch, so the checks that follow don't fetch
		// it again to refuse it again. One the store kept is dropped,
		// so the next check downloads the uri's token.
		c.fail(fk, f.at, err)
		if f.fromStore {
			c.unsave(ctx, k)
		}
	case f.fromStore:
		// Bytes the store kept that don't verify, whatever the server's
		// validators say: the next check downloads the token, as one
		// whose memo a 304 kept that a check refuses.
		c.unsave(ctx, k)
	default:
		c.refuse(fk, f)
	}
	return err
}

// settleNotModified is settle of a flight whose fetch found its prior
// entry unchanged: the caller holds f.turn, which settle gives back.
// The entry's memo is checked again, as a cached one would be, and
// kept for as long as the response allows once a check passes it. One
// no check passes is dropped, so that the next check fetches the token
// in full.
func (c *Cache) settleNotModified(ctx context.Context, k key, fk flightKey, f *flight, recheck Recheck) error {
	prior := f.prior
	err := recheck(prior.memo)
	if err == nil {
		// The entry's own token, which raised the uri's floor when it
		// was stored; store refuses it only when a newer token stored
		// under k since raised the floor past it.
		err = c.store(k, prior.digest, Verified{
			Iat: prior.iat, Exp: prior.exp, TTL: prior.ttl, PreferSignedFreshness: prior.preferSignedFreshness,
			Memo: prior.memo, MemoBytes: int(prior.size),
		}, f.at, f.fetchMeta)
	}
	if err == nil {
		f.memo, f.ok = prior.memo, true
		if f.validators != f.held {
			c.resave(ctx, k, prior.digest, f.validators)
		} else {
			c.touch(ctx, k)
		}
	} else {
		c.mu.Lock()
		if c.entries[k] == prior {
			c.remove(prior)
		}
		c.mu.Unlock()
	}
	return err
}

// leave is a caller done with f: the last to leave a fetched flight
// ends it, so that no later caller joins a fetch that may be old.
func (c *Cache) leave(fk flightKey, f *flight) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f.users--
	if f.users == 0 && f.storeCancel != nil {
		f.storeCancel()
		c.endFlight(fk, f)
		return
	}
	if f.users == 0 && f.fetched {
		c.endFlight(fk, f)
	}
}

// endFlight has later callers with fk fetch afresh rather than join f;
// c.mu is held.
func (c *Cache) endFlight(fk flightKey, f *flight) {
	if c.flights[fk] == f {
		delete(c.flights, fk)
	}
}

// expiry is when a token verified as v, fetched at with a response
// fresh for maxAge, leaves the cache. The local bound always applies.
func (c *Cache) expiry(v Verified, at time.Time, maxAge *time.Duration) time.Time {
	expires := at.Add(c.opts.MaxAge)
	useHTTPAge := !v.PreferSignedFreshness || (v.Exp == nil && v.TTL == nil)
	if maxAge != nil && useHTTPAge {
		expires = earlier(expires, at.Add(max(*maxAge, 0)))
	}
	if v.Exp != nil {
		expires = earlier(expires, time.Unix(*v.Exp, 0))
	}
	return v.limitByTTL(expires)
}

// limitByTTL also bounds an unauthenticated stored token on a 304. A
// positive JWT ttl below one second is reported as zero whole seconds.
// It cannot be reused even if its iat is slightly ahead of our clock.
func (v Verified) limitByTTL(deadline time.Time) time.Time {
	if v.TTL == nil {
		return deadline
	}
	ttl := *v.TTL
	if ttl <= 0 {
		return time.Time{}
	}
	if v.Iat > math.MaxInt64-ttl {
		return deadline
	}
	return earlier(deadline, time.Unix(v.Iat+ttl, 0))
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// store caches the memo of the token with digest, verified as v and
// fetched at with meta, under k, unless it has already expired or is
// larger than the whole cache. A token older than k's floor is refused
// with ErrRolledBack, cached or not; otherwise it raises the floor,
// cached or not.
func (c *Cache) store(k key, digest [sha256.Size]byte, v Verified, at time.Time, meta fetchMeta) error {
	now := c.opts.Clock.Now()
	expires := c.expiry(v, at, meta.maxAge)
	size := int64(max(v.MemoBytes, 0))
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.raiseFloor(k, v, now); err != nil {
		return err
	}
	if !now.Before(expires) || size > c.opts.MaxBytes {
		return nil
	}
	if e, ok := c.entries[k]; ok {
		// The same bytes, fetched again: kept as long as the new fetch
		// allows.
		if e.digest == digest {
			e.expires, e.fetchMeta = expires, meta
			c.lru.MoveToFront(e.elem)
			return nil
		}
		c.remove(e)
	}
	c.insert(&entry{key: k, digest: digest, memo: v.Memo, iat: v.Iat, exp: v.Exp, ttl: v.TTL,
		preferSignedFreshness: v.PreferSignedFreshness, fetchMeta: meta, size: size, expires: expires})
	return nil
}

// raiseFloor refuses a token verified as v for k that is older than
// k's floor, and otherwise raises the floor to it, when later; at most
// MaxEntries floors are kept, the least recently raised or confirmed
// dropped first. c.mu is held.
func (c *Cache) raiseFloor(k key, v Verified, now time.Time) error {
	fl, ok := c.floors[k]
	if ok && !now.Before(fl.expires) {
		c.removeFloor(fl)
		ok = false
	}
	if ok {
		if v.Iat < fl.iat-tolerance(fl.ttl, v.TTL) {
			return fmt.Errorf("%w: %s: issued at %d, after one issued at %d", ErrRolledBack, k.uri, v.Iat, fl.iat)
		}
		c.floorLRU.MoveToFront(fl.elem)
	} else {
		fl = &floor{key: k}
		fl.elem = c.floorLRU.PushFront(fl)
		c.floors[k] = fl
		for len(c.floors) > c.opts.MaxEntries {
			c.removeFloor(c.floorLRU.Back().Value.(*floor))
		}
	}
	if !ok || v.Iat >= fl.iat {
		fl.iat, fl.ttl, fl.expires = v.Iat, 0, time.Unix(v.Iat, 0).Add(floorAgeWithoutExp)
		if v.TTL != nil {
			fl.ttl = *v.TTL
		}
		if v.Exp != nil {
			fl.expires = time.Unix(*v.Exp, 0)
		}
	}
	return nil
}

// tolerance is how much older than a floor with ttl a token with ttl
// may be: RollbackTolerance, or either ttl when longer.
func tolerance(floorTTL int64, ttl *int64) int64 {
	t := max(floorTTL, int64(RollbackTolerance/time.Second))
	if ttl != nil {
		t = max(t, *ttl)
	}
	return t
}

// removeFloor drops fl; c.mu is held.
func (c *Cache) removeFloor(fl *floor) {
	c.floorLRU.Remove(fl.elem)
	delete(c.floors, fl.key)
}

// fail keeps err as fk's fetch's failure, for MaxFailureAge after at.
func (c *Cache) fail(fk flightKey, at time.Time, err error) {
	now := c.opts.Clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.storeFailure(&entry{failure: &fk, err: err, at: at}, now)
}

// refuse keeps f's token, which a check refused, as a failure under fk,
// unless the token is the verified entry's, whose recheck then stands.
func (c *Cache) refuse(fk flightKey, f *flight) {
	now := c.opts.Clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	failure := &entry{failure: &fk, digest: f.digest, at: f.at, fetchMeta: f.fetchMeta}
	if e, ok := c.entries[fk.key]; !ok || e.digest != f.digest {
		failure.token, failure.size = f.token, int64(len(f.token))
	}
	if old, ok := c.failures[fk]; ok && old.digest == failure.digest && old.err == nil {
		return
	}
	c.storeFailure(failure, now)
}

// storeFailure keeps failure for MaxFailureAge after its fetch; c.mu
// is held.
func (c *Cache) storeFailure(failure *entry, now time.Time) {
	if old, ok := c.failures[*failure.failure]; ok {
		c.remove(old)
	}
	failure.expires = failure.at.Add(c.opts.MaxFailureAge)
	if !now.Before(failure.expires) || failure.size > c.opts.MaxBytes {
		return
	}
	c.insert(failure)
}

// insert adds e, and evicts the least recently used until the cache is
// within its bounds: the failures first, so that a run of failing
// fetches or refused tokens never evicts a verified entry, and a
// failure that doesn't fit beside the entries goes itself; c.mu is
// held.
func (c *Cache) insert(e *entry) {
	if e.failure != nil {
		e.elem = c.failureLRU.PushFront(e)
		c.failures[*e.failure] = e
	} else {
		e.elem = c.lru.PushFront(e)
		c.entries[e.key] = e
	}
	c.bytes += e.size
	for c.failureLRU.Len() > c.opts.MaxEntries || c.bytes > c.opts.MaxBytes && c.failureLRU.Len() > 0 {
		c.remove(c.failureLRU.Back().Value.(*entry))
	}
	for c.lru.Len() > c.opts.MaxEntries || c.bytes > c.opts.MaxBytes {
		c.remove(c.lru.Back().Value.(*entry))
	}
}

// remove drops e; c.mu is held.
func (c *Cache) remove(e *entry) {
	if e.failure != nil {
		c.failureLRU.Remove(e.elem)
		delete(c.failures, *e.failure)
	} else {
		c.lru.Remove(e.elem)
		delete(c.entries, e.key)
	}
	c.bytes -= e.size
}

// Purge drops every entry and failure. The floors stay: a list fetched
// afresh is still refused when it's older than one verified before.
func (c *Cache) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	clear(c.failures)
	c.lru.Init()
	c.failureLRU.Init()
	c.bytes = 0
}

// Len is how many verified entries c holds, and the total size of
// everything it holds, failures included.
func (c *Cache) Len() (entries int, size int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries), c.bytes
}

// record is what Options.Store keeps of a token: its bytes, and the
// validators its response gave, for the next process to revalidate it
// by. Only a token a check verified in full, whose response gave
// validators, is kept. With Options.StoreKey, MAC authenticates the
// rest (recordMAC).
type record struct {
	URI          string `json:"uri"`
	MediaType    string `json:"media_type"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	Token        []byte `json:"token"`
	MAC          []byte `json:"mac,omitempty"`
}

// recordMAC is r's HMAC-SHA256 under key: over a domain separator and
// each of its fields, length-prefixed.
func recordMAC(key []byte, r *record) []byte {
	m := hmac.New(sha256.New, key)
	for _, field := range [][]byte{[]byte("oid4vcgo statuscache record v1"), []byte(r.URI), []byte(r.MediaType), []byte(r.ETag), []byte(r.LastModified), r.Token} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(field)))
		m.Write(n[:])
		m.Write(field)
	}
	return m.Sum(nil)
}

func (r *record) validators() Validators {
	return Validators{ETag: r.ETag, LastModified: r.LastModified}
}

// recordName is the name k's record is kept under.
func recordName(k key) string {
	sum := sha256.Sum256([]byte(k.uri + "\x00" + k.mediaType))
	return hex.EncodeToString(sum[:])
}

// load is the record Options.Store keeps for k, nil when it keeps none
// it can use. The store's failures only cost a download: they're not
// the check's.
func (c *Cache) load(ctx context.Context, k key) *record {
	if c.opts.Store == nil {
		return nil
	}
	var data []byte
	var err error
	if store, ok := c.opts.Store.(ContextStore); ok {
		data, err = store.LoadContext(ctx, recordName(k))
	} else {
		data, err = c.opts.Store.Load(recordName(k))
	}
	if err != nil || data == nil {
		return nil
	}
	var r record
	if json.Unmarshal(data, &r) != nil || r.URI != k.uri || r.MediaType != k.mediaType || len(r.Token) == 0 || r.validators() == (Validators{}) ||
		(len(c.opts.StoreKey) > 0 && !hmac.Equal(r.MAC, recordMAC(c.opts.StoreKey, &r))) {
		c.unsave(ctx, k)
		return nil
	}
	return &r
}

// save keeps f's token, which a check verified in full, in
// Options.Store under k, when its response gave validators to
// revalidate it by; when it gave none, a record kept for k is removed.
// A token the store gave back unchanged isn't written again.
func (c *Cache) save(ctx context.Context, k key, f *flight) {
	if c.opts.Store == nil {
		return
	}
	if f.validators == (Validators{}) {
		if f.stored != nil {
			c.unsave(ctx, k)
		}
		return
	}
	if f.fromStore && f.validators == f.stored.validators() {
		return
	}
	c.write(ctx, record{URI: k.uri, MediaType: k.mediaType, ETag: f.validators.ETag, LastModified: f.validators.LastModified, Token: f.token})
}

// resave keeps validators for the token with digest that
// Options.Store keeps under k, which a 304 gave with new validators.
func (c *Cache) resave(ctx context.Context, k key, digest [sha256.Size]byte, validators Validators) {
	r := c.load(ctx, k)
	if r == nil || sha256.Sum256(r.Token) != digest {
		return
	}
	if validators == (Validators{}) {
		c.unsave(ctx, k)
		return
	}
	r.ETag, r.LastModified = validators.ETag, validators.LastModified
	c.write(ctx, *r)
}

func (c *Cache) write(ctx context.Context, r record) {
	r.MAC = nil
	if len(c.opts.StoreKey) > 0 {
		r.MAC = recordMAC(c.opts.StoreKey, &r)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	name := recordName(key{r.URI, r.MediaType})
	if store, ok := c.opts.Store.(ContextStore); ok {
		_ = store.SaveContext(ctx, name, data)
		return
	}
	_ = c.opts.Store.Save(name, data)
}

// Toucher is a Store that can mark a record used without rewriting it,
// so that it's evicted after records used less recently.
type Toucher interface {
	Touch(name string) error
}

// touch marks k's record used, when Options.Store can: a 304 for a
// token in memory confirmed it.
func (c *Cache) touch(ctx context.Context, k key) {
	if t, ok := c.opts.Store.(interface {
		TouchContext(context.Context, string) error
	}); ok {
		_ = t.TouchContext(ctx, recordName(k))
		return
	}
	if t, ok := c.opts.Store.(Toucher); ok {
		_ = t.Touch(recordName(k))
	}
}

func (c *Cache) unsave(ctx context.Context, k key) {
	if store, ok := c.opts.Store.(ContextStore); ok {
		_ = store.RemoveContext(ctx, recordName(k))
		return
	}
	if c.opts.Store != nil {
		_ = c.opts.Store.Remove(recordName(k))
	}
}
