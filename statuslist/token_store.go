package statuslist

import (
	"context"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/listhttp"
)

// TokenStore shares the tokens a list's Publishers sign between the
// replicas serving it (Publisher.Tokens), so that one of them signs a
// list's token at a time and the others serve it, rather than each
// reading every status and signing its own. identifierlist.Publisher
// shares its tokens through one too.
//
// A list has a version: a number that grows whenever one of its
// statuses changes, in the same transaction as the change. A replica
// serves a stored token signed from the list's current version (or a
// later one) within CacheFor; once there's none, the replica that takes
// the list's lease (Claim) reads the version, then the statuses, signs a
// token and stores it with that version (Put), and the others serve it
// from their next check. A replica that can't take the lease serves
// the stored token only for a bounded time (Publisher.Tokens), then
// signs its own, so a holder that keeps renewing its lease but can't
// sign holds no replica to a stale token. A store that keeps no versions — every list
// at version zero — still shares tokens: a status change is then
// served once the token's CacheFor has passed, or at once when the
// replica that made it calls the Publisher's Invalidate, as without a
// TokenStore — provided the replicas' clocks agree. Such a store orders
// a list's tokens only by when they were signed, so the token
// Invalidate has signed replaces the stored one only if it was signed
// later. A replica whose clock runs ahead can have a token stored that
// it signed before the change but dated after it: every replica, the
// one that called Invalidate too from its next check, then serves that
// token until it's CacheFor old by their clocks, up to CacheFor plus
// the skew after the change. A store that keeps versions doesn't
// depend on the clocks for this: the change raises the version, and a
// token signed from it replaces one signed from an earlier version,
// whenever that was signed. sqlstore's StatusListTokenStore keeps a
// status list's versions; an identifier list has none, so its replicas
// need synchronised clocks for Invalidate to take effect at once.
//
// A store preserves the signing identity (StoredToken.Signer) alongside
// a token. A replica serves only tokens with its own signing identity.
// After a key or certificate changes, then, a replica signs its own
// token rather than serve one the old signer signed — which a relying
// party would refuse once the old signer is revoked. While replicas
// with different signers serve a list, as during a rollout, each signs
// its own and the newer stays stored: the token changes hands about
// once per TokensCheck until the rollout ends.
//
// A list is named by its uri, and each of its forms has its own token
// and lease. Times are kept to the millisecond. sqlstore's
// StatusListTokenStore is one, its versions kept by the status changes
// of its own StatusIndices.
type TokenStore interface {
	// Head returns the list's version and, without its bytes, the token
	// stored for form, if any.
	Head(ctx context.Context, uri string, form Form) (TokenHead, error)

	// Token returns the token stored for form, with its bytes, or false
	// if there's none.
	Token(ctx context.Context, uri string, form Form) (StoredToken, bool, error)

	// Claim gives holder the lease on signing form's token until until,
	// unless another holder's lease runs past now, and reports whether
	// holder holds it. One atomic step: of two concurrent Claims with
	// no live lease, one succeeds.
	Claim(ctx context.Context, uri string, form Form, holder string, now, until time.Time) (bool, error)

	// Put stores token as form's, unless the token stored is newer —
	// signed from a later version, or from the same one later — and
	// ends holder's lease, if it holds one.
	Put(ctx context.Context, uri string, form Form, holder string, token StoredToken) error
}

// StoredToken is a token in a TokenStore. Its fields:
//
//   - Bytes []byte: the signed token, as served.
//   - Version int64: the list's version it was signed from.
//   - SignedAt, Exp time.Time: when it was signed and the exclusive end
//     of its usable life, kept to the millisecond. The status list
//     publisher also bounds this by the signing chain's validity.
//   - Signer []byte: the publisher's opaque signing identity. For status
//     lists this is SHA-256 over the presented DER certificates in order.
//
// A TokenStore returns each field as Put stored it.
type StoredToken = listhttp.Stored

// TokenHead is what a TokenStore holds for one list and form, without
// the token's bytes. Its fields:
//
//   - Version int64: the list's version, zero when the store keeps none
//     or no status of the list has changed.
//   - Stored bool: whether a token is stored for the form.
//   - Token StoredToken: when Stored, that token's Version, SignedAt,
//     Exp and Signer, its Bytes nil.
type TokenHead = listhttp.Head

// DefaultTokensCheck is Publisher.TokensCheck's default: how often a
// replica asks its TokenStore for a newer token.
const DefaultTokensCheck = 5 * time.Second
