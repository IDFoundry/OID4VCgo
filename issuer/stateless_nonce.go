package issuer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/b64url"
)

// NonceSpender is a NonceStore that also records the c_nonces the
// Nonce Endpoint issues statelessly (Dependencies.NonceKeys) as spent,
// so each is still used once. The Nonce Endpoint then writes nothing:
// a record is written only when a Credential Request, already
// authorized by its access token, spends the nonce.
type NonceSpender interface {
	NonceStore

	// Spend records issuance.Nonce as used by issuance.Owner until
	// issuance.ExpiresAt. It returns an error wrapping ErrNonceUnknown
	// if the nonce is recorded already, under any Owner, and any other
	// error only when it couldn't answer. A store may forget the record
	// after ExpiresAt, by its own clock or the time a sweep is given:
	// ExpiresAt is 5 minutes past the nonce's own expiry, so the nonce
	// has expired by then on every replica whose clock is no more than
	// that behind (see Dependencies.NonceKeys). The Issuer spends
	// under an Owner its Consume never asks for, so Consume, which
	// returns only a nonce recorded under the Owner it's given, never
	// takes a spent nonce for an issued one.
	Spend(ctx context.Context, issuance NonceIssuance) error
}

// MinNonceKeyBytes and MaxNonceKeys bound Dependencies.NonceKeys.
//
// Each key is a secret of at least MinNonceKeyBytes bytes from a
// cryptographically secure random source, kept in a secret manager and
// the same on every replica: crypto/rand's Read into a
// MinNonceKeyBytes slice, or `openssl rand 32`. Hex or base64 text of
// MinNonceKeyBytes random bytes works too, its characters taken as the
// key's bytes (`openssl rand -hex 32` is 64 bytes, `openssl rand
// -base64 32` 44). Never a password or passphrase, nor anything derived
// from one: whoever learns or guesses a key can make c_nonces this
// issuer accepts, with any expiry within Limits.NonceLifetime, and so
// proofs ahead of time. Under AssuranceProduction, New refuses a key
// that plainly isn't random: one with fewer than four distinct byte
// values, or that repeats a pattern shorter than half its length, as an
// unset key, a repeated character or a word repeated to length does. A
// random key, in any of the three forms, is refused with a probability
// below 2^-67. Passing the check doesn't make a key random.
const (
	MinNonceKeyBytes = 32
	MaxNonceKeys     = 8
)

// statelessNoncePrefix starts every c_nonce issued with
// Dependencies.NonceKeys, telling it from one a NonceStore holds.
const statelessNoncePrefix = "s1."

// Sizes of a stateless c_nonce's parts: its expiry (Unix seconds,
// big-endian), its randomness and its HMAC-SHA256 tag.
const (
	statelessNonceExpBytes    = 8
	statelessNonceRandomBytes = 16
	statelessNonceTagBytes    = sha256.Size
	statelessNonceBytes       = statelessNonceExpBytes + statelessNonceRandomBytes + statelessNonceTagBytes
)

// statelessNonceDomain separates this tag from any other a key might
// be used for.
const statelessNonceDomain = "oid4vcgo issuer c_nonce s1\x00"

// NonceMAC supplies HMAC-SHA256 under one non-exportable key. MAC receives
// the complete domain-separated message and must honor ctx and return 32 bytes.
type NonceMAC interface {
	MAC(ctx context.Context, message []byte) ([]byte, error)
}

func (d Dependencies) nonceKeyCount() int { return len(d.NonceKeys) + len(d.NonceMACs) }

var errNonceProvider = errors.New("issuer: nonce MAC provider unavailable")

// validateNonceKeys checks Dependencies.NonceKeys: at most MaxNonceKeys
// keys of at least MinNonceKeyBytes, with a Nonces store that can
// spend.
func validateNonceKeys(deps Dependencies) error {
	if deps.nonceKeyCount() == 0 {
		return nil
	}
	if len(deps.NonceKeys) != 0 && len(deps.NonceMACs) != 0 {
		return errors.New("issuer: choose nonce_keys or nonce_macs")
	}
	if deps.nonceKeyCount() > MaxNonceKeys {
		return fmt.Errorf("issuer: dependencies: nonce_keys or nonce_macs has %d keys, more than %d", deps.nonceKeyCount(), MaxNonceKeys)
	}
	for i, source := range deps.NonceMACs {
		if source == nil || isNilPointer(source) {
			return fmt.Errorf("issuer: dependencies: nonce_macs[%d] is nil", i)
		}
	}
	for i, key := range deps.NonceKeys {
		if len(key) < MinNonceKeyBytes {
			return fmt.Errorf("issuer: dependencies: nonce_keys[%d] is %d bytes, fewer than %d", i, len(key), MinNonceKeyBytes)
		}
	}
	if _, ok := deps.Nonces.(NonceSpender); !ok {
		return fmt.Errorf("issuer: dependencies: nonces must be an issuer.NonceSpender when nonce_keys is set")
	}
	return nil
}

// checkProductionNonceKeys rejects predictable deployment keys.
func checkProductionNonceKeys(keys [][]byte) error {
	for i, key := range keys {
		if err := assurancecheck.RandomKey(key); err != nil {
			return fmt.Errorf("dependencies.nonce_keys[%d] isn't random: it %w; under AssuranceProduction each key must be random bytes, as issuer.MinNonceKeyBytes says", i, err)
		}
	}
	return nil
}

// statelessNonce is a c_nonce for owner expiring at exp, tagged with
// key: its expiry and randomness, and an HMAC binding both to owner.
func (iss *Issuer) statelessNonce(ctx context.Context, exp time.Time) (string, error) {
	raw := make([]byte, statelessNonceBytes)
	binary.BigEndian.PutUint64(raw, uint64(exp.Unix())) // #nosec G115 -- a time after 1970, from Clock.Now plus NonceLifetime
	if _, err := io.ReadFull(iss.deps.Random, raw[statelessNonceExpBytes:statelessNonceExpBytes+statelessNonceRandomBytes]); err != nil {
		return "", err
	}
	body := raw[:statelessNonceExpBytes+statelessNonceRandomBytes]
	tag, err := iss.deps.statelessNonceTag(ctx, 0, iss.storeOwner(), body)
	if err != nil {
		return "", err
	}
	copy(raw[len(body):], tag)
	return statelessNoncePrefix + b64url.Encoding{}.EncodeToString(raw), nil
}

func (d Dependencies) statelessNonceTag(ctx context.Context, index int, owner string, body []byte) ([]byte, error) {
	message := make([]byte, 0, len(statelessNonceDomain)+len(owner)+1+len(body))
	message = append(message, statelessNonceDomain...)
	message = append(message, owner...)
	message = append(message, 0)
	message = append(message, body...)
	if len(d.NonceMACs) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(errNonceProvider, err)
		}
		tag, err := d.NonceMACs[index].MAC(ctx, message)
		if err != nil {
			return nil, errors.Join(errNonceProvider, err)
		}
		if len(tag) != sha256.Size {
			return nil, fmt.Errorf("%w: expected %d bytes", errNonceProvider, sha256.Size)
		}
		return tag, nil
	}
	mac := hmac.New(sha256.New, d.NonceKeys[index])
	mac.Write(message)
	return mac.Sum(nil), nil
}

// errStatelessNonceForged is why a stateless c_nonce none of the keys
// tagged for this owner is refused.
var errStatelessNonceForged = errors.New("the c_nonce's tag doesn't verify under any nonce key")

// openStatelessNonce is the expiry of nonce, a stateless c_nonce, if
// one of keys tagged it for owner.
func (iss *Issuer) openStatelessNonce(ctx context.Context, nonce string) (time.Time, error) {
	// A nonce is spent by its string, so no other string may decode to
	// its bytes: b64url refuses one differing in the last character's
	// unused bits, and one with a '\r' or '\n' inserted, which
	// encoding/base64 skips even in Strict mode.
	raw, err := b64url.Encoding{}.DecodeString(strings.TrimPrefix(nonce, statelessNoncePrefix))
	if err != nil || len(raw) != statelessNonceBytes {
		return time.Time{}, errors.New("the c_nonce is malformed")
	}
	body, tag := raw[:statelessNonceExpBytes+statelessNonceRandomBytes], raw[statelessNonceExpBytes+statelessNonceRandomBytes:]
	var unavailable error
	for i := 0; i < iss.deps.nonceKeyCount(); i++ {
		want, err := iss.deps.statelessNonceTag(ctx, i, iss.storeOwner(), body)
		if err != nil {
			unavailable = err
			continue
		}
		if hmac.Equal(tag, want) {
			exp := binary.BigEndian.Uint64(body)
			if exp > uint64(maxUnixSeconds) {
				return time.Time{}, errors.New("the c_nonce's expiry is out of range")
			}
			return time.Unix(int64(exp), 0), nil // #nosec G115 -- bounded above
		}
	}
	if unavailable != nil {
		return time.Time{}, unavailable
	}
	return time.Time{}, errStatelessNonceForged
}

// maxUnixSeconds bounds a stateless c_nonce's expiry: year 9999.
const maxUnixSeconds = 253402300799

// spendStatelessNonce is consumeNonce for a c_nonce issued with
// Dependencies.NonceKeys: its tag is checked against every key, its
// expiry against the clock and NonceLifetime, and only then is it
// recorded as spent.
func (iss *Issuer) spendStatelessNonce(ctx context.Context, nonce string) error {
	exp, err := iss.openStatelessNonce(ctx, nonce)
	if errors.Is(err, errNonceProvider) {
		return err
	}
	if err != nil {
		return newError(ErrorInvalidNonce, 400, unknownNonce, err)
	}
	now := iss.deps.Clock.Now()
	if now.After(exp) {
		return newError(ErrorInvalidNonce, 400, "nonce has expired", nil)
	}
	if exp.Sub(now) > iss.cfg.Limits.NonceLifetime {
		// Issued under a longer NonceLifetime than this issuer's now.
		return newError(ErrorInvalidNonce, 400, "nonce has expired", errors.New("the c_nonce outlives limits.nonce_lifetime"))
	}
	spender := iss.deps.Nonces.(NonceSpender) // validateNonceKeys
	err = spender.Spend(ctx, NonceIssuance{Nonce: nonce, Owner: spentNonceOwner(iss.storeOwner()), ExpiresAt: exp.Add(spentNonceMargin)})
	if errors.Is(err, ErrNonceUnknown) {
		return newError(ErrorInvalidNonce, 400, unknownNonce, err)
	}
	if err != nil {
		return fmt.Errorf("issuer: spend c_nonce: %w", err)
	}
	return nil
}

// spentNonceOwner is the Owner a stateless c_nonce is spent under: one
// no Credential Issuer's Consume asks for (a Config.Issuer is a URL,
// with no space), so a store's record of a spent nonce is never
// consumed as an issued one, by a replica without NonceKeys say.
// Spend refuses a nonce recorded under any Owner, so a nonce spent
// under the plain Owner, as v0.69.0 did, is still spent once.
func spentNonceOwner(owner string) string {
	return "c_nonce spent by " + owner
}

// spentNonceMargin keeps a spent c_nonce's record past the nonce's
// expiry, so that a store swept by a clock running ahead of this
// replica's doesn't forget a nonce this replica still accepts. It is
// the clock difference a deployment may have between the clock that
// expires records (a sweep's now, or a store's own) and any replica's:
// forgotten by a clock further ahead, the record no longer stops a
// replica accepting the nonce again. Dependencies.NonceKeys,
// NonceSpender and DEPLOYING.md state it; change them with it.
const spentNonceMargin = 5 * time.Minute

// isStatelessNonce reports whether nonce has a stateless c_nonce's
// form; a NonceStore's never does.
func isStatelessNonce(nonce string) bool {
	return strings.HasPrefix(nonce, statelessNoncePrefix)
}
