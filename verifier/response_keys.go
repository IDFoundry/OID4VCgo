package verifier

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"go.idfoundry.dev/fapigo/keys"
)

// MaxResponseKeyIDLength bounds, in bytes, the ID a ResponseKeys gives a
// key (keys.PublicKeyInfo.KeyID): each request's transaction records it.
const MaxResponseKeyIDLength = 512

// DefaultResponseKeyCalls is TransactionsConfig.ResponseKeyCalls'
// default: far more answers than a Wallet sends one request, and few
// enough that a request can't be made to cost many calls.
const DefaultResponseKeyCalls = 16

// responseSecretLength is the length, in bytes, of the secret a request
// has when its response decryption key is held by a ResponseKeys
// (Transaction.Secret).
const responseSecretLength = 32

// ResponseKeys creates the keys that requests' answers are encrypted
// to, and agrees with them, for a Verifier whose response decryption
// keys must stay outside its process: in an HSM, or a key management
// service. Set TransactionsConfig.ResponseKeys to one. Without it,
// Transactions generates each request's key itself and keeps it in the
// request's transaction, sealed where the store seals.
//
// A request still has a key of its own, as HAIP 1.0 §5 requires
// ("ephemeral encryption public keys specific to each Authorization
// Request"): a ResponseKeys is asked for one per request, never handed
// one key to serve them all.
//
// An answer is decrypted before anything about it is verified, and
// anyone who has seen a request (its QR code or link is enough) can
// send one, so each answer sent to a request costs one
// AgreeSharedSecret call, where a key Transactions holds costs none
// outside the process. TransactionsConfig.ResponseKeyCalls bounds the
// calls one request can cost, whichever instances its answers reach
// and whether or not the calls succeed; limit the rate of whatever
// begins requests for the rest.
//
// verifiertest.TestResponseKeysContract checks an implementation.
//
// Experimental: this interface is new, and its methods may change in a
// minor release. See COMPATIBILITY.md.
type ResponseKeys interface {
	// NewResponseKey creates a P-256 key for one request and returns its
	// public half (an *ecdh.PublicKey or *ecdsa.PublicKey) with the ID
	// AgreeSharedSecret is given to use it. It must create a new key on
	// each call; Transactions refuses one a request waiting at the
	// response endpoint already uses.
	//
	// The ID is the provider's own name for the key, a label or a path,
	// say: at most MaxResponseKeyIDLength bytes of UTF-8. Transactions
	// keeps it in the request's transaction and never publishes it. A
	// request names its key by the RFC 7638 thumbprint of the public
	// key.
	//
	// notAfter is when the request stops being answerable. Nothing is
	// decrypted with the key from then on, and nothing but the provider
	// deletes it, so delete it then. Until then it must stay usable,
	// whether or not the request has been answered: Transactions
	// decrypts what is sent to a completed request as it does what is
	// sent to a pending one, so that its replies don't tell the two
	// apart.
	NewResponseKey(ctx context.Context, notAfter time.Time) (keys.PublicKeyInfo, error)

	// AgreeSharedSecret returns the ECDH shared secret of the key
	// NewResponseKey returned with keyID and epk, an answer's ephemeral
	// public key: 32 bytes, the x-coordinate (RFC 7518 §4.6, NIST SP
	// 800-56A's Z). Transactions derives the content encryption key
	// from it. The signature is that of keys.ECDHAgreer's method, so
	// one adapter for a key store can serve FAPIgo, the issuer
	// (issuer.NewRequestDecryptionKey) and this.
	//
	// epk is a valid point of the curve, so an error is taken as the
	// provider's failure, never as the answer's: the answer isn't
	// refused, its sender gets a server error and the request stays
	// open. The call is one of the request's all the same
	// (TransactionsConfig.ResponseKeyCalls), which bounds what is asked
	// of a provider that is failing as of one that isn't.
	AgreeSharedSecret(ctx context.Context, keyID string, epk *ecdh.PublicKey) ([]byte, error)
}

// responseKeysFault is a failure of TransactionsConfig.ResponseKeys:
// the Verifier's own, like a store's, and not the answer's.
type responseKeysFault struct{ err error }

func (e *responseKeysFault) Error() string {
	return "verifier: transactions: response keys: " + e.err.Error()
}
func (e *responseKeysFault) Unwrap() error { return e.err }

// heldKey is a response decryption key a ResponseKeys holds, as the
// ecdh.KeyExchanger a decryption takes: its ECDH is the provider's
// AgreeSharedSecret under ctx, the context of the one call it's made
// for.
type heldKey struct {
	ctx    context.Context
	keys   ResponseKeys
	ref    string
	public *ecdh.PublicKey

	// spend, if set, is called before each agreement, to take one of
	// the request's calls (Transactions.spendKeyCall). A call the
	// provider then fails stays taken: it was made.
	spend func() error

	// fault is why ECDH last failed, when the provider did or the call
	// couldn't be counted, and limited is set when the request had no
	// call left: neither is the answer's doing, which is what a
	// decryption reports a failed agreement as.
	fault   error
	limited bool
}

func (k *heldKey) PublicKey() *ecdh.PublicKey { return k.public }

// publicKey is k's public half, and nil for a nil k: what a request's
// builder takes as the key to encrypt to, generating one without it.
func (k *heldKey) publicKey() *ecdh.PublicKey {
	if k == nil {
		return nil
	}
	return k.public
}
func (k *heldKey) Curve() ecdh.Curve { return ecdh.P256() }

func (k *heldKey) ECDH(epk *ecdh.PublicKey) ([]byte, error) {
	if k.spend != nil {
		switch err := k.spend(); {
		case errors.Is(err, errNoKeyCalls):
			k.limited = true
			return nil, err
		case err != nil:
			// Not counted, so not made: the bound holds whatever the
			// store does.
			k.fault = fmt.Errorf("count the call: %w", err)
			return nil, k.fault
		}
	}
	z, err := k.keys.AgreeSharedSecret(k.ctx, k.ref, epk)
	if err == nil && len(z) != 32 {
		err = fmt.Errorf("a P-256 agreement is 32 bytes, got %d", len(z))
	}
	if err != nil {
		k.fault = err
		return nil, err
	}
	return z, nil
}

// failure is why a decryption with k failed for a reason that isn't
// the answer's content: its provider's failure, or the store's in
// counting the call, as a serverFault, or
// the request having had its calls, as a refusal of the answer
// (ReasonTooManyAnswers). nil for neither, and for a nil k: a key
// Transactions holds itself.
func (k *heldKey) failure() error {
	switch {
	case k == nil:
		return nil
	case k.limited:
		return newError(ReasonTooManyAnswers, "the request was sent more answers than TransactionsConfig.ResponseKeyCalls decrypts", nil)
	case k.fault != nil:
		return &serverFault{&responseKeysFault{k.fault}}
	}
	return nil
}

// errNoKeyCalls is spendKeyCall's refusal: the request has had its
// calls.
var errNoKeyCalls = errors.New("the request has had its key agreements")

// spendKeyCall takes one of the calls to ResponseKeys that tx, as it
// was just read, has left, and records it in the store, so that every
// instance sharing the store counts the same calls: errNoKeyCalls when
// none is left, and a store's error if the call couldn't be counted.
// An answer past the bound costs no write: tx already shows none left.
func (t *Transactions) spendKeyCall(ctx context.Context, tx Transaction) error {
	if tx.ResponseKeyCallsLeft <= 0 {
		return errNoKeyCalls
	}
	return t.update(ctx, tx.ID, func(cur *Transaction) error {
		if cur.ResponseKeyCallsLeft <= 0 {
			return errNoKeyCalls
		}
		cur.ResponseKeyCallsLeft--
		return nil
	})
}

// returnKeyCall gives back, in the update that completes cur, the call
// its completing answer took. The calls a request has left can be
// counted by whoever has seen it, by sending it answers until one is
// refused, so they mustn't be one fewer for the holder having
// presented: a completed request has what it would have had left
// while pending. A request thus costs its ResponseKeys at most
// TransactionsConfig.ResponseKeyCalls calls and that one. Nothing is
// counted for a request that holds its own key.
func returnKeyCall(cur *Transaction) {
	if cur.ResponseDecryptionKey == nil && cur.ResponseKeyRef != "" {
		cur.ResponseKeyCallsLeft++
	}
}

// newHeldKey asks t's ResponseKeys for a key for a request answerable
// until expiresAt, and checks what it returns. nil without one: the
// request's builder generates its key.
func (t *Transactions) newHeldKey(ctx context.Context, expiresAt time.Time) (*heldKey, error) {
	if t.cfg.ResponseKeys == nil {
		return nil, nil
	}
	info, err := t.cfg.ResponseKeys.NewResponseKey(ctx, expiresAt)
	if err != nil {
		return nil, &responseKeysFault{fmt.Errorf("new response key: %w", err)}
	}
	var public *ecdh.PublicKey
	switch key := info.PublicKey.(type) {
	case *ecdh.PublicKey:
		public = key
	case *ecdsa.PublicKey:
		if key != nil {
			public, err = key.ECDH()
		}
	}
	switch {
	case err != nil || public == nil || public.Curve() != ecdh.P256():
		return nil, &responseKeysFault{errors.New("new response key: the key isn't a P-256 public key")}
	case info.KeyID == "" || len(info.KeyID) > MaxResponseKeyIDLength || !utf8.ValidString(info.KeyID):
		return nil, &responseKeysFault{fmt.Errorf("new response key: its ID must be 1 to %d bytes of UTF-8", MaxResponseKeyIDLength)}
	}
	return &heldKey{keys: t.cfg.ResponseKeys, ref: info.KeyID, public: public}, nil
}

// hold records in tx, a new request's transaction, that k holds its
// response decryption key, with a secret of the request's own in the
// key's place (Transaction.Secret) and the calls to the provider its
// answers may cost (TransactionsConfig.ResponseKeyCalls). A nil k
// leaves tx as it is.
func (k *heldKey) hold(t *Transactions, tx *Transaction) error {
	if k == nil {
		return nil
	}
	secret := make([]byte, responseSecretLength)
	if _, err := io.ReadFull(t.v.deps.Random, secret); err != nil {
		return fmt.Errorf("verifier: transactions: generate the request's secret: %w", err)
	}
	tx.ResponseDecryptionKey, tx.ResponseKeyRef, tx.ResponseEncryptionKey, tx.Secret = nil, k.ref, k.public, secret
	tx.ResponseKeyCallsLeft = t.cfg.ResponseKeyCalls
	return nil
}

// responseKey is what opens the answers to tx under ctx: the key tx
// holds, or the one t's ResponseKeys holds for it, which is returned
// too, for its failure after a decryption that failed.
func (t *Transactions) responseKey(ctx context.Context, tx Transaction) (ecdh.KeyExchanger, *heldKey, error) {
	if tx.ResponseDecryptionKey != nil {
		return tx.ResponseDecryptionKey, nil, nil
	}
	if t.cfg.ResponseKeys == nil {
		return nil, nil, &serverFault{&responseKeysFault{fmt.Errorf("request %s's response decryption key is held by one, and TransactionsConfig.ResponseKeys isn't set", tx.ID)}}
	}
	held := &heldKey{ctx: ctx, keys: t.cfg.ResponseKeys, ref: tx.ResponseKeyRef, public: tx.ResponseEncryptionKey}
	held.spend = func() error { return t.spendKeyCall(ctx, tx) }
	return held, held, nil
}

// responsePublicKey is the key tx's answers are encrypted to: its
// response decryption key's public half, wherever that key is held.
func responsePublicKey(tx Transaction) *ecdh.PublicKey {
	if tx.ResponseDecryptionKey != nil {
		return tx.ResponseDecryptionKey.PublicKey()
	}
	return tx.ResponseEncryptionKey
}

// hasResponseKey reports whether tx has what every request
// Transactions begins has: a response decryption key, or, for one a
// ResponseKeys holds, its ID, its public half and the request's
// secret, and not both.
func hasResponseKey(tx Transaction) bool {
	held := tx.ResponseKeyRef != "" || tx.ResponseEncryptionKey != nil || len(tx.Secret) != 0
	if tx.ResponseDecryptionKey != nil {
		return !held
	}
	return tx.ResponseKeyRef != "" && tx.ResponseEncryptionKey != nil && tx.ResponseEncryptionKey.Curve() == ecdh.P256() && len(tx.Secret) == responseSecretLength
}
