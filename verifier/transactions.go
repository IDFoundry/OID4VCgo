package verifier

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/clocks"
	"go.idfoundry.dev/oid4vcgo/internal/hkdf"
	"go.idfoundry.dev/oid4vcgo/internal/weborigin"
	"go.idfoundry.dev/oid4vcgo/sealing"
)

// TransactionStatus is where a presentation request is in its life.
type TransactionStatus uint8

const (
	_ TransactionStatus = iota

	// TransactionPending is waiting for the Wallet's answer.
	TransactionPending

	// TransactionAwaitingRedirect is a same-device request whose answer
	// verified, waiting for the browser that asked to come back with
	// the response_code (OpenID4VP §8.2) before the result is released.
	TransactionAwaitingRedirect

	// TransactionDone verified; its result is available to the browser
	// that asked.
	TransactionDone

	// TransactionClosed ended without a result: closed by the caller, or
	// its same-device redirect arrived in a different browser.
	TransactionClosed

	// TransactionExpired outlived TransactionsConfig.Lifetime without
	// completing, or completed and is past its result's retention (see
	// Transactions.Lookup). Only ever reported by Transactions.Lookup;
	// a store never holds it.
	TransactionExpired
)

// String names the status for logs: its constant's name in snake_case,
// so TransactionAwaitingRedirect is "awaiting_redirect". A value this
// version doesn't know prints as TransactionStatus(n).
func (s TransactionStatus) String() string {
	switch s {
	case TransactionPending:
		return "pending"
	case TransactionAwaitingRedirect:
		return "awaiting_redirect"
	case TransactionDone:
		return "done"
	case TransactionClosed:
		return "closed"
	case TransactionExpired:
		return "expired"
	default:
		return fmt.Sprintf("TransactionStatus(%d)", uint8(s))
	}
}

// Transaction is one presentation request's state: its secrets (the
// response decryption key, nonce and state) and its progress. A
// TransactionStore persists it; only Transactions interprets it.
type Transaction struct {
	ID    string
	KeyID string // the response encryption key's kid, which routes an answer here
	State string
	Nonce string
	Query dcql.Query
	// ResponseDecryptionKey decrypts the request's answer: a P-256 key,
	// which for an org-iso-mdoc request (BeginMdocDCAPI) is the HPKE
	// recipient key. nil for a request whose key
	// TransactionsConfig.ResponseKeys holds, which has the three fields
	// below in its place.
	ResponseDecryptionKey *ecdh.PrivateKey

	// ResponseKeyRef is the ID TransactionsConfig.ResponseKeys gave the
	// request's response decryption key, which it holds; "" for a
	// request that has its ResponseDecryptionKey. It is the provider's
	// name for the key, never sent to a Wallet: KeyID is the kid the
	// request publishes.
	ResponseKeyRef string

	// ResponseEncryptionKey is the public half of the key
	// ResponseKeyRef names: what the request's answer is encrypted to.
	// nil without one.
	ResponseEncryptionKey *ecdh.PublicKey

	// Secret is 32 random bytes of a request whose key ResponseKeyRef
	// names, standing where the key Transactions would have held does:
	// a same-device request's error response codes are derived from
	// it, and a sealing TransactionCodec seals it, and binds the record
	// through it. nil without a ResponseKeyRef.
	Secret []byte

	// ResponseKeyCallsLeft is how many more answers to the request are
	// decrypted with the key ResponseKeyRef names:
	// TransactionsConfig.ResponseKeyCalls when the request begins, and
	// one fewer with each, whichever instance it reaches and whether or
	// not the provider's call succeeds. The answer that completes the
	// request gives its own back, so the count doesn't tell a completed
	// request from a pending one. At 0, answers are refused undecrypted
	// (ReasonTooManyAnswers). Always 0 without a ResponseKeyRef, where
	// nothing is counted.
	ResponseKeyCallsLeft int

	// RequestObject is the Request Object as Begin signed it, which
	// Transactions.RequestObject serves at the request's request_uri. A
	// sealing TransactionCodec binds it; one reading a record sealed
	// before it did returns it "", and Transactions.RequestObject then
	// signs one for each fetch from the fields above.
	RequestObject string

	// Origin is set for a Digital Credentials API request (BeginDCAPI,
	// BeginMdocDCAPI): the origin of the page that makes it, and an
	// OpenID4VP request's only expected_origins entry. "" for a
	// redirect-flow request.
	Origin string

	// MdocEncryptionInfo is set for an org-iso-mdoc request
	// (BeginMdocDCAPI) alone: its base64url EncryptionInfo (ISO/IEC TS
	// 18013-7 Annex C.2), which the response's session transcript binds.
	// It says the request is one: "" for any other.
	MdocEncryptionInfo string

	// MdocAllowWithheld is an org-iso-mdoc request's
	// MdocDCAPIRequest.AllowWithheld: its answer completes it with
	// requested elements withheld. false requires every one.
	MdocAllowWithheld bool

	// Owner identifies the Transactions that created the transaction
	// (TransactionsConfig.Scope): only a Transactions with the same
	// owner reads it. "" for one saved before it was set, which only a
	// derived scope under AssuranceDevelopment reads.
	Owner string

	// BrowserBindingHash is SHA-256 of the browser binding Begin was
	// given; nil for an unbound request.
	BrowserBindingHash []byte
	SameDevice         bool
	ExpiresAt          time.Time

	// RetainUntil is the earliest a store may delete the transaction:
	// ExpiresAt plus TransactionsConfig.Lifetime, how long
	// Transactions.Lookup still reports a completed one's result. Zero
	// for one saved before it was set.
	RetainUntil time.Time

	Status TransactionStatus

	// ResponseCodeHash is SHA-256 (base64url) of the response_code a
	// same-device answer, or the latest error response to a pending
	// same-device request, was given; "" once redeemed, and otherwise.
	ResponseCodeHash string

	// Result is set once the answer verified.
	Result *VerifyResponseResult

	// LastError is why the latest answer was refused, for the
	// Verifier's own display. Never sent to the Wallet. It isn't
	// evidence of anything the holder did: anyone who has fetched the
	// request (its QR code or link is enough) can send an answer that
	// fails, or an error response such as access_denied, which
	// OpenID4VP doesn't authenticate — so don't show it as the holder
	// declining.
	//
	// It never carries text the answer's sender chose: a refused answer
	// is recorded as a fixed description of its Reason, and an error
	// response as its error code alone, when RFC 6749, RFC 9101 or
	// OpenID4VP 1.0 §8.5 defines it for an error response, and
	// otherwise as "unrecognized_error". Only a TransactionsConfig.Status
	// or Accept refusal keeps its own text — they run only on an answer
	// that verified, holder binding included — kept short and printable. It
	// must still be escaped when displayed. The full error, for the
	// Verifier's logs, is the one HandleResponse (or
	// HandleDCAPIResponse) returns, which TransactionsConfig.OnRefused
	// also sees.
	LastError string
}

// TransactionStore persists Transactions. Update must be atomic per
// transaction: concurrent Updates of one ID run one after another,
// each seeing the previous one's saved result — that is what lets a
// transaction complete at most once, and a response_code be redeemed
// at most once. Lookups by KeyID and ResponseCodeHash must reflect the
// latest saved Transaction.
//
// One store may be shared by several Transactions — instances of one
// deployment, or the use cases of one relying party: each reads only
// the transactions it created (TransactionsConfig.Scope), so none can
// complete another's request under its own verification and policy.
//
// A store must persist every Transaction field, as it was given: some
// fail open when lost — without Owner, scopes no longer keep apart the
// Transactions sharing a store; without SameDevice, a same-device
// request is answered as a cross-device one, its result released to
// whichever browser asks. Begin and BeginDCAPI read back the first
// transaction of each kind they create — cross-device, same-device, DC
// API — and refuse a store that changed it.
// verifiertest.TestTransactionStoreContract checks a store round-trips
// every field, and TransactionCodec encodes them all for a store that
// keeps transactions outside the process.
//
// A completed transaction's Result holds the claims the holder
// disclosed. Transactions never reports it past ExpiresAt plus
// TransactionsConfig.Lifetime (see Transactions.Lookup), and
// Transactions.Forget drops it on demand, but nothing here deletes a
// transaction: a store should delete each one some time after its
// ExpiresAt — no sooner than that retention, its RetainUntil, which an
// answer's browser may still need — rather than keep holders' claims
// indefinitely.
type TransactionStore interface {
	// Create saves a new transaction; its ID must be unused.
	Create(ctx context.Context, tx Transaction) error

	// Get returns the transaction with id, or ErrTransactionUnknown.
	Get(ctx context.Context, id string) (Transaction, error)

	// Update loads the transaction with id, calls fn on it, and saves
	// the result, atomically. fn's error aborts the update, saving
	// nothing, and is returned.
	Update(ctx context.Context, id string, fn func(*Transaction) error) error

	// IDByKeyID returns the ID of the transaction whose KeyID is kid,
	// or ErrTransactionUnknown.
	IDByKeyID(ctx context.Context, kid string) (string, error)

	// IDByResponseCode returns the ID of the transaction whose
	// ResponseCodeHash is codeHash, or ErrTransactionUnknown.
	IDByResponseCode(ctx context.Context, codeHash string) (string, error)
}

// StoreCapabilities is what a TransactionStore declares about itself,
// checked under AssuranceProduction.
type StoreCapabilities struct {
	// Durable: transactions survive a restart.
	Durable bool
	// AtomicUpdate: Update is atomic per transaction, across every
	// instance sharing the store.
	AtomicUpdate bool
}

// StoreAssurance is implemented by a TransactionStore that declares its
// capabilities; NewTransactions requires it, with both set, under
// AssuranceProduction.
type StoreAssurance interface {
	Capabilities() StoreCapabilities
}

// SealingStore is implemented by a TransactionStore that says whether it
// seals each transaction's response decryption key and Result where
// it's stored, as a TransactionCodec with a Sealer does. Under
// AssuranceProduction, NewTransactions requires a store that seals
// them, unless TransactionsConfig.UnsealedStore says the store is as
// protected as the Verifier's own keys. A store may declare it with
// sealing.Store's SealsRecords instead, as the issuer's stores do. A
// store that keeps transactions as a TransactionCodec encodes them
// also reports that codec (CodecStore), so that what it declares is
// checked against it.
//
// For a request whose key TransactionsConfig.ResponseKeys holds, a
// store that seals by other means than the codec must seal the
// request's Secret, which stands in the key's place, and bind what it
// seals to the request's ResponseKeyRef, ResponseEncryptionKey and
// ResponseKeyCallsLeft, as the codec does. Whoever can write to the
// store could otherwise point a request at another of the provider's
// keys, or give it more calls to the provider.
type SealingStore interface {
	SealsTransactions() bool
}

// CodecStore is implemented by a TransactionStore that keeps each
// transaction as a TransactionCodec encodes it, and reports that codec,
// as sqlstore's does. Under AssuranceProduction, NewTransactions then
// checks the codec itself rather than take the store's word
// (SealingStore): a codec without a Sealer writes the response
// decryption key and the holder's claims in clear, so the store is
// refused, whatever it declares, unless it seals its records whole
// itself (sealing.Store's SealsRecords) or
// TransactionsConfig.UnsealedStore says the store is as protected as
// the Verifier's own keys.
type CodecStore interface {
	TransactionCodec() TransactionCodec
}

// sealsTransactions is whether store declares it seals transactions,
// as a SealingStore or a sealing.Store.
func sealsTransactions(store TransactionStore) bool {
	switch s := store.(type) {
	case SealingStore:
		return s.SealsTransactions()
	case sealing.Store:
		return s.SealsRecords()
	}
	return false
}

// codecWithoutSealer reports whether store keeps transactions as a
// TransactionCodec without a Sealer encodes them (CodecStore), and
// doesn't seal its records whole itself (sealing.Store): then they're
// stored in clear, whatever the store declares.
func codecWithoutSealer(store TransactionStore) bool {
	cs, ok := store.(CodecStore)
	if !ok || cs.TransactionCodec().Sealer != nil {
		return false
	}
	s, ok := store.(sealing.Store)
	return !ok || !s.SealsRecords()
}

// MaxProductionTransactionLifetime is the longest
// TransactionsConfig.Lifetime AssuranceProduction accepts: a request
// stays answerable for its Lifetime, and its result is kept for as long
// again.
const MaxProductionTransactionLifetime = time.Hour

// Errors Transactions returns.
var (
	ErrTransactionUnknown  = errors.New("verifier: unknown presentation request")
	ErrTransactionExpired  = errors.New("verifier: the presentation request has expired")
	ErrTransactionAnswered = errors.New("verifier: the presentation request has already been answered")
	ErrTransactionClosed   = errors.New("verifier: the presentation request is closed")
	ErrWrongBrowser        = errors.New("verifier: the presentation request belongs to another browser")
)

// TransactionsConfig configures Transactions.
type TransactionsConfig struct {
	// Audit records each completed operation and refusal — "verifier.begin",
	// "verifier.presentation", "verifier.redeem", "verifier.close" and
	// "verifier.forget" — as an audittrail.Event, outside store locks,
	// through the same audittrail.Recorder the Credential Issuer and the
	// Wallet Provider take. Under AssuranceProduction it is required. A
	// Recorder implementing audittrail.Referencer gives each event the
	// transaction's pseudonym as its Resource.
	Audit audittrail.Recorder

	// PreviousRequestSigners lets requests begun before a certificate
	// renewal — pending redirect-flow requests, and Digital Credentials
	// API requests — finish during it. New requests always use the
	// current Verifier. Each entry explicitly identifies an earlier
	// signer of this deployment.
	PreviousRequestSigners []PreviousRequestSigner

	// RequestURIBase is the URL request objects are served under; a
	// request's request_uri is RequestURIBase + "/" + its ID. REQUIRED
	// for Begin; a Digital Credentials API request (BeginDCAPI) has no
	// request_uri.
	RequestURIBase string

	// RequestURIMethodPost lets a Wallet fetch the Request Object with
	// POST (OpenID4VP 1.0 §5.10): Begin's links carry
	// request_uri_method=post, and RequestObjectHandler (or
	// RequestObjectPost) answers a POST with a Request Object signed
	// for that fetch, carrying the wallet_nonce it was sent and a
	// client_metadata based on its wallet_metadata. Under AssuranceProduction
	// the Verifier advertises all its configured response encryption algorithms.
	// A Wallet that doesn't support POST fetches with GET (§5.1), which is
	// still served. false serves GET alone, and the links carry no
	// request_uri_method. It's set for every instance serving the
	// request_uri, since one without it refuses a POST (405).
	RequestURIMethodPost bool

	// Lifetime bounds how long a request stays answerable, from Begin.
	// A same-device response_code expires with its request, not
	// Lifetime after the answer: one answered just before the request
	// expires leaves the browser little time to redeem it. Zero means
	// 10 minutes; under AssuranceProduction it's at most
	// MaxProductionTransactionLifetime, since a completed request's
	// claims are kept for twice it.
	Lifetime time.Duration

	// UnsealedStore accepts, under AssuranceProduction, a store that
	// doesn't seal transactions' response decryption keys and Results
	// (see SealingStore): whoever can read the store, or its backups,
	// then reads the claims holders disclosed, and can decrypt answers
	// in flight. Set it only where the store is as protected as the
	// Verifier's own keys (process memory, say).
	UnsealedStore bool

	// Verify is the verification every answer gets: its IssuerKeys,
	// MdocIssuerKeys, TrustedAuthorities, MaxKeyBindingAge and Clock. With an
	// advertised SD-JWT VC format and IssuerKeys, set a positive MaxKeyBindingAge.
	// Query, Response, ExpectedState, ExpectedNonce and ResponseEncryptionKey are set
	// per request, and Origin and ExpectedOrigins per Digital
	// Credentials API request (BeginDCAPI); leave them zero. An
	// org-iso-mdoc answer (HandleMdocDCAPIResponse) is verified with its
	// MdocIssuerKeys, Clock, MaxClockSkew, IssuerAuthorized and
	// AnyIssuerForAnyType.
	Verify VerifyResponseRequest

	// ResponseKeys, if set, creates and holds each request's response
	// decryption key outside this process, in an HSM or a key
	// management service, say: Begin, BeginDCAPI and BeginMdocDCAPI ask
	// it for the key, the request's transaction records the key's ID
	// and public half in place of the key, and each answer is decrypted
	// with its AgreeSharedSecret. Without it, Transactions generates
	// each key and keeps it in the transaction (ResponseDecryptionKey).
	//
	// Requests begun before it was set, or by an instance without it,
	// are still answered with the keys their transactions hold. One
	// begun with it is answered only by a Transactions that has it:
	// set it on every instance sharing the store before any begins a
	// request, and on each once every instance runs a release that
	// reads such a transaction.
	ResponseKeys ResponseKeys

	// ResponseKeyCalls bounds how many answers to one request are
	// decrypted with ResponseKeys: each costs it a call, and anyone who
	// has seen the request can send them. Past it, an answer is refused
	// with ReasonTooManyAnswers and no call, the holder's own among
	// them, who then needs a new request: the bound is on what a
	// request can cost, and someone who has seen a request can use its
	// calls up. They are counted in the request's transaction
	// (ResponseKeyCallsLeft), one store write for each, so the bound
	// holds across every instance sharing the store. A call the
	// provider fails is counted like any other, so answers resent
	// through an outage use the request's calls up too. The answer
	// that completes a request isn't counted against it, so that the
	// calls a request has left don't reveal whether its holder has
	// presented: a request costs at most ResponseKeyCalls calls and
	// that one. Zero means DefaultResponseKeyCalls; ignored without
	// ResponseKeys.
	ResponseKeyCalls int

	// MdocDCAPI carries out the org-iso-mdoc protocol (ISO/IEC TS
	// 18013-7 Annex C) for BeginMdocDCAPI and HandleMdocDCAPIResponse:
	// mdocdcapi.ForTransactions, with the Verifier's reader keys.
	// REQUIRED for BeginMdocDCAPI.
	//
	// Experimental: see COMPATIBILITY.md.
	MdocDCAPI MdocDCAPIProtocol

	// Status, if set, checks every credential's revocation status (see
	// StatusPolicy) once an answer verifies, before Accept. Its error
	// refuses the answer as Accept's does. Nothing else checks
	// revocation: without Status, a revoked credential is accepted.
	Status *StatusPolicy

	// Accept, if set, runs after an answer verifies and Status passes
	// it, before the request completes — the Verifier's own checks
	// (Chain composes several). An error refuses the answer like a
	// failed verification: recorded as LastError, with the request left
	// open for another answer.
	//
	// For an mDL or Photo ID answer, Accept can require an exact age
	// threshold by checking the credential's AgeAnswers for the requested
	// identifier and comparing the signed identifier to it.
	//
	// Accept runs before the request completes atomically, so when two
	// answers to one request arrive together, both can be accepted and
	// only one completes it. Keep it free of side effects, or tie what
	// it records to the result that completed (TransactionView.Result).
	//
	// It runs on the Wallet's answer, before any browser comes back for
	// the result: nothing yet shows the browser that asked is the one
	// that will get it (a same-device request's Redeem, Lookup's
	// browser binding). So it decides whether the answer is acceptable,
	// never what follows from it: sign the holder in, link an account
	// or release anything only once Redeem or Lookup has given the
	// result to the browser bound to the request.
	//
	// Its error's text is LastError (see Transaction.LastError): keep it
	// to what the Verifier's own display may show.
	Accept func(ctx context.Context, id string, result VerifyResponseResult) error

	// OnRefused, if set, is called with each refused answer to request
	// id and its full error, for the Verifier's logs: LastError keeps
	// only a fixed description of why (Transaction.LastError), and
	// ResponseHandler tells the sender nothing. The error's text may
	// carry values the sender chose — anyone with the request's QR code
	// or link can send an answer — so log it as data, quoted, and never
	// render it as markup. For a built-in status list refusal, use
	// errors.As to inspect *Error and its Reason (see StatusPolicy.Check).
	OnRefused func(ctx context.Context, id string, err error)

	// OnError receives operational errors that Transactions cannot return
	// to the caller. RequestObjectHandler and ResponseHandler call it once
	// after writing a server_error response. It also receives store failures
	// during a best-effort lookup of a wallet error response or a write of
	// LastError, including writes by the Digital Credentials API methods.
	// The wallet still receives the usual acknowledgement or refusal.
	//
	// The callback is optional and synchronous. The context is the caller's
	// operation context. Treat error details as private operator data.
	OnError func(ctx context.Context, err error)

	// RedirectURI is where a same-device answer sends the browser back
	// to, with response_code added to its query (OpenID4VP §8.2).
	// REQUIRED for Begin with sameDevice.
	//
	// A wallet error also includes its normalized error code as a display hint.
	// Redeem the response_code in the initiating browser to obtain the pending
	// view and its LastError. A different error, or a refused answer, replaces
	// the previous error code; the same error repeated keeps it. Anyone
	// holding the request link can send an error, so a refusal is not
	// evidence that the holder declined, and a flood of differing errors
	// can replace the code the holder's browser is following.
	RedirectURI string

	// Origins are the serialized origins of the pages that may make a
	// Digital Credentials API request (BeginDCAPI, BeginMdocDCAPI): each https, or
	// loopback http under AssuranceDevelopment, with no path, query or
	// fragment; each is normalized as a browser serializes an origin
	// (scheme and host lowercased, no trailing "/" or default port).
	// BeginDCAPI refuses any other origin, so one taken from the request
	// (its Origin header, say) can't bind a presentation to a page the
	// Verifier doesn't serve. REQUIRED for BeginDCAPI and
	// BeginMdocDCAPI under AssuranceProduction. The Digital Credentials
	// API is optional beside the redirect flows, so NewTransactions
	// refuses a production Transactions without them only when its
	// configuration says it serves that API: it has no RequestURIBase,
	// and so can serve nothing else, or it has MdocDCAPI, which serves
	// nothing else. A production Transactions with RequestURIBase alone
	// is a redirect-flow one: its BeginDCAPI refuses each request. Under
	// AssuranceDevelopment, empty allows any.
	//
	// Serve each origin listed from this Verifier alone. An SD-JWT VC
	// presentation over the Digital Credentials API is bound to the
	// origin and nonce, not to the Verifier, so another Verifier that
	// can run script on an origin listed here can have the holder
	// present to it with this one's nonce, and complete this one's
	// request (SECURITY.md, Known limitations). An mdoc's is bound to
	// the response encryption key too.
	Origins []string

	// NoStatusCheck declares that this Verifier deliberately checks no
	// credential's revocation status — its credentials carry none, say,
	// or it checks status its own way in Accept. Under
	// AssuranceProduction, NewTransactions needs either Status or this
	// (CheckStatusDecision): a Verifier that simply forgot Status would
	// take revoked credentials, and an Accept, which may check business
	// rules alone, doesn't count.
	NoStatusCheck bool

	// Scope names this Transactions among those sharing its
	// TransactionStore: each transaction records the scope that
	// created it, and a Transactions reads only its own — an answer
	// routed to, a result looked up for, a request closed in another
	// scope is ErrTransactionUnknown — so one never completes another's
	// request under its own Verify and Accept.
	//
	// "" derives the scope from the Verifier's client_id, its
	// response_uri and RequestURIBase, which tells apart instances that
	// differ in any of them. Set it, unique to each policy, where
	// instances sharing a store have all three in common but verify or
	// accept differently; instances of one deployment, alike, share it.
	// Transactions for the Digital Credentials API alone have no
	// RequestURIBase, so those of one Verifier always derive the same
	// scope: give each policy among them its own, which
	// AssuranceProduction requires (NewTransactions refuses one
	// without).
	//
	// A transaction saved before scopes were recorded has none: a
	// Transactions with the derived scope reads it, as before, under
	// AssuranceDevelopment; under AssuranceProduction, and with an
	// explicit Scope, none does. Begin and BeginDCAPI refuse a store
	// that doesn't keep a transaction's Owner.
	// During signer overlap, ownerless records cannot identify their issuer.
	Scope string

	// ForgetResultOnRead releases each request's result once: the
	// Lookup that first reports it completed, Redeem,
	// HandleDCAPIResponse or HandleMdocDCAPIResponse returns the result
	// and, in the same Update,
	// drops it from the store and closes the request, as Forget does —
	// so the store holds the claims the holder disclosed only until the
	// Verifier has them. A later Lookup reports TransactionClosed. Set
	// it where the Verifier takes the result from its first read; a
	// Verifier that loses it then (a crash before it's used) can't read
	// it again, and the holder presents again.
	ForgetResultOnRead bool
}

// Transactions tracks presentation requests from creation to a verified
// result, so that an answer completes only the request it answers, at
// most once, and its result reaches only the browser that asked
// (OpenID4VP §13.3). It routes each direct_post.jwt answer to its
// request by the response encryption key's kid, checks state, verifies
// it against that request's own nonce and key, and completes the
// request atomically. A same-device request releases its result only
// when the browser comes back with the single-use response_code, bound
// to it by a browser binding the caller keeps as a cookie.
//
// Answers that fail — including the Wallet's own error responses, which
// anyone holding the request's public key can send — are recorded but
// leave the request open, so they can't be used to cancel it.
//
// It covers the redirect flows (cross-device and same-device) with
// request_uri fetched by GET, or by POST too with
// TransactionsConfig.RequestURIMethodPost, and over the Digital Credentials API both
// signed OpenID4VP requests (BeginDCAPI, HandleDCAPIResponse) and ISO/IEC
// TS 18013-7 Annex C org-iso-mdoc ones (BeginMdocDCAPI,
// HandleMdocDCAPIResponse). Use the
// lower-level BuildAuthorizationRequest, ParseDirectPostJWTResponse and
// VerifyResponse directly for anything else.
//
// One Transactions can serve concurrent requests. Its store must implement
// atomic updates across all users of that store. Its other dependencies
// and callbacks must also support concurrent calls.
type Transactions struct {
	v        *Verifier
	store    TransactionStore
	cfg      TransactionsConfig
	previous []previousSigner

	// owner is what this Transactions' transactions record as their
	// Owner; derived is whether it's the derived scope, which also
	// reads a transaction with none outside AssuranceProduction.
	owner   string
	derived bool

	// kept has a bit set for each kind of transaction (flowOf) the
	// store has been seen to keep every field of that create checks.
	kept atomic.Uint32
}

// NewTransactions builds Transactions for v, keeping state in store.
//
// It reports every problem it finds in cfg and store, joined
// (errors.Join), not just the first.
func NewTransactions(v *Verifier, store TransactionStore, cfg TransactionsConfig) (*Transactions, error) {
	switch {
	case v == nil:
		return nil, errors.New("verifier: transactions: a Verifier is required")
	case store == nil:
		return nil, errors.New("verifier: transactions: a TransactionStore is required")
	}
	var errs []error
	if _, err := assurancecheck.Clock(cmp.Or(cfg.Verify.Clock, v.deps.Clock), v.cfg.Assurance == AssuranceProduction, v.cfg.AllowClockOffset); err != nil {
		errs = append(errs, fmt.Errorf("verifier: transactions: %w", err))
	}
	if cfg.RequestURIBase != "" {
		errs = append(errs, checkAbsoluteURL("request_uri_base", cfg.RequestURIBase, v.cfg.Assurance, false))
	}
	if cfg.RedirectURI != "" {
		errs = append(errs, checkAbsoluteURL("redirect_uri", cfg.RedirectURI, v.cfg.Assurance, true))
	}
	if origins, err := weborigin.NormalizeAll(cfg.Origins, v.cfg.Assurance == AssuranceDevelopment); err != nil {
		errs = append(errs, fmt.Errorf("verifier: transactions: origins: %w", err))
	} else {
		cfg.Origins = origins
	}
	if cfg.Lifetime < 0 {
		errs = append(errs, errors.New("verifier: transactions: lifetime must not be negative"))
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = 10 * time.Minute
	}
	if cfg.ResponseKeyCalls < 0 {
		errs = append(errs, errors.New("verifier: transactions: response_key_calls must not be negative"))
	}
	if cfg.ResponseKeyCalls == 0 {
		cfg.ResponseKeyCalls = DefaultResponseKeyCalls
	}
	errs = append(errs, checkTransactionsVerify(cfg.Verify, v.cfg.Assurance))
	if err := CheckStatusDecision(v.cfg.Assurance, cfg.Status, cfg.NoStatusCheck); err != nil {
		errs = append(errs, fmt.Errorf("verifier: transactions: %w", err))
	}
	if v.cfg.Assurance == AssuranceProduction {
		errs = append(errs, checkProductionTransactions(store, cfg)...)
	}
	if _, advertised := v.cfg.VPFormatsSupported[sdjwtvc.CredentialFormat]; advertised && cfg.Verify.IssuerKeys != nil && cfg.Verify.MaxKeyBindingAge == 0 {
		errs = append(errs, errors.New("verifier: transactions: set Verify.MaxKeyBindingAge for the configured SD-JWT VC issuer keys"))
	}
	t := &Transactions{v: v, store: store, cfg: cfg}
	t.owner, t.derived = ownerScope(v, cfg)
	errs = append(errs, t.configurePreviousSigners(cfg.PreviousRequestSigners))
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return t, nil
}

// ownerScope is the Owner the transactions Transactions for v and cfg
// create record, and whether it's derived (TransactionsConfig.Scope).
func ownerScope(v *Verifier, cfg TransactionsConfig) (owner string, derived bool) {
	if cfg.Scope != "" {
		return "scope:" + cfg.Scope, false
	}
	h := sha256.New()
	for _, part := range []string{v.ClientID(), v.cfg.ResponseURI.String(), cfg.RequestURIBase} {
		// Length-prefixed, so no two triples hash alike.
		_, _ = fmt.Fprintf(h, "%d:%s", len(part), part) // a hash.Hash never fails to write
	}
	return "derived:" + base64.RawURLEncoding.EncodeToString(h.Sum(nil)), true
}

// create saves the new transaction tx, and reads it back to refuse a
// store that didn't keep it: a TransactionStore must persist every
// Transaction field, and losing some fails open rather than closed.
// Without Owner, scopes (TransactionsConfig.Scope) no longer keep the
// Transactions sharing a store apart; without SameDevice, a same-device
// request is answered as a cross-device one, with no redirect_uri, so
// its result goes to whichever browser polls for it (OpenID4VP §14.2,
// HAIP 1.0 §5.1); without Origin, a Digital Credentials API request is
// taken for a redirect-flow one. Each kind of request — cross-device,
// same-device, DC API — is read back until the store has once given
// one of that kind back intact, since a field the store drops only
// shows when it's set: a store that loses one is refused on every
// Begin of that kind, not just the first.
func (t *Transactions) create(ctx context.Context, tx Transaction) (outcomeErr error) {
	defer func() { t.audit(ctx, "verifier.begin", tx.ID, outcomeErr == nil) }()
	if err := t.store.Create(ctx, tx); err != nil {
		return fmt.Errorf("verifier: transactions: store: %w", err)
	}
	flow := flowOf(tx)
	if t.kept.Load()&flow != 0 {
		return nil
	}
	saved, err := t.store.Get(ctx, tx.ID)
	if err != nil {
		return fmt.Errorf("verifier: transactions: store: reading back a created transaction: %w", err)
	}
	if lost := lostFields(tx, saved); len(lost) > 0 {
		return fmt.Errorf("verifier: transactions: the store (%T) didn't keep the transaction's %s: a TransactionStore must persist every Transaction field (verifiertest.TestTransactionStoreContract checks; verifier.TransactionCodec encodes them all)", t.store, strings.Join(lost, ", "))
	}
	t.kept.Or(flow)
	return nil
}

// flowOf is the kind of request tx is, as a bit of Transactions.kept.
// Whether its response decryption key is held elsewhere isn't part of
// it: every request of one Transactions is alike in that
// (TransactionsConfig.ResponseKeys).
func flowOf(tx Transaction) uint32 {
	switch {
	case tx.MdocEncryptionInfo != "":
		return 1 << 3
	case tx.Origin != "":
		return 1 << 2
	case tx.SameDevice:
		return 1 << 1
	}
	return 1
}

// maxStoredTimeDrift is how far a store may round a transaction's times
// (a database column with second precision, say) before create takes
// one as lost.
const maxStoredTimeDrift = time.Second

// lostFields names the fields of tx, just created, that saved — the
// store's copy — doesn't have as tx does. Query is compared in a
// canonical form (canonicalQueryHash), since a store may re-encode it:
// one that dropped a claim's values or a trusted_authorities entry
// would have the request accept credentials it was meant to refuse.
// The fields that are still unset on a new transaction aren't
// compared; losing any of them fails closed.
func lostFields(tx, saved Transaction) []string {
	var lost []string
	check := func(name string, same bool) {
		if !same {
			lost = append(lost, name)
		}
	}
	check("ID", saved.ID == tx.ID)
	check("KeyID", saved.KeyID == tx.KeyID)
	check("State", saved.State == tx.State)
	check("Nonce", saved.Nonce == tx.Nonce)
	check("Query", sameQuery(tx.Query, saved.Query))
	check("ResponseDecryptionKey", sameKey(tx.ResponseDecryptionKey, saved.ResponseDecryptionKey))
	check("ResponseKeyRef", saved.ResponseKeyRef == tx.ResponseKeyRef)
	check("ResponseEncryptionKey", samePublicKey(tx.ResponseEncryptionKey, saved.ResponseEncryptionKey))
	check("Secret", bytes.Equal(saved.Secret, tx.Secret))
	check("ResponseKeyCallsLeft", saved.ResponseKeyCallsLeft == tx.ResponseKeyCallsLeft)
	check("RequestObject", saved.RequestObject == tx.RequestObject)
	check("Origin", saved.Origin == tx.Origin)
	check("MdocEncryptionInfo", saved.MdocEncryptionInfo == tx.MdocEncryptionInfo)
	check("MdocAllowWithheld", saved.MdocAllowWithheld == tx.MdocAllowWithheld)
	check("Owner", saved.Owner == tx.Owner)
	check("BrowserBindingHash", bytes.Equal(saved.BrowserBindingHash, tx.BrowserBindingHash))
	check("SameDevice", saved.SameDevice == tx.SameDevice)
	check("ExpiresAt", closeTimes(saved.ExpiresAt, tx.ExpiresAt))
	check("RetainUntil", closeTimes(saved.RetainUntil, tx.RetainUntil))
	check("Status", saved.Status == tx.Status)
	return lost
}

// sameQuery reports whether a and b are the same query once encoded as
// JSON, numbers compared as written. A copy read back through JSON is
// written alike: dcql.Query.Validate, which Begin applies, refuses a
// values integer a float64 doesn't hold, and meta is kept as JSON. A
// number the copy holds otherwise, by however little, differs.
func sameQuery(a, b dcql.Query) bool {
	ha, errA := queryHash(a)
	hb, errB := queryHash(b)
	return errA == nil && errB == nil && ha == hb
}

func queryHash(q dcql.Query) ([32]byte, error) {
	raw, err := json.Marshal(q)
	if err != nil {
		return [32]byte{}, err
	}
	return canonicalQueryHash(raw)
}

func sameKey(a, b *ecdh.PrivateKey) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(b)
}

func samePublicKey(a, b *ecdh.PublicKey) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(b)
}

func closeTimes(a, b time.Time) bool {
	d := a.Sub(b)
	return d > -maxStoredTimeDrift && d < maxStoredTimeDrift
}

// get is the store's transaction id, ErrTransactionUnknown when it's
// another scope's: whether it exists there isn't this one's to tell.
func (t *Transactions) get(ctx context.Context, id string) (Transaction, error) {
	tx, err := t.store.Get(ctx, id)
	if err != nil {
		return Transaction{}, err
	}
	if err := t.readable(tx, id); err != nil {
		return Transaction{}, err
	}
	return tx, nil
}

// update is the store's Update of the transaction id, refused with
// ErrTransactionUnknown when it's another scope's.
func (t *Transactions) update(ctx context.Context, id string, fn func(*Transaction) error) error {
	return t.store.Update(ctx, id, func(cur *Transaction) error {
		if err := t.readable(*cur, id); err != nil {
			return err
		}
		return fn(cur)
	})
}

// readable refuses tx, the store's answer for the transaction id, when
// it's another transaction — a store that returned the wrong record
// would have one request answered, or its result released, as another —
// or another scope's.
func (t *Transactions) readable(tx Transaction, id string) error {
	if tx.ID != id {
		return &serverFault{fmt.Errorf("verifier: transactions: store: asked for transaction %q, got %q", id, tx.ID)}
	}
	// Every request Transactions begins has a response decryption key,
	// or the secret of one whose key a ResponseKeys holds, and every
	// completed one its result. A sealing TransactionCodec binds a
	// record through those sealed fields, so one stripped of them would
	// open with nothing checked.
	if !hasResponseKey(tx) {
		return &serverFault{fmt.Errorf("verifier: transactions: store: transaction %q has no response decryption key", id)}
	}
	if tx.Result == nil && (tx.Status == TransactionDone || tx.Status == TransactionAwaitingRedirect) {
		return &serverFault{fmt.Errorf("verifier: transactions: store: completed transaction %q has no result", id)}
	}
	if t.transactionVerifier(tx) == nil {
		return ErrTransactionUnknown
	}
	return nil
}

// checkTransactionsVerify refuses, in TransactionsConfig.Verify, the
// fields Transactions sets per request or takes from its own config.
func checkTransactionsVerify(verify VerifyResponseRequest, assurance AssuranceLevel) error {
	if verify.Query.Credentials != nil || verify.ExpectedNonce != "" || verify.ExpectedState != "" || verify.ResponseEncryptionKey != nil || verify.Origin != "" || verify.ExpectedOrigins != nil || verify.Response.VPToken != nil {
		return errors.New("verifier: transactions: verify: query, response, expected_nonce, expected_state, response_encryption_key, origin and expected_origins are set per request; leave them zero")
	}
	if err := checkTimeBounds(verify); err != nil {
		return err
	}
	if err := checkIssuerKeysValid(verify, assurance); err != nil {
		return fmt.Errorf("verifier: transactions: verify: %w", err)
	}
	if verify.Accept != nil || verify.Status != nil || verify.NoStatusCheck {
		return errors.New("verifier: transactions: set status, accept and no_status_check on the transactions config, not on verify")
	}
	return nil
}

// checkProductionTransactions reports every way a store and config
// aren't fit for AssuranceProduction.
func checkProductionTransactions(store TransactionStore, cfg TransactionsConfig) []error {
	var errs []error
	asserter, ok := store.(StoreAssurance)
	if !ok || !asserter.Capabilities().Durable || !asserter.Capabilities().AtomicUpdate {
		errs = append(errs, errors.New("verifier: transactions: the store must implement verifier.StoreAssurance with Durable and AtomicUpdate under AssuranceProduction: go.idfoundry.dev/oid4vcgo/sqlstore provides such stores (DB.Transactions)"))
	}
	if cfg.Audit == nil {
		errs = append(errs, errors.New("verifier: transactions: audit is required under AssuranceProduction: set TransactionsConfig.Audit to an audittrail.Recorder writing to a restricted security log, the one the Credential Issuer and the Wallet Provider take"))
	}
	if !sealsTransactions(store) && !cfg.UnsealedStore {
		errs = append(errs, errors.New("verifier: transactions: under AssuranceProduction, the store must seal transactions (verifier.SealingStore: a TransactionCodec with a Sealer, such as sealing.AESGCMSealer), or set unsealed_store where it's as protected as the Verifier's keys"))
	}
	if codecWithoutSealer(store) && !cfg.UnsealedStore {
		errs = append(errs, errors.New("verifier: transactions: under AssuranceProduction, the store's TransactionCodec has no Sealer, so it writes each transaction's response decryption key and the holder's claims in clear, whatever the store declares (verifier.CodecStore): give the codec a Sealer, such as sealing.AESGCMSealer, or set unsealed_store where the store is as protected as the Verifier's keys"))
	}
	if cfg.Lifetime > MaxProductionTransactionLifetime {
		errs = append(errs, fmt.Errorf("verifier: transactions: lifetime is %v; under AssuranceProduction it must be at most %v", cfg.Lifetime, MaxProductionTransactionLifetime))
	}
	if err := checkProductionSDJWTVCIssuerKeys(cfg.Verify); err != nil {
		errs = append(errs, fmt.Errorf("verifier: transactions: %w", err))
	}
	if cfg.Verify.IssuerAuthorized == nil && !cfg.Verify.AnyIssuerForAnyType && !IssuerRootsConfinedToTypes(cfg.Verify.IssuerKeys, cfg.Verify.MdocIssuerKeys) {
		errs = append(errs, errors.New("verifier: transactions: under AssuranceProduction, set verify.issuer_authorized (which issuers may issue which types) or verify.any_issuer_for_any_type: required for issuer resolvers with fallback roots or without per-type roots"))
	}
	switch {
	case cfg.RequestURIBase == "" && len(cfg.Origins) == 0:
		// Without RequestURIBase only BeginDCAPI can begin a request,
		// and without Origins it refuses every one.
		errs = append(errs, errors.New("verifier: transactions: under AssuranceProduction, a Transactions without request_uri_base serves the Digital Credentials API alone: set origins, the origins of the pages that make its requests"))
	case cfg.RequestURIBase == "" && cfg.Scope == "":
		// Its derived scope is the Verifier's alone, which every other
		// such Transactions of the Verifier derives too.
		errs = append(errs, errors.New("verifier: transactions: under AssuranceProduction, a Transactions without request_uri_base derives the scope every such Transactions of its Verifier derives, so either could complete the other's requests under its own verify, status and accept: set scope, unique to each policy"))
	case cfg.MdocDCAPI != nil && len(cfg.Origins) == 0:
		// MdocDCAPI serves org-iso-mdoc requests alone, all of them over
		// the Digital Credentials API, and without Origins
		// BeginMdocDCAPI refuses every one.
		errs = append(errs, errors.New("verifier: transactions: under AssuranceProduction, mdoc_dcapi serves the Digital Credentials API: set origins, the origins of the pages that make its requests"))
	}
	return errs
}

// checkAbsoluteURL checks raw, the setting name, is a URL
// fapi.ParseEndpointURL accepts — absolute https (or, under
// AssuranceDevelopment, loopback http), an ASCII host, no userinfo, no
// fragment, not even a bare "#" — and, unless query, without a query:
// request_uri_base has a path segment appended to it, which would land
// in either. A fragment is this library's choice for redirect_uri
// too: the Wallet sends the browser there with the response_code in
// the query (OpenID4VP 1.0 §8.2), and a fragment (RFC 3986 §3.5) would
// only be dropped or mistaken for part of it.
func checkAbsoluteURL(name, raw string, assurance AssuranceLevel, query bool) error {
	if raw == "" {
		return fmt.Errorf("verifier: transactions: %s is required", name)
	}
	var opts []fapi.URLOption
	if assurance == AssuranceDevelopment {
		opts = append(opts, fapi.AllowLoopbackHTTP())
	}
	u, err := fapi.ParseEndpointURL(raw, opts...)
	if err != nil {
		return fmt.Errorf("verifier: transactions: %s %q: %w", name, raw, err)
	}
	if parsed := u.URL(); !query && (parsed.RawQuery != "" || parsed.ForceQuery) {
		return fmt.Errorf("verifier: transactions: %s %q has a query", name, raw)
	}
	return nil
}

// Begun is a newly created presentation request.
type Begun struct {
	// ID identifies the request: its request_uri path segment, and the
	// handle Lookup and Close take.
	ID string

	// Link is the openid4vp:// Authorization Request to hand the
	// Wallet — as a QR code for another device, or a link on this one.
	Link string
}

// MinBrowserBindingLength is the shortest browser binding Begin
// accepts: enough for a base64url-encoded 96-bit random token, and well
// past a user ID or a short session number, which an attacker who sees
// the public request ID could guess.
const MinBrowserBindingLength = 16

// BeginOptions is the presentation request BeginWith creates.
type BeginOptions struct {
	// Query is what the request asks for. REQUIRED.
	Query dcql.Query

	// BrowserBinding ties the request's result to whoever asked: an
	// unguessable secret the caller keeps — a cookie on the browser
	// that asked, or a value held server-side when no browser is
	// involved — and passes back to Lookup and Redeem. Only its hash is
	// stored. REQUIRED: the request's ID is public, as the last segment
	// of the request_uri in its link or QR code, so the binding is what
	// keeps the result from anyone who saw that, and so must be at
	// least MinBrowserBindingLength bytes — a random token, not a user
	// ID or a short session number.
	BrowserBinding string

	// SameDevice makes a same-device request: its answer sends the
	// browser back to TransactionsConfig.RedirectURI, which it then
	// needs, with a response_code, and its result is released only to
	// the browser that redeems it (Redeem). false makes a cross-device
	// one, whose result Lookup reports to the bound browser.
	SameDevice bool
}

// BeginWith creates a presentation request as opts says (see
// BeginOptions), for the redirect flows: the request is fetched from
// TransactionsConfig.RequestURIBase, which it needs.
//
// Its Request Object carries iat, the time it was signed, and exp, the
// request's ExpiresAt (RFC 7519 §4.1.6, §4.1.4), so that a Wallet can
// refuse a copy served after the request stopped being answerable — one
// saved from its request_uri and served from another, say. Each one
// RequestObjectPost signs carries them too.
func (t *Transactions) BeginWith(ctx context.Context, opts BeginOptions) (Begun, error) {
	query, browserBinding, sameDevice := opts.Query, opts.BrowserBinding, opts.SameDevice
	if len(browserBinding) < MinBrowserBindingLength {
		return Begun{}, fmt.Errorf("verifier: transactions: a browser binding of at least %d bytes is required: an unguessable random token", MinBrowserBindingLength)
	}
	if t.cfg.RequestURIBase == "" {
		return Begun{}, errors.New("verifier: transactions: Begin needs TransactionsConfig.RequestURIBase")
	}
	if sameDevice && t.cfg.RedirectURI == "" {
		return Begun{}, errors.New("verifier: transactions: a same-device request needs TransactionsConfig.RedirectURI")
	}
	if err := t.checkVerifies(query); err != nil {
		return Begun{}, err
	}
	id, err := t.randomToken()
	if err != nil {
		return Begun{}, err
	}
	secret, err := t.randomToken()
	if err != nil {
		return Begun{}, err
	}
	// The state names its request, so an unencrypted error response,
	// which has no response key to route it by, can be tied to it
	// (HandleUnencryptedError); the secret part makes it unguessable.
	state := id + stateSeparator + secret
	expiresAt, retainUntil := t.expiry()
	held, err := t.newHeldKey(ctx, expiresAt)
	if err != nil {
		return Begun{}, err
	}
	built, err := t.v.buildAuthorizationRequest(BuildAuthorizationRequestRequest{Query: query, State: state, ResponseEncryptionKey: held.publicKey()}, t.requestObjectTimes(expiresAt))
	if err != nil {
		return Begun{}, fmt.Errorf("verifier: transactions: %w", err)
	}
	tx := Transaction{
		ID: id, KeyID: built.ResponseEncryptionKeyID, State: state, Nonce: built.Nonce, Query: query,
		ResponseDecryptionKey: built.ResponseDecryptionKey, RequestObject: built.RequestObject,
		SameDevice: sameDevice, Status: TransactionPending, Owner: t.owner,
		ExpiresAt: expiresAt, RetainUntil: retainUntil,
	}
	if err := held.hold(t, &tx); err != nil {
		return Begun{}, err
	}
	if held != nil {
		// An answer is routed to its request by its key: one key for two
		// requests would route both requests' answers to one of them.
		switch _, err := t.store.IDByKeyID(ctx, tx.KeyID); {
		case err == nil:
			return Begun{}, &responseKeysFault{errors.New("new response key: it returned a key another request uses: each request needs a new one")}
		case !errors.Is(err, ErrTransactionUnknown):
			return Begun{}, fmt.Errorf("verifier: transactions: store: %w", err)
		}
	}
	sum := sha256.Sum256([]byte(browserBinding))
	tx.BrowserBindingHash = sum[:]
	if err := t.create(ctx, tx); err != nil {
		return Begun{}, err
	}
	params := url.Values{"client_id": {t.v.ClientID()}, "request_uri": {t.cfg.RequestURIBase + "/" + id}}
	if t.cfg.RequestURIMethodPost {
		params.Set("request_uri_method", "post")
	}
	return Begun{ID: id, Link: "openid4vp://?" + params.Encode()}, nil
}

// Begin is BeginWith with query, browserBinding and sameDevice as its
// BeginOptions' Query, BrowserBinding and SameDevice. Prefer BeginWith,
// whose named fields can't be passed in the wrong order and which can
// take more.
func (t *Transactions) Begin(ctx context.Context, query dcql.Query, browserBinding string, sameDevice bool) (Begun, error) {
	return t.BeginWith(ctx, BeginOptions{Query: query, BrowserBinding: browserBinding, SameDevice: sameDevice})
}

// RequestObject returns the signed Request Object to serve at the
// request_uri of the request id, until the request expires. It's served
// alike whether the request is pending, answered or closed: anyone
// holding the request's QR code can fetch it, and a request_uri that
// stopped answering would tell them the holder had presented. An answer
// a Wallet sends to a request that's no longer pending is refused.
//
// It serves the Request Object Begin signed and stored
// (Transaction.RequestObject), signing nothing per fetch. A sealing
// TransactionCodec binds it to the record, so a store writer without
// the sealing key can't hand the Wallet another request's Request
// Object, and so have the holder answer that request: the record no
// longer opens. A record sealed before the codec bound it (version 2
// or earlier) is read without it, and its Request Object is then
// signed for each fetch from the request's query, state, nonce and
// response decryption key, fields the seal binds. An unsealed store's
// copy is served as stored: whoever can write to it can change every
// field the Request Object would be signed from too. A store that
// seals transactions its own way must bind RequestObject as
// TransactionCodec does, or not return it.
func (t *Transactions) RequestObject(ctx context.Context, id string) (string, error) {
	tx, err := t.servable(ctx, id)
	if err != nil {
		return "", err
	}
	if tx.RequestObject != "" {
		return tx.RequestObject, nil
	}
	return t.signRequestObject(tx, RequestURIPost{})
}

// servable is the request id, whose Request Object is served at its
// request_uri (see RequestObject).
func (t *Transactions) servable(ctx context.Context, id string) (Transaction, error) {
	tx, err := t.get(ctx, id)
	if err != nil {
		// A store that fails isn't a request that's unknown.
		return Transaction{}, storeFault(err)
	}
	if tx.Origin != "" {
		// A Digital Credentials API request goes to the page, not to a request_uri.
		return Transaction{}, ErrTransactionUnknown
	}
	if !t.now().Before(tx.ExpiresAt) {
		return Transaction{}, ErrTransactionExpired
	}
	return tx, nil
}

// ErrRequestURIMethodPostDisabled is RequestObjectPost's refusal
// without TransactionsConfig.RequestURIMethodPost.
var ErrRequestURIMethodPostDisabled = errors.New("verifier: transactions: a request_uri POST needs TransactionsConfig.RequestURIMethodPost")

// RequestURIPost is a Wallet's request_uri POST (OpenID4VP 1.0 §5.10):
// its form parameters.
type RequestURIPost struct {
	// WalletNonce is the wallet_nonce parameter, or "": the Request
	// Object then carries it as its wallet_nonce claim (§5.10: "When
	// received, the Verifier MUST use it as the wallet_nonce value in
	// the signed authorization request object").
	WalletNonce string

	// WalletMetadata is the wallet_metadata parameter, a JSON object of
	// the Wallet's metadata (§10), or nil.
	WalletMetadata []byte
}

// RequestObjectPost is RequestObject for a Wallet's request_uri POST
// (OpenID4VP 1.0 §5.10), which TransactionsConfig.RequestURIMethodPost
// enables: the request id's Request Object, signed for this fetch. It
// has the nonce, state and response encryption key every fetch of the
// request gets, so an answer to it is answered as one to the request,
// and adds post.WalletNonce as its wallet_nonce. With
// post.WalletMetadata, its client_metadata lists shared credential formats
// and their algorithms. The Wallet must support a configured response enc
// value. AssuranceProduction advertises the full configured enc list (HAIP §5).
// A wallet_metadata that isn't a JSON object, or leaves nothing the
// request can be made with, is refused with a *WalletMetadataError (see
// fitWalletMetadata's rules in wallet_metadata.go). A jwks asking for
// an encrypted Request Object is ignored: §5.10.1 has the Verifier
// answer with "a signed, optionally encrypted, request object".
//
// It's served as RequestObject is, until the request expires, however
// many times it's fetched and whatever the request's status.
func (t *Transactions) RequestObjectPost(ctx context.Context, id string, post RequestURIPost) (string, error) {
	if !t.cfg.RequestURIMethodPost {
		return "", ErrRequestURIMethodPostDisabled
	}
	tx, err := t.servable(ctx, id)
	if err != nil {
		return "", err
	}
	return t.signRequestObject(tx, post)
}

// signRequestObject signs tx's Request Object for one fetch of its
// request_uri: tx's query, state, nonce and response encryption key,
// with fetch's wallet_nonce and client_metadata fit, if any.
func (t *Transactions) signRequestObject(tx Transaction, post RequestURIPost) (string, error) {
	if !hasResponseKey(tx) {
		return "", &serverFault{fmt.Errorf("verifier: transactions: request %s has no response decryption key", tx.ID)}
	}
	v := t.transactionVerifier(tx)
	if v == nil {
		return "", ErrTransactionUnknown
	}
	fetch := authorizationRequest{walletNonce: post.WalletNonce}
	if post.WalletMetadata != nil {
		fit, err := v.fitWalletMetadata(post.WalletMetadata, tx.Query)
		if err != nil {
			return "", err
		}
		fetch.fit = fit
	}
	fetch.query, fetch.state, fetch.nonce, fetch.encKey = tx.Query, tx.State, tx.Nonce, responsePublicKey(tx)
	fetch.times = requestObjectTimes{issuedAt: t.now(), expiresAt: tx.ExpiresAt}
	object, kid, err := v.signAuthorizationRequest(fetch)
	switch {
	case errors.Is(err, errInvalidWalletNonce):
		return "", err
	case err != nil:
		return "", &serverFault{fmt.Errorf("verifier: transactions: %w", err)}
	case kid != tx.KeyID:
		return "", &serverFault{fmt.Errorf("verifier: transactions: request %s's response decryption key isn't the one its KeyID names", tx.ID)}
	case v != t.v && t.transactionVerifier(tx) == nil:
		return "", ErrTransactionUnknown
	}
	return object, nil
}

// Answered is an answer that verified and completed its request.
type Answered struct {
	ID string

	// RedirectURI, for a same-device request, is where the Wallet must
	// send the browser: TransactionsConfig.RedirectURI with the
	// response_code (OpenID4VP §8.2). "" for a cross-device request.
	RedirectURI string
}

// HandleResponse processes a direct_post.jwt answer — the "response"
// form parameter — end to end: routes it to its request by kid, checks
// the request is still pending, decrypts it with that request's key,
// checks state, verifies it against the request's own query and nonce,
// runs TransactionsConfig.Accept, and completes the request. The
// request completes at most once: a second answer, even a valid one,
// gets ErrTransactionAnswered.
//
// A refused answer is recorded as the request's LastError, and the
// request stays open. The returned error's text is for the Verifier's
// logs, not for the Wallet: ResponseHandler replies with a generic
// description.
//
// A Wallet's Authorization Error Response (§8.5) whose state matches
// the request is recorded the same way, and returned as a
// *ResponseError: the request stays open, since the state is in the
// request's public Request Object and anyone could send one — which is
// also why LastError mustn't be shown as the holder declining. One whose
// state doesn't match is refused like any other answer.
//
// An error response carrying the state of a request that's no longer
// pending — answered, closed or expired — is answered as a pending
// request's is: returned as a *ResponseError (which also matches the
// request's ErrTransactionAnswered, ErrTransactionClosed or
// ErrTransactionExpired), with a same-device request's redirect_uri,
// though not recorded. Anyone holding the request's QR code or link can
// send one, and a reply that differed would tell them whether the
// holder had presented.
func (t *Transactions) HandleResponse(ctx context.Context, responseJWE string) (Answered, error) {
	kid, err := ResponseKeyID(responseJWE)
	if err != nil {
		return Answered{}, err
	}
	id, err := t.store.IDByKeyID(ctx, kid)
	if err != nil {
		return Answered{}, storeFault(err)
	}
	tx, err := t.get(ctx, id)
	if err != nil {
		return Answered{}, storeFault(err)
	}
	if tx.Origin != "" {
		// A Digital Credentials API request's answer comes back through
		// its page (HandleDCAPIResponse), never to the response endpoint.
		return Answered{}, ErrTransactionUnknown
	}
	if err := t.checkPending(tx); err != nil {
		return t.answerNotPending(ctx, tx, responseJWE, err)
	}
	result, err := t.verify(ctx, tx, responseJWE)
	if err != nil {
		if errors.As(err, new(*responseKeysFault)) {
			// The Verifier's failure, not the answer's: nothing is
			// recorded against the request, which stays open.
			return Answered{}, err
		}
		if _, refused := err.(*acceptError); refused {
			t.recordFailure(ctx, id, err)
			return Answered{}, err
		}
		return t.answerRefused(ctx, tx, err)
	}

	var code string
	if tx.SameDevice {
		if code, err = t.randomToken(); err != nil {
			return Answered{}, &serverFault{err}
		}
	}
	err = t.update(ctx, id, func(cur *Transaction) error {
		if err := t.checkPending(*cur); err != nil {
			return err
		}
		cur.Result, cur.LastError = &result, ""
		returnKeyCall(cur)
		if cur.SameDevice {
			cur.Status, cur.ResponseCodeHash = TransactionAwaitingRedirect, hashToken(code)
		} else {
			cur.Status = TransactionDone
		}
		return nil
	})
	if err != nil {
		return Answered{}, storeFault(err)
	}
	t.audit(ctx, auditPresentation, id, true)
	answered := Answered{ID: id}
	if tx.SameDevice {
		answered.RedirectURI = withQuery(t.cfg.RedirectURI, "response_code", code)
	}
	return answered, nil
}

// answerRefused records err, why tx's answer was refused, and answers
// it: a wallet's error response to a same-device request with
// redirect_uri, where the holder's browser goes back to the Verifier,
// which shows the refusal (HAIP 1.0 §5.1: in the same-device flow,
// "Verifiers MUST include redirect_uri" in the response).
func (t *Transactions) answerRefused(ctx context.Context, tx Transaction, err error) (Answered, error) {
	var walletErr *ResponseError
	if errors.As(err, &walletErr) && tx.SameDevice {
		return t.walletErrorRedirect(ctx, tx, walletErr, err)
	}
	t.recordFailure(ctx, tx.ID, err)
	return Answered{}, err
}

// answerNotPending answers responseJWE, sent to tx when it's no longer
// pending (notPending says why), as it would have been answered while
// pending, so the reply doesn't tell whoever holds the request's public
// key whether the holder has presented: an error response carrying the
// request's state is acknowledged — returned as a *ResponseError, with
// a same-device request's redirect_uri — though not recorded, and
// anything else is refused with notPending. It's decrypted either way,
// as a pending request's answer is, and a failure to decrypt it that
// is the Verifier's own, its ResponseKeys' or its store's, is returned
// as one, as it is for a pending request's answer: an outage mustn't
// tell the two apart either, nor go unreported.
func (t *Transactions) answerNotPending(ctx context.Context, tx Transaction, responseJWE string, notPending error) (Answered, error) {
	if tx.ResponseDecryptionKey == nil && !t.now().Before(tx.ExpiresAt) {
		// The key is a ResponseKeys', which may have deleted it by now
		// (ResponseKeys.NewResponseKey): it isn't asked.
		return Answered{}, notPending
	}
	key, held, err := t.responseKey(ctx, tx)
	if err != nil {
		return Answered{}, err
	}
	_, err = t.v.parseDirectPostJWTResponse(responseJWE, key, &tx.Query)
	if failure := held.failure(); errors.As(failure, new(*serverFault)) {
		// An answer past the request's calls is refused below, as a
		// pending request's is.
		return Answered{}, failure
	}
	var walletErr *ResponseError
	if !errors.As(err, &walletErr) || subtle.ConstantTimeCompare([]byte(walletErr.State), []byte(tx.State)) != 1 {
		return Answered{}, notPending
	}
	refusal := fmt.Errorf("%w: %w", notPending, walletErr)
	if tx.SameDevice {
		return t.walletErrorRedirect(ctx, tx, walletErr, refusal)
	}
	return Answered{}, refusal
}

// walletErrorRedirect returns the same shape of redirect for every
// matching wallet error, whether or not tx is still pending. Only the
// latest error of a pending request is redeemable. A concurrent
// successful answer keeps its own response code.
//
// The response_code is errorResponseCode's, one value per request and
// error, not a fresh draw: the same error repeated — as an
// unauthenticated flood repeats it, anyone holding the Request Object
// able to send one — gets the same redirect and costs no store write
// (nor, under a Sealer, a seal), as recordFailure dedups a repeated
// refusal, and the code the holder's browser is following isn't
// superseded by a repeat of it. A different error supersedes it, as
// LastError records the latest. OpenID4VP 1.0 §8.2 has the redirect
// carry a fresh, cryptographically random value so that only the
// receiver of the redirect can fetch the Authorization Response; an
// error response has none, and this code releases only the pending
// view, to the browser bound to the request (Redeem).
func (t *Transactions) walletErrorRedirect(ctx context.Context, tx Transaction, walletErr *ResponseError, refusal error) (Answered, error) {
	text := failureText(walletErr)
	code, err := errorResponseCode(tx, text)
	if err != nil {
		return Answered{}, &serverFault{err}
	}
	codeHash := hashToken(code)
	if t.checkPending(tx) == nil {
		t.audit(ctx, auditPresentation, tx.ID, false)
		if t.cfg.OnRefused != nil {
			t.cfg.OnRefused(ctx, tx.ID, walletErr)
		}
		err = t.update(ctx, tx.ID, func(cur *Transaction) error {
			if err := t.checkPending(*cur); err != nil {
				return err
			}
			if cur.LastError == text && cur.ResponseCodeHash == codeHash {
				// Nothing to write: the error, and the code the
				// redirect carries, are the ones recorded.
				return errFailureRecorded
			}
			cur.LastError, cur.ResponseCodeHash = text, codeHash
			return nil
		})
		if err != nil && !isTransactionOutcome(err) && !errors.Is(err, errFailureRecorded) {
			return Answered{}, &serverFault{err}
		}
	}
	redirect := withQuery(t.cfg.RedirectURI, "error", errorCodeOf(walletErr.Code))
	return Answered{ID: tx.ID, RedirectURI: withQuery(redirect, "response_code", code)}, refusal
}

// errorResponseCode is the response_code the same-device request tx's
// redirect carries for an error response LastError records as text:
// 192 bits, the shape of randomToken's, derived with HKDF-SHA256 from
// the request's response decryption key — a secret of the request's
// own, so no one who hasn't sent the error can guess it, and a key the
// KDF leaves untouched for its own use — with the request's ID and
// text as its info. A request whose key a ResponseKeys holds has its
// Secret for this instead. The same error of one request gets one code, so a
// repeat of it writes nothing (walletErrorRedirect); another request,
// or another error, gets another.
func errorResponseCode(tx Transaction, text string) (string, error) {
	if !hasResponseKey(tx) {
		return "", fmt.Errorf("verifier: transactions: request %s has no response decryption key", tx.ID)
	}
	secret := tx.Secret
	if tx.ResponseDecryptionKey != nil {
		secret = tx.ResponseDecryptionKey.Bytes()
	}
	// Length-prefixed, so no two (ID, text) pairs read alike.
	info := fmt.Sprintf("oid4vcgo verifier error response_code\x00%d:%s%d:%s", len(tx.ID), tx.ID, len(text), text)
	code, err := hkdf.Key(nil, secret, []byte(info), 24)
	if err != nil {
		return "", fmt.Errorf("verifier: transactions: error response_code: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(code), nil
}

// verify decrypts, checks state, verifies and accepts one answer.
func (t *Transactions) verify(ctx context.Context, tx Transaction, responseJWE string) (VerifyResponseResult, error) {
	key, held, err := t.responseKey(ctx, tx)
	if err != nil {
		return VerifyResponseResult{}, err
	}
	parsed, err := t.v.parseDirectPostJWTResponse(responseJWE, key, &tx.Query)
	var walletErr *ResponseError
	switch failure := held.failure(); {
	case failure != nil:
		return VerifyResponseResult{}, failure
	case errors.As(err, &walletErr):
		// An error response is this request's only if it echoes the
		// request's state.
		if subtle.ConstantTimeCompare([]byte(walletErr.State), []byte(tx.State)) != 1 {
			return VerifyResponseResult{}, newError(ReasonStateMismatch, "the error response's state doesn't match the request", nil)
		}
		return VerifyResponseResult{}, err
	case err != nil:
		return VerifyResponseResult{}, err
	}
	return t.verifyParsed(ctx, tx, parsed)
}

// verifyParsed verifies and accepts one decrypted answer to tx.
func (t *Transactions) verifyParsed(ctx context.Context, tx Transaction, parsed ParsedResponse) (VerifyResponseResult, error) {
	req := t.cfg.Verify
	req.Query, req.Response, req.ExpectedNonce = tx.Query, parsed, tx.Nonce
	req.ResponseEncryptionKey = responsePublicKey(tx)
	if tx.Origin != "" {
		req.Origin, req.ExpectedOrigins = tx.Origin, []string{tx.Origin}
	} else {
		if tx.State == "" && parsed.State != "" {
			return VerifyResponseResult{}, newError(ReasonStateMismatch, "unexpected state in response", nil)
		}
		req.ExpectedState = tx.State
	}
	req.statusByTransactions = true
	original := t.transactionVerifier(tx)
	if original == nil {
		return VerifyResponseResult{}, ErrTransactionUnknown
	}
	// Keep the current verification policies. Only the identity used for
	// holder binding and the mdoc handover belongs to the original request.
	v := *t.v
	v.clientID = original.clientID
	result, err := v.VerifyResponse(ctx, req)
	if err != nil {
		return VerifyResponseResult{}, err
	}
	return t.acceptVerified(ctx, tx, result)
}

// acceptVerified runs TransactionsConfig.Status and Accept on result,
// an answer to tx that verified.
func (t *Transactions) acceptVerified(ctx context.Context, tx Transaction, result VerifyResponseResult) (VerifyResponseResult, error) {
	if status := t.v.statusPolicy(t.cfg.Status); status != nil {
		if err := status.Check(ctx, result.Credentials...); err != nil {
			return VerifyResponseResult{}, &acceptError{err}
		}
	}
	if t.cfg.Accept != nil {
		if err := t.cfg.Accept(ctx, tx.ID, result); err != nil {
			return VerifyResponseResult{}, &acceptError{applicationRefusal(err)}
		}
	}
	return result.forRetention(t.cfg.Verify.MinimizeResult, tx.Query), nil
}

// acceptError is TransactionsConfig.Status's or Accept's refusal of an
// answer that verified: its text is the Verifier's own, or describes
// the credential's status, so LastError keeps it.
type acceptError struct{ err error }

func (e *acceptError) Error() string { return e.err.Error() }
func (e *acceptError) Unwrap() error { return e.err }

// stateSeparator separates a request's ID from the secret in its state.
const stateSeparator = "."

// HandleUnencryptedError takes an unencrypted error response (OpenID4VP
// §8.3.1: a Wallet unable to encrypt "MAY send an error response
// without encryption"), its error code and the state it echoed: the
// request whose state that is records it as its LastError, still
// pending, and a same-device request is answered with its redirect_uri
// (HAIP 1.0 §5.1). It's unauthenticated, so it never closes the
// request: anyone who saw the Request Object could send one. A state
// that names no request is acknowledged with nothing. One naming a
// request that's no longer pending is answered as if it were, though
// not recorded, so the reply doesn't tell whoever sent it whether the
// holder has presented.
func (t *Transactions) HandleUnencryptedError(ctx context.Context, code, state string) Answered {
	answered, err := t.handleUnencryptedError(ctx, code, state)
	if err != nil {
		t.reportStoreError(ctx, "process wallet error response", err)
	}
	return answered
}

func (t *Transactions) handleUnencryptedError(ctx context.Context, code, state string) (Answered, error) {
	id, _, ok := strings.Cut(state, stateSeparator)
	if !ok || id == "" {
		return Answered{}, nil
	}
	tx, err := t.get(ctx, id)
	if err != nil {
		t.reportStoreError(ctx, "look up wallet error response", err)
		return Answered{}, nil
	}
	if tx.Origin != "" || subtle.ConstantTimeCompare([]byte(state), []byte(tx.State)) != 1 {
		return Answered{}, nil
	}
	walletErr := &ResponseError{Code: errorCodeOf(code)}
	if tx.SameDevice {
		return t.walletErrorRedirect(ctx, tx, walletErr, nil)
	}
	if t.checkPending(tx) == nil {
		t.recordFailure(ctx, id, walletErr)
	}
	return Answered{ID: id}, nil
}

// recordFailure notes why a pending answer was refused. The write is best
// effort so a store failure is reported separately from the original refusal.
func (t *Transactions) recordFailure(ctx context.Context, id string, cause error) {
	t.audit(ctx, auditPresentation, id, false)
	if t.cfg.OnRefused != nil {
		t.cfg.OnRefused(ctx, id, cause)
	}
	text := failureText(cause)
	err := t.update(ctx, id, func(cur *Transaction) error {
		if cur.Status != TransactionPending {
			return ErrTransactionAnswered
		}
		if cur.LastError == text {
			// Nothing to write: a refusal repeated, as a flood of
			// unauthenticated answers repeats it, costs no store write
			// (nor, under a Sealer, a seal).
			return errFailureRecorded
		}
		cur.LastError, cur.ResponseCodeHash = text, ""
		return nil
	})
	if err != nil && !errors.Is(err, errFailureRecorded) {
		t.reportStoreError(ctx, "record refusal", err)
	}
}

func (t *Transactions) reportStoreError(ctx context.Context, operation string, err error) {
	if t.cfg.OnError != nil && !isTransactionOutcome(err) {
		t.cfg.OnError(ctx, fmt.Errorf("verifier: transactions: %s: %w", operation, err))
	}
}

// errFailureRecorded aborts recordFailure's update when LastError
// already says it.
var errFailureRecorded = errors.New("verifier: transactions: the failure is already recorded")

// maxFailureText bounds LastError.
const maxFailureText = 256

// failureText is what LastError records for cause. Anyone holding the
// request's public key can send an answer, and an error's text can
// carry values from it — a JWE header, a claim, an error code or
// description — so only fixed text is recorded for one: a Wallet's
// error response is reduced to its error code when a specification
// defines it, and otherwise to unrecognizedErrorCode (errorCodeOf), and
// a failed verification to a description of its Reason. A Status or
// Accept refusal, which only an answer that verified can reach, keeps
// its own text, cut to maxFailureText with anything unprintable
// replaced.
//
// Every refusal is recorded, whether or not the answer decrypted:
// decrypting proves nothing about its sender, since anyone can encrypt
// to the request's public key, and a genuine Wallet's answer can fail
// before it decrypts too.
func failureText(cause error) string {
	var walletErr *ResponseError
	var accepted *acceptError
	var verr *Error
	switch {
	case errors.As(cause, &accepted):
		if e, ok := accepted.err.(*Error); ok && e.Reason() == ReasonRefused {
			return printableText(e.Unwrap().Error())
		}
		return printableText(accepted.err.Error())
	case errors.As(cause, &walletErr):
		return "an error response arrived: " + errorCodeOf(walletErr.Code)
	case errors.As(cause, &verr):
		return "the answer was refused: " + verr.Reason().description()
	}
	// A plain error: a mistake in the Verifier's own configuration.
	return "the answer couldn't be verified: the Verifier's configuration is incomplete (see the returned error)"
}

// printableText is text cut to maxFailureText, with anything
// unprintable replaced.
func printableText(text string) string {
	var b strings.Builder
	for _, r := range text {
		if b.Len() >= maxFailureText {
			b.WriteString("…")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Redeem releases a same-device request's result to the browser the
// Wallet sent back with responseCode. An error redirect returns the pending
// view, including LastError, only in the initiating browser. A different,
// newer error or a successful answer supersedes it; the same error
// response repeated carries the same code, so a repeat doesn't. The code
// is single-use, though an identical error response arriving after an
// error's code was redeemed arms that code again. If
// the redirect is for a successful presentation and
// browserBinding isn't the one the request began with — the redirect
// arrived in another browser, e.g. a victim's in a session fixation
// attempt — the request is closed and ErrWrongBrowser returned.
func (t *Transactions) Redeem(ctx context.Context, responseCode, browserBinding string) (out TransactionView, outcomeErr error) {
	var id string
	defer func() { t.audit(ctx, "verifier.redeem", id, outcomeErr == nil) }()
	if responseCode == "" {
		return TransactionView{}, ErrTransactionUnknown
	}
	codeHash := hashToken(responseCode)
	var err error
	id, err = t.store.IDByResponseCode(ctx, codeHash)
	if err != nil {
		return TransactionView{}, err
	}
	var view TransactionView
	var wrongBrowser bool
	err = t.update(ctx, id, func(cur *Transaction) error {
		switch {
		case (cur.Status != TransactionAwaitingRedirect && cur.Status != TransactionPending) || cur.ResponseCodeHash == "" ||
			subtle.ConstantTimeCompare([]byte(cur.ResponseCodeHash), []byte(codeHash)) != 1:
			return ErrTransactionUnknown
		case !t.now().Before(cur.ExpiresAt):
			return ErrTransactionExpired
		}
		if cur.Status == TransactionPending {
			if !bindingMatches(cur.BrowserBindingHash, browserBinding) {
				return ErrWrongBrowser
			}
			cur.ResponseCodeHash = ""
			view = t.viewOf(*cur, cur.Status)
			return nil
		}
		cur.ResponseCodeHash = ""
		if !bindingMatches(cur.BrowserBindingHash, browserBinding) {
			wrongBrowser = true
			cur.Status, cur.Result = TransactionClosed, nil
			cur.LastError = "the wallet's redirect back arrived in a different browser than the one that asked"
			return nil
		}
		cur.Status = TransactionDone
		view = t.release(cur)
		return nil
	})
	switch {
	case err != nil:
		return TransactionView{}, err
	case wrongBrowser:
		return TransactionView{}, ErrWrongBrowser
	}
	return view, nil
}

// TransactionView is what Lookup reports about a request.
type TransactionView struct {
	ID     string
	Status TransactionStatus
	// Result is set when Status is TransactionDone.
	Result *VerifyResponseResult
	// LastError is why the latest answer was refused, if one was —
	// from anyone who has the request, not necessarily the holder (see
	// Transaction.LastError).
	LastError string
}

// expiry is a new transaction's ExpiresAt and RetainUntil: it stays
// answerable for Lifetime, and a result it completes with is reported
// for one more (Lookup).
func (t *Transactions) expiry() (expiresAt, retainUntil time.Time) {
	expiresAt = t.now().Add(t.cfg.Lifetime)
	return expiresAt, expiresAt.Add(t.cfg.Lifetime)
}

// requestObjectTimes are the iat and exp of the Request Object a new
// transaction expiring at expiresAt (expiry) is created with: the time
// expiry was taken at, and expiresAt.
func (t *Transactions) requestObjectTimes(expiresAt time.Time) requestObjectTimes {
	return requestObjectTimes{issuedAt: expiresAt.Add(-t.cfg.Lifetime), expiresAt: expiresAt}
}

// Lookup reports the request id's progress to whoever asked:
// browserBinding must be the one the request began with.
//
// A completed request's result is reported for one more
// TransactionsConfig.Lifetime past the request's own expiry — enough
// for the browser that asked to collect an answer that arrived just
// before it — and after that as TransactionExpired, without it. Call
// Forget once the result has been used to drop it sooner, or set
// TransactionsConfig.ForgetResultOnRead to drop it as it's read.
func (t *Transactions) Lookup(ctx context.Context, id, browserBinding string) (TransactionView, error) {
	tx, err := t.get(ctx, id)
	if err != nil {
		return TransactionView{}, err
	}
	if !bindingMatches(tx.BrowserBindingHash, browserBinding) {
		return TransactionView{}, ErrWrongBrowser
	}
	status := tx.Status
	switch now := t.now(); {
	case (status == TransactionPending || status == TransactionAwaitingRedirect) && !now.Before(tx.ExpiresAt):
		status = TransactionExpired
	case status == TransactionDone && !now.Before(tx.ExpiresAt.Add(t.cfg.Lifetime)):
		status = TransactionExpired
	}
	if status == TransactionDone && t.cfg.ForgetResultOnRead {
		return t.takeResult(ctx, id)
	}
	return t.viewOf(tx, status), nil
}

// takeResult is Lookup's view of the completed request id under
// ForgetResultOnRead: its result, dropped from the store as it's read,
// so of concurrent Lookups only one has it.
func (t *Transactions) takeResult(ctx context.Context, id string) (TransactionView, error) {
	var view TransactionView
	err := t.update(ctx, id, func(cur *Transaction) error {
		if cur.Status != TransactionDone {
			view = t.viewOf(*cur, cur.Status)
			return nil
		}
		view = t.release(cur)
		return nil
	})
	if err != nil {
		return TransactionView{}, err
	}
	return view, nil
}

// release is the view of cur, just completed or about to be read
// completed, with its result; under ForgetResultOnRead, cur's result is
// then dropped, as Forget does.
func (t *Transactions) release(cur *Transaction) TransactionView {
	view := t.viewOf(*cur, TransactionDone)
	if t.cfg.ForgetResultOnRead {
		forget(cur)
	}
	return view
}

// forget drops cur's result and closes it (Forget).
func forget(cur *Transaction) {
	cur.Status, cur.ResponseCodeHash, cur.Result, cur.LastError = TransactionClosed, "", nil, ""
}

// Close ends the request id without a result — for example the other
// half of a pair offered both cross-device and same-device, once one of
// them completes. A completed or already closed request is left as is.
// It takes no browser binding, and id is public (the last segment of
// the request_uri), so call it only from the Verifier's own logic,
// never for an id a caller supplies.
func (t *Transactions) Close(ctx context.Context, id string) (outcomeErr error) {
	defer func() { t.audit(ctx, "verifier.close", id, outcomeErr == nil) }()
	return t.update(ctx, id, func(cur *Transaction) error {
		if cur.Status == TransactionPending || cur.Status == TransactionAwaitingRedirect {
			cur.Status, cur.ResponseCodeHash, cur.Result = TransactionClosed, "", nil
		}
		return nil
	})
}

// Forget drops the request id's result — the claims the holder
// disclosed — and closes it, whatever its state: call it once the
// Verifier has taken what it needs from a completed request (Lookup or
// Redeem), so the store no longer holds the claims for the rest of the
// request's life. Lookup then reports TransactionClosed. The request
// itself stays in the store until the store deletes it (see
// TransactionStore): its Request Object is still served until it
// expires, as for any closed request, and a late answer is refused as
// one to a closed request. Like Close, it takes no browser binding:
// call it only from the Verifier's own logic.
func (t *Transactions) Forget(ctx context.Context, id string) (outcomeErr error) {
	defer func() { t.audit(ctx, "verifier.forget", id, outcomeErr == nil) }()
	return t.update(ctx, id, func(cur *Transaction) error {
		forget(cur)
		return nil
	})
}

func (t *Transactions) viewOf(tx Transaction, status TransactionStatus) TransactionView {
	view := TransactionView{ID: tx.ID, Status: status, LastError: tx.LastError}
	if status == TransactionDone {
		view.Result = tx.Result
		if tx.Result != nil && t.cfg.Verify.MinimizeResult {
			result := tx.Result.forRetention(true, tx.Query)
			view.Result = &result
		}
	}
	return view
}

func (t *Transactions) checkPending(tx Transaction) error {
	switch {
	case tx.Status == TransactionClosed:
		return ErrTransactionClosed
	case tx.Status != TransactionPending:
		return ErrTransactionAnswered
	case !t.now().Before(tx.ExpiresAt):
		return ErrTransactionExpired
	}
	return nil
}

// clock is the clock these Transactions run by: TransactionsConfig.Verify's
// Clock, else the Verifier's Dependencies.Clock, nil for the system's.
func (t *Transactions) clock() oid4vci.Clock { return cmp.Or(t.cfg.Verify.Clock, t.v.clock()) }

func (t *Transactions) now() time.Time { return clocks.Now(t.clock()) }

// auditPresentation is the audit operation for an answer to a
// presentation request, accepted or refused: the one recorded from
// more than one place.
const auditPresentation = "verifier.presentation"

// audit records operation on the transaction id through cfg.Audit, the
// transaction's pseudonym standing for id (audittrail.Emit).
func (t *Transactions) audit(ctx context.Context, operation, id string, success bool) {
	audittrail.Emit(ctx, t.cfg.Audit, audittrail.Event{Time: t.now(), Operation: operation, Resource: id, Success: success})
}

// randomToken is a 192-bit random, URL-safe token.
func (t *Transactions) randomToken() (string, error) {
	var b [24]byte
	if _, err := io.ReadFull(t.v.deps.Random, b[:]); err != nil {
		return "", fmt.Errorf("verifier: transactions: random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func bindingMatches(hash []byte, binding string) bool {
	if binding == "" {
		return false
	}
	sum := sha256.Sum256([]byte(binding))
	return subtle.ConstantTimeCompare(hash, sum[:]) == 1
}

// withQuery adds key=value to raw's query.
func withQuery(raw, key, value string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// checkVerifies refuses a query the Verify configuration can't verify
// an answer to, so the mistake shows when the request is made, not as
// every answer's LastError: a resolver for each credential format it
// asks for, MaxKeyBindingAge for an SD-JWT VC query, and
// TrustedAuthorities where it declares trusted_authorities.
func (t *Transactions) checkVerifies(query dcql.Query) error {
	for _, cq := range query.Credentials {
		switch {
		case cq.Format == sdjwtvc.CredentialFormat && t.cfg.Verify.IssuerKeys == nil:
			return fmt.Errorf("verifier: transactions: credential query %q asks for %q, and Verify.IssuerKeys isn't set", cq.ID, cq.Format)
		case cq.Format == mdoc.CredentialFormat && t.cfg.Verify.MdocIssuerKeys == nil:
			return fmt.Errorf("verifier: transactions: credential query %q asks for %q, and Verify.MdocIssuerKeys isn't set", cq.ID, cq.Format)
		}
	}
	req := t.cfg.Verify
	req.Query = query
	if err := checkMaxKeyBindingAgeRequired(req); err != nil {
		return fmt.Errorf("verifier: transactions: Verify: %w", err)
	}
	if err := checkTrustedAuthoritiesConfigured(req); err != nil {
		return fmt.Errorf("verifier: transactions: Verify: %w", err)
	}
	return nil
}

// serverFault is a failure of the Verifier's own, such as its store's,
// not of the answer: ResponseHandler reports it as a 500, so the Wallet
// isn't told its answer was refused.
type serverFault struct{ err error }

func (e *serverFault) Error() string { return e.err.Error() }
func (e *serverFault) Unwrap() error { return e.err }

// storeFault is err, a TransactionStore's, as a serverFault unless it's
// one of the outcomes the store reports about the request itself.
func storeFault(err error) error {
	if isTransactionOutcome(err) || errors.As(err, new(*serverFault)) {
		return err
	}
	return &serverFault{err}
}

func isTransactionOutcome(err error) bool {
	for _, known := range []error{ErrTransactionUnknown, ErrTransactionExpired, ErrTransactionAnswered, ErrTransactionClosed} {
		if errors.Is(err, known) {
			return true
		}
	}
	return false
}

// definedErrorCodes are the error codes an Authorization Error Response
// is defined to carry.
var definedErrorCodes = map[string]bool{
	// RFC 6749 §4.1.2.1.
	"invalid_request":           true,
	"unauthorized_client":       true,
	"access_denied":             true,
	"unsupported_response_type": true,
	"invalid_scope":             true,
	"server_error":              true,
	"temporarily_unavailable":   true,
	// RFC 9101 §7, for a Request Object the Wallet couldn't use.
	"invalid_request_uri":       true,
	"invalid_request_object":    true,
	"request_not_supported":     true,
	"request_uri_not_supported": true,
	// OpenID4VP 1.0 §8.5, which adds RFC 6749 §5.2's invalid_client.
	"invalid_client":             true,
	"vp_formats_not_supported":   true,
	"invalid_request_uri_method": true,
	"invalid_transaction_data":   true,
	"wallet_unavailable":         true,
}

// unrecognizedErrorCode is what an error response's code is recorded
// and redirected as when it isn't one of definedErrorCodes.
const unrecognizedErrorCode = "unrecognized_error"

// errorCodeOf is a Wallet's error code as LastError records it and a
// same-device request's redirect_uri carries it back to the Verifier:
// as sent when it's one of definedErrorCodes, and otherwise
// unrecognizedErrorCode. An error response is unauthenticated — anyone
// holding the request's QR code or link can send one — so a code of the
// sender's own choosing would be text it put on the Verifier's page.
func errorCodeOf(code string) string {
	if definedErrorCodes[code] {
		return code
	}
	return unrecognizedErrorCode
}
