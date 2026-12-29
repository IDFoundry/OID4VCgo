package verifier

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/strictcbor"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
	"go.idfoundry.dev/oid4vcgo/sealing"
)

// TransactionCodecVersion is the version of the encoding
// TransactionCodec writes, recorded in each record. Unmarshal reads it,
// version 2, which OID4VCgo v0.76.0 to v0.81.0 wrote, and version 1,
// which v0.75.3 and earlier wrote, and refuses any other. They differ
// only in what a sealed field is bound to (see TransactionCodec): an
// older record, read and written back, becomes version 3.
const TransactionCodecVersion = 3

// transactionCodecV1 is the version whose sealed fields aren't bound to
// the record's KeyID, State, Nonce, Status and ExpiresAt.
const transactionCodecV1 = 1

// transactionCodecV2 is the version whose sealed fields aren't bound to
// the record's RequestObject.
const transactionCodecV2 = 2

// TransactionCodec encodes a Transaction for a TransactionStore that
// keeps it outside the process — a database row, a cache entry — so a
// store needn't define its own encoding of each field. Marshal records
// every field, Unmarshal restores it as it was: a credential's claims
// keep their types (an mdoc element's integer, byte string or date
// stays one), and the response decryption key comes back usable. A
// store that indexes transactions (by KeyID and ResponseCodeHash, and
// by RetainUntil to delete them) reads those from the Transaction
// itself and keeps them beside the encoded record.
//
// A transaction holds two things worth protecting where it's stored:
// the response decryption key, which opens the holder's answer, and,
// once the request completes, the claims the holder disclosed (Result).
// A request whose key is held elsewhere (TransactionsConfig.ResponseKeys)
// has no key to protect here: its Secret is sealed in the key's place,
// and the key's ID and public half are bound as the fields below are.
// With Sealer set, both are sealed, each bound to the transaction and
// to who may read it, so a copy of the store reveals neither and one
// transaction's sealed fields can't be moved to another's. Set it wherever the store is
// shared, backed up or readable by more than the Verifier:
// sealing.AESGCMSealer is one, with a key the Verifier keeps outside the store. The rest of
// the record — the request's nonce and state, which its public Request
// Object carries, the browser binding's and response_code's hashes,
// the query — stays readable, so a store can index and expire records
// without the key. TransactionsConfig.ForgetResultOnRead drops the
// claims once they've been read, so the store holds them for as little
// time as possible.
//
// Each sealed field is bound to its transaction's ID; to the fields,
// fixed when the request began, that say who may read its result and
// what it asked for: its owner, browser binding hash, same_device,
// origin and query, and an org-iso-mdoc request's EncryptionInfo
// (BeginMdocDCAPI); and to those that say how it's answered and
// whether it still may be: its response key's kid, nonce, state,
// status and expiry. Someone who can write to the store but hasn't the
// key can't read or forge a sealed field, nor change any of those
// fields — to have the Verifier hand the result to someone else,
// reopen a completed request, or keep one answerable past its expiry:
// the record no longer opens. Each write seals the fields again, bound
// to the status the transaction then has. The binding is checked
// through the sealed fields, so a record stripped of them opens with
// nothing checked: Transactions refuses one without its response
// decryption key, or the Secret of one held elsewhere, which every
// request has, and a completed one without its result. Nor does the binding tell one transaction's whole record
// from another's: Transactions refuses a record whose ID isn't the one
// it asked the store for. The signed Request Object Begin stores, which
// Transactions serves at the request's request_uri
// (Transactions.RequestObject), is bound too, by its hash: a store
// writer can't put another request's there.
//
// What the seal leaves unbound, the store must still be trusted for.
// Someone who can write to it can change the record's response_code
// hash, last error and retain_until (so have it deleted sooner, or kept
// longer); delete the record; or put back an older copy whole (the
// pending one in place of the completed one, say). Older records still
// open: version 1 records, which OID4VCgo v0.75.3 and earlier wrote,
// bound neither kid, nonce, state, status, expiry nor Request Object,
// and version 2 records, which v0.76.0 to v0.81.0 wrote, no Request
// Object. Unmarshal returns either without its RequestObject, which
// isn't bound, so Transactions signs the request's Request Object from
// the bound fields for each fetch; written back, a record is version 3.
//
// A codec without a Sealer binds nothing, and Unmarshal returns every
// field as stored, the Request Object among them: Transactions serves
// it, since whoever can write such a store can change every field it
// would be signed from anyway.
//
// The zero TransactionCodec seals nothing: it writes the response
// decryption key and the holder's claims in clear. Under
// AssuranceProduction, NewTransactions refuses a store that reports
// keeping transactions with such a codec (CodecStore) unless the store
// seals its records itself or TransactionsConfig.UnsealedStore is set.
type TransactionCodec struct {
	// Sealer, if set, seals the response decryption key and Result.
	// Unmarshal then refuses a record whose fields aren't sealed, a
	// plaintext result among them, and a codec without one refuses a
	// record whose are: a store that starts sealing doesn't read the
	// records it wrote before — at most TransactionsConfig.Lifetime's
	// worth, twice over. Nor does it open fields sealed by OID4VCgo
	// v0.61.0 or earlier, which bound them to the transaction's ID alone.
	Sealer sealing.Sealer
}

// wireTransaction is a Transaction as TransactionCodec records it.
type wireTransaction struct {
	Version            int               `json:"v"`
	ID                 string            `json:"id"`
	KeyID              string            `json:"kid,omitempty"`
	State              string            `json:"state,omitempty"`
	Nonce              string            `json:"nonce,omitempty"`
	Query              dcql.Query        `json:"query"`
	Sealed             bool              `json:"sealed,omitempty"`
	DecryptionKey      []byte            `json:"response_decryption_key,omitempty"`
	KeyRef             string            `json:"response_key_ref,omitempty"`
	EncryptionKey      []byte            `json:"response_encryption_key,omitempty"`
	Secret             []byte            `json:"secret,omitempty"`
	KeyCallsLeft       int               `json:"response_key_calls_left,omitempty"`
	RequestObject      string            `json:"request_object,omitempty"`
	Origin             string            `json:"origin,omitempty"`
	MdocEncryptionInfo string            `json:"mdoc_encryption_info,omitempty"`
	MdocAllowWithheld  bool              `json:"mdoc_allow_withheld,omitempty"`
	Owner              string            `json:"owner,omitempty"`
	BrowserBindingHash []byte            `json:"browser_binding_hash,omitempty"`
	SameDevice         bool              `json:"same_device,omitempty"`
	ExpiresAt          time.Time         `json:"expires_at"`
	RetainUntil        time.Time         `json:"retain_until"`
	Status             TransactionStatus `json:"status"`
	ResponseCodeHash   string            `json:"response_code_hash,omitempty"`
	Result             json.RawMessage   `json:"result,omitempty"`
	SealedResult       []byte            `json:"sealed_result,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
}

// wireResult is a VerifyResponseResult as TransactionCodec records it.
type wireResult struct {
	Credentials []wireCredential        `json:"credentials"`
	Discarded   []DiscardedPresentation `json:"discarded,omitempty"`
}

// wireCredential is a VerifiedCredential: an SD-JWT VC's claims as the
// JSON they came from, an mdoc's (and its status reference) as CBOR,
// so each keeps the types its own format decodes to.
type wireCredential struct {
	CredentialQueryID string              `json:"credential_query_id"`
	Claims            json.RawMessage     `json:"claims,omitempty"`
	MdocClaims        []byte              `json:"mdoc_claims,omitempty"`
	MdocStatus        []byte              `json:"mdoc_status,omitempty"`
	IssuerChain       [][]byte            `json:"issuer_chain,omitempty"`
	IssuerAnchor      []byte              `json:"issuer_anchor,omitempty"`
	Withheld          map[string][]string `json:"withheld,omitempty"`
	AgeAnswers        map[string]string   `json:"age_answers,omitempty"`
	ValidFrom         time.Time           `json:"valid_from,omitzero"`
	ValidUntil        time.Time           `json:"valid_until,omitzero"`
}

// Marshal encodes tx, sealing its secret fields with c.Sealer if set.
func (c TransactionCodec) Marshal(tx Transaction) ([]byte, error) {
	return c.MarshalContext(context.Background(), tx)
}

// MarshalContext passes ctx to the transaction sealer.
func (c TransactionCodec) MarshalContext(ctx context.Context, tx Transaction) ([]byte, error) {
	return c.marshal(ctx, tx, TransactionCodecVersion)
}

// marshal is Marshal, writing a record of the given version: one older
// than TransactionCodecVersion only to test that it still opens.
func (c TransactionCodec) marshal(ctx context.Context, tx Transaction, version int) ([]byte, error) {
	w := wireTransaction{
		Version: version, ID: tx.ID, KeyID: tx.KeyID, State: tx.State, Nonce: tx.Nonce, Query: tx.Query,
		Sealed: c.Sealer != nil, RequestObject: tx.RequestObject, Origin: tx.Origin, MdocEncryptionInfo: tx.MdocEncryptionInfo, MdocAllowWithheld: tx.MdocAllowWithheld, Owner: tx.Owner,
		BrowserBindingHash: tx.BrowserBindingHash, SameDevice: tx.SameDevice, ExpiresAt: tx.ExpiresAt, RetainUntil: tx.RetainUntil,
		Status: tx.Status, ResponseCodeHash: tx.ResponseCodeHash, LastError: tx.LastError,
		KeyRef: tx.ResponseKeyRef, KeyCallsLeft: tx.ResponseKeyCallsLeft,
	}
	if tx.ResponseEncryptionKey != nil {
		w.EncryptionKey = tx.ResponseEncryptionKey.Bytes()
	}
	if (w.KeyRef != "" || w.EncryptionKey != nil || len(tx.Secret) != 0 || w.KeyCallsLeft != 0) && version != TransactionCodecVersion {
		return nil, fmt.Errorf("verifier: marshal transaction: a version %d record has no key held elsewhere", version)
	}
	var bound []byte
	if c.Sealer != nil {
		query, err := json.Marshal(tx.Query)
		if err != nil {
			return nil, fmt.Errorf("verifier: marshal transaction: query: %w", err)
		}
		if bound, err = sealBinding(&w, query); err != nil {
			return nil, fmt.Errorf("verifier: marshal transaction: %w", err)
		}
	}
	if tx.ResponseDecryptionKey != nil {
		der, err := x509.MarshalPKCS8PrivateKey(tx.ResponseDecryptionKey)
		if err != nil {
			return nil, fmt.Errorf("verifier: marshal transaction: response decryption key: %w", err)
		}
		if w.DecryptionKey, err = c.seal(ctx, der, "response_decryption_key", bound); err != nil {
			return nil, err
		}
	}
	if len(tx.Secret) != 0 {
		var err error
		if w.Secret, err = c.seal(ctx, tx.Secret, "secret", bound); err != nil {
			return nil, err
		}
	}
	if tx.Result != nil {
		result, err := marshalResult(*tx.Result, tx.Query)
		if err != nil {
			return nil, fmt.Errorf("verifier: marshal transaction: result: %w", err)
		}
		if c.Sealer == nil {
			w.Result = result
		} else if w.SealedResult, err = c.seal(ctx, result, "result", bound); err != nil {
			return nil, err
		}
	}
	// w.Secret is the request's secret as c.seal left it: sealed, or in
	// clear only for a codec without a Sealer, which writes a response
	// decryption key in clear too.
	return json.Marshal(w) //nolint:gosec // G117: see above
}

// recordTokens bounds the tokens of a record, or of its result, only by
// its bytes: the record is this Verifier's own, and the result of an
// honest answer of many credentials can hold more than
// strictjson.DefaultMaxTokens.
const recordTokens = math.MaxInt

// Unmarshal decodes a record Marshal wrote, opening its sealed fields
// with c.Sealer.
func (c TransactionCodec) Unmarshal(data []byte) (Transaction, error) {
	return c.UnmarshalContext(context.Background(), data)
}

// UnmarshalContext passes ctx to the transaction sealer.
func (c TransactionCodec) UnmarshalContext(ctx context.Context, data []byte) (Transaction, error) {
	var w wireTransaction
	if err := strictjson.UnmarshalLimit(data, &w, recordTokens); err != nil {
		return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wireTransaction{}); err != nil {
		return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: %w", err)
	}
	switch {
	case w.Version != TransactionCodecVersion && w.Version != transactionCodecV2 && w.Version != transactionCodecV1:
		return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: version %d, want %d, %d or %d", w.Version, TransactionCodecVersion, transactionCodecV2, transactionCodecV1)
	case w.ID == "":
		return Transaction{}, errors.New("verifier: unmarshal transaction: no id")
	case w.Status < TransactionPending || w.Status > TransactionClosed:
		return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: status %d isn't one a store holds", w.Status)
	case w.Sealed != (c.Sealer != nil):
		return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: the record is sealed: %t, and the codec has a sealer: %t", w.Sealed, c.Sealer != nil)
	case c.Sealer != nil && len(w.Result) != 0:
		// A plaintext result in a sealed record wasn't written with the
		// key: claims anyone who can write to the store could make up.
		return Transaction{}, errors.New("verifier: unmarshal transaction: the record is sealed but its result isn't")
	case c.Sealer == nil && w.SealedResult != nil:
		return Transaction{}, errors.New("verifier: unmarshal transaction: the record isn't sealed but its result is")
	case (w.KeyRef != "" || w.EncryptionKey != nil || w.Secret != nil || w.KeyCallsLeft != 0) && w.Version != TransactionCodecVersion:
		// No release wrote one: the fields are a store writer's, added
		// to a record whose binding doesn't cover them.
		return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: a version %d record has no key held elsewhere", w.Version)
	}
	tx := Transaction{
		ID: w.ID, KeyID: w.KeyID, State: w.State, Nonce: w.Nonce, Query: w.Query, RequestObject: w.RequestObject,
		ResponseKeyRef: w.KeyRef, ResponseKeyCallsLeft: w.KeyCallsLeft,
		Origin: w.Origin, MdocEncryptionInfo: w.MdocEncryptionInfo, MdocAllowWithheld: w.MdocAllowWithheld, Owner: w.Owner, BrowserBindingHash: w.BrowserBindingHash, SameDevice: w.SameDevice,
		ExpiresAt: w.ExpiresAt, RetainUntil: w.RetainUntil, Status: w.Status, ResponseCodeHash: w.ResponseCodeHash, LastError: w.LastError,
	}
	var bound []byte
	if c.Sealer != nil {
		// The query as the record holds it, not as dcql.Query decodes
		// it: one written before dcql.Query.Validate refused them can
		// hold a values integer a float64 doesn't.
		var raw struct {
			Query json.RawMessage `json:"query"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: %w", err)
		}
		var err error
		if bound, err = sealBinding(&w, raw.Query); err != nil {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: %w", err)
		}
	}
	if w.DecryptionKey != nil {
		der, err := c.open(ctx, w.DecryptionKey, "response_decryption_key", bound)
		if err != nil {
			return Transaction{}, err
		}
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: response decryption key: %w", err)
		}
		// PKCS #8 names an EC key's curve, not its use: x509 parses one
		// as an ECDSA key.
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: response decryption key is a %T, want an EC key", key)
		}
		if tx.ResponseDecryptionKey, err = ecKey.ECDH(); err != nil {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: response decryption key: %w", err)
		}
	}
	if w.EncryptionKey != nil {
		var err error
		if tx.ResponseEncryptionKey, err = ecdh.P256().NewPublicKey(w.EncryptionKey); err != nil {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: response encryption key: %w", err)
		}
	}
	if w.Secret != nil {
		var err error
		if tx.Secret, err = c.open(ctx, w.Secret, "secret", bound); err != nil {
			return Transaction{}, err
		}
	}
	result := []byte(w.Result)
	if w.SealedResult != nil {
		opened, err := c.open(ctx, w.SealedResult, "result", bound)
		if err != nil {
			return Transaction{}, err
		}
		result = opened
	}
	if result != nil {
		r, err := unmarshalResult(result, w.Query)
		if err != nil {
			return Transaction{}, fmt.Errorf("verifier: unmarshal transaction: result: %w", err)
		}
		tx.Result = &r
	}
	if c.Sealer != nil && w.Version != TransactionCodecVersion {
		// An older record's Request Object isn't bound: anyone who can
		// write to the store could have put another request's there.
		tx.RequestObject = ""
	}
	return tx, nil
}

// sealBinding is what each of w's sealed fields is bound to besides its
// name: its ID, and the fields set when the request began that say who
// may read it (Owner, BrowserBindingHash, SameDevice, Origin) and what
// it asked for (a hash of query, the record's JSON of it). None of them
// changes after Begin. query is hashed in a canonical form — decoded,
// numbers kept as written, and encoded again with its object members
// sorted — so a store that keeps the record as JSON it reformats still
// reads it.
//
// An org-iso-mdoc request's binding also holds its MdocEncryptionInfo,
// as a seventh element: its Query is what it asked for, and the
// EncryptionInfo the key it's answered under. Every other request's
// binding is the six elements it always was, so the records sealed
// before org-iso-mdoc requests existed open as they did; and an
// org-iso-mdoc record whose MdocEncryptionInfo is removed, to pass it
// off as another kind, no longer opens.
// One whose document may withhold
// elements (MdocAllowWithheld) has one more, so a store can't let a
// request that required every element complete without them.
//
// A version 2 record's binding is an object instead: that array, as
// "v1", beside the record's KeyID, State, Nonce, Status and ExpiresAt
// (in UTC, RFC 3339 with nanoseconds), so a store can't reopen a
// completed request, extend one's expiry, or swap its nonce, state or
// kid. A version 3 record's (TransactionCodecVersion) also holds
// SHA-256 of its RequestObject, so a store can't change the Request
// Object served at its request_uri. A version 1 record's is the array
// alone.
//
// A version 3 record of a request whose response decryption key is held
// elsewhere (Transaction.ResponseKeyRef) binds that key's ID and public
// half too, as two more members, so a store can't have the request
// answered with another key, and how many calls to the key's holder
// its answers have left (Transaction.ResponseKeyCallsLeft), so a store
// can't give it more. Every other record has none of them, and binds as
// it did.
func sealBinding(w *wireTransaction, query []byte) ([]byte, error) {
	queryHash, err := canonicalQueryHash(query)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	bound := []any{w.ID, w.Owner, w.BrowserBindingHash, w.SameDevice, w.Origin, queryHash[:]}
	// The two optional elements below are untagged, so an empty
	// MdocEncryptionInfo with MdocAllowWithheld binds like an
	// MdocEncryptionInfo of "allow_withheld" without it. No record this
	// package writes has either (BeginMdocDCAPI always sets a base64url
	// EncryptionInfo), and a store writer can't seal one, so this alone
	// isn't worth a version whose records earlier releases refuse during
	// a rolling deploy. When TransactionCodecVersion next changes, tag
	// them in the new version's binding (an "ei" member and an
	// "allow_withheld" member, say), keeping this form for the versions
	// before it.
	if w.MdocEncryptionInfo != "" {
		bound = append(bound, w.MdocEncryptionInfo)
	}
	if w.MdocAllowWithheld {
		bound = append(bound, "allow_withheld")
	}
	if w.Version == transactionCodecV1 {
		return json.Marshal(bound)
	}
	var requestObjectHash []byte
	if w.Version != transactionCodecV2 {
		sum := sha256.Sum256([]byte(w.RequestObject))
		requestObjectHash = sum[:]
	}
	return json.Marshal(struct {
		V1            []any             `json:"v1"`
		KeyID         string            `json:"kid"`
		State         string            `json:"state"`
		Nonce         string            `json:"nonce"`
		Status        TransactionStatus `json:"status"`
		ExpiresAt     string            `json:"expires_at"`
		RequestObject []byte            `json:"request_object,omitempty"`
		KeyRef        string            `json:"response_key_ref,omitempty"`
		EncryptionKey []byte            `json:"response_encryption_key,omitempty"`
		KeyCallsLeft  int               `json:"response_key_calls_left,omitempty"`
	}{bound, w.KeyID, w.State, w.Nonce, w.Status, w.ExpiresAt.UTC().Format(time.RFC3339Nano), requestObjectHash, w.KeyRef, w.EncryptionKey, w.KeyCallsLeft})
}

// canonicalQueryHash is SHA-256 of query, a DCQL query's JSON, in a
// canonical form: decoded, numbers kept as written, and encoded again
// with its object members sorted, so JSON a store reformats hashes
// alike.
func canonicalQueryHash(query []byte) ([32]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(query))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return [32]byte{}, err
	}
	canonical, err := json.Marshal(v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// sealAD binds a sealed field to its name and to bound (sealBinding).
// Version 1 bound it to the transaction's ID alone, so a record sealed
// under it no longer opens.
func sealAD(field string, bound []byte) []byte {
	return append([]byte("oid4vcgo verifier transaction v2\x00"+field+"\x00"), bound...)
}

func (c TransactionCodec) seal(ctx context.Context, plaintext []byte, field string, bound []byte) ([]byte, error) {
	if c.Sealer == nil {
		return plaintext, nil
	}
	sealed, err := sealing.SealContext(ctx, c.Sealer, plaintext, sealAD(field, bound))
	if err != nil {
		return nil, fmt.Errorf("verifier: marshal transaction: seal %s: %w", field, err)
	}
	return sealed, nil
}

func (c TransactionCodec) open(ctx context.Context, sealed []byte, field string, bound []byte) ([]byte, error) {
	if c.Sealer == nil {
		return sealed, nil
	}
	plaintext, err := sealing.OpenContext(ctx, c.Sealer, sealed, sealAD(field, bound))
	if err != nil {
		return nil, fmt.Errorf("verifier: unmarshal transaction: open %s: %w", field, err)
	}
	return plaintext, nil
}

// formats maps each of query's credential query IDs to its format,
// which says how a verified credential's claims are encoded.
func formats(query dcql.Query) map[string]string {
	out := make(map[string]string, len(query.Credentials))
	for _, cq := range query.Credentials {
		out[cq.ID] = cq.Format
	}
	return out
}

func marshalResult(r VerifyResponseResult, query dcql.Query) ([]byte, error) {
	byID := formats(query)
	w := wireResult{Credentials: make([]wireCredential, 0, len(r.Credentials)), Discarded: r.Discarded}
	for _, vc := range r.Credentials {
		wc := wireCredential{CredentialQueryID: vc.CredentialQueryID, IssuerChain: vc.IssuerChain, IssuerAnchor: vc.IssuerAnchor, Withheld: vc.Withheld, AgeAnswers: vc.AgeAnswers, ValidFrom: vc.ValidFrom, ValidUntil: vc.ValidUntil}
		var err error
		switch byID[vc.CredentialQueryID] {
		case mdoc.CredentialFormat:
			if wc.MdocClaims, err = claimsEncMode.Marshal(vc.Claims); err == nil && vc.MdocStatus != nil {
				wc.MdocStatus, err = claimsEncMode.Marshal(vc.MdocStatus)
			}
		case "":
			err = fmt.Errorf("credential query %q isn't in the transaction's query", vc.CredentialQueryID)
		default:
			wc.Claims, err = json.Marshal(vc.Claims)
		}
		if err != nil {
			return nil, err
		}
		w.Credentials = append(w.Credentials, wc)
	}
	return json.Marshal(w)
}

func unmarshalResult(data []byte, query dcql.Query) (VerifyResponseResult, error) {
	var w wireResult
	if err := strictjson.UnmarshalLimit(data, &w, recordTokens); err != nil {
		return VerifyResponseResult{}, err
	}
	byID := formats(query)
	r := VerifyResponseResult{Credentials: make([]VerifiedCredential, 0, len(w.Credentials)), Discarded: w.Discarded}
	for _, wc := range w.Credentials {
		vc := VerifiedCredential{CredentialQueryID: wc.CredentialQueryID, Format: byID[wc.CredentialQueryID], IssuerChain: wc.IssuerChain, IssuerAnchor: wc.IssuerAnchor, Withheld: wc.Withheld, AgeAnswers: wc.AgeAnswers, ValidFrom: wc.ValidFrom, ValidUntil: wc.ValidUntil}
		var err error
		switch byID[wc.CredentialQueryID] {
		case mdoc.CredentialFormat:
			vc.Claims, vc.MdocStatus, err = unmarshalMdocClaims(wc.MdocClaims, wc.MdocStatus)
		case "":
			err = fmt.Errorf("credential query %q isn't in the transaction's query", wc.CredentialQueryID)
		default:
			// As sdjwtvc.Verify decodes them: numbers as float64.
			err = strictjson.UnmarshalLimit(wc.Claims, &vc.Claims, recordTokens)
		}
		if err != nil {
			return VerifyResponseResult{}, err
		}
		r.Credentials = append(r.Credentials, vc)
	}
	return r, nil
}

func unmarshalMdocClaims(claimsCBOR, statusCBOR []byte) (map[string]any, *mdoc.Status, error) {
	var nameSpaces map[string]map[string]any
	if err := claimsDecMode.Unmarshal(claimsCBOR, &nameSpaces); err != nil {
		return nil, nil, err
	}
	claims := make(map[string]any, len(nameSpaces))
	for ns, elements := range nameSpaces {
		claims[ns] = elements
	}
	if statusCBOR == nil {
		return claims, nil, nil
	}
	status := new(mdoc.Status)
	if err := claimsDecMode.Unmarshal(statusCBOR, status); err != nil {
		return nil, nil, err
	}
	return claims, status, nil
}

// claimsEncMode and claimsDecMode carry an mdoc's claims as its own
// decoding gave them: a tdate as a time.Time under tag 0, any other tag
// (a full-date's 1004) as the cbor.Tag it decoded to.
var (
	claimsEncMode = func() cbor.EncMode {
		mode, err := cbor.EncOptions{Time: cbor.TimeRFC3339Nano, TimeTag: cbor.EncTagRequired}.EncMode()
		if err != nil {
			panic(fmt.Sprintf("verifier: build CBOR encoder: %v", err))
		}
		return mode
	}()
	claimsDecMode = func() strictcbor.DecMode {
		mode, err := cbor.DecOptions{
			TimeTag: cbor.DecTagRequired, DupMapKey: cbor.DupMapKeyEnforcedAPF, FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
			MaxNestedLevels: mdoc.MaxCBORNestedLevels + 2, MaxArrayElements: mdoc.MaxCBORContainerItems, MaxMapPairs: mdoc.MaxCBORContainerItems,
		}.DecMode()
		if err != nil {
			panic(fmt.Sprintf("verifier: build CBOR decoder: %v", err))
		}
		return strictcbor.Wrap(mode)
	}()
)
