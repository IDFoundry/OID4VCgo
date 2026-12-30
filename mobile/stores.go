package mobile

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// CredentialStore holds the wallet's credentials for it — under the
// platform's data protection — as opaque JSON records the app keeps by
// ID.
type CredentialStore interface {
	// Put stores record under id, replacing any record with that ID.
	Put(id string, record []byte) error
	// Get returns id's record — empty, with no error, when there's none.
	Get(id string) ([]byte, error)
	// List returns every record, as a JSON array of them.
	List() ([]byte, error)
	// ListPrefixed returns, as List does, the records whose IDs begin
	// with one of prefixes, a comma-separated list — or, when
	// excluding, those whose IDs begin with none of them — so that a
	// store that decrypts each record reads only those the wallet asks
	// for. It may return others too: the wallet tells records apart, so
	// a store that can't select by ID may return List's (added within
	// ABI 15).
	ListPrefixed(prefixes string, excluding bool) ([]byte, error)
	// Delete deletes id's record. Deleting one that doesn't exist isn't
	// an error.
	Delete(id string) error
	// CompareAndSwap replaces id's record with record — deletes it, when
	// record is empty — only if what's stored under id is, byte for
	// byte, expected (empty: no record), and returns what was stored
	// before, whether or not it replaced it. It's atomic across every
	// process sharing the store (an app and its extension): nothing else
	// writes id's record — no Put, Delete or other CompareAndSwap —
	// between its read and its write. The wallet changes a record only
	// this way, so two processes never both use one credential copy,
	// complete one authorization, or redeem one refresh token.
	CompareAndSwap(id string, expected, record []byte) ([]byte, error)
	// Durable reports whether records survive the app quitting.
	// Receiving credentials needs a durable CredentialStore unless the
	// wallet is configured for development. The store holds issued
	// credentials, pending deferred credentials, authorizations in
	// progress and refresh grants.
	Durable() bool
}

// WalletProvider asks the Wallet Provider's backend for attestations
// (HAIP 1.0 §4.4.1, §4.5.1). Keys are public JWKs; attestations are
// compact JWTs. An error whose message starts with "[network]" is
// reported as CodeNetwork (retryable), one starting with
// "[refused:code]" — the provider refused with its protocol's error code
// — as CodePlatform with code as the detail, and any other as
// CodePlatform.
type WalletProvider interface {
	// WalletAttestation returns a Wallet Attestation binding the
	// instance key instanceKeyJWK to clientID.
	WalletAttestation(clientID string, instanceKeyJWK []byte) ([]byte, error)
	// KeyAttestation returns a Key Attestation over keysJWK, a JSON
	// array of JWKs, carrying the issuer's nonce, for the issuance whose
	// instance key is instanceKeyJWK: one WalletAttestation was asked to
	// attest first, whose status the Key Attestation carries. The array
	// holds one JWK, and the issuance requests one copy: a Wallet
	// Provider attests several keys together only when platform evidence
	// shows they share one storage component, which Android Key
	// Attestation and App Attest don't show. A Go implementation whose
	// provider's does may implement walletflow.BatchKeyAttester and
	// report true, to be asked for all of an issuance's holder keys at
	// once; while a TestEnv runs (the mobiletest build), every provider
	// is taken to, as the TestEnv's does.
	KeyAttestation(instanceKeyJWK, keysJWK []byte, nonce string) ([]byte, error)
}

// credentialRecord is a stored credential, as the CredentialStore keeps
// it: this package's format, versioned with ABIVersion.
type credentialRecord struct {
	ID               string    `json:"id"`
	CredentialIssuer string    `json:"credential_issuer"`
	ConfigurationID  string    `json:"configuration_id"`
	Format           string    `json:"format"`
	VCT              string    `json:"vct,omitempty"`
	DocType          string    `json:"doctype,omitempty"`
	Credential       string    `json:"credential"`
	HolderKeyID      string    `json:"holder_key_id"`
	ReceivedAt       time.Time `json:"received_at"`
	// Claims are the credential's claims for display, as JSON (see
	// jsonClaims); absent from a record written before they were kept.
	Claims json.RawMessage `json:"claims,omitempty"`
	// Display, ValidUntil, StatusList and Status: absent from a record
	// written before they were kept.
	Display       *displayJSON    `json:"display,omitempty"`
	Copies        []copyJSON      `json:"copies,omitempty"`
	ValidUntil    *time.Time      `json:"valid_until,omitempty"`
	StatusList    *statusListJSON `json:"status_list,omitempty"`
	StatusListCWT bool            `json:"status_list_cwt,omitempty"`
	Status        *statusJSON     `json:"status,omitempty"`
	GrantID       string          `json:"grant_id,omitempty"`
	// CredentialIdentifier: absent from a record written before it was
	// kept, or for a credential requested by its configuration.
	CredentialIdentifier string `json:"credential_identifier,omitempty"`
	// CopiesCorrelated: absent when false, and from a record written
	// before it was kept.
	CopiesCorrelated bool `json:"copies_correlated,omitempty"`
}

// copyJSON is a walletflow.CredentialCopy.
type copyJSON struct {
	Credential  string   `json:"credential"`
	HolderKeyID string   `json:"holder_key_id"`
	Presented   bool     `json:"presented,omitempty"`
	ShownTo     []string `json:"shown_to,omitempty"`
	// StatusList and ValidUntil: the copy's own, absent from a record
	// written before they were kept.
	StatusList *statusListJSON `json:"status_list,omitempty"`
	ValidUntil *time.Time      `json:"valid_until,omitempty"`
	// Revoked: absent when the copy hasn't been found revoked, and from a
	// record written before it was kept.
	Revoked bool `json:"revoked,omitempty"`
	// IssuerUntrusted: absent when the latest check found the copy's
	// issuer certificate chain trusted, and from a record written before
	// it was kept (walletflow.CredentialCopy.IssuerUntrusted).
	IssuerUntrusted bool `json:"issuer_untrusted,omitempty"`
	// Reservation: the latest presentation reserving the copy, absent
	// when none may still undo it.
	Reservation string `json:"reservation,omitempty"`
}

func copyOf(cp walletflow.CredentialCopy) copyJSON {
	r := copyJSON{Credential: cp.Credential, HolderKeyID: cp.HolderKeyID, Presented: cp.Presented, ShownTo: cp.ShownTo, Revoked: cp.Revoked, IssuerUntrusted: cp.IssuerUntrusted, Reservation: cp.Reservation}
	if cp.StatusList != nil {
		r.StatusList = &statusListJSON{Idx: cp.StatusList.Idx, URI: cp.StatusList.URI}
	}
	if !cp.ValidUntil.IsZero() {
		r.ValidUntil = &cp.ValidUntil
	}
	return r
}

func (r copyJSON) copy() walletflow.CredentialCopy {
	cp := walletflow.CredentialCopy{Credential: r.Credential, HolderKeyID: r.HolderKeyID, Presented: r.Presented, ShownTo: r.ShownTo, Revoked: r.Revoked, IssuerUntrusted: r.IssuerUntrusted, Reservation: r.Reservation}
	if r.StatusList != nil {
		cp.StatusList = &statuslist.StatusListRef{Idx: r.StatusList.Idx, URI: r.StatusList.URI}
	}
	if r.ValidUntil != nil {
		cp.ValidUntil = *r.ValidUntil
	}
	return cp
}

// logoJSON is a walletflow.Logo.
type logoJSON struct {
	URI     string `json:"uri"`
	AltText string `json:"alt_text,omitempty"`
}

func logoOf(l *walletflow.Logo) *logoJSON {
	if l == nil {
		return nil
	}
	return &logoJSON{URI: l.URI, AltText: l.AltText}
}

func (l *logoJSON) logo() *walletflow.Logo {
	if l == nil {
		return nil
	}
	return &walletflow.Logo{URI: l.URI, AltText: l.AltText}
}

// displayJSON is a walletflow.Display.
type displayJSON struct {
	IssuerName      string    `json:"issuer_name,omitempty"`
	IssuerLogo      *logoJSON `json:"issuer_logo,omitempty"`
	Name            string    `json:"name,omitempty"`
	Description     string    `json:"description,omitempty"`
	Logo            *logoJSON `json:"logo,omitempty"`
	BackgroundColor string    `json:"background_color,omitempty"`
	TextColor       string    `json:"text_color,omitempty"`
}

func displayOf(d walletflow.Display) *displayJSON {
	if d == (walletflow.Display{}) {
		return nil
	}
	return &displayJSON{
		IssuerName: d.IssuerName, IssuerLogo: logoOf(d.IssuerLogo), Name: d.Name, Description: d.Description,
		Logo: logoOf(d.Logo), BackgroundColor: d.BackgroundColor, TextColor: d.TextColor,
	}
}

func (d *displayJSON) display() walletflow.Display {
	if d == nil {
		return walletflow.Display{}
	}
	return walletflow.Display{
		IssuerName: d.IssuerName, IssuerLogo: d.IssuerLogo.logo(), Name: d.Name, Description: d.Description,
		Logo: d.Logo.logo(), BackgroundColor: d.BackgroundColor, TextColor: d.TextColor,
	}
}

// statusListJSON is a credential's status list reference.
type statusListJSON struct {
	Idx uint64 `json:"idx"`
	URI string `json:"uri"`
}

// statusJSON is a walletflow.CredentialStatus. Reason is why it's
// what it is (walletflow's Reason constants), absent for "valid" and
// for a status recorded before reasons were kept.
type statusJSON struct {
	Value     string    `json:"value"`
	Reason    string    `json:"reason,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// statusOf is status as JSON, nil when it's never been checked.
func statusOf(status walletflow.CredentialStatus) *statusJSON {
	if status.Value == "" {
		return nil
	}
	return &statusJSON{Value: status.Value, Reason: status.Reason, CheckedAt: status.CheckedAt}
}

func recordOf(c walletflow.StoredCredential) (credentialRecord, error) {
	r := credentialRecord{
		ID: c.ID, CredentialIssuer: c.CredentialIssuer, ConfigurationID: c.ConfigurationID, Format: c.Format,
		VCT: c.VCT, DocType: c.DocType, Credential: c.Credential, HolderKeyID: c.HolderKeyID, ReceivedAt: c.ReceivedAt,
		Display: displayOf(c.Display), StatusListCWT: c.StatusListCWT, GrantID: c.GrantID,
		CredentialIdentifier: c.CredentialIdentifier, CopiesCorrelated: c.CopiesCorrelated,
	}
	for _, cp := range c.Copies {
		r.Copies = append(r.Copies, copyOf(cp))
	}
	if !c.ValidUntil.IsZero() {
		r.ValidUntil = &c.ValidUntil
	}
	if c.StatusList != nil {
		r.StatusList = &statusListJSON{Idx: c.StatusList.Idx, URI: c.StatusList.URI}
	}
	r.Status = statusOf(c.Status)
	if c.Claims != nil {
		raw, err := json.Marshal(jsonClaims(c.Claims))
		if err != nil {
			return credentialRecord{}, err
		}
		r.Claims = raw
	}
	return r, nil
}

func (r credentialRecord) stored() (walletflow.StoredCredential, error) {
	c := walletflow.StoredCredential{
		ID: r.ID, CredentialIssuer: r.CredentialIssuer, ConfigurationID: r.ConfigurationID, Format: r.Format,
		VCT: r.VCT, DocType: r.DocType, Credential: r.Credential, HolderKeyID: r.HolderKeyID, ReceivedAt: r.ReceivedAt,
		Display: r.Display.display(), StatusListCWT: r.StatusListCWT, GrantID: r.GrantID,
		CredentialIdentifier: r.CredentialIdentifier, CopiesCorrelated: r.CopiesCorrelated,
	}
	for _, cp := range r.Copies {
		c.Copies = append(c.Copies, cp.copy())
	}
	if r.ValidUntil != nil {
		c.ValidUntil = *r.ValidUntil
	}
	if r.StatusList != nil {
		c.StatusList = &statuslist.StatusListRef{Idx: r.StatusList.Idx, URI: r.StatusList.URI}
	}
	if r.Status != nil {
		c.Status = walletflow.CredentialStatus{Value: r.Status.Value, Reason: r.Status.Reason, CheckedAt: r.Status.CheckedAt}
	}
	if len(r.Claims) > 0 {
		if err := json.Unmarshal(r.Claims, &c.Claims); err != nil {
			return walletflow.StoredCredential{}, err
		}
	}
	return c, nil
}

// credentialSummary is a credential as the app lists it: everything but
// the credential itself, its key and its claims.
type credentialSummary struct {
	ID               string    `json:"id"`
	CredentialIssuer string    `json:"credential_issuer"`
	ConfigurationID  string    `json:"configuration_id"`
	Format           string    `json:"format"`
	VCT              string    `json:"vct,omitempty"`
	DocType          string    `json:"doctype,omitempty"`
	ReceivedAt       time.Time `json:"received_at"`
	// CredentialIdentifier is the credential_identifier it was issued
	// for (OpenID4VCI 1.0 §6.2), absent when it was requested by
	// configuration alone.
	CredentialIdentifier string `json:"credential_identifier,omitempty"`
	// Display is how to show it, from the issuer's metadata; ValidUntil
	// when it expires; Status its revocation status as last checked
	// (Wallet.CheckStatus). Each is absent when unknown.
	Display    *displayJSON `json:"display,omitempty"`
	ValidUntil *time.Time   `json:"valid_until,omitempty"`
	Status     *statusJSON  `json:"status,omitempty"`
	// Copies is how many copies the wallet holds, each bound to its own
	// key; CopiesLeft how many no Verifier has seen. A presentation uses
	// one of those, so presentations can't be linked by the credential,
	// until none is left.
	Copies     int `json:"copies"`
	CopiesLeft int `json:"copies_left"`
	// Refreshable is whether its issuance kept a refresh token
	// ("request_refresh"), so Wallet.RefreshCredential can replace its
	// copies without the holder signing in. The Authorization Server may
	// still refuse it (reissue_required).
	Refreshable bool `json:"refreshable"`
	// Linkable is whether a copy has been presented to more than one
	// Verifier, or copies the issuer correlated to more than one between
	// them, so those Verifiers could link the holder's presentations
	// (walletflow.StoredCredential.Linkable). Refreshing gives it copies
	// no Verifier has seen.
	Linkable bool `json:"linkable"`
	// Presentable is whether a Verifier could accept it now, as far as
	// the wallet knows: a copy is neither expired nor found revoked, nor
	// signed under an issuer certificate the latest check refused, and
	// its status as last checked isn't revoked or suspended
	// (walletflow.StoredCredential.Presentable).
	Presentable bool `json:"presentable"`
	// ShownToVerifier and LinkableHere, set only for a presentation's
	// candidates (Presentation.Queries): whether the Verifier asking has
	// been shown this credential before, and whether presenting it now
	// would hand it a copy another Verifier has seen.
	ShownToVerifier *bool `json:"shown_to_verifier,omitempty"`
	LinkableHere    *bool `json:"linkable_here,omitempty"`
	// HolderKeyPresent is whether the key store still holds the
	// credential's key; without it the credential can't be presented
	// (restored from a backup to another device, say). Set only by
	// Wallet.Credentials and Wallet.Credential.
	HolderKeyPresent *bool `json:"holder_key_present,omitempty"`
}

func summaryOf(c walletflow.StoredCredential) credentialSummary {
	s := credentialSummary{
		ID: c.ID, CredentialIssuer: c.CredentialIssuer, ConfigurationID: c.ConfigurationID, Format: c.Format,
		VCT: c.VCT, DocType: c.DocType, ReceivedAt: c.ReceivedAt, CredentialIdentifier: c.CredentialIdentifier,
		Display: displayOf(c.Display), Copies: len(c.AllCopies()), CopiesLeft: c.CopiesLeft(), Refreshable: c.GrantID != "", Linkable: c.Linkable(),
		Presentable: c.Presentable(time.Now()),
	}
	if !c.ValidUntil.IsZero() {
		s.ValidUntil = &c.ValidUntil
	}
	s.Status = statusOf(c.Status)
	return s
}

func summariesOf(cs []walletflow.StoredCredential) []credentialSummary {
	out := make([]credentialSummary, 0, len(cs))
	for _, c := range cs {
		out = append(out, summaryOf(c))
	}
	return out
}

// credentialStore is a CredentialStore as a walletflow.CredentialStore.
type credentialStore struct{ cs CredentialStore }

var _ walletflow.CredentialStore = credentialStore{}

func (s credentialStore) Durable() bool { return s.cs.Durable() }

func (s credentialStore) Put(_ context.Context, c walletflow.StoredCredential) error {
	raw, err := encodeCredential(c)
	if err != nil {
		return err
	}
	if err := s.cs.Put(c.ID, raw); err != nil {
		return newError(CodePlatform, fmt.Errorf("store credential: %w", err))
	}
	return nil
}

func (s credentialStore) Get(_ context.Context, id string) (walletflow.StoredCredential, error) {
	raw, err := s.cs.Get(id)
	if err != nil {
		return walletflow.StoredCredential{}, newError(CodePlatform, fmt.Errorf("credential %q: %w", id, err))
	}
	return decodeCredential(id, raw)
}

// Update implements walletflow.CredentialStore with the app's
// CompareAndSwap (swapRecord): fn may be called again when another
// process changed the credential first.
func (s credentialStore) Update(_ context.Context, id string, fn func(*walletflow.StoredCredential) error) error {
	return updateRecord(s.cs, id, id, recordCodec[walletflow.StoredCredential]{
		decode: decodeCredential, encode: encodeCredential, id: func(c walletflow.StoredCredential) string { return c.ID },
	}, fn)
}

// recordCodec is how one kind of record is kept in the CredentialStore.
type recordCodec[T any] struct {
	// decode is the record id names from raw: walletflow.ErrNotFound
	// when raw is empty.
	decode func(id string, raw []byte) (T, error)
	encode func(T) ([]byte, error)
	id     func(T) string
}

// updateRecord is an Update of the record id names, kept under storeID
// in cs, by swapRecord.
func updateRecord[T any](cs CredentialStore, storeID, id string, codec recordCodec[T], fn func(*T) error) error {
	return swapRecord(cs, storeID, func(raw []byte) ([]byte, error) {
		r, err := codec.decode(id, raw)
		if err != nil {
			return nil, err
		}
		if err := fn(&r); err != nil {
			return nil, err
		}
		if codec.id(r) != id {
			return nil, newError(CodeInternal, fmt.Errorf("an update changed record %q's ID", id))
		}
		return codec.encode(r)
	})
}

// encodeCredential is c as the CredentialStore keeps it.
func encodeCredential(c walletflow.StoredCredential) ([]byte, error) {
	r, err := recordOf(c)
	if err != nil {
		return nil, newError(CodeInternal, err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, newError(CodeInternal, err)
	}
	return raw, nil
}

// decodeCredential is credential id from raw, its record in the
// CredentialStore: walletflow.ErrNotFound when there's none.
func decodeCredential(id string, raw []byte) (walletflow.StoredCredential, error) {
	if len(raw) == 0 {
		return walletflow.StoredCredential{}, fmt.Errorf("mobile: credential %q: %w", id, walletflow.ErrNotFound)
	}
	if kindOf(raw) != "" {
		return walletflow.StoredCredential{}, fmt.Errorf("mobile: credential %q: %w", id, walletflow.ErrNotFound)
	}
	var r credentialRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return walletflow.StoredCredential{}, newError(CodePlatform, fmt.Errorf("credential %q's record: %w", id, err))
	}
	if r.ID != id {
		// A record for another credential: its holder key isn't this one's.
		return walletflow.StoredCredential{}, newError(CodePlatform, fmt.Errorf("the record stored as %q is for credential %q", id, r.ID))
	}
	c, err := r.stored()
	if err != nil {
		return walletflow.StoredCredential{}, newError(CodePlatform, fmt.Errorf("credential %q's record: %w", id, err))
	}
	return c, nil
}

func (s credentialStore) List(context.Context) ([]walletflow.StoredCredential, error) {
	// A credential's ID has no "-" (walletflow.StoredCredential.ID), so
	// none begins with these prefixes. One made before walletflow said
	// so is 22 random base64url characters: one beginning "grant-" (about
	// 1 in 7e10) would be left out, a chance taken for not decrypting
	// every grant.
	all, err := listRecords(s.cs, true, deferredPrefix, authorizationPrefix, grantPrefix)
	if err != nil {
		return nil, err
	}
	var records []credentialRecord
	for _, raw := range all {
		if kindOf(raw) != "" { // a deferred credential or an authorization
			continue
		}
		var r credentialRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, newError(CodePlatform, fmt.Errorf("credential records: %w", err))
		}
		records = append(records, r)
	}
	out := make([]walletflow.StoredCredential, 0, len(records))
	seen := make(map[string]bool, len(records))
	for _, r := range records {
		if r.ID == "" || seen[r.ID] {
			return nil, newError(CodePlatform, fmt.Errorf("the credential store lists credential %q twice, or one without an ID", r.ID))
		}
		seen[r.ID] = true
		c, err := r.stored()
		if err != nil {
			return nil, newError(CodePlatform, fmt.Errorf("credential %q's record: %w", r.ID, err))
		}
		out = append(out, c)
	}
	return out, nil
}

func (s credentialStore) Delete(_ context.Context, id string) error {
	if err := s.cs.Delete(id); err != nil {
		return newError(CodePlatform, fmt.Errorf("delete credential %q: %w", id, err))
	}
	return nil
}

// maxSwapAttempts bounds swapRecord's attempts while other writers keep
// changing the record first.
const maxSwapAttempts = 32

// swapRecord changes the record storeID in cs atomically, across every
// process sharing the store: it reads it — empty when there's none —
// has change make the record to store in its place, empty to delete it,
// and swaps that in with cs.CompareAndSwap only if the record is still
// what it read, reading again when another write got in first. change's
// error aborts it, changing nothing.
func swapRecord(cs CredentialStore, storeID string, change func(raw []byte) ([]byte, error)) error {
	for range maxSwapAttempts {
		raw, err := cs.Get(storeID)
		if err != nil {
			return newError(CodePlatform, fmt.Errorf("read a record: %w", err))
		}
		next, err := change(raw)
		if err != nil {
			return err
		}
		prev, err := cs.CompareAndSwap(storeID, raw, next)
		if err != nil {
			return newError(CodePlatform, fmt.Errorf("update a record: %w", err))
		}
		if bytes.Equal(prev, raw) {
			return nil
		}
	}
	return newError(CodePlatform, errors.New("a record kept changing while it was updated"))
}

// listRecords returns the records in cs whose IDs begin with one of
// prefixes — or, when excluding, with none of them — and perhaps others
// (CredentialStore.ListPrefixed), which the caller tells apart by kind.
func listRecords(cs CredentialStore, excluding bool, prefixes ...string) ([]json.RawMessage, error) {
	raw, err := cs.ListPrefixed(strings.Join(prefixes, ","), excluding)
	if err != nil {
		return nil, newError(CodePlatform, fmt.Errorf("list credentials: %w", err))
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var all []json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, newError(CodePlatform, fmt.Errorf("credential records: %w", err))
	}
	return all, nil
}

// deferredKind marks a record that's a pending deferred credential, not
// a credential: both are kept in the app's CredentialStore, under its
// data protection.
const deferredKind = "deferred"

// kindOf is a record's "kind": "" for a credential.
func kindOf(raw json.RawMessage) string {
	var k struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(raw, &k)
	return k.Kind
}

// deferredRecord is a pending deferred credential as the CredentialStore
// keeps it, under the ID deferredStoreID gives it.
type deferredRecord struct {
	Kind                 string     `json:"kind"`
	ID                   string     `json:"id"`
	CredentialIssuer     string     `json:"credential_issuer"`
	ConfigurationID      string     `json:"configuration_id"`
	TransactionID        string     `json:"transaction_id"`
	AccessToken          string     `json:"access_token"`
	AccessTokenExpiresAt *time.Time `json:"access_token_expires_at,omitempty"`
	DPoPKeyID            string     `json:"dpop_key_id"`
	HolderKeyIDs         []string   `json:"holder_key_ids"`
	// HolderKeyID is a record's one holder key from before batches.
	HolderKeyID     string    `json:"holder_key_id,omitempty"`
	IntervalSeconds float64   `json:"interval_seconds"`
	DeferredAt      time.Time `json:"deferred_at"`
	GrantID         string    `json:"grant_id,omitempty"`
	Replaces        string    `json:"replaces,omitempty"`
	// TokenType is "Bearer" for a Bearer access token, with no
	// dpop_key_id (OID4VCWallet 0.55.0 wrote one, which polling doesn't
	// use); absent for a DPoP-bound one.
	TokenType string `json:"token_type,omitempty"`
	// CredentialIdentifier: absent from a record written before it was
	// kept, or for a credential requested by its configuration.
	CredentialIdentifier string `json:"credential_identifier,omitempty"`
	// Format, VCT and DocType: the kind of credential requested; absent
	// from a record written before they were kept.
	Format  string `json:"format,omitempty"`
	VCT     string `json:"vct,omitempty"`
	DocType string `json:"doctype,omitempty"`
}

// interval restores whole seconds exactly and accepts fractional values from
// older stores. A negative result keeps an unusable record available to abandon.
func (r deferredRecord) interval() time.Duration {
	const longest = time.Duration(math.MaxInt64)
	if r.IntervalSeconds < 0 || r.IntervalSeconds > longest.Seconds() {
		return -time.Second
	}
	whole, fraction := math.Modf(r.IntervalSeconds)
	base := time.Duration(whole) * time.Second
	// The float64 value of longest.Seconds() rounds slightly above longest.
	return base + min(time.Duration(fraction*float64(time.Second)), longest-base)
}

// deferredStoreID is the CredentialStore ID a pending deferred
// credential is kept under.
func deferredStoreID(id string) string { return deferredPrefix + id }

// deferredPrefix begins every pending deferred credential's ID in the
// CredentialStore.
const deferredPrefix = "deferred-"

// deferredStore is a CredentialStore as a walletflow.DeferredStore.
type deferredStore struct{ cs CredentialStore }

var _ walletflow.DeferredStore = deferredStore{}

func (s deferredStore) Durable() bool { return s.cs.Durable() }

func (s deferredStore) PutDeferred(_ context.Context, p walletflow.PendingDeferred) error {
	r := deferredRecord{
		Kind: deferredKind, ID: p.ID, CredentialIssuer: p.CredentialIssuer, ConfigurationID: p.ConfigurationID,
		TransactionID: p.TransactionID, AccessToken: p.AccessToken.Reveal(),
		DPoPKeyID: p.DPoPKeyID, HolderKeyIDs: p.HolderKeyIDs, IntervalSeconds: p.Interval.Seconds(), DeferredAt: p.DeferredAt,
		GrantID: p.GrantID, Replaces: p.Replaces, TokenType: p.TokenType, CredentialIdentifier: p.CredentialIdentifier,
		Format: p.Format, VCT: p.VCT, DocType: p.DocType,
	}
	if !p.AccessTokenExpiresAt.IsZero() {
		r.AccessTokenExpiresAt = &p.AccessTokenExpiresAt
	}
	// The access token is kept deliberately, to poll after a relaunch:
	// it's bound to a DPoP key that never leaves the KeyStore — or, a
	// Bearer one, isn't, which is why the record is under the platform's
	// data protection (OpenID4VCI 1.0 §13.10: "stored in a secure
	// manner").
	raw, err := json.Marshal(r) //nolint:gosec // G117: see above
	if err != nil {
		return newError(CodeInternal, err)
	}
	if err := s.cs.Put(deferredStoreID(p.ID), raw); err != nil {
		return newError(CodePlatform, fmt.Errorf("store deferred credential: %w", err))
	}
	return nil
}

func (s deferredStore) ListDeferred(context.Context) ([]walletflow.PendingDeferred, error) {
	all, err := listRecords(s.cs, false, deferredPrefix)
	if err != nil {
		return nil, err
	}
	var out []walletflow.PendingDeferred
	for _, raw := range all {
		if kindOf(raw) != deferredKind {
			continue
		}
		var r deferredRecord
		if err := json.Unmarshal(raw, &r); err != nil || r.ID == "" {
			return nil, newError(CodePlatform, errors.New("a deferred credential's record is malformed"))
		}
		p := walletflow.PendingDeferred{
			ID: r.ID, CredentialIssuer: r.CredentialIssuer, ConfigurationID: r.ConfigurationID, TransactionID: r.TransactionID,
			AccessToken: fapi.NewSecret(r.AccessToken), DPoPKeyID: r.DPoPKeyID, HolderKeyIDs: r.HolderKeyIDs,
			Interval: r.interval(), DeferredAt: r.DeferredAt,
			GrantID: r.GrantID, Replaces: r.Replaces, TokenType: r.TokenType, CredentialIdentifier: r.CredentialIdentifier,
			Format: r.Format, VCT: r.VCT, DocType: r.DocType,
		}
		if r.AccessTokenExpiresAt != nil {
			p.AccessTokenExpiresAt = *r.AccessTokenExpiresAt
		}
		if len(p.HolderKeyIDs) == 0 && r.HolderKeyID != "" {
			p.HolderKeyIDs = []string{r.HolderKeyID}
		}
		out = append(out, p)
	}
	return out, nil
}

func (s deferredStore) DeleteDeferred(_ context.Context, id string) error {
	if err := s.cs.Delete(deferredStoreID(id)); err != nil {
		return newError(CodePlatform, fmt.Errorf("delete deferred credential: %w", err))
	}
	return nil
}

// authorizationKind marks a record that's an authorization in progress.
const authorizationKind = "authorization"

// authorizationRecord is an authorization in progress as the
// CredentialStore keeps it, under the ID authorizationStoreID gives it.
type authorizationRecord struct {
	Kind                string                  `json:"kind"`
	State               string                  `json:"state"`
	Session             json.RawMessage         `json:"session"`
	ExpiresAt           time.Time               `json:"expires_at"`
	Offer               oid4vci.CredentialOffer `json:"offer"`
	AuthorizationServer string                  `json:"authorization_server"`
	InstanceKeyID       string                  `json:"instance_key_id"`
	DPoPKeyID           string                  `json:"dpop_key_id"`
	CreatedAt           time.Time               `json:"created_at"`
	// OfferedTypes are walletflow.PendingAuthorization's: absent from a
	// record stored before they were kept.
	OfferedTypes []walletflow.OfferedType `json:"offered_types,omitempty"`
}

// authorizationStoreID is the CredentialStore ID an authorization is
// kept under: a hash of its state, which isn't put in an ID.
func authorizationStoreID(state string) string {
	sum := sha256.Sum256([]byte(state))
	return authorizationPrefix + base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorizationPrefix begins every authorization's ID in the
// CredentialStore.
const authorizationPrefix = "authorization-"

// authorizationStore is a CredentialStore as a
// walletflow.AuthorizationStore.
type authorizationStore struct{ cs CredentialStore }

var _ walletflow.AuthorizationStore = authorizationStore{}

func (s authorizationStore) PutAuthorization(_ context.Context, a walletflow.PendingAuthorization) error {
	// The session record holds the PKCE verifier: kept deliberately, to
	// complete the authorization after a relaunch. It's no use without
	// the DPoP and instance keys, which never leave the KeyStore.
	raw, err := json.Marshal(authorizationRecord{ //nolint:gosec // G117: see above
		Kind: authorizationKind, State: a.State, Session: a.Session, ExpiresAt: a.ExpiresAt, Offer: a.Offer,
		AuthorizationServer: a.AuthorizationServer, InstanceKeyID: a.InstanceKeyID, DPoPKeyID: a.DPoPKeyID, CreatedAt: a.CreatedAt,
		OfferedTypes: a.OfferedTypes,
	})
	if err != nil {
		return newError(CodeInternal, err)
	}
	if err := s.cs.Put(authorizationStoreID(a.State), raw); err != nil {
		return newError(CodePlatform, fmt.Errorf("store authorization: %w", err))
	}
	return nil
}

func (s authorizationStore) GetAuthorization(_ context.Context, state string) (walletflow.PendingAuthorization, error) {
	raw, err := s.cs.Get(authorizationStoreID(state))
	if err != nil {
		return walletflow.PendingAuthorization{}, newError(CodePlatform, fmt.Errorf("authorization: %w", err))
	}
	return decodeAuthorization(state, raw)
}

// ConsumeAuthorization implements walletflow.AuthorizationStore,
// deleting the record with the app's CompareAndSwap (swapRecord) only if
// it's still the one read: of two processes consuming it, one gets it.
func (s authorizationStore) ConsumeAuthorization(_ context.Context, state string) (walletflow.PendingAuthorization, error) {
	var a walletflow.PendingAuthorization
	err := swapRecord(s.cs, authorizationStoreID(state), func(raw []byte) ([]byte, error) {
		var err error
		a, err = decodeAuthorization(state, raw)
		return nil, err
	})
	if err != nil {
		return walletflow.PendingAuthorization{}, err
	}
	return a, nil
}

// decodeAuthorization is the authorization state names from raw, its
// record in the CredentialStore: walletflow.ErrNotFound when there's
// none.
func decodeAuthorization(state string, raw []byte) (walletflow.PendingAuthorization, error) {
	if len(raw) == 0 {
		return walletflow.PendingAuthorization{}, fmt.Errorf("mobile: authorization: %w", walletflow.ErrNotFound)
	}
	a, err := pendingAuthorization(raw)
	if err != nil || a.State != state {
		return walletflow.PendingAuthorization{}, newError(CodePlatform, errors.New("an authorization's record is malformed"))
	}
	return a, nil
}

func (s authorizationStore) ListAuthorizations(context.Context) ([]walletflow.PendingAuthorization, error) {
	all, err := listRecords(s.cs, false, authorizationPrefix)
	if err != nil {
		return nil, err
	}
	var out []walletflow.PendingAuthorization
	for _, raw := range all {
		if kindOf(raw) != authorizationKind {
			continue
		}
		a, err := pendingAuthorization(raw)
		if err != nil {
			return nil, newError(CodePlatform, errors.New("an authorization's record is malformed"))
		}
		out = append(out, a)
	}
	return out, nil
}

func (s authorizationStore) DeleteAuthorization(_ context.Context, state string) error {
	if err := s.cs.Delete(authorizationStoreID(state)); err != nil {
		return newError(CodePlatform, fmt.Errorf("delete authorization: %w", err))
	}
	return nil
}

func (s authorizationStore) Durable() bool { return s.cs.Durable() }

func pendingAuthorization(raw []byte) (walletflow.PendingAuthorization, error) {
	var r authorizationRecord
	if err := json.Unmarshal(raw, &r); err != nil || r.State == "" {
		return walletflow.PendingAuthorization{}, errors.New("malformed")
	}
	return walletflow.PendingAuthorization{
		State: r.State, Session: r.Session, ExpiresAt: r.ExpiresAt, Offer: r.Offer, AuthorizationServer: r.AuthorizationServer,
		InstanceKeyID: r.InstanceKeyID, DPoPKeyID: r.DPoPKeyID, CreatedAt: r.CreatedAt,
		OfferedTypes: r.OfferedTypes,
	}, nil
}

// walletProvider is a WalletProvider as a walletflow.WalletProvider. A
// call cancelled while one of p's calls runs tells cc's
// CallbackCanceller.
type walletProvider struct {
	p  WalletProvider
	cc *canceller
}

var (
	_ walletflow.WalletProvider   = walletProvider{}
	_ walletflow.BatchKeyAttester = walletProvider{}
)

// AttestsKeyBatches implements walletflow.BatchKeyAttester: what p says
// if it's one too — a Go implementation can be; the Swift and Kotlin
// providers, Objective-C and Java objects to Go, aren't — else whether a
// TestEnv runs (testKeyBatches), whose provider attests batches; else
// false, and walletflow has one holder key attested and requests one
// copy.
func (w walletProvider) AttestsKeyBatches() bool {
	if b, ok := w.p.(walletflow.BatchKeyAttester); ok {
		return b.AttestsKeyBatches()
	}
	return testKeyBatches.Load() > 0
}

func (w walletProvider) WalletAttestation(ctx context.Context, clientID string, instanceKey crypto.PublicKey) (string, error) {
	jwk, err := attestation.AttestedKey(instanceKey)
	if err != nil {
		return "", newError(CodeInternal, err)
	}
	jwt, err := cancellable(ctx, func() ([]byte, error) { return w.p.WalletAttestation(clientID, jwk) }, w.cancel(jwk))
	if err != nil {
		return "", providerError("wallet attestation", err)
	}
	if len(jwt) == 0 {
		return "", newError(CodePlatform, errors.New("wallet attestation: none returned"))
	}
	return string(jwt), nil
}

func (w walletProvider) KeyAttestation(ctx context.Context, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string) (string, error) {
	instanceJWK, err := attestation.AttestedKey(instanceKey)
	if err != nil {
		return "", newError(CodeInternal, err)
	}
	jwks := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		jwk, err := attestation.AttestedKey(k)
		if err != nil {
			return "", newError(CodeInternal, err)
		}
		jwks = append(jwks, jwk)
	}
	raw, err := json.Marshal(jwks)
	if err != nil {
		return "", newError(CodeInternal, err)
	}
	jwt, err := cancellable(ctx, func() ([]byte, error) { return w.p.KeyAttestation(instanceJWK, raw, nonce) }, w.cancel(instanceJWK))
	if err != nil {
		return "", providerError("key attestation", err)
	}
	if len(jwt) == 0 {
		return "", newError(CodePlatform, errors.New("key attestation: none returned"))
	}
	return string(jwt), nil
}

// cancel tells the CallbackCanceller, if any, that the provider call for
// the issuance whose instance key is instanceJWK has been cancelled; nil
// without one.
func (w walletProvider) cancel(instanceJWK []byte) func() {
	c := w.cc.get()
	if c == nil {
		return nil
	}
	return func() { c.CancelProvider(instanceJWK) }
}

// cancellable runs a Wallet Provider callback, which may wait on the
// network, and returns early when ctx is done, its result dropped:
// cancel, when not nil, then tells the callback to stop.
func cancellable(ctx context.Context, call func() ([]byte, error), cancel func()) ([]byte, error) {
	type answer struct {
		jwt []byte
		err error
	}
	done := make(chan answer, 1)
	finished := make(chan struct{})
	go func() {
		var a answer
		defer func() {
			if recover() != nil {
				a = answer{err: errBoundary}
			}
			close(finished)
			done <- a
		}()
		a.jwt, a.err = call()
	}()
	select {
	case a := <-done:
		return a.jwt, a.err
	case <-ctx.Done():
		if cancel != nil {
			go tellCancelled(ctx, finished, cancel)
		}
		return nil, ctx.Err()
	}
}

// networkPrefix starts the message of a Wallet Provider callback's error
// for a network failure, so it's classified as one: the Swift package's
// adapter marks a URLError so.
const networkPrefix = "[network]"

// refusedPrefix starts the message of a Wallet Provider callback's error
// for the provider refusing with one of its protocol's error codes,
// "[refused:instance_revoked] …": it's reported as platform with that
// code as the detail, so an app can tell the holder why. The Swift
// package's and Kotlin library's adapters mark a
// WalletProviderRefusedError (Exception) so. The mark carries no HTTP
// status, and a code walletprovider.CodeError names may discard a
// refresh grant, so a callback marks those codes only for an answer
// with the status walletprovider.CodeStatus gives them, as the
// libraries' HttpWalletProvider does: an answer with another isn't the
// provider's refusal. The libraries report a 429, rate_limited among
// them, as unavailable, marked as network, not as a refusal. The mark is the whole "[refused:<code>] ", code a plain token
// (errorCode), as the protocol's codes are, or "[refused:<code>]" alone:
// anything else starting with the prefix — a code with a "]" or a space
// in it, which could end the mark early and name another code — is a
// refusal without a code.
const refusedPrefix = "[refused:"

// providerError is a Wallet Provider callback's err doing what: a
// cancellation as is, a network failure the callback marked as network,
// a refusal it marked with the provider's error code as platform with
// that detail (matching the error walletprovider.CodeError names for
// it, if any: providerRefusal), anything else as platform.
func providerError(what string, err error) error {
	msg := err.Error()
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case strings.HasPrefix(msg, networkPrefix):
		return newError(CodeNetwork, fmt.Errorf("%s: %s", what, strings.TrimSpace(strings.TrimPrefix(msg, networkPrefix))))
	case strings.HasPrefix(msg, refusedPrefix):
		if code, rest, ok := refusalMark(msg); ok {
			e := &Error{Code: CodePlatform, Detail: code, Message: cleanText(what + ": " + strings.TrimSpace(rest))}
			if sentinel := walletprovider.CodeError(e.Detail); sentinel != nil {
				return &providerRefusal{err: e, sentinel: sentinel}
			}
			return e
		}
	}
	return newError(CodePlatform, fmt.Errorf("%s: %w", what, err))
}

// refusalMark is the provider's error code msg is marked with, and the
// message after the mark: ok only for the whole mark, "[refused:", a
// plain token (errorCode) and "]", then a space or the end of msg. A
// code cut short by a "]" in it, or a "]" followed by anything else, is
// no mark.
func refusalMark(msg string) (code, rest string, ok bool) {
	code, rest, found := strings.Cut(strings.TrimPrefix(msg, refusedPrefix), "]")
	if !found || errorCode(code) == "" || rest != "" && rest[0] != ' ' {
		return "", "", false
	}
	return code, rest, true
}

// providerRefusal is a native Wallet Provider's refusal whose code
// walletprovider.CodeError names an error for: reported as its *Error,
// it matches that error too, as a walletprovider.Client's refusal
// does, so walletflow tells what the refusal means for an instance key
// (registration_expired, instance_key_expired, instance_key_registered,
// unknown_instance_key, and at a refresh's Wallet Attestation
// evidence_required: a refresh grant bound to it can't be refreshed
// again).
type providerRefusal struct {
	err      *Error
	sentinel error
}

func (r *providerRefusal) Error() string { return r.err.Error() }

func (r *providerRefusal) Unwrap() []error { return []error{r.err, r.sentinel} }

// jsonClaims makes claims JSON-safe: an mdoc's element values are
// decoded CBOR, so byte strings become standard base64, a tagged value
// (an mdoc's tdate or full-date) its content, and a map with
// non-string keys one with their text.
func jsonClaims(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[k] = jsonClaims(e)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[fmt.Sprint(k)] = jsonClaims(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = jsonClaims(e)
		}
		return out
	case []byte:
		return base64.StdEncoding.EncodeToString(v)
	case cbor.Tag:
		return jsonClaims(v.Content)
	case time.Time:
		return v.UTC().Format(time.RFC3339)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return strconv.FormatFloat(v, 'g', -1, 64) // JSON has no NaN or Inf
		}
		return v
	case float32:
		return jsonClaims(float64(v))
	default:
		return v
	}
}
