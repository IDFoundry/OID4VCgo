package issuer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
	"unicode/utf8"

	"go.idfoundry.dev/oid4vcgo"
)

// preAuthorizedCodeBytes is a generated pre-authorized_code's entropy:
// 256 bits, as for any bearer credential a Wallet presents once.
const preAuthorizedCodeBytes = 32

// CreatePreAuthorizedOfferRequest is a Credential Offer with a
// pre-authorized code grant (§4.1.1, §6.1), for
// CreatePreAuthorizedOffer.
type CreatePreAuthorizedOfferRequest struct {
	// CredentialConfigurationIDs are the offered configurations.
	// REQUIRED.
	CredentialConfigurationIDs []string

	// Scopes are what the code's access token grants
	// (PreAuthorizedCodeRecord.Scopes). A scope authorizes every configured
	// credential type sharing it. For an exact grant, use CredentialIdentifiers
	// with empty Scopes or enable Config.RequireExactPreAuthorizedGrants.
	Scopes []string

	// CredentialIdentifiers mints a credential_identifier per offered
	// configuration at redemption, returned as authorization_details
	// (PreAuthorizedCodeRecord.CredentialConfigurationIDs).
	CredentialIdentifiers bool

	// Subject is whose Credential the code redeems for
	// (PreAuthorizedCodeRecord.Subject): opaque and unguessable.
	Subject string

	// TxCode, when set, is the Transaction Code (a PIN) the holder must
	// enter to redeem the code, sent to them out of band. The offer's
	// tx_code object is derived from it: numeric input mode when it's
	// all digits, and its length. [Issuer.GenerateTxCode] generates a
	// numeric code for separate delivery to the holder.
	TxCode string

	// NoTxCode declares that the offer deliberately asks for no
	// Transaction Code. Under AssuranceProduction, set either TxCode
	// or NoTxCode for every offer, including offers for authenticated
	// clients. Wallet Attestation authenticates the client software.
	// Deliver TxCode separately to the intended holder. When waiving it,
	// protect delivery of the offer itself (OpenID4VCI §3.5, §13.6).
	NoTxCode bool

	// TxCodeDescription, OPTIONAL, tells the holder where to find the
	// Transaction Code (§4.1.1: at most 300 characters).
	TxCodeDescription string

	// Lifetime bounds how long the code stays redeemable. REQUIRED.
	Lifetime time.Duration

	// AuthorizationServer, OPTIONAL, names the Authorization Server
	// that redeems the code, when the issuer lists more than one.
	AuthorizationServer string

	// ByReference publishes the offer at the Credential Offer Endpoint
	// rather than in the URI itself (CreateCredentialOfferRequest).
	// Dependencies.CredentialOffers then holds the offer, the code in
	// it included, until Limits.CredentialOfferLifetime passes: unlike
	// Dependencies.PreAuthorizedCodes, which holds only its hash.
	ByReference bool
}

// CreatePreAuthorizedOffer creates a Credential Offer with a
// pre-authorized code grant in one step: it generates a 256-bit
// pre-authorized_code from Dependencies.Random, stores its record with
// Dependencies.PreAuthorizedCodes, and builds the offer, its tx_code
// object derived from the record's Transaction Code. Prefer it to
// issuing a code and calling CreateCredentialOffer separately: there,
// an offer that asks for a Transaction Code while its record holds none
// is redeemed without one, and a weak code is accepted.
// Use a separately delivered Transaction Code even for an attested Wallet.
func (iss *Issuer) CreatePreAuthorizedOffer(ctx context.Context, req CreatePreAuthorizedOfferRequest) (out CredentialOfferResult, err error) {
	defer func() { iss.audit(ctx, AuditEventCreatePreAuthorizedOffer, "", err) }()
	switch {
	case iss.deps.PreAuthorizedCodes == nil:
		return CredentialOfferResult{}, errors.New("issuer: create pre-authorized offer: dependencies.pre_authorized_codes is not set")
	case len(req.CredentialConfigurationIDs) == 0:
		return CredentialOfferResult{}, errors.New("issuer: create pre-authorized offer: credential_configuration_ids is required")
	case req.Lifetime <= 0:
		return CredentialOfferResult{}, errors.New("issuer: create pre-authorized offer: lifetime must be positive")
	case req.Subject == "":
		// Every holder redeemed without one would share sub "".
		return CredentialOfferResult{}, errors.New("issuer: create pre-authorized offer: subject is required")
	}
	if err := iss.checkPreAuthorizedGrant(req); err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create pre-authorized offer: %w", err)
	}
	grant := &oid4vci.GrantPreAuthorizedCode{AuthorizationServer: req.AuthorizationServer}
	if req.TxCode != "" {
		grant.TxCode = txCodeFor(req.TxCode, req.TxCodeDescription)
	} else if req.TxCodeDescription != "" {
		return CredentialOfferResult{}, errors.New("issuer: create pre-authorized offer: tx_code_description without a tx_code")
	}
	code, err := randomID(iss.deps.Random, preAuthorizedCodeBytes)
	if err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create pre-authorized offer: generate code: %w", err)
	}
	grant.PreAuthorizedCode = code
	req.CredentialConfigurationIDs = append([]string(nil), req.CredentialConfigurationIDs...)
	offerReq := CreateCredentialOfferRequest{
		CredentialConfigurationIDs: req.CredentialConfigurationIDs,
		Grants:                     &oid4vci.Grants{PreAuthorizedCode: grant},
		ByReference:                req.ByReference,
	}
	// Checked before the code is stored, so a refused offer leaves no
	// redeemable code behind.
	offer := oid4vci.CredentialOffer{CredentialIssuer: iss.cfg.Issuer.String(), CredentialConfigurationIDs: offerReq.CredentialConfigurationIDs, Grants: offerReq.Grants}
	if err := validateCredentialOffer(offer, iss.cfg); err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create pre-authorized offer: %w", err)
	}
	record := PreAuthorizedCodeRecord{
		AuthorizationServer: req.AuthorizationServer,
		Scopes:              req.Scopes, Subject: req.Subject,
		ExpiresAt: iss.deps.Clock.Now().Add(req.Lifetime),
	}
	if req.CredentialIdentifiers {
		record.CredentialConfigurationIDs = req.CredentialConfigurationIDs
	}
	storedKey, err := iss.storePreAuthorizedCode(ctx, code, req.TxCode, record)
	if err != nil {
		return CredentialOfferResult{}, fmt.Errorf("issuer: create pre-authorized offer: store code: %w", err)
	}
	var referenceDeadline time.Time
	if req.TxCode == "" && iss.cfg.Limits.MaxNoTxCodeLifetime > 0 {
		referenceDeadline = record.ExpiresAt
	}
	result, err := iss.createCredentialOffer(ctx, offerReq, referenceDeadline)
	if err != nil {
		// An offer store may have committed before returning an error.
		// Retire the code even when that store's outcome is uncertain.
		return CredentialOfferResult{}, iss.discardStoredCode(ctx, storedKey, err)
	}
	return result, nil
}

// IssuePreAuthorizedCode stores record for a pre-authorized_code the
// caller generated itself, with txCode, when set, as the Transaction
// Code the holder must enter to redeem it. The store receives a hash of
// code and record.TxCodeHash set from txCode, never either value; leave
// TxCodeHash empty. The caller builds the Credential Offer carrying
// code with CreateCredentialOffer, its tx_code object matching txCode.
//
// It's for development and tests, where a fixed code is convenient:
// under AssuranceProduction it's refused, as CreateCredentialOffer
// refuses a pre-authorized grant there, so that a code's offer and
// record can't disagree. Use CreatePreAuthorizedOffer.
func (iss *Issuer) IssuePreAuthorizedCode(ctx context.Context, code, txCode string, record PreAuthorizedCodeRecord) (err error) {
	defer func() { iss.audit(ctx, AuditEventIssuePreAuthorizedCode, "", err) }()
	switch {
	case iss.cfg.Assurance == AssuranceProduction:
		return errors.New("issuer: issue pre-authorized code: refused under AssuranceProduction: use CreatePreAuthorizedOffer")
	case iss.deps.PreAuthorizedCodes == nil:
		return errors.New("issuer: issue pre-authorized code: dependencies.pre_authorized_codes is not set")
	case code == "":
		return errors.New("issuer: issue pre-authorized code: code is required")
	case record.TxCodeHash != "":
		return errors.New("issuer: issue pre-authorized code: pass the Transaction Code as txCode, not record.TxCodeHash")
	}
	if _, err := iss.storePreAuthorizedCode(ctx, code, txCode, record); err != nil {
		return fmt.Errorf("issuer: issue pre-authorized code: %w", err)
	}
	return nil
}

// storePreAuthorizedCode stores record, owned by this Issuer, under
// code's key, with txCode's hash as its TxCodeHash. Under
// AssuranceProduction it reads the record back, until the store has
// once kept its Owner, and invalidates a code whose Owner it lost. It
// returns the exact storage key for rollback if offer publication fails.
func (iss *Issuer) storePreAuthorizedCode(ctx context.Context, code, txCode string, record PreAuthorizedCodeRecord) (string, error) {
	record.Owner = iss.storeOwner()
	record.AuthorizationServer = iss.authorizationServerID(record.AuthorizationServer)
	if record.AuthorizationServer == "" {
		return "", fmt.Errorf("issuer: a pre-authorized code requires its selected authorization server")
	}
	legacy, err := iss.legacyOfferWrite(record.ExpiresAt)
	if err != nil {
		return "", err
	}
	var secret []byte
	if len(iss.deps.OfferStorageKeys) != 0 && !legacy {
		secret = iss.deps.OfferStorageKeys[0]
	}
	key, verifier, err := iss.offerCodeKeys(secret, record.AuthorizationServer, code, txCode)
	if err != nil {
		return "", err
	}
	record.TxCodeHash = verifier
	store := iss.deps.PreAuthorizedCodes
	if err := store.Issue(ctx, key, record); err != nil {
		return "", err
	}
	err = iss.checkOwnerKept(&iss.preAuthorizedOwner, store, readOwner, func() (string, error) {
		// Consume with an accept that refuses reads the record and
		// leaves the code as it was, no attempt counted.
		var owner string
		_, _, err := store.Consume(ctx, key, record.TxCodeHash, 0, func(r PreAuthorizedCodeRecord) error {
			owner = r.Owner
			return errReadBack
		})
		if !errors.Is(err, errReadBack) {
			return "", fmt.Errorf("the store's Consume returned %v, not the refusal of its accept", err)
		}
		return owner, nil
	})
	if err != nil {
		return "", iss.discardStoredCode(ctx, key, err)
	}
	return key, nil
}

// discardStoredCode rolls back a successful Issue even if the request ended
// before the subsequent offer write or ownership check returned.
func (iss *Issuer) discardStoredCode(ctx context.Context, key string, cause error) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := iss.deps.PreAuthorizedCodes.Invalidate(cleanup, key); err != nil {
		return errors.Join(cause, fmt.Errorf("issuer: retire code after failed write: %w", err))
	}
	return cause
}

// errReadBack is what storePreAuthorizedCode's read-back refuses the
// record with, so Consume leaves it in place.
var errReadBack = errors.New("issuer: reading the record back")

// txCodeFor is the offer's tx_code object for txCode: numeric input
// when it's all digits, and its length in characters.
func txCodeFor(txCode, description string) *oid4vci.TxCode {
	mode := oid4vci.TxCodeInputModeNumeric
	for _, r := range txCode {
		if r < '0' || r > '9' {
			mode = oid4vci.TxCodeInputModeText
			break
		}
	}
	return &oid4vci.TxCode{InputMode: mode, Length: utf8.RuneCountInString(txCode), Description: description}
}

// MinProductionTxCodeLength and MaxProductionPreAuthorizedLifetime bound
// a pre-authorized offer under AssuranceProduction: a shorter
// Transaction Code is guessed within Limits.MaxTxCodeAttempts too
// often (a one-digit code, half the time in 5 tries), and a code meant
// to be short-lived (OpenID4VCI §3.5) shouldn't outlast a week.
// MaxProductionTxCodeAttempts bounds Limits.MaxTxCodeAttempts under
// AssuranceProduction, so the shortest code allowed stays hard to
// guess: at most 10 tries against a six-digit code succeed one time in
// 100,000.
const (
	MinProductionTxCodeLength          = 6
	MaxProductionPreAuthorizedLifetime = 7 * 24 * time.Hour
	MaxProductionTxCodeAttempts        = 10
)

// GenerateTxCode draws a uniformly random numeric Transaction Code with the
// requested number of digits, including any leading zeroes, from
// Dependencies.Random. Pass it as CreatePreAuthorizedOfferRequest.TxCode and
// deliver it to the holder through a separate authenticated channel.
// The generator accepts 1 to 18 digits. Under AssuranceProduction the minimum
// is MinProductionTxCodeLength.
func (iss *Issuer) GenerateTxCode(digits int) (string, error) {
	minimum := 1
	if iss.cfg.Assurance == AssuranceProduction {
		minimum = MinProductionTxCodeLength
	}
	const maxDigits = 18 // 10^18 is the largest power of ten that fits in int64.
	if digits < minimum || digits > maxDigits {
		return "", fmt.Errorf("issuer: generate tx_code: digits must be between %d and %d", minimum, maxDigits)
	}
	limit := int64(1)
	for range digits {
		limit *= 10
	}
	n, err := rand.Int(iss.deps.Random, big.NewInt(limit))
	if err != nil {
		return "", fmt.Errorf("issuer: generate tx_code: %w", err)
	}
	return fmt.Sprintf("%0*d", digits, n.Int64()), nil
}

// checkOfferedScopes ensures each scope names an offered credential and
// cannot grant a credential outside the offer.
func (iss *Issuer) checkOfferedScopes(req CreatePreAuthorizedOfferRequest) error {
	for _, scope := range req.Scopes {
		found := false
		for id, config := range iss.cfg.CredentialConfigurationsSupported {
			if scope == "" || config.Scope != scope {
				continue
			}
			if !slices.Contains(req.CredentialConfigurationIDs, id) {
				return fmt.Errorf("scope %q also grants an unoffered credential configuration", scope)
			}
			found = true
		}
		if !found {
			return fmt.Errorf("scope %q does not name an offered credential configuration", scope)
		}
	}
	return nil
}

// checkPreAuthorizedGrant refuses a pre-authorized offer whose code's
// token wouldn't grant what it offers, by scope or credential
// identifiers: the code would be spent when the holder redeemed it,
// and every Credential Request then refused. Under AssuranceProduction
// it also bounds the Transaction Code and the code's lifetime.
func (iss *Issuer) checkPreAuthorizedGrant(req CreatePreAuthorizedOfferRequest) error {
	for _, id := range req.CredentialConfigurationIDs {
		cc := iss.cfg.CredentialConfigurationsSupported[id]
		if !req.CredentialIdentifiers && (cc.Scope == "" || !slices.Contains(req.Scopes, cc.Scope)) {
			return fmt.Errorf("the code wouldn't grant %q: give scopes including its scope, or set credential_identifiers", id)
		}
	}
	if iss.cfg.RequireExactPreAuthorizedGrants {
		if err := iss.checkOfferedScopes(req); err != nil {
			return err
		}
	}
	if limit := iss.cfg.Limits.MaxNoTxCodeLifetime; req.TxCode == "" && limit > 0 && req.Lifetime > limit {
		return fmt.Errorf("offer without a transaction code exceeds the configured maximum lifetime of %s", limit)
	}
	if req.NoTxCode && req.TxCode != "" {
		return errors.New("no_tx_code and tx_code are both set")
	}
	if iss.cfg.Assurance != AssuranceProduction {
		return nil
	}
	if req.TxCode != "" && utf8.RuneCountInString(req.TxCode) < MinProductionTxCodeLength {
		return fmt.Errorf("tx_code must be at least %d characters under AssuranceProduction", MinProductionTxCodeLength)
	}
	if req.TxCode == "" && !req.NoTxCode {
		return errors.New("set tx_code or explicitly set no_tx_code under AssuranceProduction")
	}
	if req.Lifetime > MaxProductionPreAuthorizedLifetime {
		return fmt.Errorf("lifetime %s is over the %s allowed under AssuranceProduction", req.Lifetime, MaxProductionPreAuthorizedLifetime)
	}
	return nil
}
