package sqlstore_test

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// The corpus's records: every kind a DB stores, with each field set to
// a value of its own, so that a field read into another, or dropped,
// shows.
const (
	corpusOwner   = "corpus-owner"
	corpusIssuer  = "https://issuer.example"
	corpusAS      = "https://as.example"
	corpusList    = "https://issuer.example/status/1"
	corpusJWK     = `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	corpusNonce   = "nonce-1"
	corpusMessage = "the record corpus"
)

// giveResponseKey gives tx a new P-256 response decryption key. The
// root module holds that key as an *ecdsa.PrivateKey up to v0.111.0 and
// as an *ecdh.PrivateKey after it, and these tests build against both,
// so the key is set in whichever type the field has.
func giveResponseKey(tx *verifier.Transaction) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	switch field := any(&tx.ResponseDecryptionKey).(type) {
	case **ecdsa.PrivateKey:
		*field = key
	case **ecdh.PrivateKey:
		*field, err = key.ECDH()
	default:
		err = fmt.Errorf("a transaction's response decryption key is a %T", tx.ResponseDecryptionKey)
	}
	return err
}

// readTransactions reads the verifier transactions keys, each also by
// its response key's kid.
func readTransactions(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
	store := d.Transactions(verifier.TransactionCodec{})
	return each(keys, func(key string) (any, error) {
		tx, err := store.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		id, err := store.IDByKeyID(ctx, tx.KeyID)
		if err != nil || id != tx.ID {
			return nil, fmt.Errorf("IDByKeyID(%q) = %q, %v", tx.KeyID, id, err)
		}
		return tx, nil
	})
}

// each calls read for every key and collects what it returns.
func each(keys []string, read func(key string) (any, error)) (map[string]any, error) {
	out := map[string]any{}
	for _, key := range keys {
		record, err := read(key)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", key, err)
		}
		out[key] = corpusFields(record)
	}
	return out, nil
}

var corpusKinds = []corpusKind{
	{
		name: "nonces",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{corpusNonce}, d.Nonces().Issue(ctx, issuer.NonceIssuance{Nonce: corpusNonce, Owner: corpusOwner, ExpiresAt: corpusExpiry})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) {
				return d.Nonces().Consume(ctx, issuer.NonceConsumption{Nonce: key, Owner: corpusOwner})
			})
		},
	},
	{
		name: "pre-authorized codes",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"code-hash-1"}, d.PreAuthorizedCodes().Issue(ctx, "code-hash-1", issuer.PreAuthorizedCodeRecord{
				AuthorizationServer: corpusAS, Owner: corpusOwner, TxCodeHash: "tx-code-hash-1",
				Scopes: []string{"pid", "mdl"}, CredentialConfigurationIDs: []string{"pid-sd-jwt", "mdl-mdoc"},
				ExpiresAt: corpusExpiry, Subject: "subject-1",
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) {
				record, _, err := d.PreAuthorizedCodes().Consume(ctx, key, "tx-code-hash-1", 3, func(issuer.PreAuthorizedCodeRecord) error { return nil })
				return record, err
			})
		},
	},
	{
		name: "deferred transactions",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"transaction-1"}, d.DeferredTransactions().Create(ctx, "transaction-1", issuer.DeferredTransactionRecord{
				Owner: corpusOwner, AuthorizationServer: corpusAS, ClientID: "wallet-1", Subject: "subject-1",
				Status:         issuer.DeferredTransactionIssued,
				Credentials:    []oid4vci.IssuedCredential{{Credential: "credential-1"}, {Credential: "credential-2"}},
				NotificationID: "notification-1", CredentialConfigurationID: "pid-sd-jwt",
				BindingKeys: []json.RawMessage{json.RawMessage(corpusJWK)}, ExpiresAt: corpusExpiry,
				CredentialIdentifier: "pid-1", RequestedByConfigurationID: true,
				KeyAttestations: []string{"key-attestation-1"}, KeyAttestationProofType: "attestation",
				ProofKeyHeaders: []json.RawMessage{json.RawMessage(`{"alg":"ES256","kid":"key-1"}`)},
				LastPolledAt:    corpusTime.Add(time.Minute), Reference: "offer-reference-1",
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.DeferredTransactions().Get(ctx, key) })
		},
	},
	{
		name: "notifications",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"notification-1"}, d.Notifications().Issue(ctx, "notification-1", issuer.NotificationRecord{
				Owner: corpusOwner, AuthorizationServer: corpusAS, ClientID: "wallet-1", Subject: "subject-1",
				Reference: "offer-reference-1", ExpiresAt: corpusExpiry,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.Notifications().Get(ctx, key) })
		},
	},
	{
		name: "credential offers",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			length := 6
			return []string{"offer-reference-1"}, d.CredentialOffers().Store(ctx, issuer.CredentialOfferRecord{
				Reference: "offer-reference-1",
				Offer: oid4vci.CredentialOffer{
					CredentialIssuer: corpusIssuer, CredentialConfigurationIDs: []string{"pid-sd-jwt", "mdl-mdoc"},
					Grants: &oid4vci.Grants{
						AuthorizationCode: &oid4vci.GrantAuthorizationCode{IssuerState: "issuer-state-1", AuthorizationServer: corpusAS},
						PreAuthorizedCode: &oid4vci.GrantPreAuthorizedCode{
							PreAuthorizedCode: "pre-authorized-code-1", AuthorizationServer: corpusAS,
							TxCode: &oid4vci.TxCode{InputMode: "numeric", Length: length, Description: "The PIN we sent you"},
						},
					},
				},
				ExpiresAt: corpusExpiry,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.CredentialOffers().Get(ctx, key) })
		},
	},
	{
		name: "verifier transactions",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			required := true
			query := dcql.Query{Credentials: []dcql.CredentialQuery{{
				ID: "pid", Format: "dc+sd-jwt", Meta: json.RawMessage(`{"vct_values":["urn:example:pid"]}`),
				Claims: []dcql.ClaimsQuery{{ID: "name", Path: dcql.Path{dcql.PathKey("given_name")}, Values: []any{"Jean"}, IntentToRetain: &required}},
			}, {
				ID: "mdl", Format: "mso_mdoc", Meta: json.RawMessage(`{"doctype_value":"org.iso.18013.5.1.mDL"}`),
				Claims: []dcql.ClaimsQuery{{Path: dcql.Path{dcql.PathKey("org.iso.18013.5.1"), dcql.PathKey("age_in_years")}}},
			}}}
			store := d.Transactions(verifier.TransactionCodec{})
			// A request that waits for its answer.
			waiting := verifier.Transaction{
				ID: "transaction-1", KeyID: "key-id-1", State: "state-1", Nonce: "nonce-1", Query: query,
				RequestObject: "request.object.jws", Owner: corpusOwner,
				BrowserBindingHash: []byte("browser-binding-hash"), SameDevice: true,
				ExpiresAt: corpusExpiry, RetainUntil: corpusExpiry.Add(time.Hour), Status: verifier.TransactionPending,
			}
			// One that has it: the holder's claims, in the types each
			// format decodes them to.
			answered := verifier.Transaction{
				ID: "transaction-2", KeyID: "key-id-2", State: "state-2", Nonce: "nonce-2", Query: query,
				RequestObject: "request.object.jws.2", Origin: "https://verifier.example",
				MdocEncryptionInfo: "encryption-info-2", MdocAllowWithheld: true, Owner: corpusOwner,
				BrowserBindingHash: []byte("browser-binding-hash-2"), SameDevice: true,
				ExpiresAt: corpusExpiry, RetainUntil: corpusExpiry.Add(time.Hour), Status: verifier.TransactionAwaitingRedirect,
				ResponseCodeHash: "response-code-hash-2", LastError: "an earlier refusal",
				Result: &verifier.VerifyResponseResult{
					Credentials: []verifier.VerifiedCredential{{
						CredentialQueryID: "pid", Format: "dc+sd-jwt",
						Claims: map[string]any{
							"vct": "urn:example:pid", "given_name": "Jean", "age": float64(42), "over_18": true, "middle_name": nil,
							"nationalities": []any{"FR", "DE"}, "address": map[string]any{"country": "FR", "number": float64(1.5)},
						},
						IssuerChain: [][]byte{[]byte("leaf"), []byte("intermediate")}, IssuerAnchor: []byte("anchor"),
					}, {
						CredentialQueryID: "mdl", Format: "mso_mdoc",
						Claims: map[string]any{"org.iso.18013.5.1": map[string]any{
							"age_in_years": uint64(42), "offset": int64(-1), "portrait": []byte{0xff, 0xd8}, "given_name": "Alice",
							"driving_privileges": []any{map[any]any{"vehicle_category_code": "B"}},
						}},
						MdocStatus:  &mdoc.Status{StatusList: &mdoc.StatusListRef{Idx: 7, URI: corpusList}},
						IssuerChain: [][]byte{[]byte("document-signer")},
						AgeAnswers:  map[string]string{"age_over_17": "age_over_18"},
						Withheld:    map[string][]string{"org.iso.18013.5.1": {"family_name", "portrait"}},
						ValidFrom:   corpusExpiry.Add(-24 * time.Hour), ValidUntil: corpusExpiry,
					}},
					Discarded: []verifier.DiscardedPresentation{{CredentialQueryID: "pid", Reason: "holder binding failed"}},
				},
			}
			for _, tx := range []*verifier.Transaction{&waiting, &answered} {
				if err := giveResponseKey(tx); err != nil {
					return nil, err
				}
				if err := store.Create(ctx, *tx); err != nil {
					return nil, err
				}
			}
			return []string{waiting.ID, answered.ID}, nil
		},
		read: readTransactions,
	},
	{
		// A request whose response decryption key is held outside the
		// Verifier (verifier.TransactionsConfig.ResponseKeys): its
		// transaction has the key's ID and public half, and a secret, in
		// the key's place.
		name: "verifier transactions with held keys",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			key, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			held := verifier.Transaction{
				ID: "transaction-3", KeyID: "key-id-3", State: "state-3", Nonce: "nonce-3",
				Query: dcql.Query{Credentials: []dcql.CredentialQuery{{
					ID: "pid", Format: "dc+sd-jwt", Meta: json.RawMessage(`{"vct_values":["urn:example:pid"]}`),
				}}},
				RequestObject: "request.object.jws.3", Owner: corpusOwner,
				BrowserBindingHash: []byte("browser-binding-hash-3"),
				ExpiresAt:          corpusExpiry, RetainUntil: corpusExpiry.Add(time.Hour), Status: verifier.TransactionPending,
			}
			setIfKnown(&held, "ResponseKeyRef", "held-key-3")
			setIfKnown(&held, "ResponseEncryptionKey", key.PublicKey())
			setIfKnown(&held, "Secret", []byte("a secret of the request, 32 long"))
			setIfKnown(&held, "ResponseKeyCallsLeft", 16)
			return []string{held.ID}, d.Transactions(verifier.TransactionCodec{}).Create(ctx, held)
		},
		read: readTransactions,
	},
	{
		name: "status indices",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			s := d.StatusIndices()
			for idx, status := range map[uint64]statuslist.StatusType{3: statuslist.StatusValid, 5: statuslist.StatusInvalid, 8: statuslist.StatusSuspended} {
				if err := s.Reserve(ctx, corpusList, idx); err != nil {
					return nil, err
				}
				if err := s.SetStatus(ctx, corpusList, idx, status); err != nil {
					return nil, err
				}
			}
			return []string{corpusList}, nil
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			s := d.StatusIndices()
			return each(keys, func(key string) (any, error) {
				reserved, err := s.Reserved(ctx, key)
				if err != nil {
					return nil, err
				}
				statuses, err := s.Statuses(ctx, key, 16)
				if err != nil {
					return nil, err
				}
				one, err := s.Status(ctx, key, 5)
				if err != nil {
					return nil, err
				}
				// Each index as a number, not the list as a byte string.
				list := make([]int, len(statuses))
				for i, status := range statuses {
					list[i] = int(status)
				}
				return map[string]any{"Reserved": reserved, "Statuses": list, "StatusOfIndex5": int(one)}, nil
			})
		},
	},
	{
		name: "status list tokens",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			s := d.StatusListTokens()
			// A token is of a list that has indices: the kind above.
			for form, token := range map[statuslist.Form]string{statuslist.FormJWT: "status.list.jwt", statuslist.FormCWT: "status-list-cwt"} {
				held, err := s.Claim(ctx, corpusList, form, "replica-1", corpusTime, corpusTime.Add(time.Minute))
				if err != nil || !held {
					return nil, fmt.Errorf("Claim = %v, %v", held, err)
				}
				signer := sha256.Sum256([]byte("signer of " + token))
				if err := s.Put(ctx, corpusList, form, "replica-1", statuslist.StoredToken{
					Bytes: []byte(token), Version: 3, SignedAt: corpusTime, Exp: corpusExpiry, Signer: signer[:],
				}); err != nil {
					return nil, err
				}
			}
			return []string{"jwt", "cwt"}, nil
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			s := d.StatusListTokens()
			return each(keys, func(key string) (any, error) {
				form, ok := map[string]statuslist.Form{"jwt": statuslist.FormJWT, "cwt": statuslist.FormCWT}[key]
				if !ok {
					return nil, errors.New("not a form this version knows")
				}
				token, found, err := s.Token(ctx, corpusList, form)
				if err != nil || !found {
					return nil, fmt.Errorf("Token: found %v, %v", found, err)
				}
				head, err := s.Head(ctx, corpusList, form)
				if err != nil {
					return nil, err
				}
				return map[string]any{"Token": token, "Head": head}, nil
			})
		},
	},
	{
		name: "wallet credentials",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"credential-1"}, d.Credentials().Put(ctx, walletflow.StoredCredential{
				ID: "credential-1", CredentialIssuer: corpusIssuer, ConfigurationID: "pid-sd-jwt", CredentialIdentifier: "pid-1",
				Format: "dc+sd-jwt", VCT: "urn:example:pid", DocType: "org.example.pid.1",
				Credential: "the.credential~disclosure~", HolderKeyID: "holder-key-1",
				Copies: []walletflow.CredentialCopy{{
					Credential: "a.copy~disclosure~", HolderKeyID: "holder-key-2", Presented: true, ShownTo: []string{"https://verifier.example"},
					StatusList: &statuslist.StatusListRef{Idx: 5, URI: corpusList}, ValidUntil: corpusExpiry, Revoked: true,
					IssuerUntrusted: true, Reservation: "reservation-1",
				}},
				Claims:     map[string]any{"given_name": "Jean", "age": float64(42), "address": map[string]any{"locality": "Paris"}},
				ReceivedAt: corpusTime,
				Display: walletflow.Display{
					IssuerName: "Example Issuer", Name: "Person ID", Description: "A person identification",
					BackgroundColor: "#12107c", TextColor: "#ffffff",
				},
				ValidUntil: corpusExpiry, StatusList: &statuslist.StatusListRef{Idx: 3, URI: corpusList}, StatusListCWT: true,
				GrantID: "grant-1", CopiesCorrelated: true,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.Credentials().Get(ctx, key) })
		},
	},
	{
		name: "wallet authorizations",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"state-1"}, d.Authorizations().PutAuthorization(ctx, walletflow.PendingAuthorization{
				State: "state-1", Session: json.RawMessage(`{"code_verifier":"verifier-1","nonce":"n-1"}`), ExpiresAt: corpusExpiry,
				Offer:               oid4vci.CredentialOffer{CredentialIssuer: corpusIssuer, CredentialConfigurationIDs: []string{"pid-sd-jwt"}},
				AuthorizationServer: corpusAS, InstanceKeyID: "instance-key-1", DPoPKeyID: "dpop-key-1", CreatedAt: corpusTime,
				OfferedTypes: []walletflow.OfferedType{{ConfigurationID: "pid-sd-jwt", Format: "dc+sd-jwt", VCT: "urn:example:pid"}},
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.Authorizations().GetAuthorization(ctx, key) })
		},
	},
	{
		name: "wallet grants",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"grant-1"}, d.Grants().PutGrant(ctx, walletflow.RefreshGrant{
				ID: "grant-1", CredentialIssuer: corpusIssuer, AuthorizationServer: corpusAS, ConfigurationID: "pid-sd-jwt",
				RefreshToken: fapi.NewSecret("refresh-token-1"), InstanceKeyID: "instance-key-1", CreatedAt: corpusTime,
				ClientAuth: walletflow.GrantAuthNone, DPoPKeyID: "dpop-key-1", TokenType: "DPoP",
				Redemption: "redemption-1", RedemptionExpiresAt: corpusExpiry,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.Grants().GetGrant(ctx, key) })
		},
	},
	{
		name: "wallet deferred credentials",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"deferred-1"}, d.Deferred().PutDeferred(ctx, walletflow.PendingDeferred{
				ID: "deferred-1", CredentialIssuer: corpusIssuer, ConfigurationID: "pid-sd-jwt", TransactionID: "transaction-1",
				Format: "dc+sd-jwt", VCT: "urn:example:pid", DocType: "org.example.pid.1", CredentialIdentifier: "pid-1",
				AccessToken: fapi.NewSecret("access-token-1"), AccessTokenExpiresAt: corpusExpiry, DPoPKeyID: "dpop-key-1",
				HolderKeyIDs: []string{"holder-key-1", "holder-key-2"}, Interval: 5 * time.Second, DeferredAt: corpusTime,
				GrantID: "grant-1", Replaces: "credential-0", TokenType: "DPoP",
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			all, err := d.Deferred().ListDeferred(ctx)
			if err != nil {
				return nil, err
			}
			return each(keys, func(key string) (any, error) {
				for _, pending := range all {
					if pending.ID == key {
						return pending, nil
					}
				}
				return nil, errors.New("not in ListDeferred")
			})
		},
	},
	{
		name:       "wallet keys",
		sealedOnly: true,
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			store, err := d.Keys()
			if err != nil {
				return nil, err
			}
			var ids []string
			for _, purpose := range []walletflow.KeyPurpose{walletflow.KeyPurposeInstance, walletflow.KeyPurposeDPoP, walletflow.KeyPurposeHolder} {
				key, err := store.NewKey(ctx, purpose)
				if err != nil {
					return nil, err
				}
				ids = append(ids, key.ID())
			}
			return ids, nil
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			store, err := d.Keys()
			if err != nil {
				return nil, err
			}
			return each(keys, func(id string) (any, error) {
				key, err := store.Key(ctx, id)
				if err != nil {
					return nil, err
				}
				public, ok := key.Public().(*ecdsa.PublicKey)
				if !ok {
					return nil, fmt.Errorf("a %T", key.Public())
				}
				point, err := public.Bytes()
				if err != nil {
					return nil, err
				}
				// The private half is the one stored: it signs.
				digest := sha256.Sum256([]byte(corpusMessage))
				signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
				if err != nil {
					return nil, err
				}
				if !ecdsa.VerifyASN1(public, digest[:], signature) {
					return nil, errors.New("the stored key's signature doesn't verify under its public key")
				}
				return map[string]any{"ID": key.ID(), "Public": hex.EncodeToString(point)}, nil
			})
		},
	},
	{
		name: "wallet provider instances",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"instance-1"}, d.WalletProviderInstances().Create(ctx, walletprovider.Instance{
				ID: "instance-1", KeyThumbprint: "registration-thumbprint-1", Key: json.RawMessage(corpusJWK),
				Evidence: walletprovider.EvidenceSummary{
					Kind: "android-key", Platform: walletprovider.PlatformAndroid, SecurityLevel: walletprovider.SecurityLevelStrongBox,
					Binding: walletprovider.KeyBindingAttested, AppID: "com.example.wallet", AppVersion: 42,
					BootState: walletprovider.BootStateVerified, DeviceLocked: true,
				},
				Credential: []byte{1, 2, 3}, CredentialID: "credential-id-1", EvidenceFacts: []byte(`{"certificates":[{"serial":"c9"}]}`),
				Counter: 7, State: walletprovider.StateSuspended, Reason: "lost device", KeyStatusesFor: walletprovider.StateActive,
				CreatedAt: corpusTime, LastSeenAt: corpusTime.Add(time.Hour),
				AttestationExpiryBound: corpusExpiry, KeyRetentionBound: corpusExpiry.Add(time.Hour),
				WalletAttestations: 3, KeyAttestations: 5, IndexPeriodStart: 1762300800, IndicesInPeriod: 9,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.WalletProviderInstances().Get(ctx, key) })
		},
	},
	{
		name: "wallet provider instance keys",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"holder-thumbprint-1"}, d.WalletProviderInstanceKeys().Create(ctx, walletprovider.InstanceKey{
				Thumbprint: "holder-thumbprint-1", Key: json.RawMessage(corpusJWK), InstanceID: "instance-1",
				Status:         statuslist.StatusListRef{Idx: 1234, URI: "https://provider.example/status/1762300800/0"},
				PreviousStatus: statuslist.StatusListRef{Idx: 77, URI: "https://provider.example/status/1761696000/3"},
				SecurityLevel:  walletprovider.SecurityLevelStrongBox, Binding: walletprovider.KeyBindingAttested,
				EvidenceFacts: []byte(`{"certificates":[{"serial":"d1"}]}`), CreatedAt: corpusTime, RetainUntil: corpusExpiry,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.WalletProviderInstanceKeys().Get(ctx, key) })
		},
	},
	{
		name: "wallet provider challenges",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"challenge-1"}, d.WalletProviderChallenges().Create(ctx, walletprovider.ChallengeRecord{
				Value: "challenge-1", Purpose: walletprovider.PurposeHolder, CreatedAt: corpusTime, ExpiresAt: corpusExpiry,
			})
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) { return d.WalletProviderChallenges().Consume(ctx, key) })
		},
	},
	{
		name: "wallet provider revocation rules",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			version := uint64(41)
			return []string{"https://provider.example"}, d.WalletProviderInstances().SetRevocationRule(ctx, "https://provider.example",
				walletprovider.RevocationRule{EvidenceKind: "android-key", AppID: "com.example.wallet", AppVersion: &version}, true)
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(provider string) (any, error) {
				instance := walletprovider.Instance{ID: "instance-2", Evidence: walletprovider.EvidenceSummary{Kind: "android-key", AppID: "com.example.wallet", AppVersion: 41}}
				refused, err := d.WalletProviderInstances().RefusesInstance(ctx, provider, instance)
				if err != nil {
					return nil, err
				}
				instance.Evidence.AppVersion = 42
				other, err := d.WalletProviderInstances().RefusesInstance(ctx, provider, instance)
				if err != nil {
					return nil, err
				}
				return map[string]any{"RefusesVersion41": refused, "RefusesVersion42": other}, nil
			})
		},
	},
	{
		name: "wallet provider status periods",
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			return []string{"https://provider.example/status"}, d.StatusIndices().BindStatusListPeriod(ctx, "https://provider.example/status", 7*24*time.Hour)
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(base string) (any, error) {
				// The period is read by binding again: the one stored is
				// accepted and another refused.
				if err := d.StatusIndices().BindStatusListPeriod(ctx, base, 7*24*time.Hour); err != nil {
					return nil, err
				}
				other := d.StatusIndices().BindStatusListPeriod(ctx, base, 24*time.Hour)
				return map[string]any{"BoundToAWeek": true, "RefusesADay": other != nil}, nil
			})
		},
	},
	{
		name:       "seal budgets",
		sealedOnly: true,
		write: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase) ([]string, error) {
			_, err := d.ReserveSealBudget(ctx, "sealing-key-1", corpusSealer(), 1000)
			return []string{"sealing-key-1"}, err
		},
		read: func(ctx context.Context, d *sqlstore.DB, _ corpusDatabase, keys []string) (map[string]any, error) {
			return each(keys, func(key string) (any, error) {
				reserved, err := d.ReservedSeals(ctx, key)
				return map[string]any{"Reserved": reserved}, err
			})
		},
	},
}

// setIfKnown sets the field of the struct record points to, when it has
// that field. These tests also compile against the oid4vcgo release
// go.mod requires, which may be from before a field was added
// (.github/scripts/test-sqlstore-consumer.sh). Once go.mod requires a
// release that has the field, set it in the record's literal instead.
func setIfKnown(record any, field string, value any) {
	if f := reflect.ValueOf(record).Elem().FieldByName(field); f.IsValid() {
		f.Set(reflect.ValueOf(value))
	}
}
