package sqlstore_test

import (
	"bytes"
	"testing"

	"github.com/idfoundry/oid4vcgo/issuer"
	"github.com/idfoundry/oid4vcgo/sqlstore"
	"github.com/idfoundry/oid4vcgo/walletflow"
	"github.com/idfoundry/oid4vcgo/walletprovider"
)

// Keep only the associated data passed to the real AEAD by a store write.
type recordBindingSealer struct {
	sqlstore.Sealer
	binding []byte
}

func (s *recordBindingSealer) Seal(plain, ad []byte) ([]byte, error) {
	s.binding = bytes.Clone(ad)
	return s.Sealer.Seal(plain, ad)
}

func TestStoreRecordBindings(t *testing.T) {
	forEachDialect(t, func(t *testing.T, e *env) {
		for _, tenant := range []string{"", "tenant-for-binding-test"} {
			t.Run(map[bool]string{true: "scoped", false: "legacy"}[tenant != ""], func(t *testing.T) {
				ctx := t.Context()
				sealer := &recordBindingSealer{Sealer: testSealer(t)}
				e.opts = sqlstore.Options{SealContext: tenant, Sealer: sealer}
				d := e.db()
				check := func(table, id string, err error) {
					t.Helper()
					if err != nil {
						t.Fatalf("write to %s: %v", table, err)
					}
					if !bytes.Contains(sealer.binding, []byte(table)) || !bytes.HasSuffix(sealer.binding, []byte(id)) ||
						(tenant != "" && !bytes.Contains(sealer.binding, []byte(tenant))) {
						t.Fatalf("%s did not seal with its table, record ID and configured tenant", table)
					}
					sealer.binding = nil
				}
				const id = "test-record-4f19"
				check("issuer_nonces", id, d.Nonces().Issue(ctx, issuer.NonceIssuance{Nonce: id}))
				check("issuer_pre_authorized_codes", id, d.PreAuthorizedCodes().Issue(ctx, id, issuer.PreAuthorizedCodeRecord{}))
				check("issuer_deferred_transactions", id, d.DeferredTransactions().Create(ctx, id, issuer.DeferredTransactionRecord{}))
				check("issuer_notifications", id, d.Notifications().Issue(ctx, id, issuer.NotificationRecord{}))
				check("issuer_credential_offers", id, d.CredentialOffers().Store(ctx, issuer.CredentialOfferRecord{Reference: id}))
				check("wallet_credentials", id, d.Credentials().Put(ctx, walletflow.StoredCredential{ID: id}))
				check("wallet_authorizations", id, d.Authorizations().PutAuthorization(ctx, walletflow.PendingAuthorization{State: id}))
				check("wallet_grants", id, d.Grants().PutGrant(ctx, walletflow.RefreshGrant{ID: id}))
				check("wallet_deferred", id, d.Deferred().PutDeferred(ctx, walletflow.PendingDeferred{ID: id}))
				keys, err := d.Keys()
				if err != nil {
					t.Fatal(err)
				}
				key, err := keys.NewKey(ctx, walletflow.KeyPurposeHolder)
				if err != nil {
					t.Fatal(err)
				}
				check("wallet_keys", key.ID(), nil)
				check("walletprovider_instances", id, d.WalletProviderInstances().Create(ctx, testInstance(id)))
				check("walletprovider_instance_keys", id, d.WalletProviderInstanceKeys().Create(ctx, testInstanceKey(id, id)))
				check("walletprovider_challenges", id, d.WalletProviderChallenges().Create(ctx, walletprovider.ChallengeRecord{Value: id}))
			})
		}
	})
}
