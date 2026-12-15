package sqlstore

// queries are every statement the stores run, written out for one
// dialect: sqliteQueries with ? placeholders, postgresQueries with $n,
// each with its dialect's own locking (Postgres's FOR UPDATE). New
// qualifies PostgreSQL table references with the validated Options.Schema.
// A test checks that both dialects use the same tables and arguments.
//
// Table names are fixed: on PostgreSQL, deployments sharing a database
// use a schema and backend role per tenant behind a pooler. On SQLite,
// use a file per tenant.
type queries struct {
	// oid4vc_seal_budgets: durable allocations per physical sealing key.
	sealBudgetReserve, sealBudgetGet string

	// oid4vc_issuer_nonces: issuer.NonceStore.
	nonceInsert, nonceSpend, nonceConsumeOwned, nonceSweep string

	// oid4vc_issuer_pre_authorized_codes: issuer.PreAuthorizedCodeStore.
	pacInsert, pacSelectForConsume, pacSetAttempts, pacDelete, pacSweep string

	// oid4vc_issuer_deferred_transactions: issuer.DeferredTransactionStore.
	deferredTxInsert, deferredTxGet, deferredTxGetForUpdate, deferredTxUpdate, deferredTxDelete, deferredTxSweep string

	// oid4vc_issuer_notifications: issuer.NotificationStore.
	notificationInsert, notificationGet, notificationSweep string

	// oid4vc_issuer_credential_offers: issuer.CredentialOfferStore.
	offerInsert, offerGet, offerSweep string

	// oid4vc_verifier_transactions: verifier.TransactionStore.
	txInsert, txGet, txGetForUpdate, txUpdate, txIDByKeyID, txIDByResponseCode, txSweep string

	// oid4vc_wallet_credentials: walletflow.CredentialStore.
	credentialUpsert, credentialGet, credentialGetForUpdate, credentialUpdate, credentialList, credentialDelete string

	// oid4vc_wallet_authorizations: walletflow.AuthorizationStore.
	authorizationUpsert, authorizationGet, authorizationConsume, authorizationList, authorizationDelete string

	// oid4vc_wallet_grants: walletflow.GrantStore.
	grantUpsert, grantGet, grantGetForUpdate, grantUpdate, grantList, grantDelete string

	// oid4vc_wallet_deferred: walletflow.DeferredStore.
	deferredUpsert, deferredList, deferredDelete string

	// oid4vc_wallet_keys: KeyStore.
	keyInsert, keyGet, keyDelete string

	// oid4vc_status_indices: statuslist.IndexStore.
	statusIndexReserve, statusIndexCount, statusIndexSet, statusIndexGet, statusIndexList             string
	statusIndexDeleteBatch, statusIndexDeleteCount, statusIndexDeleteVersion, statusIndexDeleteTokens string

	// oid4vc_status_list_tokens and oid4vc_status_list_versions: statuslist.TokenStore.
	statusTokenHead, statusTokenGet, statusTokenClaim, statusTokenPut, statusTokenRelease string

	// oid4vc_walletprovider_instances: walletprovider.InstanceStore.
	wpRegistrationKeyExists, wpInstanceKeyExists                                          string
	wpInstanceInsert, wpInstanceGet, wpInstanceUpdate, wpInstanceRevision, wpInstanceList string
	wpPeriodInsert, wpPeriodGet, wpRuleInsert, wpRuleDelete, wpRuleMatch                  string

	// oid4vc_walletprovider_instance_keys: walletprovider.InstanceKeyStore.
	wpInstanceKeyInsert, wpInstanceKeyGet, wpInstanceKeyUpdate, wpInstanceKeyRevision, wpInstanceKeyList string
	wpInstanceKeySweep, wpInstanceKeyNoRetain                                                            string

	wpSecretGet, wpSecretInsert, wpRegistrationReserve, wpRegistrationRelease, wpInstanceRetire, wpInstanceKeyPrune string

	// oid4vc_walletprovider_challenges: walletprovider.ChallengeStore.
	wpChallengeInsert, wpChallengeConsume, wpChallengeSweep string

	// oid4vc_schema_migrations: Migrate and CheckSchema.
	migrationsCreate, migrationApplied, migrationRecord, migrationVersions string
}
