package sqlstore

import "strings"

// postgresQueries uses the backend login's default schema.
var postgresQueries = newPostgresQueries("")

// tableName qualifies a fixed store table with the schema New validated.
// Logical table names used as sealing associated data stay independent of it.
func tableName(schema, table string) string {
	if schema == "" {
		return "oid4vc_" + table
	}
	return `"` + strings.ReplaceAll(schema, `"`, `""`) + `".oid4vc_` + table
}

func newPostgresQueries(schema string) queries {
	table := func(name string) string { return tableName(schema, name) }
	return queries{ //nolint:gosec // G101: fields such as keyGet contain statements.
		sealBudgetReserve:        "INSERT INTO " + table("seal_budgets") + " AS budget (id, reserved) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET reserved = budget.reserved + excluded.reserved WHERE budget.reserved <= $3",
		sealBudgetGet:            "SELECT reserved FROM " + table("seal_budgets") + " WHERE id = $1",
		nonceInsert:              "INSERT INTO " + table("issuer_nonces") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4)",
		nonceSpend:               "INSERT INTO " + table("issuer_nonces") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
		nonceConsumeOwned:        "DELETE FROM " + table("issuer_nonces") + " WHERE id = $1 AND owner = $2 RETURNING record",
		nonceSweep:               "DELETE FROM " + table("issuer_nonces") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("issuer_nonces") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		pacInsert:                "INSERT INTO " + table("issuer_pre_authorized_codes") + " (id, owner, sweep_after, record, tx_code_hash) VALUES ($1, $2, $3, $4, $5)",
		pacSelectForConsume:      "SELECT tx_code_hash, wrong_attempts, record FROM " + table("issuer_pre_authorized_codes") + " WHERE id = $1 FOR UPDATE",
		pacSetAttempts:           "UPDATE " + table("issuer_pre_authorized_codes") + " SET wrong_attempts = $1 WHERE id = $2",
		pacDelete:                "DELETE FROM " + table("issuer_pre_authorized_codes") + " WHERE id = $1",
		pacSweep:                 "DELETE FROM " + table("issuer_pre_authorized_codes") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("issuer_pre_authorized_codes") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		deferredTxInsert:         "INSERT INTO " + table("issuer_deferred_transactions") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4)",
		deferredTxGet:            "SELECT record FROM " + table("issuer_deferred_transactions") + " WHERE id = $1",
		deferredTxGetForUpdate:   "SELECT record FROM " + table("issuer_deferred_transactions") + " WHERE id = $1 FOR UPDATE",
		deferredTxUpdate:         "UPDATE " + table("issuer_deferred_transactions") + " SET owner = $1, sweep_after = $2, record = $3 WHERE id = $4",
		deferredTxDelete:         "DELETE FROM " + table("issuer_deferred_transactions") + " WHERE id = $1",
		deferredTxSweep:          "DELETE FROM " + table("issuer_deferred_transactions") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("issuer_deferred_transactions") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		notificationInsert:       "INSERT INTO " + table("issuer_notifications") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4)",
		notificationGet:          "SELECT record FROM " + table("issuer_notifications") + " WHERE id = $1",
		notificationSweep:        "DELETE FROM " + table("issuer_notifications") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("issuer_notifications") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		offerInsert:              "INSERT INTO " + table("issuer_credential_offers") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4)",
		offerGet:                 "SELECT record FROM " + table("issuer_credential_offers") + " WHERE id = $1",
		offerSweep:               "DELETE FROM " + table("issuer_credential_offers") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("issuer_credential_offers") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		txInsert:                 "INSERT INTO " + table("verifier_transactions") + " (id, owner, sweep_after, record, key_id, response_code_hash) VALUES ($1, $2, $3, $4, $5, $6)",
		txGet:                    "SELECT record FROM " + table("verifier_transactions") + " WHERE id = $1",
		txGetForUpdate:           "SELECT record FROM " + table("verifier_transactions") + " WHERE id = $1 FOR UPDATE",
		txUpdate:                 "UPDATE " + table("verifier_transactions") + " SET owner = $1, sweep_after = $2, record = $3, key_id = $4, response_code_hash = $5 WHERE id = $6",
		txIDByKeyID:              "SELECT id FROM " + table("verifier_transactions") + " WHERE key_id = $1 AND key_id <> ''",
		txIDByResponseCode:       "SELECT id FROM " + table("verifier_transactions") + " WHERE response_code_hash = $1 AND response_code_hash <> ''",
		txSweep:                  "DELETE FROM " + table("verifier_transactions") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("verifier_transactions") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		credentialUpsert:         "INSERT INTO " + table("wallet_credentials") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET owner = excluded.owner, sweep_after = excluded.sweep_after, record = excluded.record",
		credentialGet:            "SELECT record FROM " + table("wallet_credentials") + " WHERE id = $1",
		credentialGetForUpdate:   "SELECT record FROM " + table("wallet_credentials") + " WHERE id = $1 FOR UPDATE",
		credentialUpdate:         "UPDATE " + table("wallet_credentials") + " SET owner = $1, sweep_after = $2, record = $3 WHERE id = $4",
		credentialList:           "SELECT id, record FROM " + table("wallet_credentials") + " ORDER BY id",
		credentialDelete:         "DELETE FROM " + table("wallet_credentials") + " WHERE id = $1",
		authorizationUpsert:      "INSERT INTO " + table("wallet_authorizations") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET owner = excluded.owner, sweep_after = excluded.sweep_after, record = excluded.record",
		authorizationGet:         "SELECT record FROM " + table("wallet_authorizations") + " WHERE id = $1",
		authorizationConsume:     "DELETE FROM " + table("wallet_authorizations") + " WHERE id = $1 RETURNING record",
		authorizationList:        "SELECT id, record FROM " + table("wallet_authorizations") + " ORDER BY id",
		authorizationDelete:      "DELETE FROM " + table("wallet_authorizations") + " WHERE id = $1",
		grantUpsert:              "INSERT INTO " + table("wallet_grants") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET owner = excluded.owner, sweep_after = excluded.sweep_after, record = excluded.record",
		grantGet:                 "SELECT record FROM " + table("wallet_grants") + " WHERE id = $1",
		grantGetForUpdate:        "SELECT record FROM " + table("wallet_grants") + " WHERE id = $1 FOR UPDATE",
		grantUpdate:              "UPDATE " + table("wallet_grants") + " SET owner = $1, sweep_after = $2, record = $3 WHERE id = $4",
		grantList:                "SELECT id, record FROM " + table("wallet_grants") + " ORDER BY id",
		grantDelete:              "DELETE FROM " + table("wallet_grants") + " WHERE id = $1",
		deferredUpsert:           "INSERT INTO " + table("wallet_deferred") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET owner = excluded.owner, sweep_after = excluded.sweep_after, record = excluded.record",
		deferredList:             "SELECT id, record FROM " + table("wallet_deferred") + " ORDER BY id",
		deferredDelete:           "DELETE FROM " + table("wallet_deferred") + " WHERE id = $1",
		keyInsert:                "INSERT INTO " + table("wallet_keys") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4)",
		keyGet:                   "SELECT record FROM " + table("wallet_keys") + " WHERE id = $1",
		keyDelete:                "DELETE FROM " + table("wallet_keys") + " WHERE id = $1",
		statusIndexReserve:       "INSERT INTO " + table("status_indices") + " (uri, idx) VALUES ($1, $2) ON CONFLICT (uri, idx) DO NOTHING",
		statusIndexCount:         "SELECT CAST(COALESCE(SUM(reserved), 0) AS BIGINT) FROM " + table("status_list_count_shards") + " WHERE uri = $1",
		statusIndexSet:           "UPDATE " + table("status_indices") + " SET status = $1 WHERE uri = $2 AND idx = $3",
		statusIndexGet:           "SELECT status FROM " + table("status_indices") + " WHERE uri = $1 AND idx = $2",
		statusIndexList:          "SELECT idx, status FROM " + table("status_indices") + " WHERE uri = $1 AND status <> 0 UNION ALL SELECT idx, status FROM " + table("status_indices") + " WHERE uri = $2 AND idx >= $3 AND status = 0",
		statusIndexDeleteBatch:   "DELETE FROM " + table("status_indices") + " WHERE uri = $1 AND idx <= (SELECT MAX(idx) FROM (SELECT idx FROM " + table("status_indices") + " WHERE uri = $2 ORDER BY idx LIMIT $3) AS batch)",
		statusIndexDeleteCount:   "DELETE FROM " + table("status_list_count_shards") + " WHERE uri = $1",
		statusIndexDeleteVersion: "DELETE FROM " + table("status_list_versions") + " WHERE uri = $1",
		statusIndexDeleteTokens:  "DELETE FROM " + table("status_list_tokens") + " WHERE uri = $1",
		statusTokenHead:          "SELECT COALESCE((SELECT version FROM " + table("status_list_versions") + " WHERE uri = $1), 0), t.version, t.signed_at, t.exp, t.signer FROM (SELECT 1) AS one LEFT JOIN " + table("status_list_tokens") + " t ON t.uri = $2 AND t.form = $3 AND t.token IS NOT NULL",
		statusTokenGet:           "SELECT token, version, signed_at, exp, signer FROM " + table("status_list_tokens") + " WHERE uri = $1 AND form = $2 AND token IS NOT NULL",
		statusTokenClaim:         "INSERT INTO " + table("status_list_tokens") + " (uri, form, lease_holder, lease_until) VALUES ($1, $2, $3, $4) ON CONFLICT (uri, form) DO UPDATE SET lease_holder = excluded.lease_holder, lease_until = excluded.lease_until WHERE oid4vc_status_list_tokens.lease_holder IS NULL OR oid4vc_status_list_tokens.lease_until <= $5 OR oid4vc_status_list_tokens.lease_holder = excluded.lease_holder",
		statusTokenPut:           "INSERT INTO " + table("status_list_tokens") + " (uri, form, token, version, signed_at, exp, signer) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (uri, form) DO UPDATE SET token = excluded.token, version = excluded.version, signed_at = excluded.signed_at, exp = excluded.exp, signer = excluded.signer WHERE oid4vc_status_list_tokens.token IS NULL OR oid4vc_status_list_tokens.version < excluded.version OR (oid4vc_status_list_tokens.version = excluded.version AND oid4vc_status_list_tokens.signed_at < excluded.signed_at)",
		statusTokenRelease:       "UPDATE " + table("status_list_tokens") + " SET lease_holder = NULL, lease_until = 0 WHERE uri = $1 AND form = $2 AND lease_holder = $3",
		wpSecretGet:              "SELECT record FROM " + table("walletprovider_registration_secret") + " WHERE id = $1",
		wpSecretInsert:           "INSERT INTO " + table("walletprovider_registration_secret") + " (id, record) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM " + table("walletprovider_registrations") + ") ON CONFLICT DO NOTHING",
		wpRegistrationReserve:    "INSERT INTO " + table("walletprovider_registrations") + " (digest) VALUES ($1) ON CONFLICT DO NOTHING",
		wpRegistrationRelease:    "DELETE FROM " + table("walletprovider_registrations") + " WHERE digest = $1",
		wpInstanceRetire:         "DELETE FROM " + table("walletprovider_instances") + " WHERE id = $1 AND revision = $2",
		wpInstanceKeyPrune:       "DELETE FROM " + table("walletprovider_instance_keys") + " WHERE instance_id = $1 AND sweep_after < $2",
		wpRegistrationKeyExists:  "SELECT EXISTS (SELECT 1 FROM " + table("walletprovider_instances") + " WHERE key_thumbprint = $1)",
		wpInstanceKeyExists:      "SELECT EXISTS (SELECT 1 FROM " + table("walletprovider_instance_keys") + " WHERE id = $1)",
		wpInstanceInsert:         "INSERT INTO " + table("walletprovider_instances") + " (id, owner, sweep_after, record, key_thumbprint, revision, credential_id) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
		wpInstanceGet:            "SELECT record FROM " + table("walletprovider_instances") + " WHERE id = $1",
		wpInstanceUpdate:         "UPDATE " + table("walletprovider_instances") + " SET sweep_after = $1, record = $2, revision = $3 WHERE id = $4 AND revision = $5 AND key_thumbprint = $6 AND credential_id IS NOT DISTINCT FROM $7",
		wpInstanceRevision:       "SELECT revision, key_thumbprint FROM " + table("walletprovider_instances") + " WHERE id = $1",
		wpInstanceList:           "SELECT id, record FROM " + table("walletprovider_instances") + " WHERE id > $1 ORDER BY id LIMIT $2",
		wpPeriodInsert:           "INSERT INTO " + table("walletprovider_status_periods") + " (base_uri, period_seconds) VALUES ($1, $2) ON CONFLICT (base_uri) DO NOTHING",
		wpPeriodGet:              "SELECT period_seconds FROM " + table("walletprovider_status_periods") + " WHERE base_uri = $1",
		wpRuleInsert:             "INSERT INTO " + table("walletprovider_revocation_rules") + " (provider, evidence_kind, app_id, app_version) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
		wpRuleDelete:             "DELETE FROM " + table("walletprovider_revocation_rules") + " WHERE provider = $1 AND evidence_kind = $2 AND app_id = $3 AND app_version = $4",
		wpRuleMatch:              "SELECT EXISTS (SELECT 1 FROM " + table("walletprovider_revocation_rules") + " WHERE provider = $1 AND evidence_kind = $2 AND (app_id = '' OR app_id = $3) AND (app_version = '' OR app_version = $4))",
		wpInstanceKeyInsert:      "INSERT INTO " + table("walletprovider_instance_keys") + " (id, owner, sweep_after, record, instance_id, revision) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING",
		wpInstanceKeyGet:         "SELECT record FROM " + table("walletprovider_instance_keys") + " WHERE id = $1",
		wpInstanceKeyUpdate:      "UPDATE " + table("walletprovider_instance_keys") + " SET sweep_after = $1, record = $2, revision = $3 WHERE id = $4 AND revision = $5 AND instance_id = $6",
		wpInstanceKeyRevision:    "SELECT revision, instance_id FROM " + table("walletprovider_instance_keys") + " WHERE id = $1",
		wpInstanceKeyList:        "SELECT id, record FROM " + table("walletprovider_instance_keys") + " WHERE instance_id = $1 AND id > $2 ORDER BY id LIMIT $3",
		wpInstanceKeyNoRetain:    "SELECT id, record FROM " + table("walletprovider_instance_keys") + " WHERE sweep_after IS NULL AND id > $1 ORDER BY id LIMIT $2",
		wpInstanceKeySweep:       "DELETE FROM " + table("walletprovider_instance_keys") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("walletprovider_instance_keys") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		wpChallengeInsert:        "INSERT INTO " + table("walletprovider_challenges") + " (id, owner, sweep_after, record) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
		wpChallengeConsume:       "DELETE FROM " + table("walletprovider_challenges") + " WHERE id = $1 RETURNING record",
		wpChallengeSweep:         "DELETE FROM " + table("walletprovider_challenges") + " WHERE sweep_after < $1 AND sweep_after <= COALESCE((SELECT sweep_after FROM " + table("walletprovider_challenges") + " WHERE sweep_after < $2 ORDER BY sweep_after LIMIT 1 OFFSET $3), $4)",
		migrationsCreate:         "CREATE TABLE IF NOT EXISTS " + table("schema_migrations") + " (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at BIGINT NOT NULL)",
		migrationApplied:         "SELECT 1 FROM " + table("schema_migrations") + " WHERE version = $1",
		migrationRecord:          "INSERT INTO " + table("schema_migrations") + " (version, name, applied_at) VALUES ($1, $2, $3)",
		migrationVersions:        "SELECT version FROM " + table("schema_migrations"),
	}
}

// postgresLegacyMigrationLock is the transaction advisory lock
// earlier releases took, exclusively, to serialize Migrates in every
// schema of the database: its key "oid4vcgo" as a big-endian int64.
// Migrate now holds it shared, before postgresMigrationLock, so a
// Migrate of an earlier release, during a rolling upgrade, still waits
// for this one's and holds it off, while two of this release's never
// wait for each other on it.
const postgresLegacyMigrationLock = "SELECT pg_catalog.pg_advisory_xact_lock_shared(8028057987251922799)"

// postgresMigrationLock serializes concurrent Migrates of one schema:
// a transaction advisory lock, its keys "migr" as a big-endian int32
// and a hash of the schema’s name. Migrate pins current_schema() to
// Options.Schema when configured, before taking this lock. Advisory locks are per database, so the schema's name keeps
// Migrates of different schemas of one database from waiting for each
// other (but for the hash's collisions, which only make them wait).
const postgresMigrationLock = "SELECT pg_catalog.pg_advisory_xact_lock(1835624306, pg_catalog.hashtext(COALESCE(pg_catalog.current_schema(), '')))"

// postgresSweepLock is Sweep's lock on the schema it sweeps: a
// transaction advisory lock, tried rather than waited for, its keys
// "swee" as a big-endian int32 and a hash of the schema's name.
// Advisory locks are per database, so the schema's name keeps
// deployments in different schemas of one database from stopping each
// other's sweeps; the two-key form keeps it apart from
// postgresLegacyMigrationLock's one key, from postgresMigrationLock's
// first, and from FAPIgo sqlstore's.
const postgresSweepLock = "SELECT pg_catalog.pg_try_advisory_xact_lock(1937204581, pg_catalog.hashtext(COALESCE(NULLIF($1::text, ''), pg_catalog.current_schema()::text, '')))"

// postgresKeyRoleLock serializes competing key roles for one tenant. Seed
// the thumbprint hash with the physical table OID so explicit and default
// schemas resolving to the same store share its lock.
const postgresKeyRoleLock = "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, $2::pg_catalog.regclass::pg_catalog.oid::pg_catalog.int8))"
