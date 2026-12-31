# Deploying OID4VCgo

What a production deployment that runs several replicas on PostgreSQL
configures, role by role: the Credential Issuer, the Verifier and the
Wallet Provider. Each item names the field, the scheduled job or the
migration, and where its reference documentation is. The package
documentation stays the reference; this page is the checklist. The
[executable production examples](sqlstore/example_production_test.go) wire
a Credential Issuer and its Authorization Server, a Verifier, a Wallet
and a Wallet Provider to SQLite. Run them from `sqlstore/` with
`go test -run '^ExampleDB_production' -v`.

[`examples/passport-vdc`](examples/passport-vdc) runs every role as one
process and isn't a deployment template: its README's "One process
each, not a deployment template" says what it does differently.

## FIPS builds

CI builds the root, mobile, SQL store and passport example with Go 1.27.5 and
each of `GOFIPS140=v1.0.0` and `v1.26.0`. Select the module at build time.
Use `GODEBUG=fips140=on` for the deployed binary and `fips140=only` to
test the feature paths your deployment needs. Review the selected module's
validation status and supported operating environment.
[Go FIPS configuration](https://go.dev/doc/security/fips140)

| Feature | Evidence and deployment scope |
| --- | --- |
| Sealed records | AES-256-GCM draws its nonce inside the module. The checks open a saved legacy record and exercise SQLite records and key rotation. |
| JWE | The AES-GCM content cipher uses a module-generated nonce. CI exercises the OpenID4VP example, the RFC 7518 Appendix C vector and wallet and verifier response handling. ECDH-ES still uses a library Concat KDF outside the module. Exclude this path where every service must be validated. |
| mdoc proximity | Session key derivation uses standard-library HKDF. X448 uses CIRCL and is refused in approved-only mode. The ISO counter IV is required on the wire and the Go AES-GCM operation rejects it in only mode. Exclude proximity sessions from approved-only deployments. |
| Annex C HPKE | With v1.0.0 the Go HPKE path uses external-IV AES-GCM. CI checks the independent Multipaz response with v1.26.0. Evaluate the selected module and its operating environment for the intended deployment. |

## Rotating an mdoc issuing authority

Build the mdoc reader's roots with `mdoc.NewIACARootPool` when an IACA
certifies its new key under its existing name. Supply the configured roots
to the mdoc issuer resolver, proximity reader, reader-authentication verifier
and the status or identifier list checker as applicable. The pool applies
the configured anchor's path length to ordinary intermediate CAs. A
same-name key rollover retains the complete signed path for verification
and revocation checks. Existing custom root pools keep their own constraints.

| Documents in circulation | Publication during the overlap |
|---|---|
| Signed under the old IACA, with no explicit list certificate in the MSO | Keep serving a list whose signer verifies through that IACA. A new list signer can present its issuing authority's same-name link signed by the old key. |
| Signed under the new IACA | Distribute the new root before issuing these documents. Keep the old root available while older documents and reader certificates remain valid. |
| MSO explicitly names a list certificate | Keep a valid path to that named trust point for the lifetime of the document. |

Install the old and new revocation information before switching list signers.
Where the CAs share a name, configure the CRL checker for the two issuers and
test both generations of documents with both list formats. Installing a new
root alone does not authorize its list signer for documents bound to the old
IACA. For a change of CA name or a deployment with custom anchor restrictions,
keep a signer directly certified by the old IACA for its outstanding documents.

## Every role: the database

- [ ] **One `sqlstore.DB` per process** over one `*sql.DB`
  (`sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: …})`).
- [ ] **Isolate tenants behind a PostgreSQL pooler.** Give each tenant its
  own database or backend login role with its own schema as the role's
  default `search_path`. Verify that PgBouncer allocates a distinct
  (database, backend role) pool to each tenant. A forced shared backend
  user defeats role separation. On PostgreSQL 13–17, transaction pooling
  with one shared role and tenant selection by DSN `search_path` or
  `options` can send reads and writes to another tenant. Parameter tracking,
  startup-parameter suppression and session pooling do not establish this
  boundary. Use database or role isolation on PostgreSQL 18 as well.
  Set the OID4VCgo store’s `Options.Schema` to its existing tenant schema.
  With FAPIgo sqlstore v0.13.1 or later, set its `Options.Schema` on each
  Authorization Server and resource server store that uses that tenant’s schema.
- [ ] **Bind SQL-backed client registrations to the Authorization Server.**
  Set `fapisqlstore.Options.ClientIssuer` to its exact issuer on every
  provisioning, client lookup and client key lookup handle. For an existing
  registry, migrate and verify row ownership before enabling the option.
  [Registry cutover](UPGRADING.md#authorization-servers-and-wallets-after-v0950)
- [ ] **Verify the pool cutover before restoring traffic.** Remove tenant
  `search_path` overrides from client DSNs, including those passed in
  `options`. PostgreSQL reads a role's default at login. If you reuse a
  login after changing its default, keep application traffic stopped and
  drain its old backend connections (PgBouncer's `PAUSE` on the affected
  database waits for them to close, then `RESUME` allows fresh connections).
  Through each tenant's application pool, run
  `SELECT current_database(), session_user, current_schema()` and check
  all three values against that tenant's configuration.
- [ ] **Recover earlier shared-pool deployments.** Treat prior misrouting
  as an incident. Stop affected traffic and preserve the database and an
  independent tenant inventory. Through isolated connections, reconcile
  each issuer's status-list reservations against independent issuance
  records, including credentials already live when the exposure began.
  Restore missing reservations and reapply missed status changes while
  traffic is stopped. After replay, mark any list URI and index shared by
  independently revocable credentials INVALID. Keep that entry INVALID
  until every credential using it has expired. Reissue each credential
  that should still be valid at a freshly reserved index. Verify the old
  and replacement entries in the signed lists served to relying parties
  before reopening issuance.
  Reconcile the Authorization Server's successful issuances with its own
  client registrations and reapply missed grant and token revocations.
  Revoke grants and tokens issued under the wrong registration and verify
  rejection at the resource servers. Attribute sealed records to their
  owners from the independent inventory before binding or repairing them.
  A record in the wrong schema can still decrypt under a shared key.
- [ ] **Migrate first, then roll out.** Use a direct PostgreSQL connection
  for the intended tenant. Run `db.Migrate(ctx)` once, from
  one process (a deployment step, say), before the first replica of a
  new release starts: one `Migrate` applies every pending migration in
  order (on PostgreSQL under an advisory lock, so two at once wait).
  Replicas then call `db.CheckSchema(ctx)` at start, which fails while
  the schema is behind. Check the migration notes in [UPGRADING.md](UPGRADING.md),
  the [sqlstore README's version table](sqlstore/README.md#versions) for
  the migrations each sqlstore release expects,
  and the [rollback procedure](#rolling-back-a-sqlstore-deployment).
- [ ] **Persist both wallet issuance outcomes.** Production wallets that
  receive credentials need durable `Dependencies.Credentials` and
  `Dependencies.Deferred`, even without redirects or refresh tokens.
  Reopen the stores after a restart and verify that an issued credential
  is available and a deferred transaction can still be polled.
  `Config.UnsealedStores` leaves these checks in force.
- [ ] **Seal records at rest.** Configure `Options.Sealer` for issuer,
  walletflow and Wallet Provider payloads. The verifier's
  `TransactionCodec` seals its response decryption key and verified claims.
  To keep that key out of the process and the store altogether, set
  `TransactionsConfig.ResponseKeys` to an HSM or key service adapter
  (see [Verifier response keys in a key service](#verifier-response-keys-in-a-key-service)).
  Routing and lifecycle fields stay readable. The response-code hash and
  last error are unprotected, so keep personal data out of refusal messages.
  See [SQL record protection](sqlstore/README.md)
  for field bindings and key rotation. Outside development, `walletflow.New`
  requires sealed stores unless `Config.UnsealedStores` is set. Keep the key in a
  secret manager or KMS, never in the database. An AES-GCM key seals about
  2^32 records safely: rotate before then with fapigo/sqlstore's
  `RotatingSealer`, which seals with its first sealer and opens with
  any. **Rotate in two phases**, so no replica reads a record sealed
  under a key it doesn't hold: first deploy `RotatingSealer(old, new)`
  everywhere (new opened, not yet used), then `RotatingSealer(new,
  old)` (new used). Before retiring the old key, rekey long-lived wallet and
  provider records per tenant, verify a fresh inventory using the new key
  alone, and test a restore. Account for each codec and backup that shares
  the key. SQL-backed seal budgets can meter a key across replicas.
  See the [SQL key rotation procedure](sqlstore/README.md#rotating-sealing-keys).
  **Several tenants under one key** (a
  schema or SQLite file each, as a server keeping many users' wallets
  does): give each tenant's `DB` its own `Options.SealContext`, a
  stable tenant ID, never the schema's or file's name, or each tenant
  a key of its own. Without one, a record copied into the same table
  of another tenant's schema opens there: a database writer can move
  one user's holder keys, credentials and refresh tokens into another
  user's wallet. Records originally sealed without a context can be
  migrated in place.

  1. Back up each tenant's schema or SQLite file. Configure every process
     using it with the tenant's `SealContext` and `Options.ReadWithoutSealContext`
     so each new record is sealed with that tenant's context.
  2. Before binding, match every legacy row's table and ID to independent
     evidence of its owner, such as the original wallet or issuance
     inventory. A backup taken after misrouting can contain another
     tenant's rows. Quarantine disputed rows outside the migration set,
     or defer that tenant's migration until ownership is established.
  3. On the verified tenant connection, run `db.Migrate(ctx)` with the tenant’s
     `SealContext` to enroll its sealed marker. With `ReadWithoutSealContext`
     enabled, run `db.BindRecords(ctx)` on that direct connection. Repeat the
     pass after the last legacy writer stops. Run `db.CheckRecords(ctx)`.
     Tenant administrators can use `db.CheckRecordIDs(ctx, visit)` to identify
     rows behind a nonzero count and compare their IDs to the independent
     inventory. Keep the IDs in restricted recovery records. Verify the migrated
     records against the inventory using a store handle with the tenant's
     context and `ReadWithoutSealContext` disabled. Then disable the
     fallback on all replicas.

  Earlier backups still hold records in the old format. Investigate any
  newly observed legacy row after the migration against the inventory before
  opening another migration window.

  A tenant sealed in its context from the first write already has bound records.
  sqlstore's doc ("Secrets at rest") has the details.
- [ ] Check the writer DSN with `DB.CheckDurability(ctx)`. Configure SQLite
  WAL with `synchronous=FULL` on every connection, or PostgreSQL with `fsync=on`
  and `synchronous_commit=on`. For a custom KMS adapter, call
  `sealing.CheckSealer(ctx, sealer)` with a startup deadline to check that
  the deployed key opens a record only with its original additional data.
  The probe uses disposable data and makes real calls to the provider.
- [ ] **Rehearse recovery from a restore or lossy failover.** Before serving
  again, move allocation to new status-list URIs. Keep the old lists available
  for status checks and updates. Replay reservations and status changes since
  the restore point from a journal kept outside the database, including Wallet
  Provider suspensions and revocations. Invalidate outstanding offers, codes,
  deferred transactions and challenges or wait for their lifetimes to elapse.
  Where automatic failover must preserve commits, use synchronous replication.
- [ ] **Size the connection pool.** On every replica set
  `sqlDB.SetMaxOpenConns(n)` and `sqlDB.SetMaxIdleConns(n)` to the same
  `n`, with `SetConnMaxLifetime(30 * time.Minute)` and
  `SetConnMaxIdleTime(5 * time.Minute)`: `database/sql` keeps only 2
  idle connections by default, so under load most connections close
  as they're handed back and are opened again, which FAPIgo measured
  as cutting logins from 214 to 47 a second. Keep `n` × replicas, plus
  headroom, below the server's `max_connections` (less what other
  clients use), or use PgBouncer with the tenant isolation above.
  With pgx, `default_query_exec_mode=exec` avoids named prepared statements. When OID4VCgo's and
  FAPIgo's stores share one `*sql.DB`, as in sqlstore's doc, one pool
  serves both; count each separate pool otherwise. sqlstore's
  doc ("Production") covers pool sizing.
- [ ] **Sweep from every instance.** `db.Sweep(ctx, time.Now())` deletes,
  in bounded batches, what has expired: the issuer's nonces,
  pre-authorized codes, credential offers, deferred transactions and
  notifications, the verifier's transactions, the Wallet Provider's
  challenges, and its instance keys past their `RetainUntil`. Run it
  periodically (every few minutes) from every instance, so no one
  process has to: on PostgreSQL, a run that finds another sweeping the
  same schema stops at once.
- [ ] **Rate-limit unauthenticated endpoints** in front of the
  service: the Nonce Endpoint and the Credential Offer endpoints, the
  Wallet Provider's challenge and registration endpoints
  (`walletprovider.ChallengePath`, `InstancesPath`). Each writes a
  row, and each sealed row spends the Sealer key's budget. Parsing a
  body, up to `MaxRequestBytes` (256 KiB) and refused at 128 + 64 ×
  `Policy.MaxKeys` JSON tokens, costs about 2 ms of CPU for one of
  that size holding one string, and under 0.5 ms for one padded with
  small tokens or members, before the challenge is looked up. The
  Verifier's request_uri (`RequestObjectHandler`) too: each fetch
  reads a row, and every request_uri POST signs a Request Object (a
  billed call with a KMS-backed signer), as does every GET of a
  request whose sealed record an earlier release wrote.
- [ ] **Server timeouts.** The handlers bound each body's size, not
  how long it takes to arrive, and Go's `http.Server` has no read or
  write timeout by default: a client trickling a body holds a
  goroutine, a connection and, on a Verifier, a slot of the response
  handlers' concurrency cap below, for as long as it likes. Set
  `ReadHeaderTimeout` (10 s, say), `ReadTimeout` (30 s; or a shorter
  per-handler read deadline with `http.ResponseController`),
  `WriteTimeout` (long enough for the outbound fetches a request may
  make before it's answered: status lists, CRLs, metadata), `IdleTimeout`
  and `MaxHeaderBytes` (64 KiB leaves room for a Client Attestation
  with its certificate chain and a DPoP proof). Or terminate at a proxy
  that buffers each request body before forwarding it. Either way,
  apply a concurrency cap to requests whose body has been read, so slow
  senders don't hold its slots.

### Rolling back a sqlstore deployment

Before upgrading, record the running binary and schema versions and check
the migration notes for every version you will cross: [UPGRADING.md](UPGRADING.md)
and the [sqlstore README's version table](sqlstore/README.md#versions),
which lists the migrations each sqlstore release expects. Rehearse on a copy
with representative row counts. On PostgreSQL, `Migrate` commits each
migration separately. Allow for both the wait to acquire its strongest
lock and the time it holds that lock. Set `lock_timeout` on the migration
connection if it should give up waiting. The setting only bounds acquisition.
[PostgreSQL table-level locks](https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-TABLES)
and [lock timeout](https://www.postgresql.org/docs/current/runtime-config-client.html#GUC-LOCK-TIMEOUT).

If a rollout stops, check which migrations committed. Retrying `Migrate`
skips those versions. Roll the application back against the migrated schema
only to a release that can read and write it and the records the new release
has already written. For example, migration 0013 removes the status-count
view used by releases before v0.69.0. Keep every replica at v0.69.0 or later
once 0013 has committed. If recovery requires a database restore, follow the
database recovery procedure above to reconcile reservations and revocations
before reopening traffic.

## Wallet replicas sharing refresh grants

Keep the clocks of wallets sharing a `walletflow.GrantStore` synchronized to well within 15 seconds. A wallet claims a refresh token for two minutes and cancels its outbound redemption 15 seconds before the stored expiry. Time spent preparing the request counts against that lease. If another replica sees the lease expire early, or the authorization server processes a request after cancellation, overlapping redemptions can cause a rotating refresh-token family to be revoked and the holder to need a new authorization.

## HTTP deployment

### Production assurance by role

For HAIP issuers that require key storage or user authentication levels, use
`haip.IssuerProfile{CheckProofTypeLevels: true}`. This checks each credential
configuration across all proof choices the wallet can make. Offering an
ordinary JWT proof alongside an attested proof allows a wallet to use the
ordinary proof when neither specifies levels.


| Component | Setting at deployment | What the implementation checks |
|---|---|---|
| Credential Issuer | Select `issuer.AssuranceProduction` and configure the required proof, nonce, storage and offer policies in the Credential Issuer checklist below. | Issuer startup checks the deployment dependencies, an `audittrail.Recorder` in `Dependencies.Audit` among them. Offer creation also requires the caller’s explicit transaction-code choice. |
| Wallet | Select `wallet.AssuranceProduction`. Leave `Dependencies.Clock` (an `oid4vci.Clock`) unset to use system time. | Proofs, authorization requests, metadata and the Key Binding JWTs `Respond` signs use a current clock. A supplied clock must be within one minute of the host unless `AllowClockOffset` is set for a deliberately corrected source. |
| Verifier | Select `verifier.AssuranceProduction` and configure HTTPS origins for browser presentation. Leave `Dependencies.Clock` unset to use system time. | `NewTransactions` requires an `audittrail.Recorder` in `TransactionsConfig.Audit`. The verification clock is `Dependencies.Clock`, host time when unset; a per-call `Clock` (`VerifyResponseRequest`, `TransactionsConfig.Verify`) overrides it. `New`, transaction setup and verification check that a supplied clock is within one minute of the host. Set `Config.AllowClockOffset` only for a deliberately corrected clock. `MaxClockSkew` separately controls credential validity tolerance. The status checker reads the Verifier's clock unless its own `Options.Clock` is set; its cache expires entries by its own `CacheOptions.Clock`, since one cache may serve several roles. A managed offset for those clocks requires `StatusPolicy.AllowClockOffset`. |
| Relying party status checks | Configure the allowed hosts and their TLS roots, a shared cache, the maximum signed list age and the list signer's revocation policy. | The status fetcher checks its effective transport. Private CA pools are supported. Production checks reject disabled certificate validation, TLS versions below 1.2 and weak persisted-cache keys. |
| Wallet Provider | Set `Config.Assurance` explicitly. A readiness check can compare `Provider.Assurance()` with `AssuranceProduction`. Leave `Dependencies.Random` unset for the system cryptographic random source. | An omitted level fails startup. Production requires an `audittrail.Recorder` in `Dependencies.Audit`. An explicitly supplied production random source is logged by type. |
| Android evidence | Configure the permitted Android apps and signing certificate digests. Configure a current revocation `StatusSource` and the platform policy's `RequireVerifiedBoot` as appropriate. | Production checks the verifier at startup and logs optional revocation, custom roots or providers, and relaxed software or boot settings. Each accepted verification or stored-evidence recheck without a current list produces a warning. |
| Apple evidence | Configure the permitted apps and use production App Attest credentials. | Production checks the permitted apps at startup and refuses `AllowDevelopment`. |

A readiness check can read `Assurance()` from the issuer, verifier, wallet,
wallet flow or Wallet Provider. Omitting the issuer or verifier random source
selects `crypto/rand.Reader`. The production constructors check the effective
source. The Wallet Provider logs a custom source for operators to review.

Renew the SD-JWT VC issuer and Wallet Provider signing chains before the
first certificate in each chain expires. Configure the renewed chain on
each replica. For SD-JWT VCs the issuer checks its chain before consuming
a proof nonce and again when signing, including deferred credentials. A pending
deferred transaction can be retried after renewal. Wallet Provider
attestation endpoints return HTTP 503 while the chain is outside its
validity period. Signed issuer metadata and JWT and CWT status lists also
check the signing chain before serving a cached response. Install the
renewed metadata handler or list publisher on each replica. Replicas
sharing status lists identify the token by the entire presented chain,
so renewing an intermediate refreshes the token even with the same leaf.

The Swift and Kotlin libraries use the Wallet configuration exposed by the
mobile façade. The evidence verifier checks in the table run on the Wallet
Provider serving those apps. A persistent status cache using a record
authentication key needs at least 32 random bytes. Generate it once and
supply the same value on replicas that read one another’s cache records.

For production wallets, set `VerifierRedirectSchemes` to HTTPS only or add
the specific app schemes of trusted Verifiers. The default permits other
schemes outside the fixed refusal list.

For HAIP issuance, configure the Authorization Server and its TLS terminator
for FAPI 2.0 Security Profile §5.2. Require TLS 1.2 or later and restrict TLS
1.2 cipher suites to BCP 195 (see FAPIgo’s `server.FAPIRWTLSCipherSuites`). Serve authorization and consent pages under
preloaded HSTS. Wrap those pages with FAPIgo's `server.AuthorizationPageHeaders`
and set HSTS at the HTTPS origin. Disable CORS on the authorization endpoint.
Strip incoming forwarding and client-certificate headers at the trusted proxy
before setting any headers the backend trusts. Apply the same TLS and proxy
controls to the Verifier and Wallet Provider. See the
[FAPIgo deployment guide](https://gitlab.com/idfoundry/fapigo/-/blob/main/docs/PRODUCTION_CHECKLIST.md).

### Optional hardening by role

Production assurance requires what every deployment needs, and refuses a
lenient setting unless an opt-out names the consequence. The settings
below stay optional under production: each refuses something the
specifications this library implements let a conforming peer do, so
whether to refuse it is the ecosystem's trust agreement, not this
library's. Each role's checklist says where the setting belongs; this
table says what it refuses and why production doesn't require it.

| Role | Setting | What it refuses | Why production doesn't require it |
|---|---|---|---|
| Credential Issuer | `issuer.Config.RequireCertificateBoundExpiry` | An SD-JWT VC without `exp`, and an SD-JWT VC `exp` or mdoc `validUntil` later than the earliest expiry in its signing chain | SD-JWT VC draft-13 §3.2.2.2 has `exp` OPTIONAL, and HAIP 1.0 §6.1 only RECOMMENDS limiting a credential's validity (by `exp`, `status` or both). An mdoc's validity is already bounded by its document signer leaf by default. |
| Credential Issuer | `issuer.Config.RequireKeyAttestationNonce` | A Key Attestation without a `nonce` in a `jwt` proof | OpenID4VCI 1.0 Appendix D.1 has it OPTIONAL, and a Wallet may obtain Key Attestations in advance (HAIP 1.0 §9.2). The proof carrying it has the `c_nonce` and is signed by an attested key. Without the setting, what the attestation says of the key's storage may be as old as its `exp` allows, so agree a short one with the Wallet Providers. |
| Credential Issuer | `issuer.StatusListAttestationStatus.RequireStatus` | A Key Attestation with neither a `status` nor an EUDI Wallet's `key_storage_status` claim | OpenID4VCI 1.0 Appendix D.1 has `status` OPTIONAL, and HAIP 1.0 §4.5.1 adds no status requirement, so a Wallet Provider that publishes no list issues conforming attestations. Production already requires the decision itself: `Dependencies.AttestationStatus`, or `NoAttestationStatusCheck`. Require status by trust agreement (the checklist's "Agree on attestation status" item). |
| Authorization Server (HAIP) | `haip.WalletAttestationStatusList.RequireStatus` | A Wallet Attestation with neither a `status` nor an EUDI Wallet's `client_status` claim | OpenID4VCI 1.0 Appendix E has `status` OPTIONAL, and HAIP 1.0 §4.4.1 adds no status requirement. fapigo/server already requires the decision under production: `Dependencies.ClientAttestationStatus`, or `server.NoClientAttestationStatusCheck{}`. The same agreement as the Credential Issuer's. |
| Verifier | `verifier.Config.EnforceVPFormatAlgorithms` | A presentation whose issuer or holder signature uses an algorithm outside the lists this Verifier advertises in `vp_formats_supported` | OpenID4VP 1.0 Appendix B.2.2 and B.3.4 have the algorithm lists OPTIONAL, and §8.6's validation doesn't compare a presentation against them. Without it, a presentation signed with any algorithm this library verifies is accepted; HAIP 1.0 §7 requires only that ES256 be among them. |
| Verifier | `verifier.StatusPolicy.RequireReference` | A credential with no status reference | A per-type policy: HAIP 1.0 §6.1 lets an Issuer limit a credential's validity by `exp` alone, so a type issued without a status list is conforming. `ReferenceOptionalWithin` exempts a credential whose signed validity period is short enough. See the Verifier section. |
| Any role refreshing CRLs | `certrevocation.RefresherConfig.RequireHTTPS` (`crl_require_https` in the mobile configuration) | A plain-http distribution point | RFC 5280 §4.2.1.13 names HTTP among a distribution point's URI schemes, and a CRL is signed. What plain http exposes is which of an issuer's still-current lists a first fetch gets, which `Floors` seeded over a trusted channel close (the Verifier checklist's "Certificate revocation" item). The Refresher has no assurance level of its own. |
| Wallet (`walletflow`; `require_issuer_name`, `require_trusted_mdoc_reader` and `require_signed_dcapi_requests` in the mobile configuration) | `Config.RequireIssuerName` | A received SD-JWT VC whose `iss` its signing certificate doesn't name | SD-JWT VC draft-13 §3.5 identifies the Issuer of an `x5c`-signed credential as the end-entity certificate's subject, and §3.2.2.2 has `iss` OPTIONAL, so a credential whose `iss` the certificate doesn't name is conforming. `Config.IssuerRootsByVCT` holds each type to its providers' anchors instead. |
| Wallet | `Config.RequireTrustedMdocReader` | An org-iso-mdoc or in-person request no reader under `MdocReaderRoots` signed | ISO/IEC 18013-5:2021 §9.1.4 makes reader authentication the reader's option, for the in-person request and the ISO/IEC TS 18013-7 Annex C one alike. By default such a request is shown to the holder as an unknown reader, or by its origin, and the holder decides. |
| Wallet | `Config.RequireSignedDCAPIRequests` | An unsigned OpenID4VP request over the Digital Credentials API | HAIP 1.0 §5.2: "The Wallet MUST support unsigned, signed, and multi-signed requests", so a wallet refusing unsigned requests outright isn't a HAIP Wallet. Set it only in an ecosystem where every Verifier is one `VerifierTrust` accepts. |
| Wallet Provider | `walletprovider.PlatformPolicy.RequireVerifiedBoot` | Evidence from a device that didn't boot verified with a locked bootloader, and evidence that reports no boot state | No specification this library implements covers device integrity. `androidkey.Verifier` already refuses an unlocked bootloader or an unverified boot unless its `AllowUntrustedBoot`, which production logs; App Attest reports no boot state, so the flag on the iOS platform policy refuses every iOS instance. Set it on the Android policy where a custom evidence verifier, or `AllowUntrustedBoot`, would otherwise let such evidence through. |

### Clock tolerance

Keep every host's clock synchronized. Where two clocks still differ, each
role allows a date to be slightly in the future, and most refuse one that
has passed, however recently:

| What is checked | Date in the future | Expired |
| --- | --- | --- |
| Credential, by a Verifier or an in-person reader | Refused unless `MaxClockSkew` allows it (`proximity.WithMaxClockSkew` for a reader), up to an hour | The same setting |
| Key Binding JWT `iat`, by a Verifier | The same `MaxClockSkew`, never more than `MaxKeyBindingAge` | `MaxKeyBindingAge` bounds its age |
| Credential, by a wallet receiving it | 1 minute | 1 minute |
| Request Object, by a wallet | 1 minute | 1 minute |
| Status list or identifier list | `VerifyOptions.MaxClockSkew`, 1 minute when zero | Refused |
| CRL | 5 minutes (`certrevocation.CRLClockSkew`) | Refused |
| Signed issuer metadata, by a wallet | 1 minute | Refused |
| Verifier registration, by a wallet | 5 minutes | Refused |
| Key proof or key attestation, by an issuer | `iat`: `Limits.MaxProofAge` without a Nonce Endpoint, else not checked. A key proof's `nbf`: refused | Refused |
| Certificate | Refused | Refused |

FAPIgo checks OAuth tokens and client authentication, with
`Limits.MaxClockSkew` of its own client and server configurations.

Two settings named `MaxClockSkew` differ:

- `verifier.VerifyResponseRequest.MaxClockSkew` widens both ends of a
  credential's validity period. Zero, the default, allows nothing.
- `statuslist.VerifyOptions.MaxClockSkew` and
  `identifierlist.VerifyOptions.MaxClockSkew` only allow a list dated in
  the future. Zero means a minute, and an expired list is refused whatever
  the value.

A Verifier doesn't pass its own setting on to the lists it checks. So with
a `MaxClockSkew` of a minute, it accepts a credential that expired 30
seconds ago and refuses one whose status list did. That is deliberate: an
expired list or CRL may be from before a revocation. Publish each list well
before the last one expires, as `statuslist.Publisher` does by default, so
that a Verifier whose clock runs ahead still finds a current one.

## Credential Issuer

Check every active signing chain for the lead time needed to renew it. If
verifiers check certificates at presentation time, renew at least one
credential lifetime before the first certificate expires. Mount the handler
returned by `iss.MetadataHandler(metadataSigner)` and use that same handler
and each mounted list publisher in the readiness probe. Certificate index
zero is the leaf.

```go
at := time.Now().Add(7 * 24 * time.Hour)
err := errors.Join(
    iss.CheckSigningCertificates(at),
    metadata.CheckSigningCertificate(at),
    jwtList.CheckSigningCertificate(at),
    cwtList.CheckSigningCertificate(at),
)
```

Set `issuer.Config.RequireCertificateBoundExpiry` to require each SD-JWT VC
and mdoc to expire by the earliest expiry in its presented chain. Supply a
rounded SD-JWT VC `exp` or mdoc `validUntil` in both immediate and deferred
issuance. Applications that use `sdjwtvc.RoundedExp` or `mdoc.RoundedValidity`
can choose a whole-day lifetime that ends within the chain's validity.
The issuer refuses an omitted SD-JWT VC expiry or a later expiry
under this policy. With the default settings SD-JWT VC expiry is optional,
and mdoc validity is already bounded by the document signer leaf.

Register `issuer.AuthorizationDetailRARDefinition` on a paired FAPIgo
Authorization Server to check a new request against the credential
configurations offered at this issuer. A configuration can be requested
without an OAuth scope. Previously granted objects can still be read if
the configuration has since been removed. Identify another issuer using
its RFC 9396 `locations` value.

Carry `AuthorizationDetail.AdditionalFields` and
`ClaimsDescription.AdditionalFields` through consent and token issuance.
An application that acts on a profile-specific field must validate and
authorize its meaning. The default consent and token policies require the
extension values to be preserved. They also preserve large JSON integers.
Use each detail's `Type` to select its profile before reading its fields.

- [ ] **Publish Credential Issuer metadata.** Mount `issuer.NewMetadataHandler`
  at `/.well-known/openid-credential-issuer` followed by the path in
  `issuer.Config.Issuer`. For `https://id.example/tenant/`, the wallet
  fetches `/.well-known/openid-credential-issuer/tenant/` and expects
  `credential_issuer` to equal `https://id.example/tenant/`, including
  the trailing slash. An identifier with no path uses the bare well-known
  route. Use `oid4vci.CredentialIssuerMetadataURL` and
  `oid4vci.AuthorizationServerMetadataURL` for the respective routes. Mount
  the returned URL's `EscapedPath()` to preserve escaped tenant identifiers.
  [OpenID4VCI §12.2.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.2)
  If the metadata signer uses a remote service, set its network timeout.
  `issuer.MetadataSigner.MaxStale` allows an existing signature to cover
  a short outage. Choose `Refresh` and `MaxStale` together so their sum
  fits the metadata age your wallets accept. Expired JWTs and expired
  signing chains always require renewal. Set `OnError` to report failed
  refreshes even while the endpoint can still serve the cached signature.
  The handler retries on demand after five seconds, or after `Refresh`
  when that interval is shorter.
- [ ] **Mount the issuer and Authorization Server handlers.** Pair the issuer
  with its FAPIgo server using `iss.AuthorizationServerHandlers(srv)`.
  Mount `Token` at the AS token URL and `Metadata` at its RFC 8414 discovery
  URL. Mount `iss.NonceHandler()` at the advertised nonce URL and
  `iss.CredentialOfferHandler()` under the configured offer path. See the
  [executed issuer example](issuer/example_test.go). For several AS replicas,
  set `server.Config.Assurance` to `server.AssuranceProduction` and
  `server.Config.Deployment` to `server.DeploymentHorizontallyScaled`.
  Give each replica the same signing keys and shared stores. The [HAIP configuration
  example](haip/authorization_server_example_test.go) selects production assurance
  and the replicated topology together. Configure registered
  redirect URIs and the authorization and PAR endpoints even when a client
  uses pre-authorized offers. Give the Credential Endpoint its own
  resource-server DPoP nonce store and pass its issuer as
  `issuer.Dependencies.CredentialDPoPNonces`.

  Register `oid4vci.PreAuthorizedCodeGrantType` in `AdditionalGrantTypes`
  when the issuer has a pre-authorized code store. The handlers publish the
  anonymous-access flag only for the anonymous grant. The HAIP profile uses
  `issuer.VerifiedPreAuthorizedCode{}`. Insert `/.well-known/oauth-authorization-server`
  between the host and the AS identifier's path after removing a trailing
  slash from that path. Configure
  `server.Dependencies.PushedRequestLookup` from the same AS store. Rate-limit
  authorization requests that allocate interaction state, and PAR and token
  requests (including the pre-authorized grant) before expensive verification.
- [ ] **Protect pre-authorized offers.** Send a random Transaction Code over
  a separate authenticated channel. Generate it with `iss.GenerateTxCode(6)`
  and pass it to `CreatePreAuthorizedOfferRequest.TxCode`. Wallet Attestation
  authenticates the client software and leaves the pre-authorized code
  transferable to another eligible installation. If delivery itself
  authenticates the intended recipient and you waive the Transaction Code,
  set `NoTxCode: true` and configure `Limits.MaxNoTxCodeLifetime`, for
  example `5 * time.Minute`. The issuer enforces it when creating the code
  and bounds the published reference by the same deadline. To grant only
  the offered configurations, enable `RequireExactPreAuthorizedGrants`.
  When configurations share a scope, use `CredentialIdentifiers: true`
  and omit the shared scope. Production
  issuers require this choice for verified and anonymous clients. Exclude
  raw offer objects, deep links, references and the Credential Offer Endpoint
  path from application, proxy, CDN, WAF and APM logs. For a by-reference
  offer, log `result.OfferID()` at
  creation and `iss.CredentialOfferIDFromRequest(r)` in the fetch handler to
  correlate events. To withdraw an outstanding pre-authorized offer, call
  `iss.RevokeCredentialOffer(ctx, result.Reference)` while the offer record
  is still stored. This invalidates the code even if a wallet already fetched
  it. Revoke any tokens already issued at the Authorization Server. Restrict
  access to unsealed offer bodies, old-format databases and backups. Keep
  the issuer's offer storage keys outside the database and share them across
  replicas. [Offer storage and rolling upgrades](UPGRADING.md#credential-issuer-after-v0930)

- [ ] **Stores:** `issuer.Dependencies{Nonces: db.Nonces(),
  PreAuthorizedCodes: db.PreAuthorizedCodes(), DeferredTransactions:
  db.DeferredTransactions(), Notifications: db.Notifications(),
  CredentialOffers: db.CredentialOffers(), …}`, on a `DB` with a
  Sealer: under `AssuranceProduction` the stores holding holders' data
  (all but `Nonces`) must seal it (`sealing.Store`).
- [ ] Set the Authorization Server to `server.AssuranceProduction` and select
  its `server.Deployment` topology, including when using the HAIP preset.
- [ ] Build the access-token verifier used by credential, deferred and
  notification handlers with `resource.AssuranceProduction`.
  `serverresource.NewVerifier` derives that level from the Authorization
  Server's `server.Config.Assurance`, so the handlers accept it only once
  the Authorization Server above is at `server.AssuranceProduction`. For a
  custom verifier implement `issuer.ConfigurationCheck` and check its
  production dependencies when the handler is constructed.
- [ ] **`Config.Assurance = issuer.AssuranceProduction`**, so `New`
  refuses the settings production must not run with.
- [ ] **Deploying as HAIP: `Config.Profile = haip.IssuerProfile{}`.**
  Production assurance enforces what binds every deployment, not HAIP
  1.0: it takes a key-bound configuration without a Nonce Endpoint
  (each jwt proof is then good for any number of Credentials within
  `Limits.MaxProofAge`), a configuration without a `scope`, a proof
  type that doesn't accept ES256, pre-authorized codes redeemed
  with `issuer.AnonymousPreAuthorizedCode{}`, which authenticates no
  client, and, with `Config.AllowUnanchoredSDJWTVC`, an SD-JWT VC
  signer without a certificate, for Verifiers that trust the key by
  JWKS or DID. With the profile, `New` also runs
  `haip.ValidateIssuerConfig`, at either assurance level, and refuses
  each of those (HAIP 1.0 §4.1, §7, §4.4.1, §6.1.1: the signer's
  CA-issued certificate, with the chain below the trust anchor, in
  `SDJWTSigner.IssuerCertificate` and `IssuerIntermediates`, whatever
  `AllowUnanchoredSDJWTVC` says), and a scope that configurations of
  different Credential Types, or with different key attestation
  requirements, share (§4.3, §4.5.1). A HAIP deployment sets it. Its
  errors start `issuer: profile: haip:` and name what to change:
  `endpoints.nonce`, a configuration's `scope` or
  `proof_signing_alg_values_supported`,
  `pre_authorized_code_client_authentication`, or
  `sdjwt_signer.issuer_certificate`. Take the proof types
  from `haip.RecommendedIssuerConfig` (jwt proofs carrying a key
  attestation) and the Authorization Server's settings from
  `haip.RecommendedAuthorizationServerConfig`.
  The profile validates the local Credential Issuer configuration. Check the
  rest of the deployment against the following responsibilities.

  | Component | Deployment check |
  | --- | --- |
  | Authorization Server | Verify RFC 8414 discovery, authorization code, PAR, PKCE S256, authorization response `iss`, DPoP and Wallet Attestation at the applicable OAuth endpoints. Run the paired issuer conformance flow against this server. |
  | Credential Issuer | Exercise same-device and cross-device credential offers and signed metadata where the ecosystem requires it. For Appendix D Key Attestation, use `issuer.X5CAttestationVerifier` or a custom verifier implementing `haip.X5CKeyAttestationVerifier`. |
  | Issuer and Authorization Server | Register distinct scopes for the same logical credential in different formats, such as `pid_sdjwt` and `pid_mdoc`. A wallet may request both with `scope=pid_sdjwt%20pid_mdoc`. |
- [ ] Review the scheduled `attestation-roots` job for Google hardware
  attestation and Apple App Attest. Verify any changed fingerprint through
  the publisher, deploy overlapping old and new roots during the rollover,
  then remove retired roots after the affected evidence has aged out.
  Google publishes RSA, ECDSA and PQC Key Attestation CA1 roots. The ML-DSA-87
  root is for devices attesting PQC keys. Go's v1.0.0 FIPS module uses the
  two classical roots. The v1.26.0 module can verify all three. Deployments
  setting `androidkey.Verifier.Roots` supply their own anchors. The Wallet
  Provider's credential-key policy still requires an EC signing key.
  [Google's published attestation roots](https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate)
- [ ] **Agree on attestation status with every Wallet Provider.** Set
  `RequireStatus: true` on both `issuer.StatusListAttestationStatus` and
  `haip.WalletAttestationStatusList` if revocation is part of the trust
  agreement. Leaving it false accepts attestations issued without a list
  reference until they expire. The conformance issuer accepts this optional
  form. For both checkers, set `Checker.Options.Age` (an
  `oid4vci.AgeLimit`) to `oid4vci.MaxAge` of a duration above the
  longest normal interval between list signatures, allowing for clock
  differences and delivery. Keep it below the list and attestation
  lifetimes and the Authorization Server's `MaxClientAttestationLifetime`
  where a tighter bound is needed. For a provider signing every five
  minutes, 15 minutes allows two missed refreshes. Use
  `oid4vci.AnyAge()` to record a decision to rely on the token's
  validity window. Both production constructors require an explicit
  choice: an unset `Age` is refused.
- [ ] **Lifetimes within production's bounds.** Under
  `AssuranceProduction`, `New` refuses a
  `Limits.CredentialOfferLifetime` over
  `issuer.MaxProductionCredentialOfferLifetime` (a week, the longest a
  pre-authorized code lives) and a `Limits.DeferredTransactionLifetime`
  over `issuer.MaxProductionDeferredTransactionLifetime` (30 days).
  With `Dependencies.AccessTokens` set, it refuses a
  `Limits.AccessTokenLifetime` over
  `issuer.MaxProductionAccessTokenLifetime` (10 minutes): an access
  token `ExchangePreAuthorizedCode` mints names no grant, so revoking
  the grant leaves it usable until it expires. There's no opt-out: to
  issue longer-lived tokens, redeem codes with
  `RedeemPreAuthorizedCode` and issue each token with fapigo's
  `server.Server.IssueAccessToken` under the grant's `GrantID`, so
  that revoking the grant ends it.
- [ ] **Access tokens for this Credential Issuer alone.** List
  `Config.Issuer` in the Authorization Server's `server.Config.Resources`,
  and set `serverresource.Options.Resource` to it, so the Credential
  Endpoint takes only tokens whose `aud` names it
  (`AuthorizedRequest.Audience`, required under `AssuranceProduction`).
  At the consent step, grant `Issuer.AuthorizationResources` as
  `GrantedAuthorization.Resources` and deny the request when it fails;
  at the pre-authorized Token Endpoint, pass the request's resources as
  `ExchangePreAuthorizedCodeRequest.Resources` and issue the token with
  `RedeemedPreAuthorizedCode.Resource` alone, as
  `server.IssueAccessTokenRequest.Resources`, which restricts the
  refresh token issued with it (`IssueRefreshToken`) too. List an
  Authorization Server in `Config.AcceptedAccessTokenAudiences` only
  when it serves this Credential Issuer alone. Without these, on an
  Authorization Server shared with other Credential Issuers, one
  issuer's token can be taken by another for its own holder of the
  same subject value.
- [ ] **A shared Authorization Server has an identifier of its own.**
  A token issued without a resource is addressed to the Authorization
  Server, and a Credential Issuer whose `Config.Issuer` is the
  Authorization Server's identifier takes every such token for its
  own, whichever Credential Issuer's grant it came from. On an
  Authorization Server serving several Credential Issuers, give it an
  identifier none of them has, listed in each one's
  `Config.AuthorizationServers`. If one must keep sharing it, confine
  every wallet client to the Credential Issuers with FAPIgo's
  `storage.RegisteredClientConfig.AllowedResources` (and
  `server.Config.AutomaticRegistration.AllowedResources`), listing
  each: the Authorization Server then issues no token addressed to
  itself. With resource indicators enabled, one allowed resource becomes
  the client's default for a request that omits it. With several allowed
  resources, each Wallet must name its Credential Issuer as its `resource`
  (`invalid_target` otherwise), including the co-hosted issuer.
  `issuer.New` can't tell an Authorization Server serving others, so
  it checks neither.
- [ ] **Grants from before v0.82.0.** Their refresh tokens carry no
  resource, so each refreshes into a token addressed to the
  Authorization Server. That's still accepted by a Credential Issuer
  that is the Authorization Server's only one, and shares its
  identifier or lists it in `Config.AcceptedAccessTokenAudiences`.
  Otherwise, where the Authorization Server has an identifier of its
  own, the Credential Issuers refuse those tokens and the Wallet must
  authorize again; revoke the grants to have it learn so at the Token
  Endpoint.
  Where a Credential Issuer shares the identifier of an Authorization
  Server serving others, end them before the upgrade serves anyone:
  `AllowedResources` refuses their refresh with `invalid_target`, or
  revoke them.
- [ ] **Issue only the claims a token authorizes.** A token whose
  `openid_credential` authorization detail names `claims` (OpenID4VCI
  1.0 §5.1.1) authorizes those alone, and the Issuer issues whatever
  `Prepare` sets. End `Prepare` with `Issuer.NarrowToAuthorizedClaims`
  on `req.AuthorizedClaims`, or build only those claims. It keeps the
  claims `credential_metadata` marks `mandatory`: mark there those
  every credential must carry. An mdoc path starts with its namespace and
  data element identifier. Further components select map keys, array indices,
  or all array entries (`null`). A matching path retains the entire signed
  data element. A mandatory nested path must resolve before signing. A deferred transaction's record doesn't
  keep the authorized claims: store them with the business process your
  `Deferral.Reference` names, and narrow the `DeferredIssuance`'s
  claims in `Resolve`.
- [ ] **Audit: `Dependencies.Audit`**, an `audittrail.Recorder` writing
  to a restricted security log; `AssuranceProduction` requires it. It
  records offer creation, lookup and withdrawal, code issuance and
  exchange, credential and deferred requests, notification outcomes and
  HTTP refusals, each as an `audittrail.Event` whose `Operation` is an
  `issuer.AuditEventType`'s `Operation()` (`issuer.request_credential`)
  and whose `Detail` is the `ErrorCode` on failure. The same recorder
  serves the Verifier and the Wallet Provider. Have it implement
  `audittrail.ErrorHandler` to count delivery failures.
- [ ] **Correlate wallet notifications with issuance.** In
  `CredentialHandlerConfig.Prepare`, set `req.NotificationReference` to an
  opaque key for the application's issuance record or batch. For a deferred
  credential, set `DeferredIssuance.NotificationReference` when resolving it.
  The notification handler can look up the validated notification ID in
  `Dependencies.Notifications` and read `NotificationRecord.Reference`.
  Custom notification stores must persist the reference. Older records
  have an empty reference. Handle repeat deliveries idempotently.
  A subject can have several issuances.
- [ ] **Stateless c_nonces: `Dependencies.NonceKeys`.** With it, the
  Nonce Endpoint writes nothing: a c_nonce is an HMAC under
  `NonceKeys[0]`, and only spending one at the Credential Endpoint
  writes a row. Recommended for every deployment, and especially with
  a Sealer (an anonymous request then seals nothing). Each key is at
  least `issuer.MinNonceKeyBytes` random bytes from your secret
  manager, the same on every replica: make one with `openssl rand 32`,
  or use the text of `openssl rand -hex 32` or `-base64 32` as its
  bytes. Never a password: `issuer.New` refuses, under
  `AssuranceProduction`, a key that plainly isn't random, such as a
  repeated character or word. **Rotate in two phases**, so no
  replica sees a c_nonce under a key it doesn't hold: first deploy
  `[old, new]` everywhere (new accepted, not yet used), then `[new,
  old]` (new used), then, after `Config.NonceLifetime`, `[new]`.
  Enable `NonceKeys` itself the same way: every replica must have it
  before any issues a stateless c_nonce, as a replica without it
  refuses one. **Keep the clocks within 5 minutes of each other**, on
  every replica and every instance running `db.Sweep` (NTP, with an
  alert on clock offset): a spent c_nonce's row is kept 5 minutes past
  the nonce's expiry, so a `db.Sweep` on a clock further ahead of a
  replica's deletes it while that replica still takes the c_nonce as
  unexpired, and it accepts it again.
- [ ] **Status lists: one `statuslist.Allocator` per process**, with
  `Store: db.StatusIndices()` and several `Lists` (each `Size` indices,
  filled to `FillLimit`, half by default): add lists before they fill,
  as an issuance fails once every list is full. Watch
  `Allocator.Fill` from monitoring, and alert while the free indices
  of the lists not yet full still cover a few days of issuance. Size each list for
  relying parties' token limit (1 MiB by default,
  `statuslist.DefaultMaxTokenBytes`): 2^20 to 2^22 one-bit entries.
  Allocate a batch's indices at once with `CredentialRequest.PerBatch`
  and `Allocator.AllocateN`. Keep list URIs short (a Wallet Provider's
  `Config.StatusListBaseURI` too): every reserved index's row holds
  its list's URI, about 2 bytes per character with its index, so a
  25-character URI in place of a 51-character one makes the status
  index table about a quarter smaller.
- [ ] For lists referenced by mdocs, configure every writer with
  `Allocator.PermanentRevocation = true` and one bit per status. Keep
  the entry on its list until the last referencing MSO expires.
- [ ] **Publish with `statuslist.Publisher`, sharing tokens:**
  `Publisher.Tokens = db.StatusListTokens()` (and
  `identifierlist.Publisher.Tokens`), so one replica signs each list's
  token after a status changes and the others serve it within
  `TokensCheck` (5 s by default). Without it every replica signs its
  own, and a revocation reaches another replica's readers only after
  that replica's `CacheFor`. A replica waits on another's lease to sign
  only for a bounded time, then signs its own, so one that can't sign
  doesn't hold the others back. An identifier list keeps no version in
  the store, so its tokens are ordered by when they were signed: keep
  the replicas' clocks synchronised, or one whose clock runs ahead can
  hold a revocation `Invalidate` was called for back by up to
  `CacheFor` plus the skew.
  Relying parties can keep an earlier list until its signed `ttl` expires.
  Include that interval in the revocation window when choosing a publisher TTL.
  For a slow or unavailable signer, `statuslist.Publisher.MaxStale` and
  `identifierlist.Publisher.MaxStale` allow the previous signed list to
  cover one refresh. Set the grace period to fit the acceptable delay
  for publishing a status change. Its upper bound is the effective
  `CacheFor` plus `MaxStale` from the original signing time on every
  replica. Invalidation, an observed newer list version, token expiry
  or signing-certificate expiry ends reuse. Give the KMS client its
  own timeout and monitor failed refreshes with `OnError`.
- [ ] **Key Attestations bound to their Wallet Provider by anchor:**
  where `X5CAttestationVerifier.Roots` certify several Wallet
  Providers, as a shared trust list does, set
  `IssuerBinding: issuer.AttestationIssuerBoundToAnchor` with each
  provider's `Anchors` (and fapigo's `AttesterIssuerBoundToAnchor` for
  Wallet Attestations). `AttestationIssuerInCertificate` binds the
  `iss` to a URI in the certificate, which any provider's CA can write
  unless it carries `uniformResourceIdentifier` name constraints:
  `dNSName` constraints don't apply to URIs (RFC 5280 §4.2.1.10).
  Keep those roots and anchors apart from
  `X5CProofBindingKeyResolver.Roots`, which certify keys Wallets hold:
  `New` refuses any they may share unless the verifier's `LeafPolicy`
  requires what only a Wallet Provider's signing certificates carry
  (an extended key usage or a certificate policy), as a Wallet could
  otherwise sign its own key attestations.
- [ ] **Key Attestation and Wallet Attestation status:** the issuer
  checks key attestations' status (`Dependencies.AttestationStatus`,
  `issuer.StatusListAttestationStatus`, which reads an EUDI Wallet's
  `key_storage_status` too; required under
  `AssuranceProduction` with an `AttestationVerifier`), and the
  Authorization Server Wallet Attestations' (fapigo's
  `server.Dependencies.ClientAttestationStatus`,
  `haip.WalletAttestationStatusList`, which reads an EUDI Wallet's
  `client_status` too). Give both a `statuslist.Checker`
  sharing one `statuslist.Cache` (below).
- [ ] **A status checker that checks its own configuration:**
  `issuer.New` checks the issuer's checker, and fapigo's `server.New`
  the Authorization Server's, through its `CheckConfiguration`
  (`server.ClientAttestationStatusAssurance`). Under
  `AssuranceProduction`, `haip.WalletAttestationStatusList`'s refuses
  a `Fetcher` that may reach loopback or private addresses, no
  `Options.Revocation` (the list signers' certificates unchecked) and
  no `Cache` (the list fetched again on every attestation-authenticated
  request). A checker of your own must implement that method under
  production, and a wrapper around `WalletAttestationStatusList` that
  fetches some other way must override it.
- [ ] **Authorization Server stores:** a Credential Issuer's
  Authorization Server keeps its grants and tokens in fapigo/sqlstore,
  on the same `*sql.DB` (see [sqlstore/README.md](sqlstore/README.md)'s
  "A whole issuer deployment").

```go
db, _ := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer})
if err := db.CheckSchema(ctx); err != nil { … } // migrated by the deployment step

alloc := &statuslist.Allocator{Lists: lists, Store: db.StatusIndices()} // one per process
for _, l := range lists { // a Publisher for each list, served at its URI
	pub := &statuslist.Publisher{URI: l.URI, Signer: key, Chain: chain,
		Statuses: alloc.Statuses(l.URI), Tokens: db.StatusListTokens(),
		Lifetime: time.Hour, TTL: 5 * time.Minute}
	mux.Handle(pathOf(l.URI), pub)
}

iss, err := issuer.New(cfg, issuer.Dependencies{
	Nonces: db.Nonces(), NonceKeys: nonceKeys,
	PreAuthorizedCodes: db.PreAuthorizedCodes(), DeferredTransactions: db.DeferredTransactions(),
	Notifications: db.Notifications(), CredentialOffers: db.CredentialOffers(),
	Audit: auditSink, // to your security log
	// …
})
go everyFewMinutes(func() { db.Sweep(ctx, time.Now()) }) // on every instance
```

## Verifier

For a credential type that requires revocation checking, set
`StatusPolicy.RequireReference` and configure the status checker. For a type
that requires an expiry, require `exp` in its DCQL query or acceptance policy.
A missing claim gives the verifier no expiry or status reference to check.
Where issuers may choose between a status list and short-lived credentials,
as Implementing Regulation (EU) 2024/2979 lets providers of person
identification data and of public or qualified attestations, also set
`StatusPolicy.ReferenceOptionalWithin` (24 hours there): a credential with
no status is then accepted when its whole signed validity period is no
longer than that. It can't be withdrawn before it expires, so the limit is
the exposure you accept.
`RequireReference` guards against issuers that omit a status reference; it
is no control against a stolen issuer or document signer key, which can
reference the issuer's genuine list at an index that reads VALID. The
control for that is certificate revocation: keep the issuer key resolvers'
`Revocation` on current CRLs, so revoking the certificate ends every
credential under it at once.

For a planned request-signing certificate renewal, register the new
certificate's client ID with any registrar that supplies `verifier_info`.
Configure the renewed Verifier as active. Supply the previous Verifier
and an absolute UTC deadline in `TransactionsConfig.PreviousRequestSigners`
on every replica serving pending transactions, those of the redirect flow
and of the Digital Credentials API alike. Keep its original signing key,
certificate chain, algorithm and registration available through the overlap.
The deadline is exclusive and at most two transaction lifetimes ahead at
startup. Renew before the earliest certificate in the previous chain expires.
Switch request creation, request-object fetches and response traffic to
the prepared replicas together. During a rolling switch, configure both
identities on every serving replica before starting new requests with the
renewed identity.
Remove the previous entry and retire its key after the overlap.

Production verifiers check the leaf and intermediates at construction.
For advance notice, call `Verifier.CheckSigningCertificate` with the end
of your renewal lead time, for example `time.Now().Add(7 * 24 * time.Hour)`.

New requests use the active identity. With the default scope, a saved
transaction identifies its original signer through its owner. With an
explicit scope, it identifies the signer through its saved signed Request
Object. A Digital Credentials API request the previous signer began is
completed by the active Verifier until the entry's deadline: its answer
is bound to the page's origin, not to a signer's identity.
Keep the scope and endpoint URLs stable across replicas and restarts.
Drain legacy explicit-scope records that lack a signed Request Object on
the original replica before enabling overlap. For a compromised key, remove
it from every replica immediately and have holders restart affected requests.

- [ ] **Scope local accounts to a verified credential issuer.** For SD-JWT VCs,
  assign each issuer URI to its CA keys with `X5CIssuerKeyResolver.IssuersByCA`.
  Compute each map key with `verifier.IssuerCAKeyID(ca.Raw)` from your own CA
  configuration. Where multiple issuers share a root, assign their individual
  issuing CAs. During a planned rollover, assign both keys to the same issuer
  until credentials signed under the earlier key have expired. After successful
  verification and type authorization, use the pair (bound issuer URI, stable
  subject claim) as the account key. Select a claim that the issuer guarantees
  is unique to that person and never reassigns. Treat missing or non-string
  identifiers as ineligible for account lookup. The same subject from a different issuer then
  identifies a different account. See OpenID4VP 1.0 §14.4.

- [ ] Set `Verify.MaxKeyBindingAge` when installing SD-JWT VC issuer keys on a
  transaction verifier that advertises this format. To enforce your published
  issuer and holder signature lists on incoming OpenID4VP presentations, set
  `Config.EnforceVPFormatAlgorithms`. `MdocFormatSupportWithAlgorithms` publishes
  the issuer and device COSE algorithms for an mdoc.
- [ ] **Transactions:** `verifier.NewTransactions(v,
  db.Transactions(verifier.TransactionCodec{Sealer: sealer}), cfg)`, so
  a wallet's response can reach any replica. Under production the
  codec's Sealer (or the DB's `Options.Sealer`, which a codec without
  one takes) is checked, not just the store's `SealsTransactions()`
  declaration: a store that reports a codec without a Sealer
  (`verifier.CodecStore`) is refused unless `UnsealedStore` is set.
- [ ] **Audit: `TransactionsConfig.Audit`**, an `audittrail.Recorder`
  writing to a restricted security log; `AssuranceProduction` requires
  it. It records `verifier.begin`, `verifier.presentation`,
  `verifier.redeem`, `verifier.close` and `verifier.forget`, each with
  the transaction's pseudonym when the recorder implements
  `audittrail.Referencer`. The same recorder serves the Credential
  Issuer and the Wallet Provider.
- [ ] **An explicit `TransactionsConfig.Scope` for each policy** where
  several `Transactions` share one store: each reads only the
  transactions of its own scope. The scope derived when `Scope` is
  unset tells apart only Verifiers that differ in client_id,
  `ResponseURI` or `RequestURIBase`, so one Verifier's Digital
  Credentials API `Transactions` with different `Verify` or `Accept`
  policies (`RequestURIBase` unset in each) share one, and any of them
  can complete or read another's request under its own policy:
  `AssuranceProduction` refuses such a `Transactions` without a
  `Scope`. Keep each `Scope` the same on every replica.
- [ ] **Rate-limit the response endpoints** per client, and per
  request where the post names it: the `direct_post` response URI
  (`HandleResponse`, `HandleUnencryptedError`), and the pages' Digital
  Credentials API posts (`HandleDCAPIResponse`,
  `HandleMdocDCAPIResponse`, by their request ID). An answer is
  unauthenticated — anyone holding the request's public key can
  encrypt one — and a refused answer leaves the request open for the
  next. Each answer costs an ECDH, a decryption and parsing up to
  1 MiB of JSON (one pass refusing it at 131,072 values and member
  names, and its `vp_token` at its first member that isn't one of the
  request's Credential Queries or its 33rd presentation for one; a
  Digital Credentials API post's object at 1,024: 10 to 12 ms of CPU
  for a mebibyte, whether of one string or of small tokens, and 22 ms
  for the costliest shape, about 65,000 distinct names in one object;
  a 2 MiB post, 4 to 5 ms), then, for up to `MaxPresentationsPerQuery`
  presentations per Credential Query (more than one only under
  `multiple`): a hash identifying the credential (an SD-JWT's
  Issuer-signed header and payload, an mdoc's Mobile Security Object),
  so that one presented twice refuses the answer at the second copy,
  unverified; the issuer signature, checked once, with the presented
  leaf certificate's key through a built-in resolver, whatever curve
  the sender gave that key (a P-521 check costs about 30 times a P-256
  one); path building over the issuer's presented certificate chain
  (anchored at one of its top two certificates and checked from there
  down: a crafted one costs at most two signature checks per configured
  root sharing a name with its top, plus about two where a root anchors
  it, however long it is; a genuine one, replayed, a check per
  certificate, at most eight); the SD-JWT disclosures the signed payload
  references; the KB-JWT or mdoc device signature; and a revocation
  check per path. With the built-in `X5CIssuerKeyResolver` and
  `X5ChainIssuerKeyResolver` as the request's `IssuerKeys` and
  `MdocIssuerKeys`, each distinct chain is verified once per answer. A
  presentation discarded because one of those checks failed (its issuer
  signature, validity or digests, a chain no root anchors, its holder
  binding) counts toward `MaxFailedPresentationsPerResponse` (4) across
  the answer's Credential Queries, and once that many have, the answer
  is refused at the next presentation, unverified. Presentations that
  verify aren't counted, nor are ones discarded for what they say (not
  answering the query, unrequested claims) or whose trusted issuer is
  refused (revocation, leaf policy, `IssuerAuthorized`); a resolver of
  your own, even one dispatching to the built-in ones, gets neither the
  leaf-key check nor the per-answer chain memo, and its refusals aren't
  counted. Measured on a development machine where one P-521 signature
  check costs 2.1 ms of CPU and one P-256 check 0.07 ms, through
  `HandleResponse` under `multiple`: an honest one-presentation answer
  costs 0.8 ms on a P-256 issuer PKI and 11 ms on a P-521 one; 32
  self-made P-521 leaves under signatures that don't verify, refused
  after the fourth, 9–10 ms whatever the issuer PKI; 32 crafted chains,
  2 ms (P-256) or 20 ms (P-521); 32 copies of a genuine credential with
  a KB-JWT that doesn't verify, refused at the second copy, 2 ms or
  13 ms; one genuine issuer JWT padded with a mebibyte of disclosure
  parts, 17–28 ms. Not capped: presentations of distinct genuine
  credentials that verify, or are discarded for what they say or their
  issuer's revocation. Each costs its issuer signature at its issuer's
  curve, its chain once per answer, and, unless refused before it, its
  KB-JWT; up to 32 of them per Credential Query cost what an honest
  answer presenting that many does, and sending them takes that many
  credentials of the sender's own (and their holder keys, unless
  revoked). An org-iso-mdoc answer over the
  Digital Credentials API (ISO/IEC TS 18013-7 Annex C:
  `HandleMdocDCAPIResponse`, or `mdocdcapi.VerifyResponse` and
  `VerifyResponseDocuments` directly) is covered the same way, through
  `verifier.ResponseIssuerChains`: each document's `IssuerAuth` checked
  with its `x5chain` leaf's key first, each distinct chain verified once
  per answer, refused once `MaxFailedIssuerChainsPerResponse` distinct
  chains haven't verified; and the first document that fails
  refuses the whole answer, so at most one chain that doesn't verify is
  checked per answer. So limit by concurrency as
  well as by rate: cap the response
  handlers' in-flight requests per instance (a semaphore, or your
  proxy's connection limit) so that a burst queues or is refused
  rather than taking every core. Bound each post's body too
  (`MaxMdocDCAPIResponseBytes` for an org-iso-mdoc answer). A refusal
  that repeats the request's `LastError` isn't written again, but a
  different one is, and every one reaches `OnRefused`.
- [ ] **Monitor verifier failures.** Set `verifier.TransactionsConfig.OnError`
  to alert on transaction-store and Request Object signing failures. A store
  error can also prevent the verifier from looking up a wallet error response
  or saving a refusal reason. Those operations keep their usual wallet reply.
  Use `OnRefused` to observe the refused answer itself. Correlate diagnostics
  through the operation context and omit credentials, tokens and request
  contents from logs.
- [ ] **Issuer key resolvers that verify chains:** `IssuerKeys` an
  `X5CIssuerKeyResolver` and `MdocIssuerKeys` an
  `X5ChainIssuerKeyResolver`, or resolvers of your own that wrap them
  and `Unwrap` to them (`SDJWTVCIssuerKeyResolverWrapper`,
  `MdocIssuerKeyResolverWrapper`), so that each credential has the
  `IssuerAnchor` that verified it. `AssuranceProduction` refuses any
  other; only where SD-JWT VC issuers' keys are trusted without
  certificates (issuer metadata's JWKS, DIDs) set
  `AllowUnanchoredSDJWTVCIssuers`, and have `IssuerAuthorized` identify
  issuers by what your resolver checked, not by `IssuerChain`.
- [ ] **Which issuer may issue which type:** a root in your issuer
  roots vouches for who signed a credential, not for what it may
  issue, and any root can certify a leaf with any name, or copy another
  root's name and key identifier into what it signs. Where your roots
  are several providers' (a PID provider's and a loyalty club's, say),
  pick one:
  - per-type roots: `X5CIssuerKeyResolver.RootsByVCT` and
    `X5ChainIssuerKeyResolver.RootsByDocType` (`WithIssuerRootsByDocType`
    on a proximity reader), each type held to its own providers'
    anchors. With `Roots` set too, a type `RootsByVCT` doesn't name
    falls back to them: `X5CIssuerKeyResolver.FallbackTypes`, run on
    your queries at startup or in a test, reports which of their
    `vct_values` do;
  - `IssuerAuthorized` (`WithIssuerAuthorization`) deciding by
    `IssuerAuthorization.IssuerAnchor`, the root that verified the
    chain, compared by key with the anchors you assign to each type
    (`verifier.AnchorIs`, `verifier.AnchorHasKeyIdentifier`) and
    refusing a nil one, never by `Issuer` or the chain's names and
    authority key identifiers;
  - per query, `trusted_authorities` with an `aki` entry naming the
    type's CAs, checked by `dcql.AKITrustedAuthoritiesChecker` with
    `Roots` or `Anchors`.

  `AnyIssuerForAnyType` (`WithAnyIssuerForAnyType`) is right only
  where every root is trusted for every type you request. Name
  constraints don't change this for an https `iss`: a member CA your
  trust list confines to its own domain with `dNSName` constraints can
  still certify another member's URI, since only
  `uniformResourceIdentifier` constraints apply to URIs (RFC 5280
  §4.2.1.10), so `RequireIssuerName` tells such members apart only
  under URI constraints, or for `dns:` issuers.

  A wallet (walletflow) has the same choice for what it receives: with
  one pool of every provider's roots in `Config.IssuerRoots`, any of
  them can issue a credential of another's type, which the wallet
  stores, shows and offers as that type. `Config.IssuerRootsByVCT` and
  `MdocIssuerRootsByDocType` (`issuers.rootsByVCT` and
  `issuers.mdocRootsByDocType` in the Swift and Kotlin libraries) hold
  each type to its own providers' anchors, an SD-JWT VC's `aka_vcts`
  types too, on receipt and in `CheckStatus`. A Verifier still decides
  for itself.
- [ ] The built-in CRL checker requires complete, direct lists. It skips every list with an issuing distribution point, including lists partitioned only by name. Deployments using partitioned CRLs need a custom `certrevocation.Checker`. `AllowNoRevAvail` explicitly permits an RFC 9608 leaf exception. Each issuing intermediate still requires current revocation data.
- [ ] **Certificate revocation:** a `certrevocation.Refresher` per
  process (`certrevocation.NewRefresher`), run in the background with
  `Run(ctx)` after one `Refresh(ctx)` before serving, and its
  `Checker()` as every chain's `Revocation`. The Refresher fetches off
  the request path, conditionally, with jitter; a verifier that
  fetches CRLs on the request path stalls presentations whenever a list
  expires. It reads at most `MaxBytes` of a list, 1 MiB by default,
  hundreds of times an IACA's or an issuer CA's: raise it for a CA
  whose lists are larger. Bind each URL to its issuing CA with `URLIssuers`.
  Use `RequireHTTPS` for HTTPS distribution points. For HTTP, seed `Floors`
  over a trusted channel before first use. Monitor `OnError` from the first
  refresh even when `Refresh` succeeds.
- [ ] **Status checks: one `statuslist.Cache` per process**, shared by
  every `statuslist.Checker` (`Checker.Cache`; a `verifier.StatusPolicy`
  without one is refused under `AssuranceProduction`). Size `CacheOptions`:
  `MaxEntries` (256 by default) above the number of list URIs your
  verifiers read within the tokens' lifetime — one Wallet Provider's
  live attestations alone can name 128 (64 lists in each of the current
  and previous periods) — and `MaxBytes` (64
  MiB by default) for their decompressed size: a 2^24-entry one-bit
  list takes about 2 to 3 MiB. Failed fetches and refused tokens are
  bounded apart (as many as `MaxEntries`, and dropped first within
  `MaxBytes`), so credentials naming lists that can't be fetched don't
  evict the ones that can; each such URI still costs a fetch of up to
  `statuslist.DefaultFetchTimeout` (10 seconds) every
  `MaxFailureAge`. A `CacheOptions.Store` that keeps lists
  across restarts needs a `StoreKey` (at least 32 random bytes, kept
  apart from the store, the same on every process sharing it), or a
  kept token is reused only within `MaxAge` of its iat.
- [ ] **Bound a status list's age:** `statuslist.VerifyOptions.Age`
  (an `oid4vci.AgeLimit`) on every status `Checker`: under
  `AssuranceProduction` a `verifier.StatusPolicy` refuses it unset, so
  set `oid4vci.MaxAge(d)`, or `oid4vci.AnyAge()` to decline the bound
  explicitly. A list signed before a revocation stays valid until its
  exp, which an issuer may put months ahead, and anyone who can serve
  bytes at its URI (a CDN, a mirror, a former owner of the domain) can
  replay it until then. `oid4vci.MaxAge(d)` refuses a list signed
  longer ago than `d`, wherever it came from, so a revocation takes
  effect within the bound whatever is served. Set it above the longest interval your issuers
  sign their lists at: 24 hours for issuers that sign them at least
  daily. It isn't `CacheOptions.MaxAge`, which bounds how long a list
  fetched is used before it's fetched again. Within the bound, a `Cache` also
  refuses a list older than the newest it has verified for the same
  URI, by more than `statuslist.RollbackTolerance` (5 minutes) and the
  tokens' ttl, with `statuslist.ErrRolledBack`; that floor is each
  process's own.

```go
crls, _ := certrevocation.NewRefresher(certrevocation.RefresherConfig{
	URLs: crlURLs, Issuers: cas, URLIssuers: caByURL, // distribution point → signing CA
	RequireHTTPS: true, // for HTTPS distribution points
	// The lists accepted before this process started, so a restart
	// can't be rolled back to an older one; persist each list accepted.
	Floors:   loadCRLs(),
	OnAccept: func(url string, list *x509.RevocationList) { saveCRL(url, list) },
	// Run reports failures nowhere else: log them, and alert before a
	// list's nextUpdate passes.
	OnError: func(url string, err error) { log.Printf("CRL refresh %s: %v", url, err) },
})
if err := crls.Refresh(ctx); err != nil { … } // before serving
go crls.Run(ctx)

cache := statuslist.NewCache(statuslist.CacheOptions{MaxEntries: 1024})
checker := statuslist.Checker{Fetcher: fetcher, Roots: roots, Cache: cache,
	// Required under production: the list signers' certificates too,
	// and how long ago a list may have been signed. Leave Issuer,
	// IssuerKey and UnboundSigner unset: a StatusPolicy binds each
	// list's signer to its own credential's issuer.
	Options: statuslist.VerifyOptions{Revocation: crls.Checker(), Age: oid4vci.MaxAge(24 * time.Hour)}}
txs, _ := verifier.NewTransactions(v, db.Transactions(verifier.TransactionCodec{Sealer: sealer}), cfg)
```

For browser-based readers, wrap each public status or identifier list with
`statuslist.PublicListCORS` when mounting it. For a Wallet Provider, wrap
`provider.StatusLists()`. Mount the wrapper on the list route only. Readers
can use GET, HEAD and conditional requests and read the ETag without cookies.

In the verifier's `OnRefused` callback, use `errors.As` with
`*verifier.Error` to distinguish revoked, suspended and unavailable status
from a refusal by the application's `Accept` policy. For unavailable status,
`*statuslist.FetchError` identifies retrieval failures for either list type.
Its `Retryable()` method identifies temporary failures. Apply a bounded
retry while the request is pending. A malformed or untrusted signed list
provides no status decision. The wallet receives the same generic refusal.

### Verifier response keys in a key service

By default `verifier.Transactions` generates the P-256 key each request's
answer is encrypted to and keeps it in the request's transaction, sealed
where the store seals. `TransactionsConfig.ResponseKeys` has an HSM or a
key management service create and hold those keys instead, so that no
response decryption key is ever in the Verifier's memory or its store.
The interface a provider implements, `verifier.ResponseKeys`, is
experimental: a minor release may change its methods, with an entry in
UPGRADING.md ([COMPATIBILITY.md](COMPATIBILITY.md#what-isnt-covered)).

- **One key per request.** HAIP 1.0 §5 has a Verifier supply a key
  specific to each Authorization Request, so the provider is asked for a
  new key each time a request begins. A service that only offers
  long-lived keys, or bills each key by the month, doesn't fit: use an
  HSM's session keys or a service with keys it can create and delete
  freely.
- **The provider deletes its keys.** `NewResponseKey` is told when the
  request stops being answerable (`TransactionsConfig.Lifetime` after it
  began). Delete the key then, not when the request is answered: answers
  sent to a completed request are still decrypted until it expires, so
  the response endpoint doesn't reveal that the holder has presented.
- **One call per answer, and a bound per request.** Each answer costs
  one `AgreeSharedSecret` call before anything about it is verified, and
  anyone who has seen a request can send one. `Transactions` therefore
  makes at most `TransactionsConfig.ResponseKeyCalls` calls for one
  request (16 by default) and refuses further answers without a call
  (`ReasonTooManyAnswers`). The calls are counted in the request's
  transaction, so the bound holds across every instance sharing the
  store, and each counted call costs one store write (and one seal).
  The answer that completes a request isn't counted against it: anyone
  who has seen a request can count the calls it has left, by sending
  answers until one is refused, and the count mustn't tell them that
  the holder has presented. What a Verifier can be made to spend is
  then one call more than that number for each request begun, so limit
  what begins requests. The bound has a price: someone who has seen a
  holder's request can use its calls up, and the holder then needs a
  new request. If the store can't count a call, the call isn't made
  and the sender gets `server_error`.
  Give the provider's client a short timeout too: the handler's context
  is passed to it. A limit on the provider's total call rate, if its
  quota is shared, belongs in the adapter.
- **A provider outage isn't a refusal, but its calls count.** The
  sender gets `server_error` and `TransactionsConfig.OnError` gets the
  provider's error, for a completed request as for a pending one, and
  no refusal is recorded against the request. The failed call is still
  one of the request's calls, so that a failing or throttling provider
  is asked no more than a working one. The same answer therefore
  succeeds once the provider is back while the request has calls left;
  a request whose answers were resent through an outage until its
  calls were used up has to be begun again.
- **Turn it on everywhere at once.** A request begun with `ResponseKeys`
  is answered only by an instance that has it, running a release that
  reads such a transaction. Upgrade every instance sharing the store
  first, then set it on all of them. Requests begun before are still
  answered with the keys their transactions hold.
- **Check the adapter.** `verifiertest.TestResponseKeysContract` checks
  what an implementation returns; `verifiertest.MemoryResponseKeys` holds
  keys in memory for tests.

The transaction store still needs sealing: it holds the holder's
disclosed claims, and the request's secret that stands in the key's
place. `TransactionCodec` seals that secret and binds the record to the
key's ID, its public half and the calls the request has left. A store
that seals by its own means must do the same (`verifier.SealingStore`):
whoever can write to it could otherwise point a request at another of
the provider's keys, or give it more calls.

## Wallet Provider

Use distinct keys for registration, wallet instances, and credential holders.
The supplied stores serialize competing registration and instance-key writes.
Place both SQL stores in the same tenant database and upgrade every writer
before relying on that guarantee. Existing records are checked in place.
A custom instance store can expose `walletprovider.RegistrationKeyLookup`
and enforce the opposite-role check atomically in both stores' create
operations. Older stores retain the provider's own-registration and recorded
instance-key checks. Holder keys are checked at issuance without storing a
history of which credentials a wallet held.

Leave `Dependencies.Random` unset to use system randomness. A production
custom reader must be concurrency-safe and cryptographically unpredictable.
The provider refuses known test readers and logs the type of other overrides.

Monitor `Provider.SignerNotAfter()` for the first expiry in the attestation
and status-list signing chain. Call `Provider.CheckSigningCertificate(at)`
with the end of the deployment's renewal lead time. Renew the chain and
replace the Provider on each replica before that deadline.

Wallet and Key Attestations and the provider's JWT and CWT status lists
carry an `exp` bounded by that certificate expiry. Near renewal, the
actual lifetime can be shorter than the configured lifetime. Use the Key
Attestation response's `expires_at` or the signed token's `exp` to schedule
refresh. At the expiry instant, new attestations and lists require a
renewed signer.

- [ ] **Share durable status storage.** Every replica and administrative job
  uses the same persistent indices and status-list period. Migrate sqlstore
  and verify the period already in use before starting the first updated
  replica. It binds that period to the list base URI. Later replicas and
  sweepers refuse a conflicting configuration at startup. For a new period,
  provision a new list namespace and keep serving and updating the old one
  until every attestation referencing it expires.
- [ ] **Publish fresh attestation status.** For a five-minute refresh interval
  set `walletprovider.Config.StatusListTTL = 5 * time.Minute` and
  `StatusListLifetime = time.Hour`. Serve the same list URIs and use shared
  status indices and tokens across replicas. Monitor signed `iat` from each
  serving path against the relying parties' age bound. A Token Status List's
  signed `ttl` and `exp` govern its cache lifetime within the local cache cap.
  HTTP freshness supplies the interval when both claims are absent.
- [ ] **Rotate the Wallet Provider's attestation signing key.** Issue both
  signing leaves under an intermediate dedicated to this Wallet Provider.
  Configure each replica's `Dependencies.Chain` with its leaf followed by
  that intermediate, omitting the trust anchor. Keep the old chain valid
  throughout the overlap. Install `ListSignerUnderAttesterCA: true` on
  both attestation status checkers before rolling the first replica. A
  Key Attestation supplies the intermediate in its signed `x5c`; a Wallet
  Attestation verified by the Authorization Server supplies its validated
  path. A CA shared with another provider grants excessive signing authority.

  Roll replicas using the existing provider identifier, list base URI,
  period and shared stores. During the overlap, check an old and a new
  Wallet Attestation at the AS and an old and a new Key Attestation at the
  issuer, including a known revoked instance. Either replica can publish
  each list. Keep both paths trusted through the last old attestation's
  lifetime, the allowed clock skew and any pending deferred status checks.
  If the window must be shortened, lower both attestation TTLs in advance,
  wait out the previous TTLs, and restore them after rotation.

  Deployments using registered keys, leaf-only Key Attestations or the
  default same-key list policy must drain the old attestations and their
  pending deferred work while the old signer still serves their lists.
  Resume issuance with the new signer after that drain.
- [ ] **Install an incident rule before bulk revocation.** On every replica,
  use the shared SQL instance store or configure a shared `RevocationRules`
  implementation. For an evidence kind, app, or app version, install a
  `walletprovider.RevocationRule` with
  `db.WalletProviderInstances().SetRevocationRule(ctx, cfg.Identifier, rule, true)`.
  Registration and attestation then check the same rule. Revoke existing
  instances using `p.RevokeWherePage(ctx, batch, rule.Matches, reason)`.
  Save the returned `After` after each call, including an error, in the
  job's durable checkpoint for this rule. Retry from that cursor and
  continue until `Done`. Lift the rule with `SetRevocationRule(..., false)`
  when new registrations are safe. Previously revoked instances stay revoked.

- [ ] **Stores:** `walletprovider.Dependencies{Instances:
  db.WalletProviderInstances(), InstanceKeys:
  db.WalletProviderInstanceKeys(), Challenges:
  db.WalletProviderChallenges(), StatusIndices: db.StatusIndices(),
  StatusListTokens: db.StatusListTokens(), …}`. `StatusListTokens`
  makes one replica sign each of its status lists' tokens, as for an
  issuer's Publisher.
- [ ] **`Config.Assurance = walletprovider.AssuranceProduction`**, so
  `New` refuses what production mustn't run with:
  - `walletprovidertest.FakeVerifier`, whose evidence anyone can
    write: a provider built with it registers anyone and attests any
    key, at whatever security level it was set to report;
  - stores that don't seal their records (below);
  - known non-durable instance, instance key and status index stores, and
    providers without a shared status-list period binding;
  - the evidence verifiers' development settings, which each verifier
    refuses through its `CheckConfiguration`
    (`walletprovider.ConfigurationCheck`): App Attest's
    `AllowDevelopment`, and an Android `StatusSource` with
    `AllowLoopback`. A verifier of your own that wraps one should
    forward the method, or embed the wrapped verifier;
  - a missing `Dependencies.Audit` (next item).

  It takes `androidkey.EvidenceVerifier.AllowUncheckedLegacyEvidence`,
  whose upgrade window (below) production needs too.
- [ ] **Audit: `Dependencies.Audit`**, an `audittrail.Recorder` writing
  to a restricted security log; `AssuranceProduction` requires it. It
  records registration, both attestation calls, operator transitions and
  bulk cleanup (`provider.register`, `provider.wallet_attestation`,
  `provider.key_attestation`, `provider.suspend`, `provider.resume`,
  `provider.revoke`, `provider.revoke_where`, `provider.revoke_page`,
  `provider.revoke_matched`, `provider.finish_transitions`,
  `provider.finish_page` and `provider.finish_transition`), each with
  the instance's pseudonym when the recorder implements
  `audittrail.Referencer`, and a bulk event's `Count`. The same recorder
  serves the Credential Issuer and the Verifier.
- [ ] **Capacity: `Config.StatusListSize`.** A period's lists hold 64
  × `StatusListSize`/2 instance keys used in it, and every issuance
  uses a new one: the default (2^20) holds about 33.5M a week. Size it
  for your fleet's issuances and refreshes per period, with a margin
  of several times (5M wallets refreshing twice a week use about 10M),
  and at most 2^22 unless the issuers checking the lists raise their
  token limit. The `walletprovider.Config.StatusListSize` doc has the
  formula. At 2^20, a list packs to 256 KiB, so its token stays under
  a Relying Party's default 1 MiB limit whatever its statuses; an
  issuer's `statuslist.Cache` keeps each decoded (256 KiB), so the
  provider's 128 lists an attestation can name take half its default
  64 MiB `MaxBytes`; and sqlstore keeps a row per index handed out,
  not per index. Once a period's lists are full, a recorded instance
  key last used in the previous period keeps its index there, without
  counting against `MaxInstanceKeysPerPeriod`, so wallets that renewed
  in the previous period keep their Wallet Attestations through that
  one full period, but every new instance key, and so every new
  issuance, is refused (HTTP 500) until the period ends. A key whose
  index is older is refused too: lists filled again in the next period
  refuse established wallets from then on, so treat a full period as
  an incident, not a state to ride out.
- [ ] **Recently registered instances: `Config.RecentInstanceStatusLists`**
  (16 of the 64 lists, a quarter, by default). The keys of an instance
  registered in the current or previous period take indices from these
  lists alone; other instances' keys from any list, these chosen in
  proportion to their share while they're no fuller than the rest, so
  they hold established wallets' keys about as densely as the rest,
  without taking the room recent instances need while the rest have
  it. Each instance costs only one piece of
  registration evidence, and its recorded keys move to each new
  period's lists without any, so this keeps instances registered in a
  burst from filling the lists the wallets registered before need.
  Once the share is full, a recent instance's new instance key is
  refused (HTTP 500 `server_error`) until the next period, logged as
  "the status lists of the current period that recently registered
  instances take indices from are full"; nothing is revoked or
  forgotten. A burst that fills it refuses new wallets' first keys for
  two periods, not one: its instances are still recent in the next
  period, and their recorded keys move there without evidence, filling
  the share again.
  - **Size for the share too.** Recent instances' keys have about a
    quarter of the capacity (8.4M at 2^20). When established keys are
    used early in a period and recent ones late, the established ones
    take part of the share first, so where r of a period's keys are
    recent instances', they all fit only while the period uses no more
    than 1/(1+3r) of the capacity.
  - **Count Android re-registrations as recent.** An Android wallet
    registers again, as a new instance, when its Remote Key
    Provisioning certificates expire (`registration_expired`), every
    few weeks, so a third or more of its keys may be a recent
    instance's: at r = 1/3, the share binds at about half the capacity
    (16.7M at 2^20).
  - Raise it for a launch that registers most of your fleet in a week
    or two; `MaxStatusListsPerPeriod` turns it off.
  - **What a key's list tells an issuer.** A key on list 16 or later
    tells it its instance was registered before the previous period.
    One on lists 0 to 15 is a recent or an established instance's:
    about four times as likely a recent one's as a key across all
    lists is (where 5 % of a period's keys are recent instances', 20 %
    of those on lists 0 to 15 are), and certainly one once recent
    instances' keys alone fill the share.
  - **What a suspension or revocation tells an issuer.** `Suspend`,
    `Resume` and `Revoke` change the status of every one of the
    instance's keys at once, and status changes are rare, so an issuer
    holding two of its issuances, or issuers pooling theirs, see
    exactly those indices change between two fetches of the lists and
    link them: to one instance, and everything those keys do from then
    on. A suspension later lifted leaves them linked all the same.
    Spreading the writes over the lists' TTL wouldn't hide them, as an
    issuer may fetch the lists as often as it likes.
- [ ] **Alert on the status lists filling.** Watch
  `Provider.StatusListFill` from monitoring, every few minutes:
  - when its `Free` won't last until its `End` at the current rate;
  - when `Free`, or `RecentInstanceFree`, falls fast early in a period,
    far faster than in the same hours of the last period: many
    instances renewing, or registering, at once;
  - on the log line above: recently registered instances refused.

  The response: raise `StatusListSize`, which takes effect at once,
  for the current period's lists too (roll it out to every replica
  quickly, see UPGRADING.md), then look into the recent registrations
  and revoke what you find (`Provider.RevokeWhere`).

  These raise an attacker's cost and stop sudden bursts; they don't
  make filling the lists impossible. At 2^20, filling a period's lists
  takes about 33M instance keys, each recorded once with its own
  hardware-backed key attestation, and at least three quarters of them
  used by instances registered before the previous period, whether
  recorded then or moved without evidence, as recorded keys move to
  each new period's lists. But
  Android exposes no device identity, so the provider can't tell one
  device registering many instances from many devices, and a patient,
  well-funded attacker who registers instances over several periods
  can still fill a period.
- [ ] **Per-instance bounds: `Config.MaxInstanceKeysPerPeriod`** (128
  by default) caps the status list indices one instance's keys take
  in a period, so one instance can't fill the lists for every other:
  size it for one wallet's issuances and refreshes per period. It
  bounds one instance, not an attacker with many: each instance costs
  only one piece of registration evidence, so size `StatusListSize`
  with a margin, as above, and keep `RecentInstanceStatusLists`. It
  doesn't limit request rates. Each signed request
  (`WalletAttestationPath`, `KeyAttestationPath`) consumes a challenge
  and writes the instance's record, so limit them twice:
  - **per client in front of the service**, as the unauthenticated
    endpoints are. Don't key this limit on the signed request's `sub`:
    nothing has verified it there, and anyone can name another
    instance;
  - **per instance with `Config.InstanceLimit`**, keyed on the
    `InstanceRequest.InstanceID` it's given: the instance whose
    registration key signed the request. `VerifyRequest` asks it once
    the signature has verified and before anything is written, the
    request's challenge included. Return `walletprovider.RateLimited`
    (with a retry delay, or 0) to refuse: `Handler` answers HTTP 429
    `rate_limited`, with `Retry-After` when you gave a delay, and the
    wallet retries later, keeping its refresh grants and instance key.
    Size it for one wallet's bursts, as when it receives or refreshes
    several credentials at once, each issuance taking a Wallet
    Attestation and often a Key Attestation, and keep its state where every replica sees it, or accept a limit per
    replica. Any other error it returns fails the request as the
    provider's own failure (500).

  `Suspend`, `Resume` and `Revoke` write the instance's record too,
  retrying for up to 10 seconds while its own requests beat them, so a
  thief's traffic can't hold off a revocation; their `ErrConflict` past
  that is transient: call again.
- [ ] **Seal the provider's records.** With the `DB`'s
  `Options.Sealer` set, sqlstore's Wallet Provider stores seal each
  instance's record. Under `AssuranceProduction`, `New` refuses to
  start when they don't (a missing Sealer), rather than keep instances
  unsealed. `Config.UnsealedStores` accepts stores that don't, where
  they're as protected as the provider's signing key. In-memory stores
  are for single-process tests and demos and lose state on restart; `Config.RequireSealedStore` refuses them at any level,
  `UnsealedStores` or not.
- [ ] **Android revocation:** keep `androidkey.Verifier.Revocation` a
  `StatusSource` (Google's list, refreshed daily, ahead of its
  `MaxAge`, in the background). While Google can't be reached, the
  last list is used for `StatusSource.Grace` past `MaxAge` (12 hours by
  default; a certificate Google lists meanwhile is found only once a
  fetch succeeds); after that, Android registrations and attestations
  are answered HTTP 503 `server_error` with a `Retry-After`
  (`walletprovider.ErrUnavailable`), which wallets retry, not
  `evidence_rejected`. Alert on 503s and on `ErrStatusUnavailable` in
  the provider's log. Android instances
  are judged again before each attestation from the facts kept at
  registration (`androidkey.EvidenceVerifier` is an
  `EvidenceRechecker`), so a revoked attestation key or a tightened
  `Verifier` stops new attestations at once. When Google's list names
  a certificate of an instance's chain `REVOKED`, the provider revokes
  the instance itself, so the attestations it already holds read
  `INVALID`; `SUSPENDED` suspends it (`Resume` it once Google lifts the
  suspension). Should a status write fail part-way (a store failure),
  the instance is still refused, and its `KeyStatusesFor` isn't yet
  its `State`: `OnRecheckRefused` hears of it, the request fails as the
  provider's own failure, and the next request sets the rest before it's
  refused. Don't wait for one: `Revoke` (or `Suspend`) the instance
  `OnRecheckRefused` names, or run `p.FinishTransitions(ctx)` (below),
  which finishes every pending suspension and revocation, as
  `p.RevokeWhere(ctx, func(in walletprovider.Instance) bool { return in.State == walletprovider.StateRevoked }, "")`
  does every pending revocation. Google's verdict is
  consulted first, and wins even when a root removed from `Roots`, a
  tightened `Verifier` or a tightened
  `Policy` would refuse the instance too — whether it names the
  registration's chain, or the chain of the instance key the request
  names, which under Remote Key Provisioning can have intermediates of
  its own. A root removed or a tightened
  policy alone only refuses: to make such instances' attestations
  `INVALID` too, revoke them with `p.RevokeWhere(ctx, match, reason)`,
  `match` calling the adapter's `Recheck` or reading
  `androidkey.InstanceFacts` (a certificate serial, a patch level).
  It goes on past an instance it fails to revoke, and its error, a
  `*walletprovider.RevokeWhereError`, names each one: run it again,
  which finishes them too.
  Keep a verifier in `Dependencies.Evidence` for every `Kind` your
  instances registered with, under that Kind: an instance whose Kind
  no verifier has is refused by policy (`OnRecheckRefused` hears of
  it), and `androidkey.EvidenceVerifier` served under another Kind
  than `androidkey.EvidenceKind` refuses every registration and fails
  every recheck as a misconfiguration (`ErrConfig`).
- [ ] **Expect Android instances to re-attest.** The recheck also
  judges each kept certificate's validity period, as `Verify` judges a
  chain's, so an instance whose registration chain has a certificate
  past its `NotAfter` gets nothing more until it registers again, and
  an instance key whose own chain has expired until the wallet attests
  a new instance key (the instance itself stays usable for that).
  Attestation certificates Remote Key Provisioning issues live for
  weeks, so on most current devices this is routine, not an incident:
  the refusal is HTTP 403 `registration_expired` or
  `instance_key_expired` (`walletprovider.ErrRegistrationExpired`,
  `ErrInstanceKeyExpired`), which tells the wallet what to send fresh
  evidence for; it wraps `androidkey.ErrCertificateValidity` and
  `walletprovider.ErrEvidenceExpired`, reaches `OnRecheckRefused`, and
  neither revokes nor suspends the instance. `androidkey.Facts.Expiry`
  says when an instance's (`InstanceFacts`) or instance key's
  (`InstanceKeyFacts`) chain expires.
- [ ] **Bound Android evidence revocation age.** Set
  `androidkey.Verifier.RequireFreshRevocation` and supply a `*androidkey.StatusSource`.
  Choose its `MaxAge` and `Grace`. A negative grace ends use at `MaxAge`.
  For offline updates, call `Set` with the time the list was actually obtained.
  Expired data makes enrollment and stored-evidence rechecks retryable until a
  current list becomes available. Re-enroll records without verification facts.
  Deployments migrating a custom status provider can keep the flag unset and
  use the existing production warnings until their source supplies bounded data.
- [ ] **Records from before an upgrade: `AllowUncheckedLegacyEvidence`.**
  An Android instance registered with v0.75.3 or before has no facts,
  an instance key recorded with v0.80.0 or before has none, and facts
  saved by v0.80.0 or before hold no validity periods: none can be
  judged in full, and `androidkey.EvidenceVerifier` refuses them
  (`androidkey.ErrLegacyFacts`; `registration_expired` or
  `instance_key_expired`), so their wallets
  must register again, or attest a new instance key. To give wallets
  in the field time to, set `AllowUncheckedLegacyEvidence` for an
  upgrade window: such records are then accepted, their expiry
  unchecked, and whatever facts they hold still judged (root, status
  list, policy). Before ending the window, find the instances still
  affected (a `match` that records them and returns false only lists
  them), and revoke them if you'd rather their live attestations read
  `INVALID`:

  ```go
  legacy := func(in walletprovider.Instance) bool {
  	f, ok, err := androidkey.InstanceFacts(in)
  	return in.Evidence.Kind == androidkey.EvidenceKind && err == nil && (!ok || !f.ValidityRecorded())
  }
  // An instance's own facts only: an instance key recorded with
  // v0.80.0 or before is refused on its own, and the wallet attests a
  // new one.
  n, err := p.RevokeWhere(ctx, legacy, "registered before evidence facts were kept in full")
  ```

  Leave the option unset outside the window; set it in development,
  where a provider's stores may outlive its upgrades.
  `AssuranceProduction` takes it, for the window.
- [ ] **Hear of recheck refusals: `Config.OnRecheckRefused`.** It's
  called with each refusal and the instance as stored afterwards
  (revoked, suspended or still active), the provider's own `Policy`
  refusals among them: alert on it, and revoke from your own logic the
  instances a policy refusal leaves active. It's called even when
  revoking or suspending the instance failed: alert when its
  `KeyStatusesFor` isn't its `State`, and `Revoke` or `Suspend` it. It runs
  on the request's path, so hand slow work to another goroutine.
- [ ] **Run `FinishTransitions` hourly** (from any instance, or
  several: runs at once are safe). A transition whose process dies
  mid-way can leave its statuses unfinished where nothing else finds
  them: a `Resume` racing a `Suspend` whose `VALID` writes land after
  the suspension's, its process then dying, leaves the instance
  suspended, recorded as finished, and the attestations issued to it
  before reading `VALID` until they expire. `FinishTransitions` sets
  the statuses of every suspended or revoked instance whose statuses
  are pending, and reads them back through the latest recorded attestation
  expiry plus an hour. For older records it uses the last-seen time plus
  `MaxAttestationTTL` and an hour. It sets statuses again where any reads
  otherwise; that costs a status read per index of those instances'
  keys. It goes on past an instance it fails to finish, and its error,
  a `*walletprovider.FinishTransitionsError`, names each one; the next
  run tries them again. It leaves active instances alone: one a racing
  `Suspend` left with `SUSPENDED` statuses is refused by issuers until
  you `Resume` it again.
  For a large store, use `p.FinishTransitionsPage(ctx, after, limit)`.
  Start with an empty cursor and save the returned `After` after each
  call, including on error. The next call resumes at the first unfinished
  instance. After `Done`, reset the cursor for the next periodic sweep so
  it picks up transitions on instances already visited.
- [ ] **Run `SweepStatusLists` daily.** It deletes retired periods'
  list indices and gives instance keys recorded
  before retention existed their `RetainUntil`. `db.Sweep` then
  deletes keys past it. Budget storage for one extra period after a
  replica stops serving a list. During this period, faster replicas
  continue recording revocations for slower ones. Synchronize all
  replica and maintenance clocks and keep their maximum offset plus
  relying parties’ expiry leeway below one `StatusListPeriod`.

  With PostgreSQL, keep automatic analyze enabled for
  `oid4vc_status_indices`. Give the sweep a deadline that fits the
  maintenance window. If it expires, repeat the sweep with a fresh context
  to finish retiring the list.

  Before rolling out v0.95.0 to replicas that share status indices,
  pause `SweepStatusLists` on every older replica and maintenance job.
  An older sweeper can delete a list that a slower replica still serves.
  Resume sweeping on upgraded binaries, which can sweep concurrently. Route
  status changes, including suspensions and revocations, to upgraded
  replicas while versions coexist. sqlstore v0.21.1 requires the fixed root
  module. If you stay on sqlstore v0.21.0, select OID4VCgo v0.95.0 explicitly.
  [SQL module versions](sqlstore/README.md#versions)
- [ ] **`Config.InstanceKeyRetention`:** at least as long as an
  issuance may go unused and still be refreshed (90 days by default).
- [ ] **Retire unused registrations.** After upgrading every provider replica
  and its maintenance jobs, an administrator can call `RetireInstance` for
  one instance. The provider checks attestation expiry, key retention and
  completion of status transitions. Resume or revoke a suspended instance
  before retiring it. Ordinary retirement permits fresh enrollment. Revoked
  registrations retain a keyed digest for each registration credential.
  Back up the registration secret and digest table together.

  To retire idle instances automatically, choose a positive
  `Config.InstanceRetention` and schedule `RetireInactivePage`. Save its
  `After` cursor even when it returns an error. Start the next sweep with
  an empty cursor after `Done`. The default keeps registrations until an
  administrator retires them. See the [SQL rollout instructions](UPGRADING.md#wallet-provider-retirement-after-v0950).
- [ ] **Evidence verifiers:** Android Key Attestation
  (`walletprovider/androidkey`) and Apple App Attest
  (`walletprovider/appattest`). For App Attest, list each app's App ID
  (team ID and bundle ID) in `appattest.Verifier.Apps`, and leave
  `AllowDevelopment` unset in production, so only released builds
  register (`AssuranceProduction` refuses it). Both are rechecked
  before each Wallet and Key Attestation:
  unsetting `AllowDevelopment` at a production cutover, or removing an
  app from `Apps`, refuses the instances registered before it at their
  next request (a policy refusal: they stay active, and
  `OnRecheckRefused` hears of it; revoke them with `RevokeWhere` to
  make their attestations `INVALID`). App Attest proves the app, not where its keys are: claim
  `key_storage` for iOS keys only by a `KeyStorageRule` naming
  `KeyBindingAppAssertion`, and only if you rely on your app keeping
  them in the Secure Enclave. The Swift library's `HttpWalletProvider`
  is the iOS client of the protocol
  ([mobile/WALLET_PROVIDER.md](mobile/WALLET_PROVIDER.md)).

```go
p, err := walletprovider.New(cfg, walletprovider.Dependencies{
	Signer: key, Chain: chain,
	Instances: db.WalletProviderInstances(), InstanceKeys: db.WalletProviderInstanceKeys(),
	Challenges: db.WalletProviderChallenges(), StatusIndices: db.StatusIndices(),
	StatusListTokens: db.StatusListTokens(),
	Evidence: []walletprovider.EvidenceVerifier{androidVerifier},
	// Random defaults to crypto/rand.Reader.
})
if err != nil {
	log.Fatal(err)
}
mux.Handle("/", p.Handler()) // behind rate limiting
// StatusListBaseURI is https://<host>/statuslists: StatusLists serves
// /{start}/{n} under it, so strip the base path.
mux.Handle("/statuslists/", http.StripPrefix("/statuslists", p.StatusLists()))
go hourly(func() {
	if _, err := p.FinishTransitions(ctx); err != nil {
		log.Printf("finish wallet provider transitions: %v", err)
	}
})
go daily(func() {
	if _, err := p.SweepStatusLists(ctx); err != nil {
		log.Printf("sweep wallet provider status lists: %v", err)
	}
})
```

## Operation history

Attach `audittrail.WithMetadata` at the authenticated service boundary.
Generate a fresh 16-byte random correlation ID for each interaction. Derive
the actor pseudonym from the authenticated operator or service principal
with a tenant-scoped HMAC key, taking 16 bytes. Leave it zero for an unknown
actor. Assign background jobs their own service identity. Accept trace
context from another service only across an authenticated boundary.

The issuer's `Dependencies.Audit`, the verifier's
`TransactionsConfig.Audit` and the Wallet Provider's `Dependencies.Audit`
take one `audittrail.Recorder`, so one sink serves all three roles, and
`AssuranceProduction` requires it in each. Its `Record` writes each
`audittrail.Event` to a restricted log. Implement `audittrail.Referencer`
(`Reference`) as a role-scoped HMAC of the instance or transaction ID
when operators need to follow one resource between operations, with a
key of each role's own. Rotate this key at the retention boundary. Set
and enforce a retention period
for incident response, with restricted read access and deletion of expired
logs and backups. Keep consent claims, raw identifiers, free-text reasons,
protocol messages, tokens and signing material out of the log.

Registration, both attestation calls, operator transitions and bulk
cleanup have separate operation names. A bulk event's count includes
completed work before a failure. Resume from the returned cursor.
A verifier `verifier.presentation` success follows the accepted answer's
store update. A same-device flow still needs `verifier.redeem` from the
bound browser. A refusal leaves a pending transaction available for a
valid answer. Observe its configured expiry from the transaction store
when counting abandoned interactions.

Delivery is best-effort. Implement `audittrail.ErrorHandler` (`OnError`)
on the recorder and alert on it. Bound synchronous sink latency. Recover
a failed destination by replaying a durable logging queue. Repeating
issuance can issue a second credential. A deployment requiring atomic
business-state and event delivery must implement a transactional outbox
in its own persistence layer.

## Observability

The library emits no metrics and, apart from the Wallet Provider's
request log and one delivery-failure fallback, no log lines of its
own: everything below is silent until the deployment sets the hook or
reads the value. These are the points to wire, and what to alert on.

**Audit events** ([Operation history](#operation-history) above says
what to keep out of them). All three roles record `audittrail.Event`s
through one `audittrail.Recorder`, each event named by its role: the
issuer's `Dependencies.Audit` gets one per operation, the Credential,
Deferred Credential and Notification Endpoints' early HTTP refusals
included, named by its `issuer.AuditEventType`'s `Operation()`
(`issuer.request_credential`, `issuer.create_credential_offer`, …) with
`ClientID` and, on failure, the `ErrorCode` as `Detail` (never an
internal error's text); the verifier's `TransactionsConfig.Audit` gets
`verifier.begin`, `verifier.presentation`, `verifier.redeem`,
`verifier.close` and `verifier.forget`; the Wallet Provider's
`Dependencies.Audit` gets `provider.register`,
`provider.wallet_attestation`, `provider.key_attestation`,
`provider.suspend`, `provider.resume`, `provider.revoke`,
`provider.revoke_where`, `provider.revoke_page`,
`provider.revoke_matched`, `provider.finish_transitions`,
`provider.finish_page` and `provider.finish_transition`, with `Count`
for bulk work. Every event carries `Success`, the resource's pseudonym
when the recorder implements `audittrail.Referencer`, and the context's
correlation and actor, and logs as one `slog` group (`LogValue`):
`operation`, `time`, `outcome` (`success` or `failure`), then `count`,
`resource`, `client_id`, `detail`, `correlation` and `actor` when set.
Count events by operation and outcome for the success and refusal
rates. Delivery is best-effort: a sink error reaches the recorder's own
`OnError` (`audittrail.ErrorHandler`) with the event, and without that
is logged once at `slog` error level ("audit event delivery failed" with
the operation). Alert on either.

**Errors the handlers can't return.** The verifier's
`TransactionsConfig.OnError` receives transaction-store and Request
Object signing failures after a `server_error` response, and store
failures during a best-effort wallet-error lookup or `LastError` write;
`OnRefused` receives each refused answer with its full error (log it
as data: the sender chose parts of it), and `errors.As` to
`*verifier.Error` gives a status refusal's `Reason`. The issuer's
`CredentialHandlerConfig.OnError` and `ProtectedEndpointConfig.OnError`
receive, once, the error each POST was answered with;
`issuer.MetadataSigner.OnError`, `statuslist.Publisher.OnError` and
`identifierlist.Publisher.OnError` receive each failed signing or
background refresh, also when the cached token was served instead. Alert
on every `OnError`: the HTTP status alone doesn't show a cached list
being served because signing the next one fails.

**Status list fetches.** `statuslist.Cache` has no hook. A check whose
list can't be fetched fails with the fetch's error, and that failure is
kept for `CacheOptions.MaxFailureAge` (30 seconds by default, never
longer than `MaxAge`, 5 minutes by default), during which every check
of that list fails the same way; a list rolled back past the newest one
seen is refused with `statuslist.ErrRolledBack`. These surface as
refusals where the check was made: the verifier's `OnRefused`, the
wallet's `CheckStatus` error. Count them there by list URI, and alert
on a list that keeps failing past its failure age: its publisher is
down, or serving an old list.

**CRL refreshes.** `certrevocation.Refresher.Run` reports each failed
fetch to `RefresherConfig.OnError` with the URL and error, and each
accepted list to `OnAccept`; it logs nothing itself. Alert on repeated
failures for one URL and on an accepted list's `NextUpdate` approaching:
a missing or stale CRL fails closed.

**Wallet Provider.** `Handler` logs every request it refuses to
`Dependencies.Logger` (`slog.Default()` when nil): "walletprovider:
request refused" with `path`, `status`, `error_code` and the internal
`error` the response leaves out, at info level for a refusal and error
level for the provider's own failures (5xx); a 503 carries `Retry-After`.
Count the log by `error_code` and `status`: rising `evidence_rejected`,
429 `rate_limited` (`Config.InstanceLimit`'s refusals) or 429
`too_many_instance_keys` (`Config.MaxInstanceKeysPerPeriod`) are worth
a look; alert on 5xx. The same logger warns when a period's status lists
are full or an index couldn't be handed back, and records an error when
a status list can't be served or an instance's key statuses can't be set
after a transition; `Config.OnRecheckRefused` hears of each stored
evidence recheck that refused. Read `Provider.StatusListFill(ctx)` and
`Provider.SignerNotAfter()` from a periodic job as the list-fill and
signing-chain-expiry gauges.

**Rate limits.** `Config.InstanceLimit` above is the only admission
control in the library, and the deployment supplies its function. The
issuer and verifier packages refuse nothing for volume: put request
limits in front of their handlers, at the proxy or in `net/http`
middleware, and count refusals there. What the library does bound is
in the stores: `issuer.Limits.MaxTxCodeAttempts` per pre-authorized
code, and `MaxInstanceKeysPerPeriod` per Wallet Provider instance.

**The database.** `sqlstore` logs nothing. At startup, call
`db.CheckSchema(ctx)` (every migration applied; SQLite in WAL mode) and
`db.CheckDurability(ctx)`, and fail readiness on either; `db.Migrate`
applies each pending migration in a transaction of its own and returns
the first failure, so retrying it continues from the last one that
committed. `db.Sweep` returns how
many rows it deleted: record that count and its error per run, since a
sweep that keeps failing, or a count that stays zero while traffic
flows, means the tables grow with holders' data in them. Meter sealing
with `ReservedSeals` against `MaxSealsPerKey` and alert on
`ErrSealBudgetExhausted`
([counting sealing operations](sqlstore/README.md#counting-sealing-operations)).

**Readiness.** Compare `Assurance()` on the issuer, verifier, wallet
and Wallet Provider with each one's production level; call
`iss.CheckSigningCertificates(at)`, `metadata.CheckSigningCertificate(at)`
and each list publisher's `CheckSigningCertificate(at)` with the renewal
lead time, and read the Wallet Provider's `SignerNotAfter()`; and run
`db.CheckSchema` as above.

## Signing incidents and dependency outages

| Role or dependency | Effective time bound | Operator action |
| --- | --- | --- |
| Issuer and Authorization Server | Authorization codes, access tokens, offers and deferred requests expire at their recorded expiry. Production bounds `CredentialOfferLifetime` to one week and `DeferredTransactionLifetime` to 30 days. Issuer-minted access tokens are capped at 10 minutes. | Restore the grant store, signer and authorization service before resuming. Check a fresh consented issuance and a still-valid deferred record. Reoffering an expired grant requires a new authorization. |
| Verifier | `TransactionsConfig.Lifetime` bounds a pending request. A completed result can be collected for one further lifetime after the original expiry. | Restore the store, its sealing keys and the signer registered for the outstanding request. Expired requests need a new transaction and nonce. |
| Wallet Provider | Attestations expire at their issued `exp`, capped by the signing certificate. Outstanding attestations can remain usable until the relying party next checks status or they expire. | Restore instance and status stores together. Resume paged revocation and transition repair. Check the published list at an independent relying party. |
| Status list service | `CacheOptions.MaxAge` defaults to 5 minutes. Signed `exp`, `iat + ttl` and configured signed-age limits can shorten usability. A failed fetch is cached for `MaxFailureAge`, by default 30 seconds, bounded by `MaxAge`. | Restore publishing and fetch a newly signed list. A failure-cache period is a retry delay. Keep refusing a check that requires a fresh list until verification succeeds. |
| CRL distribution | The last accepted CRL is usable only through its signed freshness window, strictly before `nextUpdate`. `RefresherConfig.MaxInterval` defaults to one hour between passes. | Fetch once at startup, monitor refresh errors and time to expiry, and persist accepted rollback floors. On recovery, verify the expected CA, a current CRL and the retained floor before restoring traffic. |
| Server-side wallet | Issuer metadata and status obey their configured signed-age and expiry limits. The consented request, nonce and credential must all remain valid when the response is produced. | Isolate tenant credential stores, holder keys and consent sessions. Require holder authorization for signing. Restore the same key handles and sealed state before resuming. Restart expired interactions with holder consent. |

For planned rotation, provision the replacement in the signing service,
distribute the matching public certificate and trust policy to every
replica, and exercise issuance and verification with both generations.
Switch new signatures to the replacement. Keep public verification
material for the documented overlap of outstanding requests, attestations
and credentials. Keep the previous Verifier's private request signer
available until pending requests have drained or its configured overlap
deadline is reached. Retire each role's old private key when every operation
that still needs it has ended. The Verifier and Wallet Provider sections
give their request-signer and status-list overlap rules.

For suspected compromise, disable the affected signing key and stop new
issuance first. Remove trust for the compromised key where the deployment
controls it, publish the corresponding revocation information, and start
the provider's incident rule and paged revocation sweep for affected
instances. Save progress on partial failure. Restore service with an
independently provisioned key and validate both the new credential and
the expected refusal for a retired one. Reissue affected credentials
through the deployment's recovery and holder-consent process.

Give the pre-authorized grant at the Authorization Server's Token Endpoint
its own admission budget before proof verification and code redemption.
Combine per-client and network limits with an atomic per-code attempt
limit for Transaction Codes across replicas. Track aggregate refusals
without retaining submitted codes. Exercise a successful redemption and
a bounded refusal after restoring the token service.
