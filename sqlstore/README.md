# sqlstore

Durable stores for OID4VCgo's `issuer`, `verifier`, `walletflow`,
`statuslist` and `walletprovider` packages, in PostgreSQL or SQLite through `database/sql`. It's a Go
module of its own, `go.idfoundry.dev/oid4vcgo/sqlstore`, so the
library itself takes no database driver.

The package documentation ([doc.go](doc.go)) is the reference: setup,
migrations, atomicity, sealing and sweeping. This page is the short
version, and [DEPLOYING.md](../DEPLOYING.md) is the per-role checklist
for a deployment of several replicas. The [production examples](example_production_test.go)
exercise all four roles with a temporary SQLite database and dedicated trust roots.
Run them here with `go test -run '^ExampleDB_production' -v`.

## Setup

```go
import (
	"database/sql"

	_ "github.com/jackc/pgx/v5/stdlib" // or _ "modernc.org/sqlite"

	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

sqlDB, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
// A 32-byte key from your secret manager or KMS, never from the database.
sealer, err := sealing.AESGCMSealer(sealingKey)
db, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer})
if err := db.CheckSchema(ctx); err != nil { … } // run Migrate directly in the deployment step

deps := issuer.Dependencies{
	Nonces:               db.Nonces(),
	PreAuthorizedCodes:   db.PreAuthorizedCodes(),
	DeferredTransactions: db.DeferredTransactions(),
	Notifications:        db.Notifications(),
	CredentialOffers:     db.CredentialOffers(),
	// …
}
txs, err := verifier.NewTransactions(v, db.Transactions(verifier.TransactionCodec{Sealer: sealer}), cfg)
```

The Sealer is any `sqlstore.Sealer`; `sealing.AESGCMSealer` makes one
from a 32-byte key for every store here, not only the verifier's (its
result is a `sealing.Sealer`, which the verifier's `TransactionCodec`
takes too). With a Sealer, the issuer stores declare they
seal their records (`sealing.Store`), which an issuer under
`AssuranceProduction` requires of every store holding holders' data.

A remote key service can implement `sealing.SealerContext` to receive the operation's cancellation and deadline,
including for tenant migration and diagnostics. A canceled open leaves a
one-time record available to consume on retry.

walletflow's stores are `db.Credentials()`, `db.Authorizations()`,
`db.Grants()`, `db.Deferred()` and, with a Sealer, `db.Keys()`. Unlike
the others, `db.Keys()` returns `(*sqlstore.KeyStore, error)`: it fails
without a Sealer, as a wallet's private keys are never kept in the
clear. The four record stores report `Durable() == true`. Supply both
`db.Credentials()` and `db.Deferred()` to receive credentials in
production, even for a pre-authorized offer. With a Sealer, the four
also declare that they seal their records (`sealing.Store`), which
walletflow outside `Development` requires of them.

A `statuslist.Allocator`'s `Store` is `db.StatusIndices()`: the Status
List indices handed out, and their statuses, kept durably and shared
between processes, so no index is handed out twice. `Reserve` is one
`INSERT` on the `(uri, idx)` primary key, which a trigger counts in one
of 32 rows per list that `Reserved` sums, so concurrent reservations in
one list don't queue on one row; `Delete` deletes a retired list's rows
in bounded batches, then its count. On PostgreSQL, keep automatic vacuum
and analyze enabled on `oid4vc_status_indices`. Newly populated lists can
retire before planner statistics reflect their size. Give retirement a
context deadline suited to the database and retry an interrupted delete
with a fresh context. Completed batches stay committed.

```go
alloc := &statuslist.Allocator{
	Lists: []statuslist.AllocatorList{{URI: "https://issuer.example/statuslists/1", Size: 1 << 16}},
	Store: db.StatusIndices(),
}
```

A `walletprovider.Provider`'s stores are `db.WalletProviderInstances()`,
`db.WalletProviderInstanceKeys()` and `db.WalletProviderChallenges()`,
with `db.StatusIndices()` for its status list indices. An instance's
`Create` reserves each registration credential's keyed digest and inserts
the instance in one transaction. The unique `key_thumbprint` and
`credential_id` columns also cover registrations from earlier releases.
Instances without an evidence credential ID store SQL `NULL`.
`Update` compares the stored revision and both registration credentials.
An instance key's `Create` is
one `INSERT` on its thumbprint, the primary key, so one key belongs to
one instance; its `Update` is one
`UPDATE … WHERE id = ? AND revision = ? AND instance_id = ?`, and both
store its `RetainUntil` for `Sweep`; `List`
walks one instance's keys on an `(instance_id, id)` index. A challenge's `Consume` is one
`DELETE … RETURNING`.

Migration 0016 binds a Wallet Provider's status-list period to its base
URI. The instance store also persists revocation rules shared by every
replica. Install or lift one with `SetRevocationRule` and use
`Provider.RevokeWherePage` to apply it to previously registered instances.

Migration 0017 adds the registration HMAC key and digest tables. Retiring
a revoked registration removes the instance and keeps its individual
digests. Ordinary retirement releases the digests for fresh enrollment.
Back up and restore both tables with the instance records. Upgrade every
writer before enabling retirement. [Wallet Provider rollout](../UPGRADING.md#wallet-provider-retirement-after-v0950)

```go
deps := walletprovider.Dependencies{
	Instances:     db.WalletProviderInstances(),
	InstanceKeys:  db.WalletProviderInstanceKeys(),
	Challenges:    db.WalletProviderChallenges(),
	StatusIndices: db.StatusIndices(),
	// …
}
```

SQLite (for example [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite),
pure Go, no cgo) needs WAL mode and a busy timeout:

```go
sql.Open("sqlite", "file:store.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
```

`Migrate` and `CheckSchema` refuse a database not in WAL mode, an
in-memory one among them: in tests, use a file under `t.TempDir()`.

For acknowledged commits to survive power loss, configure SQLite WAL with
`synchronous=FULL` or `EXTRA` in the DSN on every connection. On PostgreSQL,
enable `fsync` and choose a `synchronous_commit` mode that flushes the local
WAL (normally `on`). Call `DB.CheckDurability(ctx)` at startup to check the
writer connection settings. For failover, configure synchronous replicas
and an appropriate remote commit mode as well.

## A whole issuer deployment

A Credential Issuer also runs a `fapigo/server` Authorization Server and
checks access tokens with `fapigo/serverresource`, whose stores are
FAPIgo's: [`go.idfoundry.dev/fapigo/sqlstore`](https://pkg.go.dev/go.idfoundry.dev/fapigo/sqlstore)
implements them. Both modules share one database, one `*sql.DB` and one
sealer:

```go
issuerDB, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer})
asDB, err := fapisqlstore.New(sqlDB, fapisqlstore.Postgres, fapisqlstore.Options{Sealer: sealer, ClientIssuer: asCfg.Issuer})
// The Credential Endpoint's DPoP nonces, never the Authorization Server's:
rsDB, err := fapisqlstore.New(sqlDB, fapisqlstore.Postgres, fapisqlstore.Options{TablePrefix: "fapigo_rs_", Sealer: sealer})
// Migrate each; take server.Dependencies' stores from asDB (Revocation
// as asDB.BatchingRevocation(), which batches revocation checks),
// serverresource.Options.Nonces from rsDB, issuer.Dependencies' from issuerDB.
```

Set `server.Dependencies.PushedRequestLookup` to `asDB.PushedRequestLookup()` for the Authorization Server.

Use the Authorization Server's exact issuer on each FAPIgo handle that
reads or provisions clients and their keys. FAPIgo migration 0006 leaves
existing client rows unassigned. Follow the registry cutover before
enabling issuer binding on an existing database. [Upgrade instructions](../UPGRADING.md#authorization-servers-and-wallets-after-v0950)

A Credential Endpoint running apart from the Authorization Server takes
its stores from `fapisqlstore.ResourceServer(asDB, rsDB)`: the server's
revocations (as `BatchingRevocation`), replay records and access
tokens, and its own DPoP nonces.

Their tables don't collide (`oid4vc_…` here, FAPIgo's `TablePrefix`,
`fapigo_` by default — never one starting `oid4vc_`), each migrates its
own tables under its own version table and Postgres advisory lock, one
schema or SQLite file holds both, and one sealer serves both, each
binding its records to additional data of its own. Sweep each. See
[doc.go](doc.go)'s "A whole issuer deployment".

## Running it

- **Migrations** are embedded and versioned. `Migrate` applies the
  missing ones and is safe to run from several processes at once; nothing
  migrates implicitly.
- **Isolation**: table names are fixed (`oid4vc_issuer_nonces`, …),
  and PostgreSQL store handles accept an explicit `Options.Schema`. Set it to
  the existing tenant schema. Queries, migration and sweep locks, and status
  trigger writes then select that schema for every operation. Deployments or tenants
  behind a PostgreSQL pooler each need a database or a backend login role
  whose default `search_path` selects their schema. Keep a pool per
  (database, backend role). A DSN-selected schema on a shared pool can
  cross tenant boundaries. Run `Migrate` and `BindRecords` directly against
  each tenant's PostgreSQL database. Run `Migrate` with the tenant’s
  `SealContext` on a verified connection to enroll its sealed marker. Each
  binding batch authenticates it. Use `CheckRecords` to count rows per table
  that still fail to open in the tenant context. On SQLite, use a file per tenant.
  See [tenant isolation and recovery](../DEPLOYING.md#every-role-the-database).
- **Sweeping**: stores never delete expired records. Call
  `db.Sweep(ctx, time.Now())` every few minutes, from every instance
  (on PostgreSQL, a run that finds another under way stops). It sweeps
  the issuer, verifier and Wallet Provider tables, never the wallet's. walletflow forgets an expired
  authorization, with its keys, when `Wallet.KeysInUse` lists the
  authorizations or `ResumeIssuance` is called for it: a wallet should
  call `KeysInUse` periodically, or abandoned authorizations stay.
  Status List indices are never swept: an index once handed out is
  never reused while its list is in use, and `StatusIndices().Delete`
  forgets a list retired for good (a Wallet Provider's
  `SweepStatusLists` does, daily say). A Wallet Provider's challenges
  are swept after their `ExpiresAt`, and its instance keys after their
  `RetainUntil` (a key written before it existed, once it next moves);
  its instances never are. Record each run's count and error: the
  [Observability](../DEPLOYING.md#observability) section of DEPLOYING.md
  says what to watch, here and in the roles over the stores.
- **Sealing**: with `Options.Sealer` every issuer, walletflow and
  Wallet Provider record is sealed, bound to its table and key. Keys, Owners, hashes and expiry
  times stay readable, for lookups and sweeping. A verifier transaction
  isn't sealed whole: its `TransactionCodec`, with its own Sealer or the
  DB's, seals only the response decryption key (or the secret of a
  request whose key `verifier.TransactionsConfig.ResponseKeys` holds
  elsewhere) and the verified claims,
  bound to the owner, same-device flag, browser binding hash, origin and
  query, and (`TransactionCodec` version 2) its status, expiry, nonce,
  state and kid, which stay readable. Its response_code hash and last
  error are unprotected, and a whole older copy of the record still
  opens, so the database must be trusted for those. The key rotation procedure below also covers stored wallet keys, refresh grants and dormant Wallet Provider instances.
- **Sharing**: Credential Issuers may share the issuer tables (every
  record but a Credential Offer, found by its reference alone, keeps
  its Owner). A wallet's tables belong to one user.

## Rotating sealing keys

1. Give the new physical key its own version in your KMS. Deploy FAPIgo's
   `RotatingSealer(old, new)` on every reader before switching writers to
   `RotatingSealer(new, old)`. Let the last transaction using the old primary
   finish. The ciphertext format stays compatible with older replicas.
2. For each tenant using a `SealContext`, run `Migrate` through the new-primary
   ring on a verified tenant connection. This refreshes the tenant marker.
   Open a separate maintenance `DB` with the **new key alone**, the same
   tenant context and schema. An old key in that handle would make old rows
   count as current. A contextless deployment uses its dedicated tenant key.
   Finish any tenant-binding migration independently.
3. Inventory with `RekeyRecords(ctx, nil, cursor, 100)`. Start each pass at
   a nil cursor, sum `Current` and `Remaining`, and follow `Next` until nil.
   Supply the previous key to rewrite rows. Each page checks the stored bytes
   before replacing them. A failed page rolls back and can be retried from
   its incoming cursor. Save the counts, cursor and completion flag together. Keep checkpoints private because they contain row IDs.

   ```go
   // maintenance uses the new key alone. Load the last committed cursor on restart.
   for {
       page, err := maintenance.RekeyRecords(ctx, old, cursor, 100)
       if err != nil {
           return err
       }
       if err := saveProgress(page); err != nil {
           return err
       }
       if page.Next == nil {
           break
       }
       cursor = page.Next
   }
   ```

4. Start a fresh inventory at nil after the old writers have drained.
   A multi-page pass can race new inserts or updates behind its cursor.
   Repeat the rewrite and inventory until a complete inventory reports zero
   remaining. Investigate any unreadable row against the tenant inventory.
   Test a new backup by restoring it separately, using only the active key.
   Keep access to the old key for older backups until they expire or are
   replaced. Verifier transaction fields and FAPIgo's own tables have separate
   codecs and lifetimes. Account for them before retiring a shared key.

### Counting sealing operations

A live row count cannot measure AES-GCM nonce usage. To meter a fresh
physical key, reserve a block before installing it on a writer:

```go
writer, err := ledger.ReserveSealBudget(ctx, keyVersion, key, 10_000)
```

Pass the returned sealer wherever that key is used. Reserve each key separately
before assembling a rotation ring. All replicas, tenants, verifier codecs
and other modules sharing the key must draw from the **same durable ledger
and key version**. Run `Migrate` on the ledger first. Each allocation
commits independently of application transactions. Opening spends nothing.
A failed seal, a rolled-back application transaction and a lost allocation
all remain charged. An exhausted allocation returns `ErrSealBudgetExhausted`.
Reserve a fresh block for the writer while the ledger has capacity.

Monitor `ledger.ReservedSeals(ctx, keyVersion)` as a conservative lifetime
total. Alert early, for example at half of `sqlstore.MaxSealsPerKey` (2³²).
This leaves room to move traffic and reseal retained rows. Start with a
fresh key if past usage is unknown. Protect the ledger from rollback,
including during backup recovery or failover. If its high-water mark is
uncertain, switch to a fresh key before issuing further allocations.

If a sealing key was exposed, re-encrypting the database cannot undo access
to old copies. Revoke affected refresh grants, replace affected holder keys
and reissue their credentials as appropriate. Include encrypted backups and
other users of the same key in the incident inventory.

## Signed requests for SQL-backed clients

FAPIgo/sqlstore v0.14.1 preserves `require_signed_request_object` for clients
that require signed Request Objects at the Pushed Authorization Request (PAR)
endpoint. Upgrade every process that reads or writes SQL client registrations
before enabling the setting. For existing registrations that require signing,
reapply that requirement from your provisioning inventory after the rollout.
Earlier registration documents omitted the setting.
[FAPIgo SQL v0.14.1](https://github.com/IDFoundry/FAPIgo/releases/tag/sqlstore/v0.14.1)

## Versions

The table lists the root release tagged with each sqlstore release and
the minimum root version in that sqlstore release's `go.mod`. Run
`Migrate` once after upgrading the modules. [Upgrade guide](../UPGRADING.md)

From v0.24.0, sqlstore is published at `go.idfoundry.dev/oid4vcgo/sqlstore`
and requires the root at `go.idfoundry.dev/oid4vcgo` (v0.99.0 or later).
Releases up to v0.23.0 were published at `github.com/idfoundry/oid4vcgo/sqlstore`.
[Module path change](../UPGRADING.md#new-module-paths-oid4vcgo-and-fapigo)

To install the v1.0.0 root and v0.37.2 SQL releases together, use Go
1.27.5 or later and run

```sh
go get go.idfoundry.dev/oid4vcgo@v1.0.0 go.idfoundry.dev/oid4vcgo/sqlstore@v0.37.2
```

Installing sqlstore v0.37.2 alone selects root v0.115.1, as listed
below, with the FAPIgo v1.0.0 and FAPIgo SQL v0.19.0 that sqlstore
requires. Use the paired command above for the v1.0.0 root, the first
stable release of the library, which changes no code
([upgrade guide](../UPGRADING.md)). Neither needs a migration. The SQL
module is still v0, and on `main` it requires root v0.115.1.

```sh
go get go.idfoundry.dev/oid4vcgo/sqlstore@v0.37.2
```

Run OID4VCgo migrations through 0018, which adds the shared sealing budget
table for PostgreSQL and SQLite. Deployments that also store FAPIgo
client registrations in SQL must apply FAPIgo migration 0006 and bind
existing clients to their verified issuer before serving traffic with
`ClientIssuer`. [Authorization Server upgrade steps](../UPGRADING.md#authorization-servers-and-wallets-after-v0950)

On the v0.21 line, sqlstore v0.21.1 selects root v0.95.0, which preserves
Wallet Provider revocations across status-list retirement. With sqlstore
v0.21.0, select root v0.95.0 or later explicitly for that fix.
[Wallet Provider deployment checklist](../DEPLOYING.md#wallet-provider)

| sqlstore | Released with | Requires oid4vcgo | Migrations |
|---|---|---|---|
| v0.37.2 | v1.0.0 | v0.115.1 | 0001–0018 |
| v0.37.1 | v0.115.1 | v0.115.0 | 0001–0018 |
| v0.37.0 | v0.115.0 | v0.114.0 | 0001–0018 |
| v0.36.1 | v0.114.0 | v0.113.0 | 0001–0018 |
| v0.36.0 | v0.113.0 | v0.112.0 | 0001–0018 |
| v0.35.1 | v0.112.1 | v0.112.0 | 0001–0018 |
| v0.35.0 | v0.112.0 | v0.111.1-0.20261228110110-e26352b85a5a | 0001–0018 |
| v0.34.0 | v0.111.0 | v0.110.1-0.20261227020058-483b6f387531 | 0001–0018 |
| v0.33.2 | v0.110.0 | v0.109.1 | 0001–0018 |
| v0.33.1 | v0.109.1 | v0.109.0 | 0001–0018 |
| v0.33.0 | v0.109.0 | v0.108.0 | 0001–0018 |
| v0.32.0 | v0.108.0 | v0.107.2-0.20261221233539-94d052e69976 | 0001–0018 |
| v0.31.0 | v0.107.1 | v0.106.1-0.20261221083750-d9a2c17407b3 | 0001–0018 |
| v0.30.0 | v0.107.0 | v0.106.1-0.20261221083750-d9a2c17407b3 | 0001–0018 |
| v0.29.1 | v0.106.0 | v0.102.0 | 0001–0018 |
| v0.29.0 | v0.105.0 | v0.102.0 | 0001–0018 |
| v0.28.0 | v0.103.0 | v0.102.0 | 0001–0018 |
| v0.27.0 | v0.102.0 | v0.100.1-0.20261209232802-1408a90d8ad0 | 0001–0018 |
| v0.26.0 | v0.101.0 | v0.100.1-0.20261209232802-1408a90d8ad0 | 0001–0018 |
| v0.25.0 | v0.100.0 | v0.99.1-0.20261208105708-ef613c4d75b4 | 0001–0018 |
| v0.24.0 | — (sqlstore alone) | v0.99.0 | 0001–0017 |
| v0.23.0 | v0.98.0 | v0.97.1-0.20261204103625-6751dd715ccf | 0001–0017 |
| v0.22.0 | v0.96.0 | v0.95.1-0.20261202145908-9f95f3d15190 | 0001–0017 |
| v0.21.1 | — (a patch) | v0.95.0 | 0001–0016 |
| v0.21.0 | v0.94.0 | v0.93.1-0.20261130172842-5b5f3819e7fe | 0001–0016 |
| v0.20.0 | v0.92.0 | v0.82.0 | 0001–0015 |
| v0.19.1 | v0.91.1 | v0.82.0 | 0001–0014 |
| v0.19.0 | v0.91.0 | v0.82.0 | 0001–0014 |
| v0.18.0 | v0.89.0 | v0.82.0 | 0001–0014 |
| v0.17.0 | v0.87.0 | v0.82.0 | 0001–0014 |
| v0.16.0 | v0.85.0 | v0.82.0 | 0001–0014 |
| v0.15.0 | v0.84.0 | v0.82.0 | 0001–0014 |
| v0.14.0 | v0.82.0 | v0.82.0 | 0001–0014 |
| v0.13.1 | v0.81.0 | v0.76.0 | 0001–0014 |
| v0.13.0 | v0.80.0 | v0.76.0 | 0001–0014 |
| v0.12.2 | v0.79.0 | v0.76.0 | 0001–0014 |
| v0.12.1 | v0.77.0 | v0.76.0 | 0001–0014 |
| v0.12.0 | v0.76.0 | v0.76.0 | 0001–0014 |
| v0.11.1 | v0.75.3 | v0.73.0 | 0001–0014 |
| v0.11.0 | v0.74.0 | v0.73.0 | 0001–0014 |
| v0.10.0 | v0.73.0 | v0.73.0 | 0001–0014 |
| v0.9.1 | v0.72.0 | v0.69.0 | 0001–0013 |
| v0.9.0 | v0.69.0 | v0.69.0 | 0001–0012 |
| v0.8.0 | v0.68.0 | v0.68.0 | 0001–0008 |
| v0.7.1 | — (a patch) | v0.66.0 | 0001–0007 |
| v0.7.0 | v0.67.0 | v0.66.0 | 0001–0006 |
| v0.6.0 | v0.65.0 | v0.65.0 | 0001–0005 |
| v0.5.0 | v0.64.0 | v0.64.0 | 0001–0004 |
| v0.4.0 | v0.63.0 | v0.57.0 | 0001–0003 |
| v0.3.0 | v0.61.0 | v0.57.0 | 0001–0003 |
| v0.2.1 | v0.59.0 | v0.57.0 | 0001–0003 |
| v0.2.0 | v0.58.0 | v0.57.0 | 0001–0003 |
| v0.1.0 | v0.57.1 | v0.57.0 | 0001–0003 |

## Tests

The tests run every contract suite — `issuer/issuertest`,
`verifier/verifiertest`, `walletflow/storetest`,
`walletprovider/walletprovidertest` and `statuslist/statuslisttest`, the shared-store
ones with a separate `*sql.DB` per goroutine — against SQLite, and
against PostgreSQL too when `SQLSTORE_POSTGRES_DSN` is set:

```sh
docker run --rm -d --name sqlstore-pg -p 55432:5432 -e POSTGRES_PASSWORD=x postgres:17-alpine
SQLSTORE_POSTGRES_DSN='postgres://postgres:x@127.0.0.1:55432/postgres?sslmode=disable' go test -race ./...
docker stop sqlstore-pg
```

Each run works in a schema of its own, dropped when it ends.
