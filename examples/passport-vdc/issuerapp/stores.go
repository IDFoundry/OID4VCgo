package issuerapp

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	fapisqlstore "go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"

	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/internal/statefile"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	oid4vcgostorage "go.idfoundry.dev/oid4vcgo/storage"

	_ "modernc.org/sqlite" // the "sqlite" database/sql driver, for OpenDatabase
)

// stores are the Authorization Server's, the Credential Endpoint's
// resource verifier's and the Credential Issuer's stores: in memory, or
// in Config.Database.
type stores struct {
	transactions storage.TransactionStore
	grants       storage.GrantStore
	replay       storage.ReplayStore
	revocation   storage.RevocationStore
	dpopNonces   storage.NonceStore // the Credential Endpoint's, never the server's

	nonces        issuer.NonceStore
	preAuthCodes  issuer.PreAuthorizedCodeStore
	deferred      issuer.DeferredTransactionStore
	notifications issuer.NotificationStore

	// statusIndices are the status list's index reservations and
	// statuses (statuslist.Allocator's Store). In memory, they're kept
	// in a file in Config.StateDir instead, when set (loadStatusList).
	statusIndices statuslist.IndexStore

	// statusTokens share the status lists' signed tokens between
	// processes serving them (statuslist.Publisher.Tokens): nil in
	// memory.
	statusTokens statuslist.TokenStore

	sweep func(ctx context.Context, now time.Time) error // nil in memory
}

func memoryStores() stores {
	return stores{
		transactions: memstore.NewTransactionStore(), grants: memstore.NewGrantStore(),
		replay: memstore.NewReplayStore(), revocation: memstore.NewRevocationStore(),
		dpopNonces:    memstore.NewNonceStore(),
		nonces:        oid4vcgostorage.NewNonceStore(),
		preAuthCodes:  oid4vcgostorage.NewPreAuthorizedCodeStore(),
		deferred:      oid4vcgostorage.NewDeferredTransactionStore(),
		notifications: oid4vcgostorage.NewNotificationStore(),
		statusIndices: &statuslist.MemoryIndexStore{},
	}
}

// resourceTablePrefix keeps the Credential Endpoint's DPoP nonces
// apart from the Authorization Server's, which it must never accept
// (RFC 9449 §8, §9).
const resourceTablePrefix = "fapigo_rs_"

// databaseStores are the stores in db, a SQLite database, migrated:
// fapigo/sqlstore's for the Authorization Server and the resource
// verifier, oid4vcgo/sqlstore's for the Credential Issuer, all sealed by
// sealer.
func databaseStores(ctx context.Context, db *sql.DB, sealer sqlstore.Sealer) (stores, error) {
	issuerDB, err := sqlstore.New(db, sqlstore.SQLite, sqlstore.Options{Sealer: sealer})
	if err != nil {
		return stores{}, fmt.Errorf("issuerapp: database: %w", err)
	}
	if err := issuerDB.Migrate(ctx); err != nil {
		return stores{}, fmt.Errorf("issuerapp: database: %w", err)
	}
	s := stores{
		nonces: issuerDB.Nonces(), preAuthCodes: issuerDB.PreAuthorizedCodes(),
		deferred: issuerDB.DeferredTransactions(), notifications: issuerDB.Notifications(),
		statusIndices: issuerDB.StatusIndices(), statusTokens: issuerDB.StatusListTokens(),
	}
	if err := s.useAuthorizationDatabase(ctx, db, sealer); err != nil {
		return stores{}, err
	}
	sweepAuthorization := s.sweep
	s.sweep = func(ctx context.Context, now time.Time) error {
		_, err := issuerDB.Sweep(ctx, now)
		return errors.Join(err, sweepAuthorization(ctx, now))
	}
	return s, nil
}

func (s *stores) useAuthorizationDatabase(ctx context.Context, db *sql.DB, sealer sqlstore.Sealer) error {
	asDB, err := fapisqlstore.New(db, fapisqlstore.SQLite, fapisqlstore.Options{Sealer: sealer})
	if err != nil {
		return fmt.Errorf("issuerapp: authorization database: %w", err)
	}
	rsDB, err := fapisqlstore.New(db, fapisqlstore.SQLite, fapisqlstore.Options{TablePrefix: resourceTablePrefix, Sealer: sealer})
	if err != nil {
		return fmt.Errorf("issuerapp: resource database: %w", err)
	}
	for _, store := range []*fapisqlstore.DB{asDB, rsDB} {
		if err := store.Migrate(ctx); err != nil {
			return fmt.Errorf("issuerapp: database: %w", err)
		}
	}
	s.transactions, s.grants = asDB.Transactions(), asDB.BatchingGrants()
	s.replay, s.revocation = asDB.Replay(), asDB.BatchingRevocation()
	s.dpopNonces = rsDB.Nonces()
	s.sweep = func(ctx context.Context, now time.Time) error {
		_, asErr := asDB.Sweep(ctx, now)
		_, rsErr := rsDB.Sweep(ctx, now)
		return errors.Join(asErr, rsErr)
	}
	return nil
}

// OpenDatabase opens the SQLite database at path, creating it if need
// be, for Config.Database, and the sealer for Config.DatabaseSealer,
// under a key kept in keyPath (created, readable only by its owner, if
// there is none). A demo shortcut: a deployment keeps the key in a
// secret manager or KMS, never beside the database.
func OpenDatabase(path, keyPath string) (*sql.DB, sqlstore.Sealer, error) {
	key, err := os.ReadFile(keyPath) // #nosec G304 -- operator-supplied state directory
	if errors.Is(err, fs.ErrNotExist) {
		key = make([]byte, 32)
		if _, err = rand.Read(key); err == nil {
			err = statefile.WriteAtomic(keyPath, key)
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("issuerapp: database key: %w", err)
	}
	sealer, err := sealing.AESGCMSealer(key)
	if err != nil {
		return nil, nil, fmt.Errorf("issuerapp: database key %s: %w", keyPath, err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, nil, fmt.Errorf("issuerapp: open database: %w", err)
	}
	return db, sealer, nil
}
