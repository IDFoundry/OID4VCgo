package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// wpNotFound turns errNoRow into walletprovider.ErrNotFound.
func wpNotFound(what, id string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errNoRow):
		return fmt.Errorf("sqlstore: %s %q: %w", what, id, walletprovider.ErrNotFound)
	}
	return fmt.Errorf("sqlstore: %s %q: %w", what, id, err)
}

// insertNew runs t's insert, an INSERT … ON CONFLICT DO NOTHING, saving
// v under id, and reports walletprovider.ErrExists if it inserted
// nothing: a row already held id, or another of the table's unique
// columns' values.
func insertNew[T any](t *table[T], ctx context.Context, id string, v T) error {
	if !storableKeys(id) || !storableArgs(t.rowOf(v).extra) {
		return errUnstorableKey
	}
	vals, err := t.values(ctx, id, v)
	if err != nil {
		return err
	}
	return t.d.writeOne(ctx, func(q querier) error {
		return insertProviderRow(ctx, q, t.sql.insert, id, vals)
	})
}

func insertProviderRow(ctx context.Context, q querier, statement, id string, vals []any) error {
	res, err := q.ExecContext(ctx, statement, append([]any{id}, vals...)...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	switch {
	case err != nil:
		return err
	case n == 0:
		return walletprovider.ErrExists
	}
	return nil
}

// instanceRecord is an Instance as an InstanceStore encodes it: its Key
// as the bytes it holds, which encoding a json.RawMessage would
// compact, or refuse were they not JSON.
type instanceRecord struct {
	walletprovider.Instance
	Key []byte `json:"Key"`
}

// InstanceStore is a walletprovider.InstanceStore:
// walletprovider.Dependencies.Instances. Each instance is a row keyed
// by its ID, its record sealed when the DB has a Sealer, beside the
// readable key_thumbprint, credential_id and revision columns: a UNIQUE
// constraint on key_thumbprint and on credential_id (NULL when the
// instance has no CredentialID) protects live registrations. Create
// claims both credentials and inserts the instance in one transaction.
// Update checks the revision and both registration credentials.
// The record holds the instance's public keys, its
// registration evidence's summary, its App Attest key and counter, and
// the operator's Reason for a suspension or revocation: nothing secret,
// but sealing keeps a database writer from altering it unnoticed —
// though not from putting back an older copy, an older Counter with it,
// which would let an App Attest assertion the provider accepted be
// accepted again: the database must be trusted for that.
// Sweep leaves registrations in place. Provider.RetireInstance and
// Provider.RetireInactivePage can retire them once their keys and
// attestations expire.
type InstanceStore struct {
	t *table[walletprovider.Instance]
}

var (
	_ walletprovider.InstanceStore = (*InstanceStore)(nil)
	_ sealing.Store                = (*InstanceStore)(nil)
	_ sealing.Store                = (*InstanceKeyStore)(nil)
	_ sealing.Store                = (*ChallengeStore)(nil)
)

// SealsRecords implements sealing.Store, for
// walletprovider.Config.RequireSealedStore: whether the DB has a Sealer.
func (s *InstanceStore) SealsRecords() bool { return s.t.d.sealer != nil }

// SealsRecords implements sealing.Store, for
// walletprovider.Config.RequireSealedStore: whether the DB has a Sealer.
func (s *InstanceKeyStore) SealsRecords() bool { return s.t.d.sealer != nil }

// SealsRecords implements sealing.Store, for
// walletprovider.Config.RequireSealedStore: whether the DB has a Sealer.
func (s *ChallengeStore) SealsRecords() bool { return s.t.d.sealer != nil }

// WalletProviderInstances returns d's walletprovider.InstanceStore.
func (d *DB) WalletProviderInstances() *InstanceStore {
	t := &table[walletprovider.Instance]{
		d: d, name: "walletprovider_instances", sql: tableSQL{insert: d.sql.wpInstanceInsert, get: d.sql.wpInstanceGet},
		rowOf: func(in walletprovider.Instance) row {
			return row{extra: []any{in.KeyThumbprint, revisionArg(in.Revision), credentialIDArg(in.CredentialID)}}
		},
	}
	t.encode = func(ctx context.Context, id string, in walletprovider.Instance) ([]byte, error) {
		return d.encodeRecord(ctx, t.name, id, instanceRecord{Instance: in, Key: in.Key})
	}
	t.decode = func(ctx context.Context, id string, data []byte) (walletprovider.Instance, error) {
		var r instanceRecord
		if err := d.decodeRecord(ctx, t.name, id, data, &r); err != nil {
			return walletprovider.Instance{}, err
		}
		if r.ID != id {
			return walletprovider.Instance{}, fmt.Errorf("%w: wallet instance %q is stored as %q", ErrRecordFormat, r.ID, id)
		}
		r.Instance.Key = r.Key
		return r.Instance, nil
	}
	return &InstanceStore{t}
}

// credentialIDArg is id as the credential_id argument: NULL when it's
// empty, which the column's UNIQUE index lets any number of rows hold.
func credentialIDArg(id string) any {
	if id == "" {
		return nil
	}
	return id
}

// revisionArg is rev as a BIGINT argument: callers store revisions
// from 1 up, and Update refuses one that would pass math.MaxInt64.
func revisionArg(rev uint64) int64 {
	return int64(min(rev, math.MaxInt64)) // #nosec G115 -- capped at math.MaxInt64
}

// Get implements walletprovider.InstanceStore.
func (s *InstanceStore) Get(ctx context.Context, id string) (walletprovider.Instance, error) {
	in, err := s.t.get(ctx, id)
	return in, wpNotFound("wallet instance", id, err)
}

// HasRegistrationKey reports ownership using the indexed thumbprint, including
// instances registered before cross-role checks were introduced.
func (s *InstanceStore) HasRegistrationKey(ctx context.Context, tp string) (bool, error) {
	var exists bool
	err := s.t.d.db.QueryRowContext(ctx, s.t.d.sql.wpRegistrationKeyExists, tp).Scan(&exists)
	return exists, err
}

// guardKeyRole holds the SQLite write lock or a transaction-scoped Postgres
// lock for this key until insertion. At READ COMMITTED the lookup sees the
// preceding writer's commit.
func (d *DB) guardKeyRole(ctx context.Context, q querier, tp, otherRole string) error {
	if d.dialect == Postgres {
		table := tableName(d.schema, "walletprovider_instances")
		if _, err := q.ExecContext(ctx, postgresKeyRoleLock, tp, table); err != nil {
			return err
		}
	}
	var exists bool
	if err := q.QueryRowContext(ctx, otherRole, tp).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return walletprovider.ErrInstanceKeyRegistered
	}
	return nil
}

// Create atomically claims registration credentials and records the instance.
// A uniqueness or storage failure rolls back every claim.
func (s *InstanceStore) Create(ctx context.Context, in walletprovider.Instance) error {
	if !storableKeys(in.ID) || !storableArgs(s.t.rowOf(in).extra) {
		return errUnstorableKey
	}
	in.Revision = 1
	vals, err := s.t.values(ctx, in.ID, in)
	if err != nil {
		return err
	}
	err = s.t.d.write(ctx, func(q querier) error {
		if err := s.t.d.guardKeyRole(ctx, q, in.KeyThumbprint, s.t.d.sql.wpInstanceKeyExists); err != nil {
			return err
		}
		if _, err := s.t.d.reserveRegistration(ctx, q, in, true); err != nil {
			return err
		}
		return insertProviderRow(ctx, q, s.t.sql.insert, in.ID, vals)
	})
	return wpNotFound("create wallet instance", in.ID, err)
}

// Update implements walletprovider.InstanceStore: one UPDATE … WHERE
// id = ? AND revision = ?, a compare-and-swap across every process
// sharing the database. It refuses an update changing the instance's
// KeyThumbprint or CredentialID.
func (s *InstanceStore) Update(ctx context.Context, in walletprovider.Instance) error {
	next := in
	next.Revision++
	return updateRevision(ctx, s.t, revisioned{
		what: "update wallet instance", update: s.t.d.sql.wpInstanceUpdate, read: s.t.d.sql.wpInstanceRevision,
		fixedName: "key thumbprint",
	}, in.ID, in.Revision, in.KeyThumbprint, next, credentialIDArg(in.CredentialID))
}

// revisioned is a table whose rows a compare-and-swap updates: update
// sets the sweep_after, record and revision of the row whose id,
// revision and fixed column — one an update may not change — are as
// given, and read selects a row's revision and fixed column.
type revisioned struct {
	what, update, read, fixedName string
}

// updateRevision stores next as the record of id, with revision rev+1
// and its row's sweep_after, if its row's revision is rev and its fixed
// column fixed: one UPDATE (r.update). Should it update nothing, it reads the row (r.read) to
// say why: it's unknown, its fixed column differs, or its revision.
func updateRevision[T any](ctx context.Context, t *table[T], r revisioned, id string, rev uint64, fixed string, next T, otherFixed ...any) error {
	if !storableKeys(id) {
		return wpNotFound(r.what, id, errNoRow)
	}
	var n int64
	// A revision past math.MaxInt64, or a fixed value no row can hold,
	// matches no row.
	if rev < math.MaxInt64 && storableKeys(fixed) && storableArgs(otherFixed) {
		data, err := t.encodeOf(ctx, id, next)
		if err != nil {
			return wpNotFound(r.what, id, err)
		}
		err = t.d.writeOne(ctx, func(q querier) error {
			args := []any{unixSeconds(t.rowOf(next).sweepAfter), data, revisionArg(rev + 1), id, revisionArg(rev), fixed}
			res, err := q.ExecContext(ctx, r.update, append(args, otherFixed...)...)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return wpNotFound(r.what, id, err)
		}
	}
	if n == 1 {
		return nil
	}
	// Nothing was updated: say why. A row found now was there for the
	// UPDATE, unless Sweep deleted it in between and a Create stored it
	// again: then it's reported as changed.
	var revision int64
	var stored string
	err := t.d.db.QueryRowContext(ctx, r.read, id).Scan(&revision, &stored)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return wpNotFound(r.what, id, errNoRow)
	case err != nil:
		return wpNotFound(r.what, id, err)
	case stored != fixed:
		return fmt.Errorf("sqlstore: %s %q: an update can't change its %s", r.what, id, r.fixedName)
	}
	return fmt.Errorf("sqlstore: %s %q: %w", r.what, id, walletprovider.ErrConflict)
}

// List implements walletprovider.InstanceStore: one SELECT … WHERE
// id > ? ORDER BY id LIMIT ?, comparing IDs bytewise.
func (s *InstanceStore) List(ctx context.Context, after string, limit int) ([]walletprovider.Instance, error) {
	out := []walletprovider.Instance{}
	switch {
	case limit <= 0:
		return out, nil
	case !storableKeys(after):
		return nil, fmt.Errorf("sqlstore: list wallet instances: %w", errUnstorableKey)
	}
	rows, err := s.t.d.db.QueryContext(ctx, s.t.d.sql.wpInstanceList, after, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("sqlstore: list wallet instances: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var data []byte
		if err := rows.Scan(&id, &data); err != nil {
			return nil, fmt.Errorf("sqlstore: list wallet instances: %w", err)
		}
		in, err := s.t.decodeOf(ctx, id, data)
		if err != nil {
			return nil, fmt.Errorf("sqlstore: list wallet instances: %w", err)
		}
		out = append(out, in)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: list wallet instances: %w", err)
	}
	return out, nil
}

// instanceKeyRecord is an InstanceKey as an InstanceKeyStore encodes
// it: its Key as the bytes it holds, as instanceRecord keeps an
// Instance's.
type instanceKeyRecord struct {
	walletprovider.InstanceKey
	Key []byte `json:"Key"`
}

// InstanceKeyStore is a walletprovider.InstanceKeyStore:
// walletprovider.Dependencies.InstanceKeys. Each instance key is a row
// keyed by its thumbprint, its record sealed when the DB has a Sealer,
// beside the readable instance_id column, indexed with the thumbprint
// for List. The primary key makes Create's check and store one atomic
// INSERT, so one key belongs to one instance across every process.
// The record holds the key, the instance it belongs to, its status
// list index and its evidence's summary: nothing secret, but which
// instance keys are one instance's is what the provider keeps from
// issuers, so the table is as private as the instances'; sealing keeps
// each returned record bound to its key and instance. The readable index
// determines which records List returns. The provider trusts the database
// for a complete listing when updating an instance's key statuses. Update is one UPDATE … WHERE id = ? AND
// revision = ?, on the readable revision column, as InstanceStore's
// is. sweep_after is the record's RetainUntil, which Create and Update
// store: Sweep deletes the record once it has passed, and never one
// without (zero, NULL), such as a record from before retention, until
// it next moves or walletprovider's Provider.SweepStatusLists gives it
// one (ListUnretained).
type InstanceKeyStore struct {
	t *table[walletprovider.InstanceKey]
}

var (
	_ walletprovider.InstanceKeyStore            = (*InstanceKeyStore)(nil)
	_ walletprovider.UnretainedInstanceKeyLister = (*InstanceKeyStore)(nil)
)

// WalletProviderInstanceKeys returns d's walletprovider.InstanceKeyStore.
func (d *DB) WalletProviderInstanceKeys() *InstanceKeyStore {
	t := &table[walletprovider.InstanceKey]{
		d: d, name: "walletprovider_instance_keys", sql: tableSQL{insert: d.sql.wpInstanceKeyInsert, get: d.sql.wpInstanceKeyGet},
		rowOf: func(k walletprovider.InstanceKey) row {
			return row{sweepAfter: k.RetainUntil, extra: []any{k.InstanceID, revisionArg(k.Revision)}}
		},
	}
	t.encode = func(ctx context.Context, id string, k walletprovider.InstanceKey) ([]byte, error) {
		return d.encodeRecord(ctx, t.name, id, instanceKeyRecord{InstanceKey: k, Key: k.Key})
	}
	t.decode = func(ctx context.Context, id string, data []byte) (walletprovider.InstanceKey, error) {
		var r instanceKeyRecord
		if err := d.decodeRecord(ctx, t.name, id, data, &r); err != nil {
			return walletprovider.InstanceKey{}, err
		}
		if r.Thumbprint != id {
			return walletprovider.InstanceKey{}, fmt.Errorf("%w: instance key %q is stored as %q", ErrRecordFormat, r.Thumbprint, id)
		}
		r.InstanceKey.Key = r.Key
		// A record from before migration 0008 has no Revision: its row's
		// is 1.
		r.Revision = max(r.Revision, 1)
		return r.InstanceKey, nil
	}
	return &InstanceKeyStore{t}
}

// Get implements walletprovider.InstanceKeyStore.
func (s *InstanceKeyStore) Get(ctx context.Context, thumbprint string) (walletprovider.InstanceKey, error) {
	k, err := s.t.get(ctx, thumbprint)
	return k, wpNotFound("instance key", thumbprint, err)
}

// Create implements walletprovider.InstanceKeyStore: one INSERT … ON
// CONFLICT DO NOTHING, which inserts nothing, and reports ErrExists, if
// a row holds the key's thumbprint, whatever its instance.
func (s *InstanceKeyStore) Create(ctx context.Context, k walletprovider.InstanceKey) error {
	k.Revision = 1
	if !storableKeys(k.Thumbprint) || !storableArgs(s.t.rowOf(k).extra) {
		return errUnstorableKey
	}
	vals, err := s.t.values(ctx, k.Thumbprint, k)
	if err != nil {
		return err
	}
	err = s.t.d.write(ctx, func(q querier) error {
		if err := s.t.d.guardKeyRole(ctx, q, k.Thumbprint, s.t.d.sql.wpRegistrationKeyExists); err != nil {
			return err
		}
		return insertProviderRow(ctx, q, s.t.sql.insert, k.Thumbprint, vals)
	})
	return wpNotFound("create instance key", k.Thumbprint, err)
}

// Update implements walletprovider.InstanceKeyStore: one UPDATE … WHERE
// id = ? AND revision = ? AND instance_id = ?, a compare-and-swap across
// every process sharing the database, which refuses an update moving
// the key to another instance.
func (s *InstanceKeyStore) Update(ctx context.Context, k walletprovider.InstanceKey) error {
	next := k
	next.Revision++
	return updateRevision(ctx, s.t, revisioned{
		what: "update instance key", update: s.t.d.sql.wpInstanceKeyUpdate, read: s.t.d.sql.wpInstanceKeyRevision,
		fixedName: "instance",
	}, k.Thumbprint, k.Revision, k.InstanceID, next)
}

// List implements walletprovider.InstanceKeyStore: one SELECT … WHERE
// instance_id = ? AND id > ? ORDER BY id LIMIT ?, comparing thumbprints
// bytewise, on the (instance_id, id) index. A record whose instance
// isn't its row's instance_id is refused with ErrRecordFormat.
func (s *InstanceKeyStore) List(ctx context.Context, instanceID, after string, limit int) ([]walletprovider.InstanceKey, error) {
	if !storableKeys(instanceID) {
		return nil, fmt.Errorf("sqlstore: list instance keys: %w", errUnstorableKey)
	}
	return s.list(ctx, "list instance keys", limit, after, func(k walletprovider.InstanceKey) error {
		if k.InstanceID != instanceID {
			return fmt.Errorf("%w: instance key %q of instance %q is stored as instance %q's", ErrRecordFormat, k.Thumbprint, k.InstanceID, instanceID)
		}
		return nil
	}, s.t.d.sql.wpInstanceKeyList, instanceID)
}

// ListUnretained implements walletprovider.UnretainedInstanceKeyLister:
// one SELECT … WHERE sweep_after IS NULL AND id > ? ORDER BY id LIMIT
// ?, on the sweep_after index, the rows of records with no RetainUntil
// being those with a NULL sweep_after. A record with one is refused
// with ErrRecordFormat.
func (s *InstanceKeyStore) ListUnretained(ctx context.Context, after string, limit int) ([]walletprovider.InstanceKey, error) {
	return s.list(ctx, "list instance keys without a RetainUntil", limit, after, func(k walletprovider.InstanceKey) error {
		if !k.RetainUntil.IsZero() {
			return fmt.Errorf("%w: instance key %q with RetainUntil %v is stored without one", ErrRecordFormat, k.Thumbprint, k.RetainUntil)
		}
		return nil
	}, s.t.d.sql.wpInstanceKeyNoRetain)
}

// list runs query, with args then after and limit, returning the
// records of its id and record columns, each checked by check.
func (s *InstanceKeyStore) list(ctx context.Context, what string, limit int, after string, check func(walletprovider.InstanceKey) error, query string, args ...any) ([]walletprovider.InstanceKey, error) {
	out := []walletprovider.InstanceKey{}
	switch {
	case limit <= 0:
		return out, nil
	case !storableKeys(after):
		return nil, fmt.Errorf("sqlstore: %s: %w", what, errUnstorableKey)
	}
	rows, err := s.t.d.db.QueryContext(ctx, query, append(args, after, int64(limit))...)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: %s: %w", what, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var data []byte
		if err := rows.Scan(&id, &data); err != nil {
			return nil, fmt.Errorf("sqlstore: %s: %w", what, err)
		}
		k, err := s.t.decodeOf(ctx, id, data)
		if err != nil {
			return nil, fmt.Errorf("sqlstore: %s: %w", what, err)
		}
		if err := check(k); err != nil {
			return nil, fmt.Errorf("sqlstore: %s: %w", what, err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: %s: %w", what, err)
	}
	return out, nil
}

// ChallengeStore is a walletprovider.ChallengeStore:
// walletprovider.Dependencies.Challenges. Each challenge is a row keyed
// by its value, its record sealed when the DB has a Sealer. Consume is
// one DELETE … RETURNING, so of concurrent Consumes of one challenge,
// across every process sharing the database, one gets it. The store
// doesn't delete expired challenges itself: Sweep does, after their
// ExpiresAt.
type ChallengeStore struct {
	t *table[walletprovider.ChallengeRecord]
}

var _ walletprovider.ChallengeStore = (*ChallengeStore)(nil)

// WalletProviderChallenges returns d's walletprovider.ChallengeStore.
func (d *DB) WalletProviderChallenges() *ChallengeStore {
	t := &table[walletprovider.ChallengeRecord]{
		d: d, name: "walletprovider_challenges", sql: tableSQL{insert: d.sql.wpChallengeInsert, consume: d.sql.wpChallengeConsume},
		rowOf: func(rec walletprovider.ChallengeRecord) row { return row{sweepAfter: rec.ExpiresAt} },
	}
	t.decode = func(ctx context.Context, id string, data []byte) (walletprovider.ChallengeRecord, error) {
		var rec walletprovider.ChallengeRecord
		if err := d.decodeRecord(ctx, t.name, id, data, &rec); err != nil {
			return rec, err
		}
		if rec.Value != id {
			return walletprovider.ChallengeRecord{}, fmt.Errorf("%w: challenge %q is stored as %q", ErrRecordFormat, rec.Value, id)
		}
		return rec, nil
	}
	return &ChallengeStore{t}
}

// Create implements walletprovider.ChallengeStore: one INSERT … ON
// CONFLICT DO NOTHING, which inserts nothing, and reports ErrExists, if
// the value is stored.
func (s *ChallengeStore) Create(ctx context.Context, rec walletprovider.ChallengeRecord) error {
	if err := insertNew(s.t, ctx, rec.Value, rec); err != nil {
		return fmt.Errorf("sqlstore: create challenge: %w", err)
	}
	return nil
}

// Consume implements walletprovider.ChallengeStore: one DELETE …
// RETURNING.
func (s *ChallengeStore) Consume(ctx context.Context, value string) (walletprovider.ChallengeRecord, error) {
	rec, err := s.t.consume(ctx, value)
	switch {
	case errors.Is(err, errNoRow):
		return walletprovider.ChallengeRecord{}, fmt.Errorf("sqlstore: challenge: %w", walletprovider.ErrNotFound)
	case err != nil:
		return walletprovider.ChallengeRecord{}, fmt.Errorf("sqlstore: consume challenge: %w", err)
	}
	return rec, nil
}
