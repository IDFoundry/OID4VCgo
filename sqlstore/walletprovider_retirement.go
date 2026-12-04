package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/idfoundry/oid4vcgo/internal/registrationid"
	"github.com/idfoundry/oid4vcgo/walletprovider"
)

const registrationSecretTable = "walletprovider_registration_secret"
const registrationSecretID = "registration"

// registrationKey loads the tenant's stable HMAC key. Concurrent first
// registrations converge on the same stored key. BindRecords and the
// configured record sealer cover this row just like other private records.
func (d *DB) registrationKey(ctx context.Context, q querier) ([]byte, error) {
	var record []byte
	read := func() error { return q.QueryRowContext(ctx, d.sql.wpSecretGet, registrationSecretID).Scan(&record) }
	err := read()
	if errors.Is(err, sql.ErrNoRows) {
		key := make([]byte, sha256.Size)
		rand.Read(key)
		encoded, err := d.encodeRecord(ctx, registrationSecretTable, registrationSecretID, key)
		if err != nil {
			return nil, err
		}
		if _, err := q.ExecContext(ctx, d.sql.wpSecretInsert, registrationSecretID, encoded); err != nil {
			return nil, err
		}
		err = read()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: registration identifiers exist without their HMAC key", ErrRecordFormat)
		}
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	var key []byte
	if err := d.decodeRecord(ctx, registrationSecretTable, registrationSecretID, record, &key); err != nil {
		return nil, err
	}
	if len(key) != sha256.Size {
		return nil, fmt.Errorf("%w: invalid registration HMAC key", ErrRecordFormat)
	}
	return key, nil
}

// reserveRegistration claims the same unique digest rows for registration
// and retirement, in the same order. This also serializes a new writer
// against retirement of an instance created before digest rows existed.
func (d *DB) reserveRegistration(ctx context.Context, q querier, in walletprovider.Instance, fresh bool) ([][sha256.Size]byte, error) {
	key, err := d.registrationKey(ctx, q)
	if err != nil {
		return nil, err
	}
	ids := registrationid.Digests(key, in.KeyThumbprint, in.CredentialID)
	for _, id := range ids {
		res, err := q.ExecContext(ctx, d.sql.wpRegistrationReserve, id[:])
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if fresh && n == 0 {
			return nil, walletprovider.ErrExists
		}
	}
	return ids, nil
}

// Retire implements walletprovider.InstanceRetirer. A stale revision rolls
// back all digest changes. A revoked registration leaves only its digests.
func (s *InstanceStore) Retire(ctx context.Context, id string, revision uint64) error {
	if !storableKeys(id) {
		return walletprovider.ErrNotFound
	}
	d := s.t.d
	err := d.write(ctx, func(q querier) error {
		in, err := s.t.scanRecord(ctx, id, q.QueryRowContext(ctx, d.sql.wpInstanceGet, id))
		if err != nil {
			return err
		}
		if in.Revision != revision {
			return walletprovider.ErrConflict
		}
		ids, err := d.reserveRegistration(ctx, q, in, false)
		if err != nil {
			return err
		}
		res, err := q.ExecContext(ctx, d.sql.wpInstanceRetire, id, revisionArg(revision))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return walletprovider.ErrConflict
		}
		if in.State != walletprovider.StateRevoked {
			for _, id := range ids {
				if _, err := q.ExecContext(ctx, d.sql.wpRegistrationRelease, id[:]); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return wpNotFound("retire wallet instance", id, err)
}

// PruneExpiredInstanceKeys implements walletprovider.ExpiredInstanceKeyPruner.
// sweep_after uses whole seconds, as does the ordinary store sweep.
func (s *InstanceKeyStore) PruneExpiredInstanceKeys(ctx context.Context, id string, now time.Time) error {
	if !storableKeys(id) {
		return nil
	}
	return s.t.d.writeOne(ctx, func(q querier) error {
		_, err := q.ExecContext(ctx, s.t.d.sql.wpInstanceKeyPrune, id, now.Unix())
		return err
	})
}
