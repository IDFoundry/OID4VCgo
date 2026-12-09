package issuer

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// storeOwner is the Owner this Issuer stamps on every record it saves
// in its stores (a pre-authorized_code, c_nonce, deferred transaction
// or notification_id): its Credential Issuer identifier, Config.Issuer.
// Credential Issuers sharing a store backend — the tenants of one
// deployment, say — each honour only the records they created, so a
// code, transaction_id or notification_id one of them handed out is
// unknown to the others: none redeems it under its own subjects,
// signer or policy.
func (iss *Issuer) storeOwner() string {
	return iss.cfg.Issuer.String()
}

// authorizationServerID resolves the issuer of a verified token, or the
// AS stored on a record. A missing identifier is unambiguous only when
// the Credential Issuer uses one AS (OpenID4VCI §12.2.4).
func (iss *Issuer) authorizationServerID(id string) string {
	servers := iss.cfg.AuthorizationServers
	if len(servers) == 0 {
		if id == "" || id == iss.storeOwner() {
			return iss.storeOwner()
		}
		return ""
	}
	if id == "" && len(servers) == 1 {
		return servers[0].String()
	}
	for _, server := range servers {
		if server.String() == id {
			return id
		}
	}
	return ""
}

// matchesGrantOwner checks the AS namespace before matching the
// original client and holder on a deferred or notification record.
func (iss *Issuer) matchesGrantOwner(server, clientID, subject string, auth AuthorizedRequest) bool {
	owner := iss.authorizationServerID(server)
	return owner != "" && owner == iss.authorizationServerID(auth.AuthorizationServer) &&
		(clientID == "" || clientID == auth.ClientID()) && (subject == "" || subject == auth.Subject)
}

// grantBinding is the part of a notification or deferred record that
// identifies its issuer, authorization grant and lifetime.
type grantBinding struct {
	owner, server, client, subject string
	expires                        time.Time
}

func (r *NotificationRecord) grantBinding() grantBinding {
	return grantBinding{r.Owner, r.AuthorizationServer, r.ClientID, r.Subject, r.ExpiresAt}
}

func (r *DeferredTransactionRecord) grantBinding() grantBinding {
	return grantBinding{r.Owner, r.AuthorizationServer, r.ClientID, r.Subject, r.ExpiresAt}
}

const (
	readOwner uint32 = 1 << iota
	readClient
	readSubject
	readExpiry
)

// An anonymous or subjectless grant can prove only the fields it actually
// uses. Read again when the store first receives a newly populated field.
func (b grantBinding) fields() uint32 {
	fields := readOwner
	if b.client != "" {
		fields |= readClient
	}
	if b.subject != "" {
		fields |= readSubject
	}
	if !b.expires.IsZero() {
		fields |= readExpiry
	}
	return fields
}

func (iss *Issuer) checkGrantKept(rb *ownerReadBack, store any, want grantBinding, read func() (grantBinding, error)) error {
	return iss.checkOwnerKept(rb, store, want.fields(), func() (string, error) {
		saved, err := read()
		switch {
		case err != nil:
			return "", err
		case iss.authorizationServerID(saved.server) != want.server:
			return "", errors.New("the store must persist the record's AuthorizationServer")
		case saved.client != want.client:
			return "", errors.New("the store must persist the record's ClientID")
		case saved.subject != want.subject:
			return "", errors.New("the store must persist the record's Subject")
		case !saved.expires.Equal(want.expires):
			return "", errors.New("the store must persist the record's ExpiresAt")
		}
		return saved.owner, nil
	})
}

// owns reports whether a record with owner is this Issuer's. One with
// no Owner, from a store that doesn't keep it, is accepted under
// AssuranceDevelopment, so a development store needn't; under
// AssuranceProduction it isn't, so a store that dropped Owner can't
// make the records of the Credential Issuers sharing it each other's.
func (iss *Issuer) owns(owner string) bool {
	if owner == "" {
		return iss.cfg.Assurance != AssuranceProduction
	}
	return subtle.ConstantTimeCompare([]byte(owner), []byte(iss.storeOwner())) == 1
}

// ownerReadBack records which fields a production store has kept on a
// newly written record. Concurrent first writes may each do a read.
type ownerReadBack struct{ kept atomic.Uint32 }

func (iss *Issuer) checkOwnerKept(rb *ownerReadBack, store any, fields uint32, read func() (owner string, err error)) error {
	if iss.cfg.Assurance != AssuranceProduction || rb.kept.Load()&fields == fields {
		return nil
	}
	owner, err := read()
	if err != nil {
		return fmt.Errorf("reading back a saved record: %w", err)
	}
	if owner != iss.storeOwner() {
		return fmt.Errorf("the store (%T) didn't keep the record's Owner: an issuer store must persist every record field, or the Credential Issuers sharing it can't be kept apart", store)
	}
	rb.kept.Or(fields)
	return nil
}
