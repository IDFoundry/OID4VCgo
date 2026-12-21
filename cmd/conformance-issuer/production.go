//go:build conformance_production

// The production setup (Config.Production) keeps its records in
// sqlstore and fapigo/sqlstore, modules of their own that this module
// doesn't require, so it builds only with the conformance_production
// tag, in a Go workspace holding this module and ./sqlstore:
//
//	go work init . ./sqlstore
//	go build -tags conformance_production ./cmd/conformance-issuer

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	fapisqlstore "go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/haip"
	"go.idfoundry.dev/oid4vcgo/internal/conformancecert"
	"go.idfoundry.dev/oid4vcgo/internal/conformanceconfig"
	"go.idfoundry.dev/oid4vcgo/internal/proddb"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/sealing"
	"go.idfoundry.dev/oid4vcgo/sqlstore"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// productionNotificationLifetime bounds how long a notification_id
// stays usable: issuer.AssuranceProduction requires a bound with a
// Notification Endpoint.
const productionNotificationLifetime = 24 * time.Hour

// productionConns sizes the PostgreSQL connection pool.
const productionConns = 16

// productionBackend is Config.Production's backend: one SQLite file or
// PostgreSQL database holding sqlstore's issuer stores and
// fapigo/sqlstore's Authorization Server and Credential Endpoint
// stores, every record sealed with one key, as sqlstore's "A whole
// issuer deployment" wires them.
type productionBackend struct {
	cfg      Config
	issuerDB *sqlstore.DB
	// asDB holds the Authorization Server's stores, rsDB the
	// Credential Endpoint's DPoP nonces, never the server's.
	asDB, rsDB *fapisqlstore.DB
	// signingKeys signs the access tokens, loaded from the
	// configuration rather than made per process.
	signingKeys keys.KeyManager
	// statusCache is the one statuslist.Cache the Wallet Attestation
	// and Key Attestation status checks share, and statusFetcher their
	// fetcher.
	statusCache   *statuslist.Cache
	statusFetcher statuslist.Fetcher
	// nonceKey is ProductionConfig.NonceKey, decoded, or nil.
	nonceKey []byte
}

func newProductionBackend(cfg Config) (backend, error) {
	p := cfg.Production
	sealingKey, err := base64.StdEncoding.DecodeString(p.SealingKey)
	if err != nil {
		return nil, fmt.Errorf("config: production.sealing_key: %w", err)
	}
	sealer, err := sealing.AESGCMSealer(sealingKey)
	if err != nil {
		return nil, fmt.Errorf("config: production.sealing_key: %w", err)
	}
	signingKey, err := conformancecert.ParseECPrivateKeyPEM(p.AccessTokenSigningKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("config: production.access_token_signing_key_pem: %w", err)
	}
	// The key loaded from the configuration: durable, and the same in
	// every instance when several share the database.
	signingKeys, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signingKey)},
	}, keys.DeclareCustody(keys.KeyCustody{Durable: true, CrossInstanceConsistent: p.HorizontallyScaled}))
	if err != nil {
		return nil, err
	}

	asIssuer, err := cfg.issuerURL()
	if err != nil {
		return nil, fmt.Errorf("config: issuer: %w", err)
	}
	statusFetcher, err := attestationStatusFetcher(*p)
	if err != nil {
		return nil, err
	}
	sqlDB, err := proddb.Open(p.DatabasePath, p.DatabaseURL, productionConns)
	if err != nil {
		return nil, err
	}
	dialect, fapiDialect := sqlstore.SQLite, fapisqlstore.SQLite
	if sqlDB.Postgres {
		dialect, fapiDialect = sqlstore.Postgres, fapisqlstore.Postgres
	}
	b := &productionBackend{cfg: cfg, signingKeys: signingKeys, statusCache: statuslist.NewCache(statuslist.CacheOptions{}), statusFetcher: statusFetcher}
	if p.NonceKey != "" {
		if b.nonceKey, err = base64.StdEncoding.DecodeString(p.NonceKey); err != nil {
			return nil, fmt.Errorf("config: production.nonce_key: %w", err)
		}
	}
	if b.issuerDB, err = sqlstore.New(sqlDB.DB, dialect, sqlstore.Options{Sealer: sealer}); err != nil {
		return nil, err
	}
	if b.asDB, err = fapisqlstore.New(sqlDB.DB, fapiDialect, fapisqlstore.Options{Sealer: sealer, ClientIssuer: asIssuer}); err != nil {
		return nil, err
	}
	if b.rsDB, err = fapisqlstore.New(sqlDB.DB, fapiDialect, fapisqlstore.Options{TablePrefix: "fapigo_rs_", Sealer: sealer}); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// Every instance migrates as it starts: on PostgreSQL under an
	// advisory lock, so instances starting together take turns.
	for _, db := range []interface{ Migrate(context.Context) error }{b.issuerDB, b.asDB, b.rsDB} {
		if err := db.Migrate(ctx); err != nil {
			return nil, fmt.Errorf("migrate %s: %w", sqlDB.Name, err)
		}
	}
	if p.SweepInterval != "" {
		interval, err := time.ParseDuration(p.SweepInterval)
		if err != nil {
			return nil, fmt.Errorf("config: production.sweep_interval: %w", err)
		}
		go proddb.SweepEvery(interval, map[string]proddb.Sweeper{"issuer": b.issuerDB, "authorization server": b.asDB, "credential endpoint": b.rsDB})
	}
	return b, nil
}

// authorizationServer runs the Authorization Server under
// server.AssuranceProduction, one instance or one of several, with fapigo/sqlstore's
// stores, the configuration's access token signing key, an audit log,
// and Wallet Attestations' status checked.
func (b *productionBackend) authorizationServer(srvCfg *server.Config, deps *server.Dependencies, clients []storage.RegisteredClientConfig, _ storage.NonceStore) (storage.NonceStore, error) {
	srvCfg.Assurance = server.AssuranceProduction
	srvCfg.Deployment = server.DeploymentSingleInstance
	if b.cfg.Production.HorizontallyScaled {
		srvCfg.Deployment = server.DeploymentHorizontallyScaled
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, c := range clients {
		if err := b.asDB.Clients().Put(ctx, c); err != nil {
			return nil, err
		}
	}
	clientKeys, err := b.asDB.ClientKeys(nil)
	if err != nil {
		return nil, err
	}
	accessTokens, err := server.NewJWTAccessTokens(b.signingKeys, fapi.ES256)
	if err != nil {
		return nil, err
	}
	deps.Clients, deps.ClientKeys = b.asDB.Clients(), clientKeys
	parStore := &parTimingStore{TransactionStore: b.asDB.Transactions(), lookup: b.asDB.PushedRequestLookup()}
	deps.Transactions, deps.PushedRequestLookup = parStore, parStore
	deps.Grants = b.asDB.BatchingGrants()
	deps.Replay, deps.Revocation = b.asDB.Replay(), b.asDB.BatchingRevocation()
	deps.Keys, deps.AccessTokens = b.signingKeys, accessTokens
	deps.Audit = auditLog{}
	// The attestations the suite's emulated Wallet presents carry no
	// status claim; one that did would be checked. server.New checks
	// the checker's configuration under production's rules
	// (server.ClientAttestationStatusAssurance).
	deps.ClientAttestationStatus = haip.WalletAttestationStatusList{Checker: b.statusChecker(attesterRoots(b.cfg))}

	var resourceNonces storage.NonceStore
	if b.cfg.DPoPNonces {
		deps.Nonces, resourceNonces = b.asDB.Nonces(), b.rsDB.Nonces()
	} else {
		deps.Nonces = server.NoDPoPNonces{}
	}
	return resourceNonces, nil
}

// issuer runs the Credential Issuer under issuer.AssuranceProduction and
// the HAIP profile, with sqlstore's sealed stores, an audit log, and key
// attestations' status checked.
func (b *productionBackend) issuer(cfg *issuer.Config, deps *issuer.Dependencies) error {
	cfg.Assurance = issuer.AssuranceProduction
	cfg.Profile = haip.IssuerProfile{}
	cfg.Limits.NotificationLifetime = productionNotificationLifetime

	deps.Nonces = b.issuerDB.Nonces()
	if b.nonceKey != nil {
		deps.NonceKeys = [][]byte{b.nonceKey}
	}
	deps.Notifications = b.issuerDB.Notifications()
	deps.DeferredTransactions = b.issuerDB.DeferredTransactions()
	if deps.PreAuthorizedCodes != nil {
		deps.PreAuthorizedCodes, deps.CredentialOffers = b.issuerDB.PreAuthorizedCodes(), b.issuerDB.CredentialOffers()
	}
	deps.Clock = nil // the system clock
	deps.Audit = issuerAuditLog{}
	// As for Wallet Attestations: the suite's key attestations carry no
	// status claim.
	roots, err := keyAttestationRoots(*b.cfg.KeyAttestation)
	if err != nil {
		return err
	}
	deps.AttestationStatus = issuer.StatusListAttestationStatus{Checker: b.statusChecker(roots)}
	return nil
}

// statusIndices keeps Config.StatusLists' reservations and statuses in
// sqlstore, beside the issuer's other records.
func (b *productionBackend) statusIndices() statuslist.IndexStore { return b.issuerDB.StatusIndices() }

// statusChecker fetches the Status List Tokens an attestation's status
// claim names, signed under roots, through the shared cache.
func (b *productionBackend) statusChecker(roots *x509.CertPool) statuslist.Checker {
	return statuslist.Checker{
		Fetcher: b.statusFetcher,
		Roots:   roots,
		Options: statuslist.VerifyOptions{Revocation: certrevocation.NoCheck{}, Age: oid4vci.MaxAge(15 * time.Minute)},
		Cache:   b.statusCache,
	}
}

// attestationStatusFetcher is p's attestation status list fetcher.
func attestationStatusFetcher(p ProductionConfig) (statuslist.Fetcher, error) {
	var f statuslist.Fetcher
	if p.AttestationStatusTLSTrustAnchorsPEM != "" {
		tlsRoots := x509.NewCertPool()
		if !tlsRoots.AppendCertsFromPEM([]byte(p.AttestationStatusTLSTrustAnchorsPEM)) {
			return f, fmt.Errorf("config: production.attestation_status_tls_trust_anchors_pem holds no PEM certificates")
		}
		f.HTTP = &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: tlsRoots, MinVersion: tls.VersionTLS12}},
		}
	}
	return conformanceconfig.StatusFixture(f, p.AttestationStatusFixtureOrigin)
}

// auditLog is the Authorization Server's and the Credential Issuer's
// audit sink: each event, one line to the process's log.
type auditLog struct{}

// Record implements server.AuditSink.
func (auditLog) Record(_ context.Context, e server.AuditEvent) error {
	log.Printf("audit: authorization server event %d, client %q, outcome %d: %s (event time %s)", e.Type, e.ClientID, e.Outcome, e.Description, e.Time.UTC().Format(time.RFC3339Nano))
	return nil
}

// issuerAuditLog is auditLog for the Credential Issuer's
// audittrail.Recorder.
type issuerAuditLog struct{}

// Record implements audittrail.Recorder.
func (issuerAuditLog) Record(_ context.Context, e audittrail.Event) error {
	log.Printf("audit: credential issuer event %s, client %q, success %t: %s (event time %s)", e.Operation, e.ClientID, e.Success, e.Detail, e.Time.UTC().Format(time.RFC3339Nano))
	return nil
}
