//go:build conformance_production

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"

	"go.idfoundry.dev/oid4vcgo/audittrail"
	"go.idfoundry.dev/oid4vcgo/internal/conformancecert"
	"go.idfoundry.dev/oid4vcgo/internal/conformanceconfig"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// productionTestConfig is baseTestConfig under Config.Production, its
// key attestations trusted by kaCAPEM.
func productionTestConfig(t *testing.T, kaCAPEM string) Config {
	t.Helper()
	cfg := baseTestConfig(t)
	signingKeyPEM, err := conformancecert.GenerateECKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	sealingKey := make([]byte, 32)
	if _, err := rand.Read(sealingKey); err != nil {
		t.Fatal(err)
	}
	cfg.Production = &ProductionConfig{
		DatabasePath:             filepath.Join(t.TempDir(), "issuer.sqlite"),
		SealingKey:               base64.StdEncoding.EncodeToString(sealingKey),
		AccessTokenSigningKeyPEM: signingKeyPEM,
	}
	cfg.KeyAttestation = &conformanceconfig.KeyAttestationConfig{TrustAnchorPEM: kaCAPEM}
	return cfg
}

func TestProductionSetup_LooksUpPushedRequest(t *testing.T) {
	b, err := newProductionBackend(productionTestConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	var deps server.Dependencies
	if _, err := b.authorizationServer(&server.Config{}, &deps, nil, nil); err != nil {
		t.Fatal(err)
	}
	if deps.PushedRequestLookup == nil {
		t.Fatal("production authorization server has no pushed request lookup")
	}
	now := time.Now()
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(previous) })
	record := storage.NewPARRecord{
		Reference: "par-reference", ClientID: "wallet", Request: json.RawMessage(`{"scope":"openid"}`), ExpiresAt: now.Add(time.Minute),
	}
	if err := deps.Transactions.CreatePAR(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	got, err := deps.PushedRequestLookup.LookupPushedRequest(t.Context(), storage.LookupPushedRequestTransaction{Reference: record.Reference, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientID != record.ClientID || !got.ExpiresAt.Equal(record.ExpiresAt) {
		t.Errorf("lookup = %+v, want client %q and expiry %s", got, record.ClientID, record.ExpiresAt)
	}
	timing := "decision_time=" + now.UTC().Format(time.RFC3339Nano) + " stored_expiry=" + got.ExpiresAt.UTC().Format(time.RFC3339Nano)
	if !strings.Contains(out.String(), timing+" lookup=found") || strings.Contains(out.String(), record.Reference) {
		t.Fatalf("unexpected PAR timing output: %s", out.String())
	}
	// A lookup may lose the row after completion or become unavailable.
	// The retained deadline must belong to the same successfully written row.
	store := deps.Transactions.(*parTimingStore)
	if !store.recentExpiry(record.Reference).Equal(got.ExpiresAt) || !store.recentExpiry("other").IsZero() {
		t.Fatal("retained SQL expiry did not match the pushed request")
	}
}

// buildKeyAttestationJWT builds a Key Attestation JWT (OpenID4VCI 1.0
// Appendix D.1) attesting holderKey, signed by kaKey with its
// certificate kaLeafPEM in x5c, as the OIDF suite's emulated Wallet
// does: no iss and no status claim.
func buildKeyAttestationJWT(t *testing.T, kaKey *ecdsa.PrivateKey, kaLeafPEM string, holderKey *ecdsa.PrivateKey, nonce string, now time.Time) string {
	t.Helper()
	leaf, err := conformancecert.ParseCertificatePEM(kaLeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Marshal(&holderKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"attested_keys": []any{pub}, "nonce": nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jose.Sign(jose.ES256, kaKey, map[string]any{
		"typ": "key-attestation+jwt", "x5c": []string{base64.StdEncoding.EncodeToString(leaf.Raw)},
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

// buildAttestedProofJWT is buildCredentialProofJWT with keyAttestation
// in its key_attestation header.
func buildAttestedProofJWT(t *testing.T, holderKey *ecdsa.PrivateKey, clientID, audience, nonce, keyAttestation string, now time.Time) string {
	t.Helper()
	pub, err := jwk.Marshal(&holderKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"iss": clientID, "aud": audience, "iat": now.Unix(), "nonce": nonce})
	if err != nil {
		t.Fatal(err)
	}
	compact, err := jose.Sign(jose.ES256, holderKey, map[string]any{
		"typ": credentialProofTypHeader, "jwk": pub, "key_attestation": keyAttestation,
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

// The production setup builds — server.New and issuer.New accept it
// under production assurance — offers only jwt proofs requiring a key
// attestation, and issues a Credential for a proof carrying one, from
// a Wallet Provider its trust anchor certifies, but not for a proof
// without one.
func TestProductionSetup_IssuesForKeyAttestedJWTProof(t *testing.T) {
	kaKey, _, kaLeafPEM, kaCAPEM, err := conformancecert.GenerateSignerAndCert("production-test-key-attestation", "production-test-key-attestation-ca")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	client, cfg, attesterKey, clientKey := setupFullFlowTestWithConfig(t, productionTestConfig(t, kaCAPEM), "production-client", "production-subject")
	db, err := sql.Open("sqlite", cfg.Production.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var registeredIssuer string
	if err := db.QueryRowContext(t.Context(), "SELECT issuer FROM fapigo_clients WHERE client_id = ?", cfg.Client.ID).Scan(&registeredIssuer); err != nil {
		t.Fatal(err)
	}
	if registeredIssuer != cfg.Issuer {
		t.Fatalf("registered issuer = %q, want %q", registeredIssuer, cfg.Issuer)
	}

	md := getJSON(t, client, cfg.Issuer+"/.well-known/openid-credential-issuer")
	configs, _ := md["credential_configurations_supported"].(map[string]any)
	sdjwt, _ := configs[cfg.CredentialConfigurationID].(map[string]any)
	proofTypes, _ := sdjwt["proof_types_supported"].(map[string]any)
	if _, ok := proofTypes["attestation"]; ok || len(proofTypes) != 1 {
		t.Fatalf("proof_types_supported = %v, want jwt alone", proofTypes)
	}
	if jwtProof, _ := proofTypes["jwt"].(map[string]any); jwtProof["key_attestations_required"] == nil {
		t.Fatalf("jwt proof type = %v, want key_attestations_required", jwtProof)
	}

	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	accessToken, cNonce := performAuthFlowThroughNonce(t, client, cfg, attesterKey, clientKey, now)

	// Without a key attestation: refused.
	bare, err := buildCredentialProofJWT(holderKey, cfg.Client.ID, cfg.Issuer, cNonce, now)
	if err != nil {
		t.Fatal(err)
	}
	status, body := postCredential(t, client, cfg, clientKey, accessToken, now, bare)
	if status != http.StatusBadRequest || !strings.Contains(body, "invalid_proof") {
		t.Fatalf("proof without key_attestation: status %d, body %s; want 400 invalid_proof", status, body)
	}

	// With one, under a fresh c_nonce: the refused proof spent the last.
	nonceReq, err := http.NewRequest(http.MethodPost, cfg.Issuer+"/nonce", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	cNonce, _ = doJSON(t, client, nonceReq)["c_nonce"].(string)
	keyAttestation := buildKeyAttestationJWT(t, kaKey, kaLeafPEM, holderKey, cNonce, now)
	attested := buildAttestedProofJWT(t, holderKey, cfg.Client.ID, cfg.Issuer, cNonce, keyAttestation, now)
	status, body = postCredential(t, client, cfg, clientKey, accessToken, now, attested)
	if status != http.StatusOK || !strings.Contains(body, `"credentials"`) {
		t.Fatalf("proof with key_attestation: status %d, body %s; want 200 with credentials", status, body)
	}
}

// Under production an authorization error before the user has
// authenticated is shown on the Authorization Server's own page, not
// redirected to the client's redirect URI, even a registered one
// (SPECIFICATIONS.md's "Known strictness"): what turns the OIDF suite's
// unknown-request_uri modules from PASSED to REVIEW.
func TestProductionSetup_ShowsAuthorizationErrorsLocally(t *testing.T) {
	_, _, _, kaCAPEM, err := conformancecert.GenerateSignerAndCert("production-test-key-attestation", "production-test-key-attestation-ca")
	if err != nil {
		t.Fatal(err)
	}
	client, cfg, _, _ := setupFullFlowTestWithConfig(t, productionTestConfig(t, kaCAPEM), "production-client", "production-subject")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	authorizeURL := cfg.Issuer + "/authorize?" + url.Values{
		"client_id": {cfg.Client.ID}, "request_uri": {"urn:ietf:params:oauth:request_uri:unknown"},
		"redirect_uri": {cfg.Client.RedirectURIs[0]}, "state": {"s"},
	}.Encode()
	resp, err := client.Get(authorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "" || resp.StatusCode < 400 {
		t.Fatalf("GET /authorize with an unknown request_uri: status %d, Location %q; want an error page", resp.StatusCode, loc)
	}
}

// The production setup with Config.Deferred defers a Credential
// Request and issues it on the Wallet's first poll of the Deferred
// Credential Endpoint, with a notification_id: the OIDF suite's
// production deferred run.
func TestProductionSetup_IssuesDeferredCredential(t *testing.T) {
	kaKey, _, kaLeafPEM, kaCAPEM, err := conformancecert.GenerateSignerAndCert("production-test-key-attestation", "production-test-key-attestation-ca")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	productionCfg := productionTestConfig(t, kaCAPEM)
	productionCfg.Deferred = true
	client, cfg, attesterKey, clientKey := setupFullFlowTestWithConfig(t, productionCfg, "production-client", "production-subject")
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	accessToken, cNonce := performAuthFlowThroughNonce(t, client, cfg, attesterKey, clientKey, now)
	keyAttestation := buildKeyAttestationJWT(t, kaKey, kaLeafPEM, holderKey, cNonce, now)
	proof := buildAttestedProofJWT(t, holderKey, cfg.Client.ID, cfg.Issuer, cNonce, keyAttestation, now)
	status, body := postCredential(t, client, cfg, clientKey, accessToken, now, proof)
	if status != http.StatusAccepted {
		t.Fatalf("POST /credential: status %d, body %s; want 202", status, body)
	}
	var deferred struct {
		TransactionID string `json:"transaction_id"`
	}
	if err := json.Unmarshal([]byte(body), &deferred); err != nil || deferred.TransactionID == "" {
		t.Fatalf("credential response %s: want a transaction_id (%v)", body, err)
	}
	poll, err := json.Marshal(map[string]string{"transaction_id": deferred.TransactionID})
	if err != nil {
		t.Fatal(err)
	}
	issued := postProtected(t, client, cfg.Issuer+deferredPath, clientKey, accessToken, poll, now, http.StatusOK)
	if credentials, _ := issued["credentials"].([]any); len(credentials) != 1 || issued["notification_id"] == nil {
		t.Fatalf("deferred credential response = %+v, want one credential and a notification_id", issued)
	}
}

// postCredential sends one Credential Request with proofJWT, returning
// the status and body.
func postCredential(t *testing.T, client *http.Client, cfg Config, clientKey *ecdsa.PrivateKey, accessToken string, now time.Time, proofJWT string) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"credential_configuration_id": cfg.CredentialConfigurationID,
		"proofs":                      map[string][]string{"jwt": {proofJWT}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(buildCredentialRequest(t, cfg, clientKey, accessToken, "application/json", body, now))
	if err != nil {
		t.Fatalf("POST /credential: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func TestProductionSetup_ChecksAttestationStatusConfiguration(t *testing.T) {
	_, _, _, ca, err := conformancecert.GenerateSignerAndCert("attester", "attester-ca")
	if err != nil {
		t.Fatal(err)
	}
	checkAttestationCacheRequired(t, productionTestConfig(t, ca))
}

// Both the authorization server and the credential issuer must see the
// concrete checker and reject its missing cache under production assurance.
func checkAttestationCacheRequired(t *testing.T, cfg Config) {
	t.Helper()
	b, err := newProductionBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.(*productionBackend).statusCache = nil
	var as server.Dependencies
	if _, err := b.authorizationServer(&server.Config{}, &as, nil, nil); err != nil {
		t.Fatal(err)
	}
	wallet, ok := as.ClientAttestationStatus.(server.ClientAttestationStatusAssurance)
	if !ok {
		t.Fatalf("wallet attestation checker %T cannot validate its configuration", as.ClientAttestationStatus)
	}
	var ci issuer.Dependencies
	if err := b.issuer(&issuer.Config{}, &ci); err != nil {
		t.Fatal(err)
	}
	key, ok := ci.AttestationStatus.(issuer.StatusListAttestationStatus)
	if !ok {
		t.Fatalf("key attestation checker is %T", ci.AttestationStatus)
	}
	for _, err := range []error{wallet.CheckConfiguration(server.AssuranceProduction), key.CheckConfiguration(issuer.AssuranceProduction)} {
		if err == nil || !strings.Contains(err.Error(), "Cache is required") {
			t.Fatalf("production configuration check = %v, want missing cache", err)
		}
	}
}

func TestAttestationStatusFetcher(t *testing.T) {
	f, err := attestationStatusFetcher(ProductionConfig{})
	if err != nil || f.AllowLoopback || f.HTTP != nil || !f.HardenedForProduction() {
		t.Fatalf("default: %+v, %v; want a hardened fetcher on the system roots", f, err)
	}
	if _, err := attestationStatusFetcher(ProductionConfig{AttestationStatusTLSTrustAnchorsPEM: "not PEM"}); err == nil {
		t.Fatal("trust anchors holding no PEM certificate were taken")
	}
}

func TestProductionAuditRecordsEventTime(t *testing.T) {
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(previous) })
	at := time.Date(2024, 1, 2, 3, 4, 5, 987654321, time.FixedZone("local", 3600))
	if err := (auditLog{}).Record(t.Context(), server.AuditEvent{Time: at}); err != nil {
		t.Fatal(err)
	}
	if err := (issuerAuditLog{}).Record(t.Context(), audittrail.Event{Time: at}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "event time 2024-01-02T02:04:05.987654321Z") != 2 {
		t.Errorf("unexpected audit event times: %s", out.String())
	}
}
