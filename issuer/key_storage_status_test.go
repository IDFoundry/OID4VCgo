package issuer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// requestWithAttestationClaims requests a credential with a key
// attestation carrying more beside the claims it needs.
func requestWithAttestationClaims(t *testing.T, f credentialEndpointFixture, more map[string]any) error {
	t.Helper()
	_, err := f.iss.RequestCredential(context.Background(), deferralAuth, issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID,
		Proofs:                    map[string][]string{oid4vci.ProofTypeAttestation: {attestationWithClaims(t, f.attestationSigner, f.issueNonce(t), more)}},
		SDJWTClaims:               testSDJWTClaims(),
	})
	return err
}

// attestationWithClaims is a key attestation by signer, with nonce and
// more beside the claims it needs.
func attestationWithClaims(t *testing.T, signer *ecdsa.PrivateKey, nonce string, more map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
		"attested_keys": []json.RawMessage{jwkJSON(t, &testP256Key(t).PublicKey)},
	}
	for name, value := range more {
		claims[name] = value
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	att, err := jose.Sign(jose.ES256, signer, map[string]any{"typ": attestation.TypHeader}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return att
}

// An EUDI Wallet's key attestation carries its status in
// key_storage_status (TS3 §2.3.2). StatusListAttestationStatus checks it
// as it does status, and both when both are there: either being revoked
// refuses the attestation, even while the other can't be determined.
func TestStatusListAttestationStatus_KeyStorageStatus(t *testing.T) {
	ca, caKey := testcert.CA(t, "wallet provider CA")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	list, unpublished := teststatuslist.ServeJWT(t), teststatuslist.ServeJWT(t)
	valid, revoked, suspended, unavailable := list.Claim(0), list.Claim(1), list.Claim(2), unpublished.Claim(0)
	later, past := time.Now().Add(31*24*time.Hour).Unix(), time.Now().Add(-time.Minute).Unix()
	storage := func(status map[string]any, exp int64) map[string]any {
		return map[string]any{"key_storage_status": map[string]any{"status": status, "exp": exp}}
	}
	both := func(status, keyStorage map[string]any) map[string]any {
		claims := storage(keyStorage, later)
		claims["status"] = status
		return claims
	}

	for name, tc := range map[string]struct {
		claims   map[string]any
		optional bool // RequireStatus unset
		want     string
	}{
		"valid":                                   {claims: storage(valid, later), want: "valid"},
		"valid, no exp":                           {claims: map[string]any{"key_storage_status": map[string]any{"status": valid}}, want: "valid"},
		"revoked":                                 {claims: storage(revoked, later), want: "revoked"},
		"revoked, status not required":            {claims: storage(revoked, later), optional: true, want: "revoked"},
		"suspended":                               {claims: storage(suspended, later), want: "revoked"},
		"no longer kept up to date":               {claims: storage(valid, past), want: "revoked"},
		"not a status list reference":             {claims: storage(map[string]any{"other": 1}, later), want: "revoked"},
		"list unavailable":                        {claims: storage(unavailable, later), want: "unknown"},
		"both valid":                              {claims: both(valid, valid), want: "valid"},
		"key storage revoked, status valid":       {claims: both(valid, revoked), want: "revoked"},
		"status revoked, key storage valid":       {claims: both(revoked, valid), want: "revoked"},
		"key storage revoked, status unavailable": {claims: both(unavailable, revoked), want: "revoked"},
		"status revoked, key storage unavailable": {claims: both(revoked, unavailable), want: "revoked"},
		"key storage valid, status unavailable":   {claims: both(unavailable, valid), want: "unknown"},
		"neither, required":                       {want: "revoked"},
		"neither, optional":                       {optional: true, want: "valid"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCredentialEndpointFixture(t, func(_ *issuer.Config, deps *issuer.Dependencies) {
				deps.AttestationStatus = issuer.StatusListAttestationStatus{
					Checker: statuslist.Checker{Fetcher: list.Fetcher, Roots: roots}, RequireStatus: !tc.optional,
				}
			})
			leaf := testcert.LeafFor(t, "attester", &f.attestationSigner.PublicKey, ca, caKey)
			list.Publish(t, f.attestationSigner, []*x509.Certificate{leaf}, 0, uint8(statuslist.StatusInvalid), uint8(statuslist.StatusSuspended))
			assertAttestationStatusOutcome(t, tc.want, requestWithAttestationClaims(t, f, tc.claims))
		})
	}
}

// An application's own AttestationStatusChecker is given the claim, and
// its refusal is the Wallet's.
func TestAttestationStatusCheckerGetsKeyStorageStatus(t *testing.T) {
	until := time.Now().Add(31 * 24 * time.Hour).Truncate(time.Second)
	ref := map[string]any{"status_list": map[string]any{"idx": 7.0, "uri": "https://wallet-provider.example/list"}}
	var got *attestation.WalletUnitStatus
	f := newCredentialEndpointFixture(t, func(_ *issuer.Config, deps *issuer.Dependencies) {
		deps.AttestationStatus = attestationStatusFunc(func(_ context.Context, a issuer.VerifiedKeyAttestation) error {
			got = a.Claims.KeyStorageStatus
			return issuer.ErrKeyAttestationRevoked
		})
	})
	err := requestWithAttestationClaims(t, f, map[string]any{"key_storage_status": map[string]any{"status": ref, "exp": until.Unix()}})
	assertAttestationStatusOutcome(t, "revoked", err)
	if got == nil || !reflect.DeepEqual(got.Status, ref) || got.ExpiresAt == nil || !got.ExpiresAt.Equal(until) {
		t.Errorf("the checker got %+v, want status %v until %v", got, ref, until)
	}
}

// Key storage revoked while a credential is deferred denies it: the
// status is checked again before the credential is issued.
func TestKeyStorageRevokedWhileDeferred(t *testing.T) {
	ca, caKey := testcert.CA(t, "wallet provider CA")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	list := teststatuslist.ServeJWT(t)
	f := newDeferralFixture(t, func(_ *issuer.Config, d *issuer.Dependencies) {
		d.AttestationStatus = issuer.StatusListAttestationStatus{Checker: statuslist.Checker{Fetcher: list.Fetcher, Roots: roots}, RequireStatus: true}
	})
	key := f.attestationSigner
	chain := []*x509.Certificate{testcert.LeafFor(t, "attester", &key.PublicKey, ca, caKey)}
	list.Publish(t, key, chain, 0)
	att := attestationWithClaims(t, key, f.issueNonce(t), map[string]any{
		"key_storage_status": map[string]any{"status": list.Claim(0), "exp": time.Now().Add(31 * 24 * time.Hour).Unix()},
	})
	resp, err := f.iss.RequestCredential(t.Context(), deferralAuth, issuer.CredentialRequest{
		CredentialConfigurationID: testSDJWTConfigID,
		Proofs:                    map[string][]string{oid4vci.ProofTypeAttestation: {att}}, Defer: &issuer.Deferral{},
	})
	if err != nil {
		t.Fatal(err)
	}
	list.Publish(t, key, chain, uint8(statuslist.StatusInvalid))
	if err := f.iss.IssueDeferredCredential(t.Context(), resp.TransactionID, issuer.DeferredIssuance{SDJWTClaims: testSDJWTClaims()}); !errors.Is(err, issuer.ErrKeyAttestationRevoked) {
		t.Errorf("IssueDeferredCredential = %v, want ErrKeyAttestationRevoked", err)
	}
	_, err = f.iss.RequestDeferredCredential(t.Context(), deferralAuth, issuer.DeferredCredentialRequest{TransactionID: resp.TransactionID})
	assertIssuerError(t, err, issuer.ErrorCredentialRequestDenied)
}
