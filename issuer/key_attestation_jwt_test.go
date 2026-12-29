package issuer_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/issuer"
)

// keyAttestationForJWT is a key attestation for the jwt proof type's
// key_attestation header: it has the exp Appendix D.1 requires there,
// unless noExp.
func keyAttestationForJWT(t *testing.T, signer *ecdsa.PrivateKey, nonce string, noExp bool, keys ...crypto.PublicKey) string {
	t.Helper()
	return keyAttestationWith(t, signer, attestation.Header{}, nonce, noExp, nil, keys...)
}

// keyAttestationWith is keyAttestationForJWT with header, and asserting
// keyStorage.
func keyAttestationWith(t *testing.T, signer *ecdsa.PrivateKey, header attestation.Header, nonce string, noExp bool, keyStorage []attestation.AttackPotentialResistance, keys ...crypto.PublicKey) string {
	t.Helper()
	raws := make([]json.RawMessage, len(keys))
	for i, pub := range keys {
		raws[i] = jwkJSON(t, pub)
	}
	claims := attestation.Claims{IssuedAt: time.Now().Unix(), AttestedKeys: raws, Nonce: nonce, KeyStorage: keyStorage}
	if !noExp {
		exp := time.Now().Add(time.Hour).Unix()
		claims.ExpiresAt = &exp
	}
	compact, err := attestation.Issue(signer, jose.ES256, header, claims)
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

// jwtProofWithKeyAttestation is a jwt proof by key carrying
// keyAttestation in its header (Appendix F.1).
func jwtProofWithKeyAttestation(t *testing.T, key *ecdsa.PrivateKey, nonce, keyAttestation string) string {
	t.Helper()
	return jwtProofWithKeyAttestationFor(t, key, testIssuer, nonce, keyAttestation)
}

// jwtProofWithKeyAttestationFor is jwtProofWithKeyAttestation with aud.
func jwtProofWithKeyAttestationFor(t *testing.T, key *ecdsa.PrivateKey, aud, nonce, keyAttestation string) string {
	t.Helper()
	var jwkObj map[string]any
	if err := json.Unmarshal(jwkJSON(t, &key.PublicKey), &jwkObj); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"aud": aud, "iat": time.Now().Unix(), "nonce": nonce})
	raw, err := jose.Sign(jose.ES256, key, map[string]any{"typ": "openid4vci-proof+jwt", "jwk": jwkObj, "key_attestation": keyAttestation}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A jwt proof carrying a key_attestation (Appendix D.1, F.1, HAIP 1.0
// §4.5.1) is issued a Credential for each key the attestation attests,
// once the attestation verifies, has an exp, carries the proof's
// c_nonce, and attests the key the proof is signed with.
func TestRequestCredential_JWTProofKeyAttestation(t *testing.T) {
	required := func(cfg *issuer.Config, _ *issuer.Dependencies) {
		c := cfg.CredentialConfigurationsSupported[testSDJWTConfigID]
		jwt := c.ProofTypesSupported[oid4vci.ProofTypeJWT]
		jwt.KeyAttestationsRequired = &oid4vci.KeyAttestationRequirement{}
		c.ProofTypesSupported[oid4vci.ProofTypeJWT] = jwt
		cfg.CredentialConfigurationsSupported[testSDJWTConfigID] = c
	}
	a, b := testP256Key(t), testP256Key(t)
	type proofs func(f credentialEndpointFixture, nonce string) []string
	for name, tc := range map[string]struct {
		proofs      proofs
		credentials int
		code        issuer.ErrorCode
	}{
		"one proof, two attested keys": {proofs: func(f credentialEndpointFixture, n string) []string {
			return []string{jwtProofWithKeyAttestation(t, a, n, keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey, &b.PublicKey))}
		}, credentials: 2},
		"a proof per key, one attestation repeated": {proofs: func(f credentialEndpointFixture, n string) []string {
			ka := keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey, &b.PublicKey)
			return []string{jwtProofWithKeyAttestation(t, a, n, ka), jwtProofWithKeyAttestation(t, b, n, ka)}
		}, credentials: 2},
		"a proof by a key the attestation doesn't attest": {proofs: func(f credentialEndpointFixture, n string) []string {
			return []string{jwtProofWithKeyAttestation(t, a, n, keyAttestationForJWT(t, f.attestationSigner, n, false, &b.PublicKey))}
		}, code: issuer.ErrorInvalidProof},
		"an attestation without exp": {proofs: func(f credentialEndpointFixture, n string) []string {
			return []string{jwtProofWithKeyAttestation(t, a, n, keyAttestationForJWT(t, f.attestationSigner, n, true, &a.PublicKey))}
		}, code: issuer.ErrorInvalidProof},
		"an attestation with another nonce": {proofs: func(f credentialEndpointFixture, n string) []string {
			return []string{jwtProofWithKeyAttestation(t, a, n, keyAttestationForJWT(t, f.attestationSigner, "another", false, &a.PublicKey))}
		}, code: issuer.ErrorInvalidNonce},
		"an attestation by an untrusted signer": {proofs: func(_ credentialEndpointFixture, n string) []string {
			return []string{jwtProofWithKeyAttestation(t, a, n, keyAttestationForJWT(t, testP256Key(t), n, false, &a.PublicKey))}
		}, code: issuer.ErrorInvalidProof},
		"no key_attestation where one is required": {proofs: func(_ credentialEndpointFixture, n string) []string {
			return []string{buildJWTProof(t, a, testIssuer, n)}
		}, code: issuer.ErrorInvalidProof},
		"another proof's attestation cannot supply a required header": {proofs: func(f credentialEndpointFixture, n string) []string {
			ka := keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey, &b.PublicKey)
			return []string{jwtProofWithKeyAttestation(t, a, n, ka), buildJWTProof(t, b, testIssuer, n)}
		}, code: issuer.ErrorInvalidProof},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCredentialEndpointFixture(t, required)
			resp, err := f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
				CredentialConfigurationID: testSDJWTConfigID,
				Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: tc.proofs(f, f.issueNonce(t))},
				SDJWTClaims:               testSDJWTClaims(),
			})
			if tc.code != "" {
				assertIssuerError(t, err, tc.code)
				return
			}
			if err != nil || len(resp.Credentials) != tc.credentials {
				t.Fatalf("issued %d credentials, %v; want %d", len(resp.Credentials), err, tc.credentials)
			}
		})
	}
}

// A key_attestation in a jwt proof may have no nonce (Appendix D.1),
// unless Config.RequireKeyAttestationNonce: the proof's own c_nonce is
// still required and spent, a nonce the attestation does have must be
// that one, and the attestation proof type always needs one (F.3).
func TestRequestCredential_KeyAttestationNonce(t *testing.T) {
	a, b := testP256Key(t), testP256Key(t)
	inJWT := func(proofNonce, attestationNonce func(string) string) func(*testing.T, credentialEndpointFixture, string) map[string][]string {
		return func(t *testing.T, f credentialEndpointFixture, n string) map[string][]string {
			ka := keyAttestationForJWT(t, f.attestationSigner, attestationNonce(n), false, &a.PublicKey, &b.PublicKey)
			return map[string][]string{oid4vci.ProofTypeJWT: {jwtProofWithKeyAttestation(t, a, proofNonce(n), ka)}}
		}
	}
	same := func(n string) string { return n }
	fixed := func(v string) func(string) string { return func(string) string { return v } }
	for name, tc := range map[string]struct {
		require bool
		proofs  func(*testing.T, credentialEndpointFixture, string) map[string][]string
		code    issuer.ErrorCode
	}{
		"no nonce":                      {proofs: inJWT(same, fixed(""))},
		"the proof's nonce":             {proofs: inJWT(same, same)},
		"another nonce":                 {proofs: inJWT(same, fixed("another")), code: issuer.ErrorInvalidNonce},
		"a proof without a nonce":       {proofs: inJWT(fixed(""), fixed("")), code: issuer.ErrorInvalidProof},
		"a proof with an unknown nonce": {proofs: inJWT(fixed("unknown"), fixed("")), code: issuer.ErrorInvalidNonce},
		"required, no nonce":            {require: true, proofs: inJWT(same, fixed("")), code: issuer.ErrorInvalidNonce},
		"required, the proof's nonce":   {require: true, proofs: inJWT(same, same)},
		"required, another nonce":       {require: true, proofs: inJWT(same, fixed("another")), code: issuer.ErrorInvalidNonce},
		"attestation proof type": {proofs: func(t *testing.T, f credentialEndpointFixture, _ string) map[string][]string {
			return map[string][]string{oid4vci.ProofTypeAttestation: {keyAttestationForJWT(t, f.attestationSigner, "", false, &a.PublicKey)}}
		}, code: issuer.ErrorInvalidProof},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCredentialEndpointFixture(t, func(cfg *issuer.Config, _ *issuer.Dependencies) {
				cfg.RequireKeyAttestationNonce = tc.require
			})
			req := issuer.CredentialRequest{
				CredentialConfigurationID: testSDJWTConfigID,
				Proofs:                    tc.proofs(t, f, f.issueNonce(t)),
				SDJWTClaims:               testSDJWTClaims(),
			}
			auth := issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}}
			resp, err := f.iss.RequestCredential(t.Context(), auth, req)
			if tc.code != "" {
				assertIssuerError(t, err, tc.code)
				return
			}
			if err != nil || len(resp.Credentials) != 2 {
				t.Fatalf("issued %d credentials, %v; want 2", len(resp.Credentials), err)
			}
			_, err = f.iss.RequestCredential(t.Context(), auth, req)
			assertIssuerError(t, err, issuer.ErrorInvalidNonce)
		})
	}
}

// Without a Nonce Endpoint no Wallet can meet
// Config.RequireKeyAttestationNonce.
func TestNew_RequireKeyAttestationNonceNeedsNonceEndpoint(t *testing.T) {
	cfg := validConfig(t)
	cfg.RequireKeyAttestationNonce = true
	if _, err := issuer.New(cfg, validDependencies(t)); err != nil {
		t.Fatalf("New with a Nonce Endpoint: %v", err)
	}
	cfg.Endpoints.Nonce = fapi.URL{}
	cfg.Limits.MaxProofAge = time.Minute
	if _, err := issuer.New(cfg, validDependencies(t)); err == nil || !strings.Contains(err.Error(), "require_key_attestation_nonce") {
		t.Errorf("New without a Nonce Endpoint = %v, want require_key_attestation_nonce refused", err)
	}
}

// An issuer offering the jwt proof type without key_attestations_required
// beside the attestation proof type, as a HAIP wallet finds it, takes a
// jwt proof carrying a key_attestation: it's verified as one required
// would be, and a Credential is issued for each key it attests. A proof
// whose aud is another issuer's is refused with it, which is what binds
// the key attestation to this issuer.
func TestRequestCredential_JWTProofKeyAttestationNotRequired(t *testing.T) {
	a, b := testP256Key(t), testP256Key(t)
	request := func(f credentialEndpointFixture, proofs []string) (oid4vci.CredentialResponse, error) {
		return f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
			CredentialConfigurationID: testSDJWTConfigID,
			Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: proofs},
			SDJWTClaims:               testSDJWTClaims(),
		})
	}
	f := newCredentialEndpointFixture(t)
	conf := f.iss.Metadata().CredentialConfigurationsSupported[testSDJWTConfigID]
	if conf.ProofTypesSupported[oid4vci.ProofTypeJWT].KeyAttestationsRequired != nil {
		t.Fatal("the fixture's jwt proof type requires key attestations")
	}
	if _, ok := conf.ProofTypesSupported[oid4vci.ProofTypeAttestation]; !ok {
		t.Fatal("the fixture offers no attestation proof type")
	}
	n := f.issueNonce(t)
	resp, err := request(f, []string{jwtProofWithKeyAttestation(t, a, n, keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey, &b.PublicKey))})
	if err != nil || len(resp.Credentials) != 2 {
		t.Fatalf("issued %d credentials, %v; want 2", len(resp.Credentials), err)
	}

	f = newCredentialEndpointFixture(t)
	n = f.issueNonce(t)
	_, err = request(f, []string{jwtProofWithKeyAttestationFor(t, a, "https://other-issuer.example.com", n, keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey))})
	assertIssuerError(t, err, issuer.ErrorInvalidProof)
}

// Where key attestations are optional, a plain proof can supply a
// different binding key. It must not duplicate one already supplied by
// the attestation, regardless of proof order.
func TestRequestCredential_MixedJWTProofBindingKeys(t *testing.T) {
	a, b := testP256Key(t), testP256Key(t)
	for _, tc := range []struct {
		name                string
		plainFirst, overlap bool
	}{
		{"disjoint, attested first", false, false},
		{"disjoint, plain first", true, false},
		{"overlap, attested first", false, true},
		{"overlap, plain first", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredentialEndpointFixture(t)
			n := f.issueNonce(t)
			keys := []crypto.PublicKey{&a.PublicKey}
			if tc.overlap {
				keys = append(keys, &b.PublicKey)
			}
			ka := keyAttestationForJWT(t, f.attestationSigner, n, false, keys...)
			proofs := []string{jwtProofWithKeyAttestation(t, a, n, ka), buildJWTProof(t, b, testIssuer, n)}
			if tc.plainFirst {
				proofs[0], proofs[1] = proofs[1], proofs[0]
			}
			var evidence []bool
			resp, err := f.iss.RequestCredential(t.Context(), issuer.AuthorizedRequest{
				ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"},
			}, issuer.CredentialRequest{
				CredentialConfigurationID: testSDJWTConfigID,
				Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: proofs},
				SDJWTClaims:               testSDJWTClaims(),
				PerCredential: func(_ context.Context, instance *issuer.CredentialInstance) error {
					evidence = append(evidence, instance.KeyAttestation() != nil)
					return nil
				},
			})
			if tc.overlap {
				assertIssuerError(t, err, issuer.ErrorInvalidProof)
				if len(evidence) != 0 {
					t.Errorf("issuance hook ran for an overlapping batch")
				}
				return
			}
			if err != nil || len(resp.Credentials) != 2 {
				t.Fatalf("issued %d credentials, %v, want two", len(resp.Credentials), err)
			}
			if len(evidence) != 2 || evidence[0] != !tc.plainFirst || evidence[1] != tc.plainFirst {
				t.Errorf("key attestation evidence = %v, want only the attested key to carry evidence", evidence)
			}
		})
	}
}

// batch_size bounds the keys a request resolves, not only its proofs:
// jwt proofs with and without a key_attestation in one request are
// refused once together they resolve more keys than batch_size,
// whichever comes first.
func TestRequestCredential_JWTProofsMixedKeyAttestationBatchSize(t *testing.T) {
	a, b, c := testP256Key(t), testP256Key(t), testP256Key(t)
	for name, proofs := range map[string]func(f credentialEndpointFixture, n string) []string{
		"key attestation first": func(f credentialEndpointFixture, n string) []string {
			ka := keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey, &b.PublicKey)
			return []string{jwtProofWithKeyAttestation(t, a, n, ka), buildJWTProof(t, c, testIssuer, n)}
		},
		"plain proof first": func(f credentialEndpointFixture, n string) []string {
			ka := keyAttestationForJWT(t, f.attestationSigner, n, false, &a.PublicKey, &b.PublicKey)
			return []string{buildJWTProof(t, c, testIssuer, n), jwtProofWithKeyAttestation(t, a, n, ka)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCredentialEndpointFixture(t) // batch_size 2
			_, err := f.iss.RequestCredential(context.Background(), issuer.AuthorizedRequest{ClientIdentity: issuer.KnownClientID("test-client"), Scopes: []string{"identity_credential"}}, issuer.CredentialRequest{
				CredentialConfigurationID: testSDJWTConfigID,
				Proofs:                    map[string][]string{oid4vci.ProofTypeJWT: proofs(f, f.issueNonce(t))},
				SDJWTClaims:               testSDJWTClaims(),
			})
			assertIssuerError(t, err, issuer.ErrorInvalidProof)
		})
	}
}

func TestCredentialHooksReceiveVerifiedKeyEvidence(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		for _, kind := range []string{"plain", "embedded", "standalone"} {
			f := newDeferralFixture(t)
			a, b := testP256Key(t), testP256Key(t)
			nonce := f.issueNonce(t)
			ka := keyAttestationWith(t, f.attestationSigner, attestation.Header{}, nonce, false, []attestation.AttackPotentialResistance{attestation.ISO18045High}, &a.PublicKey, &b.PublicKey)
			proofType, proof := oid4vci.ProofTypeJWT, buildJWTProof(t, a, testIssuer, nonce)
			switch kind {
			case "embedded":
				proof = jwtProofWithKeyAttestation(t, a, nonce, ka)
			case "standalone":
				proofType, proof = oid4vci.ProofTypeAttestation, ka
			}
			checked := 0
			hook := func(_ context.Context, instance *issuer.CredentialInstance) error {
				checked++
				e := instance.KeyAttestation()
				if kind == "plain" {
					if e != nil {
						t.Fatalf("unattested key has evidence: %+v", e)
					}
					return nil
				}
				if e == nil || e.IssuedAt.IsZero() || e.ExpiresAt.IsZero() || e.SignerThumbprint == "" ||
					len(e.KeyStorage) != 1 || e.KeyStorage[0] != attestation.ISO18045High {
					t.Fatalf("%s deferred=%v key=%d evidence=%+v", kind, deferred, instance.Index, e)
				}
				e.KeyStorage[0] = attestation.ISO18045Basic
				if instance.KeyAttestation().KeyStorage[0] != attestation.ISO18045High {
					t.Fatal("hook modified verified evidence")
				}
				return nil
			}
			claims := testSDJWTClaims()
			claims.Additional = map[string]any{"given_name": "Erika", "family_name": "Mustermann"}
			// Keep the original grant's selection with the application during deferral.
			selection := claimPaths([]any{"given_name"})
			narrowed, _, err := f.iss.NarrowToAuthorizedClaims(testSDJWTConfigID, selection, claims, nil)
			if err != nil || len(narrowed.Additional) != 1 || narrowed.Additional["given_name"] != "Erika" {
				t.Fatalf("narrow claims: %v", err)
			}
			req := issuer.CredentialRequest{CredentialConfigurationID: testSDJWTConfigID, Proofs: map[string][]string{proofType: {proof}}, SDJWTClaims: narrowed, PerCredential: hook}
			if deferred {
				req.Defer = &issuer.Deferral{}
			}
			resp, err := f.iss.RequestCredential(t.Context(), deferralAuth, req)
			if err != nil {
				t.Fatal(err)
			}
			if deferred {
				if checked != 0 {
					t.Fatal("hook ran before resolution")
				}
				err = f.iss.IssueDeferredCredential(t.Context(), resp.TransactionID, issuer.DeferredIssuance{SDJWTClaims: narrowed, PerCredential: hook})
				if err != nil {
					t.Fatal(err)
				}
			}
			if (kind == "plain" && checked != 1) || (kind != "plain" && checked != 2) {
				t.Fatalf("%s: checked %d credentials", kind, checked)
			}
		}
	}
}
