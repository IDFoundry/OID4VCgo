package verifier_test

import (
	"errors"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

func TestEnforceAdvertisedSDJWTAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		name, issuer, holder string
		enforce              bool
		want                 verifier.Reason
	}{
		{"listed", "ES256", "ES256", true, ""},
		{"issuer", "ES384", "ES256", true, verifier.ReasonInvalidCredential},
		{"holder", "ES256", "ES384", true, verifier.ReasonHolderBinding},
		{"metadata only", "ES384", "ES384", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, deps := validConfig(t)
			issuers := []string{tc.issuer}
			cfg.VPFormatsSupported = verifier.SDJWTVCFormatSupport(issuers, []string{tc.holder})
			cfg.EnforceVPFormatAlgorithms = tc.enforce
			v, err := verifier.New(cfg, deps)
			if err != nil {
				t.Fatal(err)
			}
			issuers[0] = "ES512"
			query := testIdentityQuery(t)
			r, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: query})
			if err != nil {
				t.Fatal(err)
			}
			p := newSDJWTVCPresentation(t, v.ClientID(), r.Nonce)
			_, err = v.VerifyResponse(t.Context(), verifier.VerifyResponseRequest{
				Query: query, Response: verifier.ParsedResponse{VPToken: map[string][]string{query.Credentials[0].ID: {p.compact}}},
				ExpectedNonce: r.Nonce, MaxKeyBindingAge: time.Hour,
				IssuerKeys: fixedSDJWTVCIssuerKeyResolver{pub: &p.issuerKey.PublicKey, alg: jose.ES256},
			})
			checkAlgorithmResult(t, err, tc.want)
		})
	}
}

func checkAlgorithmResult(t *testing.T, err error, want verifier.Reason) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	var why *verifier.Error
	if !errors.As(err, &why) || why.Reason() != want {
		t.Fatalf("verification error %v, want %v", err, want)
	}
}

func TestEnforceAdvertisedMdocAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		issuer, device int64
		want           verifier.Reason
	}{
		{-7, -7, ""}, {-9, -9, ""}, {-35, -7, verifier.ReasonInvalidCredential}, {-7, -35, verifier.ReasonHolderBinding},
	} {
		cfg, deps := validConfig(t)
		cfg.EnforceVPFormatAlgorithms = true
		cfg.VPFormatsSupported = verifier.MdocFormatSupportWithAlgorithms([]int64{tc.issuer}, []int64{tc.device})
		v, err := verifier.New(cfg, deps)
		if err != nil {
			t.Fatal(err)
		}
		q := testmdoc.FullQuery(t)
		req, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: q})
		if err != nil {
			t.Fatal(err)
		}
		f := newMdocVerifyFixtureFromKey(t, v, cfg, q, req.Nonce, req.ResponseDecryptionKey, "")
		_, err = f.verify(t, req.Nonce)
		checkAlgorithmResult(t, err, tc.want)
	}
}

func TestEnforceAdvertisedAlgorithmsRejectsInvalidList(t *testing.T) {
	cfg, deps := validConfig(t)
	cfg.EnforceVPFormatAlgorithms = true
	for _, list := range []any{nil, []string{}, "ES256", []int{1}} {
		cfg.VPFormatsSupported = map[string]any{sdjwtvc.CredentialFormat: map[string]any{"sd-jwt_alg_values": list}}
		if _, err := verifier.New(cfg, deps); err == nil {
			t.Errorf("accepted algorithm list %v", list)
		}
	}
}
