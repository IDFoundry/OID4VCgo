package walletprovider_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

type delayedAttestationSigner struct {
	crypto.Signer
	afterSign func()
}

func (s delayedAttestationSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.Signer.Sign(r, digest, opts)
	s.afterSign()
	return sig, err
}

func TestAttestationExpiresWhileSigning(t *testing.T) {
	h := newHarness(t, nil)
	in, _ := h.register(kindStrongBox)
	key := h.newInstanceKey(in.ID, kindStrongBox)
	deps := h.deps
	deps.Signer = delayedAttestationSigner{Signer: deps.Signer, afterSign: func() {
		h.clock.advance(walletprovider.DefaultWalletAttestationTTL + time.Second)
	}}
	p, err := walletprovider.New(h.cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := p.WalletAttestation(t.Context(), walletprovider.WalletAttestationRequest{
		InstanceID: in.ID, InstanceKey: &key.PublicKey, ClientID: clientID,
	})
	if raw != "" || !errors.Is(err, walletprovider.ErrUnavailable) {
		t.Fatalf("attestation after slow signature = %q, %v", raw, err)
	}
}

func TestAttestationSigningChainRenewal(t *testing.T) {
	ctx := context.Background()
	var intermediate *x509.Certificate
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		root, rootKey := testcert.CA(t, "root")
		mid, midKey := testcert.Issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: "attestation CA"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotAfter: d.Clock.Now().Add(time.Hour),
		}, root, rootKey)
		leaf, key := testcert.Issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: "provider"}, KeyUsage: x509.KeyUsageDigitalSignature, URIs: d.Chain[0].URIs,
		}, mid, midKey)
		d.Signer, d.Chain, intermediate = key, []*x509.Certificate{leaf, mid}, mid
	})
	in, _ := h.register(kindStrongBox)
	instanceKey := h.newInstanceKey(in.ID, kindStrongBox)
	if !h.p.SignerNotAfter().Equal(intermediate.NotAfter) || h.p.CheckSigningCertificate(intermediate.NotAfter) != nil ||
		h.p.CheckSigningCertificate(intermediate.NotAfter.Add(time.Nanosecond)) == nil {
		t.Fatal("provider readiness did not follow the intermediate's inclusive expiry")
	}
	h.clock.advance(intermediate.NotAfter.Add(-10 * time.Second).Sub(h.clock.now()))
	wallet, err := h.walletAttestation(in.ID, &instanceKey.PublicKey, "")
	if err != nil {
		t.Fatal(err)
	}
	ka, err := h.keyAttestation(in.ID, &instanceKey.PublicKey, []*ecdsa.PrivateKey{newKey(t)}, kindStrongBox)
	if err != nil || !ka.ExpiresAt.Equal(intermediate.NotAfter) {
		t.Fatalf("key attestation expiry = %v, %v", ka.ExpiresAt, err)
	}
	for _, raw := range []string{wallet, ka.JWT} {
		_, payload, err := jose.Verify(oid4vci.ES256, &h.signer.PublicKey, raw)
		if err != nil {
			t.Fatal(err)
		}
		var claims struct{ Exp int64 }
		if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp != intermediate.NotAfter.Unix() {
			t.Fatalf("signed attestation exp = %d, %v", claims.Exp, err)
		}
	}
	ref := h.instanceKey(&instanceKey.PublicKey).Status
	for _, form := range []string{statuslist.TokenMediaType, statuslist.CWTTokenMediaType} {
		code, token := h.getStatusList(strings.TrimPrefix(ref.URI, statusBase), form)
		if code != http.StatusOK {
			t.Fatalf("publishing %s: HTTP %d", form, code)
		}
		opts := statuslist.VerifyOptions{Clock: oid4vci.ClockFunc(h.clock.now)}
		var claims statuslist.TokenClaims
		if form == statuslist.TokenMediaType {
			claims, err = statuslist.VerifyToken(string(token), &h.signer.PublicKey, oid4vci.ES256, opts)
		} else {
			claims, err = statuslist.VerifyTokenCWT(token, &h.signer.PublicKey, oid4vci.COSEES256, opts)
		}
		if err != nil || claims.Exp == nil || *claims.Exp != intermediate.NotAfter.Unix() || claims.TTL == nil || *claims.TTL != 10 {
			t.Fatalf("bounded %s status-list exp or ttl: %+v, %v", form, claims, err)
		}
	}
	h.clock.advance(10 * time.Second)
	if _, err := h.walletAttestation(in.ID, &instanceKey.PublicKey, ""); !errors.Is(err, walletprovider.ErrUnavailable) {
		t.Fatalf("attestation with zero remaining lifetime: %v", err)
	}
	h.clock.advance(time.Nanosecond)
	nextKey, holder := newKey(t), newKey(t)
	walletChallenge := h.challenge(walletprovider.PurposeInstance)
	walletReq := walletprovider.WalletAttestationRequest{
		InstanceID: in.ID, ClientID: clientID, InstanceKey: &nextKey.PublicKey, Challenge: walletChallenge,
		Evidence: evidence(t, kindStrongBox, walletChallenge, &nextKey.PublicKey),
	}
	keyChallenge := h.challenge(walletprovider.PurposeHolder)
	keyReq := walletprovider.KeyAttestationRequest{
		InstanceID: in.ID, InstanceKey: &instanceKey.PublicKey, Challenge: keyChallenge, Nonce: "credential nonce",
		Keys:     []crypto.PublicKey{&holder.PublicKey},
		Evidence: []walletprovider.Evidence{evidence(t, kindStrongBox, keyChallenge, &holder.PublicKey)},
	}
	before, err := h.deps.Instances.Get(ctx, in.ID)
	if err != nil {
		t.Fatal(err)
	}
	if jwt, err := h.p.WalletAttestation(ctx, walletReq); jwt != "" || !errors.Is(err, walletprovider.ErrUnavailable) {
		t.Fatalf("wallet attestation with expired intermediate = %q, %v", jwt, err)
	}
	if res, err := h.p.KeyAttestation(ctx, keyReq); res.JWT != "" || !errors.Is(err, walletprovider.ErrUnavailable) {
		t.Fatalf("key attestation with expired intermediate = %+v, %v", res, err)
	}
	after, err := h.deps.Instances.Get(ctx, in.ID)
	if err != nil || after.WalletAttestations != before.WalletAttestations || after.KeyAttestations != before.KeyAttestations {
		t.Fatalf("attestation counts after refusal = %d, %d, %v", after.WalletAttestations, after.KeyAttestations, err)
	}
	h.deps.Signer, h.deps.Chain = signerChain(t)
	renewed, err := walletprovider.New(h.cfg, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := renewed.CheckSigningCertificate(h.clock.now().Add(time.Minute)); err != nil {
		t.Fatalf("readiness after renewal: %v", err)
	}
	if jwt, err := renewed.WalletAttestation(ctx, walletReq); err != nil || jwt == "" {
		t.Fatalf("retry with original wallet challenge after renewal: %v", err)
	}
	if res, err := renewed.KeyAttestation(ctx, keyReq); err != nil || res.JWT == "" {
		t.Fatalf("retry with original key challenge after renewal: %v", err)
	}
}
