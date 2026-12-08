package walletprovider_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

func TestAttestationSigningChainRenewal(t *testing.T) {
	ctx := context.Background()
	var intermediate *x509.Certificate
	h := newHarness(t, func(_ *walletprovider.Config, d *walletprovider.Dependencies) {
		root, rootKey := testcert.CA(t, "root")
		mid, midKey := testcert.Issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: "attestation CA"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotAfter: d.Clock().Add(time.Hour),
		}, root, rootKey)
		leaf, key := testcert.Issue(t, &x509.Certificate{
			Subject: pkix.Name{CommonName: "provider"}, KeyUsage: x509.KeyUsageDigitalSignature, URIs: d.Chain[0].URIs,
		}, mid, midKey)
		d.Signer, d.Chain, intermediate = key, []*x509.Certificate{leaf, mid}, mid
	})
	in, _ := h.register(kindStrongBox)
	instanceKey := h.newInstanceKey(in.ID, kindStrongBox)
	h.clock.advance(intermediate.NotAfter.Sub(h.clock.now()))
	if _, err := h.walletAttestation(in.ID, &instanceKey.PublicKey, ""); err != nil {
		t.Fatalf("wallet attestation at NotAfter: %v", err)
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
	if jwt, err := renewed.WalletAttestation(ctx, walletReq); err != nil || jwt == "" {
		t.Fatalf("retry with original wallet challenge after renewal: %v", err)
	}
	if res, err := renewed.KeyAttestation(ctx, keyReq); err != nil || res.JWT == "" {
		t.Fatalf("retry with original key challenge after renewal: %v", err)
	}
}
