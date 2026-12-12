package issuer_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/jwe"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/storage"
)

type agreementProbe struct {
	keys.ECDHAgreer
	last context.Context
}

func (p *agreementProbe) AgreeSharedSecret(ctx context.Context, kid string, peer *ecdh.PublicKey) ([]byte, error) {
	p.last = ctx
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p.ECDHAgreer.AgreeSharedSecret(ctx, kid, peer)
}

func TestOpaqueRequestRecipients(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var probe *agreementProbe
	iss, old := newEncryptionIssuer(t, func(c *issuer.Config) {
		priv, err := c.RequestEncryption.Keys[0].PrivateKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		backend, err := keys.NewInMemoryECDH(priv, "hardware")
		if err != nil {
			t.Fatal(err)
		}
		probe = &agreementProbe{ECDHAgreer: backend}
		key, err := issuer.NewRequestDecryptionKey(ctx, probe)
		if err != nil {
			t.Fatal(err)
		}
		c.RequestEncryption.Keys = append(c.RequestEncryption.Keys, key)
	})
	if len(iss.Metadata().CredentialRequestEncryption.JWKS.Keys) != 2 {
		t.Fatal("expected both published recipients")
	}
	payload := []byte(`{"transaction_id":"queued"}`)
	for _, kid := range []string{old.KeyID, "hardware"} {
		compact, err := jwe.Encrypt(&old.PrivateKey.PublicKey, jwe.A128GCM, payload, jwe.EncryptOptions{KeyID: kid})
		if err != nil {
			t.Fatal(err)
		}
		plain, encrypted, err := iss.DecryptRequestBodyContext(ctx, []byte(compact), "application/jwt")
		if err != nil || !encrypted || !bytes.Equal(plain, payload) {
			t.Fatalf("recipient %s: %v", kid, err)
		}
		if kid == "hardware" {
			_, err = iss.ParseDeferredCredentialRequestContext(ctx, []byte(compact), "application/jwt")
			if err != nil || probe.last != ctx {
				t.Fatalf("deferred provider context: %v", err)
			}
			cancel()
			_, err = iss.ParseCredentialRequestContext(ctx, []byte(compact), "application/jwt")
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("credential provider cancellation: %v", err)
			}
		}
	}
	if _, err := issuer.NewRequestDecryptionKey(ctx, nil); err == nil {
		t.Fatal("accepted nil recipient")
	}
}

type nonceMACProbe []byte

func (p nonceMACProbe) MAC(ctx context.Context, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, p)
	h.Write(msg)
	return h.Sum(nil), nil
}

func TestOpaqueNonceRotation(t *testing.T) {
	store := storage.NewNonceStore()
	clock := &mutableClock{now: time.Now()}
	raw := statelessFixture(t, store, clock, nonceKey(1))
	opaque := newCredentialEndpointFixture(t, func(_ *issuer.Config, d *issuer.Dependencies) {
		d.Nonces, d.Clock = store, clock
		d.NonceMACs = []issuer.NonceMAC{nonceMACProbe(nonceKey(2)), nonceMACProbe(nonceKey(1))}
	})
	previous := requestNonce(t, raw.iss)
	if _, err := requestSDJWTWithProof(opaque, oid4vci.ProofTypeJWT, buildJWTProof(t, testP256Key(t), testIssuer, previous)); err != nil {
		t.Fatal(err)
	}
	current := requestNonce(t, opaque.iss)
	software := statelessFixture(t, store, clock, nonceKey(2))
	if _, err := requestSDJWTWithProof(software, oid4vci.ProofTypeJWT, buildJWTProof(t, testP256Key(t), testIssuer, current)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := opaque.iss.RequestNonce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation = %v", err)
	}
}
