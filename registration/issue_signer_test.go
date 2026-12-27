package registration_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/registration"
)

// heldSigner is a key Issue can't see into, as one in an HSM or a key
// service is: only crypto.Signer's two methods.
type heldSigner struct {
	key   *ecdsa.PrivateKey
	signs int
}

func (s *heldSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s *heldSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signs++
	return s.key.Sign(random, digest, opts)
}

// TestIssue_SignsWithAKeyHeldElsewhere: Issue needs only a
// crypto.Signer, and what it signs with one verifies as a registration
// signed with the key itself does.
func TestIssue_SignsWithAKeyHeldElsewhere(t *testing.T) {
	reg := newRegistrar(t)
	signer := &heldSigner{key: reg.key}
	token, err := registration.Issue(shop(), signer, reg.chain)
	if err != nil {
		t.Fatal(err)
	}
	if signer.signs != 1 {
		t.Errorf("the signer signed %d times, want once", signer.signs)
	}
	got, err := verify(token, reg.roots, clientID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Corner Bottle Shop" || got.RegistrarCertificate == nil {
		t.Errorf("Verify = %+v", got)
	}
}

// TestIssue_RefusesAMissingOrUnusableSigner: no signer, a nil key and a
// key ES256 can't sign with are errors, never a panic or a token.
func TestIssue_RefusesAMissingOrUnusableSigner(t *testing.T) {
	reg := newRegistrar(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, signer := range map[string]crypto.Signer{
		"no signer":        nil,
		"a nil ECDSA key":  (*ecdsa.PrivateKey)(nil),
		"a nil held key":   (*heldSigner)(nil),
		"a P-384 key":      p384,
		"an Ed25519 key":   ed,
		"a held P-384 key": &heldSigner{key: p384},
	} {
		if token, err := registration.Issue(shop(), signer, reg.chain); err == nil {
			t.Errorf("%s: issued %q", name, token)
		}
	}
}
