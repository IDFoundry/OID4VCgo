package mdocdcapi

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
)

// opaqueRecipient is a recipient key as one held in a hardware module
// is given to this package: able to agree, and nothing else.
type opaqueRecipient struct {
	private *ecdh.PrivateKey
	fail    error
	calls   int
}

func (k *opaqueRecipient) PublicKey() *ecdh.PublicKey { return k.private.PublicKey() }
func (k *opaqueRecipient) Curve() ecdh.Curve          { return k.private.Curve() }
func (k *opaqueRecipient) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	k.calls++
	if k.fail != nil {
		return nil, k.fail
	}
	return k.private.ECDH(remote)
}

// A request can be built for a recipient key held elsewhere: no key is
// generated, and the response opens with that key's agreement alone.
func TestRoundTrip_RecipientKeyHeldElsewhere(t *testing.T) {
	h := newHarness(t, bothNames())
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := &opaqueRecipient{private: private}
	req, err := BuildRequest(RequestParams{
		Origin: testOrigin, DocType: testmdoc.DocType, Elements: bothNames(), Readers: []ReaderKey{h.reader},
		RecipientKey: key.PublicKey(),
	})
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	if req.Pending.RecipientKey != nil {
		t.Fatalf("Pending.RecipientKey = %T; want none, for the caller's key", req.Pending.RecipientKey)
	}
	if sealedTo := recipientPublicKey(t, req.Data.EncryptionInfo); !sealedTo.Equal(key.PublicKey()) {
		t.Fatal("the request's EncryptionInfo doesn't carry the held key")
	}
	response := respond(t, req.Data, testOrigin, h.f)
	h.request = req

	// Without its key, the Pending is incomplete.
	if _, err := verify(t, h, response, nil); err == nil {
		t.Fatal("verified without a recipient key")
	}
	if _, err := verify(t, h, response, func(p *VerifyParams) { p.Pending.RecipientKey = (*ecdh.PrivateKey)(nil) }); err == nil {
		t.Fatal("verified with a nil *ecdh.PrivateKey")
	}
	h.request.Pending.RecipientKey = key
	got, err := verify(t, h, response, nil)
	if err != nil {
		t.Fatalf("VerifyResponse: %v", err)
	}
	if got.NameSpaces[isoNS]["given_name"] != "Alice" || key.calls != 1 {
		t.Errorf("Verified = %+v after %d agreements; want the document, after one", got, key.calls)
	}

	key.fail = errors.New("the hardware module is busy")
	if _, err := verify(t, h, response, nil); err == nil {
		t.Error("verified though the key's agreement failed")
	}

	p384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildRequest(RequestParams{
		Origin: testOrigin, DocType: testmdoc.DocType, Elements: bothNames(), Readers: []ReaderKey{h.reader},
		RecipientKey: p384.PublicKey(),
	}); err == nil {
		t.Error("BuildRequest took a P-384 recipient key")
	}
}

// recipientPublicKey is the key an EncryptionInfo names.
func recipientPublicKey(t *testing.T, encryptionInfo string) *ecdh.PublicKey {
	t.Helper()
	key, err := parseEncryptionInfo(encryptionInfo)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
