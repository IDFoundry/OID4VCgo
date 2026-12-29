package verifiertest

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"go.idfoundry.dev/fapigo/keys"

	"go.idfoundry.dev/oid4vcgo/verifier"
)

// MemoryResponseKeys is a verifier.ResponseKeys that holds its keys in
// this process, for tests and development: it stands where an HSM or a
// key management service does, and keeps nothing outside the process,
// which is the point of one. Like a real provider, it deletes each key
// once its request can no longer be answered.
type MemoryResponseKeys struct {
	// Now is the clock keys expire by; nil means time.Now.
	Now func() time.Time

	mu   sync.Mutex
	next int
	held map[string]memoryResponseKey
}

type memoryResponseKey struct {
	private  *ecdh.PrivateKey
	notAfter time.Time
}

// NewMemoryResponseKeys returns a MemoryResponseKeys holding no key.
func NewMemoryResponseKeys() *MemoryResponseKeys {
	return &MemoryResponseKeys{held: map[string]memoryResponseKey{}}
}

func (m *MemoryResponseKeys) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// expire deletes the keys whose requests are no longer answerable.
// m.mu is held.
func (m *MemoryResponseKeys) expire() {
	now := m.now()
	for id, key := range m.held {
		if !now.Before(key.notAfter) {
			delete(m.held, id)
		}
	}
}

// NewResponseKey implements verifier.ResponseKeys.
func (m *MemoryResponseKeys) NewResponseKey(ctx context.Context, notAfter time.Time) (keys.PublicKeyInfo, error) {
	if err := ctx.Err(); err != nil {
		return keys.PublicKeyInfo{}, err
	}
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expire()
	m.next++
	id := fmt.Sprintf("memory-response-key-%d", m.next)
	m.held[id] = memoryResponseKey{private: private, notAfter: notAfter}
	return keys.PublicKeyInfo{KeyID: id, PublicKey: private.PublicKey()}, nil
}

// AgreeSharedSecret implements verifier.ResponseKeys.
func (m *MemoryResponseKeys) AgreeSharedSecret(ctx context.Context, keyID string, epk *ecdh.PublicKey) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.expire()
	key, ok := m.held[keyID]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("verifiertest: no response key %q", keyID)
	}
	return key.private.ECDH(epk)
}

// Len is how many keys m holds: those of requests still answerable.
func (m *MemoryResponseKeys) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expire()
	return len(m.held)
}

// TestResponseKeysContract exercises factory()'s behavior against what
// verifier.ResponseKeys documents: a new P-256 key for each request,
// named by an ID of the documented shape, and a key agreement that is
// that key's. factory must return a provider ready to create keys; the
// keys this creates are for requests answerable for one minute, and
// are left for the provider to delete.
//
// It doesn't check what only the provider can know: that a key never
// leaves it, or that it's deleted once its request can no longer be
// answered.
func TestResponseKeysContract(t *testing.T, factory func() verifier.ResponseKeys) {
	t.Helper()
	t.Run("NewKeyIsAP256KeyWithAnID", func(t *testing.T) {
		newContractKey(t, factory())
	})
	t.Run("EachRequestGetsANewKey", func(t *testing.T) {
		provider := factory()
		first, second := newContractKey(t, provider), newContractKey(t, provider)
		if first.id == second.id {
			t.Errorf("two NewResponseKey calls returned the ID %q: each must name its own key", first.id)
		}
		if first.public.Equal(second.public) {
			t.Error("two NewResponseKey calls returned one key: each request needs a new one (HAIP 1.0 §5)")
		}
	})
	t.Run("AgreementIsTheKeysOwn", func(t *testing.T) {
		provider := factory()
		first, second := newContractKey(t, provider), newContractKey(t, provider)
		for _, key := range []contractKey{first, second, first} {
			ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			want, err := ephemeral.ECDH(key.public)
			if err != nil {
				t.Fatal(err)
			}
			got, err := provider.AgreeSharedSecret(t.Context(), key.id, ephemeral.PublicKey())
			if err != nil {
				t.Fatalf("AgreeSharedSecret(%q): %v", key.id, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("AgreeSharedSecret(%q) isn't the shared secret of the key NewResponseKey returned with that ID and the ephemeral key: want the 32-byte x-coordinate", key.id)
			}
		}
	})
	t.Run("UnknownIDFails", func(t *testing.T) {
		provider := factory()
		key := newContractKey(t, provider)
		ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if z, err := provider.AgreeSharedSecret(t.Context(), key.id+"-unknown", ephemeral.PublicKey()); err == nil {
			t.Errorf("AgreeSharedSecret with an ID no key has returned %d bytes, want an error", len(z))
		}
	})
}

type contractKey struct {
	id     string
	public *ecdh.PublicKey
}

// newContractKey asks provider for a key and checks its shape.
func newContractKey(t *testing.T, provider verifier.ResponseKeys) contractKey {
	t.Helper()
	info, err := provider.NewResponseKey(t.Context(), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("NewResponseKey: %v", err)
	}
	if info.KeyID == "" || len(info.KeyID) > verifier.MaxResponseKeyIDLength || !utf8.ValidString(info.KeyID) {
		t.Fatalf("NewResponseKey returned the ID %q: want 1 to %d bytes of UTF-8", info.KeyID, verifier.MaxResponseKeyIDLength)
	}
	public, err := contractPublicKey(info.PublicKey)
	if err != nil {
		t.Fatalf("NewResponseKey: %v", err)
	}
	return contractKey{id: info.KeyID, public: public}
}

func contractPublicKey(key any) (*ecdh.PublicKey, error) {
	var public *ecdh.PublicKey
	switch k := key.(type) {
	case *ecdh.PublicKey:
		public = k
	case *ecdsa.PublicKey:
		if k == nil {
			break
		}
		converted, err := k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("the public key: %w", err)
		}
		public = converted
	default:
		return nil, fmt.Errorf("the public key is a %T, want an *ecdh.PublicKey or *ecdsa.PublicKey", key)
	}
	if public == nil || public.Curve() != ecdh.P256() {
		return nil, errors.New("the public key isn't a P-256 key")
	}
	return public, nil
}
