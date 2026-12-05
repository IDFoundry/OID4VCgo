package sealing_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/idfoundry/oid4vcgo/sealing"
	"github.com/idfoundry/oid4vcgo/sealing/sealingtest"
)

type contextRecordingSealer struct {
	sealing.Sealer
	sealContext, openContext context.Context
}

func (s *contextRecordingSealer) SealContext(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	s.sealContext = ctx
	return s.Seal(plaintext, aad)
}

func (s *contextRecordingSealer) OpenContext(ctx context.Context, sealed, aad []byte) ([]byte, error) {
	s.openContext = ctx
	return s.Open(sealed, aad)
}

func TestSealerContract(t *testing.T) {
	local, err := sealing.AESGCMSealer(randomKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("AESGCM", func(t *testing.T) { sealingtest.TestSealerContract(t, local) })
	t.Run("ContextAdapter", func(t *testing.T) {
		remote := &contextRecordingSealer{Sealer: local}
		sealingtest.TestSealerContract(t, remote)
		if remote.sealContext != t.Context() || remote.openContext != t.Context() {
			t.Error("context-aware methods did not receive the test context")
		}
	})
}

func TestSealingOperationContext(t *testing.T) {
	local, err := sealing.AESGCMSealer(randomKey(t))
	if err != nil {
		t.Fatal(err)
	}
	remote := &contextRecordingSealer{Sealer: local}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	plaintext, aad := []byte("record"), []byte("storage key")
	for _, s := range []sealing.Sealer{local, remote} {
		sealed, err := sealing.SealContext(ctx, s, plaintext, aad)
		if err != nil {
			t.Fatal(err)
		}
		got, err := sealing.OpenContext(ctx, s, sealed, aad)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("open = %q, err = %v", got, err)
		}
	}
	if remote.sealContext != ctx || remote.openContext != ctx {
		t.Fatal("remote sealer did not receive the caller's context")
	}

	cancel()
	remote.sealContext, remote.openContext = nil, nil
	if _, err := sealing.SealContext(ctx, remote, plaintext, aad); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled seal returned %v", err)
	}
	if _, err := sealing.OpenContext(ctx, remote, nil, aad); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled open returned %v", err)
	}
	if remote.sealContext != nil || remote.openContext != nil {
		t.Fatal("remote sealer was called after cancellation")
	}
}
