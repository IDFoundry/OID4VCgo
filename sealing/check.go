package sealing

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
)

// CheckSealer exercises the configured adapter with disposable data before
// serving requests. It makes one Seal and three Open calls, using the context
// methods when available. A remote provider may bill and log these operations.
func CheckSealer(ctx context.Context, s Sealer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil {
		return errors.New("sealing: no sealer configured")
	}
	var record, aad [32]byte
	rand.Read(record[:])
	rand.Read(aad[:])
	sealed, err := SealContext(ctx, s, bytes.Clone(record[:]), bytes.Clone(aad[:]))
	if err != nil {
		return fmt.Errorf("sealing: probe seal: %w", err)
	}
	if len(sealed) == 0 {
		return errors.New("sealing: probe sealed to an empty value")
	}
	openRecord := func() error {
		got, err := OpenContext(ctx, s, bytes.Clone(sealed), bytes.Clone(aad[:]))
		if err != nil {
			return fmt.Errorf("sealing: probe open: %w", err)
		}
		if !bytes.Equal(got, record[:]) {
			return errors.New("sealing: probe plaintext mismatch")
		}
		return ctx.Err()
	}
	if err := openRecord(); err != nil {
		return err
	}
	other := aad
	other[0] ^= 1
	_, err = OpenContext(ctx, s, bytes.Clone(sealed), other[:])
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		return errors.New("sealing: probe opened with different additional data")
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	// Confirm the same adapter and key still open the original binding.
	return openRecord()
}
