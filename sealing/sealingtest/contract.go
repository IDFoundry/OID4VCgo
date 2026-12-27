// Package sealingtest provides contract tests for implementations of sealing.Sealer.
// Import this package from a test and pass an adapter configured with a test key.
//
// Experimental: this package may change in any minor release, after v1
// too, and its tests may get stricter. See COMPATIBILITY.md.
package sealingtest

import (
	"bytes"
	"testing"

	"go.idfoundry.dev/oid4vcgo/sealing"
)

type sealerMethods struct {
	name string
	seal func(plaintext, additionalData []byte) ([]byte, error)
	open func(sealed, additionalData []byte) ([]byte, error)
}

// TestSealerContract checks round trips, binding to the record's additional
// data, and rejection of altered or truncated values. If s implements
// sealing.SealerContext, it also checks that both method sets open each
// other's records. A remote adapter will make real calls to its test key.
func TestSealerContract(t *testing.T, s sealing.Sealer) {
	t.Helper()
	methods := []sealerMethods{{name: "Sealer", seal: s.Seal, open: s.Open}}
	if sc, ok := s.(sealing.SealerContext); ok {
		ctx := t.Context()
		methods = append(methods, sealerMethods{
			name: "SealerContext",
			seal: func(plaintext, ad []byte) ([]byte, error) { return sc.SealContext(ctx, plaintext, ad) },
			open: func(sealed, ad []byte) ([]byte, error) { return sc.OpenContext(ctx, sealed, ad) },
		})
	}
	const record = "record contents"
	bindings := []struct{ name, ad string }{
		{"BoundRecord", "record-1"},
		{"EmptyAdditionalData", ""},
	}
	for _, writer := range methods {
		t.Run("SealWith"+writer.name, func(t *testing.T) {
			for _, binding := range bindings {
				sealed, err := writer.seal([]byte(record), []byte(binding.ad))
				if err != nil || len(sealed) == 0 {
					t.Fatalf("seal with additional data %q: %v (sealed length %d)", binding.ad, err, len(sealed))
				}
				for _, reader := range methods {
					t.Run("OpenWith"+reader.name+"/"+binding.name, func(t *testing.T) {
						checkOpen(t, reader, sealed, record, binding.ad)
					})
				}
			}
		})
	}
}

func checkOpen(t *testing.T, reader sealerMethods, sealed []byte, record, ad string) {
	t.Helper()
	got, err := reader.open(bytes.Clone(sealed), []byte(ad))
	if err != nil {
		t.Fatalf("open with original additional data: %v", err)
	}
	if string(got) != record {
		t.Fatal("opened plaintext differs from the original")
	}
	if _, err := reader.open(bytes.Clone(sealed), []byte("record-2")); err == nil {
		t.Error("opened a record with different additional data")
	}
	if ad != "" {
		if _, err := reader.open(bytes.Clone(sealed), nil); err == nil {
			t.Error("opened a bound record without additional data")
		}
	}
	altered := bytes.Clone(sealed)
	altered[len(altered)-1] ^= 1
	if _, err := reader.open(altered, []byte(ad)); err == nil {
		t.Error("opened an altered record")
	}
	if _, err := reader.open(bytes.Clone(sealed[:len(sealed)-1]), []byte(ad)); err == nil {
		t.Error("opened a truncated record")
	}
}

// TestSealerRotation checks writes and reads throughout a rolling key change.
// oldKey and newKey must use independent test keys. rotate returns an adapter
// that writes with primary and reads with either key. The test exercises both
// primary choices and checks which records remain readable after retirement.
// A remote adapter makes real calls to its test keys.
func TestSealerRotation(t *testing.T, oldKey, newKey sealing.Sealer, rotate func(primary, secondary sealing.Sealer) (sealing.Sealer, error)) {
	t.Helper()
	oldPrimary, err := rotate(oldKey, newKey)
	if err != nil {
		t.Fatalf("configure old primary: %v", err)
	}
	newPrimary, err := rotate(newKey, oldKey)
	if err != nil {
		t.Fatalf("configure new primary: %v", err)
	}
	for _, phase := range []struct {
		name                   string
		writer, primary, other sealing.Sealer
	}{
		{"before rotation", oldKey, oldKey, newKey},
		{"old primary", oldPrimary, oldKey, newKey},
		{"new primary", newPrimary, newKey, oldKey},
		{"after retirement", newKey, newKey, oldKey},
	} {
		t.Run(phase.name, func(t *testing.T) {
			record, ad := []byte("rotation contract"), []byte("record-1")
			sealed, err := sealing.SealContext(t.Context(), phase.writer, record, ad)
			if err != nil || len(sealed) == 0 {
				t.Fatalf("seal with %s: %v (length %d)", phase.name, err, len(sealed))
			}
			for _, reader := range []struct {
				name   string
				sealer sealing.Sealer
			}{{"primary key alone", phase.primary}, {"old primary", oldPrimary}, {"new primary", newPrimary}} {
				got, err := sealing.OpenContext(t.Context(), reader.sealer, bytes.Clone(sealed), ad)
				if err != nil || !bytes.Equal(got, record) {
					t.Errorf("read with %s: error %v, plaintext matches %t", reader.name, err, bytes.Equal(got, record))
				}
			}
			if _, err := sealing.OpenContext(t.Context(), phase.other, bytes.Clone(sealed), ad); err == nil {
				t.Error("record opened with the other key alone")
			}
		})
	}
}
