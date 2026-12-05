// Package sealingtest provides contract tests for implementations of sealing.Sealer.
// Import this package from a test and pass an adapter configured with a test key.
package sealingtest

import (
	"bytes"
	"testing"

	"github.com/idfoundry/oid4vcgo/sealing"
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
