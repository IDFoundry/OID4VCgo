package statuslist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// draft-ietf-oauth-status-list-14 Appendix C gives four lists of 2^20
// values in both wire encodings. The expected hashes cover one byte per
// status, in index order, from the Appendix's assignments and zero fill.
func TestAppendixC(t *testing.T) {
	data, err := os.ReadFile("testdata/draft14-appendix-c.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		JSON    StatusList
		CBOR    string
		Hash    string `json:"status_sha256"`
		Samples []struct {
			Index int
			Value uint8
		}
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 4 {
		t.Fatalf("got %d vectors, want four", len(vectors))
	}
	for _, v := range vectors {
		t.Run(fmt.Sprintf("%d-bit", v.JSON.Bits), func(t *testing.T) {
			wire, err := hex.DecodeString(v.CBOR)
			if err != nil {
				t.Fatal(err)
			}
			var c cwtStatusList
			if err := cbor.Unmarshal(wire, &c); err != nil {
				t.Fatal(err)
			}
			if got := fromCWTStatusList(c); got != v.JSON {
				t.Fatal("CBOR and JSON list contents differ")
			}
			// The vector supplies the compressed bytes. DEFLATE encoders can
			// represent the same list differently.
			list, err := toCWTStatusList(v.JSON)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := cbor.Marshal(list)
			if err != nil || !bytes.Equal(encoded, wire) {
				t.Fatalf("CBOR encoding differs from Appendix C: %v", err)
			}
			d, err := v.JSON.Decode()
			if err != nil {
				t.Fatal(err)
			}
			values := make([]uint8, 1<<20)
			for i := range values {
				values[i], err = d.Status(i)
				if err != nil {
					t.Fatalf("index %d: %v", i, err)
				}
			}
			if got := fmt.Sprintf("%x", sha256.Sum256(values)); got != v.Hash {
				t.Fatalf("status digest %s, want %s", got, v.Hash)
			}
			if _, err := d.Status(len(values)); err == nil {
				t.Fatal("accepted index after the end of the list")
			}
			packed, err := Pack(d.Bits, values)
			if err != nil || !bytes.Equal(d.Packed, packed) {
				t.Fatalf("packed bytes differ from the vector: %v", err)
			}
			for _, sample := range v.Samples {
				if got, err := v.JSON.Status(sample.Index); err != nil || got != sample.Value {
					t.Errorf("Status(%d) = %d, %v; want %d", sample.Index, got, err, sample.Value)
				}
			}
		})
	}
}
