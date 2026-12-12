package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"slices"
	"testing"
)

func TestCertificateSets(t *testing.T) {
	raw, err := os.ReadFile("../../../walletprovider/androidkey/google_roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	want, err := fingerprints(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	first, rest := pem.Decode(raw)
	if first == nil || len(bytes.TrimSpace(rest)) == 0 {
		t.Fatal("need two reference certificates")
	}
	reordered, err := json.Marshal([]string{string(rest), string(pem.EncodeToMemory(first))})
	if err != nil {
		t.Fatal(err)
	}
	got, err := fingerprints(reordered, true)
	if err != nil || !slices.Equal(want, got) {
		t.Fatalf("reordered set %v, %v", got, err)
	}
	one, err := fingerprints(rest, false)
	if err != nil || slices.Equal(want, one) {
		t.Fatal("missing certificate undetected")
	}
	for _, bad := range [][]byte{nil, []byte("not PEM"), append(slices.Clone(raw), []byte("trailing data")...)} {
		if _, err := fingerprints(bad, false); err == nil {
			t.Fatal("accepted malformed distribution")
		}
	}
}
