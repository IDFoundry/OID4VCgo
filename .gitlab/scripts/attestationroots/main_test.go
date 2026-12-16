package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompareReadsCurrentDistribution(t *testing.T) {
	const file = "../../../walletprovider/androidkey/google_roots.pem"
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	first, rest := pem.Decode(raw)
	if first == nil || len(bytes.TrimSpace(rest)) == 0 {
		t.Fatal("expected several public root certificates")
	}
	for _, tc := range []struct {
		name       string
		body       []byte
		wantChange bool
	}{{"matching", raw, false}, {"changed", rest, true}} {
		t.Run(tc.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := time.Parse(time.DateOnly, r.URL.Query().Get("checked")); err != nil || r.Header.Get("Cache-Control") != "no-cache" {
					t.Error("distribution request did not request the current daily copy")
				}
				_, _ = w.Write(tc.body)
			})
			srv := httptest.NewServer(handler)
			t.Cleanup(srv.Close)
			err := compare(source{name: "test", file: file, url: srv.URL}, srv.Client())
			if tc.wantChange {
				if err == nil || !strings.Contains(err.Error(), "certificate fingerprints changed") {
					t.Errorf("expected a fingerprint change, got %v", err)
				}
			} else if err != nil {
				t.Errorf("unchanged distribution: %v", err)
			}
		})
	}
}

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
