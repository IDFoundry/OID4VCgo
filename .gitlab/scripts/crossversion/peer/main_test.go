package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readResult(t *testing.T, dir string) result {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var verdict result
	if err := json.Unmarshal(raw, &verdict); err != nil {
		t.Fatal(err)
	}
	return verdict
}

// TestPeersWorkTogether: the two sides, each as the command runs it and
// sharing only a directory, finish both issuances and both
// presentations.
func TestPeersWorkTogether(t *testing.T) {
	dir := t.TempDir()
	served := make(chan error, 1)
	go func() { served <- serve(dir) }()
	if err := runWallet(dir); err != nil {
		t.Fatalf("wallet: %v", err)
	}
	if err := <-served; err != nil {
		t.Fatalf("serve: %v", err)
	}
	verdict := readResult(t, dir)
	want := []string{"issuance, pre-authorized code", "issuance, authorization code", "presentation, dc+sd-jwt", "presentation, mso_mdoc"}
	if !verdict.OK || len(verdict.Failed) != 0 || strings.Join(verdict.Passed, "; ") != strings.Join(want, "; ") {
		t.Errorf("result.json = %+v, want %v passed", verdict, want)
	}
}

// TestServeReportsWhatAWalletCouldNotDo: a wallet that stops at a step
// (here, with the wrong Transaction Code) makes serve fail and name the
// steps that didn't happen, so a pairing that doesn't work never passes
// quietly.
func TestServeReportsWhatAWalletCouldNotDo(t *testing.T) {
	dir := t.TempDir()
	served := make(chan error, 1)
	go func() { served <- serve(dir) }()
	var s server
	if err := waitForJSON(filepath.Join(dir, "server.json"), stepTimeout, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Offers) != 2 || s.Offers[0].TxCode == "" || len(s.Presentations) != 2 {
		t.Fatalf("server.json has offers %+v and presentations %+v", s.Offers, s.Presentations)
	}
	s.Offers[0].TxCode = "000000"
	report, err := useWallet(s)
	if err == nil {
		t.Fatal("the wallet redeemed a pre-authorized code with the wrong Transaction Code")
	}
	report.Error = err.Error()
	if err := writeJSON(filepath.Join(dir, "wallet.json"), report); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err == nil {
		t.Error("serve passed a wallet that reported an error")
	}
	verdict := readResult(t, dir)
	failed := strings.Join(verdict.Failed, "\n")
	if verdict.OK || len(verdict.Passed) != 0 {
		t.Errorf("result.json = %+v, want every step failed", verdict)
	}
	for _, step := range []string{"the wallet: issuance, pre-authorized code", "issuance, pre-authorized code: the wallet reported no credential",
		"issuance, authorization code", "presentation, dc+sd-jwt", "presentation, mso_mdoc"} {
		if !strings.Contains(failed, step) {
			t.Errorf("result.json's failures don't name %q:\n%s", step, failed)
		}
	}
}
