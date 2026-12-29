package verifier

import (
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
)

func TestResultMinimizationPreservesNamespacesAndHookData(t *testing.T) {
	ref := &mdoc.Status{StatusList: &mdoc.StatusListRef{URI: "https://issuer.example/list", Idx: 2}}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	result := VerifyResponseResult{Credentials: []VerifiedCredential{
		{Format: sdjwtvc.CredentialFormat, Claims: map[string]any{"status": "ref", "cnf": "key", "name": "Alice"}},
		{Format: mdoc.CredentialFormat, Claims: map[string]any{"status": "a namespace"}, MdocStatus: ref, ValidFrom: from, ValidUntil: from.Add(time.Hour)},
	}}
	got := result.forRetention(true)
	if len(got.Credentials[0].Claims) != 1 || got.Credentials[0].Claims["name"] != "Alice" ||
		got.Credentials[1].MdocStatus != nil || got.Credentials[1].Claims["status"] != "a namespace" {
		t.Fatal("unexpected minimized result")
	}
	if !got.Credentials[1].ValidFrom.IsZero() || !got.Credentials[1].ValidUntil.IsZero() {
		t.Error("a minimized result keeps the validity dates")
	}
	if !result.Credentials[1].ValidFrom.Equal(from) || len(result.Credentials[0].Claims) != 3 || result.Credentials[1].MdocStatus != ref {
		t.Fatal("mutated original verification result")
	}
}
