package main

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/internal/conformancesuite"
)

func TestPARWaitLogRecordsOnlyObservedDurationAndTimes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[
			{"result":"SUCCESS","src":"WaitForExpiry","time":1704067200123,"msg":"Pausing for 90 seconds"},
			{"result":"SUCCESS","src":"WaitForExpiry","time":1704067290125,"msg":"Woke up after 90 seconds sleep"},
			{"result":"SUCCESS","src":"WaitForExpiry","time":1704067290125,"msg":"Pausing for 90 seconds private"},
			{"result":"SUCCESS","src":"Other","time":1704067200123,"msg":"Pausing for 19 seconds"}
		]`)
	}))
	defer srv.Close()
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(previous) })
	entries, err := fetchResultLog(srv.Client(), srv.URL+"/", "fapi2-security-profile-final-par-attempt-to-use-expired-request_uri", "test")
	if err != nil || len(entries) != 4 {
		t.Fatalf("fetchResultLog returned %d entries and %v", len(entries), err)
	}
	if !strings.Contains(out.String(), "start=2024-01-01T00:00:00.123Z expires_in=90") ||
		!strings.Contains(out.String(), "end=2024-01-01T00:01:30.125Z expires_in=90") || strings.Count(out.String(), "\n") != 2 {
		t.Errorf("unexpected timing log: %s", out.String())
	}
}

// TestBatteryRuns checks a testName the plan lists under both
// vci_credential_encryption values is driven, and reported, under
// each: VCIIssuerTestPlanHaip lists happy-flow and
// fail-unknown-credential-configuration under plain and again under
// encrypted, and only the plain ones used to run.
func TestBatteryRuns(t *testing.T) {
	plain := map[string]string{"vci_credential_encryption": "plain"}
	encrypted := map[string]string{"vci_credential_encryption": "encrypted"}
	const unknownConfig = "oid4vci-1_0-issuer-fail-unknown-credential-configuration"
	const unsupportedEnc = "oid4vci-1_0-issuer-fail-unsupported-encryption-algorithm"
	const discovery = "fapi2-security-profile-final-discovery-end-point-verification"
	modules := []conformancesuite.PlanModule{
		{TestModule: metadataTestName},
		{TestModule: happyFlowTestName, Variant: plain},
		{TestModule: unknownConfig, Variant: plain},
		{TestModule: happyFlowTestName, Variant: encrypted},
		{TestModule: unknownConfig, Variant: encrypted},
		{TestModule: unsupportedEnc, Variant: encrypted},
		{TestModule: discovery, Variant: plain},
		{TestModule: unsupportedEnc, Variant: encrypted},        // a repeat
		{TestModule: "fapi2-security-profile-final-happy-flow"}, // not in this battery
	}
	battery := []string{metadataTestName, happyFlowTestName, unknownConfig, unsupportedEnc, discovery, "oid4vci-1_0-issuer-batch-issuance"}
	runs, missing := batteryRuns(modules, selectedBattery{modules: battery})
	keys := make([]string, 0, len(runs))
	for _, r := range runs {
		keys = append(keys, r.key)
	}
	want := []string{
		metadataTestName,
		happyFlowTestName + " [plain]",
		unknownConfig + " [plain]",
		happyFlowTestName + " [encrypted]",
		unknownConfig + " [encrypted]",
		unsupportedEnc + " [encrypted]",
		discovery,
		"fapi2-security-profile-final-happy-flow",
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("keys = %q, want %q", keys, want)
	}
	if runs[3].module.Variant["vci_credential_encryption"] != "encrypted" {
		t.Errorf("the encrypted happy-flow runs under %v", runs[3].module.Variant)
	}
	if !slices.Equal(missing, []string{"oid4vci-1_0-issuer-batch-issuance"}) {
		t.Errorf("missing = %q", missing)
	}
	if !strings.HasPrefix(runs[len(runs)-1].omitted, "ERROR:") {
		t.Fatal("full run omitted a suite module without an error")
	}
}

func TestSubsetReportsPlanModules(t *testing.T) {
	battery := selectedBattery{modules: keyAttestationBattery, scope: "key attestation"}
	modules := []conformancesuite.PlanModule{
		{TestModule: "fapi2-security-profile-final-happy-flow"},
		{TestModule: "oid4vci-1_0-issuer-future-module"},
	}
	runs, _ := batteryRuns(modules, battery)
	if len(runs) != 2 || !strings.HasPrefix(runs[0].omitted, "OUT OF SCOPE") || !strings.HasPrefix(runs[1].omitted, "ERROR:") {
		t.Fatalf("subset outcomes: %+v", runs)
	}
	if reason := skipReason([]conformancesuite.LogEntry{{Msg: "Skip because no refresh token was issued."}}); reason != "Skip because no refresh token was issued." {
		t.Fatalf("suite skip reason = %q", reason)
	}
}

// TestPlanFor_VCIBattery checks -credential-format mdoc and -deferred,
// alone and together, at development and under -production, drive
// every oid4vci-1_0-issuer-* module the HAIP plan lists and no
// fapi2-security-profile-final-* module.
func TestPlanFor_VCIBattery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		format     string
		deferred   bool
		production bool
	}{
		{"mdoc", "mdoc", false, false},
		{"deferred", "sd_jwt_vc", true, false},
		{"mdoc deferred", "mdoc", true, false},
		{"production mdoc", "mdoc", false, true},
		{"production deferred", "sd_jwt_vc", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			planName, selected, variant := planFor(tc.format, "jwt", "plain", tc.deferred, false, tc.production)
			battery := selected.modules
			if planName != "oid4vci-1_0-issuer-haip-test-plan" {
				t.Errorf("plan = %q", planName)
			}
			if variant["credential_format"] != tc.format {
				t.Errorf("credential_format = %q, want %q", variant["credential_format"], tc.format)
			}
			if len(battery) != 21 {
				t.Errorf("battery has %d modules, want the plan's 21 OID4VCI-specific ones", len(battery))
			}
			for _, name := range battery {
				if !strings.HasPrefix(name, vciIssuerTestNamePrefix) {
					t.Errorf("battery holds %s", name)
				}
			}
			for _, name := range []string{happyFlowTestName, multipleClientsTestName, "oid4vci-1_0-issuer-batch-issuance", keyAttestationSignatureTestName} {
				if !slices.Contains(battery, name) {
					t.Errorf("battery lacks %s", name)
				}
			}
		})
	}
}

// TestPlanFor_DefaultBatteries checks the runs vciBattery doesn't
// change keep their batteries.
func TestPlanFor_DefaultBatteries(t *testing.T) {
	if _, b, _ := planFor("sd_jwt_vc", "jwt", "plain", false, false, false); b.scope != "" || len(b.modules) != 61 || !slices.Contains(b.modules, keyAttestationSignatureTestName) {
		t.Errorf("haip battery has %d modules, want the plan's 61 with %s", len(b.modules), keyAttestationSignatureTestName)
	}
	if _, b, _ := planFor("sd_jwt_vc", "jwt", "plain", false, false, true); b.scope != "" || len(b.modules) != 61 {
		t.Errorf("production battery has %d modules, want 61", len(b.modules))
	}
	if _, b, _ := planFor("sd_jwt_vc", "attestation", "plain", false, false, false); b.scope == "" || !slices.Equal(b.modules, keyAttestationBattery) {
		t.Errorf("attestation battery = %v", b)
	}
}

func TestOnSuite(t *testing.T) {
	got, err := onSuite("https://localhost:8463/", "https://localhost.emobix.co.uk:8443/test/a/alias/credential_offer?x=1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://localhost:8463/test/a/alias/credential_offer?x=1"; got != want {
		t.Errorf("onSuite = %q, want %q", got, want)
	}
	if _, err := onSuite("https://localhost:8463/", ""); err == nil {
		t.Error("an empty endpoint was accepted")
	}
	if _, err := onSuite("https://localhost:8463/", "://bad"); err == nil {
		t.Error("an unparseable endpoint was accepted")
	}
}

func TestFailedModuleRetainsVerdictAndConditionTime(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"condition", `[{"result":"SUCCESS","src":"Setup"},{"result":"FAILURE","src":"CheckCondition","time":1704067200123,"msg":"private detail"}]`, "CheckCondition at 2024-01-01T00:00:00.123Z", http.StatusOK},
		{"invalid source", `[{"result":"FAILURE","src":"https://example.test/private-detail"}]`, "unidentified condition", http.StatusOK},
		{"no failure entry", `[]`, "no failed condition in suite log", http.StatusOK},
		{"log unavailable", "", "condition log unavailable", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/runner":
					w.WriteHeader(http.StatusCreated)
					fmt.Fprint(w, `{"id":"test"}`)
				case "/api/info/test":
					fmt.Fprint(w, `{"status":"FINISHED","result":"FAILED"}`)
				case "/api/log/test":
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			base := srv.URL + "/"
			outcome := runModule(srv.Client(), runModuleConfig{apiBase: base}, "test-module", nil)
			want := "FINISHED=FAILED (" + tc.want + ")" + moduleSuffix(base, "test")
			if outcome != want {
				t.Errorf("got %q, want %q", outcome, want)
			}
		})
	}
}
