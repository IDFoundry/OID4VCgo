package mobile

import (
	"encoding/pem"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

// The issuer trust options reach walletflow.Config, and the metadata
// requirements need their roots.
func TestWalletflowConfig_IssuerTrustOptions(t *testing.T) {
	ca, _ := testcert.CA(t, "metadata root")
	roots := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	wcfg, err := walletConfig(config{
		Development: true, RequireIssuerName: true, AllowForeignIss: true, IssuerMetadataRoots: roots,
		RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true, MaxIssuerMetadataAgeSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !wcfg.RequireIssuerName || !wcfg.AllowForeignIss || wcfg.IssuerMetadataRoots == nil || !wcfg.RequireSignedIssuerMetadata ||
		!wcfg.RequireIssuerMetadataName || wcfg.IssuerMetadataAge != oid4vci.MaxAge(time.Hour) {
		t.Errorf("walletflow.Config = %+v", wcfg)
	}
	// issuer_metadata_any_age sets the same walletflow.Config.IssuerMetadataAge.
	if wcfg, err = walletConfig(config{Development: true, IssuerMetadataRoots: roots, IssuerMetadataAnyAge: true}); err != nil || wcfg.IssuerMetadataAge != oid4vci.AnyAge() {
		t.Errorf("issuer_metadata_any_age: walletflow.Config.IssuerMetadataAge = %v, %v, want AnyAge", wcfg.IssuerMetadataAge, err)
	}
	if wcfg, err = walletConfig(config{Development: true, IssuerMetadataRoots: roots}); err != nil || !wcfg.IssuerMetadataAge.IsZero() {
		t.Errorf("neither key: walletflow.Config.IssuerMetadataAge = %v, %v, want unset", wcfg.IssuerMetadataAge, err)
	}
	for name, tc := range map[string]struct {
		cfg    config
		refuse string
	}{
		"signed metadata required without roots": {config{Development: true, RequireSignedIssuerMetadata: true}, "issuer_metadata_roots"},
		"a name required without roots":          {config{Development: true, RequireIssuerMetadataName: true}, "issuer_metadata_roots"},
		"a negative max age":                     {config{Development: true, MaxIssuerMetadataAgeSeconds: -1}, "max_issuer_metadata_age_seconds must not be negative"},
		"a max age and any age":                  {config{Development: true, MaxIssuerMetadataAgeSeconds: 60, IssuerMetadataAnyAge: true}, "set max_issuer_metadata_age_seconds or issuer_metadata_any_age, not both"},
		"roots that aren't PEM":                  {config{Development: true, IssuerMetadataRoots: "not PEM"}, "issuer_metadata_roots"},
	} {
		if _, err := walletConfig(tc.cfg); code(err) != CodeInvalidInput || !strings.Contains(err.Error(), tc.refuse) {
			t.Errorf("%s: %v, want invalid_input naming %q", name, err, tc.refuse)
		}
	}
}

// The per-format and per-type issuer trust options reach
// walletflow.Config: an empty document type or vct entry names the
// type with no roots. In production, a vct's roots need the issuer
// roles' revocation choice, as issuer_roots do.
func TestWalletflowConfig_IssuerTrustByType(t *testing.T) {
	ca, _ := testcert.CA(t, "IACA")
	roots := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	wcfg, err := walletConfig(config{
		Development: true, MdocIssuerRoots: roots, MdocIssuerRequireEKU: "1.0.18013.5.1.2", CredentialIssuers: []string{"https://issuer.example"},
		MdocIssuerRootsByDocType: map[string]string{"org.iso.18013.5.1.mDL": roots, "eu.europa.ec.eudi.pid.1": ""},
		IssuerRootsByVCT:         map[string]string{"urn:eudi:pid:1": roots, "urn:example:loyalty": ""},
	})
	if err != nil {
		t.Fatal(err)
	}
	pid, named := wcfg.MdocIssuerRootsByDocType["eu.europa.ec.eudi.pid.1"]
	if wcfg.MdocIssuerRoots == nil || wcfg.MdocIssuerLeafPolicy == nil || wcfg.MdocIssuerRootsByDocType["org.iso.18013.5.1.mDL"] == nil || !named || pid != nil {
		t.Errorf("walletflow.Config = %+v", wcfg)
	}
	loyalty, named := wcfg.IssuerRootsByVCT["urn:example:loyalty"]
	if wcfg.IssuerRootsByVCT["urn:eudi:pid:1"] == nil || !named || loyalty != nil {
		t.Errorf("walletflow.Config.IssuerRootsByVCT = %+v", wcfg.IssuerRootsByVCT)
	}
	for name, tc := range map[string]struct {
		cfg config
		key string
	}{
		"roots that aren't PEM":         {config{Development: true, MdocIssuerRoots: "not PEM"}, "mdoc_issuer"},
		"a document type's that aren't": {config{Development: true, MdocIssuerRootsByDocType: map[string]string{"a": "not PEM"}}, "mdoc_issuer"},
		"an EKU that isn't an OID":      {config{Development: true, MdocIssuerRequireEKU: "x"}, "mdoc_issuer"},
		"a vct's that aren't":           {config{Development: true, IssuerRootsByVCT: map[string]string{"a": "not PEM"}}, "issuer_roots_by_vct"},
		"a vct's, no issuers decided":   {config{Development: true, IssuerRootsByVCT: map[string]string{"a": roots}}, "credential_issuers"},
	} {
		if _, err := walletConfig(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s: %v, want refused naming %s", name, err, tc.key)
		}
	}

	cfg := config{IssuerRootsByVCT: map[string]string{"urn:eudi:pid:1": roots}, CredentialIssuers: []string{"https://issuer.example"}, StatusMaxAgeSeconds: 86400}
	if wcfg, err = walletConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := walletRevocation(cfg, &wcfg); code(err) != CodeInvalidInput || !strings.Contains(err.Error(), "issuer_roots_by_vct") {
		t.Errorf("a vct's roots in production, no revocation choice: %v, want invalid_input naming issuer_roots_by_vct", err)
	}
}

// A wallet receiving credentials decides which issuers' offers it
// takes, as walletflow.New requires, in development too:
// credential_issuers; issuer_metadata_roots with
// require_signed_issuer_metadata and require_issuer_metadata_name; or
// allow_any_credential_issuer, alone.
func TestWalletflowConfig_CredentialIssuerTrust(t *testing.T) {
	ca, _ := testcert.CA(t, "root")
	roots := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	list := []string{"https://issuer.example"}
	for name, tc := range map[string]struct {
		cfg config
		ok  bool
	}{
		"no decision":         {config{}, false},
		"credential_issuers":  {config{CredentialIssuers: list}, true},
		"an empty identifier": {config{CredentialIssuers: []string{""}}, false},
		"signed and named metadata": {config{
			IssuerMetadataRoots: roots, RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true}, true},
		"signed metadata, not named": {config{IssuerMetadataRoots: roots, RequireSignedIssuerMetadata: true}, false},
		"named metadata, not signed": {config{IssuerMetadataRoots: roots, RequireIssuerMetadataName: true}, false},
		"a list and named metadata": {config{CredentialIssuers: list,
			IssuerMetadataRoots: roots, RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true}, true},
		"any issuer":            {config{AllowAnyCredentialIssuer: true}, true},
		"any issuer and a list": {config{AllowAnyCredentialIssuer: true, CredentialIssuers: list}, false},
		"any issuer and named metadata": {config{AllowAnyCredentialIssuer: true,
			IssuerMetadataRoots: roots, RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true}, false},
	} {
		cfg := tc.cfg
		cfg.Development, cfg.IssuerRoots = true, roots
		_, err := walletConfig(cfg)
		if tc.ok && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !tc.ok && code(err) != CodeInvalidInput {
			t.Errorf("%s: %v, want invalid_input", name, err)
		}
	}
	if _, err := walletConfig(config{Development: true}); err != nil {
		t.Errorf("a wallet receiving no credentials: %v", err)
	}
}
