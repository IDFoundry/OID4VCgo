package walletflow

import (
	"crypto/x509"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/mdocdcapi"
	"go.idfoundry.dev/oid4vcgo/registration"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func TestGroupedConfigMapping(t *testing.T) {
	type roleChecker struct {
		certrevocation.NoCheck
		role string
	}
	roots := func(name string) *x509.CertPool {
		t.Helper()
		cert, _ := testcert.CA(t, name)
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return pool
	}
	sd := IssuerTrust{Roots: roots("SD-JWT"), ByType: map[string]*x509.CertPool{"pid": roots("PID")}, LeafPolicy: verifier.DefaultSDJWTIssuerLeafPolicy}
	doc := IssuerTrust{Roots: roots("mdoc"), ByType: map[string]*x509.CertPool{"mdl": roots("mDL")}, LeafPolicy: mdoc.DefaultDocumentSignerPolicy}
	metadata := CertificateTrust{Roots: roots("metadata"), LeafPolicy: verifier.AnyIssuerLeaf, Revocation: roleChecker{role: "metadata"}}
	registrar := CertificateTrust{Roots: roots("registrar"), LeafPolicy: registration.DefaultRegistrarLeafPolicy, Revocation: roleChecker{role: "registrar"}}
	reader := CertificateTrust{Roots: roots("reader"), LeafPolicy: mdocdcapi.RequireReaderAuthenticationEKU, Revocation: roleChecker{role: "reader"}}
	g := GroupedConfig{
		ClientID: "wallet", RedirectURI: "com.example.wallet:/callback",
		RoleSeparation: RoleSeparation{Issuer: true, Registrar: true},
		Issuance: IssuanceConfig{
			Issuers: ListedIssuers("https://issuer.example"), Profile: ProfileHAIP, AllowBearerAccessTokens: true,
			Locales: []string{"fr"}, RequestRefresh: true, ProofKeyByIndex: true,
			BatchSize: 2, MaxPendingDeferredPerIssuer: 3, MaxPendingDeferred: 4,
		},
		Credentials: CredentialConfig{
			SDJWT: sd, Mdoc: doc, Revocation: roleChecker{role: "credential"},
			RequireIssuerName: true, AllowForeignIss: true,
		},
		IssuerMetadata: IssuerMetadataConfig{Trust: metadata, RequireSigned: true, RequireIssuerName: true, Age: AnyAge()},
		Status: StatusConfig{
			Revocation: roleChecker{role: "status"}, Issuers: map[string][]string{"issuer": {"status"}},
			Audience: "holder", MaxBytes: 500, IdentifierListMaxBytes: 1000, Age: MaxAge(24 * time.Hour),
		},
		Presentation: PresentationConfig{
			VerifierTrust: wallet.NoVerifierTrust{}, VerifierEndpointPolicy: wallet.VerifierDNSNames,
			AcceptX509SANDNS: true, VerifierRedirectSchemes: []string{"https"},
			Registrars: registrar, MdocReaders: reader, RequireTrustedMdocReader: true,
			RequireSignedDCAPIRequests: true, ProximityDeviceAuth: ProximityDeviceMACPreferred, CopyPolicy: CopyPerVerifier,
		},
		Runtime: RuntimeConfig{
			Development: true, AllowClockOffset: true, UnsealedStores: true,
			TLSPins: TLSPins{"issuer.example": {"key"}}, AllowedPrivateHosts: []string{"issuer.internal"},
		},
	}
	want := Config{
		ClientID: "wallet", RedirectURI: "com.example.wallet:/callback",
		RoleSeparation:    RoleSeparation{Issuer: true, Registrar: true},
		CredentialIssuers: []string{"https://issuer.example"}, IssuanceProfile: ProfileHAIP, AllowBearerAccessTokens: true,
		Locales: []string{"fr"}, RequestRefresh: true, ProofKeyByIndex: true,
		BatchSize: 2, MaxPendingDeferredPerIssuer: 3, MaxPendingDeferred: 4,
		IssuerRoots: sd.Roots, IssuerRootsByVCT: sd.ByType, IssuerLeafPolicy: sd.LeafPolicy,
		MdocIssuerRoots: doc.Roots, MdocIssuerRootsByDocType: doc.ByType, MdocIssuerLeafPolicy: doc.LeafPolicy,
		IssuerRevocation: roleChecker{role: "credential"}, RequireIssuerName: true, AllowForeignIss: true,
		IssuerMetadataRoots: metadata.Roots, IssuerMetadataLeafPolicy: metadata.LeafPolicy, IssuerMetadataRevocation: metadata.Revocation,
		RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true, IssuerMetadataAge: AnyAge(),
		StatusRevocation: roleChecker{role: "status"}, StatusIssuers: map[string][]string{"issuer": {"status"}},
		StatusAudience: "holder", StatusMaxBytes: 500, IdentifierListMaxBytes: 1000, StatusAge: MaxAge(24 * time.Hour),
		VerifierTrust: wallet.NoVerifierTrust{}, VerifierEndpointPolicy: wallet.VerifierDNSNames,
		AcceptX509SANDNS: true, VerifierRedirectSchemes: []string{"https"},
		RegistrarRoots: registrar.Roots, RegistrarLeafPolicy: registrar.LeafPolicy, RegistrarRevocation: registrar.Revocation,
		MdocReaderRoots: reader.Roots, MdocReaderLeafPolicy: reader.LeafPolicy, MdocReaderRevocation: reader.Revocation,
		RequireTrustedMdocReader: true, RequireSignedDCAPIRequests: true, ProximityDeviceAuth: ProximityDeviceMACPreferred, CopyPolicy: CopyPerVerifier,
		Development: true, AllowClockOffset: true, UnsealedStores: true,
		TLSPins: TLSPins{"issuer.example": {"key"}}, AllowedPrivateHosts: []string{"issuer.internal"},
	}
	first := g.config()
	for _, name := range configDifferences(first, want) {
		t.Errorf("Config.%s differs", name)
	}

	// The comparison above passes a setting that only one form has: left
	// at zero here, it is equal on both sides whether or not it is
	// mapped. So each setting of the grouped form has a value above, and
	// clearing it changes the Config.
	groupedSettings(reflect.ValueOf(&g).Elem(), "", func(path string, setting reflect.Value) {
		if setting.IsZero() {
			t.Errorf("GroupedConfig.%s has no value in this test: give it one, and the Config field it maps to one in want", path)
			return
		}
		value := reflect.New(setting.Type()).Elem()
		value.Set(setting)
		setting.SetZero()
		if len(configDifferences(g.config(), first)) == 0 {
			t.Errorf("clearing GroupedConfig.%s changes nothing in the Config: config doesn't map it", path)
		}
		setting.Set(value)
	})

	g.Status.Age, g.IssuerMetadata.Age = AnyAge(), MaxAge(time.Hour)
	g.Issuance.Issuers = AnyIssuer()
	cfg := g.config()
	if cfg.StatusAge != AnyAge() || cfg.IssuerMetadataAge != MaxAge(time.Hour) ||
		len(cfg.CredentialIssuers) != 0 || !cfg.AllowAnyCredentialIssuer {
		t.Fatal("replacing a policy retained the prior choice")
	}

	// And each Config field has a value in one of the two mappings, so
	// one that the grouped form can't set doesn't pass unnoticed.
	one, other := reflect.ValueOf(first), reflect.ValueOf(cfg)
	for i := range one.NumField() {
		if one.Field(i).IsZero() && other.Field(i).IsZero() {
			t.Errorf("Config.%s has no value in this test, so nothing shows that GroupedConfig can set it: set it through the grouped form above", one.Type().Field(i).Name)
		}
	}
}

// configDifferences names the fields a and b differ in. Callbacks
// compare by identity: reflect.DeepEqual never finds two non-nil
// functions equal.
func configDifferences(a, b Config) []string {
	var names []string
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	for i := range x.NumField() {
		same := reflect.DeepEqual(x.Field(i).Interface(), y.Field(i).Interface())
		if x.Field(i).Kind() == reflect.Func {
			same = x.Field(i).Pointer() == y.Field(i).Pointer()
		}
		if !same {
			names = append(names, x.Type().Field(i).Name)
		}
	}
	return names
}

// groupedSettings calls visit for each setting under group, a
// GroupedConfig or one of its groups: each field that isn't a group
// itself.
func groupedSettings(group reflect.Value, path string, visit func(path string, setting reflect.Value)) {
	for i := range group.NumField() {
		field, name := group.Field(i), path+group.Type().Field(i).Name
		if isSettingsGroup(field.Type()) {
			groupedSettings(field, name+".", visit)
			continue
		}
		visit(name, field)
	}
}

// isSettingsGroup reports whether t is a struct of settings that
// GroupedConfig.config maps one by one. A struct isn't one if Config
// takes it whole, as it does RoleSeparation, or if it keeps its fields
// to itself, as IssuerAcceptance does.
func isSettingsGroup(t reflect.Type) bool {
	if t.Kind() != reflect.Struct || t.NumField() == 0 {
		return false
	}
	for i := range t.NumField() {
		if !t.Field(i).IsExported() {
			return false
		}
	}
	whole := reflect.TypeFor[Config]()
	for i := range whole.NumField() {
		if whole.Field(i).Type == t {
			return false
		}
	}
	return true
}

func TestGroupedConfigConstructsWallet(t *testing.T) {
	g := GroupedConfig{ClientID: "holder", Issuance: IssuanceConfig{Issuers: ListedIssuers("https://issuer.example"), Locales: []string{"en"}}}
	w, err := g.New(memoryDeps())
	if err != nil {
		t.Fatal(err)
	}
	flat, err := New(Config{ClientID: "holder", CredentialIssuers: []string{"https://issuer.example"}, Locales: []string{"en"}}, memoryDeps())
	if err != nil {
		t.Fatal(err)
	}
	g.Issuance.Locales[0] = "fr"
	g.Issuance.Issuers.identifiers[0] = "https://other.example"
	if flat.Assurance() != w.Assurance() || !slices.Equal(w.cfg.Locales, flat.cfg.Locales) ||
		!slices.Equal(w.cfg.CredentialIssuers, flat.cfg.CredentialIssuers) {
		t.Fatal("grouped wallet differs from the flat wallet after the settings changed")
	}
}

func TestGroupedConfigProductionChecks(t *testing.T) {
	ca, _ := testcert.CA(t, "shared")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	g := GroupedConfig{
		Credentials: CredentialConfig{SDJWT: IssuerTrust{Roots: roots}},
		Issuance:    IssuanceConfig{Issuers: ListedIssuers("https://issuer.example")},
		Status:      StatusConfig{Age: MaxAge(time.Hour), Revocation: certrevocation.NoCheck{}},
	}
	check := func(want string) {
		t.Helper()
		_, err := g.New(memoryDeps())
		_, flatErr := New(g.config(), memoryDeps())
		if err == nil || flatErr == nil || err.Error() != flatErr.Error() || !strings.Contains(err.Error(), want) {
			t.Fatalf("grouped %v, flat %v, want %q", err, flatErr, want)
		}
	}
	check("IssuerRevocation")
	g.Credentials.Revocation = certrevocation.NoCheck{}
	g.Status.Age = MaxAge(-time.Hour)
	check("StatusAge")
	g.Status.Age = AnyAge()
	g.Presentation.Registrars = CertificateTrust{Roots: roots, Revocation: certrevocation.NoCheck{}}
	check("role-specific leaf policy")
}
