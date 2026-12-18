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
			Locales: []string{"fr"}, RequestRefresh: true, ProofKeyByJWK: true,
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
		Locales: []string{"fr"}, RequestRefresh: true, ProofKeyByJWK: true,
		BatchSize: 2, MaxPendingDeferredPerIssuer: 3, MaxPendingDeferred: 4,
		IssuerRoots: sd.Roots, IssuerRootsByVCT: sd.ByType, IssuerLeafPolicy: sd.LeafPolicy,
		MdocIssuerRoots: doc.Roots, MdocIssuerRootsByDocType: doc.ByType, MdocIssuerLeafPolicy: doc.LeafPolicy,
		IssuerRevocation: roleChecker{role: "credential"}, RequireIssuerName: true, AllowForeignIss: true,
		IssuerMetadataRoots: metadata.Roots, IssuerMetadataLeafPolicy: metadata.LeafPolicy, IssuerMetadataRevocation: metadata.Revocation,
		RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true, IssuerMetadataAnyAge: true,
		StatusRevocation: roleChecker{role: "status"}, StatusIssuers: map[string][]string{"issuer": {"status"}},
		StatusAudience: "holder", StatusMaxBytes: 500, IdentifierListMaxBytes: 1000, StatusMaxAge: 24 * time.Hour,
		VerifierTrust: wallet.NoVerifierTrust{}, VerifierEndpointPolicy: wallet.VerifierDNSNames,
		AcceptX509SANDNS: true, VerifierRedirectSchemes: []string{"https"},
		RegistrarRoots: registrar.Roots, RegistrarLeafPolicy: registrar.LeafPolicy, RegistrarRevocation: registrar.Revocation,
		MdocReaderRoots: reader.Roots, MdocReaderLeafPolicy: reader.LeafPolicy, MdocReaderRevocation: reader.Revocation,
		RequireTrustedMdocReader: true, RequireSignedDCAPIRequests: true, ProximityDeviceAuth: ProximityDeviceMACPreferred, CopyPolicy: CopyPerVerifier,
		Development: true, AllowClockOffset: true, UnsealedStores: true,
		TLSPins: TLSPins{"issuer.example": {"key"}}, AllowedPrivateHosts: []string{"issuer.internal"},
	}
	got, expected := reflect.ValueOf(g.config()), reflect.ValueOf(want)
	for i := range expected.NumField() {
		a, b := got.Field(i), expected.Field(i)
		if a.Kind() == reflect.Func {
			if a.Pointer() != b.Pointer() {
				t.Errorf("Config.%s callback differs", got.Type().Field(i).Name)
			}
		} else if !reflect.DeepEqual(a.Interface(), b.Interface()) {
			t.Errorf("Config.%s differs", got.Type().Field(i).Name)
		}
	}
	g.Status.Age, g.IssuerMetadata.Age = AnyAge(), MaxAge(time.Hour)
	g.Issuance.Issuers = AnyIssuer()
	cfg := g.config()
	if !cfg.StatusAnyAge || cfg.StatusMaxAge != 0 || cfg.IssuerMetadataAnyAge || cfg.MaxIssuerMetadataAge != time.Hour ||
		len(cfg.CredentialIssuers) != 0 || !cfg.AllowAnyCredentialIssuer || cfg.ProofKeyByIndex {
		t.Fatal("replacing a policy retained the prior choice")
	}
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
	check("StatusMaxAge")
	g.Status.Age = AnyAge()
	g.Presentation.Registrars = CertificateTrust{Roots: roots, Revocation: certrevocation.NoCheck{}}
	check("role-specific leaf policy")
}
