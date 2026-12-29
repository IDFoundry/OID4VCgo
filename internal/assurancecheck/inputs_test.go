package assurancecheck_test

import (
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/fapihttp"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/identifierlist"
	"go.idfoundry.dev/oid4vcgo/internal/attestationstatus"
	"go.idfoundry.dev/oid4vcgo/issuer"
	"go.idfoundry.dev/oid4vcgo/mdocdcapi"
	"go.idfoundry.dev/oid4vcgo/proximity"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

// New inputs in these classes need a production decision in their owner's
// package. Include role-independent primitives configured by multiple roles.
func TestProductionInputPolicies(t *testing.T) {
	policies := map[string]string{}
	for _, group := range []struct{ owner, fields, policy string }{
		{"issuer.Dependencies", "Random", "New uses system randomness by default and requires it in production."},
		{"issuer.Dependencies", "Clock", "Production requires a system clock or a declared ClockAssurance."},
		{"issuer.Dependencies", "Nonces CredentialOffers DeferredTransactions Notifications PreAuthorizedCodes", "The issuer checks each configured store's production capabilities."},
		{"issuer.Limits", "NonceLifetime CredentialOfferLifetime MaxNoTxCodeLifetime DeferredIssuancePollInterval DeferredTransactionLifetime AccessTokenLifetime MaxProofAge NotificationLifetime", "Issuer validation bounds issuance lifetimes and polling intervals according to their purpose."},
		{"verifier.Dependencies", "Random", "New uses system randomness by default and requires it in production."},
		{"verifier.Dependencies", "Clock", "New checks a supplied clock against the host in production and defaults every per-call clock to it."},
		{"verifier.TransactionsConfig", "Lifetime", "NewTransactions applies the production transaction lifetime ceiling."},
		{"verifier.VerifyResponseRequest", "Clock MaxClockSkew MaxKeyBindingAge", "Response verification checks the time source, clock skew and SD-JWT key-binding freshness."},
		{"verifier.StatusPolicy", "ReferenceOptionalWithin", "CheckStatusDecision refuses a negative period, and one set without RequireReference, at every level. Zero requires a reference of every credential."},
		{"wallet.Config", "IssuerMetadataRevocation IssuerMetadataAge", "Signed issuer metadata follows the configured certificate and freshness policy."},
		{"wallet.Dependencies", "HTTP", "The wallet constructs its bounded FAPI HTTP fetcher over this client."},
		{"wallet.Dependencies", "Clock Random", "The production constructor checks clock offset and requires system randomness."},
		{"walletflow.Config", "IssuerRevocation StatusRevocation IssuerMetadataRevocation RegistrarRevocation MdocReaderRevocation", "Production checks the applicable revocation decision for each trust role."},
		{"walletflow.Config", "StatusAge IssuerMetadataAge", "Flows forward the operator's freshness decisions to credential and metadata verification."},
		{"walletflow.Dependencies", "Keys Credentials Deferred Authorizations Grants", "Flows check store capabilities when configuring issuance, persistence and production."},
		{"walletflow.Dependencies", "HTTP Clock Random", "Flows configure timeouts and forward the effective clock and randomness to their protocol roles."},
		{"walletprovider.Config", "StatusListPeriod StatusListLifetime StatusListTTL InstanceKeyRetention InstanceRetention WalletAttestationTTL KeyAttestationTTL ChallengeTTL", "The provider validates status, retention, attestation and challenge lifetimes at construction."},
		{"walletprovider.Dependencies", "Instances InstanceKeys Challenges StatusIndices StatusListPeriods StatusListTokens", "The provider checks capabilities for the stores used by its enabled features."},
		{"walletprovider.Dependencies", "Clock Random", "Provider deployments own the supplied clock and random source. Custom production randomness is logged."},
		{"proximity.ReaderTrust", "Revocation Clock", "The caller makes the reader trust decision through the configured revocation checker, at its own clock."},
		{"mdocdcapi.ReaderTrust", "Revocation Clock", "The caller selects reader certificate revocation policy and the clock it is judged at."},
		{"mdocdcapi.VerifyParams", "Clock MaxClockSkew", "Direct Annex C callers choose the verification time and permitted skew."},
		{"statuslist.Allocator", "Store Rand", "This standalone allocator uses the caller's store and defaults to system randomness. Custom readers are for tests."},
		{"statuslist.CacheOptions", "MaxAge MaxFailureAge Clock Store", "Production consumers validate cache freshness, time and persistence with Cache.ValidateForProduction."},
		{"statuslist.Fetcher", "HTTP", "Production status consumers validate the effective fetching transport."},
		{"statuslist.Checker", "Fetcher", "The consuming verifier or attestation policy validates fetcher capabilities."},
		{"identifierlist.Checker", "Fetcher", "The consuming verifier validates fetcher capabilities."},
		{"statuslist.Publisher", "Lifetime TTL CacheFor MaxStale Tokens TokensCheck Clock", "Independent publishers validate publication and cache lifetimes and use the store and clock chosen by the operator."},
		{"identifierlist.Publisher", "Lifetime TTL CacheFor MaxStale Tokens TokensCheck Clock", "Independent publishers validate publication and cache lifetimes and use the store and clock chosen by the operator."},
		{"statuslist.VerifyOptions", "Clock Age MaxClockSkew Revocation", "The relying party selects verification time, freshness and revocation through its status policy."},
		{"identifierlist.VerifyOptions", "Clock Age MaxClockSkew Revocation", "The relying party selects verification time, freshness and revocation through its status policy."},
		{"fapihttp.FetcherConfig", "RequestTimeout", "FAPI HTTP validates the request timeout when constructing the bounded client."},
		{"certrevocation.RefresherConfig", "HTTPClient MaxInterval Clock", "Refresher configuration bounds CRL fetches and refresh cadence. The operator provides its time source."},
	} {
		for _, field := range strings.Fields(group.fields) {
			key := group.owner + "." + field
			if _, exists := policies[key]; exists {
				t.Fatalf("duplicate policy for %s", key)
			}
			policies[key] = group.policy
		}
	}
	for _, cfg := range []any{
		issuer.Config{}, issuer.Dependencies{}, issuer.Limits{},
		verifier.Config{}, verifier.Dependencies{}, verifier.TransactionsConfig{}, verifier.VerifyResponseRequest{}, verifier.StatusPolicy{},
		wallet.Config{}, wallet.Dependencies{}, walletflow.Config{}, walletflow.Dependencies{},
		walletprovider.Config{}, walletprovider.Dependencies{}, attestationstatus.Policy{},
		proximity.ReaderTrust{}, mdocdcapi.ReaderTrust{}, mdocdcapi.VerifyParams{},
		statuslist.Allocator{}, statuslist.CacheOptions{}, statuslist.Fetcher{}, statuslist.Checker{}, statuslist.Publisher{},
		identifierlist.Checker{}, identifierlist.Publisher{}, fapihttp.FetcherConfig{},
		statuslist.VerifyOptions{}, identifierlist.VerifyOptions{}, certrevocation.RefresherConfig{},
	} {
		typ := reflect.TypeOf(cfg)
		for field := range typ.Fields() {
			if field.IsExported() && needsPolicy(field) {
				key := typ.String() + "." + field.Name
				if policies[key] == "" {
					t.Errorf("classify production policy for %s", key)
				}
				delete(policies, key)
			}
		}
	}
	for key := range policies {
		t.Errorf("policy for missing input %s", key)
	}
}

func needsPolicy(f reflect.StructField) bool {
	switch f.Type {
	case reflect.TypeFor[time.Duration](), reflect.TypeFor[oid4vci.AgeLimit](), reflect.TypeFor[io.Reader](), reflect.TypeFor[*http.Client](),
		reflect.TypeFor[func() time.Time](), reflect.TypeFor[interface{ Now() time.Time }](), reflect.TypeFor[certrevocation.Checker]():
		return true
	}
	name := f.Type.String()
	return strings.HasSuffix(name, "Store") || strings.HasSuffix(name, "Clock") ||
		strings.HasSuffix(name, "Fetcher") || strings.HasSuffix(name, "HTTPClient") ||
		strings.HasSuffix(name, "ReplayCache") || strings.HasSuffix(name, "RevocationChecker")
}
