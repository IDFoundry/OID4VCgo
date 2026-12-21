package main

import (
	"flag"
	"testing"
)

// A service's URL must be an https origin: it's the issuer's identifier,
// and what a phone reaches through a tunnel.
func TestServiceURLs(t *testing.T) {
	local := serviceURLs{issuer: localIssuerURL, verifier: localVerifierURL, provider: localProviderURL}
	if err := local.check(); err != nil || local.public() {
		t.Errorf("the defaults: check %v, public %v; want valid and local", err, local.public())
	}
	public := serviceURLs{issuer: "https://issuer.idfoundry.dev", verifier: "https://verifier.idfoundry.dev/", provider: "https://provider.idfoundry.dev"}
	if err := public.check(); err != nil || !public.public() {
		t.Errorf("public URLs: check %v, public %v; want valid and public", err, public.public())
	}
	for _, tc := range []struct {
		opts options
		want string
	}{
		{options{urls: local}, ""}, {options{urls: local, db: true}, "stores"},
		{options{urls: public}, "authorization"}, {options{urls: public, db: true}, "stores"},
	} {
		if got := tc.opts.databaseName(); got != tc.want {
			t.Errorf("databaseName = %q, want %q", got, tc.want)
		}
	}
	for _, bad := range []string{"http://issuer.example.com", "https://", "https://issuer.example.com/path", "https://issuer.example.com?x=1", "issuer.example.com"} {
		u := local
		u.issuer = bad
		if err := u.check(); err == nil {
			t.Errorf("check accepted -issuer-url %q", bad)
		}
	}
}

// The sample passport is offered unasked only while every service is on
// this machine; -allow-sample-document decides either way.
func TestSampleDocumentAllowed(t *testing.T) {
	local := serviceURLs{issuer: localIssuerURL, verifier: localVerifierURL, provider: localProviderURL}
	public := local
	public.issuer = "https://issuer.idfoundry.dev"
	for _, tc := range []struct {
		args []string
		urls serviceURLs
		want bool
	}{
		{nil, local, true},
		{nil, public, false},
		{[]string{"-allow-sample-document"}, public, true},
		{[]string{"-allow-sample-document=false"}, local, false},
	} {
		flags := flag.NewFlagSet("demo", flag.ContinueOnError)
		given := flags.Bool(allowSampleFlag, false, "")
		if err := flags.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		if got := sampleDocumentAllowed(flags, *given, tc.urls); got != tc.want {
			t.Errorf("args %v, public %v: allowed %v, want %v", tc.args, tc.urls.public(), got, tc.want)
		}
	}
}
