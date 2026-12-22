package walletflow_test

import (
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// Dependencies.Clock takes any oid4vci.Clock — a ClockFunc, a type of
// the caller's own, or nil for the system clock — and New reads it as
// the wallet's one clock (TestDCAPIPresentation_KeyBindingJWTAtWalletClock
// shows a presentation signed at it; the production rule that it stays
// nil when credentials are received is TestProductionAssurance's).
func TestDependenciesClock_Shapes(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	for name, clock := range map[string]oid4vci.Clock{
		"nil, the system clock":  nil,
		"oid4vci.ClockFunc":      oid4vci.ClockFunc(func() time.Time { return time.Date(2031, time.March, 4, 5, 6, 7, 0, time.UTC) }),
		"a type of the caller's": &walletflowtest.Clock{},
	} {
		if _, err := walletflow.New(walletflow.Config{
			ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
			Development: true,
		}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Clock: clock}); err != nil {
			t.Errorf("%s: New: %v", name, err)
		}
	}
	// A function left nil must not be wrapped: ClockFunc(nil) is a
	// Clock that panics when read, and New refuses it.
	var none func() time.Time
	if _, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		Development: true,
	}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP, Clock: oid4vci.ClockFunc(none)}); err == nil {
		t.Error("New accepted a ClockFunc holding a nil function")
	}
}
