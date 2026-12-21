package statuslist

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
)

// A zero Cache isn't usable, and says so rather than panic: a Checker
// given one fails every check, naming NewCache, Purge does nothing, and
// ValidateForProduction refuses it.
func TestCache_ZeroValueRefused(t *testing.T) {
	zero := &Cache{}
	c := Checker{
		Fetcher: Fetcher{AllowLoopback: true},
		Roots:   x509.NewCertPool(),
		Options: VerifyOptions{UnboundSigner: AnyListSigner},
		Cache:   zero,
	}
	_, _, err := c.Check(context.Background(), StatusListRef{URI: "https://127.0.0.1:1/l"}, false)
	if err == nil || !strings.Contains(err.Error(), "statuslist.NewCache") {
		t.Errorf("Check with a zero Cache = %v, want a refusal naming statuslist.NewCache", err)
	}
	zero.Purge()
	if err := zero.ValidateForProduction(false); err == nil || !strings.Contains(err.Error(), "statuslist.NewCache") {
		t.Errorf("ValidateForProduction of a zero Cache = %v, want a refusal naming statuslist.NewCache", err)
	}
}
