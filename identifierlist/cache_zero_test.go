package identifierlist

import (
	"context"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// A Checker given a zero statuslist.Cache fails every check, naming
// statuslist.NewCache, rather than fetch without a cache or panic.
func TestChecker_ZeroCacheRefused(t *testing.T) {
	pki := newPKI(t)
	c := Checker{Fetcher: statuslist.Fetcher{AllowLoopback: true}, Roots: pki.roots, Cache: &statuslist.Cache{}}
	_, _, err := c.Check(context.Background(), Ref{ID: []byte{0xcc}, URI: "https://127.0.0.1:1/identifierlists/1"}, pki.dsPath)
	if err == nil || !strings.Contains(err.Error(), "statuslist.NewCache") {
		t.Errorf("Check with a zero Cache = %v, want a refusal naming statuslist.NewCache", err)
	}
}
