//go:build !conformance_fixture

package conformanceconfig

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/statuslist"
)

func TestStatusFixtureRequiresBuildTag(t *testing.T) {
	if _, err := StatusFixture(statuslist.Fetcher{}, "https://localhost:8443"); err == nil {
		t.Fatal("ordinary build accepted a local status fixture")
	}
}
