//go:build conformance_fixture

package conformanceconfig

import "go.idfoundry.dev/oid4vcgo/statuslist"

// StatusFixture configures the local HTTPS publisher for an interoperability run.
func StatusFixture(f statuslist.Fetcher, origin string) (statuslist.Fetcher, error) {
	if origin == "" {
		return f, nil
	}
	return f.WithLoopbackFixture(origin)
}
