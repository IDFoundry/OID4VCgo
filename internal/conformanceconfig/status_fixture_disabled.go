//go:build !conformance_fixture

package conformanceconfig

import (
	"errors"

	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// StatusFixture configures the local HTTPS publisher for an interoperability run.
func StatusFixture(f statuslist.Fetcher, origin string) (statuslist.Fetcher, error) {
	if origin == "" {
		return f, nil
	}
	return f, errors.New("a local status fixture needs the conformance_fixture build tag")
}
