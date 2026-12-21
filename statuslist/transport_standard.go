//go:build !conformance_fixture

package statuslist

import "net/http"

type statusFixture struct{}

func (statusFixture) transport(_ Fetcher, ordinary http.RoundTripper) (http.RoundTripper, error) {
	return ordinary, nil
}

// cacheKey is the fixture's part of Fetcher.cacheKey: nothing, since
// this build has none.
func (statusFixture) cacheKey() string { return "" }
