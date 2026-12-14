//go:build !conformance_fixture

package statuslist

import "net/http"

type statusFixture struct{}

func (statusFixture) transport(_ Fetcher, ordinary http.RoundTripper) (http.RoundTripper, error) {
	return ordinary, nil
}
