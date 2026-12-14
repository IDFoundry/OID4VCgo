//go:build !conformance_fixture

package statuslist

import "net/http"

type statusFixture struct{}

func (f Fetcher) fetchTransport(rt http.RoundTripper) (http.RoundTripper, error) {
	return f.addressTransport(rt)
}
