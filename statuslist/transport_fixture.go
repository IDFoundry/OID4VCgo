//go:build conformance_fixture

package statuslist

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
)

type statusFixture struct{ hostPort string }

// WithLoopbackFixture returns a copy of f that can fetch from one explicitly
// trusted local HTTPS publisher in an interoperability test. It is available
// only in builds tagged conformance_fixture.
func (f Fetcher) WithLoopbackFixture(origin string) (Fetcher, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || origin != "https://"+u.Host ||
		(u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
		return f, errors.New("statuslist: fixture origin must be a loopback HTTPS origin with an explicit port")
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return f, errors.New("statuslist: fixture origin requires a nonzero port")
	}
	if _, err := f.fixtureBase(); err != nil {
		return f, err
	}
	var hosts PrivateStatusHosts
	if f.AllowedPrivateHosts != nil {
		hosts = *f.AllowedPrivateHosts
	}
	hosts.fixture.hostPort = u.Host
	f.AllowedPrivateHosts = &hosts
	return f, nil
}

// Check again before fetching in case the caller has copied and modified f.
func (f Fetcher) fixtureBase() (*http.Transport, error) {
	if f.HTTP != nil {
		tr, _ := f.HTTP.Transport.(*http.Transport)
		if tr != nil && tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil && f.HardenedForProduction() {
			return tr, nil
		}
	}
	return nil, errors.New("statuslist: fixture requires verified TLS with explicit trust anchors and a hardened fetcher")
}

// cacheKey is the fixture's part of Fetcher.cacheKey: a Fetcher
// routed to a loopback publisher fetches unlike one that isn't.
func (fixture statusFixture) cacheKey() string {
	if fixture.hostPort == "" {
		return ""
	}
	return "/fixture=" + fixture.hostPort
}

func (fixture statusFixture) transport(f Fetcher, ordinary http.RoundTripper) (http.RoundTripper, error) {
	if fixture.hostPort == "" {
		return ordinary, nil
	}
	base, err := f.fixtureBase()
	if err != nil {
		return nil, err
	}
	local := (addressPolicy{loopback: true}).derivedTransport(base)
	return fixtureTransport{fixture.hostPort, local, ordinary}, nil
}

type fixtureTransport struct {
	hostPort          string
	fixture, ordinary http.RoundTripper
}

func (t fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" && r.URL.Host == t.hostPort {
		return t.fixture.RoundTrip(r)
	}
	return t.ordinary.RoundTrip(r)
}
