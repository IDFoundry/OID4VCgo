package statuslist

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Checkers whose Fetchers would fetch differently don't share a fetch,
// nor a failed one: a Checker allowing a named private host isn't
// failed by another's refusal, kept for MaxFailureAge, of the same uri.
func TestCache_FailureKeyedByFetchPolicy(t *testing.T) {
	s := newCacheServer(t)
	cache := NewCache(CacheOptions{Now: s.clock.Now})
	ctx := context.Background()
	ref := StatusListRef{URI: s.uri("/l")}
	public := s.checker(cache)
	named := s.checker(cache)
	hosts, err := NewPrivateStatusHosts("status.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	named.Fetcher.AllowedPrivateHosts = hosts

	s.set(func(s *cacheServer) { s.failing = true })
	if _, _, err := public.Check(ctx, ref, false); err == nil {
		t.Fatal("a failed fetch passed")
	}
	s.set(func(s *cacheServer) { s.failing = false })
	s.check(t, named, "/l", 0, false)
	s.wantFetches(t, 2, "another fetch policy, within MaxFailureAge of the first's failure")
	// The token one policy fetched serves every check, as a cached one:
	// only the fetch, and its failure, is the policy's own.
	s.check(t, public, "/l", 0, false)
	s.wantFetches(t, 2, "the failed policy, once another's fetch is cached")
}

// cacheKey names what decides a fetch's outcome, by content: Fetchers
// configured alike share a fetch and its failure however their clients
// were allocated, and ones that differ in a named private host, a size
// bound or a timeout don't.
func TestFetcherCacheKey(t *testing.T) {
	corp, err := NewPrivateStatusHosts("status.corp.example", "lists.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	corpAgain, err := NewPrivateStatusHosts("Lists.Corp.Example.", "status.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewPrivateStatusHosts("status.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	empty, err := NewPrivateStatusHosts()
	if err != nil {
		t.Fatal(err)
	}
	base := Fetcher{HTTP: &http.Client{}}
	same := map[string]Fetcher{
		"another client, configured alike": {HTTP: &http.Client{}},
		"no client":                        {},
		"the default timeout, explicitly":  {HTTP: &http.Client{Timeout: DefaultFetchTimeout}},
		"the default size, explicitly":     {HTTP: &http.Client{}, MaxBytes: DefaultMaxTokenBytes},
		"an empty private host set":        {HTTP: &http.Client{}, AllowedPrivateHosts: empty},
	}
	for name, f := range same {
		if got, want := f.cacheKey(), base.cacheKey(); got != want {
			t.Errorf("%s: key %q, want %q", name, got, want)
		}
	}
	withCorp := Fetcher{AllowedPrivateHosts: corp}
	if got, want := (Fetcher{AllowedPrivateHosts: corpAgain}).cacheKey(), withCorp.cacheKey(); got != want {
		t.Errorf("an equal private host set, built in another order: key %q, want %q", got, want)
	}
	different := map[string]Fetcher{
		"a named private host":     {AllowedPrivateHosts: other},
		"two named private hosts":  withCorp,
		"a size bound":             {MaxBytes: 2 * DefaultMaxTokenBytes},
		"a timeout":                {HTTP: &http.Client{Timeout: time.Second}},
		"loopback":                 {AllowLoopback: true},
		"private":                  {AllowPrivate: true},
		"a proxy":                  {AllowProxy: true},
		"an unchecked transport":   {UncheckedTransport: true},
		"a named host and private": {AllowPrivate: true, AllowedPrivateHosts: other},
	}
	seen := map[string]string{base.cacheKey(): "the base"}
	for name, f := range different {
		key := f.cacheKey()
		if prior, dup := seen[key]; dup {
			t.Errorf("%s: key %q is also %s's", name, key, prior)
		}
		seen[key] = name
	}
	if strings.Contains(base.cacheKey(), "0x") {
		t.Errorf("key %q names a pointer", base.cacheKey())
	}
}
