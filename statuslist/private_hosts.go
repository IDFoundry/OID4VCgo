package statuslist

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// PrivateStatusHosts is an immutable set of exact DNS names whose status lists
// may be served from private unicast addresses. Its zero value permits none.
type PrivateStatusHosts struct {
	fixture statusFixture
	names   map[string]struct{}
	// key names the set by content, for Fetcher.cacheKey: the sorted
	// names, which can't contain its separator.
	key string
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// NewPrivateStatusHosts accepts exact ASCII DNS names, including A-labels.
// A trailing dot and ASCII case are insignificant.
func NewPrivateStatusHosts(names ...string) (*PrivateStatusHosts, error) {
	set := &PrivateStatusHosts{names: make(map[string]struct{}, len(names))}
	for _, name := range names {
		host := strings.TrimSuffix(strings.ToLower(name), ".")
		if _, err := netip.ParseAddr(host); err == nil || len(host) > 253 {
			return nil, fmt.Errorf("statuslist: invalid private status host %q", name)
		}
		for label := range strings.SplitSeq(host, ".") {
			if !dnsLabel.MatchString(label) {
				return nil, fmt.Errorf("statuslist: invalid private status host %q", name)
			}
		}
		set.names[host] = struct{}{}
	}
	set.key = strings.Join(slices.Sorted(maps.Keys(set.names)), ",")
	return set, nil
}

// cacheKey names h's hosts and fixture by content, "" for nil or no
// hosts, which fetch alike.
func (h *PrivateStatusHosts) cacheKey() string {
	if h == nil {
		return ""
	}
	return h.key + h.fixture.cacheKey()
}

type privateHostTransport struct {
	hosts           *PrivateStatusHosts
	public, private http.RoundTripper
}

func (t privateHostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	host := strings.TrimSuffix(strings.ToLower(r.URL.Hostname()), ".")
	if _, ok := t.hosts.names[host]; ok {
		return t.private.RoundTrip(r)
	}
	return t.public.RoundTrip(r)
}

func (f Fetcher) fetchTransport(rt http.RoundTripper) (http.RoundTripper, error) {
	ordinary, err := f.addressTransport(rt)
	if err != nil || f.AllowedPrivateHosts == nil {
		return ordinary, err
	}
	return f.AllowedPrivateHosts.fixture.transport(f, ordinary)
}

// Select the checked transport on every HTTP hop. Inside each pool the dial
// control applies its policy after name resolution, including reused clients.
func (f Fetcher) addressTransport(rt http.RoundTripper) (http.RoundTripper, error) {
	public, err := f.transport(rt)
	if err != nil || f.AllowedPrivateHosts == nil || len(f.AllowedPrivateHosts.names) == 0 {
		return public, err
	}
	if f.AllowProxy || f.UncheckedTransport {
		return nil, errors.New("statuslist: AllowedPrivateHosts requires a direct, checked transport")
	}
	p := f.policy()
	p.namedPrivate = true
	private, err := f.transportFor(rt, p)
	if err != nil {
		return nil, err
	}
	return privateHostTransport{f.AllowedPrivateHosts, public, private}, nil
}
