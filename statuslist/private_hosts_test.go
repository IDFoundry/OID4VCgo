package statuslist

import (
	"errors"
	"net/http"
	"net/netip"
	"testing"
)

func TestPrivateStatusHosts(t *testing.T) {
	hosts, err := NewPrivateStatusHosts("Status.Example.")
	if err != nil {
		t.Fatal(err)
	}
	f := Fetcher{AllowedPrivateHosts: hosts}
	if !f.HardenedForProduction() {
		t.Fatal("expected a production transport")
	}
	rt, err := f.fetchTransport(nil)
	if err != nil {
		t.Fatal(err)
	}
	routed, ok := rt.(privateHostTransport)
	if !ok || routed.public == routed.private {
		t.Fatal("expected distinct public and named-service transports")
	}
	public, private := errors.New("public"), errors.New("private")
	routed.public = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, public })
	routed.private = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, private })
	for name, want := range map[string]error{"status.example": private, "STATUS.EXAMPLE.": private, "other.status.example": public, "other.example": public} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+name+"/list", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = routed.RoundTrip(r); !errors.Is(err, want) {
			t.Errorf("transport for %s = %v", name, err)
		}
	}
	p := addressPolicy{namedPrivate: true}
	for addr, want := range map[string]bool{"10.0.1.2": true, "fd00::2": true, "127.0.0.1": false, "fe80::1": false, "100.64.0.1": false} {
		if p.addressAllowed(netip.MustParseAddr(addr)) != want {
			t.Errorf("named-service policy for %s, want %t", addr, want)
		}
	}
	for _, bad := range []string{"", "*.example", "https://status.example", "127.0.0.1", "status.example:443"} {
		if _, err := NewPrivateStatusHosts(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
