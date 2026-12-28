package statuslist

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
)

// statusServer serves one Status List Token in each form (index 1
// revoked), choosing by the Accept header as an issuer would.
func statusServer(t *testing.T) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	ca, caKey := testcert.CA(t, "status CA")
	leaf, leafKey := testcert.Leaf(t, "status signer", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var uri string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sl, err := New(Bits1, []uint8{0, 1}, "")
		if err != nil {
			t.Error(err)
			return
		}
		exp := time.Now().Add(time.Hour).Unix()
		claims := TokenClaims{Sub: uri, Iat: time.Now().Unix(), Exp: &exp, StatusList: sl}
		if r.Header.Get("Accept") == CWTTokenMediaType {
			token, err := IssueTokenCWTX5Chain(leafKey, cose.ES256, claims, []*x509.Certificate{leaf})
			if err != nil {
				t.Error(err)
			}
			w.Header().Set("Content-Type", CWTTokenMediaType)
			_, _ = w.Write(token)
			return
		}
		token, err := IssueTokenX5C(leafKey, jose.ES256, claims, []*x509.Certificate{leaf})
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", TokenMediaType)
		_, _ = w.Write([]byte(token))
	}))
	uri = srv.URL + "/statuslists/1"
	t.Cleanup(srv.Close)
	return srv, roots
}

func TestChecker_BothForms(t *testing.T) {
	srv, roots := statusServer(t)
	c := Checker{Fetcher: Fetcher{HTTP: srv.Client(), AllowLoopback: true}, Roots: roots, Options: VerifyOptions{UnboundSigner: AnyListSigner}}
	for _, cwt := range []bool{false, true} {
		for idx, want := range map[uint64]StatusType{0: StatusValid, 1: StatusInvalid} {
			got, _, err := c.Check(context.Background(), StatusListRef{Idx: idx, URI: srv.URL + "/statuslists/1"}, cwt)
			if err != nil || got != want {
				t.Errorf("cwt=%v idx %d: %v, %v; want %v", cwt, idx, got, err, want)
			}
		}
	}
	if _, _, err := (Checker{Fetcher: c.Fetcher, Options: VerifyOptions{UnboundSigner: AnyListSigner}}).Check(context.Background(), StatusListRef{URI: srv.URL}, false); err == nil {
		t.Error("a Checker without Roots checked a token")
	}
	other := x509.NewCertPool()
	otherCA, _ := testcert.CA(t, "unrelated CA")
	other.AddCert(otherCA)
	if _, _, err := (Checker{Fetcher: c.Fetcher, Roots: other, Options: VerifyOptions{UnboundSigner: AnyListSigner}}).Check(context.Background(), StatusListRef{URI: srv.URL + "/statuslists/1"}, false); err == nil {
		t.Error("a token whose signer doesn't chain to Roots was accepted")
	}
}

func TestFetcher_Refuses(t *testing.T) {
	var followed bool
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/wrong-type":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("x"))
		case "/big":
			w.Header().Set("Content-Type", TokenMediaType)
			_, _ = w.Write([]byte(strings.Repeat("a", 100)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := Fetcher{HTTP: srv.Client(), MaxBytes: 10, AllowLoopback: true}
	for name, uri := range map[string]string{
		"plain http":       plain.URL + "/x",
		"redirect to http": srv.URL + "/redirect",
		"wrong type":       srv.URL + "/wrong-type",
		"too big":          srv.URL + "/big",
		"not found":        srv.URL + "/missing",
		"not a URL":        "::",
		"relative URL":     "/statuslists/1",
	} {
		if _, err := f.Fetch(context.Background(), uri, TokenMediaType); err == nil {
			t.Errorf("%s: fetched", name)
		}
	}
	if followed {
		t.Error("a redirect to http was followed")
	}
}

// draft-14 §8.2: a 3xx "clients SHOULD follow". An https redirect is
// followed, at most MaxStatusListRedirects deep; a Content-Type with
// parameters, or in another case, is the media type.
func TestFetcher_RedirectsAndContentType(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, srv.URL+"/token", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
		case "/token":
			w.Header().Set("Content-Type", "Application/StatusList+JWT; charset=utf-8")
			_, _ = w.Write([]byte("token"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := Fetcher{HTTP: srv.Client(), AllowLoopback: true}
	if got, err := f.Fetch(context.Background(), srv.URL+"/moved", TokenMediaType); err != nil || string(got) != "token" {
		t.Errorf("an https redirect: %q, %v", got, err)
	}
	if _, err := f.Fetch(context.Background(), srv.URL+"/loop", TokenMediaType); err == nil {
		t.Error("a redirect loop was fetched")
	}
}

// A response in the other token format than the one asked for is
// refused by its media type, before its body is read as a token: a JWT
// where a CWT was asked for, and a CWT where a JWT was.
func TestFetcher_RefusesTheOtherFormat(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Served whatever the Accept header asks for.
		switch r.URL.Path {
		case "/jwt":
			w.Header().Set("Content-Type", TokenMediaType)
		case "/cwt":
			w.Header().Set("Content-Type", CWTTokenMediaType)
		}
		_, _ = w.Write([]byte("token"))
	}))
	defer srv.Close()
	f := Fetcher{HTTP: srv.Client(), AllowLoopback: true}
	for _, tc := range []struct{ path, asked, other string }{
		{"/jwt", TokenMediaType, CWTTokenMediaType},
		{"/cwt", CWTTokenMediaType, TokenMediaType},
	} {
		if _, err := f.Fetch(context.Background(), srv.URL+tc.path, tc.asked); err != nil {
			t.Errorf("%s asking for %s: %v", tc.path, tc.asked, err)
		}
		if _, err := f.Fetch(context.Background(), srv.URL+tc.path, tc.other); err == nil || !strings.Contains(err.Error(), "content type") {
			t.Errorf("%s asking for %s: %v, want the content type refused", tc.path, tc.other, err)
		}
	}
}

// TestFetcher_AddressPolicy: without AllowLoopback a loopback status
// list is refused when dialled — whichever client is passed — and the
// policy classifies the other address ranges.
func TestFetcher_AddressPolicy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", TokenMediaType)
		_, _ = w.Write([]byte("token"))
	}))
	defer srv.Close()
	for name, f := range map[string]Fetcher{
		"caller's client": {HTTP: srv.Client()},
		"default client":  {},
	} {
		if _, err := f.Fetch(context.Background(), srv.URL+"/statuslists/1", TokenMediaType); err == nil || !strings.Contains(err.Error(), "not a public address") {
			t.Errorf("%s: loopback fetch = %v, want refused", name, err)
		}
	}
	if _, err := (Fetcher{HTTP: srv.Client(), AllowLoopback: true}).Fetch(context.Background(), srv.URL+"/statuslists/1", TokenMediaType); err != nil {
		t.Errorf("AllowLoopback fetch: %v", err)
	}

	cases := map[string]addressVerdicts{
		"93.184.215.14":    {true, true, true},
		"2606:4700::6810":  {true, true, true},
		"127.0.0.1":        {false, true, false},
		"::1":              {false, true, false},
		"::ffff:127.0.0.1": {false, true, false},
		"10.1.2.3":         {false, false, true},
		"192.168.0.1":      {false, false, true},
		"172.16.0.1":       {false, false, true},
		"169.254.169.254":  {false, false, false},
		"100.64.0.1":       {false, false, true},
		"fd00::1":          {false, false, true},
		"fe80::1":          {false, false, false},
		"0.0.0.0":          {false, false, false},
		"224.0.0.1":        {false, false, false},
		// IPv6 addresses embedding an IPv4 one are judged by it.
		"64:ff9b::5db8:d70e": {true, true, true},
		"64:ff9b::a9fe:a9fe": {false, false, false},
		"64:ff9b::7f00:1":    {false, true, false},
		"2002:a00:5::1":      {false, false, true},
		"2002:5db8:d70e::1":  {true, true, true},
		"::7f00:1":           {false, true, false},
		"::a00:5":            {false, false, true},
		"64:ff9b:1::a00:5":   {false, false, true},
		"fec0::1":            {false, false, true},
		// Special-purpose ranges are never public.
		"0.1.2.3":         {false, false, false},
		"255.255.255.255": {false, false, false},
		"240.0.0.1":       {false, false, false},
		"198.18.0.1":      {false, false, false},
		"192.0.0.8":       {false, false, false},
		"192.0.2.1":       {false, false, false},
		"2001:db8::1":     {false, false, false},
		"2001:0:4136::1":  {false, false, false},
		"100::1":          {false, false, false},
		"::":              {false, false, false},
		"ff02::1":         {false, false, false},
	}
	for addr, want := range cases {
		checkAddressVerdicts(t, netip.MustParseAddr(addr), want)
	}
	if err := (Fetcher{}).policy().checkDial("tcp", "no-port", nil); err == nil {
		t.Error("checkDial accepted an address without a port")
	}
	if err := (Fetcher{}).policy().checkDial("tcp", "name.example:443", nil); err == nil {
		t.Error("checkDial accepted an unresolved name")
	}
}

// addressVerdicts is whether a Fetcher allows an address by default,
// with AllowLoopback, and with AllowPrivate.
type addressVerdicts struct{ plain, loopback, private bool }

// checkAddressVerdicts fails t unless the policy's verdicts on ip are
// want's.
func checkAddressVerdicts(t *testing.T, ip netip.Addr, want addressVerdicts) {
	t.Helper()
	got := addressVerdicts{
		Fetcher{}.policy().addressAllowed(ip),
		Fetcher{AllowLoopback: true}.policy().addressAllowed(ip),
		Fetcher{AllowPrivate: true}.policy().addressAllowed(ip),
	}
	if got != want {
		t.Errorf("%s: allowed (default, loopback, private) = %v, want %v", ip, got, want)
	}
}

// TestFetcher_AddressPolicyTranslatedIPv4: an SIIT IPv4-translated
// address or an ISATAP interface identifier reaches the IPv4 address it
// embeds through a translator or router on the path, so the policy
// judges that address too, as fapihttp does; and a zone doesn't hide
// an address from the policy.
func TestFetcher_AddressPolicyTranslatedIPv4(t *testing.T) {
	embed := func(head [12]byte, v4 [4]byte) netip.Addr {
		var b [16]byte
		copy(b[:12], head[:])
		copy(b[12:], v4[:])
		return netip.AddrFrom16(b)
	}
	var (
		siit       = [12]byte{8: 0xff, 9: 0xff}
		isatap     = [12]byte{0x26, 0x06, 0x47, 0x00, 8: 0x00, 9: 0x00, 10: 0x5e, 11: 0xfe}
		isatapU    = [12]byte{0x26, 0x06, 0x47, 0x00, 8: 0x02, 9: 0x00, 10: 0x5e, 11: 0xfe}
		isatapLink = [12]byte{0xfe, 0x80, 8: 0x00, 9: 0x00, 10: 0x5e, 11: 0xfe}
		nat64      = [12]byte{0x00, 0x64, 0xff, 0x9b}
		loopback   = [4]byte{127, 0, 0, 1}
		private    = [4]byte{10, 0, 0, 1}
		public     = [4]byte{93, 184, 215, 14}
	)
	documentation := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	for _, tc := range []struct {
		ip   netip.Addr
		want addressVerdicts
	}{
		{embed(siit, loopback), addressVerdicts{false, true, false}},
		{embed(siit, private), addressVerdicts{false, false, true}},
		{embed(siit, public), addressVerdicts{true, true, true}},
		{embed(isatap, loopback), addressVerdicts{false, true, false}},
		{embed(isatapU, private), addressVerdicts{false, false, true}},
		{embed(isatapU, public), addressVerdicts{true, true, true}},
		{embed(isatapLink, public), addressVerdicts{false, false, false}},
		{embed(siit, loopback).WithZone("lo0"), addressVerdicts{false, true, false}},
		{embed(nat64, private).WithZone("eth0"), addressVerdicts{false, false, true}},
		{documentation.WithZone("eth0"), addressVerdicts{false, false, false}},
	} {
		checkAddressVerdicts(t, tc.ip, tc.want)
	}
}

// TestFetcher_OtherRoundTripper: a RoundTripper that isn't an
// *http.Transport is refused, since the address policy can't be applied
// to it, unless UncheckedTransport says it keeps its own.
func TestFetcher_OtherRoundTripper(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {TokenMediaType}},
			Body: io.NopCloser(strings.NewReader("token")), Request: r}, nil
	})
	client := &http.Client{Transport: rt}
	if _, err := (Fetcher{HTTP: client}).Fetch(context.Background(), "https://127.0.0.1/statuslists/1", TokenMediaType); err == nil {
		t.Error("an unchecked RoundTripper was used without UncheckedTransport")
	}
	body, err := Fetcher{HTTP: client, UncheckedTransport: true}.Fetch(context.Background(), "https://127.0.0.1/statuslists/1", TokenMediaType)
	if err != nil || string(body) != "token" {
		t.Errorf("Fetch with UncheckedTransport = %q, %v", body, err)
	}
}

// TestFetcher_TransportHooksCantBypass: a caller's Transport can't route
// around the address check — its deprecated DialTLS hook is removed, and
// its proxy too unless AllowProxy is set.
func TestFetcher_TransportHooksCantBypass(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", TokenMediaType)
		_, _ = w.Write([]byte("token"))
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialTLS = func(network, addr string) (net.Conn, error) { //nolint:staticcheck // the hook under test
		return tls.Dial(network, addr, tr.TLSClientConfig)
	}
	if _, err := (Fetcher{HTTP: &http.Client{Transport: tr}}).Fetch(context.Background(), srv.URL+"/statuslists/1", TokenMediaType); err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Errorf("fetch through a DialTLS hook = %v, want refused", err)
	}

	proxied := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied = true
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	proxyURL, _ := url.Parse(proxy.URL)
	withProxy := srv.Client().Transport.(*http.Transport).Clone()
	withProxy.Proxy = http.ProxyURL(proxyURL)
	f := Fetcher{HTTP: &http.Client{Transport: withProxy}, AllowLoopback: true}
	if _, err := f.Fetch(context.Background(), srv.URL+"/statuslists/1", TokenMediaType); err != nil || proxied {
		t.Errorf("fetch = %v, proxied %v; want a direct fetch", err, proxied)
	}
	f.AllowProxy = true
	if _, err := f.Fetch(context.Background(), srv.URL+"/statuslists/1", TokenMediaType); err == nil || !proxied {
		t.Errorf("AllowProxy fetch = %v, proxied %v; want it sent to the proxy", err, proxied)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A status that can't be read comes back as INVALID with its error,
// never as the zero value VALID: a caller reading the status without
// the error still refuses. RequireValid returns nil only for VALID.
func TestChecker_FailsClosed(t *testing.T) {
	srv, roots := statusServer(t)
	c := Checker{Fetcher: Fetcher{HTTP: srv.Client(), AllowLoopback: true}, Roots: roots, Options: VerifyOptions{UnboundSigner: AnyListSigner}}
	ctx := context.Background()
	other := x509.NewCertPool()
	otherCA, _ := testcert.CA(t, "unrelated CA")
	other.AddCert(otherCA)
	for name, check := range map[string]func() (StatusType, TokenClaims, error){
		"no roots": func() (StatusType, TokenClaims, error) {
			return Checker{Fetcher: c.Fetcher, Options: VerifyOptions{UnboundSigner: AnyListSigner}}.Check(ctx, StatusListRef{URI: srv.URL}, false)
		},
		"unknown list": func() (StatusType, TokenClaims, error) {
			return c.Check(ctx, StatusListRef{URI: srv.URL + "/statuslists/missing"}, false)
		},
		"untrusted": func() (StatusType, TokenClaims, error) {
			return Checker{Fetcher: c.Fetcher, Roots: other, Options: VerifyOptions{UnboundSigner: AnyListSigner}}.Check(ctx, StatusListRef{URI: srv.URL + "/statuslists/1"}, true)
		},
		"x5c garbage": func() (StatusType, TokenClaims, error) {
			return CheckX5CContext(context.Background(), "not.a.token", roots, StatusListRef{URI: srv.URL}, VerifyOptions{UnboundSigner: AnyListSigner})
		},
		"cwt garbage": func() (StatusType, TokenClaims, error) {
			return CheckCWTX5ChainContext(context.Background(), []byte{0xff}, roots, StatusListRef{URI: srv.URL}, VerifyOptions{UnboundSigner: AnyListSigner})
		},
	} {
		status, _, err := check()
		if err == nil || status != StatusInvalid {
			t.Errorf("%s: %v, %v; want StatusInvalid with an error", name, status, err)
		}
	}

	for idx, want := range map[uint64]StatusType{0: StatusValid, 1: StatusInvalid} {
		err := c.RequireValid(ctx, StatusListRef{Idx: idx, URI: srv.URL + "/statuslists/1"}, false)
		var notValid *NotValidError
		switch {
		case want == StatusValid && err != nil:
			t.Errorf("RequireValid of a valid token: %v", err)
		case want != StatusValid && (!errors.As(err, &notValid) || notValid.Status != want):
			t.Errorf("RequireValid of a %v token: %v, want a NotValidError", want, err)
		}
	}
	if err := c.RequireValid(ctx, StatusListRef{URI: srv.URL + "/statuslists/missing"}, false); err == nil {
		t.Error("RequireValid accepted a status it couldn't read")
	}
}

// A given client without a Timeout, as fapihttp.NewHTTPClient builds one,
// still times out, after DefaultFetchTimeout, 10 seconds: a stalled
// status list server can't hold a check until its context ends, or for
// long. One with its own Timeout keeps it.
func TestFetcherClient_Timeout(t *testing.T) {
	if DefaultFetchTimeout != 10*time.Second {
		t.Errorf("DefaultFetchTimeout = %v, want 10s", DefaultFetchTimeout)
	}
	for name, tc := range map[string]struct {
		given *http.Client
		want  time.Duration
	}{
		"none":            {nil, DefaultFetchTimeout},
		"without timeout": {&http.Client{}, DefaultFetchTimeout},
		"with timeout":    {&http.Client{Timeout: time.Second}, time.Second},
		"longer timeout":  {&http.Client{Timeout: 30 * time.Second}, 30 * time.Second},
	} {
		if got := (Fetcher{HTTP: tc.given}).client().Timeout; got != tc.want {
			t.Errorf("%s: Timeout = %v, want %v", name, got, tc.want)
		}
	}
}

func TestFetchErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		status int
		retry  bool
	}{{404, false}, {429, true}, {503, true}, {200, false}} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(tc.status)
		}))
		f := Fetcher{HTTP: srv.Client(), AllowLoopback: true}
		_, err := f.Fetch(t.Context(), srv.URL, TokenMediaType)
		srv.Close()
		var failure *FetchError
		if !errors.As(err, &failure) || failure.HTTPStatus != tc.status || failure.Retryable() != tc.retry {
			t.Fatalf("HTTP %d: %v", tc.status, err)
		}
	}
}
