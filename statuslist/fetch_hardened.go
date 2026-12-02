package statuslist

import (
	"crypto/tls"
	"net/http"
)

// HardenedForProduction checks the address policy and the TLS settings
// on the transport used for fetches. Private RootCAs and additional
// certificate verification callbacks are supported when ordinary HTTPS
// hostname, chain, time and protocol-version checks remain in force.
func (f Fetcher) HardenedForProduction() bool {
	if f.AllowLoopback || f.AllowPrivate || f.AllowProxy || f.UncheckedTransport {
		return false
	}
	var configured http.RoundTripper
	if f.HTTP != nil {
		configured = f.HTTP.Transport
	}
	rt, err := f.transport(configured)
	if err != nil {
		return false
	}
	tr, ok := rt.(*http.Transport)
	if !ok || tr == nil {
		return false
	}
	c := tr.TLSClientConfig
	return c == nil || (!c.InsecureSkipVerify && c.ServerName == "" && c.Time == nil && c.KeyLogWriter == nil &&
		(c.MinVersion == 0 || c.MinVersion >= tls.VersionTLS12) && (c.MaxVersion == 0 || c.MaxVersion >= tls.VersionTLS12))
}
