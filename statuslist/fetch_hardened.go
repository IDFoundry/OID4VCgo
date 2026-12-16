package statuslist

import (
	"crypto/tls"
	"net/http"
)

// HardenedForProduction checks the address policy and TLS settings.
// AllowLoopback, AllowPrivate, AllowProxy and UncheckedTransport fail this
// check. Named private hosts, private roots and additional certificate
// verification callbacks retain the ordinary transport checks.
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
