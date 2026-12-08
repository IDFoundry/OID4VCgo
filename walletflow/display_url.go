package walletflow

import (
	"net/url"
	"strings"
)

// DisplayURL returns an ASCII label for a URL in a wallet prompt, including
// a verifier's response destination, privacy policy or redirect. It omits
// user information so the authority starts with the destination host. Existing
// percent escapes stay visible. An empty or unparseable absolute URL has no
// label. Use the original URL for navigation and protocol operations.
func DisplayURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return ""
	}
	if (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() == "" {
		return ""
	}
	if u.User != nil {
		start := len(u.Scheme) + len("://")
		authority := raw[start:]
		if end := strings.IndexAny(authority, "/?#"); end >= 0 {
			authority = authority[:end]
		}
		raw = raw[:start] + raw[start+strings.LastIndexByte(authority, '@')+1:]
	}
	// Work from the original bytes so a reserved character such as an
	// escaped slash stays escaped even alongside a literal Unicode path.
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c > ' ' && c < 0x7f && c != '\\' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
