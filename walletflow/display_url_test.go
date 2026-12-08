package walletflow_test

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletflow"
)

func TestDisplayURL(t *testing.T) {
	for _, tc := range []struct{ name, raw, label string }{
		{"HTTPS", "https://wallet.example:8443/a", "https://wallet.example:8443/a"},
		{"escaped path", "https://wallet.example/a%2Fb", "https://wallet.example/a%2Fb"},
		{"mixed path", "https://wallet.example/a%2Fb/café", "https://wallet.example/a%2Fb/caf%C3%A9"},
		{"IDN A-label", "https://xn--bcher-kva.example/café", "https://xn--bcher-kva.example/caf%C3%A9"},
		{"Unicode host", "https://bücher.example/", "https://b%C3%BCcher.example/"},
		{"query and fragment", "https://wallet.example/?q=雪 day#été", "https://wallet.example/?q=%E9%9B%AA%20day#%C3%A9t%C3%A9"},
		{"format character", "https://wallet.example/?q=one\u200btwo", "https://wallet.example/?q=one%E2%80%8Btwo"},
		{"destination host", "https://name@policy.example/privacy?contact=a@b", "https://policy.example/privacy?contact=a@b"},
		{"IPv6", "https://[2001:db8::1]:443/policy", "https://[2001:db8::1]:443/policy"},
		{"app redirect", "example:résumé", "example:r%C3%A9sum%C3%A9"},
		{"absent", "", ""},
		{"relative", "/policy", ""},
		{"missing host", "https:/policy", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := walletflow.DisplayURL(tc.raw); got != tc.label {
				t.Errorf("DisplayURL = %q, want %q", got, tc.label)
			}
		})
	}
}
