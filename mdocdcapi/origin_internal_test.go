package mdocdcapi

import "testing"

// The wallet takes only a serialized origin a page can use the Digital
// Credentials API from: https, or http on a loopback host. A bare "?"
// or "#", which url.Parse leaves no query or fragment for, is refused
// too, as is plain http elsewhere, which no browser reports.
func TestCheckOrigin(t *testing.T) {
	for _, origin := range []string{"https://shop.example", "https://shop.example:8443", "http://localhost:8080", "http://127.0.0.1:8080"} {
		if err := checkOrigin(origin); err != nil {
			t.Errorf("%q: %v", origin, err)
		}
	}
	for _, origin := range []string{
		"", "shop.example", "https://shop.example/", "https://shop.example/app",
		"https://shop.example?x=1", "https://shop.example?", "https://shop.example#x", "https://shop.example#",
		"https://u@shop.example", "https:shop.example",
		"http://shop.example", "http://shop.example:8080",
	} {
		if err := checkOrigin(origin); err == nil {
			t.Errorf("%q: accepted", origin)
		}
	}
}
