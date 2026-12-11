package mdocdcapi

import (
	"os"
	"testing"
)

// The independent sample carries the request and encryption parameters. Its
// original web origin and trusted root are unavailable for reader authentication.
func TestAppleWebSample(t *testing.T) {
	path := os.Getenv("OID4VC_APPLE_REQUEST_SAMPLE")
	if path == "" {
		t.Skip("run .github/scripts/test-apple-mdoc.py to fetch the pinned sample")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	in, err := ParseRequest(raw, "https://example.org")
	if err != nil {
		t.Fatal(err)
	}
	const ns = "org.iso.18013.5.1"
	if len(in.Documents) != 1 || in.Documents[0].DocType != ns+".mDL" || len(in.readerAuthAll) != 1 || len(in.deviceRequestInfo) == 0 || in.recipient == nil {
		t.Fatalf("unexpected sample request structure")
	}
}
