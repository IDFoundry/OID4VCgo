package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestParseRequestLink(t *testing.T) {
	out, err := ParseRequestLink("openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fverifier.example%2Fr%2F1")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["abi"] != float64(ABIVersion) || got["client_id"] != "x509_hash:abc" || got["request_uri"] != "https://verifier.example/r/1" {
		t.Errorf("ParseRequestLink = %s", out)
	}
	if _, err := ParseRequestLink("openid4vp://?client_id=x"); code(err) != CodeInvalidInput || !strings.HasPrefix(err.Error(), "[invalid_input] ") {
		t.Errorf("a link without request_uri: %v", err)
	}
}

// TestLogoImageBoundsSVG: a static SVG logo within walletflow's bounds
// is returned as PNG; one whose drawn geometry would keep the renderer
// busy for hours is nil, at once.
func TestLogoImageBoundsSVG(t *testing.T) {
	if png := LogoImage([]byte(`<svg viewBox="30 10 12 6"><rect x="30" y="10" width="12" height="6" fill="blue"/></svg>`)); !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("ordinary logo: %q", png)
	}
	hostile := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M-32768 0H32768" fill="none" stroke="#000" stroke-dasharray="0.02"/></svg>`
	// A busy machine can hold one run up for longer than the bound, which
	// says nothing about the logo; three in a row over it do.
	var took time.Duration
	for range 3 {
		done := make(chan []byte, 1)
		start := time.Now()
		go func() { done <- LogoImage([]byte(hostile)) }()
		select {
		case png := <-done:
			if png != nil {
				t.Fatalf("hostile logo rendered to %d bytes", len(png))
			}
		case <-time.After(5 * time.Second):
			t.Fatal("LogoImage still running after 5s")
		}
		if took = time.Since(start); took <= time.Second {
			return
		}
	}
	t.Errorf("refused only after %s, the third time over a second", took)
}
