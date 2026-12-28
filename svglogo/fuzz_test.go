package svglogo

import (
	"bytes"
	"image/png"
	"testing"
	"time"
)

// FuzzRender: whatever bytes Render is given, it returns without
// panicking and without running on past its budget, with an error or
// with a PNG the size of a logo.
func FuzzRender(f *testing.F) {
	for _, seed := range []string{
		"", "<svg", "<svg/>", "<note/>", "\x89PNG\r\n\x1a\n",
		sampleLogo,
		hostileDashedLogo,
		zigzagLogo(100, 40, 4, `fill="none" stroke="#000" stroke-width="4" stroke-dasharray="1"`),
		`<svg viewBox="0 0 10 10"><path d="M0 0L"/></svg>`,
		`<svg viewBox="0 0 10 10"><path d="M1 1A0 0 0 1 1 9 9Z" fill="#zzz"/></svg>`,
		`<svg viewBox="0 0 10 10"><rect width="10" height="10" fill="url(#missing)"/></svg>`,
		`<svg viewBox="0 0 10 10"><defs><linearGradient id="g"><stop offset="2" stop-color="red"/></linearGradient></defs><rect width="10" height="10" fill="url(#g)" transform="matrix(0 0 0 0 0 0)"/></svg>`,
		`<svg viewBox="0 0 10 10"><polygon points="1,1 9" stroke="#000" stroke-dasharray="0 0"/></svg>`,
		`<svg viewBox="0 0 1e-9 1e9"><circle r="1"/></svg>`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()
		out, err := Render(data)
		// The caller's wait is the budget plus its scheduling, generous
		// here for a machine busy fuzzing.
		if took := time.Since(start); took > 5*renderBudget {
			t.Fatalf("Render returned only after %s", took)
		}
		if err != nil {
			if out != nil {
				t.Fatalf("Render returned %d bytes with its error: %v", len(out), err)
			}
			return
		}
		size, err := png.DecodeConfig(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("what Render returned isn't a PNG: %v", err)
		}
		if size.Width < 1 || size.Height < 1 || max(size.Width, size.Height) != logoPixels {
			t.Fatalf("Render drew %d×%d, not a logo with a longer side of %d", size.Width, size.Height, logoPixels)
		}
	})
}
