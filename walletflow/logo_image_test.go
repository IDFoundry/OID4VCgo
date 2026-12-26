package walletflow

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

const sampleLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 10"><path fill="#123456" d="M0 0h20v10H0z"/></svg>`

// hostileDashedLogo is 141 bytes of SVG that the renderer once took
// hours over: one line across the whole coordinate range in a 1×1
// viewBox, so 1.7e7 pixels long once the viewBox is scaled to 256, and
// dashed 64 times a pixel.
const hostileDashedLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M-32768 0H32768" fill="none" stroke="#000" stroke-dasharray="0.02"/></svg>`

const fineDashes = `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.02"`

// zigzagLogo is an SVG whose one polyline zig-zags count times between
// (-extent,-extent) and (extent,extent) in a viewBox of side box, with
// style's presentation attributes.
func zigzagLogo(box, extent float64, count int, style string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %g %g"><polyline %s points="`, box, box, style)
	for i := range count {
		if i%2 == 0 {
			fmt.Fprintf(&b, "%g,%g ", -extent, -extent)
		} else {
			fmt.Fprintf(&b, "%g,%g ", extent, extent)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// logoWithin is LogoImage(svg) and how long it took, failing the test
// if it hasn't returned after patience rather than hanging the suite.
func logoWithin(t *testing.T, svg string, patience time.Duration) (png []byte, took time.Duration, err error) {
	t.Helper()
	type result struct {
		png []byte
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		png, err := LogoImage([]byte(svg))
		done <- result{png, err}
	}()
	select {
	case r := <-done:
		return r.png, time.Since(start), r.err
	case <-time.After(patience):
		t.Fatalf("LogoImage still running after %s (%d bytes)", patience, len(svg))
		return nil, patience, nil
	}
}

// quickest runs f, and again, twice at most, while it took longer than
// limit, and returns how long the quickest run took. These tests bound
// by the clock how long a logo may take, at many times what the work
// needs. A busy machine can still hold one run up for longer than that,
// which says nothing about the logo; three runs in a row over the bound
// do.
func quickest(limit time.Duration, f func()) time.Duration {
	best := time.Duration(math.MaxInt64)
	for range 3 {
		start := time.Now()
		f()
		best = min(best, time.Since(start))
		if best <= limit {
			break
		}
	}
	return best
}

func decodeLogo(t *testing.T, data []byte, width, height int) image.Image {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != width || img.Bounds().Dy() != height {
		t.Fatalf("bounds %v, want %dx%d", img.Bounds(), width, height)
	}
	return img
}

func TestStaticLogo(t *testing.T) {
	data, err := LogoImage([]byte(sampleLogo))
	if err != nil {
		t.Fatal(err)
	}
	img := decodeLogo(t, data, 256, 128)
	if pixel := color.NRGBAModel.Convert(img.At(100, 50)); pixel != (color.NRGBA{R: 0x12, G: 0x34, B: 0x56, A: 255}) {
		t.Fatalf("pixel %v", pixel)
	}
	if raster, err := LogoImage(data); err != nil || !bytes.Equal(raster, data) {
		t.Fatal("PNG changed", err)
	}
	want := "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
	for _, uri := range []string{"data:image/svg+xml," + url.PathEscape(sampleLogo), "data:IMAGE/SVG+XML;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(sampleLogo))} {
		logo := logoOf(&oid4vci.Logo{URI: uri, AltText: "Issuer logo"})
		if logo == nil || logo.URI != want || logo.AltText != "Issuer logo" {
			t.Fatal("static SVG metadata logo was not converted")
		}
	}
}

func TestStaticLogoShiftedViewport(t *testing.T) {
	logo := `<svg viewBox="80 20 10 5"><rect x="80" y="20" width="10" height="5" fill="red"/></svg>`
	data, err := LogoImage([]byte(logo))
	if err != nil {
		t.Fatal(err)
	}
	img := decodeLogo(t, data, 256, 128)
	for _, point := range [][2]int{{0, 0}, {255, 127}} {
		if pixel := color.NRGBAModel.Convert(img.At(point[0], point[1])); pixel != (color.NRGBA{R: 255, A: 255}) {
			t.Fatalf("pixel %v = %v", point, pixel)
		}
	}
}

// TestStaticLogoOrdinary: logos as design tools write them — the
// mobile libraries' own fixture, a display size on the root, a
// transform, percentages, a gradient — render within the bounds.
func TestStaticLogoOrdinary(t *testing.T) {
	isColor := func(want color.NRGBA) func(color.NRGBA) bool {
		return func(got color.NRGBA) bool { return got == want }
	}
	blue, green, white, black := color.NRGBA{B: 255, A: 255}, color.NRGBA{G: 255, A: 255}, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, color.NRGBA{A: 255}
	for name, c := range map[string]struct {
		svg           string
		width, height int
		at            [2]int
		want          func(color.NRGBA) bool
	}{
		"mobile fixture":                          {`<svg viewBox="30 10 12 6"><rect x="30" y="10" width="12" height="6" fill="blue"/></svg>`, 256, 128, [2]int{100, 50}, isColor(blue)},
		"display size on the root":                {`<svg viewBox="0 0 10 10" width="800" height="800"><circle cx="5" cy="5" r="5" fill="#0f0"/></svg>`, 256, 256, [2]int{128, 128}, isColor(green)},
		"percent size and a rotation":             {`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="100%" height="100%" fill="#fff"/><path d="M12 2 2 22h20z" fill="#000" transform="rotate(180 12 12)"/></svg>`, 256, 256, [2]int{128, 128}, isColor(black)},
		"percent size, outside the rotated shape": {`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="100%" height="100%" fill="#fff"/><path d="M12 2 2 22h20z" fill="#000" transform="rotate(180 12 12)"/></svg>`, 256, 256, [2]int{10, 250}, isColor(white)},
		"gradient with percent offsets":           {`<svg viewBox="0 0 10 10"><defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#f00"/><stop offset="100%" stop-color="#00f"/></linearGradient></defs><rect width="10" height="10" fill="url(#g)"/></svg>`, 256, 256, [2]int{250, 128}, func(p color.NRGBA) bool { return p.B > p.R && p.A == 255 }},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := LogoImage([]byte(c.svg))
			if err != nil {
				t.Fatal(err)
			}
			img := decodeLogo(t, data, c.width, c.height)
			if pixel := color.NRGBAModel.Convert(img.At(c.at[0], c.at[1])).(color.NRGBA); !c.want(pixel) {
				t.Fatalf("pixel %v = %v", c.at, pixel)
			}
		})
	}
}

// TestStaticLogoDashed: ordinary dashed and dotted strokes render, with
// their gaps, within the dash bound.
func TestStaticLogoDashed(t *testing.T) {
	for name, svg := range map[string]string{
		"dashed border": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect x="10" y="10" width="80" height="80" fill="none" stroke="#000" stroke-width="4" stroke-dasharray="8 4"/></svg>`,
		"dotted border": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect x="10" y="10" width="80" height="80" fill="none" stroke="#000" stroke-width="4" stroke-linecap="round" stroke-dasharray="0 6"/></svg>`,
		"offset dashes": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><path d="M10 10H90V90H10z" fill="none" stroke="#000" stroke-width="4" stroke-dasharray="6, 3" stroke-dashoffset="2"/></svg>`,
		"zigzag":        zigzagLogo(100, 40, 4, `fill="none" stroke="#000" stroke-width="4" stroke-dasharray="1"`),
	} {
		t.Run(name, func(t *testing.T) {
			var (
				data []byte
				err  error
			)
			took := quickest(logoRenderBudget/2, func() { data, _, err = logoWithin(t, svg, 5*time.Second) })
			if err != nil {
				t.Fatal(err)
			}
			if took > logoRenderBudget/2 {
				t.Errorf("took %s", took)
			}
			img := decodeLogo(t, data, 256, 256)
			// Along the top edge of each border, 10 units in from the
			// top at 4 units wide, dashes and gaps alternate; the
			// zigzag's diagonal stroke is checked for having drawn
			// anything at all.
			region := image.Rect(40, 22, 221, 30)
			if name == "zigzag" {
				region = img.Bounds()
			}
			var opaque, transparent int
			for y := region.Min.Y; y < region.Max.Y; y++ {
				for x := region.Min.X; x < region.Max.X; x++ {
					if color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA).A > 0 {
						opaque++
					} else {
						transparent++
					}
				}
			}
			if opaque == 0 || transparent == 0 {
				t.Fatalf("%d opaque and %d clear pixels along the stroke", opaque, transparent)
			}
		})
	}
}

func TestStaticLogoLimits(t *testing.T) {
	for name, data := range map[string]string{
		"incomplete": "<svg>", "missing viewport": "<svg/>", "other document": "<note/>",
		"unsupported element": `<svg width="10" height="10"><text>Hello</text></svg>`,
		"external reference":  `<svg width="10" height="10"><rect fill="url(https://example.org/palette)" width="4" height="3"/></svg>`,
		"geometry":            `<svg width="40000" height="1"/>`,
		"complexity":          "<svg>" + strings.Repeat("<g/>", 513) + "</svg>",
		"input size":          strings.Repeat(" ", maxSVGLogoBytes) + sampleLogo,
		// Geometry relative to the viewBox: as written, and as drawn.
		"coordinates beyond the viewBox":         hostileDashedLogo,
		"coordinates far from a shifted viewBox": `<svg viewBox="80 20 10 5"><rect x="400" y="20" width="10" height="5" fill="red"/></svg>`,
		"length beyond the viewBox":              `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="41" fill="red"/></svg>`,
		"dashes finer than the viewBox allows":   `<svg viewBox="0 0 100 100"><path d="M0 50H100" fill="none" stroke="#000" stroke-dasharray="0.1"/></svg>`,
		"negative dash":                          `<svg viewBox="0 0 100 100"><path d="M0 50H100" fill="none" stroke="#000" stroke-dasharray="-1 4"/></svg>`,
		"translated out of the viewBox":          `<svg viewBox="0 0 10 10"><rect width="10" height="10" transform="translate(100 0)" fill="red"/></svg>`,
		"scaled out of the viewBox":              `<svg viewBox="0 0 10 10"><rect width="10" height="10" transform="scale(100)" fill="red"/></svg>`,
		"relative path out of the viewBox":       `<svg viewBox="0 0 10 10"><path d="M0 0l30 0l30 0l30 0" fill="none" stroke="#000"/></svg>`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := logoWithin(t, data, 5*time.Second); err == nil {
				t.Fatal("accepted unsupported logo")
			}
		})
	}
}

// TestStaticLogoHostileGeometryRefusedQuickly: SVGs whose drawn length,
// not their size, once kept the renderer busy for minutes to hours are
// refused at once — from LogoImage, and from an issuer's metadata on
// the way to an Offer.
func TestStaticLogoHostileGeometryRefusedQuickly(t *testing.T) {
	cases := map[string]string{
		"one segment across the range":    hostileDashedLogo,
		"three segments across the range": zigzagLogo(1, 32768, 4, fineDashes),
		"finely dashed, 400 points":       zigzagLogo(100, 50, 400, fineDashes),
		"finely dashed, 4000 points":      zigzagLogo(100, 50, 4000, fineDashes),
	}
	for _, extent := range []float64{32.768, 327.68, 3276.8} {
		cases[fmt.Sprintf("dashed line across ±%g", extent)] = fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M-%g 0H%g" fill="none" stroke="#000" stroke-dasharray="0.02"/></svg>`, extent, extent)
	}
	for name, svg := range cases {
		t.Run(name, func(t *testing.T) {
			var (
				data []byte
				err  error
			)
			took := quickest(logoRenderBudget/2, func() { data, _, err = logoWithin(t, svg, 5*time.Second) })
			if err == nil {
				t.Fatalf("rendered %d bytes in %s", len(data), took)
			}
			if took > logoRenderBudget/2 {
				t.Errorf("refused only after %s", took)
			}
		})
	}
	t.Run("in issuer metadata", func(t *testing.T) {
		uri := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(zigzagLogo(1, 32768, 4, fineDashes)))
		meta := oid4vci.Metadata{
			CredentialConfigurationsSupported: map[string]oid4vci.CredentialConfigurationMetadata{"pid": {Format: "dc+sd-jwt"}},
			Display:                           []oid4vci.Display{{Name: "Issuer", Logo: &oid4vci.Logo{URI: uri}}},
		}
		var d Display
		took := quickest(logoRenderBudget/2, func() {
			done := make(chan Display, 1)
			go func() { done <- displayFor(meta, "pid", nil) }()
			select {
			case d = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("displayFor still rendering the issuer's logo after 5s")
			}
		})
		if d.IssuerLogo != nil {
			t.Fatalf("issuer logo %q kept", d.IssuerLogo.URI)
		}
		if took > logoRenderBudget/2 {
			t.Errorf("dropped only after %s", took)
		}
		if d.IssuerName != "Issuer" {
			t.Errorf("issuer name %q", d.IssuerName)
		}
	})
}

// TestStaticLogoRenderBudget: a logo within every textual bound whose
// drawing is still too much work — 4000 dashed segments the length of
// the viewBox — is given up within the budget, as no logo, rather than
// drawn however long it takes.
func TestStaticLogoRenderBudget(t *testing.T) {
	svg := zigzagLogo(100, 50, 4000, `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.4"`)
	if err := validateSVG([]byte(svg)); err != nil {
		t.Fatalf("validateSVG refused the logo, so the renderer is never reached: %v", err)
	}
	var (
		data []byte
		err  error
	)
	// The caller's wait is the budget plus its scheduling, generous
	// here for a loaded test machine.
	took := quickest(2*logoRenderBudget, func() { data, _, err = logoWithin(t, svg, 5*time.Second) })
	if err == nil {
		t.Fatalf("rendered %d bytes in %s", len(data), took)
	}
	if took > 2*logoRenderBudget {
		t.Errorf("gave up only after %s", took)
	}
	t.Logf("gave up after %s: %v", took, err)
}
