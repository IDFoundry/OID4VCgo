package svglogo

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"strings"
	"testing"
	"time"

	"golang.org/x/image/math/fixed"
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

// renderWithin is Render(svg), failing the test if it hasn't returned
// after patience rather than hanging the suite.
func renderWithin(t *testing.T, svg string, patience time.Duration) ([]byte, error) {
	t.Helper()
	type result struct {
		png []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		png, err := Render([]byte(svg))
		done <- result{png, err}
	}()
	select {
	case r := <-done:
		return r.png, r.err
	case <-time.After(patience):
		t.Fatalf("Render still running after %s (%d bytes)", patience, len(svg))
		return nil, nil
	}
}

// quickest runs f, and again, twice at most, while it took longer than
// limit, and returns how long the quickest run took. These tests bound
// by the clock how long a logo may take, with room over what the work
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

func TestRender(t *testing.T) {
	data, err := Render([]byte(sampleLogo))
	if err != nil {
		t.Fatal(err)
	}
	img := decodeLogo(t, data, 256, 128)
	if pixel := color.NRGBAModel.Convert(img.At(100, 50)); pixel != (color.NRGBA{R: 0x12, G: 0x34, B: 0x56, A: 255}) {
		t.Fatalf("pixel %v", pixel)
	}
}

func TestRenderShiftedViewport(t *testing.T) {
	logo := `<svg viewBox="80 20 10 5"><rect x="80" y="20" width="10" height="5" fill="red"/></svg>`
	data, err := Render([]byte(logo))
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

// TestRenderOrdinary: logos as design tools write them — the
// mobile libraries' own fixture, a display size on the root, a
// transform, percentages, a gradient — render within the bounds.
func TestRenderOrdinary(t *testing.T) {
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
			data, err := Render([]byte(c.svg))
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

// TestRenderDashed: ordinary dashed and dotted strokes render, with
// their gaps, within the dash bound.
func TestRenderDashed(t *testing.T) {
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
			took := quickest(renderBudget/2, func() { data, err = renderWithin(t, svg, 5*time.Second) })
			if err != nil {
				t.Fatal(err)
			}
			if took > renderBudget/2 {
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

func TestRenderLimits(t *testing.T) {
	for name, data := range map[string]string{
		"incomplete": "<svg>", "missing viewport": "<svg/>", "other document": "<note/>",
		"unsupported element": `<svg width="10" height="10"><text>Hello</text></svg>`,
		"external reference":  `<svg width="10" height="10"><rect fill="url(https://example.org/palette)" width="4" height="3"/></svg>`,
		"geometry":            `<svg width="40000" height="1"/>`,
		"complexity":          `<svg viewBox="0 0 10 10">` + strings.Repeat("<g/>", 512) + "</svg>",
		"input size":          strings.Repeat(" ", maxBytes) + sampleLogo,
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
			if _, err := renderWithin(t, data, 5*time.Second); err == nil {
				t.Fatal("accepted unsupported logo")
			}
		})
	}
}

// TestValidateBounds: the bounds Render's documentation gives, each met
// and each exceeded by one.
func TestValidateBounds(t *testing.T) {
	const root = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">`
	// count elements, the root among them.
	elements := func(count int) string { return root + strings.Repeat("<g/>", count-1) + "</svg>" }
	// Elements nested depth deep, the root among them.
	nested := func(depth int) string {
		return root + strings.Repeat("<g>", depth-1) + strings.Repeat("</g>", depth-1) + "</svg>"
	}
	// count numbers, the viewBox's four among them.
	numbers := func(count int) string {
		return root + `<polyline points="` + strings.Repeat("1 ", count-4) + `"/></svg>`
	}
	sized := func(size int) string {
		svg := root + "</svg>"
		return svg + strings.Repeat(" ", size-len(svg))
	}
	magnitude := func(n int) string { return fmt.Sprintf(`<svg viewBox="0 0 %d %d"/>`, n, n) }
	for name, c := range map[string]struct{ within, beyond string }{
		"512 elements":           {elements(512), elements(513)},
		"24 deep":                {nested(24), nested(25)},
		"8192 numbers":           {numbers(8192), numbers(8193)},
		"64 KiB":                 {sized(64 << 10), sized(64<<10 + 1)},
		"a magnitude of 32768":   {magnitude(32768), magnitude(32769)},
		"four times the reach":   {root + `<circle r="40"/></svg>`, root + `<circle r="40.5"/></svg>`},
		"a dash 1/256 the reach": {`<svg viewBox="0 0 256 256"><path stroke-dasharray="1"/></svg>`, `<svg viewBox="0 0 256 256"><path stroke-dasharray="0.99"/></svg>`},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validate([]byte(c.within)); err != nil {
				t.Errorf("at the bound: %v", err)
			}
			if err := validate([]byte(c.beyond)); err == nil {
				t.Error("accepted over the bound")
			}
		})
	}
}

// TestRenderHostileGeometryRefusedQuickly: SVGs whose drawn length,
// not their size, once kept the renderer busy for minutes to hours are
// refused at once.
func TestRenderHostileGeometryRefusedQuickly(t *testing.T) {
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
			took := quickest(renderBudget/2, func() { data, err = renderWithin(t, svg, 5*time.Second) })
			if err == nil {
				t.Fatalf("rendered %d bytes in %s", len(data), took)
			}
			if took > renderBudget/2 {
				t.Errorf("refused only after %s", took)
			}
		})
	}
}

// TestRenderBudget: a logo within every textual bound whose
// drawing is still too much work — 4000 dashed segments the length of
// the viewBox — is given up within the budget, as no logo, rather than
// drawn however long it takes.
func TestRenderBudget(t *testing.T) {
	svg := zigzagLogo(100, 50, 4000, `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.4"`)
	if err := validate([]byte(svg)); err != nil {
		t.Fatalf("validate refused the logo, so the renderer is never reached: %v", err)
	}
	var (
		data []byte
		err  error
	)
	// The caller's wait is the budget plus its scheduling, generous
	// here for a loaded test machine.
	took := quickest(2*renderBudget, func() { data, err = renderWithin(t, svg, 5*time.Second) })
	if err == nil {
		t.Fatalf("rendered %d bytes in %s", len(data), took)
	}
	if took > 2*renderBudget {
		t.Errorf("gave up only after %s", took)
	}
	t.Logf("gave up after %s: %v", took, err)
}

// TestRenderReasons: which bound each hostile logo meets, and that
// the ordinary ones meet none.
func TestRenderReasons(t *testing.T) {
	for name, c := range map[string]struct {
		svg  string
		want error
	}{
		"coordinates beyond the viewBox":   {hostileDashedLogo, errGeometry},
		"length beyond the viewBox":        {`<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="41" fill="red"/></svg>`, errGeometry},
		"dashes finer than the viewBox":    {`<svg viewBox="0 0 100 100"><path d="M0 50H100" fill="none" stroke="#000" stroke-dasharray="0.1"/></svg>`, errDashes},
		"drawn out of the viewBox":         {`<svg viewBox="0 0 10 10"><rect width="10" height="10" transform="scale(100)" fill="red"/></svg>`, errGeometry},
		"relative path out of the viewBox": {`<svg viewBox="0 0 10 10"><path d="M0 0l30 0l30 0l30 0" fill="none" stroke="#000"/></svg>`, errGeometry},
		"too much drawing":                 {zigzagLogo(100, 50, 4000, `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.4"`), errBudget},
		"a length at the bound":            {`<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="40" fill="red"/></svg>`, nil},
		"a dash at the bound":              {`<svg viewBox="0 0 256 256"><path d="M0 128H256" fill="none" stroke="#000" stroke-dasharray="1 0"/></svg>`, nil},
		"a dotted stroke":                  {`<svg viewBox="0 0 100 100"><path d="M0 50H100" fill="none" stroke="#000" stroke-width="4" stroke-linecap="round" stroke-dasharray="0 8"/></svg>`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := render([]byte(c.svg), renderBudget)
			if !errors.Is(err, c.want) {
				t.Fatalf("render: %v, want %v", err, c.want)
			}
		})
	}
}

// TestRenderBudgetIsTheCallersWait: the caller gets its answer at
// its budget, not when the rasterizer is done; and a drawing past its
// deadline stops itself at its next bounds check rather than running
// on after the caller has given up.
func TestRenderBudgetIsTheCallersWait(t *testing.T) {
	svg := []byte(zigzagLogo(100, 50, 4000, `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.4"`))
	var err error
	took := quickest(renderBudget/2, func() { _, err = render(svg, 20*time.Millisecond) })
	if !errors.Is(err, errBudget) || took > renderBudget/2 {
		t.Fatalf("render on a 20ms budget: %v after %s", err, took)
	}
	took = quickest(renderBudget/2, func() { _, err = draw(svg, time.Now().Add(-time.Second)) })
	if !errors.Is(err, errBudget) || took > renderBudget/2 {
		t.Fatalf("draw past its deadline: %v after %s", err, took)
	}
}

// TestWithinGivesUpAtTheBudget: the caller has its answer at the
// budget while the work is still running, and the work's own answer
// when that comes first.
func TestWithinGivesUpAtTheBudget(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	told := make(chan time.Time, 1)
	start := time.Now()
	out, err := within(20*time.Millisecond, func(deadline time.Time) ([]byte, error) {
		told <- deadline
		<-release
		return []byte("late"), nil
	})
	if took := time.Since(start); !errors.Is(err, errBudget) || out != nil || took > renderBudget {
		t.Fatalf("work that never returns: %q, %v after %s", out, err, took)
	}
	if ahead := (<-told).Sub(start); ahead < 20*time.Millisecond || ahead > renderBudget {
		t.Errorf("the work was told a deadline %s ahead, on a 20ms budget", ahead)
	}
	refusal := errors.New("refused")
	if out, err := within(renderBudget, func(time.Time) ([]byte, error) { return []byte("drawn"), nil }); err != nil || string(out) != "drawn" {
		t.Errorf("work that returns: %q, %v", out, err)
	}
	if _, err := within(renderBudget, func(time.Time) ([]byte, error) { return nil, refusal }); !errors.Is(err, refusal) {
		t.Errorf("work that fails: %v", err)
	}
}

// TestStoppedDrawing: a drawing the scanner stopped has the scanner's
// error, and one the rasterizer panicked in has an error of its own
// rather than ending the process.
func TestStoppedDrawing(t *testing.T) {
	if err := stopped(nil); err != nil {
		t.Errorf("no panic: %v", err)
	}
	for _, want := range []error{errBudget, errGeometry} {
		if err := stopped(abort{want}); !errors.Is(err, want) {
			t.Errorf("the scanner's stop with %v: %v", want, err)
		}
	}
	for _, r := range []any{"index out of range", errors.New("nil pointer dereference"), 42} {
		if err := stopped(r); err == nil || errors.Is(err, errBudget) || errors.Is(err, errGeometry) {
			t.Errorf("a panic with %v: %v", r, err)
		}
	}
}

// TestBoundedScannerStops: the scanner stops a drawing at a point out
// of its reach, at its first check past the deadline (every 4096
// edges), and at maxEdges, each without the others.
func TestBoundedScannerStops(t *testing.T) {
	// admitted is how many times the scanner took p before it stopped
	// the drawing, in at most attempts, and the error it stopped with.
	admitted := func(s *boundedScanner, p fixed.Point26_6, attempts int) (count int, err error) {
		defer func() {
			if r, ok := recover().(abort); ok {
				err = r.err
			}
		}()
		for count < attempts {
			s.admit(p)
			count++
		}
		return count, nil
	}
	scanner := func(deadline time.Time) *boundedScanner {
		return &boundedScanner{deadline: deadline, min: fixed.I(-100), max: fixed.P(300, 200)}
	}
	inside, later, earlier := fixed.P(10, 10), time.Now().Add(time.Hour), time.Now().Add(-time.Hour)

	if count, err := admitted(scanner(later), inside, maxEdges+10); count != maxEdges || !errors.Is(err, errBudget) {
		t.Errorf("within reach and time: stopped after %d edges with %v, want %d and errBudget", count, err, maxEdges)
	}
	if count, err := admitted(scanner(earlier), inside, maxEdges+10); count != 4095 || !errors.Is(err, errBudget) {
		t.Errorf("past the deadline: stopped after %d edges with %v, want 4095 and errBudget", count, err)
	}
	for name, p := range map[string]fixed.Point26_6{
		"left": fixed.P(-101, 10), "above": fixed.P(10, -101), "right": fixed.P(301, 10), "below": fixed.P(10, 201),
	} {
		if count, err := admitted(scanner(later), p, 10); count != 0 || !errors.Is(err, errGeometry) {
			t.Errorf("a point %s of the reach: stopped after %d edges with %v, want 0 and errGeometry", name, count, err)
		}
	}
	for name, p := range map[string]fixed.Point26_6{
		"top left": fixed.P(-100, -100), "bottom right": fixed.P(300, 200),
	} {
		if count, err := admitted(scanner(later), p, 10); count != 10 || err != nil {
			t.Errorf("the %s corner of the reach: stopped after %d edges with %v", name, count, err)
		}
	}
}
