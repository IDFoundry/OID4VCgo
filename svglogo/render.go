package svglogo

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
	"math"
	"time"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
	"golang.org/x/image/math/fixed"
)

// logoPixels is the longer side of a drawn logo.
const logoPixels = 256

// The bounds on a static SVG logo, besides its size (maxBytes) and its
// element and number counts (limits). They're relative to the viewBox's
// reach — how far it extends from the origin, max(|x|+w, |y|+h), its
// longer side for a viewBox at the origin — because the renderer scales
// the viewBox to logoPixels: in a 1×1 viewBox a coordinate of 32768 is
// millions of pixels away, and a stroke dashed every hundredth of a
// unit makes the rasterizer take a billion steps.
const (
	// maxMagnitude bounds every number as written.
	maxMagnitude = 32768
	// reachFactor bounds a coordinate or length (lengthAttribute) to
	// this many times the viewBox's reach, and a drawn point, after
	// transforms, to this many logo sides outside the logo.
	reachFactor = 4
	// minDashFraction: a stroke-dasharray entry is zero or at least
	// this fraction of the viewBox's reach.
	minDashFraction = 256
	// maxEdges bounds the edges one logo may hand the rasterizer, and
	// so the work and memory drawing it takes.
	maxEdges = 1 << 21
	// renderBudget is the wall-clock time drawing one logo may take.
	renderBudget = time.Second
)

var (
	errGeometry = errors.New("svglogo: SVG logo geometry exceeds limits")
	errDashes   = errors.New("svglogo: SVG logo dash pattern is too fine")
	errBudget   = errors.New("svglogo: SVG logo rendering exceeded its budget")
)

// Render draws svg, a static SVG, as a PNG whose longer side is 256
// pixels. It uses only the bytes it is given: an SVG that refers to
// anything outside itself is refused.
//
// An SVG is accepted only within bounds, since its bytes are whoever
// wrote the issuer's metadata: at most 64 KiB, 512 elements nested 24
// deep and 8192 numbers, each at most 32768 in magnitude, of the
// supported static elements and attributes. Its geometry must stay
// near its viewBox: no coordinate or length may exceed four times the
// viewBox's reach (how far it extends from the origin, max(|x|+w,
// |y|+h)), nothing may be drawn, after transforms, more than four
// logo sides outside the logo, and each stroke-dasharray entry is zero
// or at least 1/256 of that reach. Drawing has a budget of one second
// and about two million edges, since the rasterizer's work grows with
// the drawn length, not the file's size. An SVG outside any of these
// bounds is an error, and so is one that isn't a static SVG at all.
//
// Render doesn't panic on what it is given, and returns within its
// budget: it is safe to call on an issuer's bytes as they arrive.
func Render(svg []byte) ([]byte, error) {
	return render(svg, renderBudget)
}

// render validates and draws data within budget. The rasterizer can't
// be interrupted, so the caller gives up at the budget (within), and
// the drawing stops itself soon after (boundedScanner) rather than
// running on.
func render(data []byte, budget time.Duration) ([]byte, error) {
	if err := validate(data); err != nil {
		return nil, err
	}
	return within(budget, func(deadline time.Time) ([]byte, error) { return draw(data, deadline) })
}

// within is what work returns, or errBudget once budget has passed,
// whether or not work has returned by then: work runs on a goroutine
// of its own, and is told its deadline so that it can stop itself.
func within(budget time.Duration, work func(deadline time.Time) ([]byte, error)) ([]byte, error) {
	type result struct {
		png []byte
		err error
	}
	done := make(chan result, 1)
	deadline := time.Now().Add(budget)
	go func() {
		png, err := work(deadline)
		done <- result{png, err}
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.png, r.err
	case <-timer.C:
		return nil, errBudget
	}
}

// draw draws data, a validated static SVG, as a PNG, giving up at
// deadline.
func draw(data []byte, deadline time.Time) (out []byte, err error) {
	defer func() {
		if stop := stopped(recover()); stop != nil {
			out, err = nil, stop
		}
	}()
	icon, err := oksvg.ReadIconStream(bytes.NewReader(data), oksvg.StrictErrorMode)
	if err != nil {
		return nil, fmt.Errorf("svglogo: SVG logo: %w", err)
	}
	w, h := icon.ViewBox.W, icon.ViewBox.H
	if !(w >= 1 && h >= 1 && w <= maxMagnitude && h <= maxMagnitude) {
		return nil, errors.New("svglogo: invalid SVG logo viewport")
	}
	scale := float64(logoPixels) / max(w, h)
	width, height := max(1, int(math.Round(w*scale))), max(1, int(math.Round(h*scale)))
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	icon.Transform = rasterx.Identity.Scale(float64(width)/w, float64(height)/h).Translate(-icon.ViewBox.X, -icon.ViewBox.Y)
	scanner := &boundedScanner{
		Scanner:  rasterx.NewScannerGV(width, height, dst, dst.Bounds()),
		deadline: deadline,
		min:      fixed.I(-reachFactor * logoPixels),
		max:      fixed.P(width+reachFactor*logoPixels, height+reachFactor*logoPixels),
	}
	icon.Draw(rasterx.NewDasher(width, height, scanner), 1)
	var b bytes.Buffer
	if err := png.Encode(&b, dst); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// stopped is the error of a drawing that ended in the panic r, nil
// when there was none: boundedScanner stops a drawing by panicking
// (abort), and a malformed path from untrusted metadata must not end
// the wallet process if the rasterizer panics on it.
func stopped(r any) error {
	switch r := r.(type) {
	case nil:
		return nil
	case abort:
		return r.err
	default:
		return errors.New("svglogo: invalid SVG logo geometry")
	}
}

// boundedScanner is the rasterizer's scanner with the bounds the
// validator can't check on the text: it stops the drawing at a point
// more than reachFactor logo sides outside the logo (where a
// transform, a relative path command or a far viewBox origin can put
// geometry whose numbers passed), at maxEdges, and past the deadline.
// rasterx can't be interrupted otherwise, so each stops it with an
// abort panic, which draw recovers (stopped).
type boundedScanner struct {
	rasterx.Scanner
	deadline time.Time
	min      fixed.Int26_6
	max      fixed.Point26_6
	edges    int
}

type abort struct{ err error }

func (s *boundedScanner) Start(a fixed.Point26_6) {
	s.admit(a)
	s.Scanner.Start(a)
}

func (s *boundedScanner) Line(b fixed.Point26_6) {
	s.admit(b)
	s.Scanner.Line(b)
}

func (s *boundedScanner) admit(p fixed.Point26_6) {
	if p.X < s.min || p.Y < s.min || p.X > s.max.X || p.Y > s.max.Y {
		panic(abort{errGeometry})
	}
	s.edges++
	if s.edges > maxEdges || (s.edges%4096 == 0 && time.Now().After(s.deadline)) {
		panic(abort{errBudget})
	}
}
