package walletflow

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
	"golang.org/x/image/math/fixed"
)

const maxSVGLogoBytes = 64 << 10
const logoPixels = 256

// The bounds on a static SVG logo, besides its size (maxSVGLogoBytes)
// and its element and number counts (svgLimits). They're relative to
// the viewBox's reach — how far it extends from the origin,
// max(|x|+w, |y|+h), its longer side for a viewBox at the origin —
// because the renderer scales the viewBox to logoPixels: in a 1×1
// viewBox a coordinate of 32768 is millions of pixels away, and a
// stroke dashed every hundredth of a unit makes the rasterizer take a
// billion steps.
const (
	// svgMaxMagnitude bounds every number as written.
	svgMaxMagnitude = 32768
	// svgReachFactor bounds a coordinate or length (lengthAttribute) to
	// this many times the viewBox's reach, and a drawn point, after
	// transforms, to this many logo sides outside the logo.
	svgReachFactor = 4
	// svgMinDashFraction: a stroke-dasharray entry is zero or at least
	// this fraction of the viewBox's reach.
	svgMinDashFraction = 256
	// maxLogoEdges bounds the edges one logo may hand the rasterizer,
	// and so the work and memory drawing it takes.
	maxLogoEdges = 1 << 21
	// logoRenderBudget is the wall-clock time drawing one logo may take.
	logoRenderBudget = time.Second
)

var (
	errSVGLogoGeometry = errors.New("walletflow: SVG logo geometry exceeds limits")
	errSVGLogoDashes   = errors.New("walletflow: SVG logo dash pattern is too fine")
	errSVGLogoBudget   = errors.New("walletflow: SVG logo rendering exceeded its budget")
)

// LogoImage prepares downloaded issuer metadata images for an image-only
// viewer. Recognized raster images pass through for the platform's bounded
// decoder. Static SVG is drawn into a PNG with a maximum side of 256 pixels.
// The renderer uses only the supplied bytes and accepts no external resources.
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
// bounds is an error, and a metadata logo outside them is dropped, as
// one in an unsupported format is.
func LogoImage(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > 512<<10 {
		return nil, errors.New("walletflow: invalid logo size")
	}
	switch http.DetectContentType(data) {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/x-icon":
		return data, nil
	}
	// TIFF and ISO Base Media File Format images (such as HEIF and AVIF)
	// are passed to the same bounded native decoder used for the other rasters.
	if bytes.HasPrefix(data, []byte("II\x2a\x00")) || bytes.HasPrefix(data, []byte("MM\x00\x2a")) || isoLogo(data) {
		return data, nil
	}
	return rasterLogo(data)
}

func isoLogo(data []byte) bool {
	if len(data) < 16 || string(data[4:8]) != "ftyp" {
		return false
	}
	size := binary.BigEndian.Uint32(data)
	if size < 16 || uint64(size) > uint64(len(data)) {
		return false
	}
	switch string(data[8:12]) {
	case "heic", "heix", "hevc", "hevx", "heim", "heis", "hevm", "hevs", "mif1", "msf1", "avif", "avis":
		return true
	}
	return false
}

func svgLogoURI(opaque string) (string, error) {
	meta, body, ok := strings.Cut(opaque, ",")
	if !ok || len(body) > 3*maxSVGLogoBytes {
		return "", errors.New("walletflow: invalid SVG logo data URI")
	}
	base64Data := strings.HasSuffix(strings.ToLower(meta), ";base64")
	if base64Data {
		meta = meta[:len(meta)-len(";base64")]
	}
	kind, _, err := mime.ParseMediaType(meta)
	if err != nil || kind != "image/svg+xml" {
		return "", errors.New("walletflow: invalid SVG logo type")
	}
	unescaped, err := url.PathUnescape(body)
	if err != nil {
		return "", err
	}
	data := []byte(unescaped)
	if base64Data {
		data, err = base64.StdEncoding.DecodeString(unescaped)
		if err != nil {
			return "", err
		}
	}
	img, err := rasterLogo(data)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(img), nil
}

// The stroke attributes whose numbers are lengths (lengthAttribute).
const (
	svgStrokeWidth      = "stroke-width"
	svgStrokeDasharray  = "stroke-dasharray"
	svgStrokeDashoffset = "stroke-dashoffset"
)

var svgNumber = regexp.MustCompile(`[-+]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?`)
var localPaint = regexp.MustCompile(`^url\(#[a-zA-Z_][a-zA-Z0-9._-]*\)$`)

func staticElement(name string) bool {
	switch name {
	case "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "title", "desc", "defs", "linearGradient", "radialGradient", "stop":
		return true
	}
	return false
}

func staticAttribute(a xml.Attr) bool {
	if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
		return true
	}
	if a.Name.Space != "" {
		return false
	}
	switch a.Name.Local {
	case "id", "version", "viewBox", "width", "height", "preserveAspectRatio", "d", "points",
		"x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy", "offset",
		"fill", "fill-opacity", "fill-rule", "opacity", "stroke", svgStrokeWidth, "stroke-opacity",
		"stroke-linecap", "stroke-linejoin", "stroke-miterlimit", svgStrokeDasharray, svgStrokeDashoffset,
		"stop-color", "stop-opacity", "gradientUnits", "spreadMethod", "transform", "gradientTransform":
		return !strings.Contains(strings.ToLower(a.Value), "url(") || localPaint.MatchString(a.Value)
	}
	return false
}

func geometryAttribute(name string) bool {
	switch name {
	case "viewBox", "width", "height", "d", "points", "x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy", "offset",
		"fill-opacity", "opacity", svgStrokeWidth, "stroke-opacity", "stroke-miterlimit", svgStrokeDasharray, svgStrokeDashoffset, "stop-opacity", "transform", "gradientTransform":
		return true
	}
	return false
}

// lengthAttribute is whether name's numbers are coordinates or lengths
// in user units, which svgReachFactor bounds relative to the viewBox.
// A transform's are bounded by what it draws (boundedScanner) instead,
// since an angle or a scale factor isn't a length; nor are an opacity,
// a gradient offset or a miter limit.
func lengthAttribute(name string) bool {
	switch name {
	case "width", "height", "d", "points", "x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy",
		svgStrokeWidth, svgStrokeDasharray, svgStrokeDashoffset:
		return true
	}
	return false
}

// viewportReach is the reach of the root element's viewBox, or of its
// width and height when it has none, as oksvg sizes the logo.
func viewportReach(attrs []xml.Attr) float64 {
	var width, height float64
	for _, a := range attrs {
		values := svgNumber.FindAllString(a.Value, -1)
		switch a.Name.Local {
		case "viewBox":
			if len(values) == 4 {
				x, _ := strconv.ParseFloat(values[0], 64)
				y, _ := strconv.ParseFloat(values[1], 64)
				w, _ := strconv.ParseFloat(values[2], 64)
				h, _ := strconv.ParseFloat(values[3], 64)
				return max(math.Abs(x)+math.Abs(w), math.Abs(y)+math.Abs(h))
			}
		case "width":
			if len(values) == 1 {
				width, _ = strconv.ParseFloat(values[0], 64)
			}
		case "height":
			if len(values) == 1 {
				height, _ = strconv.ParseFloat(values[0], 64)
			}
		}
	}
	return max(math.Abs(width), math.Abs(height))
}

type svgLimits struct {
	depth, elements, numbers int
	reach                    float64
}

func (s *svgLimits) start(el xml.StartElement) error {
	if s.depth == 0 && (s.elements != 0 || el.Name.Local != "svg") {
		return errors.New("walletflow: expected one SVG root")
	}
	s.depth++
	s.elements++
	if s.depth > 24 || s.elements > 512 || (el.Name.Space != "" && el.Name.Space != "http://www.w3.org/2000/svg") || !staticElement(el.Name.Local) {
		return errors.New("walletflow: unsupported SVG logo element or complexity")
	}
	root := s.depth == 1
	if root {
		s.reach = viewportReach(el.Attr)
	}
	for _, a := range el.Attr {
		if !staticAttribute(a) {
			return errors.New("walletflow: unsupported SVG logo attribute")
		}
		if !geometryAttribute(a.Name.Local) {
			continue
		}
		// The root's width and height size the logo when it has no
		// viewBox and are its display size when it has: not lengths in
		// its units.
		displaySize := root && (a.Name.Local == "width" || a.Name.Local == "height")
		relative := lengthAttribute(a.Name.Local) && !displaySize
		for _, m := range svgNumber.FindAllStringIndex(a.Value, -1) {
			n, err := strconv.ParseFloat(a.Value[m[0]:m[1]], 64)
			s.numbers++
			if err != nil || math.Abs(n) > svgMaxMagnitude || s.numbers > 8192 {
				return errSVGLogoGeometry
			}
			if !relative {
				continue
			}
			// A percentage is of the viewport, so it's bounded in its
			// own unit.
			limit := svgReachFactor * s.reach
			if m[1] < len(a.Value) && a.Value[m[1]] == '%' {
				limit = svgReachFactor * 100
			}
			if math.Abs(n) > limit {
				return errSVGLogoGeometry
			}
			if a.Name.Local == svgStrokeDasharray && n != 0 && n < s.reach/svgMinDashFraction {
				return errSVGLogoDashes
			}
		}
	}
	return nil
}

func validateSVG(data []byte) error {
	if len(data) == 0 || len(data) > maxSVGLogoBytes {
		return errors.New("walletflow: SVG logo exceeds size limit")
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var limits svgLimits
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch el := token.(type) {
		case xml.StartElement:
			if err := limits.start(el); err != nil {
				return err
			}
		case xml.EndElement:
			limits.depth--
		case xml.ProcInst:
			if el.Target != "xml" || limits.elements != 0 {
				return errors.New("walletflow: unsupported SVG processing instruction")
			}
		case xml.Directive:
			return errors.New("walletflow: SVG declarations are unsupported")
		case xml.CharData:
			if limits.depth == 0 && len(bytes.TrimSpace(el)) != 0 {
				return errors.New("walletflow: content outside SVG")
			}
		}
	}
	if limits.elements == 0 || limits.depth != 0 {
		return errors.New("walletflow: incomplete SVG logo")
	}
	return nil
}

// rasterLogo is data, a static SVG, drawn as a PNG, within
// logoRenderBudget.
func rasterLogo(data []byte) ([]byte, error) {
	return renderLogo(data, logoRenderBudget)
}

// renderLogo validates and draws data within budget. The rasterizer
// can't be interrupted, so the drawing runs on its own goroutine: the
// caller gives up at the budget (errSVGLogoBudget), and the drawing
// stops itself soon after (boundedScanner) rather than running on.
func renderLogo(data []byte, budget time.Duration) ([]byte, error) {
	if err := validateSVG(data); err != nil {
		return nil, err
	}
	type result struct {
		png []byte
		err error
	}
	done := make(chan result, 1)
	deadline := time.Now().Add(budget)
	go func() {
		png, err := drawLogo(data, deadline)
		done <- result{png, err}
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.png, r.err
	case <-timer.C:
		return nil, errSVGLogoBudget
	}
}

// drawLogo draws data, a validated static SVG, as a PNG, giving up at
// deadline.
func drawLogo(data []byte, deadline time.Time) (out []byte, err error) {
	// A malformed path from untrusted metadata must not end the wallet
	// process, and boundedScanner stops a drawing by panicking.
	defer func() {
		switch r := recover().(type) {
		case nil:
		case logoAbort:
			out, err = nil, r.err
		default:
			out, err = nil, errors.New("walletflow: invalid SVG logo geometry")
		}
	}()
	icon, err := oksvg.ReadIconStream(bytes.NewReader(data), oksvg.StrictErrorMode)
	if err != nil {
		return nil, fmt.Errorf("walletflow: SVG logo: %w", err)
	}
	w, h := icon.ViewBox.W, icon.ViewBox.H
	if !(w >= 1 && h >= 1 && w <= svgMaxMagnitude && h <= svgMaxMagnitude) {
		return nil, errors.New("walletflow: invalid SVG logo viewport")
	}
	scale := float64(logoPixels) / max(w, h)
	width, height := max(1, int(math.Round(w*scale))), max(1, int(math.Round(h*scale)))
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	icon.Transform = rasterx.Identity.Scale(float64(width)/w, float64(height)/h).Translate(-icon.ViewBox.X, -icon.ViewBox.Y)
	scanner := &boundedScanner{
		Scanner:  rasterx.NewScannerGV(width, height, dst, dst.Bounds()),
		deadline: deadline,
		min:      fixed.I(-svgReachFactor * logoPixels),
		max:      fixed.P(width+svgReachFactor*logoPixels, height+svgReachFactor*logoPixels),
	}
	icon.Draw(rasterx.NewDasher(width, height, scanner), 1)
	var b bytes.Buffer
	if err := png.Encode(&b, dst); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// boundedScanner is the rasterizer's scanner with the bounds the
// validator can't check on the text: it stops the drawing at a point
// more than svgReachFactor logo sides outside the logo (where a
// transform, a relative path command or a far viewBox origin can put
// geometry whose numbers passed), at maxLogoEdges, and past the
// deadline. rasterx can't be interrupted otherwise, so each stops it
// with a logoAbort panic, which drawLogo recovers.
type boundedScanner struct {
	rasterx.Scanner
	deadline time.Time
	min      fixed.Int26_6
	max      fixed.Point26_6
	edges    int
}

type logoAbort struct{ err error }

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
		panic(logoAbort{errSVGLogoGeometry})
	}
	s.edges++
	if s.edges > maxLogoEdges || (s.edges%4096 == 0 && time.Now().After(s.deadline)) {
		panic(logoAbort{errSVGLogoBudget})
	}
}
