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

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
)

const maxSVGLogoBytes = 64 << 10
const logoPixels = 256

// LogoImage prepares downloaded issuer metadata images for an image-only
// viewer. Recognized raster images pass through for the platform's bounded
// decoder. Static SVG is drawn into a PNG with a maximum side of 256 pixels.
// The renderer uses only the supplied bytes and accepts no external resources.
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
		"fill", "fill-opacity", "fill-rule", "opacity", "stroke", "stroke-width", "stroke-opacity",
		"stroke-linecap", "stroke-linejoin", "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset",
		"stop-color", "stop-opacity", "gradientUnits", "spreadMethod", "transform", "gradientTransform":
		return !strings.Contains(strings.ToLower(a.Value), "url(") || localPaint.MatchString(a.Value)
	}
	return false
}

func geometryAttribute(name string) bool {
	switch name {
	case "viewBox", "width", "height", "d", "points", "x", "y", "rx", "ry", "r", "cx", "cy", "x1", "x2", "y1", "y2", "fx", "fy", "offset",
		"fill-opacity", "opacity", "stroke-width", "stroke-opacity", "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset", "stop-opacity", "transform", "gradientTransform":
		return true
	}
	return false
}

type svgLimits struct{ depth, elements, numbers int }

func (s *svgLimits) start(el xml.StartElement) error {
	if s.depth == 0 && (s.elements != 0 || el.Name.Local != "svg") {
		return errors.New("walletflow: expected one SVG root")
	}
	s.depth++
	s.elements++
	if s.depth > 24 || s.elements > 512 || (el.Name.Space != "" && el.Name.Space != "http://www.w3.org/2000/svg") || !staticElement(el.Name.Local) {
		return errors.New("walletflow: unsupported SVG logo element or complexity")
	}
	for _, a := range el.Attr {
		if !staticAttribute(a) {
			return errors.New("walletflow: unsupported SVG logo attribute")
		}
		if !geometryAttribute(a.Name.Local) {
			continue
		}
		for _, v := range svgNumber.FindAllString(a.Value, -1) {
			n, err := strconv.ParseFloat(v, 64)
			s.numbers++
			if err != nil || math.Abs(n) > 32768 || s.numbers > 8192 {
				return errors.New("walletflow: SVG logo geometry exceeds limits")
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

func rasterLogo(data []byte) (out []byte, err error) {
	if err = validateSVG(data); err != nil {
		return nil, err
	}
	// A malformed path from untrusted metadata must not end the wallet process.
	defer func() {
		if recover() != nil {
			out = nil
			err = errors.New("walletflow: invalid SVG logo geometry")
		}
	}()
	icon, err := oksvg.ReadIconStream(bytes.NewReader(data), oksvg.StrictErrorMode)
	if err != nil {
		return nil, fmt.Errorf("walletflow: SVG logo: %w", err)
	}
	w, h := icon.ViewBox.W, icon.ViewBox.H
	if !(w >= 1 && h >= 1 && w <= 32768 && h <= 32768) {
		return nil, errors.New("walletflow: invalid SVG logo viewport")
	}
	scale := float64(logoPixels) / max(w, h)
	width, height := max(1, int(math.Round(w*scale))), max(1, int(math.Round(h*scale)))
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	icon.Transform = rasterx.Identity.Scale(float64(width)/w, float64(height)/h).Translate(-icon.ViewBox.X, -icon.ViewBox.Y)
	icon.Draw(rasterx.NewDasher(width, height, rasterx.NewScannerGV(width, height, dst, dst.Bounds())), 1)
	var b bytes.Buffer
	if err := png.Encode(&b, dst); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
