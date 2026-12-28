package walletflow

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// The largest SVG logo handed to an SVGRenderer, and the largest image
// taken back from one.
const (
	maxSVGLogoBytes      = 64 << 10
	maxRenderedLogoBytes = 512 << 10
)

// SVGRenderer draws svg, a static SVG logo, as a PNG for an image-only
// viewer. svglogo.Render is one, from the module
// go.idfoundry.dev/oid4vcgo/svglogo: a module of its own, so that only
// a wallet that draws logos builds an SVG parser and a rasterizer.
//
// The bytes it is given come from whoever wrote the issuer's metadata,
// 64 KiB of them at most: a renderer must bound the work and the
// memory it takes whatever they are, use nothing but them, and return
// an error rather than panic. What it returns is kept only if it is a
// PNG of at most 512 KiB.
type SVGRenderer func(svg []byte) (png []byte, err error)

var errNoSVGRenderer = errors.New("walletflow: no SVGRenderer to draw an SVG logo with")

// LogoImage prepares a downloaded issuer metadata image for an
// image-only viewer. A recognized raster image passes through for the
// platform's bounded decoder. Anything else is taken for a static SVG
// and drawn into a PNG by render (Dependencies.SVGRenderer's kind), and
// is an error when render is nil, or refuses it: a logo to drop, as one
// in an unsupported format is.
func LogoImage(data []byte, render SVGRenderer) ([]byte, error) {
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
	return drawSVGLogo(data, render)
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

// svgLogoURI is opaque, the rest of a data: URI of an SVG logo, drawn
// by render as the data: URI of a PNG.
func svgLogoURI(opaque string, render SVGRenderer) (string, error) {
	if render == nil {
		return "", errNoSVGRenderer
	}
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
	img, err := drawSVGLogo(data, render)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(img), nil
}

// drawSVGLogo is data, an SVG logo, as render draws it: a PNG, whatever
// render says it returned.
func drawSVGLogo(data []byte, render SVGRenderer) ([]byte, error) {
	if render == nil {
		return nil, errNoSVGRenderer
	}
	if len(data) == 0 || len(data) > maxSVGLogoBytes {
		return nil, errors.New("walletflow: SVG logo exceeds size limit")
	}
	img, err := render(data)
	if err != nil {
		return nil, err
	}
	if len(img) > maxRenderedLogoBytes || http.DetectContentType(img) != "image/png" {
		return nil, errors.New("walletflow: the SVGRenderer didn't return a PNG logo")
	}
	return img, nil
}
