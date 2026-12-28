package walletflow

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"net/url"
	"strings"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

const sampleLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 10"><path fill="#123456" d="M0 0h20v10H0z"/></svg>`

// drawnLogo is a small PNG, standing for what a renderer draws.
func drawnLogo(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 4, 2))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// recordingRenderer is an SVGRenderer returning out and err, and what
// it was given.
func recordingRenderer(out []byte, err error) (SVGRenderer, *[][]byte) {
	var given [][]byte
	return func(svg []byte) ([]byte, error) {
		given = append(given, bytes.Clone(svg))
		return out, err
	}, &given
}

// TestLogoImage: a raster image passes through untouched and never
// reaches the renderer; anything else is the renderer's to draw, and
// is an error without one, when it refuses, and when what it returns
// isn't a PNG logo.
func TestLogoImage(t *testing.T) {
	drawn := drawnLogo(t)
	render, given := recordingRenderer(drawn, nil)
	for name, raster := range map[string][]byte{
		"PNG":  drawn,
		"JPEG": []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00"),
		"GIF":  []byte("GIF89a\x01\x00\x01\x00"),
		"TIFF": []byte("II\x2a\x00\x08\x00\x00\x00"),
		"AVIF": []byte("\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1miaf"),
	} {
		for _, r := range []SVGRenderer{nil, render} {
			if got, err := LogoImage(raster, r); err != nil || !bytes.Equal(got, raster) {
				t.Errorf("%s: LogoImage = %d bytes, %v; want it unchanged", name, len(got), err)
			}
		}
	}
	if len(*given) != 0 {
		t.Fatalf("the renderer was given %d raster images", len(*given))
	}

	got, err := LogoImage([]byte(sampleLogo), render)
	if err != nil || !bytes.Equal(got, drawn) {
		t.Fatalf("an SVG: LogoImage = %d bytes, %v; want what the renderer drew", len(got), err)
	}
	if len(*given) != 1 || string((*given)[0]) != sampleLogo {
		t.Fatalf("the renderer was given %q", *given)
	}

	refusal := errors.New("refused")
	refusing, _ := recordingRenderer(nil, refusal)
	if _, err := LogoImage([]byte(sampleLogo), refusing); !errors.Is(err, refusal) {
		t.Errorf("an SVG the renderer refuses: %v", err)
	}
	if _, err := LogoImage([]byte(sampleLogo), nil); !errors.Is(err, errNoSVGRenderer) {
		t.Errorf("an SVG without a renderer: %v", err)
	}
	for name, out := range map[string][]byte{
		"nothing":       nil,
		"the SVG back":  []byte(sampleLogo),
		"a JPEG":        []byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00"),
		"too large PNG": append(bytes.Clone(drawn), make([]byte, maxRenderedLogoBytes)...),
	} {
		wrong, _ := recordingRenderer(out, nil)
		if got, err := LogoImage([]byte(sampleLogo), wrong); err == nil {
			t.Errorf("a renderer returning %s: LogoImage kept %d bytes", name, len(got))
		}
	}

	*given = nil
	for name, data := range map[string][]byte{
		"nothing":               nil,
		"more than a logo":      make([]byte, 512<<10+1),
		"more SVG than allowed": []byte(strings.Repeat(" ", maxSVGLogoBytes) + sampleLogo),
	} {
		if got, err := LogoImage(data, render); err == nil {
			t.Errorf("%s: LogoImage kept %d bytes", name, len(got))
		}
	}
	if len(*given) != 0 {
		t.Errorf("the renderer was given %d logos over the size limits", len(*given))
	}
}

// TestLogoOfDrawsSVG: an SVG data: URI in an issuer's metadata becomes
// the data: URI of the PNG the renderer draws from its decoded bytes,
// and is dropped without a renderer, when the renderer refuses it, and
// when it isn't one the renderer is given at all.
func TestLogoOfDrawsSVG(t *testing.T) {
	drawn := drawnLogo(t)
	render, given := recordingRenderer(drawn, nil)
	want := "data:image/png;base64," + base64.StdEncoding.EncodeToString(drawn)
	uris := []string{
		"data:image/svg+xml," + url.PathEscape(sampleLogo),
		"data:IMAGE/SVG+XML;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(sampleLogo)),
	}
	for _, uri := range uris {
		logo := logoOf(&oid4vci.Logo{URI: uri, AltText: "Issuer logo"}, render)
		if logo == nil || logo.URI != want || logo.AltText != "Issuer logo" {
			t.Fatalf("logoOf(%q) = %+v, want the drawn PNG", uri, logo)
		}
		if last := (*given)[len(*given)-1]; string(last) != sampleLogo {
			t.Fatalf("logoOf(%q) gave the renderer %q", uri, last)
		}
		if logo := logoOf(&oid4vci.Logo{URI: uri}, nil); logo != nil {
			t.Errorf("logoOf(%q) without a renderer kept %q", uri, logo.URI)
		}
		refusing, _ := recordingRenderer(nil, errors.New("refused"))
		if logo := logoOf(&oid4vci.Logo{URI: uri}, refusing); logo != nil {
			t.Errorf("logoOf(%q) kept %q though the renderer refused it", uri, logo.URI)
		}
		echoing, _ := recordingRenderer([]byte(sampleLogo), nil)
		if logo := logoOf(&oid4vci.Logo{URI: uri}, echoing); logo != nil {
			t.Errorf("logoOf(%q) kept %q, which isn't a PNG", uri, logo.URI)
		}
	}

	*given = nil
	for name, uri := range map[string]string{
		"no data":             "data:image/svg+xml",
		"another SVG type":    "data:image/svg," + url.PathEscape(sampleLogo),
		"broken base64":       "data:image/svg+xml;base64,!!!",
		"broken escape":       "data:image/svg+xml,%zz",
		"larger than allowed": "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", maxSVGLogoBytes)+sampleLogo)),
	} {
		if logo := logoOf(&oid4vci.Logo{URI: uri}, render); logo != nil {
			t.Errorf("%s: logoOf kept %.60q", name, logo.URI)
		}
	}
	if len(*given) != 0 {
		t.Errorf("the renderer was given %d of the malformed logos", len(*given))
	}
}

// TestDisplayKeepsTheRestWithoutItsSVGLogo: an issuer whose SVG logo
// is dropped is still shown by its name.
func TestDisplayKeepsTheRestWithoutItsSVGLogo(t *testing.T) {
	meta := oid4vci.Metadata{
		CredentialConfigurationsSupported: map[string]oid4vci.CredentialConfigurationMetadata{"pid": {Format: "dc+sd-jwt"}},
		Display: []oid4vci.Display{{Name: "Issuer", Logo: &oid4vci.Logo{
			URI: "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(sampleLogo)),
		}}},
	}
	refusing, _ := recordingRenderer(nil, errors.New("refused"))
	for name, render := range map[string]SVGRenderer{"no renderer": nil, "a renderer that refuses": refusing} {
		if d := displayFor(meta, "pid", nil, render); d.IssuerLogo != nil || d.IssuerName != "Issuer" {
			t.Errorf("%s: display = %+v", name, d)
		}
	}
	render, _ := recordingRenderer(drawnLogo(t), nil)
	if d := displayFor(meta, "pid", nil, render); d.IssuerLogo == nil || !strings.HasPrefix(d.IssuerLogo.URI, "data:image/png;base64,") {
		t.Errorf("with a renderer: display = %+v", d)
	}
}
