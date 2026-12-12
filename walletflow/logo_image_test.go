package walletflow

import (
	"bytes"
	"encoding/base64"
	"image/color"
	"image/png"
	"net/url"
	"strings"
	"testing"

	oid4vci "go.idfoundry.dev/oid4vcgo"
)

const sampleLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 10"><path fill="#123456" d="M0 0h20v10H0z"/></svg>`

func TestStaticLogo(t *testing.T) {
	data, err := LogoImage([]byte(sampleLogo))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != 256 || img.Bounds().Dy() != 128 {
		t.Fatal(img.Bounds())
	}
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
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range [][2]int{{0, 0}, {255, 127}} {
		if pixel := color.NRGBAModel.Convert(img.At(point[0], point[1])); pixel != (color.NRGBA{R: 255, A: 255}) {
			t.Fatalf("pixel %v = %v", point, pixel)
		}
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
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LogoImage([]byte(data)); err == nil {
				t.Fatal("accepted unsupported logo")
			}
		})
	}
}
