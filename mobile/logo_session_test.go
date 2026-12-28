//go:build mobiletest

package mobile

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// An issuer's SVG logos reach the app drawn as PNGs, in the offer as
// LogoImage's do; one the renderer refuses is left out, and the
// issuer's name still shown.
func TestSessions_SVGLogosAreDrawn(t *testing.T) {
	type offered struct {
		IssuerName string `json:"issuer_name"`
		IssuerLogo *struct {
			URI     string `json:"uri"`
			AltText string `json:"alt_text"`
		} `json:"issuer_logo"`
		Credentials []struct {
			Logo *struct {
				URI string `json:"uri"`
			} `json:"logo"`
		}
	}
	offerOf := func(t *testing.T, svg string) offered {
		t.Helper()
		h := newHarnessWith(t, walletflowtest.Options{LogoURI: "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))})
		offer, err := h.env.AuthorizationCodeOffer()
		if err != nil {
			t.Fatal(err)
		}
		s, err := h.w.StartIssuance(NewOperation(0), offer)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		return decode[offered](t, s.Offer())
	}

	o := offerOf(t, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 10"><path fill="#123456" d="M0 0h20v10H0z"/></svg>`)
	if o.IssuerLogo == nil || o.IssuerLogo.AltText != walletflowtest.LogoAltText || len(o.Credentials) == 0 || o.Credentials[0].Logo == nil {
		t.Fatalf("offer = %+v", o)
	}
	for _, uri := range []string{o.IssuerLogo.URI, o.Credentials[0].Logo.URI} {
		encoded, isPNG := strings.CutPrefix(uri, "data:image/png;base64,")
		data, err := base64.StdEncoding.DecodeString(encoded)
		if !isPNG || err != nil {
			t.Fatalf("logo URI %.60q, %v", uri, err)
		}
		size, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil || size.Width != 256 || size.Height != 128 {
			t.Fatalf("logo is %d×%d, %v", size.Width, size.Height, err)
		}
	}

	hostile := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M-32768 0H32768" fill="none" stroke="#000" stroke-dasharray="0.02"/></svg>`
	if o := offerOf(t, hostile); o.IssuerLogo != nil || o.Credentials[0].Logo != nil || o.IssuerName != walletflowtest.IssuerName {
		t.Fatalf("offer with a hostile logo = %+v", o)
	}
}
