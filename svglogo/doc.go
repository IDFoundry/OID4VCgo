// Package svglogo draws a static SVG logo as a PNG, for a wallet whose
// viewer shows images and not SVG.
//
// An issuer's metadata may name its logo, and a credential's, as SVG.
// A wallet built on walletflow draws them with Render:
//
//	walletflow.Dependencies{SVGRenderer: svglogo.Render}
//	walletflow.LogoImage(downloaded, svglogo.Render)
//
// It is a module of its own, go.idfoundry.dev/oid4vcgo/svglogo, so that
// only a wallet that draws logos builds an SVG parser and a rasterizer:
// github.com/srwiley/oksvg and github.com/srwiley/rasterx. A wallet
// that shows SVG some other way, or none, leaves it out. It has its own
// releases (svglogo/vX.Y.Z), and imports nothing else of OID4VCgo.
//
// Which SVGs Render draws, and how the result looks, may change in any
// release: its bounds may tighten, and the renderer may be
// replaced.
package svglogo
