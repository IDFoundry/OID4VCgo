# svglogo

Draws a static SVG logo as a PNG, for a wallet whose viewer shows
images and not SVG. Issuers may name their logo, and a credential's, as
SVG in their metadata (OpenID4VCI 1.0 §12.2.4).

It's a Go module of its own, `go.idfoundry.dev/oid4vcgo/svglogo`, so
that only a wallet that draws logos builds an SVG parser and a
rasterizer ([oksvg](https://github.com/srwiley/oksvg) and
[rasterx](https://github.com/srwiley/rasterx)). The library itself
requires neither. It imports nothing else of OID4VCgo, and has releases
of its own, tagged `svglogo/vX.Y.Z`.

## Use

```sh
go get go.idfoundry.dev/oid4vcgo/svglogo
```

```go
import (
	"go.idfoundry.dev/oid4vcgo/svglogo"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// SVG logos inline in an issuer's metadata reach the app as PNGs.
w, err := walletflow.New(cfg, walletflow.Dependencies{
	// …
	SVGRenderer: svglogo.Render,
})

// A logo the app downloaded: raster images pass through, SVG is drawn.
image, err := walletflow.LogoImage(downloaded, svglogo.Render)
```

A wallet without an `SVGRenderer` leaves an issuer's SVG logos out and
shows its name. The Swift and Kotlin libraries are built with this
renderer.

## What it draws

`Render` takes the SVG's bytes and nothing else: an SVG that refers to
anything outside itself is refused. The bytes come from whoever wrote the
issuer's metadata, so it accepts an SVG only within bounds, on its
size, its elements and its geometry, and gives drawing a budget of one
second. The [package documentation](render.go) has the figures. It
returns an error rather than panic, whatever it is given.

It draws the static part of SVG: paths, the basic shapes, groups,
transforms, strokes, dashes and gradients. Text, images, styles,
scripts and `<use>` are refused.

## Compatibility

Which SVGs `Render` draws, and how the result looks, may change in any
release: a bound may tighten, and the renderer may be replaced
([COMPATIBILITY.md](../COMPATIBILITY.md#other-modules)).
