module go.idfoundry.dev/oid4vcgo/mobile

go 1.27.5

require (
	github.com/fxamacker/cbor/v2 v2.10.0
	go.idfoundry.dev/fapigo v0.104.1
	go.idfoundry.dev/oid4vcgo v0.0.0
	go.idfoundry.dev/oid4vcgo/svglogo v0.0.0
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/srwiley/oksvg v0.1.0 // indirect
	github.com/srwiley/rasterx v0.0.0-20261128054241-78f2104be592 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/image v0.49.0 // indirect
	golang.org/x/mobile v0.0.0-20260908204917-8b95e45f8d3e // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)

replace (
	go.idfoundry.dev/oid4vcgo => ..
	go.idfoundry.dev/oid4vcgo/svglogo => ../svglogo
)

tool (
	golang.org/x/mobile/cmd/gobind
	golang.org/x/mobile/cmd/gomobile
)
