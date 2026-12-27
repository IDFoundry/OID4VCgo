module go.idfoundry.dev/oid4vcgo/examples/passport-vdc

go 1.27.5

require (
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/gmrtd/gmrtd v1.11.10
	github.com/mrjoshuak/go-jpeg2000 v1.5.12
	go.idfoundry.dev/fapigo v0.101.0
	go.idfoundry.dev/fapigo/sqlstore v0.17.1
	go.idfoundry.dev/oid4vcgo v0.110.1-0.20261227020058-483b6f387531
	go.idfoundry.dev/oid4vcgo/sqlstore v0.0.0-00010101000000-000000000000
	modernc.org/sqlite v1.64.0
	rsc.io/qr v0.2.0
)

require (
	github.com/aead/cmac v0.0.0-20160719120800-7af84192f0b1 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/osanderson/brainpool v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/srwiley/oksvg v0.0.0-20261210181853-9c80e0ef424a // indirect
	github.com/srwiley/rasterx v0.0.0-20261128054241-78f2104be592 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/image v0.49.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// The demo always builds against this checkout of the library and its
// sqlstore module, not a published release, so a library change and the
// demo using it land together.
replace (
	go.idfoundry.dev/oid4vcgo => ../..
	go.idfoundry.dev/oid4vcgo/sqlstore => ../../sqlstore
)
