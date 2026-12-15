package mdoc

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"go.idfoundry.dev/oid4vcgo/internal/strictcbor"
)

// encMode/decMode encode time.Time as CBOR tag 0 (tdate, RFC 8949
// §3.4.1) with an RFC 3339 string body — ValidityInfo's "signed",
// "validFrom", "validUntil" and "expectedUpdate" members (§12.3.4) are
// tdate, distinct from the tag-1004 full-date strings a namespace's own
// data elements may use (which this package never constructs or
// inspects — see the package doc comment).
var (
	encMode  = mustEncMode(cbor.SortCoreDeterministic)
	itemMode = mustEncMode(cbor.SortNone) // Annex D outer IssuerSignedItem field order
	decMode  = mustDecMode()
)

func mustEncMode(sort cbor.SortMode) cbor.EncMode {
	mode, err := cbor.EncOptions{
		Sort:          sort,
		Time:          cbor.TimeRFC3339,
		TimeTag:       cbor.EncTagRequired,
		ShortestFloat: cbor.ShortestFloat16, // ISO/IEC 18013-5 second-edition CD §8.3, RFC 8949 §4.2.1
	}.EncMode()
	if err != nil {
		panic(fmt.Sprintf("mdoc: build CBOR encoder: %v", err))
	}
	return mode
}

// MaxCBORNestedLevels and MaxCBORContainerItems bound the CBOR this
// package decodes: how deeply items nest, and how many elements an
// array, or pairs a map, may hold. Duplicate map keys are refused.
const (
	MaxCBORNestedLevels   = 16
	MaxCBORContainerItems = 4096
)

func mustDecMode() strictcbor.DecMode {
	mode, err := cbor.DecOptions{
		TimeTag: cbor.DecTagRequired,
		// Bounds on what an untrusted IssuerSigned or DeviceResponse
		// can make the decoder build before any signature is checked:
		// the library's defaults (131 072 elements or pairs per item)
		// let a 1 MB response of empty maps decode to ~60 MB. Real
		// mdocs hold hundreds of elements at most.
		MaxNestedLevels:  MaxCBORNestedLevels,
		MaxArrayElements: MaxCBORContainerItems,
		MaxMapPairs:      MaxCBORContainerItems,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		// A struct field matches only its exact key: "DocType" isn't
		// "docType".
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("mdoc: build CBOR decoder: %v", err))
	}
	return strictcbor.Wrap(mode)
}

// MaxBytes bounds how large an IssuerSigned/DeviceSigned
// UnmarshalIssuerSigned/UnmarshalDeviceSigned will attempt to
// CBOR-decode, to avoid unbounded parse work on attacker-supplied
// bytes before any signature/digest is checked — the same reasoning
// internal/jose/internal/jwe/internal/cose already apply to their own
// compact/binary inputs, and oid4vpmdoc.MaxBytes applies one layer up
// (the DeviceResponse envelope these two structures are normally
// decoded out of) — found missing at this layer in a repo-wide
// spec-comprehensiveness review: a caller that invokes
// UnmarshalIssuerSigned/UnmarshalDeviceSigned directly on untrusted
// bytes, rather than through oid4vpmdoc's own bounded envelope
// decode, had no ceiling of its own here. Matches oid4vpmdoc.MaxBytes'
// own value, not the smaller 64 KiB internal/jose/internal/cose use —
// an mdoc can legitimately embed a sizeable data element (e.g. a
// portrait). A caller whose accepted input can legitimately scale
// beyond it should call UnmarshalIssuerSignedMax/UnmarshalDeviceSignedMax
// with its own configured ceiling instead.
const MaxBytes = 1 << 20 // 1 MiB

// tag24 is CBOR tag 24, "encoded CBOR data item" (RFC 8949 §3.4.5.1),
// used throughout §10.3.3 (IssuerSignedItemBytes, MobileSecurityObjectBytes,
// DeviceNameSpacesBytes) to embed one CBOR data item as a byte string
// inside another, so it can be hashed or signed as an opaque, uniquely
// re-encodable unit.
const tag24 = 24

// wrapTag24 CBOR-encodes v and wraps the result as #6.24(bstr .cbor v).
func wrapTag24(v interface{}) ([]byte, error) {
	inner, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("mdoc: marshal tag 24 content: %w", err)
	}
	wrapped, err := encMode.Marshal(cbor.Tag{Number: tag24, Content: inner})
	if err != nil {
		return nil, fmt.Errorf("mdoc: marshal tag 24: %w", err)
	}
	return wrapped, nil
}

// unwrapTag24 decodes a #6.24(bstr .cbor v) value produced by wrapTag24
// into v.
func unwrapTag24(data []byte, v interface{}) error {
	return unwrapTag24With(decMode, data, v)
}

// unwrapTag24With is unwrapTag24 through mode, such as one with the
// item budget of the message data is part of.
func unwrapTag24With(mode strictcbor.DecMode, data []byte, v interface{}) error {
	var t cbor.Tag
	if err := mode.Unmarshal(data, &t); err != nil {
		return fmt.Errorf("mdoc: unmarshal tag 24: %w", err)
	}
	if t.Number != tag24 {
		return fmt.Errorf("mdoc: expected CBOR tag %d, got %d", tag24, t.Number)
	}
	inner, ok := t.Content.([]byte)
	if !ok {
		return fmt.Errorf("mdoc: tag %d content is not a byte string", tag24)
	}
	if err := mode.Unmarshal(inner, v); err != nil {
		return fmt.Errorf("mdoc: unmarshal tag 24 content: %w", err)
	}
	return nil
}
