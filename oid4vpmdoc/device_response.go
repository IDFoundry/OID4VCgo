package oid4vpmdoc

import (
	"fmt"
	"go.idfoundry.dev/oid4vcgo/internal/mdocversion"

	"github.com/fxamacker/cbor/v2"
	"go.idfoundry.dev/oid4vcgo/internal/strictcbor"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
)

// deviceResponseVersion is the only value ISO/IEC 18013-5 §10.3.2
// currently defines for DeviceResponse's own "version" member.
const deviceResponseVersion = "1.0"

// mdocResponseStatusOK is ISO/IEC 18013-5 §10.3.6 Table 3's own
// "status" value 0 ("OK ... normal processing").
const mdocResponseStatusOK = 0

// MaxBytes bounds how large a DeviceResponse UnmarshalDeviceResponse
// will attempt to CBOR-decode, to avoid unbounded parse work on
// attacker-supplied bytes before any signature is checked — the same
// reasoning internal/jose/internal/jwe/internal/cose already apply to
// their own compact/binary inputs; found missing here in a repo-wide
// security review specifically because a DC API caller builds a
// verifier.ParsedResponse directly from this package's own encoding,
// with no upstream size-bounding step the redirect flow gets for free
// via a JWE decrypt. Matches internal/jwe.MaxCompactBytes's own value,
// not the smaller 64 KiB internal/jose/internal/cose use — a
// DeviceResponse can legitimately embed a sizeable data element (e.g.
// a portrait), the same reason jwe's own ceiling is larger. A caller
// whose accepted input can legitimately scale beyond it should call
// UnmarshalDeviceResponseMax with its own configured ceiling instead.
const MaxBytes = 1 << 20 // 1 MiB

// Document is a DeviceResponse's own single "documents" array entry
// (ISO/IEC 18013-5 §10.3.3) — this package models only the fields an
// OID4VP Presentation actually needs; "errors" isn't modeled, matching
// credential/mdoc's own scope.
type Document struct {
	// DocType is the returned document's own type (e.g.
	// "org.iso.18013.5.1.mDL") — must match the docType the Issuer
	// and Device authenticated (credential/mdoc's own Issue/
	// SignDeviceSignature/ComputeDeviceMAC all take it as a separate
	// parameter, not derived from IssuerSigned itself).
	DocType string

	IssuerSigned mdoc.IssuerSigned
	DeviceSigned mdoc.DeviceSigned
}

type wireDocument struct {
	DocType      string          `cbor:"docType"`
	IssuerSigned cbor.RawMessage `cbor:"issuerSigned"`
	DeviceSigned cbor.RawMessage `cbor:"deviceSigned"`
}

type wireDeviceResponse struct {
	Version   string         `cbor:"version"`
	Documents []wireDocument `cbor:"documents,omitempty"`
	Status    *uint64        `cbor:"status"`
}

// MarshalDeviceResponse builds and encodes a DeviceResponse (ISO/IEC
// 18013-5 §10.3.2/§10.3.3) carrying exactly doc — see the package doc
// comment for why this package never builds a multi-document one.
// Status is always 0 ("OK").
func MarshalDeviceResponse(doc Document) ([]byte, error) {
	if doc.DocType == "" {
		return nil, fmt.Errorf("oid4vpmdoc: marshal device response: doc_type is required")
	}
	issuerSignedBytes, err := doc.IssuerSigned.Marshal()
	if err != nil {
		return nil, fmt.Errorf("oid4vpmdoc: marshal device response: issuer_signed: %w", err)
	}
	deviceSignedBytes, err := doc.DeviceSigned.Marshal()
	if err != nil {
		return nil, fmt.Errorf("oid4vpmdoc: marshal device response: device_signed: %w", err)
	}

	wire := wireDeviceResponse{
		Version: deviceResponseVersion,
		Documents: []wireDocument{{
			DocType:      doc.DocType,
			IssuerSigned: issuerSignedBytes,
			DeviceSigned: deviceSignedBytes,
		}},
		Status: new(uint64(mdocResponseStatusOK)),
	}
	b, err := cbor.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("oid4vpmdoc: marshal device response: %w", err)
	}
	return b, nil
}

// UnmarshalDeviceResponse decodes data as a DeviceResponse and returns
// its own single Document — Marshal's inverse. It performs no
// signature/MAC verification; use credential/mdoc.Verify/
// VerifyDeviceSignature/VerifyDeviceMAC for that. Returns an error if
// version isn't 1.x, status isn't 0 ("OK") or documents doesn't have
// exactly one entry.
// It rejects data larger than MaxBytes; use UnmarshalDeviceResponseMax
// for a caller that needs a different ceiling.
func UnmarshalDeviceResponse(data []byte) (Document, error) {
	return UnmarshalDeviceResponseMax(data, MaxBytes)
}

// UnmarshalDeviceResponseMax is UnmarshalDeviceResponse with an
// explicit size ceiling, in bytes, instead of MaxBytes.
func UnmarshalDeviceResponseMax(data []byte, maxBytes int) (Document, error) {
	if len(data) > maxBytes {
		return Document{}, fmt.Errorf("oid4vpmdoc: device response is %d bytes, exceeds the %d byte limit", len(data), maxBytes)
	}
	var wire wireDeviceResponse
	if err := decMode.Unmarshal(data, &wire); err != nil {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: %w", err)
	}
	// Any 1.x, as internal/mdocresponse takes: a minor version only adds
	// members this package ignores.
	if !mdocversion.Supported(wire.Version) {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: version %q, want 1.x", wire.Version)
	}
	if wire.Status == nil {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: status is required")
	}
	if *wire.Status != mdocResponseStatusOK {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: status %d, want %d (OK)", *wire.Status, mdocResponseStatusOK)
	}
	if len(wire.Documents) != 1 {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: got %d documents, want exactly 1", len(wire.Documents))
	}

	// maxBytes, not mdoc.MaxBytes: this envelope's own ceiling already
	// bounds the whole DeviceResponse above, so a caller that raised it
	// (e.g. to fit a sizeable portrait) needs that same raised ceiling
	// to reach these nested unmarshals too, not silently fall back to
	// mdoc's own smaller default.
	d := wire.Documents[0]
	issuerSigned, err := mdoc.UnmarshalIssuerSignedMax(d.IssuerSigned, maxBytes)
	if err != nil {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: issuer_signed: %w", err)
	}
	deviceSigned, err := mdoc.UnmarshalDeviceSignedMax(d.DeviceSigned, maxBytes)
	if err != nil {
		return Document{}, fmt.Errorf("oid4vpmdoc: unmarshal device response: device_signed: %w", err)
	}
	return Document{DocType: d.DocType, IssuerSigned: issuerSigned, DeviceSigned: deviceSigned}, nil
}

// decMode decodes an untrusted DeviceResponse within credential/mdoc's
// bounds, before any signature is checked.
var decMode = func() strictcbor.DecMode {
	mode, err := cbor.DecOptions{
		MaxNestedLevels:  mdoc.MaxCBORNestedLevels,
		MaxArrayElements: mdoc.MaxCBORContainerItems,
		MaxMapPairs:      mdoc.MaxCBORContainerItems,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		// A struct field matches only its exact key: "DocType" isn't
		// "docType".
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		panic("oid4vpmdoc: build CBOR decoder: " + err.Error())
	}
	return strictcbor.Wrap(mode)
}()
