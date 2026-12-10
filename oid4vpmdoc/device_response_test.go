package oid4vpmdoc

import (
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// These two tests exercise unexported wire internals directly
// (wireDeviceResponse/deviceResponseVersion/mdocResponseStatusOK), so
// they stay in this package's own internal test file — everything
// else that needs a real issued credential lives in
// device_response_external_test.go (package oid4vpmdoc_test), since
// internal/testmdoc (the shared fixture both verifier's and wallet's
// own tests also use) itself imports this package, and an internal
// test file importing it back would be a real import cycle.

func TestUnmarshalDeviceResponseRejectsWrongStatus(t *testing.T) {
	wire := wireDeviceResponse{Version: deviceResponseVersion, Status: new(uint64(10))}
	b, err := cbor.Marshal(wire)
	if err != nil {
		t.Fatalf("cbor.Marshal: %v", err)
	}
	if _, err := UnmarshalDeviceResponse(b); err == nil {
		t.Fatalf("UnmarshalDeviceResponse = nil error, want error")
	}
}

func TestUnmarshalDeviceResponseRequiresStatus(t *testing.T) {
	for _, v := range []map[string]any{{"version": "1.0"}, {"version": "1.0", "status": nil}} {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := UnmarshalDeviceResponse(b); err == nil || !strings.Contains(err.Error(), "status is required") {
			t.Errorf("status: %v", err)
		}
	}
}

func TestUnmarshalDeviceResponseRejectsNoDocuments(t *testing.T) {
	wire := wireDeviceResponse{Version: deviceResponseVersion, Status: new(uint64(mdocResponseStatusOK))}
	b, err := cbor.Marshal(wire)
	if err != nil {
		t.Fatalf("cbor.Marshal: %v", err)
	}
	if _, err := UnmarshalDeviceResponse(b); err == nil {
		t.Fatalf("UnmarshalDeviceResponse = nil error, want error")
	}
}
