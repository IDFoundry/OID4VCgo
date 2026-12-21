package mobile

import (
	"bytes"
	"fmt"
	"testing"
)

// A Go panic in an exported call that returns no error — a getter, an
// NFC accessor, a setter — stays in Go, as one in an operation does:
// the call returns its documented failure value and fails its handle,
// whose operations then report internal. gomobile's proxies don't
// recover, so a panic that escaped would end the app. Each handle here
// has no session behind it, the broken state that makes its getters
// panic; an exchange's negotiation hook panics outright.
func TestGettersContainPanics(t *testing.T) {
	failed := fmt.Sprintf(`{"abi":%d,"error":"[internal] wallet operation failed internally"}`, ABIVersion)
	text := func(t *testing.T, got string) {
		t.Helper()
		if got != failed {
			t.Errorf("got %q, want %q", got, failed)
		}
	}
	t.Run("Issuance.Offer", func(t *testing.T) {
		s := &Issuance{}
		text(t, s.Offer())
		if !s.boundary.failed.Load() {
			t.Error("the handle wasn't failed")
		}
	})
	t.Run("Presentation", func(t *testing.T) {
		p := &Presentation{}
		text(t, p.Verifier())
		text(t, p.Queries())
		if _, err := p.DefaultSelection(); code(err) != CodeInternal {
			t.Errorf("an operation after the failure: %v", err)
		}
	})
	t.Run("MdocPresentation.Request", func(t *testing.T) {
		p := &MdocPresentation{}
		text(t, p.Request())
		if _, err := p.Respond(NewOperation(0), 0, "c", "{}"); code(err) != CodeInternal {
			t.Errorf("an operation after the failure: %v", err)
		}
	})
	t.Run("ProximityPresentation", func(t *testing.T) {
		p := &ProximityPresentation{}
		if p.IsCombined() {
			t.Error("IsCombined = true")
		}
		if got := p.SelectedEngagement(); got != "" {
			t.Errorf("SelectedEngagement = %q", got)
		}
		if got := p.HandoverSelect(); got != nil {
			t.Errorf("HandoverSelect = %x", got)
		}
		text(t, p.Engagement())
		text(t, p.Request())
		text(t, p.Terminate())
		if _, err := p.Respond(NewOperation(0), 0, "c", "{}"); code(err) != CodeInternal {
			t.Errorf("an operation after the failure: %v", err)
		}
	})
	t.Run("ProximityReaderSession", func(t *testing.T) {
		p := &ProximityReaderSession{}
		text(t, p.Engagement())
		text(t, p.Terminate())
		if _, err := p.Request("org.iso.18013.5.1.mDL", "{}"); code(err) != CodeInternal {
			t.Errorf("an operation after the failure: %v", err)
		}
	})
	t.Run("NFCHolder", func(t *testing.T) {
		h := &NFCHolder{}
		if got := h.RefuseMessage(); !bytes.Equal(got, []byte{0x6f, 0x00}) {
			t.Errorf("RefuseMessage = %x, want 6f00", got)
		}
		if d := h.Deactivate(true, false); d == nil || !d.Cancel || !d.DataClosed {
			t.Errorf("Deactivate = %+v, want the presentation ended", d)
		}
		h.Close()
		if step := h.Process([]byte{0x00, 0xa4, 0x04, 0x00}); !bytes.Equal(step.Response, []byte{0x6f, 0x00}) {
			t.Errorf("Process after the failure = %x, want 6f00", step.Response)
		}
	})
	t.Run("NFCExchange", func(t *testing.T) {
		x := &NFCExchange{negotiated: func() bool { panic("broken negotiation state") }}
		if x.Negotiated() {
			t.Error("Negotiated = true")
		}
		if !x.Done() {
			t.Error("Done = false after the failure")
		}
		y := &NFCExchange{}
		if got := y.Command(); got != nil {
			t.Errorf("Command = %x", got)
		}
		if got := y.WaitMillis(); got != 0 {
			t.Errorf("WaitMillis = %d", got)
		}
		if !y.Done() {
			t.Error("Done = false")
		}
		if _, err := y.Result(); code(err) != CodeInternal {
			t.Errorf("Result after the failure: %v", err)
		}
		(&NFCExchange{}).Close()
	})
	t.Run("Wallet and Operation", func(t *testing.T) {
		var w *Wallet
		if got := w.TakeRefusalRedirect(); got != "" {
			t.Errorf("TakeRefusalRedirect = %q", got)
		}
		w.SetKeyAgreement(nil)
		w.SetCallbackCanceller(nil)
		var op *Operation
		op.Cancel()
	})
}
