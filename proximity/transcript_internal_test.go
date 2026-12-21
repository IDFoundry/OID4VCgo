package proximity

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// readerTranscript is a reader's SessionTranscriptBytes (ISO/IEC 18013-5
// §9.1.5.1) built by hand over the EReaderKeyBytes item exactly as that
// reader sends it, the way a reader that doesn't share this package's
// encoder computes it.
func readerTranscript(t *testing.T, deviceEngagement []byte, eReaderKeyBytes cbor.RawMessage) []byte {
	t.Helper()
	deviceEngagementBytes, err := wrapTag24(deviceEngagement)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := encMode.Marshal([]cbor.RawMessage{deviceEngagementBytes, eReaderKeyBytes, nullHandover})
	if err != nil {
		t.Fatal(err)
	}
	transcriptBytes, err := wrapTag24(transcript)
	if err != nil {
		t.Fatal(err)
	}
	return transcriptBytes
}

// establishmentFor is the SessionEstablishment a reader holding the
// agreed secret sends with eReaderKeyBytes as its EReaderKeyBytes item,
// and the DeviceRequest it encrypts.
func establishmentFor(t *testing.T, secret, transcriptBytes []byte, eReaderKeyBytes cbor.RawMessage) (establishment, deviceRequest []byte) {
	t.Helper()
	cs, err := sessionCipherFromSecret(secret, transcriptBytes, true)
	if err != nil {
		t.Fatal(err)
	}
	deviceRequest, err = encodeDeviceRequest(mDL, map[string][]string{mDLNS: {"age_over_18"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := cs.encrypt(deviceRequest)
	if err != nil {
		t.Fatal(err)
	}
	return mustMarshal(t, sessionEstablishment{EReaderKey: eReaderKeyBytes, Data: ct}), deviceRequest
}

// A reader's SessionTranscript carries EReaderKeyBytes as it sent it
// (§9.1.5.1), in whichever CBOR length encoding its encoder chose, so
// the holder puts the item it received into its own transcript as it
// is, not a re-encoding of the key: a reader writing a non-minimal
// length (well-formed CBOR, RFC 8949 §3.1) still establishes, the
// request decrypts, and both sides hold one transcript.
func TestSessionEstablishment_EReaderKeyBytesAsReceived(t *testing.T) {
	for _, tc := range []struct {
		name string
		head func(n int) []byte // the byte string head for n content bytes
	}{
		{"one-byte length, the minimal encoding", func(n int) []byte { return []byte{0x58, byte(n)} }},
		{"two-byte length", func(n int) []byte { return []byte{0x59, 0x00, byte(n)} }},
		{"four-byte length", func(n int) []byte { return []byte{0x5a, 0x00, 0x00, 0x00, byte(n)} }},
		{"eight-byte length", func(n int) []byte { return []byte{0x5b, 0, 0, 0, 0, 0, 0, 0, byte(n)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holder, err := NewDeviceSession(nil)
			if err != nil {
				t.Fatal(err)
			}
			pe, err := parseDeviceEngagement(holder.DeviceEngagementBytes())
			if err != nil {
				t.Fatal(err)
			}
			keys, err := pe.eDeviceKey.agree(nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(keys.publicCOSE) < 24 || len(keys.publicCOSE) > 255 {
				t.Fatalf("COSE_Key is %d bytes; the heads above encode 24 to 255", len(keys.publicCOSE))
			}
			item := append(append([]byte{0xd8, 0x18}, tc.head(len(keys.publicCOSE))...), keys.publicCOSE...)
			transcript := readerTranscript(t, holder.DeviceEngagementBytes(), item)
			est, want := establishmentFor(t, keys.secret, transcript, item)

			got, err := holder.TrySessionEstablishment(est)
			if err != nil {
				t.Fatalf("TrySessionEstablishment: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("the decrypted DeviceRequest differs from the one sent")
			}
			if !bytes.Equal(holder.SessionTranscriptBytes(), transcript) {
				t.Fatalf("the holder's transcript differs from the reader's:\n got %x\nwant %x", holder.SessionTranscriptBytes(), transcript)
			}
		})
	}
}

// The reader's own transcript embeds the EReaderKeyBytes item its
// SessionEstablishment carries, byte for byte: what it hashes is what
// it sends, not two encodings that happen to agree.
func TestReaderTranscript_CarriesEReaderKeyBytesAsSent(t *testing.T) {
	holder, err := NewDeviceSession(nil)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewReaderSession(holder.QRCode(), devReader()...)
	if err != nil {
		t.Fatal(err)
	}
	est, err := reader.Establishment(mDL, map[string][]string{mDLNS: {"age_over_18"}})
	if err != nil {
		t.Fatal(err)
	}
	var se sessionEstablishment
	if err := decMode.Unmarshal(est, &se); err != nil {
		t.Fatal(err)
	}
	transcript, err := unwrapTag24(reader.SessionTranscriptBytes())
	if err != nil {
		t.Fatal(err)
	}
	var parts []cbor.RawMessage
	if err := decMode.Unmarshal(transcript, &parts); err != nil || len(parts) != 3 {
		t.Fatalf("SessionTranscript: %v (%d parts)", err, len(parts))
	}
	if !bytes.Equal(parts[1], se.EReaderKey) {
		t.Fatalf("the transcript's EReaderKeyBytes %x isn't the message's %x", parts[1], se.EReaderKey)
	}
	if _, err := holder.HandleSessionEstablishment(est); err != nil {
		t.Fatalf("HandleSessionEstablishment: %v", err)
	}
	if !bytes.Equal(holder.SessionTranscriptBytes(), reader.SessionTranscriptBytes()) {
		t.Fatal("the holder's transcript differs from the reader's")
	}
}

// The EReaderKeyBytes item enters the transcript as received, so the
// holder bounds the item itself, not only the COSE_Key inside: one
// padded past MaxEReaderKeyBytes plus a tag and a byte string head
// (here an indefinite-length byte string of empty chunks, well-formed
// CBOR carrying the same key) is refused before anything decrypts,
// while the longest definite-length head is taken.
func TestSessionEstablishment_BoundsEReaderKeyBytesItem(t *testing.T) {
	holder, err := NewDeviceSession(nil)
	if err != nil {
		t.Fatal(err)
	}
	pe, err := parseDeviceEngagement(holder.DeviceEngagementBytes())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := pe.eDeviceKey.agree(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys.publicCOSE) > 255 {
		t.Fatalf("COSE_Key is %d bytes; the head below encodes up to 255", len(keys.publicCOSE))
	}
	// #6.24(bstr) as an indefinite-length byte string: padding empty
	// chunks (0x40) ahead of the key, up to one byte past the bound.
	item := []byte{0xd8, 0x18, 0x5f}
	for len(item)+2+len(keys.publicCOSE)+1 <= maxEReaderKeyItemBytes {
		item = append(item, 0x40)
	}
	item = append(append(append(item, 0x58, byte(len(keys.publicCOSE))), keys.publicCOSE...), 0xff)
	if len(item) != maxEReaderKeyItemBytes+1 {
		t.Fatalf("item is %d bytes, want %d", len(item), maxEReaderKeyItemBytes+1)
	}
	transcript := readerTranscript(t, holder.DeviceEngagementBytes(), item)
	est, _ := establishmentFor(t, keys.secret, transcript, item)

	_, err = holder.TrySessionEstablishment(est)
	if !errors.Is(err, ErrEstablishmentRejected) || !errors.Is(err, ErrCBORDecoding) || !strings.Contains(err.Error(), "EReaderKeyBytes item") {
		t.Fatalf("TrySessionEstablishment: %v, want ErrEstablishmentRejected wrapping ErrCBORDecoding for the item's size", err)
	}
	if holder.SessionTranscriptBytes() != nil {
		t.Fatal("a refused item's transcript was kept")
	}
}
