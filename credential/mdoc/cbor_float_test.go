package mdoc

import (
	"bytes"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
)

func TestIssuedFloatEncodings(t *testing.T) {
	f := newFixture(t)
	const namespace = "org.example"
	// RFC 8949 §4.2.1 gives the first two values. The third needs
	// binary64. The last is an existing, explicitly encoded binary64.
	legacy := cbor.RawMessage(mustHex(t, "fb3ff8000000000000"))
	f.claims.NameSpaces[namespace] = map[string]any{
		"measurements": []any{1.5, 1000000.5, 1.1, legacy},
	}
	signed, err := Issue(f.issuerKey, cose.ES256, f.claims, IssueOptions{X5Chain: [][]byte{f.cert}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := signed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	received, err := UnmarshalIssuerSigned(wire)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(received, f.claims.DocType, &f.issuerKey.PublicKey, cose.ES256, VerifyOptions{
		Clock: oid4vci.ClockFunc(func() time.Time { return f.claims.Signed }),
	})
	if err != nil {
		t.Fatalf("verify issued float elements: %v", err)
	}
	items := received.rawItems[namespace]
	if len(items) != 1 {
		t.Fatalf("received %d items, want one", len(items))
	}
	var item struct {
		Values []cbor.RawMessage `cbor:"elementValue"`
	}
	if err := unwrapTag24(items[0], &item); err != nil {
		t.Fatal(err)
	}
	want := []string{"f93e00", "fa49742408", "fb3ff199999999999a", "fb3ff8000000000000"}
	if len(item.Values) != len(want) {
		t.Fatalf("received %d values, want %d", len(item.Values), len(want))
	}
	for i, value := range item.Values {
		if !bytes.Equal(value, mustHex(t, want[i])) {
			t.Errorf("elementValue[%d] = %x, want %s", i, []byte(value), want[i])
		}
	}
}
