//go:build mobiletest

package mobile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/internal/proximitytest"
	"go.idfoundry.dev/oid4vcgo/internal/readerauth"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// wholeRequest is the reader's SessionEstablishment for p asking for
// the held mdoc's family_name: signed per document by docSigner and as
// a whole by allSigners, each if set, with info (#6.24(bstr)) as its
// deviceRequestInfo when not nil. The signed structures are encoded
// here, not with internal/readerauth's builders.
func wholeRequest(t *testing.T, p *ProximityPresentation, docSigner *testReader, allSigners []testReader, info []byte) []byte {
	t.Helper()
	return wholeRequestWithDocInfo(t, p, docSigner, allSigners, info, nil)
}

// wholeRequestWithDocInfo is wholeRequest with docInfo, when not nil,
// as the document request's requestInfo.
func wholeRequestWithDocInfo(t *testing.T, p *ProximityPresentation, docSigner *testReader, allSigners []testReader, info []byte, docInfo any) []byte {
	t.Helper()
	return builtRequest(t, p, docSigner, allSigners, info, docInfo, false)
}

// builtRequest is wholeRequestWithDocInfo. With changed, the request
// says the family_name isn't kept, after docSigner signed that it is.
func builtRequest(t *testing.T, p *ProximityPresentation, docSigner *testReader, allSigners []testReader, info []byte, docInfo any, changed bool) []byte {
	t.Helper()
	qr := decode[struct {
		QRCode string `json:"qr_code"`
	}](t, p.Engagement()).QRCode
	tag24 := func(b []byte) cbor.RawMessage {
		out, err := proximitytest.Tagged(b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	msg, err := proximitytest.SessionEstablishment(qr, func(transcriptBytes []byte) ([]byte, error) {
		var tag cbor.Tag
		if err := cbor.Unmarshal(transcriptBytes, &tag); err != nil {
			return nil, err
		}
		transcript := cbor.RawMessage(tag.Content.([]byte))
		sign := func(r testReader, authentication []any) (cbor.RawMessage, error) {
			inner, err := cbor.Marshal(authentication)
			if err != nil {
				return nil, err
			}
			return readerauth.Sign(r.key.Signer, r.key.Chain, tag24(inner))
		}
		itemsRequest := map[string]any{"docType": walletflowtest.DocType, "nameSpaces": map[string]map[string]bool{walletflowtest.NameSpace: {"family_name": true}}}
		if docInfo != nil {
			itemsRequest["requestInfo"] = docInfo
		}
		items, err := cbor.Marshal(itemsRequest)
		if err != nil {
			return nil, err
		}
		itemsBytes := tag24(items)
		doc := map[string]any{"itemsRequest": itemsBytes}
		if docSigner != nil {
			if doc["readerAuth"], err = sign(*docSigner, []any{"ReaderAuthentication", transcript, itemsBytes}); err != nil {
				return nil, err
			}
		}
		if changed {
			itemsRequest["nameSpaces"] = map[string]map[string]bool{walletflowtest.NameSpace: {"family_name": false}}
			if items, err = cbor.Marshal(itemsRequest); err != nil {
				return nil, err
			}
			itemsBytes = tag24(items)
			doc["itemsRequest"] = itemsBytes
		}
		req := map[string]any{"version": "1.1", "docRequests": []any{doc}}
		var infoItem any
		if info != nil {
			req["deviceRequestInfo"] = cbor.RawMessage(info)
			infoItem = cbor.RawMessage(info)
		}
		var all []any
		for _, r := range allSigners {
			sig, err := sign(r, []any{"ReaderAuthenticationAll", transcript, []any{itemsBytes}, infoItem})
			if err != nil {
				return nil, err
			}
			all = append(all, sig)
		}
		if len(all) > 0 {
			req["readerAuthAll"] = all
		}
		return cbor.Marshal(req)
	})
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func infoBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := proximitytest.Tagged(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// requestJSON is Request's members, request_info as its raw JSON.
type requestJSON struct {
	Reader struct {
		Status string `json:"status"`
	} `json:"reader"`
	RequestInfo json.RawMessage `json:"request_info"`
}

// Request's request_info through whole-message handling: an exact null
// before a request, for a first-edition request and for one without
// information; present empty information keeps its array; use cases,
// with int32-boundary purpose codes, arrive whole; signed is coverage,
// not trust, and never comes from per-document trust.
func TestSessions_ProximityRequestInfo(t *testing.T) {
	trusted, other := newTestReader(t), newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, trusted)
	h.receive(t)
	hinted := infoBytes(t, map[string]any{"useCases": []any{
		map[string]any{"mandatory": true, "documentSets": [][]int{{0}, {0, 0}}, "purposeHints": map[string]int64{"org.example.max": 2147483647, "org.example.min": -2147483648}},
		map[string]any{"mandatory": false, "documentSets": [][]int{}},
	}})

	before, err := h.w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(decode[requestJSON](t, before.Request()).RequestInfo); got != "null" {
		t.Errorf("before the request: request_info %s, want null", got)
	}
	if !strings.Contains(before.Request(), `"request_info":null`) {
		t.Errorf("request_info isn't an explicit null: %s", before.Request())
	}

	for name, tc := range map[string]struct {
		doc        *testReader
		all        []testReader
		info       []byte
		wantStatus string
		wantInfo   string
	}{
		"first edition, signed per document": {&trusted, nil, nil, "trusted", `null`},
		"whole request, no information":      {nil, []testReader{trusted}, nil, "trusted", `null`},
		"whole request, empty information": {nil, []testReader{trusted}, infoBytes(t, map[string]any{}), "trusted",
			`{"use_cases":[],"signed":true,"signed_by_trusted_reader":true}`},
		"whole request, use cases": {nil, []testReader{trusted}, hinted, "trusted",
			`{"use_cases":[{"mandatory":true,"document_sets":[[0],[0,0]],"purpose_hints":{"org.example.max":2147483647,"org.example.min":-2147483648}},{"mandatory":false,"document_sets":[],"purpose_hints":{}}],"signed":true,"signed_by_trusted_reader":true}`},
		"untrusted whole request: signed, untrusted": {&trusted, []testReader{other}, hinted, "untrusted",
			`{"use_cases":[{"mandatory":true,"document_sets":[[0],[0,0]],"purpose_hints":{"org.example.max":2147483647,"org.example.min":-2147483648}},{"mandatory":false,"document_sets":[],"purpose_hints":{}}],"signed":true,"signed_by_trusted_reader":false}`},
		"document trust alone: unsigned": {&trusted, nil, infoBytes(t, map[string]any{}), "trusted",
			`{"use_cases":[],"signed":false,"signed_by_trusted_reader":false}`},
		// Known fields this side can't read: the request stands, its
		// signature checked over the information as received, which isn't
		// shown.
		"whole request, unreadable information": {nil, []testReader{trusted}, infoBytes(t, map[string]any{"useCases": nil}), "trusted", `null`},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := h.w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			ev := decode[proximityEvent](t, p.HandleMessage(NewOperation(0), wholeRequest(t, p, tc.doc, tc.all, tc.info)))
			if ev.Event != "request" {
				t.Fatalf("HandleMessage = %+v", ev)
			}
			got := decode[requestJSON](t, p.Request())
			if got.Reader.Status != tc.wantStatus || string(got.RequestInfo) != tc.wantInfo {
				t.Errorf("reader %s, request_info %s; want %s, %s", got.Reader.Status, got.RequestInfo, tc.wantStatus, tc.wantInfo)
			}
		})
	}
}

// The wallet receives optional request information while advertising its supported profile.
func TestSessions_ProximityOptionalRequestInfo(t *testing.T) {
	trusted := newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, trusted)
	h.receive(t)
	hinted := infoBytes(t, map[string]any{"useCases": []any{
		map[string]any{"mandatory": true, "documentSets": [][]int{{0}}, "purposeHints": map[string]int{"org.example.purpose": 3, "org.example.negative": -2}},
	}})
	for name, tc := range map[string]struct {
		checksCapability bool
		wantInfo         string
	}{
		"reader sends optional information": {true,
			`{"use_cases":[{"mandatory":true,"document_sets":[[0]],"purpose_hints":{"org.example.negative":-2,"org.example.purpose":3}}],"signed":true,"signed_by_trusted_reader":true}`},
		"reader omits information": {false, `null`},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := h.w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			qr := decode[struct {
				QRCode string `json:"qr_code"`
			}](t, p.Engagement()).QRCode
			advertised, err := proximitytest.ExtendedRequestSupport(qr)
			if err != nil {
				t.Fatal(err)
			}
			if advertised {
				t.Fatal("the engagement advertises unsupported extended document alternatives")
			}
			msg := wholeRequest(t, p, &trusted, nil, nil)
			if tc.checksCapability {
				msg = wholeRequest(t, p, nil, []testReader{trusted}, hinted)
			}
			ev := decode[proximityEvent](t, p.HandleMessage(NewOperation(0), msg))
			if ev.Event != "request" {
				t.Fatalf("HandleMessage = %+v", ev)
			}
			got := decode[requestJSON](t, p.Request())
			if got.Reader.Status != "trusted" || string(got.RequestInfo) != tc.wantInfo {
				t.Errorf("reader %s, request_info %s; want trusted, %s", got.Reader.Status, got.RequestInfo, tc.wantInfo)
			}
		})
	}
}

// A refused request — an untrusted whole-request signer under
// require_trusted_mdoc_reader, or information that isn't
// #6.24(bstr .cbor map) — leaves request_info null.
func TestSessions_ProximityRequestInfoRefused(t *testing.T) {
	trusted, other := newTestReader(t), newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, trusted)
	h.receive(t)
	strict := h.withConfig(t, map[string]any{"mdoc_reader_roots": trusted.caPEM, "require_trusted_mdoc_reader": true})
	for name, tc := range map[string]struct {
		h    harness
		all  []testReader
		info []byte
		code string
	}{
		"untrusted whole-request signer": {strict, []testReader{other}, infoBytes(t, map[string]any{}), CodeUntrustedVerifier},
		"untagged information":           {h, []testReader{trusted}, []byte{0xa0}, CodeProtocol},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := tc.h.w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			ev := decode[proximityEvent](t, p.HandleMessage(NewOperation(0), wholeRequest(t, p, &trusted, tc.all, tc.info)))
			if ev.Event != "ended" || !strings.HasPrefix(ev.Error, "["+tc.code+"]") {
				t.Errorf("HandleMessage = %+v, want ended with %s", ev, tc.code)
			}
			if got := string(decode[requestJSON](t, p.Request()).RequestInfo); got != "null" {
				t.Errorf("request_info %s, want null", got)
			}
		})
	}
}

// A request changed after its reader signed it ends the session as
// untrusted_verifier, with a termination to send, whether or not
// require_trusted_mdoc_reader is set: here it says the family_name
// isn't kept, where the trusted reader signed that it is. Request then
// has no reader name, claimed name or certificate, and no document.
func TestSessions_ProximityChangedRequestRefused(t *testing.T) {
	trusted := newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, trusted)
	h.receive(t)
	strict := h.withConfig(t, map[string]any{"mdoc_reader_roots": trusted.caPEM, "require_trusted_mdoc_reader": true})
	type request struct {
		Reader struct {
			Status      string   `json:"status"`
			Name        string   `json:"name"`
			ClaimedName string   `json:"claimed_name"`
			Chain       []string `json:"chain"`
		} `json:"reader"`
		Documents []struct {
			Elements []struct {
				Retain bool `json:"retain"`
			} `json:"elements"`
		} `json:"documents"`
	}

	p, err := h.w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	ev := decode[proximityEvent](t, p.HandleMessage(NewOperation(0), builtRequest(t, p, &trusted, nil, nil, nil, false)))
	got := decode[request](t, p.Request())
	if ev.Event != "request" || got.Reader.Status != "trusted" || got.Reader.Name == "" || len(got.Documents) != 1 || len(got.Documents[0].Elements) != 1 || !got.Documents[0].Elements[0].Retain {
		t.Fatalf("as signed: %+v, %+v; want a request from the trusted reader, the element kept", ev, got)
	}

	for name, hh := range map[string]harness{"by default": h, "require_trusted_mdoc_reader": strict} {
		t.Run(name, func(t *testing.T) {
			p, err := hh.w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			ev := decode[proximityEvent](t, p.HandleMessage(NewOperation(0), builtRequest(t, p, &trusted, nil, nil, nil, true)))
			if ev.Event != "ended" || ev.Send == "" || ev.Reason != "error" || !strings.HasPrefix(ev.Error, "["+CodeUntrustedVerifier+"]") {
				t.Errorf("HandleMessage = %+v, want ended with a termination and %s", ev, CodeUntrustedVerifier)
			}
			got := decode[request](t, p.Request())
			if got.Reader.Status != "invalid" || got.Reader.Name != "" || got.Reader.ClaimedName != "" || len(got.Reader.Chain) != 0 || len(got.Documents) != 0 {
				t.Errorf("Request = %+v, want an invalid reader with no name, no certificate and no document", got)
			}
		})
	}
}

// A document request's information reaches its document's
// request_info whole, alternatives in order and issuer identifiers as
// base64; it is an explicit null without any, and when it can't be
// read, the request answered either way.
func TestSessions_ProximityDocumentRequestInfo(t *testing.T) {
	trusted := newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, trusted)
	h.receive(t)
	ns := walletflowtest.NameSpace
	for name, tc := range map[string]struct {
		docInfo any
		want    string
	}{
		"none":  {nil, `null`},
		"empty": {map[string]any{}, `{"alternative_data_elements":[],"issuer_identifiers":[]}`},
		"alternatives and issuers": {map[string]any{
			"alternativeDataElements": []any{map[string]any{
				"requestedElement":       []string{ns, "family_name"},
				"alternativeElementSets": [][][]string{{{ns, "given_name"}, {ns, "birth_date"}}, {{"org.example.other", "name"}}},
			}},
			"issuerIdentifiers": [][]byte{{0xfb, 0xff}, {1}},
		}, `{"alternative_data_elements":[{"requested_element":{"namespace":"` + ns + `","identifier":"family_name"},` +
			`"alternative_element_sets":[[{"namespace":"` + ns + `","identifier":"given_name"},{"namespace":"` + ns + `","identifier":"birth_date"}],` +
			`[{"namespace":"org.example.other","identifier":"name"}]]}],"issuer_identifiers":["+/8=","AQ=="]}`},
		"unreadable": {map[string]any{"issuerIdentifiers": []string{"not bytes"}}, `null`},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := h.w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			ev := decode[proximityEvent](t, p.HandleMessage(NewOperation(0), wholeRequestWithDocInfo(t, p, nil, []testReader{trusted}, nil, tc.docInfo)))
			if ev.Event != "request" {
				t.Fatalf("HandleMessage = %+v", ev)
			}
			got := decode[struct {
				Documents []struct {
					RequestInfo json.RawMessage `json:"request_info"`
				} `json:"documents"`
			}](t, p.Request())
			if len(got.Documents) != 1 || string(got.Documents[0].RequestInfo) != tc.want {
				t.Errorf("documents %+v, want one with request_info %s", got.Documents, tc.want)
			}
		})
	}
}
