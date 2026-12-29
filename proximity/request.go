package proximity

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/internal/identifier"
	"go.idfoundry.dev/oid4vcgo/internal/mdocage"
	"go.idfoundry.dev/oid4vcgo/internal/mdocresponse"
	"go.idfoundry.dev/oid4vcgo/internal/strictcbor"
)

// deviceRequestVersion is the DeviceRequest version this package writes
// (§8.3.2.1.2.1). ParseDeviceRequest accepts any 1.x.
const deviceRequestVersion = "1.0"

// DocRequest is one document request from a DeviceRequest
// (§8.3.2.1.2.1).
type DocRequest struct {
	// DocType is the requested document type, e.g.
	// "org.iso.18013.5.1.mDL".
	DocType string

	// Elements are the requested [namespace, element] pairs, in the
	// order the request lists them — the form BuildDeviceResponse takes
	// the consented ones in.
	Elements [][2]string

	// IntentToRetain is each requested element's intentToRetain flag:
	// whether the reader says it will keep the value after the
	// transaction, for the consent prompt. It is the reader's word,
	// which nothing enforces, and only as good as the reader is known:
	// reader authentication signs it, inside ItemsRequestBytes, so a
	// ReaderTrusted reader said it; an unsigned request's flags are
	// anyone's. Show a true flag whoever asks, and never a false one
	// as a promise that the value won't be kept.
	IntentToRetain map[[2]string]bool

	// ItemsRequestBytes is the request's ItemsRequestBytes exactly as
	// received — #6.24(bstr .cbor ItemsRequest) — since reader
	// authentication (§9.1.4) signs these bytes.
	ItemsRequestBytes []byte

	// ReaderAuth is the request's readerAuth COSE_Sign1 as received, or
	// nil: DeviceSession.VerifyReaderAuthContext checks it.
	ReaderAuth []byte

	// RequestInfo is the document request's DocRequestInfo (its
	// ItemsRequest's requestInfo), decoded: its alternatives and the
	// issuers the reader accepts. It is nil when the request carries
	// none, and when its known members couldn't be read
	// (RequestInfoError). Reader authentication signs it, inside
	// ItemsRequestBytes, so a verified readerAuth or readerAuthAll
	// covers it.
	RequestInfo *DocRequestInfo

	// RequestInfoError is why RequestInfo is nil though the request
	// carries requestInfo: its known members don't have the shape
	// DocRequestInfo describes, or exceed one of this package's limits.
	// It wraps ErrCBORValidation, and is nil otherwise. The document
	// request stands without the information.
	RequestInfoError error
}

type wireDeviceRequest struct {
	Version     string           `cbor:"version"`
	DocRequests []wireDocRequest `cbor:"docRequests"`
}

type wireDocRequest struct {
	ItemsRequest cbor.RawMessage `cbor:"itemsRequest"`
	ReaderAuth   cbor.RawMessage `cbor:"readerAuth,omitempty"`
}

type wireItemsRequest struct {
	DocType    string          `cbor:"docType"`
	NameSpaces cbor.RawMessage `cbor:"nameSpaces"`
	// RequestInfo is the DocRequestInfo as received, nil when absent:
	// parseDocRequestInfo reads it.
	RequestInfo cbor.RawMessage `cbor:"requestInfo,omitempty"`
}

// Limits on what one DeviceRequest may ask for, as mdocdcapi's: each
// document and element is a line on the holder's consent screen, and
// anyone who saw the QR code can send a request.
const (
	// MaxDocRequests is the most documents one request may ask for.
	MaxDocRequests = 8
	// MaxRequestedElements is the most data elements one request may
	// ask for, across its documents.
	MaxRequestedElements = 256
)

// ParseDeviceRequest decodes a DeviceRequest (§8.3.2.1.2.1), as
// DeviceSession.HandleSessionEstablishment or HandleSessionData
// returns it. An error wraps ErrCBORDecoding for bytes that aren't
// well-formed CBOR, or ErrCBORValidation for well-formed CBOR that isn't
// a DeviceRequest — one asking for a document type twice among them, or
// with a requestInfo that isn't a map: answer either with
// DeviceSession.ErrorResponse. A requestInfo map whose known members it
// can't read leaves that DocRequest's RequestInfo nil, with
// RequestInfoError saying why, and the request stands.
//
// ParseDeviceRequest reads only the document requests: a second-edition
// request's readerAuthAll and deviceRequestInfo are neither checked nor
// returned, so a request signed only as a whole looks unsigned here.
// DecodeDeviceRequest reads, and checks, the whole request.
func ParseDeviceRequest(b []byte) ([]DocRequest, error) {
	req, err := decodeWireDeviceRequest(b)
	if err != nil {
		return nil, err
	}
	return parseDocRequests(req.DocRequests)
}

// DecodeDeviceRequest decodes a whole DeviceRequest (§8.3.2.1.2.1), as
// DeviceSession.HandleSessionEstablishment or HandleSessionData returns
// it: its document requests, as ParseDeviceRequest, and the second
// edition's readerAuthAll and deviceRequestInfo, whatever its 1.x
// version. VerifyDeviceRequest then checks its signatures.
//
// It is stricter than ParseDeviceRequest about what it reads:
// readerAuthAll, when present, must be an array of 1 to
// MaxReaderSignatures signatures (their contents are checked by
// VerifyDeviceRequest), and deviceRequestInfo, when present, must be
// #6.24(bstr .cbor map) of at most MaxDeviceRequestInfoBytes; neither
// may be null. Its known fields are read only when they have the
// shape RequestInfo describes, within this package's
// other Max limits, with every document index naming one of the
// request's DocRequests: otherwise the request stands without them
// (RequestInfo is nil and RequestInfoError says why), since the second
// edition is still a draft, and its signatures
// are still checked over the information as received. Nothing is
// truncated to fit. Unknown fields are accepted, and signed as
// received.
//
// An error wraps ErrCBORDecoding for bytes, or embedded
// deviceRequestInfo bytes, that aren't well-formed CBOR, or
// ErrCBORValidation for well-formed CBOR that isn't such a DeviceRequest:
// answer either with DeviceSession.ErrorResponse.
func DecodeDeviceRequest(b []byte) (*DeviceRequest, error) {
	req, err := decodeWireDeviceRequest(b)
	if err != nil {
		return nil, err
	}
	docs, err := parseDocRequests(req.DocRequests)
	if err != nil {
		return nil, err
	}
	var info, all []byte
	var haveInfo, haveAll bool
	err = strictcbor.Entries(b, func(key, value []byte) error {
		var name string
		if len(key) == 0 || key[0]>>5 != 3 || decMode.Unmarshal(key, &name) != nil {
			return nil
		}
		switch name {
		case "deviceRequestInfo":
			info, haveInfo = value, true
		case "readerAuthAll":
			all, haveAll = value, true
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("proximity: decode DeviceRequest: %w: %w", ErrCBORValidation, err)
	}

	out := &DeviceRequest{decoded: true, docs: cloneDocRequests(docs)}
	if haveAll {
		err := arrayItems(all, MaxReaderSignatures, "readerAuthAll", func(_ int, sig []byte) error {
			out.readerAuthAll = append(out.readerAuthAll, bytes.Clone(sig))
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("proximity: %w", err)
		}
		if len(out.readerAuthAll) == 0 {
			return nil, fmt.Errorf("proximity: readerAuthAll is empty: %w", ErrCBORValidation)
		}
	}
	if haveInfo {
		var unread error
		if out.info, unread, err = parseDeviceRequestInfo(info, len(docs)); err != nil {
			return nil, fmt.Errorf("proximity: %w", err)
		}
		if unread != nil {
			out.infoErr = fmt.Errorf("proximity: deviceRequestInfo: %w", unread)
		}
		out.infoBytes = bytes.Clone(info)
	}
	return out, nil
}

// decodeWireDeviceRequest decodes b's version and document requests,
// the part of a DeviceRequest both parsers read, after checking its
// size and well-formedness (duplicate keys at every depth included).
func decodeWireDeviceRequest(b []byte) (wireDeviceRequest, error) {
	if len(b) > MaxMessageBytes {
		return wireDeviceRequest{}, fmt.Errorf("proximity: DeviceRequest is %d bytes, over %d: %w", len(b), MaxMessageBytes, ErrCBORDecoding)
	}
	if err := decMode.Wellformed(b); err != nil {
		return wireDeviceRequest{}, fmt.Errorf("proximity: decode DeviceRequest: %w: %w", ErrCBORDecoding, err)
	}
	var req wireDeviceRequest
	if err := decMode.Unmarshal(b, &req); err != nil {
		return wireDeviceRequest{}, fmt.Errorf("proximity: decode DeviceRequest: %w: %w", ErrCBORValidation, err)
	}
	if !strings.HasPrefix(req.Version, "1.") {
		return wireDeviceRequest{}, fmt.Errorf("proximity: DeviceRequest version %q, want 1.x: %w", req.Version, ErrCBORValidation)
	}
	return req, nil
}

// parseDocRequests checks and decodes a DeviceRequest's docRequests.
func parseDocRequests(docRequests []wireDocRequest) ([]DocRequest, error) {
	if len(docRequests) == 0 {
		return nil, fmt.Errorf("proximity: DeviceRequest has no docRequests: %w", ErrCBORValidation)
	}
	if len(docRequests) > MaxDocRequests {
		return nil, fmt.Errorf("proximity: DeviceRequest has %d docRequests, over %d: %w", len(docRequests), MaxDocRequests, ErrCBORValidation)
	}

	out := make([]DocRequest, 0, len(docRequests))
	elements := 0
	for i, dr := range docRequests {
		parsed, err := parseDocRequest(dr)
		if err != nil {
			return nil, fmt.Errorf("proximity: docRequests[%d]: %w", i, err)
		}
		// A DeviceResponse carries one document of each type, so a
		// reader asks for each type once.
		if slices.ContainsFunc(out, func(d DocRequest) bool { return d.DocType == parsed.DocType }) {
			return nil, fmt.Errorf("proximity: DeviceRequest asks for %q twice: %w", parsed.DocType, ErrCBORValidation)
		}
		if elements += len(parsed.Elements); elements > MaxRequestedElements {
			return nil, fmt.Errorf("proximity: DeviceRequest asks for over %d data elements: %w", MaxRequestedElements, ErrCBORValidation)
		}
		out = append(out, parsed)
	}
	return out, nil
}

func parseDocRequest(dr wireDocRequest) (DocRequest, error) {
	if dr.ItemsRequest == nil {
		return DocRequest{}, fmt.Errorf("no itemsRequest: %w", ErrCBORValidation)
	}
	itemsRequest, err := unwrapTag24(dr.ItemsRequest)
	if err != nil {
		return DocRequest{}, fmt.Errorf("decode ItemsRequestBytes: %w: %w", ErrCBORValidation, err)
	}
	if err := decMode.Wellformed(itemsRequest); err != nil {
		return DocRequest{}, fmt.Errorf("decode ItemsRequest: %w: %w", ErrCBORDecoding, err)
	}
	var items wireItemsRequest
	if err := decMode.Unmarshal(itemsRequest, &items); err != nil {
		return DocRequest{}, fmt.Errorf("decode ItemsRequest: %w: %w", ErrCBORValidation, err)
	}
	if items.DocType == "" {
		return DocRequest{}, fmt.Errorf("ItemsRequest has no docType: %w", ErrCBORValidation)
	}
	// Typed decode first, for its type and duplicate-key checks; then
	// the ordered walk for the request's own element order.
	var typed map[string]map[string]bool
	if err := decMode.Unmarshal(items.NameSpaces, &typed); err != nil {
		return DocRequest{}, fmt.Errorf("decode nameSpaces: %w: %w", ErrCBORValidation, err)
	}
	if len(typed) == 0 {
		return DocRequest{}, fmt.Errorf("ItemsRequest has no nameSpaces: %w", ErrCBORValidation)
	}
	if err := mdocage.CheckRequest(items.DocType, typed); err != nil {
		return DocRequest{}, fmt.Errorf("%w: %w", ErrCBORValidation, err)
	}
	requested := 0
	for _, elements := range typed {
		requested += len(elements)
	}
	if requested > MaxRequestedElements {
		return DocRequest{}, fmt.Errorf("ItemsRequest asks for %d data elements, over %d: %w", requested, MaxRequestedElements, ErrCBORValidation)
	}

	if err := identifier.Check(items.DocType); err != nil {
		return DocRequest{}, fmt.Errorf("docType: %w: %w", err, ErrCBORValidation)
	}
	out := DocRequest{
		DocType:           items.DocType,
		IntentToRetain:    map[[2]string]bool{},
		ItemsRequestBytes: []byte(dr.ItemsRequest),
	}
	if dr.ReaderAuth != nil {
		out.ReaderAuth = []byte(dr.ReaderAuth)
	}
	namespaces, nsValues, err := orderedMapEntries(items.NameSpaces)
	if err != nil {
		return DocRequest{}, err
	}
	for i, ns := range namespaces {
		elements, _, err := orderedMapEntries(nsValues[i])
		if err != nil {
			return DocRequest{}, err
		}
		if len(elements) == 0 {
			return DocRequest{}, fmt.Errorf("namespace %q requests no elements: %w", ns, ErrCBORValidation)
		}
		if err := identifier.Check(ns); err != nil {
			return DocRequest{}, fmt.Errorf("namespace: %w: %w", err, ErrCBORValidation)
		}
		for _, el := range elements {
			if err := identifier.Check(el); err != nil {
				return DocRequest{}, fmt.Errorf("data element: %w: %w", err, ErrCBORValidation)
			}
			pair := [2]string{ns, el}
			out.Elements = append(out.Elements, pair)
			out.IntentToRetain[pair] = typed[ns][el]
		}
	}
	if items.RequestInfo != nil {
		info, unread, err := parseDocRequestInfo(items.RequestInfo, out.Elements)
		if err != nil {
			return DocRequest{}, err
		}
		if unread != nil {
			out.RequestInfoError = fmt.Errorf("proximity: requestInfo: %w", unread)
		}
		out.RequestInfo = info
	}
	return out, nil
}

// orderedMapEntries walks raw, a CBOR map with text-string keys, and
// returns its keys in encoded order with each value's raw bytes —
// order a Go map can't keep. raw has already been decoded once with
// decMode, so its structure is known to be valid.
func orderedMapEntries(raw []byte) (keys []string, values []cbor.RawMessage, err error) {
	n, indefinite, rest, err := cborMapHeader(raw)
	if err != nil {
		return nil, nil, err
	}
	for i := uint64(0); indefinite || i < n; i++ {
		if indefinite {
			if len(rest) == 0 {
				return nil, nil, fmt.Errorf("truncated map: %w", ErrCBORDecoding)
			}
			if rest[0] == 0xff {
				break
			}
		}
		var key string
		if rest, err = decMode.UnmarshalFirst(rest, &key); err != nil {
			return nil, nil, fmt.Errorf("decode map key: %w: %w", ErrCBORDecoding, err)
		}
		var value cbor.RawMessage
		if rest, err = decMode.UnmarshalFirst(rest, &value); err != nil {
			return nil, nil, fmt.Errorf("decode map value: %w: %w", ErrCBORDecoding, err)
		}
		keys = append(keys, key)
		values = append(values, value)
	}
	return keys, values, nil
}

// cborMapHeader decodes a CBOR map's header: its number of pairs, or
// indefinite, and the bytes after the header.
func cborMapHeader(raw []byte) (n uint64, indefinite bool, rest []byte, err error) {
	return cborHeader(raw, 5)
}

// cborHeader decodes the header of a CBOR array (major type 4) or map
// (5): its number of items or pairs, or indefinite, and the bytes after
// the header.
func cborHeader(raw []byte, major byte) (n uint64, indefinite bool, rest []byte, err error) {
	if len(raw) == 0 || raw[0]>>5 != major {
		return 0, false, nil, fmt.Errorf("not a CBOR %s: %w", map[byte]string{4: "array", 5: "map"}[major], ErrCBORDecoding)
	}
	info := raw[0] & 0x1f
	rest = raw[1:]
	switch {
	case info < 24:
		return uint64(info), false, rest, nil
	case info <= 27:
		size := 1 << (info - 24)
		if len(rest) < size {
			return 0, false, nil, fmt.Errorf("truncated map header: %w", ErrCBORDecoding)
		}
		for _, b := range rest[:size] {
			n = n<<8 | uint64(b)
		}
		return n, false, rest[size:], nil
	case info == 31:
		return 0, true, rest, nil
	default:
		return 0, false, nil, fmt.Errorf("invalid map header: %w", ErrCBORDecoding)
	}
}

// encodeDeviceRequest builds a DeviceRequest with one DocRequest for
// docType and elements (namespace → element identifiers), every
// intentToRetain false, and signed by sign if it isn't nil: it returns
// the readerAuth for the request's ItemsRequestBytes. Namespaces and
// elements are encoded sorted, so the same request always gives the
// same bytes.
func encodeDeviceRequest(docType string, elements map[string][]string, sign func(itemsRequestBytes []byte) ([]byte, error)) ([]byte, error) {
	doc := DocumentRequest{DocType: docType, Elements: elements}
	return encodeDeviceRequestDocuments([]DocumentRequestWithRetention{doc.withoutRetention()}, sign)
}

// encodeDeviceRequestDocuments is encodeDeviceRequest with a DocRequest
// for each of docs, in order, each signed by sign over its own
// ItemsRequestBytes.
func encodeDeviceRequestDocuments(docs []DocumentRequestWithRetention, sign func(itemsRequestBytes []byte) ([]byte, error)) ([]byte, error) {
	requests := make([]wireDocRequest, 0, len(docs))
	for _, d := range docs {
		doc, err := encodeDocRequest(d.DocType, d.Elements, sign)
		if err != nil {
			return nil, err
		}
		requests = append(requests, doc)
	}
	b, err := encMode.Marshal(wireDeviceRequest{
		Version:     deviceRequestVersion,
		DocRequests: requests,
	})
	if err != nil {
		return nil, fmt.Errorf("proximity: encode DeviceRequest: %w", err)
	}
	return b, nil
}

// encodeDocRequest builds one DocRequest, as encodeDeviceRequest
// describes.
func encodeDocRequest(docType string, elements map[string]map[string]bool, sign func(itemsRequestBytes []byte) ([]byte, error)) (wireDocRequest, error) {
	if docType == "" {
		return wireDocRequest{}, fmt.Errorf("proximity: docType is required")
	}
	if err := mdocage.CheckRequest(docType, elements); err != nil {
		return wireDocRequest{}, fmt.Errorf("proximity: %w", err)
	}
	nameSpaces := map[string]map[string]bool{}
	for ns, els := range elements {
		if len(els) == 0 {
			continue
		}
		nameSpaces[ns] = els
	}
	if len(nameSpaces) == 0 {
		return wireDocRequest{}, fmt.Errorf("proximity: request at least one element")
	}
	items, err := sortedEncMode.Marshal(struct {
		DocType    string                     `cbor:"docType"`
		NameSpaces map[string]map[string]bool `cbor:"nameSpaces"`
	}{docType, nameSpaces})
	if err != nil {
		return wireDocRequest{}, fmt.Errorf("proximity: encode ItemsRequest: %w", err)
	}
	itemsBytes, err := wrapTag24(items)
	if err != nil {
		return wireDocRequest{}, fmt.Errorf("proximity: encode ItemsRequestBytes: %w", err)
	}
	doc := wireDocRequest{ItemsRequest: itemsBytes}
	if sign != nil {
		if doc.ReaderAuth, err = sign(itemsBytes); err != nil {
			return wireDocRequest{}, err
		}
	}
	return doc, nil
}

// requestedSet is the [namespace, element] pairs a request asked for.
type requestedSet map[string]map[string]bool

func newRequestedSet(elements map[string]map[string]bool) requestedSet {
	set := requestedSet{}
	for ns, els := range elements {
		set[ns] = maps.Clone(els)
	}
	return set
}

// unrequested returns all unrequested paths in diagnostic order.
func (set requestedSet) unrequested(nameSpaces map[string]map[string]any, age mdocage.Answers) []string {
	return slices.Sorted(mdocresponse.UnrequestedElements(nameSpaces, set, age))
}
