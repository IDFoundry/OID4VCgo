package mdoc

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// ClaimValuesForMatching reads issuer-signed element values for DCQL comparisons.
// It preserves each tag's encoded content, including the original offset of a
// timestamp and the byte string of a bignum. Call Verify to authenticate the data.
func (s IssuerSigned) ClaimValuesForMatching() (map[string]map[string]any, error) {
	wire, err := s.issuerNameSpacesWire()
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]any, len(wire))
	for namespace, items := range wire {
		values := make(map[string]any, len(items))
		for _, raw := range items {
			var item struct {
				Name  string          `cbor:"elementIdentifier"`
				Value cbor.RawMessage `cbor:"elementValue"`
			}
			if err := unwrapTag24(raw, &item); err != nil {
				return nil, err
			}
			if _, seen := values[item.Name]; seen {
				return nil, fmt.Errorf("mdoc: repeated element %q in %q", item.Name, namespace)
			}
			value, err := matchingValue(item.Value)
			if err != nil {
				return nil, fmt.Errorf("mdoc: element %q in %q: %w", item.Name, namespace, err)
			}
			values[item.Name] = value
		}
		out[namespace] = values
	}
	return out, nil
}

// Go's usual decoding of tag 0/1 to time.Time and tag 2/3 to big.Int loses
// the original content needed for RFC 8949 §6.1's JSON conversion.
func matchingValue(raw cbor.RawMessage) (any, error) {
	if len(raw) != 0 && raw[0]>>5 == 6 {
		var tag cbor.RawTag
		if err := decMode.Unmarshal(raw, &tag); err != nil {
			return nil, err
		}
		content, err := matchingValue(tag.Content)
		if err != nil {
			return nil, err
		}
		return cbor.Tag{Number: tag.Number, Content: content}, nil
	}
	var value any
	err := decMode.Unmarshal(raw, &value)
	return value, err
}
