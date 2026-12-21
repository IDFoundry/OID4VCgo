package mobile

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ABI.md lists the keys of each configuration and request object, and
// of the records it describes, as quoted, comma-separated lists; each
// list names exactly the json tags of the struct the façade decodes or
// encodes, so the document and the code can't drift apart.
func TestABIDocumentsEveryKey(t *testing.T) {
	doc, err := os.ReadFile("ABI.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	for _, c := range []struct {
		name  string
		keys  []string
		value any
	}{
		{"NewWallet configuration", walletConfigurationKeys(t, text), config{}},
		{"ProximityReader configuration", abiKeys(t, text, "The configuration is `{", "}`"), proximityReaderConfig{}},
		{"crl_distribution_points", abiKeys(t, text, "`crl_distribution_points` lists `{", "}`"), crlDistributionPoint{}},
		{"RespondDocuments answers", abiKeys(t, text, "`answersJSON` is `[{", "}]`"), mdocAnswer{}},
		{"RequestDocuments requests", abiKeys(t, text, "`requestsJSON` is `[{", "}]`"), readerDocumentRequest{}},
		{"credential summary", abiKeys(t, text, "A credential **summary** is `{", "\n\n"), credentialSummary{}},
		{"pending deferred credential", abiKeys(t, text, "A **pending** deferred credential is `{", "}`"), deferredJSON{}},
		{"verified document", abiKeys(t, text, "`verified` is `{", "}`"), verifiedJSON{}},
	} {
		tags := jsonKeys(reflect.TypeOf(c.value))
		for _, k := range c.keys {
			if !slices.Contains(tags, k) {
				t.Errorf("%s: ABI.md lists %q, which %T doesn't decode or encode", c.name, k, c.value)
			}
		}
		for _, k := range tags {
			if !slices.Contains(c.keys, k) {
				t.Errorf("%s: %T has %q, which ABI.md's list leaves out", c.name, c.value, k)
			}
		}
	}
}

// walletConfigurationKeys are the top-level keys of the JSON example
// under "NewWallet(configJSON, keys, credentials, provider)".
func walletConfigurationKeys(t *testing.T, text string) []string {
	t.Helper()
	example := abiText(t, text, "`NewWallet(configJSON, keys, credentials, provider)`:\n\n```json\n", "\n```")
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(example), &object); err != nil {
		t.Fatalf("ABI.md's NewWallet example isn't a JSON object: %v", err)
	}
	keys := make([]string, 0, len(object))
	for k := range object {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// abiKeys are the quoted keys between the first anchor in text and end
// after it.
func abiKeys(t *testing.T, text, anchor, end string) []string {
	t.Helper()
	var keys []string
	for _, m := range regexp.MustCompile(`"([a-z0-9_]+)"`).FindAllStringSubmatch(abiText(t, text, anchor, end), -1) {
		keys = append(keys, m[1])
	}
	if len(keys) == 0 {
		t.Fatalf("ABI.md lists no keys after %q", anchor)
	}
	return keys
}

// abiText is the text between the first anchor in text and end after
// it.
func abiText(t *testing.T, text, anchor, end string) string {
	t.Helper()
	i := strings.Index(text, anchor)
	if i < 0 {
		t.Fatalf("ABI.md has no %q", anchor)
	}
	s := text[i+len(anchor):]
	j := strings.Index(s, end)
	if j < 0 {
		t.Fatalf("ABI.md: no %q after %q", end, anchor)
	}
	return s[:j]
}

// jsonKeys are the names the json tags of a struct type's own fields
// give; an embedded struct without a tag contributes its own.
func jsonKeys(st reflect.Type) []string {
	var keys []string
	for i := range st.NumField() {
		f := st.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case name == "-":
		case name != "":
			keys = append(keys, name)
		case f.Anonymous && f.Type.Kind() == reflect.Struct:
			keys = append(keys, jsonKeys(f.Type)...)
		}
	}
	return keys
}
