package sdjwtvc

import (
	"os"
	"strings"
	"testing"
)

// Known-answer tests reproducing RFC 9901's own worked examples
// verbatim (§4.2.1, §4.2.2, §4.2.3, §4.2.4.2) — these must match the
// spec's exact bytes, independent of anything this package's own
// encoder does, since they parse/hash strings taken directly from the
// RFC text rather than round-tripping through NewObjectDisclosure.

func TestParseDisclosure_RFC9901_ObjectProperty(t *testing.T) {
	// RFC 9901 §4.2.1: ["_26bc4LT-ac6q2KI6cBW5es", "family_name", "Möbius"]
	const encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"

	d, err := ParseDisclosure(encoded)
	if err != nil {
		t.Fatalf("ParseDisclosure: %v", err)
	}
	if d.Salt != "_26bc4LT-ac6q2KI6cBW5es" {
		t.Errorf("Salt = %q", d.Salt)
	}
	if d.Name != "family_name" {
		t.Errorf("Name = %q", d.Name)
	}
	if d.Value != "Möbius" {
		t.Errorf("Value = %q", d.Value)
	}
	if d.IsArrayElement() {
		t.Errorf("IsArrayElement() = true, want false")
	}
}

// The RFC's Disclosure with a nonzero unused bit in its last character
// decodes to the same bytes under a lenient decoder: it's refused.
func TestParseDisclosure_RefusesNonCanonicalBase64(t *testing.T) {
	const encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl1"
	if _, err := ParseDisclosure(encoded); err == nil {
		t.Error("ParseDisclosure accepted a non-canonical encoding")
	}
}

// A Disclosure is base64url without line breaks (RFC 9901 §4.2.1, RFC
// 7515 §2): one broken across lines is refused rather than read as the
// same Disclosure.
func TestParseDisclosure_RefusesLineBreaks(t *testing.T) {
	const encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
	if _, err := ParseDisclosure(encoded); err != nil {
		t.Fatalf("ParseDisclosure: %v", err)
	}
	for _, s := range []string{encoded[:10] + "\r\n" + encoded[10:], encoded + "\n"} {
		if _, err := ParseDisclosure(s); err == nil {
			t.Errorf("ParseDisclosure accepted %q", s)
		}
	}
}

func TestDisclosureDigest_RFC9901_ObjectProperty(t *testing.T) {
	const encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
	const wantDigest = "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"

	d, err := ParseDisclosure(encoded)
	if err != nil {
		t.Fatalf("ParseDisclosure: %v", err)
	}
	got, err := d.Digest(SHA256)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if got != wantDigest {
		t.Errorf("Digest = %q, want %q", got, wantDigest)
	}
}

func TestParseDisclosure_RFC9901_ArrayElement(t *testing.T) {
	// RFC 9901 §4.2.2: ["lklxF5jMYlGTPUovMNIvCA", "FR"]
	const encoded = "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"

	d, err := ParseDisclosure(encoded)
	if err != nil {
		t.Fatalf("ParseDisclosure: %v", err)
	}
	if d.Salt != "lklxF5jMYlGTPUovMNIvCA" {
		t.Errorf("Salt = %q", d.Salt)
	}
	if d.Value != "FR" {
		t.Errorf("Value = %q", d.Value)
	}
	if !d.IsArrayElement() {
		t.Errorf("IsArrayElement() = false, want true")
	}
}

func TestDisclosureDigest_RFC9901_ArrayElement(t *testing.T) {
	// RFC 9901 §4.2.4.2: digest of the §4.2.2 array-element Disclosure.
	const encoded = "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"
	const wantDigest = "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs"

	d, err := ParseDisclosure(encoded)
	if err != nil {
		t.Fatalf("ParseDisclosure: %v", err)
	}
	got, err := d.Digest(SHA256)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if got != wantDigest {
		t.Errorf("Digest = %q, want %q", got, wantDigest)
	}
}

func TestNewObjectDisclosure_RoundTrip(t *testing.T) {
	d, err := NewObjectDisclosure("given_name", "Alice")
	if err != nil {
		t.Fatalf("NewObjectDisclosure: %v", err)
	}
	encoded, err := d.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	parsed, err := ParseDisclosure(encoded)
	if err != nil {
		t.Fatalf("ParseDisclosure: %v", err)
	}
	if parsed.Salt != d.Salt || parsed.Name != d.Name || parsed.Value != d.Value {
		t.Errorf("round trip mismatch: got %+v, want %+v", parsed, d)
	}

	d1, err := NewObjectDisclosure("x", "y")
	if err != nil {
		t.Fatalf("NewObjectDisclosure: %v", err)
	}
	d2, err := NewObjectDisclosure("x", "y")
	if err != nil {
		t.Fatalf("NewObjectDisclosure: %v", err)
	}
	if d1.Salt == d2.Salt {
		t.Errorf("two disclosures for identical input got the same salt")
	}
}

func TestNewObjectDisclosure_RejectsReservedNames(t *testing.T) {
	for _, name := range []string{"_sd", "_sd_alg", "..."} {
		if _, err := NewObjectDisclosure(name, "v"); err == nil {
			t.Errorf("NewObjectDisclosure(%q, ...) succeeded, want error", name)
		}
	}
}

func TestParseDisclosure_RejectsReservedNames(t *testing.T) {
	for _, name := range []string{"_sd", "_sd_alg", "..."} {
		d := mustEncodeJSONArray(t, []any{"c2FsdA", name, "v"})
		if _, err := ParseDisclosure(d); err == nil {
			t.Errorf("ParseDisclosure accepted claim name %q", name)
		}
	}
}

// A Disclosure's salt and claim name are strings (RFC 9901 §4.2.1,
// §4.2.2): null is refused rather than read as "". A disclosed object
// with a member twice is refused.
func TestParseDisclosureRefusesNullAndDuplicates(t *testing.T) {
	for name, raw := range map[string]string{
		"a null salt":                 `[null,"given_name","Erika"]`,
		"a null name":                 `["salt",null,"Erika"]`,
		"a null array-element salt":   `[null,"Erika"]`,
		"a numeric name":              `["salt",1,"Erika"]`,
		"a value with a member twice": `["salt","address",{"city":"A","city":"B"}]`,
	} {
		if _, err := ParseDisclosure(b64.EncodeToString([]byte(raw))); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := ParseDisclosure(b64.EncodeToString([]byte(`["salt","given_name","Erika"]`))); err != nil {
		t.Errorf("a valid disclosure: %v", err)
	}
}

// RFC 9901 section 5.2 publishes the complete presentation and the holder's
// expected hash. Use its original issuer JWT and selected disclosures.
func TestPresentationHashRFC9901(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9901-section-5-2.sd-jwt")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.SDHash(SHA256)
	if err != nil || got != "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY" {
		t.Fatalf("presentation hash = %q, %v", got, err)
	}
}
