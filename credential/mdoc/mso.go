package mdoc

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// DigestAlg identifies an MSO digest algorithm (Table 16).
type DigestAlg string

// The digest algorithms ISO/IEC 18013-5 allows in an MSO.
const (
	SHA256 DigestAlg = "SHA-256"
	SHA384 DigestAlg = "SHA-384"
	SHA512 DigestAlg = "SHA-512"
)

// mobileSecurityObjectVersion is the only value §12.3.4 defines for the
// MSO's own "version" member (distinct from DeviceResponse's "version").
const mobileSecurityObjectVersion = "1.0"

// MobileSecurityObject is the MSO (§12.3.4) — the payload IssuerAuth
// signs.
type MobileSecurityObject struct {
	Version         string               `cbor:"version"`
	DigestAlgorithm DigestAlg            `cbor:"digestAlgorithm"`
	ValueDigests    map[string]DigestIDs `cbor:"valueDigests"`
	DeviceKeyInfo   DeviceKeyInfo        `cbor:"deviceKeyInfo"`
	DocType         string               `cbor:"docType"`
	ValidityInfo    ValidityInfo         `cbor:"validityInfo"`

	// Status is OPTIONAL: MSO revocation information (§12.3.6) — see
	// its own doc comment for what's modeled.
	Status *Status `cbor:"status,omitempty"`
}

// Status is the MSO's own optional "status" element (§12.3.6.2): a
// pointer to an externally-hosted MSO revocation list, via either of
// §12.3.6's two mechanisms — status_list (draft-ietf-oauth-status-list,
// via StatusListRef, the same scope credential/sdjwtvc.Claims.Status
// already takes) or identifier_list (§12.3.6.4's ISO-defined status
// mechanism, via IdentifierListRef). §12.3.6 itself presents these as
// two alternative ways an issuer implements MSO revocation, not as a
// pair whose simultaneous use it explicitly forbids — the CDDL marks
// both members independently optional, with no stated exclusivity.
// Issue nonetheless rejects a Claims value that sets both, as this
// package's own conservative default (every worked example and every
// deployment this package has reason to expect picks one mechanism per
// MSO); relax this if a real, spec-compliant deployment ever needs
// both set at once.
//
// A decoded Status with neither member set is an MSO status naming only
// mechanisms this package doesn't model (another one, or a misspelt
// key): its members are ignored when decoding, but the Status itself is
// kept, so the MSO's status reads as unknown, not absent. A reader
// can't check it, and mustn't take the mdoc as having no status.
type Status struct {
	IdentifierList *IdentifierListRef `cbor:"identifier_list,omitempty"`
	StatusList     *StatusListRef     `cbor:"status_list,omitempty"`
}

// IdentifierListRef is the MSO's own "identifier_list" element
// (§12.3.6.2, §12.3.6.4): a pointer to an externally-hosted identifier
// list, the ISO-defined status mechanism beside StatusListRef — an mdoc
// reader treats this MSO as revoked if ID appears in the referenced list's own
// "identifiers" map, rather than by indexing into a bit-packed list.
// §12.3.6.4 recommends ID be unique (and ideally random) per MSO, to
// prevent it being used as a correlation handle across presentations.
// Certificate mirrors StatusListRef's own field: present, it's the mdoc
// reader's trust anchor for the identifier list's own x5chain; absent,
// that x5chain must instead chain to whatever certificate signed the
// MSO's own IssuerAuth x5chain certificate (the IACA certificate, for
// an mDL).
//
// This package models only the MSO-level pointer. Resolving it —
// fetching the identifier list and checking ID's membership — is the
// caller's, with package identifierlist (identifierlist.Ref converts
// from this type, and IdentifierListTrust binds the list's signer), or
// for a presented mdoc a verifier.StatusPolicy (TransactionsConfig.Status,
// mdocdcapi.VerifyParams.Status, proximity.WithStatus).
//
// Issue refuses a reference with no ID or URI, or whose Certificate
// isn't an X.509 certificate (see validate).
type IdentifierListRef struct {
	ID          []byte `cbor:"id"`
	URI         string `cbor:"uri"`
	Certificate []byte `cbor:"certificate,omitempty"`
}

// validate requires an identifier and an HTTPS URI the reader can fetch.
// A supplied certificate must parse as DER-encoded X.509 (ISO/IEC 18013-5
// 2nd-ed CD §12.3.6.2 and §12.3.6.4).
func (r *IdentifierListRef) validate() error {
	if len(r.ID) == 0 {
		return fmt.Errorf("mdoc: Claims.IdentifierList.ID is required")
	}
	if r.URI == "" {
		return fmt.Errorf("mdoc: Claims.IdentifierList.URI is required")
	}
	if !isHTTPSURL(r.URI) {
		return fmt.Errorf("mdoc: Claims.IdentifierList.URI %q isn't an https URL", r.URI)
	}
	return validateListCertificate("IdentifierList", r.Certificate)
}

// StatusListRef identifies an entry in a Token Status List by index and
// URI. The caller fetches the list and verifies its signature (ISO/IEC
// 18013-5 2nd-ed CD §12.3.6.2 and §12.3.6.5).
//
// Certificate optionally supplies a DER-encoded X.509 trust anchor for
// the list signer's chain. If omitted, the CA that issued the Document
// Signer certificate must also have signed the top certificate in the
// list signer's chain. For an mDL, that CA is the IACA.
//
// §12.3.6.5 requires the status list an mdoc references to use one bit
// per status (bits = 1). Neither Issue, which sees only this reference,
// nor statuslist enforces it, and a list with another bits value is
// still read correctly.
//
// Decoding refuses a status_list with no idx or no uri, both of which
// §12.3.6.2 requires: read as idx 0, a reference without one would
// report the status of whichever credential holds entry 0. It refuses
// a uri that isn't an https URL too, which no status check could fetch,
// so a verifier that reads the reference itself learns of it as well.
type StatusListRef struct {
	Idx         uint64 `cbor:"idx"`
	URI         string `cbor:"uri"`
	Certificate []byte `cbor:"certificate,omitempty"`
}

func (r *StatusListRef) validate() error {
	if r.URI == "" {
		return fmt.Errorf("mdoc: Claims.Status.URI is required")
	}
	if !isHTTPSURL(r.URI) {
		return fmt.Errorf("mdoc: Claims.Status.URI %q isn't an https URL", r.URI)
	}
	return validateListCertificate("Status", r.Certificate)
}

// Both revocation mechanisms encode an optional DER trust certificate
// (ISO/IEC 18013-5 second-edition CD §12.3.6.2).
func validateListCertificate(field string, der []byte) error {
	if len(der) == 0 {
		return nil
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return fmt.Errorf("mdoc: Claims.%s.Certificate isn't a DER X.509 certificate: %w", field, err)
	}
	return nil
}

// UnmarshalCBOR decodes a status_list element, refusing one without
// its required idx, or without an https uri.
func (r *StatusListRef) UnmarshalCBOR(data []byte) error {
	var wire struct {
		Idx         *uint64 `cbor:"idx"`
		URI         *string `cbor:"uri"`
		Certificate []byte  `cbor:"certificate,omitempty"`
	}
	if err := decMode.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Idx == nil {
		return fmt.Errorf("mdoc: the MSO's status_list has no idx")
	}
	if wire.URI == nil || *wire.URI == "" {
		return fmt.Errorf("mdoc: the MSO's status_list has no uri")
	}
	if !isHTTPSURL(*wire.URI) {
		return fmt.Errorf("mdoc: the MSO's status_list uri %q isn't an https URL", *wire.URI)
	}
	*r = StatusListRef{Idx: *wire.Idx, URI: *wire.URI, Certificate: wire.Certificate}
	return nil
}

// isHTTPSURL reports whether s is an https URL with a host: the only
// status list uri a status check fetches.
func isHTTPSURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// DigestIDs maps a DigestID (§12.3.4: an unsigned integer smaller than
// 2^31, unique within its namespace) to the digest of the matching
// IssuerSignedItemBytes.
type DigestIDs map[uint64][]byte

// DeviceKeyInfo carries the mdoc authentication public key (§12.3.4).
// KeyInfo (extra, mostly-RFU key metadata) isn't modeled — add it only
// once a concrete consumer needs it.
type DeviceKeyInfo struct {
	DeviceKey         CoseKey            `cbor:"deviceKey"`
	KeyAuthorizations *KeyAuthorizations `cbor:"keyAuthorizations,omitempty"`
}

// KeyAuthorizations scopes which namespaces/data elements the device
// key in the enclosing DeviceKeyInfo may authenticate (§12.3.4). A
// namespace listed in NameSpaces must not also appear as a key in
// DataElements.
type KeyAuthorizations struct {
	NameSpaces   []string            `cbor:"nameSpaces,omitempty"`
	DataElements map[string][]string `cbor:"dataElements,omitempty"`
}

// validate checks a present KeyAuthorizations (ISO/IEC 18013-5 2nd-ed
// CD §12.3.4). It needs at least one entry. A namespace granted in full
// cannot also have element-specific grants.
func (k *KeyAuthorizations) validate() error {
	if len(k.NameSpaces) == 0 && len(k.DataElements) == 0 {
		return fmt.Errorf("mdoc: KeyAuthorizations must not be empty if present")
	}
	for _, namespace := range k.NameSpaces {
		if _, ok := k.DataElements[namespace]; ok {
			return fmt.Errorf("mdoc: namespace %q must not appear in both KeyAuthorizations.NameSpaces and KeyAuthorizations.DataElements", namespace)
		}
	}
	return nil
}

// ValidityInfo describes the MSO's validity period (§12.3.4). All
// timestamps are tdate (CBOR tag 0, RFC 3339, no fractional seconds,
// UTC) — see cbor.go's encMode/decMode.
type ValidityInfo struct {
	Signed         time.Time  `cbor:"signed"`
	ValidFrom      time.Time  `cbor:"validFrom"`
	ValidUntil     time.Time  `cbor:"validUntil"`
	ExpectedUpdate *time.Time `cbor:"expectedUpdate,omitempty"`
}

// UnmarshalCBOR requires the tdate tag on each validity time. The reader
// accepts RFC 3339 offsets and fractional seconds as documented in SPECIFICATIONS.md.
func (v *ValidityInfo) UnmarshalCBOR(data []byte) error {
	var fields map[string]cbor.RawMessage
	if err := decMode.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range []string{"signed", "validFrom", "validUntil", "expectedUpdate"} {
		raw, ok := fields[name]
		if !ok {
			continue
		}
		var tag cbor.RawTag
		if err := decMode.Unmarshal(raw, &tag); err != nil || tag.Number != 0 || len(tag.Content) == 0 {
			return fmt.Errorf("mdoc: validityInfo %s must be a tag 0 timestamp", name)
		}
	}
	type times ValidityInfo
	var decoded times
	if err := decMode.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*v = ValidityInfo(decoded)
	return nil
}

// check requires signed, validFrom and validUntil, and checks that
// validUntil is later than validFrom (ISO/IEC 18013-5:2021 §9.1.2.4
// and 2nd-ed CD §12.3.4). A missing timestamp decodes as Go's zero time.
func (v ValidityInfo) check() error {
	if v.Signed.IsZero() || v.ValidFrom.IsZero() || v.ValidUntil.IsZero() {
		return fmt.Errorf("mdoc: MSO validityInfo must have signed, validFrom and validUntil")
	}
	if !v.ValidUntil.After(v.ValidFrom) {
		return fmt.Errorf("mdoc: MSO validUntil %s is not later than validFrom %s", v.ValidUntil, v.ValidFrom)
	}
	return nil
}
