package sdjwtvc

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/idfoundry/oid4vcgo/internal/jose"
	"github.com/idfoundry/oid4vcgo/internal/strictjson"
)

// Presentation is a parsed SD-JWT or SD-JWT+KB (RFC 9901 §4): the
// compact Issuer-signed JWT, the Disclosures presented alongside it,
// and the Key Binding JWT, if any.
//
// A Holder selecting which Disclosures to reveal (RFC 9901 §7.2)
// trims Disclosures down to the chosen subset before calling SDJWT,
// SDHash, or Compact — each derives its result from Presentation's
// current fields, not from whatever Parse originally saw, so a
// mutation here always produces a consistent result across all three.
type Presentation struct {
	IssuerJWT     string
	Disclosures   []Disclosure
	KeyBindingJWT string // Empty for a bare SD-JWT. Presence alone does not establish holder binding.
}

// HasKeyBinding reports the presence of a Key Binding JWT. Use Verify
// with KeyBindingRequired to authenticate it.
func (p Presentation) HasKeyBinding() bool { return p.KeyBindingJWT != "" }

// MaxBytes bounds a whole compact SD-JWT or SD-JWT+KB — issuer JWT,
// every Disclosure and any Key Binding JWT together — in Parse. It
// deliberately matches credential/mdoc.MaxBytes and oid4vpmdoc.MaxBytes
// rather than the 64 KiB jose.MaxCompactBytes: a Disclosure can
// legitimately carry a sizeable value (a portrait, or raw eMRTD data
// groups), and one over 64 KiB is the SD-JWT counterpart of an mdoc
// data element over it. The two JWTs inside stay bounded at
// jose.MaxCompactBytes on their own — Verify and VerifyKeyBindingJWT
// check them through jose.Verify — since they only ever hold digests
// and claims. Use ParseMax for a caller that needs a different ceiling.
const MaxBytes = 1 << 20 // 1 MiB

// Parse splits a compact SD-JWT or SD-JWT+KB into its parts (RFC 9901
// §4). It decodes the Disclosures and checks the compact form of any
// Key Binding JWT. Verify authenticates the issuer and checks the
// Disclosure digests. Use Verify with KeyBindingRequired to authenticate
// the holder. Parse rejects a presentation larger than MaxBytes, but
// decodes every Disclosure of one within it, whether or not a digest
// references it: about half a second of CPU for a mebibyte of minimal
// Disclosures. So don't Parse a presentation or credential someone
// else sent before it's verified: VerifyPresentation verifies the
// Issuer-signed JWT first, then decodes only the Disclosures its
// digests reference, and returns the parsed Presentation too. Parse is
// for what the caller already trusts, such as a credential it holds
// (see wallet.HeldCredential). Use ParseMax for a caller that needs a
// different ceiling.
func Parse(s string) (Presentation, error) {
	return ParseMax(s, MaxBytes)
}

// ParseMax is Parse with an explicit size ceiling, in bytes, instead
// of MaxBytes.
func ParseMax(s string, maxBytes int) (Presentation, error) {
	if len(s) > maxBytes {
		return Presentation{}, fmt.Errorf("sdjwtvc: presentation is %d bytes, exceeds the %d byte limit", len(s), maxBytes)
	}
	parts := strings.Split(s, "~")
	if len(parts) < 2 {
		return Presentation{}, fmt.Errorf("sdjwtvc: not a valid SD-JWT (missing '~' separator)")
	}

	p := Presentation{IssuerJWT: parts[0]}
	disclosureParts := parts[1 : len(parts)-1]
	for i, dp := range disclosureParts {
		d, err := ParseDisclosure(dp)
		if err != nil {
			return Presentation{}, fmt.Errorf("sdjwtvc: disclosure %d: %w", i, err)
		}
		p.Disclosures = append(p.Disclosures, d)
	}

	if last := parts[len(parts)-1]; last != "" {
		if err := checkOptionalKeyBindingForm(last); err != nil {
			return Presentation{}, err
		}
		p.KeyBindingJWT = last
	}
	return p, nil
}

// checkOptionalKeyBindingForm checks the compact serialization. Only
// VerifyKeyBindingJWT authenticates the holder or its claims.
func checkOptionalKeyBindingForm(compact string) error {
	if compact == "" {
		return nil
	}
	header, payload, err := jose.DecodeUnverified(compact)
	if err != nil {
		return fmt.Errorf("sdjwtvc: key binding JWT: %w", err)
	}
	typ, _ := header["typ"].(string)
	if !jose.TypeIs(typ, KeyBindingTyp) {
		return fmt.Errorf("sdjwtvc: key binding JWT typ is %q, want %q", typ, KeyBindingTyp)
	}
	alg, _ := header["alg"].(string)
	if alg == "" || alg == "none" {
		return fmt.Errorf("sdjwtvc: key binding JWT requires a signing algorithm")
	}
	// DecodeUnverified parsed the three parts and decoded the first two.
	signature := compact[strings.LastIndexByte(compact, '.')+1:]
	if signature == "" || strings.ContainsAny(compact, "\r\n") {
		return fmt.Errorf("sdjwtvc: invalid compact key binding JWT")
	}
	if _, err := b64.DecodeString(signature); err != nil {
		return fmt.Errorf("sdjwtvc: key binding JWT signature encoding: %w", err)
	}
	var claims map[string]json.RawMessage
	if err := strictjson.Unmarshal(payload, &claims); err != nil || claims == nil {
		return fmt.Errorf("sdjwtvc: key binding JWT payload must be a JSON object")
	}
	return nil
}

// SDJWT returns the bare SD-JWT compact serialization for p's current
// IssuerJWT and Disclosures (RFC 9901 §4) — the exact bytes a Key
// Binding JWT's sd_hash is computed over (§4.3.1), regardless of
// whether p also carries a KeyBindingJWT.
func (p Presentation) SDJWT() (string, error) {
	var b strings.Builder
	b.WriteString(p.IssuerJWT)
	b.WriteByte('~')
	for _, d := range p.Disclosures {
		enc, err := d.Encode()
		if err != nil {
			return "", err
		}
		b.WriteString(enc)
		b.WriteByte('~')
	}
	return b.String(), nil
}

// SDHash computes the base64url digest of p's current SD-JWT form
// (RFC 9901 §4.3.1) — the value a Key Binding JWT's sd_hash claim must
// match.
func (p Presentation) SDHash(alg HashAlg) (string, error) {
	sdjwt, err := p.SDJWT()
	if err != nil {
		return "", err
	}
	return hashString(alg, sdjwt)
}

// Compact reassembles p into its full compact serialization, appending
// KeyBindingJWT (if set) to SDJWT's result.
func (p Presentation) Compact() (string, error) {
	sdjwt, err := p.SDJWT()
	if err != nil {
		return "", err
	}
	return sdjwt + p.KeyBindingJWT, nil
}
