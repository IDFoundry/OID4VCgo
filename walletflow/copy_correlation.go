package walletflow

import (
	"math"
	"strconv"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

// copyMarks are values that can link presentations of different copies.
// Every Verifier sees the disclosure digests, validity timestamps and mdoc
// identifier list entry. A Verifier sees an mdoc item's random value when
// the holder discloses that item. pairCorrelated compares status list entries.
type copyMarks struct {
	digests     []string
	itemRandoms []string
	times       map[string]int64
	// entries are the revocation entries the copy names, each as one
	// string.
	entries []string
}

// marksOf is credential's copyMarks, in format: none for a credential
// it can't read, which verifyCopy has already checked.
func marksOf(format, credential string) copyMarks {
	switch format {
	case sdjwtvc.CredentialFormat:
		return sdjwtvcMarks(credential)
	case mdoc.CredentialFormat:
		return storedMdocMarks(credential)
	}
	return copyMarks{}
}

// marksShared compares each kind of mark across copies in a single pass.
func marksShared(marks []copyMarks) bool {
	type timestamp struct {
		name string
		at   int64
	}
	digestOf := map[string]int{}
	randomOf := map[string]int{}
	entryOf := map[string]int{}
	timeOf := map[timestamp]int{}
	for i, m := range marks {
		if sharedWith(digestOf, m.digests, i) || sharedWith(randomOf, m.itemRandoms, i) || sharedWith(entryOf, m.entries, i) {
			return true
		}
		for name, at := range m.times {
			if _, seen := timeOf[timestamp{name, at}]; seen {
				return true
			}
			timeOf[timestamp{name, at}] = i
		}
	}
	return false
}

// sharedWith reports whether one of values, copy i's, is already in
// seen as another copy's, adding them to seen as copy i's.
func sharedWith(seen map[string]int, values []string, i int) bool {
	for _, v := range values {
		if j, ok := seen[v]; ok && j != i {
			return true
		}
		seen[v] = i
	}
	return false
}

// sdjwtvcTimes are an SD-JWT VC's validity timestamps (RFC 7519 §4.1).
var sdjwtvcTimes = []string{"iat", "nbf", "exp"}

// sdjwtvcMarks are an SD-JWT VC's copyMarks: the digests in its Issuer
// JWT payload and Disclosures, and its timestamps not on a UTC day
// boundary.
func sdjwtvcMarks(credential string) copyMarks {
	pres, err := sdjwtvc.Parse(credential)
	if err != nil {
		return copyMarks{}
	}
	payload, err := issuerJWTPayload(pres)
	if err != nil {
		return copyMarks{}
	}
	m := copyMarks{times: map[string]int64{}}
	m.digests = appendDigests(nil, payload, 0)
	for _, d := range pres.Disclosures {
		m.digests = appendDigests(m.digests, d.Value, 0)
	}
	for _, name := range sdjwtvcTimes {
		v, ok := payload[name].(float64)
		if ok && !dayAligned(v) {
			m.times[name] = int64(math.Floor(v))
		}
	}
	return m
}

// sdjwtvcPayload is the Issuer-signed JWT payload of credential, a
// stored SD-JWT VC, unverified: the wallet verified it on receipt.
func sdjwtvcPayload(credential string) (map[string]any, error) {
	pres, err := sdjwtvc.Parse(credential)
	if err != nil {
		return nil, err
	}
	return issuerJWTPayload(pres)
}

// issuerJWTPayload is pres's Issuer-signed JWT payload, unverified.
func issuerJWTPayload(pres sdjwtvc.Presentation) (map[string]any, error) {
	_, raw, err := jose.DecodeUnverified(pres.IssuerJWT)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := strictjson.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// appendDigests appends to out the digests in v, a raw SD-JWT value:
// each object's "_sd" entries and each {"...": digest} array element
// (RFC 9901 §4.2.4), walked no deeper than sdjwtvc.MaxResolveDepth.
func appendDigests(out []string, v any, depth int) []string {
	if depth > sdjwtvc.MaxResolveDepth {
		return out
	}
	switch t := v.(type) {
	case map[string]any:
		return appendObjectDigests(out, t, depth)
	case []any:
		for _, child := range t {
			out = appendDigests(out, child, depth+1)
		}
	}
	return out
}

// appendObjectDigests appends to out the digests in obj, a raw SD-JWT
// object at depth, as appendDigests does: its own, if it's an array
// element's {"...": digest}, else its "_sd" entries and its members'.
func appendObjectDigests(out []string, obj map[string]any, depth int) []string {
	if digest, ok := obj["..."].(string); ok && len(obj) == 1 {
		return append(out, digest)
	}
	sd, _ := obj["_sd"].([]any)
	for _, d := range sd {
		if digest, ok := d.(string); ok {
			out = append(out, digest)
		}
	}
	for k, child := range obj {
		if k != "_sd" {
			out = appendDigests(out, child, depth+1)
		}
	}
	return out
}

// dayAligned reports whether v, a NumericDate, is the start of a UTC
// day (sdjwtvc.RoundedExp's, with a lifetime of whole days).
func dayAligned(v float64) bool {
	return v == math.Trunc(v) && math.Mod(v, 86400) == 0
}

// storedMdocMarks reads the issuer-signed elements and MSO of a verified copy.
func storedMdocMarks(credential string) copyMarks {
	issuerSigned, err := storedIssuerSigned(credential)
	if err != nil {
		return copyMarks{}
	}
	mso, err := mdoc.IssuerAuthMSO(issuerSigned)
	if err != nil {
		return copyMarks{}
	}
	return mdocMarks(issuerSigned.NameSpaces, mso)
}

func mdocMarks(namespaces map[string][]mdoc.IssuerSignedItem, mso mdoc.MobileSecurityObject) copyMarks {
	m := copyMarks{times: map[string]int64{}}
	for _, items := range namespaces {
		for _, item := range items {
			m.itemRandoms = append(m.itemRandoms, string(item.Random))
		}
	}
	if mso.Status != nil && mso.Status.IdentifierList != nil {
		// The id is binary: length-prefixed, so no id and uri pair reads
		// as another.
		list := mso.Status.IdentifierList
		m.entries = append(m.entries, strconv.Itoa(len(list.ID))+":"+string(list.ID)+list.URI)
	}
	for _, ids := range mso.ValueDigests {
		for _, d := range ids {
			m.digests = append(m.digests, string(d))
		}
	}
	times := map[string]time.Time{
		"signed": mso.ValidityInfo.Signed, "validFrom": mso.ValidityInfo.ValidFrom, "validUntil": mso.ValidityInfo.ValidUntil,
	}
	if mso.ValidityInfo.ExpectedUpdate != nil {
		times["expectedUpdate"] = *mso.ValidityInfo.ExpectedUpdate
	}
	for name, at := range times {
		if !at.IsZero() && !at.Equal(at.UTC().Truncate(24*time.Hour)) {
			m.times[name] = at.Unix()
		}
	}
	return m
}
