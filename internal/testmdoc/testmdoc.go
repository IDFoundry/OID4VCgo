// Package testmdoc provides shared "mso_mdoc" test fixtures for OID4VP
// presentation tests across packages (verifier, wallet) — never for
// production use. A regular (not _test.go) package specifically so
// more than one package's own tests can share it; Go doesn't let a
// _test.go file's own symbols be imported from another package's
// tests — the same reason internal/testcert exists.
package testmdoc

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
)

// DocType is the ISO/IEC 18013-5 docType every Fixture this package
// issues carries.
const DocType = "org.iso.18013.5.1.mDL"

// Namespace is the namespace holding every Fixture's claims.
const Namespace = "org.iso.18013.5.1"

// Fixture is a real, freshly issued "mso_mdoc" credential (an mDL
// carrying given_name/family_name in its own org.iso.18013.5.1
// namespace) plus the keys behind it.
type Fixture struct {
	IssuerKey    *ecdsa.PrivateKey
	DeviceKey    *ecdsa.PrivateKey
	IssuerSigned mdoc.IssuerSigned

	// DocType is the document type issued, or empty for the constant DocType.
	DocType string
}

// Issue builds a Fixture.
func Issue(t testing.TB) Fixture {
	t.Helper()
	return IssueWith(t, func(*mdoc.Claims) {
		// The default claims, unchanged.
	})
}

// IssueWith is Issue, with mutate applied to the claims before issuance
// — e.g. to add a Status reference.
func IssueWith(t testing.TB, mutate func(*mdoc.Claims)) Fixture {
	t.Helper()
	return issue(t, elliptic.P256(), elliptic.P256(), mutate)
}

// IssueOn is Issue with the issuer's key on issuerCurve and the device
// key on deviceCurve, IssuerAuth signed with the issuer curve's
// algorithm.
func IssueOn(t testing.TB, issuerCurve, deviceCurve elliptic.Curve) Fixture {
	t.Helper()
	return issue(t, issuerCurve, deviceCurve, func(*mdoc.Claims) {
		// The default claims, unchanged.
	})
}

func issue(t testing.TB, issuerCurve, deviceCurve elliptic.Curve, mutate func(*mdoc.Claims)) Fixture {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(issuerCurve, rand.Reader)
	if err != nil {
		t.Fatalf("testmdoc: generate issuer key: %v", err)
	}
	deviceKey, err := ecdsa.GenerateKey(deviceCurve, rand.Reader)
	if err != nil {
		t.Fatalf("testmdoc: generate device key: %v", err)
	}
	cert := testcert.SelfSigned(t, "testmdoc fixture issuer", &issuerKey.PublicKey, issuerKey)

	signed := time.Now()
	claims := mdoc.Claims{
		DocType: DocType,
		NameSpaces: map[string]map[string]interface{}{
			Namespace: {"given_name": "Alice", "family_name": "Doe"},
		},
		DeviceKey: &deviceKey.PublicKey,
		Signed:    signed,
		ValidFrom: signed,
		// Comfortably inside testcert.SelfSigned's own NotAfter (now +
		// 24h, computed a moment before signed above) — mdoc.Issue now
		// rejects a ValidUntil past the leaf certificate's own
		// NotAfter (§12.3.4), so this can't use the same 24h window.
		ValidUntil: signed.Add(time.Hour),
	}
	mutate(&claims)
	issuerSigned, err := mdoc.Issue(issuerKey, keyAlg(t, issuerKey), claims, mdoc.IssueOptions{X5Chain: [][]byte{cert.Raw}})
	if err != nil {
		t.Fatalf("testmdoc: mdoc.Issue: %v", err)
	}
	return Fixture{IssuerKey: issuerKey, DeviceKey: deviceKey, IssuerSigned: issuerSigned, DocType: claims.DocType}
}

// msoErrFormat reports a failure re-encoding WithMSOStatus's MSO.
const msoErrFormat = "testmdoc: MSO: %v"

// WithMSOStatus is f with its MSO's "status" member replaced by status,
// any CBOR value (one naming a mechanism mdoc.Status doesn't model, say),
// and IssuerAuth signed again with f.IssuerKey, so it still verifies.
func WithMSOStatus(t testing.TB, f Fixture, status any) Fixture {
	t.Helper()
	protected, unprotected, payload, err := cose.DecodeUnverified(f.IssuerSigned.IssuerAuth)
	if err != nil {
		t.Fatalf("testmdoc: decode IssuerAuth: %v", err)
	}
	var tag cbor.RawTag
	var msoBytes []byte
	if err := cbor.Unmarshal(payload, &tag); err != nil || tag.Number != 24 {
		t.Fatalf("testmdoc: IssuerAuth payload isn't a tag 24: %v", err)
	}
	if err := cbor.Unmarshal(tag.Content, &msoBytes); err != nil {
		t.Fatalf("testmdoc: IssuerAuth payload: %v", err)
	}
	var mso map[string]cbor.RawMessage
	if err := cbor.Unmarshal(msoBytes, &mso); err != nil {
		t.Fatalf(msoErrFormat, err)
	}
	if mso["status"], err = cbor.Marshal(status); err != nil {
		t.Fatalf("testmdoc: status: %v", err)
	}
	if msoBytes, err = cbor.Marshal(mso); err != nil {
		t.Fatalf(msoErrFormat, err)
	}
	content, err := cbor.Marshal(msoBytes)
	if err != nil {
		t.Fatalf(msoErrFormat, err)
	}
	if payload, err = cbor.Marshal(cbor.RawTag{Number: 24, Content: content}); err != nil {
		t.Fatalf(msoErrFormat, err)
	}
	if f.IssuerSigned.IssuerAuth, err = cose.Sign(keyAlg(t, f.IssuerKey), f.IssuerKey, protected, unprotected, payload, []byte{}); err != nil {
		t.Fatalf("testmdoc: sign IssuerAuth: %v", err)
	}
	return f
}

// Query builds the standard DCQL query every Fixture this package
// issues satisfies: DocType, requesting its own given_name element.
func Query(t testing.TB) dcql.Query {
	t.Helper()
	return QueryFor(t, DocType, dcql.ClaimsQuery{Path: dcql.KeyPath(Namespace, "given_name")})
}

// QueryFor is a DCQL query for one mdoc of type docType, with claims.
func QueryFor(t testing.TB, docType string, claims ...dcql.ClaimsQuery) dcql.Query {
	t.Helper()
	meta, err := dcql.NewMdocMeta(dcql.MdocMeta{DoctypeValue: docType})
	if err != nil {
		t.Fatalf("testmdoc: NewMdocMeta: %v", err)
	}
	return dcql.Query{Credentials: []dcql.CredentialQuery{{
		ID: "mdl", Format: mdoc.CredentialFormat, Meta: meta, Claims: claims,
	}}}
}

// FullQuery is Query, asking for every element Issue's Fixture carries
// — given_name and family_name — so a Verifier that refuses
// unrequested elements accepts Present's full disclosure.
func FullQuery(t testing.TB) dcql.Query {
	t.Helper()
	query := Query(t)
	query.Credentials[0].Claims = append(query.Credentials[0].Claims,
		dcql.ClaimsQuery{Path: dcql.Path{dcql.PathKey(Namespace), dcql.PathKey("family_name")}})
	return query
}

// Present builds a base64url-encoded DeviceResponse from f (Appendix
// B.2.5's own VP Token entry shape): a fresh DeviceSigned — ECDSA
// device signature — over SessionTranscriptBytes built from params
// (oid4vpmdoc.BuildSessionTranscriptBytes) wrapping f's own
// IssuerSigned, with no additional self-asserted DeviceSigned
// namespaces. Mirrors wallet.PresentMdoc's own construction — kept
// here rather than calling that package directly so this shared
// test-support package doesn't need a dependency on any one role
// package.
func Present(t testing.TB, f Fixture, params oid4vpmdoc.HandoverParams) string {
	t.Helper()
	sessionTranscriptBytes, err := oid4vpmdoc.BuildSessionTranscriptBytes(params)
	if err != nil {
		t.Fatalf("testmdoc: BuildSessionTranscriptBytes: %v", err)
	}
	return presentWithSessionTranscript(t, f, sessionTranscriptBytes)
}

// PresentDCAPI is Present's own DC API counterpart: SessionTranscriptBytes
// built via oid4vpmdoc.BuildDCAPISessionTranscriptBytes (Appendix
// B.2.6.2) instead of BuildSessionTranscriptBytes (Appendix B.2.6.1) —
// everything else about the resulting DeviceResponse is identical.
func PresentDCAPI(t testing.TB, f Fixture, params oid4vpmdoc.DCAPIHandoverParams) string {
	t.Helper()
	sessionTranscriptBytes, err := oid4vpmdoc.BuildDCAPISessionTranscriptBytes(params)
	if err != nil {
		t.Fatalf("testmdoc: BuildDCAPISessionTranscriptBytes: %v", err)
	}
	return presentWithSessionTranscript(t, f, sessionTranscriptBytes)
}

// presentWithSessionTranscript is Present/PresentDCAPI's own shared
// tail: sign DeviceSigned over sessionTranscriptBytes and marshal the
// resulting DeviceResponse — the only piece that doesn't depend on
// which flow's own Handover built those bytes.
func presentWithSessionTranscript(t testing.TB, f Fixture, sessionTranscriptBytes []byte) string {
	t.Helper()
	docType := cmp.Or(f.DocType, DocType)
	deviceSigned, err := mdoc.SignDeviceSignature(f.DeviceKey, keyAlg(t, f.DeviceKey), sessionTranscriptBytes, docType, map[string]map[string]interface{}{})
	if err != nil {
		t.Fatalf("testmdoc: SignDeviceSignature: %v", err)
	}
	deviceResponseBytes, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{
		DocType: docType, IssuerSigned: f.IssuerSigned, DeviceSigned: deviceSigned,
	})
	if err != nil {
		t.Fatalf("testmdoc: MarshalDeviceResponse: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(deviceResponseBytes)
}

// ResponseEncryptionThumbprint computes the RFC 7638 SHA-256 JWK
// thumbprint of the public key pub as raw bytes —
// oid4vpmdoc.HandoverParams.ResponseEncryptionJWKThumbprint's own
// shape, and exactly what a real Verifier/Wallet each independently
// derive from the same key to reconstruct identical
// SessionTranscriptBytes.
func ResponseEncryptionThumbprint(t testing.TB, pub crypto.PublicKey) []byte {
	t.Helper()
	raw, err := jwk.Thumbprint(pub)
	if err != nil {
		t.Fatalf("testmdoc: jwk.Thumbprint: %v", err)
	}
	return raw
}

// keyAlg is the COSE algorithm key signs with.
func keyAlg(t testing.TB, key *ecdsa.PrivateKey) cose.Alg {
	t.Helper()
	alg, err := cose.AlgForKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("testmdoc: %v", err)
	}
	return alg
}
