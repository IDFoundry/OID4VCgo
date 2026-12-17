package mdocdcapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testverifier"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
	"go.idfoundry.dev/oid4vcgo/proximity"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

const deviceNamespace = "org.example.device"

type readerDocument struct {
	testmdoc.Fixture
	roots  *x509.CertPool
	fields map[string]map[string]any
}

func newReaderDocument(t *testing.T, auth *mdoc.KeyAuthorizations, fields map[string]map[string]any) readerDocument {
	t.Helper()
	ca, caKey := testcert.CAWithSubject(t, pkix.Name{CommonName: "Test IACA", Country: []string{"US"}})
	leaf, issuerKey := testcert.Issue(t, &x509.Certificate{
		Subject:            pkix.Name{CommonName: "Test Document Signer", Country: ca.Subject.Country},
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU},
	}, ca, caKey)
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	signed, err := mdoc.Issue(issuerKey, oid4vci.COSEES256, mdoc.Claims{
		DocType:           testmdoc.DocType,
		DeviceKey:         deviceKey.Public(),
		KeyAuthorizations: auth,
		NameSpaces:        map[string]map[string]any{testmdoc.Namespace: {"given_name": "Alice"}},
		Signed:            now,
		ValidFrom:         now,
		ValidUntil:        now.Add(time.Hour),
	}, mdoc.IssueOptions{X5Chain: [][]byte{leaf.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return readerDocument{
		Fixture: testmdoc.Fixture{IssuerKey: issuerKey, DeviceKey: deviceKey, IssuerSigned: signed},
		roots:   roots,
		fields:  fields,
	}
}

// Each reader receives the exact same IssuerSigned for a case. Its device
// authentication is made separately over the transcript of its own request.
func TestMdocReaderKeyAuthorizations(t *testing.T) {
	fields := map[string]map[string]any{deviceNamespace: {"language": "en"}}
	for _, tc := range []struct {
		name        string
		auth        *mdoc.KeyAuthorizations
		fields      map[string]map[string]any
		wantRefusal bool
	}{
		{name: "issuer elements only"},
		{name: "namespace permitted", auth: &mdoc.KeyAuthorizations{NameSpaces: []string{deviceNamespace}}, fields: fields},
		{name: "element permitted", auth: &mdoc.KeyAuthorizations{DataElements: map[string][]string{deviceNamespace: {"language"}}}, fields: fields},
		{name: "other element permitted", auth: &mdoc.KeyAuthorizations{DataElements: map[string][]string{deviceNamespace: {"format"}}}, fields: fields, wantRefusal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := newReaderDocument(t, tc.auth, tc.fields)
			for _, reader := range []struct {
				name   string
				verify func(*testing.T) (verifier.VerifiedCredential, error)
			}{
				{"OpenID4VP redirect", doc.openIDRedirect},
				{"OpenID4VP DC API", doc.openIDDCAPI},
				{"Annex C", doc.annexC},
				{"proximity signature", func(t *testing.T) (verifier.VerifiedCredential, error) {
					return doc.proximity(t, false)
				}},
				{"proximity MAC", func(t *testing.T) (verifier.VerifiedCredential, error) {
					return doc.proximity(t, true)
				}},
			} {
				t.Run(reader.name, func(t *testing.T) {
					verified, err := reader.verify(t)
					if tc.wantRefusal {
						if err == nil || !strings.Contains(err.Error(), "not authorized") {
							t.Fatalf("expected a key-authorization refusal, got %v", err)
						}
						if strings.HasPrefix(reader.name, "OpenID4VP") {
							var refusal *verifier.Error
							if !errors.As(err, &refusal) || refusal.Reason() != verifier.ReasonHolderBinding ||
								!strings.Contains(refusal.Error(), "check key authorizations") {
								t.Fatalf("unexpected OpenID4VP refusal: %v", err)
							}
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					issuerClaims, ok := verified.Claims[testmdoc.Namespace].(map[string]any)
					if !ok || issuerClaims["given_name"] != "Alice" {
						t.Fatalf("unexpected issuer claims %v", verified.Claims)
					}
					if _, exists := verified.Claims[deviceNamespace]; exists {
						t.Fatal("device namespace returned as an issuer claim")
					}
				})
			}
		})
	}
}

func (d readerDocument) signature(t *testing.T, transcript []byte) mdoc.DeviceSigned {
	t.Helper()
	signed, err := mdoc.SignDeviceSignature(d.DeviceKey, oid4vci.COSEES256, transcript, testmdoc.DocType, d.fields)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (d readerDocument) issuerKeys() verifier.X5ChainIssuerKeyResolver {
	return verifier.X5ChainIssuerKeyResolver{Roots: d.roots, Revocation: certrevocation.NoCheck{}}
}

func (d readerDocument) openIDRedirect(t *testing.T) (verifier.VerifiedCredential, error) {
	t.Helper()
	v := testverifier.NewWithFormats(t, verifier.MdocFormatSupport())
	query := testmdoc.Query(t)
	req, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: query})
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := oid4vpmdoc.BuildSessionTranscriptBytes(oid4vpmdoc.HandoverParams{
		ClientID:                        req.ClientID,
		ResponseURI:                     testverifier.ResponseURI,
		Nonce:                           req.Nonce,
		ResponseEncryptionJWKThumbprint: testmdoc.ResponseEncryptionThumbprint(t, req.ResponseDecryptionKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d.verifyOpenID(t, v, transcript, verifier.VerifyResponseRequest{
		Query: query, ExpectedNonce: req.Nonce, ResponseEncryptionKey: req.ResponseDecryptionKey,
	})
}

func (d readerDocument) openIDDCAPI(t *testing.T) (verifier.VerifiedCredential, error) {
	t.Helper()
	v := testverifier.NewWithFormats(t, verifier.MdocFormatSupport())
	query := testmdoc.Query(t)
	req, err := v.BuildDCAPIAuthorizationRequest(verifier.BuildDCAPIAuthorizationRequestRequest{
		Query: query, ExpectedOrigins: []string{testOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := oid4vpmdoc.BuildDCAPISessionTranscriptBytes(oid4vpmdoc.DCAPIHandoverParams{
		Origin:                          testOrigin,
		Nonce:                           req.Nonce,
		ResponseEncryptionJWKThumbprint: testmdoc.ResponseEncryptionThumbprint(t, req.ResponseDecryptionKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d.verifyOpenID(t, v, transcript, verifier.VerifyResponseRequest{
		Query: query, ExpectedNonce: req.Nonce, ResponseEncryptionKey: req.ResponseDecryptionKey,
		Origin: testOrigin, ExpectedOrigins: []string{testOrigin},
	})
}

func (d readerDocument) verifyOpenID(t *testing.T, v *verifier.Verifier, transcript []byte, req verifier.VerifyResponseRequest) (verifier.VerifiedCredential, error) {
	t.Helper()
	wire, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{
		DocType:      testmdoc.DocType,
		IssuerSigned: d.IssuerSigned,
		DeviceSigned: d.signature(t, transcript),
	})
	if err != nil {
		t.Fatal(err)
	}
	req.Response = verifier.ParsedResponse{VPToken: map[string][]string{"mdl": {base64.RawURLEncoding.EncodeToString(wire)}}}
	req.MdocIssuerKeys = d.issuerKeys()
	response, err := v.VerifyResponse(t.Context(), req)
	if err != nil {
		return verifier.VerifiedCredential{}, err
	}
	if len(response.Credentials) != 1 {
		t.Fatalf("got %d credentials", len(response.Credentials))
	}
	return response.Credentials[0], nil
}

func (d readerDocument) annexC(t *testing.T) (verifier.VerifiedCredential, error) {
	t.Helper()
	req, err := BuildRequest(RequestParams{Origin: testOrigin, DocType: testmdoc.DocType, Elements: map[string]map[string]bool{
		testmdoc.Namespace: {"given_name": false}, deviceNamespace: {"language": false},
	}})
	if err != nil {
		t.Fatal(err)
	}
	transcript := annexCTranscript(t, req.Data.EncryptionInfo, testOrigin)
	st, err := sessionTranscriptBytes(transcript)
	if err != nil {
		t.Fatal(err)
	}
	wire := respondWith(t, req.Data, transcript, d.Fixture, d.signature(t, st))
	got, err := VerifyResponse(t.Context(), VerifyParams{
		Pending: req.Pending, Response: wire,
		IssuerKeys: d.issuerKeys(), Assurance: verifier.AssuranceDevelopment,
	})
	return got.Credential(), err
}

func (d readerDocument) proximity(t *testing.T, mac bool) (verifier.VerifiedCredential, error) {
	t.Helper()
	holder, err := proximity.NewDeviceSession(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := proximity.NewReaderSession(holder.QRCode(),
		proximity.WithAssurance(verifier.AssuranceDevelopment),
		proximity.WithIssuerRevocation(certrevocation.NoCheck{}),
	)
	if err != nil {
		t.Fatal(err)
	}
	establishment, err := reader.Establishment(testmdoc.DocType, map[string][]string{testmdoc.Namespace: {"given_name"}, deviceNamespace: {"language"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.HandleSessionEstablishment(establishment); err != nil {
		t.Fatal(err)
	}
	var signed mdoc.DeviceSigned
	if mac {
		signed, err = mdoc.ComputeDeviceMAC(d.DeviceKey, holder.EReaderKey(), holder.SessionTranscriptBytes(), testmdoc.DocType, d.fields)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		signed = d.signature(t, holder.SessionTranscriptBytes())
	}
	response, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{
		DocType: testmdoc.DocType, IssuerSigned: d.IssuerSigned, DeviceSigned: signed,
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := holder.Encrypt(response, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Verify(t.Context(), wire, d.roots, time.Now())
	return got.Credential(), err
}
