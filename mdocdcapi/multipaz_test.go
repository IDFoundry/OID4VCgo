package mdocdcapi

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// Multipaz generated the Annex C request, the signed mDL and the encrypted
// wallet response. Its verifier also supplied the two expected CBOR values.
func TestMultipazAnnexCResponse(t *testing.T) {
	raw, err := os.ReadFile("testdata/multipaz/annex_c_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		VerificationTime time.Time `json:"verification_time"`
		Origin           string    `json:"origin"`
		EncryptionInfo   string    `json:"encryption_info"`
		RecipientKey     string    `json:"recipient_private_key"`
		IssuerRoot       string    `json:"issuer_root"`
		Response         string    `json:"encrypted_response"`
		Transcript       string    `json:"session_transcript"`
		DeviceResponse   string    `json:"device_response"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		t.Helper()
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := ecdh.P256().NewPrivateKey(decode(f.RecipientKey))
	if err != nil {
		t.Fatal(err)
	}
	iaca, err := x509.ParseCertificate(decode(f.IssuerRoot))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(iaca)
	params := VerifyParams{
		Pending: Pending{
			Origin: f.Origin, EncryptionInfo: f.EncryptionInfo, RecipientKey: key, ExpiresAt: f.VerificationTime.Add(time.Minute),
			DocType: testmdoc.DocType, Elements: map[string]map[string]bool{testmdoc.Namespace: {"given_name": false, "family_name": true, "age_over_18": false}},
		},
		Response: f.Response, Assurance: verifier.AssuranceDevelopment,
		IssuerKeys: verifier.X5ChainIssuerKeyResolver{Roots: roots, Revocation: certrevocation.NoCheck{}},
		Clock:      oid4vci.ClockFunc(func() time.Time { return f.VerificationTime }),
	}
	transcript, plaintext, err := openResponse(params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(transcript, decode(f.Transcript)) {
		t.Fatal("session transcript differs from the Multipaz verifier's")
	}
	if !bytes.Equal(plaintext, decode(f.DeviceResponse)) {
		t.Fatal("decrypted DeviceResponse differs from the Multipaz verifier's")
	}
	got, err := VerifyResponse(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]any{testmdoc.Namespace: {"given_name": "Erika", "family_name": "Mustermann", "age_over_18": true}}
	if got.DocType != testmdoc.DocType || !reflect.DeepEqual(got.NameSpaces, want) || !bytes.Equal(got.IssuerAnchor, iaca.Raw) {
		t.Errorf("verified %q from expected IACA %t, claims %+v", got.DocType, bytes.Equal(got.IssuerAnchor, iaca.Raw), got.NameSpaces)
	}
}
