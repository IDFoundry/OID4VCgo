package wallet_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// A credential is offered only when the Verifier's vp_formats_supported
// (OpenID4VP 1.0 §11.1, Appendix B) lists its format and the algorithms
// it's signed with and the wallet signs with; no vp_formats_supported
// accepts everything.
func TestVPFormats_Accepts(t *testing.T) {
	ca, caKey := testcert.CA(t, "formats test CA")
	leaf, leafKey := testcert.Leaf(t, "formats test issuer", ca, caKey)
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderJWK, err := jwk.Marshal(&holder.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).Unix()
	credential, _, err := sdjwtvc.Issue(leafKey, jose.ES256, sdjwtvc.Claims{VCT: "urn:x", Exp: &exp, CNF: map[string]any{"jwk": holderJWK}}, sdjwtvc.IssueOptions{IssuerCertificate: leaf})
	if err != nil {
		t.Fatal(err)
	}
	sdjwt := wallet.HeldCredential{Format: sdjwtvc.CredentialFormat, Credential: credential, HolderKeyAlg: jose.ES256}
	mdl := heldMdoc(t, testmdoc.Issue(t))
	mdl384 := heldMdoc(t, testmdoc.IssueOn(t, elliptic.P384(), elliptic.P256()))
	mdl521 := heldMdoc(t, testmdoc.IssueOn(t, elliptic.P521(), elliptic.P256()))

	for name, tc := range map[string]struct {
		formats wallet.VPFormats
		held    wallet.HeldCredential
		want    bool
	}{
		"none given":            {nil, sdjwt, true},
		"format not listed":     {wallet.VPFormats{"mso_mdoc": {}}, sdjwt, false},
		"sd-jwt, any algorithm": {wallet.VPFormats{"dc+sd-jwt": {}}, sdjwt, true},
		"sd-jwt issuer alg":     {wallet.VPFormats{"dc+sd-jwt": {SDJWTAlgValues: []string{"ES384"}}}, sdjwt, false},
		"sd-jwt kb alg":         {wallet.VPFormats{"dc+sd-jwt": {SDJWTAlgValues: []string{"ES256"}, KBJWTAlgValues: []string{"EdDSA"}}}, sdjwt, false},
		"sd-jwt both match":     {wallet.VPFormats{"dc+sd-jwt": {SDJWTAlgValues: []string{"ES256"}, KBJWTAlgValues: []string{"ES256"}}}, sdjwt, true},
		"mdoc issuerauth -7":    {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-7}}}, mdl, true},
		"mdoc issuerauth -9":    {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-9}}}, mdl, true},
		"mdoc issuerauth -35":   {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-35}}}, mdl, false},
		"P-384 mdoc -35":        {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-35}}}, mdl384, true},
		"P-384 mdoc -51":        {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-51}}}, mdl384, true},
		"P-384 mdoc -7, -9":     {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-7, -9}}}, mdl384, false},
		"P-384 mdoc -52":        {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-52}}}, mdl384, false},
		"P-521 mdoc -52":        {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-52}}}, mdl521, true},
		"P-521 mdoc -51":        {wallet.VPFormats{"mso_mdoc": {IssuerAuthAlgValues: []int64{-51}}}, mdl521, false},
		"mdoc deviceauth -9":    {wallet.VPFormats{"mso_mdoc": {DeviceAuthAlgValues: []int64{-9}}}, mdl, true},
		"mdoc deviceauth mac":   {wallet.VPFormats{"mso_mdoc": {DeviceAuthAlgValues: []int64{-65537}}}, mdl, false},
	} {
		if got := tc.formats.Accepts(tc.held); got != tc.want {
			t.Errorf("%s: Accepts = %v, want %v", name, got, tc.want)
		}
	}
}

func TestVPFormatsMdocSigningKeys(t *testing.T) {
	params := wallet.PresentMdocParams{
		Origin: "https://verifier.example", Nonce: "nonce", ResponseEncryptionKey: testP256PublicKey(t),
	}
	for _, tc := range []struct {
		name       string
		held       wallet.HeldCredential
		deviceAlg  int64
		deviceFull int64
		issuerFull int64
	}{
		{"P-256", heldMdoc(t, testmdoc.Issue(t)), -7, -9, -9},
		{"P-384", heldMdoc(t, testmdoc.IssueOn(t, elliptic.P256(), elliptic.P384())), -35, -51, -9},
		{"P-521", heldMdoc(t, testmdoc.IssueOn(t, elliptic.P384(), elliptic.P521())), -36, -52, -51},
		{"EdDSA", heldEd25519Mdoc(t, cose.EdDSA), -8, -19, -19},
		{"Ed25519", heldEd25519Mdoc(t, cose.Ed25519), -8, -19, -8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			presentation, err := wallet.PresentMdoc(tc.held, params)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := base64.RawURLEncoding.DecodeString(presentation)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := oid4vpmdoc.UnmarshalDeviceResponse(raw)
			if err != nil {
				t.Fatal(err)
			}
			header, _, _, err := cose.DecodeUnverified(doc.DeviceSigned.DeviceAuth)
			if err != nil || int64(header.Alg) != tc.deviceAlg {
				t.Fatalf("DeviceSignature alg = %d, error = %v, want %d", header.Alg, err, tc.deviceAlg)
			}

			stored := tc.held
			stored.HolderKey = nil // Walletflow matches before opening the signer.
			for _, requested := range []int64{-7, -9, -35, -51, -36, -52, -8, -19, -65537} {
				formats := wallet.VPFormats{mdoc.CredentialFormat: {
					IssuerAuthAlgValues: []int64{tc.issuerFull}, DeviceAuthAlgValues: []int64{requested},
				}}
				want := requested == tc.deviceAlg || requested == tc.deviceFull
				if got := formats.Accepts(tc.held); got != want {
					t.Errorf("device algorithm %d with signer: got %v, want %v", requested, got, want)
				}
				if got := formats.Accepts(stored); got != want {
					t.Errorf("device algorithm %d from stored credential: got %v, want %v", requested, got, want)
				}
			}
			otherIssuer := int64(-19)
			if tc.issuerFull == otherIssuer || tc.issuerFull == -8 {
				otherIssuer = -9
			}
			format := wallet.VPFormats{mdoc.CredentialFormat: {
				IssuerAuthAlgValues: []int64{otherIssuer}, DeviceAuthAlgValues: []int64{tc.deviceFull},
			}}
			if format.Accepts(stored) {
				t.Errorf("matched issuer algorithm %d, want %d", otherIssuer, tc.issuerFull)
			}
		})
	}
}

func TestVPFormatsMdocMismatchedSigner(t *testing.T) {
	f := testmdoc.Issue(t)
	held := heldMdoc(t, f)
	held.HolderKey = f.IssuerKey // A different key on the same curve.
	format := wallet.VPFormats{mdoc.CredentialFormat: {DeviceAuthAlgValues: []int64{-7}}}
	if format.Accepts(held) {
		t.Error("matched a signer other than the credential's device key")
	}
}

func heldEd25519Mdoc(t *testing.T, alg cose.Alg) wallet.HeldCredential {
	t.Helper()
	issuerPub, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	devicePub, device, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := testcert.SelfSigned(t, "Ed25519 mdoc issuer", issuerPub, issuer)
	now := time.Now()
	signed, err := mdoc.Issue(issuer, alg, mdoc.Claims{
		DocType: testmdoc.DocType, DeviceKey: devicePub, Signed: now, ValidFrom: now, ValidUntil: now.Add(time.Hour),
		NameSpaces: map[string]map[string]any{testmdoc.Namespace: {"given_name": "Alice"}},
	}, mdoc.IssueOptions{X5Chain: [][]byte{cert.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return wallet.HeldCredential{
		Format: mdoc.CredentialFormat, Credential: base64.RawURLEncoding.EncodeToString(raw),
		HolderKey: device, MdocDocType: testmdoc.DocType,
	}
}
