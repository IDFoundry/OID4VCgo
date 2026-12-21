package wallet_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/testmdoc"
	"go.idfoundry.dev/oid4vcgo/statuslist"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

const (
	issuedVCT     = "https://credentials.example.com/identity_credential"
	issuedDocType = "org.iso.18013.5.1.mDL"
)

// issuedFixture is a credential of each format issued to holder, signed
// by a leaf certificate issuer under roots' CA.
type issuedFixture struct {
	holder       *ecdsa.PrivateKey
	roots        *x509.CertPool
	sdjwt, mdocB string
	sdjwtConf    oid4vci.CredentialConfigurationMetadata
	mdocConf     oid4vci.CredentialConfigurationMetadata
	now          time.Time
}

func newIssuedFixture(t testing.TB, leaf *x509.Certificate, leafKey *ecdsa.PrivateKey, roots *x509.CertPool) issuedFixture {
	t.Helper()
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderJWK, err := jwk.Marshal(&holder.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	exp := now.Add(time.Hour).Unix()
	// sdjwtvc.Issue refuses a self-signed x5c leaf, which a Wallet must
	// refuse too: such a credential is signed here by hand.
	selfSigned := string(leaf.RawIssuer) == string(leaf.RawSubject)
	opts := sdjwtvc.IssueOptions{IssuerCertificate: leaf}
	if selfSigned {
		opts = sdjwtvc.IssueOptions{}
	}
	sdjwt, _, err := sdjwtvc.Issue(leafKey, jose.ES256, sdjwtvc.Claims{
		VCT: issuedVCT, Exp: &exp, CNF: map[string]any{"jwk": holderJWK},
		Additional: map[string]any{"given_name": sdjwtvc.SD("Alice"), "aud": "future-verifier"},
	}, opts)
	if err != nil {
		t.Fatalf("sdjwtvc.Issue: %v", err)
	}
	if selfSigned {
		sdjwt = withX5C(t, sdjwt, leaf, leafKey)
	}
	signed, err := mdoc.Issue(leafKey, cose.ES256, mdoc.Claims{
		DocType:    issuedDocType,
		NameSpaces: map[string]map[string]interface{}{"org.iso.18013.5.1": {"given_name": "Alice"}},
		DeviceKey:  &holder.PublicKey,
		Signed:     now, ValidFrom: now, ValidUntil: now.Add(time.Hour),
	}, mdoc.IssueOptions{X5Chain: [][]byte{leaf.Raw}})
	if err != nil {
		t.Fatalf("mdoc.Issue: %v", err)
	}
	raw, err := signed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return issuedFixture{
		holder: holder, roots: roots, now: now,
		sdjwt: sdjwt, mdocB: base64.RawURLEncoding.EncodeToString(raw),
		sdjwtConf: oid4vci.CredentialConfigurationMetadata{Format: sdjwtvc.CredentialFormat, VCT: issuedVCT, CryptographicBindingMethodsSupported: []string{"jwk"}},
		mdocConf:  oid4vci.CredentialConfigurationMetadata{Format: mdoc.CredentialFormat, DocType: issuedDocType, CryptographicBindingMethodsSupported: []string{"cose_key"}},
	}
}

func caIssuedFixture(t testing.TB) issuedFixture {
	t.Helper()
	leaf, key, roots := issuedSigner(t)
	return newIssuedFixture(t, leaf, key, roots)
}

func issuedSigner(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	// Both name a country, as an IACA and its document signers must
	// (ISO/IEC 18013-5 Annex B, §9.3.3).
	ca, caKey := testcert.CAWithSubject(t, pkix.Name{CommonName: "issued credential test CA", Country: []string{"SG"}})
	leaf, leafKey := testcert.Issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "issued credential test issuer", Country: []string{"SG"}},
		// The mdoc's document signer signs the SD-JWT VC too.
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU},
	}, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return leaf, leafKey, roots
}

func (f issuedFixture) byFormat() map[string]struct {
	conf       oid4vci.CredentialConfigurationMetadata
	credential string
} {
	return map[string]struct {
		conf       oid4vci.CredentialConfigurationMetadata
		credential string
	}{"dc+sd-jwt": {f.sdjwtConf, f.sdjwt}, "mso_mdoc": {f.mdocConf, f.mdocB}}
}

func TestVerifyIssuedCredential_Accepts(t *testing.T) {
	f := caIssuedFixture(t)
	for format, c := range f.byFormat() {
		got, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
			Configuration: c.conf, Credential: c.credential, HolderKey: &f.holder.PublicKey, IssuerRoots: f.roots,
		})
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if got.IssuerCertificate == nil || got.IssuerCertificate.Subject.CommonName != "issued credential test issuer" {
			t.Errorf("%s: IssuerCertificate = %v", format, got.IssuerCertificate)
		}
		var givenName any
		if format == "mso_mdoc" {
			ns, _ := got.Claims["org.iso.18013.5.1"].(map[string]interface{})
			givenName = ns["given_name"]
		} else {
			if got.Claims["aud"] != "future-verifier" {
				t.Fatal("wallet did not retain presentation audience")
			}
			givenName = got.Claims["given_name"]
		}
		if givenName != "Alice" {
			t.Errorf("%s: given_name = %v, want the disclosed claim", format, givenName)
		}
	}
}

func TestVerifyIssuedCredential_MdocStatusReferences(t *testing.T) {
	leaf, key, roots := issuedSigner(t)
	f := newIssuedFixture(t, leaf, key, roots)
	raw, err := base64.RawURLEncoding.DecodeString(f.mdocB)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := mdoc.UnmarshalIssuerSigned(raw)
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := testcert.CA(t, "identifier list CA")
	id := &mdoc.IdentifierListRef{ID: []byte{1, 4}, URI: "https://issuer.example/ids", Certificate: pin.Raw}
	token := &mdoc.StatusListRef{Idx: 7, URI: "https://issuer.example/status"}
	for _, tc := range []struct {
		name   string
		status *mdoc.Status
	}{
		{"absent", nil},
		{"identifier", &mdoc.Status{IdentifierList: id}},
		{"token", &mdoc.Status{StatusList: token}},
		{"both", &mdoc.Status{IdentifierList: id, StatusList: token}},
		{"unknown", &mdoc.Status{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credential := f.mdocB
			var wantID *mdoc.IdentifierListRef
			var wantToken *statuslist.StatusListRef
			if tc.status != nil {
				withStatus := testmdoc.WithMSOStatus(t, testmdoc.Fixture{IssuerKey: key, IssuerSigned: signed}, tc.status)
				wire, err := withStatus.IssuerSigned.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				credential = base64.RawURLEncoding.EncodeToString(wire)
				wantID = tc.status.IdentifierList
				if ref := tc.status.StatusList; ref != nil {
					wantToken = &statuslist.StatusListRef{Idx: ref.Idx, URI: ref.URI}
				}
			}
			got, err := wallet.VerifyIssuedCredential(t.Context(), wallet.VerifyIssuedCredentialParams{
				Configuration: f.mdocConf, Credential: credential, HolderKey: &f.holder.PublicKey, IssuerRoots: roots,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.IdentifierList, wantID) || !reflect.DeepEqual(got.StatusList, wantToken) ||
				got.StatusListCWT != (wantToken != nil) || got.UnrecognizedStatus != (tc.status != nil && wantID == nil && wantToken == nil) {
				t.Errorf("status references = (%+v, %+v), CWT %t, unrecognized %t", got.IdentifierList, got.StatusList, got.StatusListCWT, got.UnrecognizedStatus)
			}
		})
	}
}

// A credential whose configuration declares no binding must be bound to
// no key (OpenID4VCI 1.0 §12.2.4): an SD-JWT VC naming one in cnf is
// refused, since the wallet proved no key, and one without is accepted.
func TestVerifyIssuedCredential_Unbound(t *testing.T) {
	f := caIssuedFixture(t)
	unboundConf := f.sdjwtConf
	unboundConf.CryptographicBindingMethodsSupported = nil
	if _, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
		Configuration: unboundConf, Credential: f.sdjwt, IssuerRoots: f.roots,
	}); err == nil || !strings.Contains(err.Error(), "cnf") {
		t.Errorf("an unbound configuration's credential naming a key: %v, want it refused", err)
	}

	ca, caKey := testcert.CA(t, "unbound test CA")
	leaf, leafKey := testcert.Leaf(t, "unbound test issuer", ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	exp := time.Now().Add(time.Hour).Unix()
	unbound, _, err := sdjwtvc.Issue(leafKey, jose.ES256, sdjwtvc.Claims{VCT: issuedVCT, Exp: &exp}, sdjwtvc.IssueOptions{IssuerCertificate: leaf})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
		Configuration: unboundConf, Credential: unbound, IssuerRoots: roots,
	}); err != nil {
		t.Errorf("an unbound credential: %v", err)
	}
}

// An mdoc is always bound to a device key, so one is refused without a
// HolderKey, even when its configuration declares no binding: its
// DeviceKey would be a key the wallet never proved it holds.
func TestVerifyIssuedCredential_MdocRequiresHolderKey(t *testing.T) {
	f := caIssuedFixture(t)
	unboundConf := f.mdocConf
	unboundConf.CryptographicBindingMethodsSupported = nil
	for name, conf := range map[string]oid4vci.CredentialConfigurationMetadata{"bound": f.mdocConf, "unbound": unboundConf} {
		if _, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
			Configuration: conf, Credential: f.mdocB, IssuerRoots: f.roots,
		}); err == nil || !strings.Contains(err.Error(), "HolderKey is required") {
			t.Errorf("%s configuration, no HolderKey: %v, want it refused", name, err)
		}
	}
}

// A credential valid from the moment the issuer signed it is accepted by
// a wallet whose clock is a little behind the issuer's — within a
// minute, not beyond.
func TestVerifyIssuedCredential_AllowsIssuerClockSkew(t *testing.T) {
	f := caIssuedFixture(t)
	verify := func(at time.Time) error {
		_, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
			Configuration: f.mdocConf, Credential: f.mdocB, HolderKey: &f.holder.PublicKey, IssuerRoots: f.roots, Clock: fixedClock{now: at},
		})
		return err
	}
	if err := verify(f.now.Add(-30 * time.Second)); err != nil {
		t.Errorf("wallet clock 30 s behind the issuer's: %v", err)
	}
	if err := verify(f.now.Add(-2 * time.Minute)); err == nil {
		t.Error("wallet clock 2 minutes behind: accepted, want not yet valid")
	}
}

// TestVerifyIssuedCredential_Rejects covers what a Wallet must not keep.
func TestVerifyIssuedCredential_Rejects(t *testing.T) {
	f := caIssuedFixture(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned, selfSignedKey := testcert.SelfSignedLeaf(t, "self-signed issuer")
	selfRoots := x509.NewCertPool()
	selfRoots.AddCert(selfSigned)
	selfF := newIssuedFixture(t, selfSigned, selfSignedKey, selfRoots)

	for format, c := range f.byFormat() {
		wrongType := c.conf
		wrongType.VCT, wrongType.DocType = "https://other.example/vct", "org.example.other.1"
		tampered := []byte(c.credential)
		if i := len(tampered) / 3; tampered[i] == 'A' {
			tampered[i] = 'B'
		} else {
			tampered[i] = 'A'
		}
		base := wallet.VerifyIssuedCredentialParams{Configuration: c.conf, Credential: c.credential, HolderKey: &f.holder.PublicKey, IssuerRoots: f.roots}
		cases := map[string]func(p *wallet.VerifyIssuedCredentialParams){
			"untrusted issuer":            func(p *wallet.VerifyIssuedCredentialParams) { p.IssuerRoots = x509.NewCertPool() },
			"another holder key":          func(p *wallet.VerifyIssuedCredentialParams) { p.HolderKey = &other.PublicKey },
			"another type":                func(p *wallet.VerifyIssuedCredentialParams) { p.Configuration = wrongType },
			"expired":                     func(p *wallet.VerifyIssuedCredentialParams) { p.Clock = fixedClock{now: f.now.Add(2 * time.Hour)} },
			"tampered":                    func(p *wallet.VerifyIssuedCredentialParams) { p.Credential = string(tampered) },
			"no holder key, bound format": func(p *wallet.VerifyIssuedCredentialParams) { p.HolderKey = nil },
			"no roots":                    func(p *wallet.VerifyIssuedCredentialParams) { p.IssuerRoots = nil },
			"self-signed issuer, even as a root": func(p *wallet.VerifyIssuedCredentialParams) {
				p.Credential, p.IssuerRoots, p.HolderKey = selfF.byFormat()[format].credential, selfF.roots, &selfF.holder.PublicKey
			},
		}
		for name, mutate := range cases {
			p := base
			mutate(&p)
			if _, err := wallet.VerifyIssuedCredential(context.Background(), p); err == nil {
				t.Errorf("%s / %s: accepted", format, name)
			} else if name == "self-signed issuer, even as a root" && !strings.Contains(err.Error(), "self-signed") {
				t.Errorf("%s / %s: error = %v, want it refused as self-signed", format, name, err)
			}
		}
	}
}

// An issued SD-JWT VC ends with "~" (RFC 9901 §4): one whose last
// Disclosure lacks it, or that carries a Key Binding JWT or anything
// else after the last "~", is refused, not accepted with what follows
// dropped.
func TestVerifyIssuedCredential_RejectsAFinalSegment(t *testing.T) {
	f := caIssuedFixture(t)
	if !strings.HasSuffix(f.sdjwt, "~") || strings.Count(f.sdjwt, "~") < 2 {
		t.Fatalf("fixture: %q isn't an SD-JWT with a Disclosure", f.sdjwt)
	}
	for name, credential := range map[string]string{
		"an unterminated last Disclosure": strings.TrimSuffix(f.sdjwt, "~"),
		"a trailing segment":              f.sdjwt + "eyJhbGciOiJFUzI1NiJ9.e30.c2ln",
	} {
		_, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
			Configuration: f.sdjwtConf, Credential: credential, HolderKey: &f.holder.PublicKey, IssuerRoots: f.roots,
		})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An issued SD-JWT VC's Disclosures aren't decoded before its issuer is
// verified: one from an untrusted issuer, padded with a mebibyte of
// well-formed Disclosures, is refused for its issuer, with little
// allocated.
func TestVerifyIssuedCredential_IssuerBeforeDisclosures(t *testing.T) {
	var b strings.Builder
	b.WriteString("eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCJ9.e30.AA~")
	for i := 0; b.Len() < sdjwtvc.MaxBytes-64; i++ {
		raw, err := json.Marshal([]any{strconv.Itoa(i), 0})
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(base64.RawURLEncoding.EncodeToString(raw))
		b.WriteByte('~')
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := wallet.VerifyIssuedCredential(context.Background(), wallet.VerifyIssuedCredentialParams{
		Configuration: oid4vci.CredentialConfigurationMetadata{Format: sdjwtvc.CredentialFormat, VCT: issuedVCT}, Credential: b.String(), IssuerRoots: x509.NewCertPool(),
	})
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "issuer certificate") {
		t.Fatalf("err = %v, want the issuer refused", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Errorf("%d KiB allocated refusing an untrusted issuer, want its Disclosures left undecoded", allocated>>10)
	}
}

// HolderKeys takes the keys a copy may be bound to: the credential is
// accepted bound to any of them, reporting which, and refused bound to
// none. HolderKey and HolderKeys together are refused.
func TestVerifyIssuedCredential_HolderKeys(t *testing.T) {
	f := caIssuedFixture(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for format, c := range f.byFormat() {
		params := wallet.VerifyIssuedCredentialParams{Configuration: c.conf, Credential: c.credential, IssuerRoots: f.roots}
		params.HolderKeys = []crypto.PublicKey{&other.PublicKey, &f.holder.PublicKey}
		got, err := wallet.VerifyIssuedCredential(context.Background(), params)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if got.HolderKey != params.HolderKeys[1] {
			t.Errorf("%s: HolderKey = %v, want the key it's bound to", format, got.HolderKey)
		}
		params.HolderKeys = []crypto.PublicKey{&other.PublicKey}
		if _, err := wallet.VerifyIssuedCredential(context.Background(), params); err == nil {
			t.Errorf("%s: accepted bound to none of HolderKeys", format)
		}
		params.HolderKey = &f.holder.PublicKey
		if _, err := wallet.VerifyIssuedCredential(context.Background(), params); err == nil {
			t.Errorf("%s: HolderKey and HolderKeys both accepted", format)
		}
	}
}

// withX5C re-signs sdjwt's issuer JWT with leaf alone as its x5c.
func withX5C(t testing.TB, sdjwt string, leaf *x509.Certificate, key *ecdsa.PrivateKey) string {
	t.Helper()
	issuerJWT, rest, _ := strings.Cut(sdjwt, "~")
	header, payload, err := jose.DecodeUnverified(issuerJWT)
	if err != nil {
		t.Fatal(err)
	}
	header["x5c"] = []string{base64.StdEncoding.EncodeToString(leaf.Raw)}
	signed, err := jose.Sign(jose.ES256, key, header, payload)
	if err != nil {
		t.Fatal(err)
	}
	return signed + "~" + rest
}
