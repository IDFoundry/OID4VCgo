package verifierapp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/mdocdcapi"

	"github.com/fxamacker/cbor/v2"
	"github.com/gmrtd/gmrtd/cms"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/credential"
	"go.idfoundry.dev/oid4vcgo/examples/passport-vdc/verifierapp"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

const dcapiOrigin = "https://verifier.example"

// dcapiIssuer is an issuer CA and a document signer it certified.
type dcapiIssuer struct {
	ca        *x509.Certificate
	signer    *ecdsa.PrivateKey
	signerDER []byte
}

func newDCAPIIssuer(t *testing.T) dcapiIssuer {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	caDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dcapi test issuer CA", Country: []string{"ZZ"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}, &x509.Certificate{Subject: pkix.Name{CommonName: "dcapi test issuer CA", Country: []string{"ZZ"}}, SubjectKeyId: []byte{1, 2, 3, 4}}, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dcapi test document signer", Country: []string{"ZZ"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{mdoc.MDLDocumentSignerEKU},
	}, ca, &signer.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return dcapiIssuer{ca: ca, signer: signer, signerDER: der}
}

// passportMdoc is a passport mdoc disclosing elements, and its device key.
func (iss dcapiIssuer) passportMdoc(t *testing.T, elements map[string]any) (mdoc.IssuerSigned, *ecdsa.PrivateKey) {
	t.Helper()
	device, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	signed, err := mdoc.Issue(iss.signer, oid4vci.COSEES256, mdoc.Claims{
		DocType: credential.DocType, NameSpaces: map[string]map[string]interface{}{credential.ISONamespace: elements},
		DeviceKey: &device.PublicKey, Signed: now, ValidFrom: now, ValidUntil: now.Add(time.Hour),
	}, mdoc.IssueOptions{X5Chain: [][]byte{iss.signerDER}})
	if err != nil {
		t.Fatal(err)
	}
	return signed, device
}

// answerDCAPI answers an org-iso-mdoc request as an mdoc would for
// origin (ISO/IEC TS 18013-7 Annex C): the device signs over the
// session transcript, and the DeviceResponse is HPKE sealed to the
// request's key.
func answerDCAPI(t *testing.T, data map[string]string, origin string, issuerSigned mdoc.IssuerSigned, device *ecdsa.PrivateKey) string {
	t.Helper()
	rawInfo, err := base64.RawURLEncoding.DecodeString(data["encryptionInfo"])
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		_        struct{} `cbor:",toarray"`
		Protocol string
		Params   struct {
			Nonce []byte       `cbor:"nonce"`
			Key   mdoc.CoseKey `cbor:"recipientPublicKey"`
		}
	}
	if err := cbor.Unmarshal(rawInfo, &info); err != nil {
		t.Fatal(err)
	}
	dcapiInfo, _ := cbor.Marshal([]string{data["encryptionInfo"], origin})
	hash := sha256.Sum256(dcapiInfo)
	transcript, _ := cbor.Marshal([]any{nil, nil, []any{"dcapi", hash[:]}})
	stBytes, _ := cbor.Marshal(cbor.Tag{Number: 24, Content: transcript})

	deviceSigned, err := mdoc.SignDeviceSignature(device, oid4vci.COSEES256, stBytes, credential.DocType, map[string]map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	response, err := oid4vpmdoc.MarshalDeviceResponse(oid4vpmdoc.Document{DocType: credential.DocType, IssuerSigned: issuerSigned, DeviceSigned: deviceSigned})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := info.Params.Key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	ecdhPub, _ := pub.(*ecdsa.PublicKey).ECDH()
	pkR, _ := hpke.NewDHKEMPublicKey(ecdhPub)
	enc, sender, err := hpke.NewSender(pkR, hpke.HKDFSHA256(), hpke.AES128GCM(), transcript)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := sender.Seal(nil, response)
	out, _ := cbor.Marshal([]any{"dcapi", map[string][]byte{"enc": enc, "cipherText": ct}})
	return base64.RawURLEncoding.EncodeToString(out)
}

// dcapiClient is a browser on the demo verifier's pages: it keeps the
// page's session cookie.
type dcapiClient struct {
	t      *testing.T
	srv    *httptest.Server
	cookie *http.Cookie
	app    *verifierapp.App
	// openID is the OpenID4VP request the page last offered beside
	// org-iso-mdoc's: its data.
	openID map[string]string
}

func (c *dcapiClient) do(method, path, contentType string, body io.Reader) *http.Response {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.srv.URL+path, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", dcapiOrigin) // the request page's, as a browser sends it
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp
}

// startPage creates scenario's request page, returning its path.
func (c *dcapiClient) startPage(scenario verifierapp.Scenario) string {
	c.t.Helper()
	resp := c.do(http.MethodPost, "/demo/requests", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"scenario": {string(scenario)}}.Encode()))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		c.t.Fatalf("create request: status %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		c.t.Fatalf("create request issued %d cookies", len(cookies))
	}
	c.cookie = cookies[0]
	if c.cookie.Name != "__Host-passport_vdc_verifier_session" || c.cookie.Domain != "" || c.cookie.Path != "/" || !c.cookie.Secure || !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteLaxMode {
		c.t.Fatal("verifier cookie must be HTTPS host-only, HTTP-only and SameSite=Lax")
	}
	return resp.Header.Get("Location")
}

// askInBrowser starts the page's Digital Credentials API request.
func (c *dcapiClient) askInBrowser(page string) map[string]string {
	c.t.Helper()
	resp := c.do(http.MethodPost, page+"/dcapi", "", nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		c.t.Fatalf("start the DC API request: status %d: %s", resp.StatusCode, body)
	}
	var offered struct {
		Requests []struct {
			Protocol string            `json:"protocol"`
			Data     map[string]string `json:"data"`
		} `json:"requests"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&offered); err != nil {
		c.t.Fatal(err)
	}
	if len(offered.Requests) != 2 {
		c.t.Fatalf("requests = %+v, want org-iso-mdoc's and OpenID4VP's", offered.Requests)
	}
	mdocReq, openID := offered.Requests[0], offered.Requests[1]
	if mdocReq.Protocol != "org-iso-mdoc" || mdocReq.Data["deviceRequest"] == "" || mdocReq.Data["encryptionInfo"] == "" {
		c.t.Fatalf("request = %+v, want org-iso-mdoc with a deviceRequest and encryptionInfo", mdocReq)
	}
	if openID.Protocol != wallet.DCAPIProtocolSigned || openID.Data["request"] == "" {
		c.t.Fatalf("request = %+v, want a signed OpenID4VP request", openID)
	}
	c.openID = openID.Data
	return mdocReq.Data
}

func (c *dcapiClient) postResponse(page, response string) (int, string) {
	return c.postResponseAs(page, "org-iso-mdoc", response)
}

func (c *dcapiClient) postResponseAs(page, protocol, response string) (int, string) {
	c.t.Helper()
	body, _ := json.Marshal(map[string]string{"protocol": protocol, "response": response})
	resp := c.do(http.MethodPost, page+"/dcapi/response", "application/json", strings.NewReader(string(body)))
	defer func() { _ = resp.Body.Close() }()
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(text)
}

func (c *dcapiClient) pageText(page string) string {
	c.t.Helper()
	resp := c.do(http.MethodGet, page, "", nil)
	defer func() { _ = resp.Body.Close() }()
	text, _ := io.ReadAll(resp.Body)
	return string(text)
}

func newDCAPIApp(t *testing.T, iss dcapiIssuer) *dcapiClient {
	t.Helper()
	app, err := verifierapp.New(verifierapp.Config{
		VerifierURL: dcapiOrigin, IssuerVCT: "https://issuer.example/vct", IssuerCAs: []*x509.Certificate{iss.ca}, CSCAPool: &cms.GenericCertPool{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	return &dcapiClient{t: t, srv: srv, app: app}
}

// The age check, asked in the browser: the page offers it, the answer
// verifies into the scenario's decision, and the page shows it.
func TestDCAPI_AgeCheck(t *testing.T) {
	iss := newDCAPIIssuer(t)
	c := newDCAPIApp(t, iss)
	page := c.startPage(verifierapp.ScenarioAge)
	if !strings.Contains(c.pageText(page), `id="dcapi"`) {
		t.Fatal("the request page doesn't offer asking in the browser")
	}
	data := c.askInBrowser(page)
	issuerSigned, device := iss.passportMdoc(t, map[string]any{"age_over_18": true})
	if status, body := c.postResponse(page, answerDCAPI(t, data, dcapiOrigin, issuerSigned, device)); status != http.StatusNoContent {
		t.Fatalf("response: status %d: %s", status, body)
	}
	if text := c.pageText(page); !strings.Contains(text, "Sale allowed") {
		t.Errorf("the page doesn't show the decision:\n%s", text)
	}
}

// The age check, answered over OpenID4VP, as Chrome's wallets do: the
// mdoc presented bound to the page's origin verifies into the same
// decision; one bound to another origin doesn't.
// openID4VPAnswerer answers the page's latest OpenID4VP request with an
// mdoc of iss's, presented bound to an origin.
func openID4VPAnswerer(t *testing.T, c *dcapiClient, iss dcapiIssuer) func(origin string) string {
	t.Helper()
	issuerSigned, device := iss.passportMdoc(t, map[string]any{"age_over_18": true})
	encoded, err := issuerSigned.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	held := wallet.HeldCredential{
		Format: "mso_mdoc", Credential: base64.RawURLEncoding.EncodeToString(encoded),
		HolderKey: device, HolderKeyAlg: oid4vci.ES256, MdocDocType: credential.DocType,
	}
	return func(origin string) string {
		data, _ := json.Marshal(c.openID)
		req, err := wallet.ParseDCAPIRequestDataContext(t.Context(), wallet.ParseDCAPIRequestDataParams{
			Protocol: wallet.DCAPIProtocolSigned, Data: data, Origin: dcapiOrigin, VerifierTrust: wallet.NoVerifierTrust{},
		})
		if err != nil {
			t.Fatal(err)
		}
		vpToken, err := wallet.PresentCredentials(context.Background(), wallet.PresentationRequest{
			Query: req.Query, Credentials: []wallet.HeldCredential{held}, Origin: origin, Nonce: req.Nonce,
			ResponseEncryptionKey: req.ResponseEncryptionKey, TrustedAuthorities: dcql.AKITrustedAuthoritiesChecker{},
		})
		if err != nil {
			t.Fatal(err)
		}
		jwe, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
			VPToken: vpToken, EncryptionKey: req.ResponseEncryptionKey, EncryptionKeyID: req.ResponseEncryptionKeyID, EncryptionEnc: req.ResponseEncryptionEnc,
		})
		if err != nil {
			t.Fatal(err)
		}
		return jwe
	}
}

func TestDCAPI_AgeCheckOverOpenID4VP(t *testing.T) {
	iss := newDCAPIIssuer(t)
	c := newDCAPIApp(t, iss)
	answer := openID4VPAnswerer(t, c, iss)

	page := c.startPage(verifierapp.ScenarioAge)
	c.askInBrowser(page)
	if status, _ := c.postResponseAs(page, wallet.DCAPIProtocolSigned, answer("https://attacker.example")); status != http.StatusBadRequest {
		t.Errorf("an answer bound to another origin: status %d, want 400", status)
	}
	c.askInBrowser(page)
	if status, body := c.postResponseAs(page, wallet.DCAPIProtocolSigned, answer(dcapiOrigin)); status != http.StatusNoContent {
		t.Fatalf("response: status %d: %s", status, body)
	}
	if text := c.pageText(page); !strings.Contains(text, "Sale allowed") {
		t.Errorf("the page doesn't show the decision:\n%s", text)
	}
}

// A refused OpenID4VP answer leaves its request open, so the page's
// browser can still answer it; once answered, it's spent, and the page's
// other requests are closed.
func TestDCAPI_OpenID4VPRequestStaysOpenUntilAnswered(t *testing.T) {
	iss := newDCAPIIssuer(t)
	c := newDCAPIApp(t, iss)
	answer := openID4VPAnswerer(t, c, iss)
	page := c.startPage(verifierapp.ScenarioAge)
	c.askInBrowser(page)
	if status, _ := c.postResponseAs(page, wallet.DCAPIProtocolSigned, answer("https://attacker.example")); status != http.StatusBadRequest {
		t.Errorf("an answer bound to another origin: status %d, want 400", status)
	}
	valid := answer(dcapiOrigin)
	if status, body := c.postResponseAs(page, wallet.DCAPIProtocolSigned, valid); status != http.StatusNoContent {
		t.Fatalf("the valid answer after a refused one: status %d: %s", status, body)
	}
	if status, _ := c.postResponseAs(page, wallet.DCAPIProtocolSigned, valid); status != http.StatusConflict {
		t.Errorf("a second answer: status %d, want 409", status)
	}
	if _, ok := c.app.Outcome(strings.TrimPrefix(page, "/demo/requests/")); !ok {
		t.Error("no outcome after the answer")
	}
	// The org-iso-mdoc request offered with it is spent too.
	if status, _ := c.postResponse(page, "x"); status != http.StatusConflict {
		t.Errorf("an org-iso-mdoc answer after the OpenID4VP one: status %d, want 409", status)
	}
}

// An org-iso-mdoc answer bound to another origin doesn't verify, and
// leaves the request open, as an OpenID4VP one does; once answered, it's
// spent.
func TestDCAPI_RefusesAnotherOriginThenAnswersOnce(t *testing.T) {
	iss := newDCAPIIssuer(t)
	c := newDCAPIApp(t, iss)
	page := c.startPage(verifierapp.ScenarioAge)
	data := c.askInBrowser(page)
	issuerSigned, device := iss.passportMdoc(t, map[string]any{"age_over_18": true})
	if status, _ := c.postResponse(page, answerDCAPI(t, data, "https://attacker.example", issuerSigned, device)); status != http.StatusBadRequest {
		t.Errorf("an answer for another origin: status %d, want 400", status)
	}
	valid := answerDCAPI(t, data, dcapiOrigin, issuerSigned, device)
	if status, body := c.postResponse(page, valid); status != http.StatusNoContent {
		t.Fatalf("the valid answer after a refused one: status %d: %s", status, body)
	}
	if status, _ := c.postResponse(page, valid); status != http.StatusConflict {
		t.Errorf("the answer again: status %d, want 409", status)
	}
}

// An mdoc from an issuer the verifier doesn't trust is refused.
func TestDCAPI_RefusesAnUntrustedIssuer(t *testing.T) {
	c := newDCAPIApp(t, newDCAPIIssuer(t))
	page := c.startPage(verifierapp.ScenarioAge)
	data := c.askInBrowser(page)
	issuerSigned, device := newDCAPIIssuer(t).passportMdoc(t, map[string]any{"age_over_18": true})
	if status, body := c.postResponse(page, answerDCAPI(t, data, dcapiOrigin, issuerSigned, device)); status != http.StatusBadRequest {
		t.Errorf("an untrusted issuer's mdoc: status %d: %s", status, body)
	}
}

// Another browser can't start or answer a page's request.
func TestDCAPI_OnlyThePagesBrowser(t *testing.T) {
	c := newDCAPIApp(t, newDCAPIIssuer(t))
	page := c.startPage(verifierapp.ScenarioAge)
	other := &dcapiClient{t: t, srv: c.srv}
	resp := other.do(http.MethodPost, page+"/dcapi", "", nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("another browser starting the request: status %d, want 404", resp.StatusCode)
	}
}

// The request is signed with the scenario's mdoc reader authentication
// certificate: a wallet trusting the reader CA, and requiring the
// reader authentication EKU, names the scenario's relying party.
func TestDCAPI_SignedAsAReader(t *testing.T) {
	c := newDCAPIApp(t, newDCAPIIssuer(t))
	data := c.askInBrowser(c.startPage(verifierapp.ScenarioAge))
	raw, _ := json.Marshal(data)
	in, err := mdocdcapi.ParseRequest(raw, dcapiOrigin)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.app.ReaderCACertificate())
	reader, err := in.VerifyReaderTrustContext(t.Context(), mdocdcapi.ReaderTrust{Roots: roots, LeafPolicy: mdocdcapi.RequireReaderAuthenticationEKU})
	if err != nil {
		t.Fatal(err)
	}
	info, _ := verifierapp.ScenarioAge.Info()
	if reader.Subject.CommonName != info.Verifier {
		t.Errorf("reader %q, want %q", reader.Subject.CommonName, info.Verifier)
	}
	verifierRoots := x509.NewCertPool()
	verifierRoots.AddCert(c.app.VerifierCACertificate())
	if _, err := in.VerifyReader(verifierRoots, time.Time{}); err == nil {
		t.Error("the request verifies under the OpenID4VP verifier CA: its reader certificate isn't separate")
	}
}

// The in-person reader a phone reads mdocs as: its key is its leaf's,
// and its chain verifies to the reader CA wallets recognize, for mdoc
// reader authentication.
func TestInPersonReader(t *testing.T) {
	c := newDCAPIApp(t, newDCAPIIssuer(t))
	key, chain, err := c.app.InPersonReader()
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 || !key.PublicKey.Equal(chain[0].PublicKey) || !chain[1].Equal(c.app.ReaderCACertificate()) {
		t.Fatalf("chain of %d certificates, or not the key's", len(chain))
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.app.ReaderCACertificate())
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(chain[0].UnknownExtKeyUsage, mdocdcapi.ReaderAuthenticationEKU.Equal) {
		t.Error("the reader certificate lacks the reader authentication EKU")
	}
}

// A request page that's gone (expired, lost with a restart, or another
// browser's) says so, links back to the home page and returns there,
// rather than a bare 404.
func TestRequestPage_Ended(t *testing.T) {
	c := newDCAPIApp(t, newDCAPIIssuer(t))
	resp := c.do(http.MethodGet, "/demo/requests/no-such-request", "", nil)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "This request has ended") ||
		!strings.Contains(string(body), `href="/demo/"`) || !strings.Contains(string(body), `http-equiv="refresh"`) {
		t.Errorf("unknown request page: %d %s", resp.StatusCode, body)
	}
}

// An org-iso-mdoc answer must disclose what the scenario's query
// requires: every element, unless its claim sets make some optional —
// sign-up's photo — when the rest still answers.
func TestDCAPI_WithheldElements(t *testing.T) {
	iss := newDCAPIIssuer(t)
	c := newDCAPIApp(t, iss)
	page := c.startPage(verifierapp.ScenarioOverAsking)
	data := c.askInBrowser(page)
	ageOnly, device := iss.passportMdoc(t, map[string]any{"age_over_18": true})
	if status, body := c.postResponse(page, answerDCAPI(t, data, dcapiOrigin, ageOnly, device)); status == http.StatusNoContent {
		t.Errorf("an mdoc withholding the names answered the over-asking request: %d %s", status, body)
	}

	names := map[string]any{credential.FamilyName: "Doe", credential.GivenName: "Jane", "age_over_18": true}
	page = c.startPage(verifierapp.ScenarioSignup)
	data = c.askInBrowser(page)
	noPhoto, device := iss.passportMdoc(t, names)
	if status, body := c.postResponse(page, answerDCAPI(t, data, dcapiOrigin, noPhoto, device)); status != http.StatusNoContent {
		t.Errorf("an mdoc without a photo, which sign-up's claim sets allow: status %d: %s", status, body)
	}

	page = c.startPage(verifierapp.ScenarioSignup)
	data = c.askInBrowser(page)
	noName, device := iss.passportMdoc(t, map[string]any{credential.FamilyName: "Doe", "age_over_18": true})
	if status, body := c.postResponse(page, answerDCAPI(t, data, dcapiOrigin, noName, device)); status == http.StatusNoContent {
		t.Errorf("an mdoc withholding the given name answered sign-up: %d %s", status, body)
	}
}
