package verifier_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/internal/jose"
	"go.idfoundry.dev/oid4vcgo/internal/walletmetadata"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

// postFixture is a txFixture with RequestURIMethodPost, its
// RequestObjectHandler served at srv.
type postFixture struct {
	*txFixture
	srv *httptest.Server
}

func newPostFixture(t *testing.T, post bool) *postFixture {
	t.Helper()
	f := newTxFixture(t, func(c *verifier.TransactionsConfig) { c.RequestURIMethodPost = post })
	mux := http.NewServeMux()
	mux.Handle("/request-objects/{id}", f.txs.RequestObjectHandler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &postFixture{txFixture: f, srv: srv}
}

// fetch sends method to begun's request_uri with body (form-encoded
// when contentType is ""), and returns the status, Content-Type and
// body of the reply.
func (f *postFixture) fetch(method, id, contentType, body string) (int, http.Header, string) {
	f.t.Helper()
	if contentType == "" {
		contentType = "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequest(method, f.srv.URL+"/request-objects/"+id, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/oauth-authz-req+jwt")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// claims are the Request Object's payload, unverified.
func TestBuildAuthorizationRequestWalletNonceText(t *testing.T) {
	_, _, v := newTestVerifierWithConfig(t)
	meta, err := dcql.NewSDJWTVCMeta(dcql.SDJWTVCMeta{VCTValues: []string{testVCT}})
	if err != nil {
		t.Fatal(err)
	}
	q := dcql.Query{Credentials: []dcql.CredentialQuery{{ID: "pid", Format: "dc+sd-jwt", Meta: meta}}}
	for _, n := range []string{"réception", string([]byte{0xff})} {
		res, err := v.BuildAuthorizationRequest(verifier.BuildAuthorizationRequestRequest{Query: q, WalletNonce: n})
		if !utf8.ValidString(n) {
			if err == nil || res.RequestObject != "" {
				t.Fatal("signed an invalid wallet nonce")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if claims := requestObjectClaims(t, res.RequestObject); claims["wallet_nonce"] != n {
			t.Errorf("wallet_nonce = %v", claims["wallet_nonce"])
		}
	}
}

func requestObjectClaims(t *testing.T, object string) map[string]any {
	t.Helper()
	_, payload, err := jose.DecodeUnverified(object)
	if err != nil {
		t.Fatalf("DecodeUnverified: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// parse verifies object as the wallet does, with walletNonce.
func (f *postFixture) parse(begun verifier.Begun, object, walletNonce string) wallet.AuthorizationRequest {
	f.t.Helper()
	link, err := url.Parse(begun.Link)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := wallet.ParseAuthorizationRequestContext(f.t.Context(), wallet.ParseAuthorizationRequestParams{
		RequestObject: object, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.NoVerifierTrust{}, WalletNonce: walletNonce,
	})
	if err != nil {
		f.t.Fatalf("ParseAuthorizationRequestContext: %v", err)
	}
	return req
}

func TestTransactions_RequestURIMethodPostLink(t *testing.T) {
	for _, post := range []bool{false, true} {
		f := newPostFixture(t, post)
		link, err := url.Parse(f.begin("browser-binding-A", false).Link)
		if err != nil {
			t.Fatal(err)
		}
		got, want := link.Query()["request_uri_method"], []string(nil)
		if post {
			want = []string{"post"}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("RequestURIMethodPost %v: request_uri_method = %v, want %v", post, got, want)
		}
	}
}

// TestTransactions_RequestURIPost: a POST fetch (OpenID4VP 1.0 §5.10)
// is answered with a Request Object carrying the wallet_nonce, with
// the request's own nonce, state and response key, so the answer to it
// completes the request; GET is still served (§5.1), and each fetch is
// served, as today.
func TestTransactions_RequestURIPost(t *testing.T) {
	f := newPostFixture(t, true)
	begun := f.begin("browser-binding-A", false)
	getObject, err := f.txs.RequestObject(context.Background(), begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	get := requestObjectClaims(t, getObject)
	if _, ok := get["wallet_nonce"]; ok {
		t.Error("the GET Request Object carries a wallet_nonce")
	}

	var answered string
	for i, nonce := range []string{"wallet-nonce-1", "wallet-nonce-2"} {
		status, header, body := f.fetch(http.MethodPost, begun.ID, "", url.Values{"wallet_nonce": {nonce}}.Encode())
		if status != http.StatusOK || header.Get("Content-Type") != "application/oauth-authz-req+jwt" || header.Get("Cache-Control") != "no-store" {
			t.Fatalf("POST %d: %d %v %q", i+1, status, header, body)
		}
		claims := requestObjectClaims(t, body)
		if claims["wallet_nonce"] != nonce {
			t.Errorf("POST %d: wallet_nonce = %v, want %q", i+1, claims["wallet_nonce"], nonce)
		}
		for _, name := range []string{"nonce", "state", "client_id", "response_uri", "dcql_query", "client_metadata"} {
			if !reflect.DeepEqual(claims[name], get[name]) {
				t.Errorf("POST %d: %s = %v, want the GET object's %v", i+1, name, claims[name], get[name])
			}
		}
		f.parse(begun, body, nonce) // the wallet's §5.10.1 check
		answered = body
	}
	// Each GET is signed afresh, so it's the same claims, not the same bytes.
	if status, _, body := f.fetch(http.MethodGet, begun.ID, "", ""); status != http.StatusOK {
		t.Errorf("GET of a POST-enabled request: %d", status)
	} else if !reflect.DeepEqual(requestObjectClaims(t, body), get) {
		t.Error("GET of a POST-enabled request: not the GET object's claims")
	}
	if status, _, body := f.fetch(http.MethodPost, begun.ID, "", ""); status != http.StatusOK || requestObjectClaims(t, body)["wallet_nonce"] != nil {
		t.Errorf("POST without wallet_nonce: %d, wallet_nonce %v", status, requestObjectClaims(t, body)["wallet_nonce"])
	}

	// The answer to the POSTed object completes the request.
	req := f.parse(begun, answered, "wallet-nonce-2")
	vpToken, err := wallet.PresentCredentials(context.Background(), wallet.PresentationRequest{
		Query: req.Query, Credentials: []wallet.HeldCredential{f.held}, Audience: req.ClientID, Nonce: req.Nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	response, err := wallet.BuildDirectPostResponse(wallet.BuildDirectPostResponseParams{
		VPToken: vpToken, State: req.State, EncryptionKey: req.ResponseEncryptionKey,
		EncryptionKeyID: req.ResponseEncryptionKeyID, EncryptionEnc: req.ResponseEncryptionEnc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.txs.HandleResponse(context.Background(), response); err != nil {
		t.Fatalf("HandleResponse of the answer to the POSTed object: %v", err)
	}
	// Still served once answered, as a GET is (RequestObject).
	if status, _, _ := f.fetch(http.MethodPost, begun.ID, "", ""); status != http.StatusOK {
		t.Errorf("POST of an answered request: %d, want 200", status)
	}
}

// TestTransactions_RequestObjectsCarryIatAndExp: every Request Object a
// request is served with carries iat, when it was signed, and exp, the
// request's ExpiresAt (RFC 7519 §4.1.6, §4.1.4): GET's, signed at
// Begin, each POST's, signed as it's fetched, and a Digital Credentials
// API request's. So a Wallet can refuse a copy served once the request
// can no longer be answered, as this package's does, and accepts it
// until then.
func TestTransactions_RequestObjectsCarryIatAndExp(t *testing.T) {
	ctx := context.Background()
	f := newPostFixture(t, true)
	begun := f.begin("browser-binding-A", false)
	began := f.now
	tx, err := f.store.Get(ctx, begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	getObject, err := f.txs.RequestObject(ctx, begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.now = began.Add(time.Minute)
	_, _, postObject := f.fetch(http.MethodPost, begun.ID, "", url.Values{"wallet_nonce": {"n"}}.Encode())
	dcapi := f.beginDCAPI(testBinding)
	dcapiTx, err := f.store.Get(ctx, dcapi.ID)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		object   string
		iat, exp time.Time
	}{
		"GET":    {getObject, began, tx.ExpiresAt},
		"POST":   {postObject, f.now, tx.ExpiresAt},
		"DC API": {dcapi.Request.Data.Request, f.now, dcapiTx.ExpiresAt},
	} {
		claims := requestObjectClaims(t, c.object)
		if claims["iat"] != float64(c.iat.Unix()) || claims["exp"] != float64(c.exp.Unix()) {
			t.Errorf("%s: iat %v, exp %v; want %d and %d", name, claims["iat"], claims["exp"], c.iat.Unix(), c.exp.Unix())
		}
	}
	link, err := url.Parse(begun.Link)
	if err != nil {
		t.Fatal(err)
	}
	parseAt := func(at time.Time) error {
		_, err := wallet.ParseAuthorizationRequestContext(t.Context(), wallet.ParseAuthorizationRequestParams{
			RequestObject: getObject, ClientID: link.Query().Get("client_id"), VerifierTrust: wallet.NoVerifierTrust{},
			Clock: oid4vci.ClockFunc(func() time.Time { return at }),
		})
		return err
	}
	if err := parseAt(tx.ExpiresAt.Add(-time.Second)); err != nil {
		t.Errorf("the wallet, just before the request expires: %v", err)
	}
	if err := parseAt(tx.ExpiresAt.Add(2 * time.Minute)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("the wallet, once the request has expired: %v, want the Request Object refused as expired", err)
	}
}

// Under development assurance, wallet_metadata
// narrows the client_metadata to what both support; jwks, a key to
// encrypt the Request Object to, is ignored (§5.10.1: "a signed,
// optionally encrypted, request object").
func TestTransactions_RequestURIPostWalletMetadata(t *testing.T) {
	f := newPostFixture(t, true)
	begun := f.begin("browser-binding-A", false)
	metadata := `{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES384","ES256"],"kb-jwt_alg_values":["ES256"]},"jwt_vc_json":{}},` +
		`"client_id_prefixes_supported":["x509_hash","x509_san_dns"],"request_object_signing_alg_values_supported":["ES256"],` +
		`"authorization_encryption_alg_values_supported":["ECDH-ES"],"authorization_encryption_enc_values_supported":["A256GCM","A192GCM"],` +
		`"jwks":{"keys":[]},"response_types_supported":["vp_token"],"unknown":1}`
	status, _, body := f.fetch(http.MethodPost, begun.ID, "", url.Values{"wallet_nonce": {"n"}, "wallet_metadata": {metadata}}.Encode())
	if status != http.StatusOK {
		t.Fatalf("POST: %d %q", status, body)
	}
	if parts := strings.Split(body, "."); len(parts) != 3 {
		t.Fatalf("the Request Object isn't a compact JWS: %d parts", len(parts))
	}
	cm, _ := requestObjectClaims(t, body)["client_metadata"].(map[string]any)
	wantFormats := map[string]any{"dc+sd-jwt": map[string]any{"sd-jwt_alg_values": []any{"ES256"}}}
	if !reflect.DeepEqual(cm["vp_formats_supported"], wantFormats) {
		t.Errorf("vp_formats_supported = %v, want %v", cm["vp_formats_supported"], wantFormats)
	}
	if want := []any{"A256GCM"}; !reflect.DeepEqual(cm["encrypted_response_enc_values_supported"], want) {
		t.Errorf("encrypted_response_enc_values_supported = %v, want %v", cm["encrypted_response_enc_values_supported"], want)
	}
	if req := f.parse(begun, body, "n"); req.ResponseEncryptionEnc != "A256GCM" {
		t.Errorf("the wallet picks enc %q, want A256GCM", req.ResponseEncryptionEnc)
	}

	// Metadata naming none of the members that narrow leaves the
	// client_metadata as the GET object's.
	getObject, err := f.txs.RequestObject(context.Background(), begun.ID)
	if err != nil {
		t.Fatal(err)
	}
	status, _, body = f.fetch(http.MethodPost, begun.ID, "", url.Values{"wallet_metadata": {`{"issuer":"https://self-issued.me/v2"}`}}.Encode())
	if got, want := requestObjectClaims(t, body)["client_metadata"], requestObjectClaims(t, getObject)["client_metadata"]; status != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Errorf("wallet_metadata narrowing nothing: %d, client_metadata %v, want %v", status, got, want)
	}

	walletflowMetadata, err := walletmetadata.ForWallet(false)
	if err != nil {
		t.Fatal(err)
	}
	if status, _, body := f.fetch(http.MethodPost, begun.ID, "", url.Values{"wallet_metadata": {string(walletflowMetadata)}}.Encode()); status != http.StatusOK {
		t.Errorf("walletflow's wallet_metadata: %d %q", status, body)
	}
}

func TestTransactions_RequestURIPostProductionEncryptionMetadata(t *testing.T) {
	cfg, deps := validConfig(t)
	caIssuedClientCert(t, &cfg, &deps)
	cfg.Assurance = verifier.AssuranceProduction
	cfg.EncValuesSupported = append(cfg.EncValuesSupported, "A192GCM")
	v, err := verifier.New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	f := newTxFixture(t, nil)
	verify := f.verify
	verify.Clock = nil
	verify.AnyIssuerForAnyType = true
	txs, err := verifier.NewTransactions(v, assuredTransactionStore{f.store}, verifier.TransactionsConfig{
		RequestURIBase: txBase, RequestURIMethodPost: true, Verify: verify, NoStatusCheck: true, Audit: discardAudit,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	begun, err := txs.Begin(ctx, f.query, testBinding, false)
	if err != nil {
		t.Fatal(err)
	}
	post := func(enc string) (string, error) {
		metadata, err := json.Marshal(map[string][]string{"authorization_encryption_enc_values_supported": {enc}})
		if err != nil {
			t.Fatal(err)
		}
		return txs.RequestObjectPost(ctx, begun.ID, verifier.RequestURIPost{WalletMetadata: metadata})
	}
	for _, enc := range cfg.EncValuesSupported {
		signed, err := post(string(enc))
		if err != nil {
			t.Fatalf("wallet offering %s: %v", enc, err)
		}
		cm, _ := requestObjectClaims(t, signed)["client_metadata"].(map[string]any)
		want := []any{"A128GCM", "A256GCM", "A192GCM"}
		if got := cm["encrypted_response_enc_values_supported"]; !reflect.DeepEqual(got, want) {
			t.Errorf("wallet offering %s: advertised %v, want %v", enc, got, want)
		}
	}
	for _, acceptSAN := range []bool{false, true} {
		metadata, err := walletmetadata.ForWallet(acceptSAN)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := txs.RequestObjectPost(ctx, begun.ID, verifier.RequestURIPost{WalletMetadata: metadata})
		if err != nil {
			t.Fatalf("walletflow metadata: %v", err)
		}
		cm, _ := requestObjectClaims(t, signed)["client_metadata"].(map[string]any)
		if got, want := cm["encrypted_response_enc_values_supported"], []any{"A128GCM", "A256GCM", "A192GCM"}; !reflect.DeepEqual(got, want) {
			t.Errorf("walletflow metadata (x509_san_dns %t): advertised %v, want %v", acceptSAN, got, want)
		}
	}
	_, err = post("A128CBC-HS256")
	var metadataErr *verifier.WalletMetadataError
	if !errors.As(err, &metadataErr) {
		t.Errorf("no shared enc: got %v, want WalletMetadataError", err)
	}
}

// TestTransactions_RequestURIPostRefusals: each refusal's exact status
// and error.
func TestTransactions_RequestURIPostRefusals(t *testing.T) {
	f := newPostFixture(t, true)
	begun := f.begin("browser-binding-A", false)
	form := func(metadata string) string { return url.Values{"wallet_metadata": {metadata}}.Encode() }
	cases := []struct {
		name, contentType, body string
		status                  int
		description             string
	}{
		{"another media type", "application/json", `{}`, http.StatusUnsupportedMediaType, "a request_uri POST must be application/x-www-form-urlencoded"},
		{"no media type", "-", "", http.StatusUnsupportedMediaType, "a request_uri POST must be application/x-www-form-urlencoded"},
		{"malformed form", "", "%zz", http.StatusBadRequest, "the request_uri POST's form is malformed"},
		{"too large", "", "wallet_metadata=" + strings.Repeat("a", 33<<10), http.StatusRequestEntityTooLarge, "the request_uri POST is too large"},
		{"invalid UTF-8 wallet_nonce", "", "wallet_nonce=%ff", http.StatusBadRequest, "wallet_nonce must be valid UTF-8"},
		{"two wallet_nonces", "", "wallet_nonce=a&wallet_nonce=b", http.StatusBadRequest, "the request_uri POST repeats wallet_nonce or wallet_metadata"},
		{"two wallet_metadata", "", "wallet_metadata=%7B%7D&wallet_metadata=%7B%7D", http.StatusBadRequest, "the request_uri POST repeats wallet_nonce or wallet_metadata"},
		{"wallet_metadata not JSON", "", form("{"), http.StatusBadRequest, "wallet_metadata isn't a JSON object of the members OpenID4VP 1.0 §10 defines"},
		{"wallet_metadata an array", "", form("[]"), http.StatusBadRequest, "wallet_metadata isn't a JSON object of the members OpenID4VP 1.0 §10 defines"},
		{"wallet_metadata null", "", form("null"), http.StatusBadRequest, "wallet_metadata isn't a JSON object of the members OpenID4VP 1.0 §10 defines"},
		{"wallet_metadata empty", "", form(""), http.StatusBadRequest, "wallet_metadata isn't a JSON object of the members OpenID4VP 1.0 §10 defines"},
		{"a member of the wrong type", "", form(`{"vp_formats_supported":["dc+sd-jwt"]}`), http.StatusBadRequest, "wallet_metadata isn't a JSON object of the members OpenID4VP 1.0 §10 defines"},
		{"a duplicate member", "", form(`{"client_id_prefixes_supported":["x509_hash"],"client_id_prefixes_supported":["x509_hash"]}`), http.StatusBadRequest, "wallet_metadata isn't a JSON object of the members OpenID4VP 1.0 §10 defines"},
		{"no format in common", "", form(`{"vp_formats_supported":{"jwt_vc_json":{}}}`), http.StatusBadRequest, "vp_formats_supported leaves the request's credential queries no way to be answered"},
		{"no algorithm in common", "", form(`{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["EdDSA"]}}}`), http.StatusBadRequest, "vp_formats_supported leaves the request's credential queries no way to be answered"},
		{"an algorithm list that isn't one", "", form(`{"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":"ES256"}}}`), http.StatusBadRequest, "vp_formats_supported has a format parameter that isn't an array where this Verifier's is"},
		{"another client_id prefix", "", form(`{"client_id_prefixes_supported":["x509_san_dns"]}`), http.StatusBadRequest, "client_id_prefixes_supported doesn't include x509_hash, this Verifier's Client Identifier Prefix"},
		{"another signing alg", "", form(`{"request_object_signing_alg_values_supported":["EdDSA"]}`), http.StatusBadRequest, "request_object_signing_alg_values_supported doesn't include the algorithm this Verifier signs with"},
		{"another encryption alg", "", form(`{"authorization_encryption_alg_values_supported":["RSA-OAEP-256"]}`), http.StatusBadRequest, "authorization_encryption_alg_values_supported doesn't include ECDH-ES"},
		{"another enc", "", form(`{"authorization_encryption_enc_values_supported":["A192GCM"]}`), http.StatusBadRequest, "authorization_encryption_enc_values_supported has none of the content encryption algorithms this Verifier decrypts"},
	}
	for _, c := range cases {
		contentType := c.contentType
		if contentType == "-" {
			contentType = " "
		}
		status, header, body := f.fetch(http.MethodPost, begun.ID, contentType, c.body)
		var got map[string]string
		_ = json.Unmarshal([]byte(body), &got)
		if status != c.status || header.Get("Content-Type") != "application/json" || got["error"] != "invalid_request" || got["error_description"] != c.description {
			t.Errorf("%s: %d %q, want %d invalid_request %q", c.name, status, body, c.status, c.description)
		}
	}

	if status, _, _ := f.fetch(http.MethodPost, "unknown", "", ""); status != http.StatusNotFound {
		t.Errorf("POST of an unknown request: %d, want 404", status)
	}
	status, header, _ := f.fetch(http.MethodPut, begun.ID, "", "")
	if status != http.StatusMethodNotAllowed || header.Get("Allow") != "GET, POST" {
		t.Errorf("PUT: %d Allow %q, want 405 Allow \"GET, POST\"", status, header.Get("Allow"))
	}

	// The request's own key no longer the one its KeyID names: the
	// Verifier's fault, a 500.
	if err := f.store.Update(context.Background(), begun.ID, func(tx *verifier.Transaction) error { tx.KeyID = "another"; return nil }); err != nil {
		t.Fatal(err)
	}
	if status, _, body := f.fetch(http.MethodPost, begun.ID, "", ""); status != http.StatusInternalServerError || !strings.Contains(body, "server_error") {
		t.Errorf("POST of a request whose key changed: %d %q, want 500 server_error", status, body)
	}
	if err := f.store.Update(context.Background(), begun.ID, func(tx *verifier.Transaction) error { tx.ResponseDecryptionKey = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := f.fetch(http.MethodPost, begun.ID, "", ""); status != http.StatusInternalServerError {
		t.Errorf("POST of a request without its key: %d, want 500", status)
	}

	var metadataErr *verifier.WalletMetadataError
	_, err := f.txs.RequestObjectPost(context.Background(), f.begin("browser-binding-C", false).ID, verifier.RequestURIPost{WalletMetadata: []byte(`{"client_id_prefixes_supported":["pre-registered"]}`)})
	if !errors.As(err, &metadataErr) || err.Error() != "verifier: wallet_metadata refused: "+metadataErr.Reason {
		t.Errorf("RequestObjectPost: %v, want a *WalletMetadataError", err)
	}

	expiring := f.begin("browser-binding-B", false)
	f.now = f.now.Add(time.Hour)
	if status, _, _ := f.fetch(http.MethodPost, expiring.ID, "", ""); status != http.StatusNotFound {
		t.Errorf("POST of an expired request: %d, want 404", status)
	}
}

// TestTransactions_RequestURIPostDisabled: without RequestURIMethodPost,
// a POST is refused as before.
func TestTransactions_RequestURIPostDisabled(t *testing.T) {
	f := newPostFixture(t, false)
	begun := f.begin("browser-binding-A", false)
	status, header, _ := f.fetch(http.MethodPost, begun.ID, "", "wallet_nonce=n")
	if status != http.StatusMethodNotAllowed || header.Get("Allow") != "GET" {
		t.Errorf("POST: %d Allow %q, want 405 Allow GET", status, header.Get("Allow"))
	}
	if _, err := f.txs.RequestObjectPost(context.Background(), begun.ID, verifier.RequestURIPost{WalletNonce: "n"}); !errors.Is(err, verifier.ErrRequestURIMethodPostDisabled) {
		t.Errorf("RequestObjectPost: %v, want ErrRequestURIMethodPostDisabled", err)
	}
	if status, _, _ := f.fetch(http.MethodGet, begun.ID, "", ""); status != http.StatusOK {
		t.Errorf("GET: %d, want 200", status)
	}
}
