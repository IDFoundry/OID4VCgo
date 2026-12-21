//go:build mobiletest

package mobile

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/testcert"
	"go.idfoundry.dev/oid4vcgo/internal/teststatuslist"
	"go.idfoundry.dev/oid4vcgo/proximity"
)

// readerDecisions are the decisions a production reader's configuration
// makes, as JSON object members: any IACA in issuer_roots for any
// document type, and no revocation checks.
const readerDecisions = `"any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status"], "status": "decline"`

// readerConfig is a production ProximityReader's configuration
// accepting h's issuer, signing as reader when it isn't nil, and the
// KeyStore holding its key.
func readerConfig(t *testing.T, h harness, reader *testReader, extra map[string]any) (string, KeyStore) {
	t.Helper()
	cfg := map[string]any{
		"issuer_roots": issuerRootsPEM(t, h), "any_issuer_for_any_type": true, "no_revocation_check": []string{"issuer", "status"}, "status": "decline",
		"status_max_age_seconds": 86400,
	}
	var ks KeyStore
	if reader != nil {
		keys := newGoKeyStore()
		keys.keys["reader"] = reader.key.Signer.(*ecdsa.PrivateKey)
		var chain strings.Builder
		for _, c := range reader.key.Chain {
			chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		cfg["reader_key_id"], cfg["reader_chain"], ks = "reader", chain.String(), keys
	}
	for k, v := range extra {
		cfg[k] = v
	}
	text, _ := json.Marshal(cfg)
	return string(text), ks
}

type readerEvent struct {
	ABI      int
	Event    string
	Send     string
	Reason   string
	Error    string
	Verified *struct {
		DocType     string `json:"doctype"`
		Claims      map[string]map[string]any
		Issuer      string
		TrustAnchor string `json:"trust_anchor"`
		ValidFrom   string `json:"valid_from"`
		DeviceAuth  string `json:"device_auth"`
		Status      *struct {
			URI string
			Idx uint64
		}
		IssuerChain []string `json:"issuer_chain"`
	}
}

// The holder's and the reader's bindings, end to end, as two apps use
// them: QR code, request, consent, response, verification.
func TestSessions_ProximityReader(t *testing.T) {
	reader := newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, reader)
	var mdocID string
	for _, c := range h.receive(t) {
		if c.Format == "mso_mdoc" {
			mdocID = c.ID
		}
	}
	cfg, ks := readerConfig(t, h, &reader, map[string]any{"status": "check"})
	rd, err := NewProximityReader(cfg, ks)
	if err != nil {
		t.Fatal(err)
	}

	holder, err := h.w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	qr := decode[struct {
		QRCode string `json:"qr_code"`
	}](t, holder.Engagement()).QRCode
	s, err := rd.Start(qr)
	if err != nil {
		t.Fatal(err)
	}
	eng := decode[struct {
		ServiceUUID string `json:"service_uuid"`
		BLEMode     string `json:"ble_mode"`
		Ident       string
		Signed      bool
		CheckStatus bool `json:"check_status"`
	}](t, s.Engagement())
	holderUUID := decode[struct {
		ServiceUUID string `json:"service_uuid"`
	}](t, holder.Engagement()).ServiceUUID
	if eng.ServiceUUID != holderUUID || eng.BLEMode != "peripheral_server" || eng.Ident == "" || !eng.Signed || !eng.CheckStatus {
		t.Errorf("Engagement = %s", s.Engagement())
	}

	if _, err := s.Request("", `{}`); code(err) != CodeInvalidInput {
		t.Errorf("an empty request: %v, want %s", err, CodeInvalidInput)
	}
	for _, invalid := range []string{`{"ns":{"name":null}}`, `{"ns":{"name":"true"}}`, `{"ns":true}`} {
		if _, err := s.Request("org.example.test.1", invalid); code(err) != CodeInvalidInput {
			t.Fatalf("Request(%s) = %v, want %s", invalid, err, CodeInvalidInput)
		}
	}
	req, err := s.Request("org.example.test.1", `{"org.example.test.1": {"family_name":false, "given_name":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request("org.example.test.1", `{"org.example.test.1": ["family_name"]}`); code(err) != CodeWrongStep {
		t.Errorf("a second Request: %v, want %s", err, CodeWrongStep)
	}
	if _, err := s.CheckStatus(NewOperation(0)); code(err) != CodeWrongStep {
		t.Errorf("CheckStatus before a verified mdoc: %v, want %s", err, CodeWrongStep)
	}
	ev := decode[proximityEvent](t, holder.HandleMessage(NewOperation(0), sent(t, decode[struct{ Send string }](t, req).Send)))
	if ev.Event != "request" {
		t.Fatalf("holder: %+v", ev)
	}
	consent := decode[struct {
		Reader    struct{ Status, Name string }
		Documents []mdocDocumentJSON
	}](t, holder.Request())
	if consent.Reader.Status != "trusted" || consent.Reader.Name != "Test Shop" {
		t.Errorf("the holder sees the reader as %+v", consent.Reader)
	}
	if len(consent.Documents) != 1 || !slices.Contains(consent.Documents[0].Elements, mdocElementJSON{"org.example.test.1", "given_name", true}) {
		t.Fatalf("signed retention declaration missing from consent: %+v", consent.Documents)
	}
	out, err := holder.Respond(NewOperation(0), 0, mdocID, `[["org.example.test.1","family_name"]]`)
	if err != nil {
		t.Fatal(err)
	}

	got := decode[readerEvent](t, s.HandleMessage(sent(t, decode[struct{ Send string }](t, out).Send)))
	if got.ABI != ABIVersion || got.Event != "verified" || got.Verified == nil {
		t.Fatalf("HandleMessage = %+v", got)
	}
	v := got.Verified
	if v.DocType != "org.example.test.1" || v.Claims["org.example.test.1"]["family_name"] != "Doe" || len(v.Claims["org.example.test.1"]) != 1 ||
		v.DeviceAuth != "signature" || v.Issuer == "" || v.TrustAnchor == "" || v.ValidFrom == "" || v.Status == nil || v.Status.URI == "" {
		t.Errorf("verified = %+v", v)
	}
	// issuer_chain is the verified path, leaf first, ending at the root.
	if len(v.IssuerChain) < 2 {
		t.Fatalf("issuer_chain = %v", v.IssuerChain)
	}
	certs := make([]*x509.Certificate, len(v.IssuerChain))
	for i, b64 := range v.IssuerChain {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
	}
	if certs[0].Subject.CommonName != v.Issuer || certs[len(certs)-1].Subject.CommonName != v.TrustAnchor ||
		!strings.Contains(issuerRootsPEM(t, h), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[len(certs)-1].Raw}))) {
		t.Errorf("issuer_chain runs from %q to %q", certs[0].Subject.CommonName, certs[len(certs)-1].Subject.CommonName)
	}

	// CheckStatus reads the status list the MSO names, and sees a
	// revocation.
	checkStatus := func() string {
		t.Helper()
		got := decode[struct {
			ABI    int
			Status string
		}](t, mustText(t)(s.CheckStatus(NewOperation(0))))
		if got.ABI != ABIVersion {
			t.Errorf("CheckStatus abi = %d", got.ABI)
		}
		return got.Status
	}
	if got := checkStatus(); got != "valid" {
		t.Errorf("CheckStatus = %q, want valid", got)
	}
	h.env.Revoke()
	if got := checkStatus(); got != "invalid" {
		t.Errorf("CheckStatus after Revoke = %q, want invalid", got)
	}
	cancelled := NewOperation(0)
	cancelled.Cancel()
	if _, err := s.CheckStatus(cancelled); code(err) != CodeCancelled {
		t.Errorf("CheckStatus cancelled: %v, want %s", err, CodeCancelled)
	}
}

// A document without a revocation list has nothing to fetch. A status
// naming no mechanism the reader knows (decoded with neither member) is
// unknown, not none: it may revoke the document.
func TestVerifiedAgeAnswersJSON(t *testing.T) {
	for _, disclosed := range []bool{false, true} {
		v := proximity.Verified{}
		if disclosed {
			v.AgeAnswers = map[string]string{"age_over_17": "age_over_18"}
		}
		wire, err := marshal(verifiedOf(v))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(wire), &fields); err != nil {
			t.Fatal(err)
		}
		raw, ok := fields["age_answers"]
		if ok != disclosed {
			t.Fatalf("age_answers present = %v, want %v", ok, disclosed)
		}
		if ok && string(raw) != `{"age_over_17":"age_over_18"}` {
			t.Errorf("age_answers = %s", raw)
		}
	}
}

func TestProximityReader_CheckStatusWithoutList(t *testing.T) {
	r := &ProximityReader{clock: oid4vci.ClockFunc(time.Now)}
	for name, tc := range map[string]struct {
		status *mdoc.Status
		want   string
	}{
		"no status":                        {nil, "none"},
		"status naming no known mechanism": {&mdoc.Status{}, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := r.checkStatus(context.Background(), proximity.Verified{Status: tc.status})
			if err != nil || got != tc.want {
				t.Errorf("checkStatus = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	// A list with no issuer chain to bind its signer to fails rather
	// than trusting any signer.
	for _, status := range []*mdoc.Status{
		{StatusList: &mdoc.StatusListRef{URI: "https://status.example/list", Idx: 1}},
		{IdentifierList: &mdoc.IdentifierListRef{ID: []byte{1}, URI: "https://status.example/ids"}},
	} {
		if _, err := r.checkStatus(context.Background(), proximity.Verified{Status: status}); err == nil {
			t.Errorf("checkStatus(%+v) without an issuer chain succeeded", status)
		}
	}
}

func TestProximityReader_RequireStatusReference(t *testing.T) {
	signer := teststatuslist.NewSigner(t)
	statusURI, idsURI, client := signer.ServeLists(t, teststatuslist.WellFormed, []byte{7})
	saved := testHTTP.Swap(client)
	t.Cleanup(func() { testHTTP.Store(saved) })
	status := proximity.Verified{IssuerChain: signer.Chain, Status: &mdoc.Status{
		StatusList: &mdoc.StatusListRef{Idx: 3, URI: statusURI, Certificate: signer.CA.Raw},
	}}
	identifier := func(id byte) proximity.Verified {
		return proximity.Verified{IssuerChain: signer.Chain, Status: &mdoc.Status{
			IdentifierList: &mdoc.IdentifierListRef{ID: []byte{id}, URI: idsURI, Certificate: signer.CA.Raw},
		}}
	}
	missing := proximity.Verified{}
	for _, tc := range []struct {
		name, policy string
		docs         []proximity.Verified
		wantStatuses []string
		wantRefusal  string
	}{
		{"status and identifier lists", statusRequireReference, []proximity.Verified{status, identifier(2)}, []string{"valid", "valid"}, ""},
		{"absent", statusRequireReference, []proximity.Verified{missing}, nil, "none"},
		{"absent after valid", statusRequireReference, []proximity.Verified{status, missing}, nil, "none"},
		{"absent before valid", statusRequireReference, []proximity.Verified{missing, status}, nil, "none"},
		{"unknown mechanism", statusRequireReference, []proximity.Verified{{Status: &mdoc.Status{}}}, nil, "unknown"},
		{"revoked", statusRequireReference, []proximity.Verified{identifier(7)}, nil, "invalid"},
		{"optional reference", statusCheck, []proximity.Verified{status, missing}, []string{"valid", "none"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &ProximityReader{clock: oid4vci.ClockFunc(time.Now), statusPolicy: tc.policy}
			session := &ProximityReaderSession{r: reader, verified: tc.docs}
			raw, err := session.CheckStatus(NewOperation(0))
			if tc.wantRefusal != "" {
				if code(err) != CodeDocumentNotValid || detail(err) != tc.wantRefusal {
					t.Fatalf("CheckStatus = %q, %v, want document_not_valid with detail %q", raw, err, tc.wantRefusal)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := decode[struct {
				Statuses []string
				Status   string
			}](t, raw)
			if got.Status != "valid" || !slices.Equal(got.Statuses, tc.wantStatuses) {
				t.Errorf("CheckStatus = %+v, want valid and %v", got, tc.wantStatuses)
			}
		})
	}
}

// A status list is read as ISO/IEC 18013-5 §12.3.6.3 has it: a token
// without exp, or with its x5chain outside the protected header, is
// refused. An identifier list the MSO names is checked too, alone or
// beside a status list: on it, the document is revoked. Either list's
// signer must be under the Certificate the MSO names.
func TestProximityReader_CheckStatusListForm(t *testing.T) {
	signer := teststatuslist.NewSigner(t)
	other := teststatuslist.NewSigner(t)
	saved := testHTTP.Load()
	defer testHTTP.Store(saved)
	r := &ProximityReader{clock: oid4vci.ClockFunc(time.Now)}
	for name, tc := range map[string]struct {
		variant    teststatuslist.Variant
		statusList bool
		id         []byte // nil for no identifier list
		pin        teststatuslist.Signer
		want       string // "" for refused
	}{
		"well-formed":                       {teststatuslist.WellFormed, true, nil, signer, "valid"},
		"no exp":                            {teststatuslist.NoExp, true, nil, signer, ""},
		"unprotected x5chain":               {teststatuslist.UnprotectedX5Chain, true, nil, signer, ""},
		"identifier list, not listed":       {teststatuslist.WellFormed, false, []byte{2}, signer, "valid"},
		"identifier list, listed":           {teststatuslist.WellFormed, false, []byte{7}, signer, "invalid"},
		"both, valid and not listed":        {teststatuslist.WellFormed, true, []byte{2}, signer, "valid"},
		"both, valid but listed":            {teststatuslist.WellFormed, true, []byte{7}, signer, "invalid"},
		"identifier list, another CA's pin": {teststatuslist.WellFormed, false, []byte{2}, other, ""},
	} {
		t.Run(name, func(t *testing.T) {
			statusURI, idsURI, client := signer.ServeLists(t, tc.variant, []byte{7})
			testHTTP.Store(client)
			status := &mdoc.Status{}
			if tc.statusList {
				status.StatusList = &mdoc.StatusListRef{Idx: 3, URI: statusURI, Certificate: tc.pin.CA.Raw}
			}
			if tc.id != nil {
				status.IdentifierList = &mdoc.IdentifierListRef{ID: tc.id, URI: idsURI, Certificate: tc.pin.CA.Raw}
			}
			got, err := r.checkStatus(context.Background(), proximity.Verified{Status: status, IssuerChain: signer.Chain})
			switch {
			case tc.want == "" && err == nil:
				t.Errorf("checkStatus = %q, want it refused", got)
			case tc.want != "" && (err != nil || got != tc.want):
				t.Errorf("checkStatus = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// Naming no Certificate, either list's signer must be under the CA that
// signed the document signer, the root the document chained to
// (ISO/IEC 18013-5 §12.3.6.2): not under another CA.
func TestProximityReader_CheckStatusUnderIssuerCA(t *testing.T) {
	iaca, iacaKey := testcert.CA(t, "IACA")
	otherCA, otherKey := testcert.CA(t, "Other IACA")
	ds, _ := testcert.Leaf(t, "Document signer", iaca, iacaKey)
	saved := testHTTP.Load()
	defer testHTTP.Store(saved)
	r := &ProximityReader{clock: oid4vci.ClockFunc(time.Now)}
	for name, tc := range map[string]struct {
		ca         *x509.Certificate
		key        *ecdsa.PrivateKey
		statusList bool
		id         []byte // nil for no identifier list
		want       string // "" for refused
	}{
		"status list, same IACA":                  {iaca, iacaKey, true, nil, "valid"},
		"status list, another CA":                 {otherCA, otherKey, true, nil, ""},
		"identifier list, same IACA, not listed":  {iaca, iacaKey, false, []byte{2}, "valid"},
		"identifier list, same IACA, listed":      {iaca, iacaKey, false, []byte{7}, "invalid"},
		"identifier list, another CA, not listed": {otherCA, otherKey, false, []byte{2}, ""},
		"both, same IACA, listed":                 {iaca, iacaKey, true, []byte{7}, "invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			leaf, leafKey := testcert.Leaf(t, "List signer", tc.ca, tc.key)
			signer := teststatuslist.Signer{CA: tc.ca, Key: leafKey, Chain: []*x509.Certificate{leaf}}
			statusURI, idsURI, client := signer.ServeLists(t, teststatuslist.WellFormed, []byte{7})
			testHTTP.Store(client)
			status := &mdoc.Status{}
			if tc.statusList {
				status.StatusList = &mdoc.StatusListRef{Idx: 3, URI: statusURI}
			}
			if tc.id != nil {
				status.IdentifierList = &mdoc.IdentifierListRef{ID: tc.id, URI: idsURI}
			}
			got, err := r.checkStatus(context.Background(), proximity.Verified{Status: status, IssuerChain: []*x509.Certificate{ds, iaca}})
			switch {
			case tc.want == "" && err == nil:
				t.Errorf("checkStatus = %q, want it refused", got)
			case tc.want != "" && (err != nil || got != tc.want):
				t.Errorf("checkStatus = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// The status list fetcher, outside the test build, connects to public
// addresses only.
func TestProximityReader_StatusFetcherDefaults(t *testing.T) {
	saved := testHTTP.Load()
	testHTTP.Store(nil)
	defer testHTTP.Store(saved)
	if f := (&ProximityReader{}).statusFetcher(0); f.MaxBytes != 0 || f.AllowLoopback || f.AllowPrivate || f.AllowProxy || f.UncheckedTransport || f.HTTP != nil {
		t.Errorf("statusFetcher = %+v", f)
	}
}

func TestSessions_ProximityReaderEnds(t *testing.T) {
	h := newHarness(t, false)
	cfg, _ := readerConfig(t, h, nil, nil)
	rd, err := NewProximityReader(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T) (*ProximityPresentation, *ProximityReaderSession) {
		t.Helper()
		holder, err := h.w.StartProximityPresentation()
		if err != nil {
			t.Fatal(err)
		}
		s, err := rd.Start(decode[struct {
			QRCode string `json:"qr_code"`
		}](t, holder.Engagement()).QRCode)
		if err != nil {
			t.Fatal(err)
		}
		if decode[struct{ Signed bool }](t, s.Engagement()).Signed {
			t.Error("a reader without a key signs")
		}
		req, err := s.Request("org.example.test.1", `{"org.example.test.1": ["family_name"]}`)
		if err != nil {
			t.Fatal(err)
		}
		if ev := decode[proximityEvent](t, holder.HandleMessage(NewOperation(0), sent(t, decode[struct{ Send string }](t, req).Send))); ev.Event != "request" {
			t.Fatalf("holder: %+v", ev)
		}
		return holder, s
	}

	t.Run("declined", func(t *testing.T) {
		holder, s := start(t)
		got := decode[readerEvent](t, s.HandleMessage(sent(t, decode[struct{ Send string }](t, holder.Terminate()).Send)))
		if got.Event != "ended" || got.Reason != "declined" || got.Verified != nil {
			t.Errorf("HandleMessage = %+v", got)
		}
	})
	t.Run("not a response", func(t *testing.T) {
		_, s := start(t)
		got := decode[readerEvent](t, s.HandleMessage([]byte{0x01}))
		if got.Event != "ended" || got.Reason != "error" || !strings.HasPrefix(got.Error, "["+CodeProtocol+"]") || got.Send == "" {
			t.Errorf("HandleMessage = %+v", got)
		}
	})
	t.Run("terminated", func(t *testing.T) {
		holder, s := start(t)
		ev := decode[proximityEvent](t, holder.HandleMessage(NewOperation(0), sent(t, decode[struct{ Send string }](t, s.Terminate()).Send)))
		if ev.Event != "ended" || ev.Reason != "reader_ended" {
			t.Errorf("holder: %+v", ev)
		}
		if _, err := s.Request("org.example.test.1", `{"org.example.test.1": ["family_name"]}`); code(err) != CodeWrongStep {
			t.Errorf("Request after Terminate: %v", err)
		}
	})
}

func TestNewProximityReader_Refuses(t *testing.T) {
	h := newHarness(t, false)
	reader := newTestReader(t)
	other := newTestReader(t)
	good, ks := readerConfig(t, h, &reader, nil)
	_, otherKS := readerConfig(t, h, &other, nil)
	for name, tc := range map[string]struct {
		cfg string
		ks  KeyStore
	}{
		"not JSON":           {`{`, nil},
		"no issuer roots":    {`{}`, nil},
		"a key and no chain": {`{"issuer_roots": ` + mustJSON(issuerRootsPEM(t, h)) + `, "reader_key_id": "reader", ` + readerDecisions + `}`, ks},
		"no KeyStore":        {good, nil},
		"another key":        {good, otherKS},
		"skew over an hour":  {`{"issuer_roots": ` + mustJSON(issuerRootsPEM(t, h)) + `, "max_clock_skew_seconds": 7200, ` + readerDecisions + `}`, nil},
		"bad by-doctype PEM": {`{"issuer_roots_by_doctype": {"org.example.test.1": "not PEM"}, ` + readerDecisions + `}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewProximityReader(tc.cfg, tc.ks); code(err) != CodeInvalidInput {
				t.Errorf("NewProximityReader: %v, want %s", err, CodeInvalidInput)
			}
		})
	}
	rd, err := NewProximityReader(good, ks)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rd.Start("mdoc:AAAA"); code(err) != CodeInvalidInput {
		t.Errorf("Start with a bad QR code: %v, want %s", err, CodeInvalidInput)
	}
}

// issuer_roots_by_doctype alone is a configuration: issuer_roots is
// optional with it, and it decides which IACAs issue which document
// types, so a production reader needs no any_issuer_for_any_type.
func TestNewProximityReader_RootsByDocType(t *testing.T) {
	h := newHarness(t, false)
	cfg := `{"issuer_roots_by_doctype": {"org.example.test.1": ` + mustJSON(issuerRootsPEM(t, h)) + `}, "no_revocation_check": ["issuer", "status"], "status": "decline"}`
	if _, err := NewProximityReader(cfg, nil); err != nil {
		t.Errorf("NewProximityReader with issuer_roots_by_doctype only: %v", err)
	}
}

// Outside development, a reader's configuration decides each role's
// revocation and which IACAs issue which document types; in
// development, it may leave them out. "production", which opted in to
// these checks within ABI 12, is gone: the checks are the default.
func TestNewProximityReader_Decisions(t *testing.T) {
	h := newHarness(t, false)
	roots := `"issuer_roots": ` + mustJSON(issuerRootsPEM(t, h))
	for name, tc := range map[string]struct {
		cfg     string
		refused string
	}{
		"undecided":                       {`{` + roots + `}`, "any_issuer_for_any_type"},
		"no issuer revocation":            {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["status"]}`, `"issuer"`},
		"no status revocation":            {`{` + roots + `, "any_issuer_for_any_type": true, "revocation": ["issuer"]}`, `"status"`},
		"by doctype, no revocation":       {`{"issuer_roots_by_doctype": {"org.example.test.1": ` + mustJSON(issuerRootsPEM(t, h)) + `}}`, `"issuer"`},
		"named and declined":              {`{` + roots + `, "any_issuer_for_any_type": true, "revocation": ["issuer", "status"], "no_revocation_check": ["issuer"]}`, "both"},
		"an unknown role":                 {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status", "verifier"]}`, "verifier"},
		"the removed production":          {`{` + roots + `, ` + readerDecisions + `, "production": true}`, `"production"`},
		"status undecided":                {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status"]}`, `status is unset`},
		"status misspelt":                 {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status"], "status": "checked"}`, `"checked"`},
		"status checked":                  {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status"], "status": "check", "status_max_age_seconds": 86400}`, ""},
		"status checked, any list age":    {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status"], "status": "check", "status_any_age": true}`, ""},
		"status checked, list age open":   {`{` + roots + `, "any_issuer_for_any_type": true, "no_revocation_check": ["issuer", "status"], "status": "check"}`, "status_max_age_seconds is unset"},
		"decided":                         {`{` + roots + `, ` + readerDecisions + `}`, ""},
		"development, explicitly off":     {`{` + roots + `, ` + readerDecisions + `, "development": false}`, ""},
		"development":                     {`{` + roots + `, "development": true}`, ""},
		"development, partly":             {`{` + roots + `, "development": true, "revocation": ["issuer"]}`, ""},
		"development, named and declined": {`{` + roots + `, "development": true, "revocation": ["issuer"], "no_revocation_check": ["issuer"]}`, "both"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewProximityReader(tc.cfg, nil)
			switch {
			case tc.refused == "" && err != nil:
				t.Errorf("NewProximityReader: %v", err)
			case tc.refused != "" && (code(err) != CodeInvalidInput || !strings.Contains(err.Error(), tc.refused)):
				t.Errorf("NewProximityReader: %v, want invalid_input naming %s", err, tc.refused)
			}
		})
	}
}

// A holder offering only central client mode — another wallet's
// choice — has the reader be the GATT server, serving its Ident.
func TestProximityReader_CentralClient(t *testing.T) {
	h := newHarness(t, false)
	cfg, _ := readerConfig(t, h, nil, nil)
	rd, err := NewProximityReader(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := proximity.NewDeviceSession(nil, proximity.WithBLEMode(proximity.CentralClient))
	if err != nil {
		t.Fatal(err)
	}
	s, err := rd.Start(holder.QRCode())
	if err != nil {
		t.Fatal(err)
	}
	eng := decode[struct {
		BLEMode string `json:"ble_mode"`
		Ident   string
	}](t, s.Engagement())
	if eng.BLEMode != "central_client" || eng.Ident != base64.StdEncoding.EncodeToString(holder.BLEIdent()) {
		t.Errorf("Engagement = %s", s.Engagement())
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestEnv.ProximityReader's reader signs, and a wallet given its roots
// recognizes it.
func TestTestEnv_ProximityReader(t *testing.T) {
	h := newHarness(t, false)
	keys := newGoKeyStore()
	setup := decode[struct {
		ReaderConfig    string `json:"reader_config"`
		MdocReaderRoots string `json:"mdoc_reader_roots"`
	}](t, func() string {
		text, err := h.env.ProximityReader(keys)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}())
	rd, err := NewProximityReader(setup.ReaderConfig, keys)
	if err != nil {
		t.Fatal(err)
	}
	h = h.withConfig(t, map[string]any{"mdoc_reader_roots": setup.MdocReaderRoots, "mdoc_reader_require_eku": true})
	holder, err := h.w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	s, err := rd.Start(decode[struct {
		QRCode string `json:"qr_code"`
	}](t, holder.Engagement()).QRCode)
	if err != nil {
		t.Fatal(err)
	}
	req, err := s.Request("org.example.test.1", `{"org.example.test.1": ["family_name"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if ev := decode[proximityEvent](t, holder.HandleMessage(NewOperation(0), sent(t, decode[struct{ Send string }](t, req).Send))); ev.Event != "request" {
		t.Fatalf("holder: %+v", ev)
	}
	if got := decode[struct{ Reader struct{ Status, Name string } }](t, holder.Request()).Reader; got.Status != "trusted" || got.Name != "Test Reader" {
		t.Errorf("the holder sees the reader as %+v", got)
	}
}

// In mdoc peripheral server mode the reader connects to whichever device
// advertises the holder's service UUID: TryHandleMessage rejects an
// answer that doesn't show its sender holds the session's keys — junk,
// or a bare status, which isn't encrypted — sending nothing and keeping
// the session, and the genuine holder's answer, to the same request,
// then verifies.
func TestSessions_ProximityReaderTriesAnswers(t *testing.T) {
	reader := newTestReader(t)
	h := newHarness(t, false).withReaderRoots(t, reader)
	var mdocID string
	for _, c := range h.receive(t) {
		if c.Format == "mso_mdoc" {
			mdocID = c.ID
		}
	}
	cfg, ks := readerConfig(t, h, &reader, nil)
	rd, err := NewProximityReader(cfg, ks)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := h.w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	s, err := rd.Start(decode[struct {
		QRCode string `json:"qr_code"`
	}](t, holder.Engagement()).QRCode)
	if err != nil {
		t.Fatal(err)
	}
	req, err := s.Request("org.example.test.1", `{"org.example.test.1": ["family_name"]}`)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, reason string
		answer       []byte
	}{
		{"not CBOR", "error", []byte{0x01}},
		{"bare status 20", "declined", proximity.StatusMessage(proximity.StatusSessionTermination)},
		{"bare status 10", "error", proximity.StatusMessage(proximity.StatusSessionEncryptionError)},
	} {
		got := decode[readerEvent](t, s.TryHandleMessage(tc.answer))
		if got.ABI != ABIVersion || got.Event != "rejected" || got.Reason != tc.reason || got.Send != "" || got.Verified != nil {
			t.Fatalf("%s: TryHandleMessage = %+v", tc.name, got)
		}
		if (tc.reason == "error") != strings.HasPrefix(got.Error, "["+CodeProtocol+"]") {
			t.Errorf("%s: error %q", tc.name, got.Error)
		}
	}

	if ev := decode[proximityEvent](t, holder.HandleMessage(NewOperation(0), sent(t, decode[struct{ Send string }](t, req).Send))); ev.Event != "request" {
		t.Fatalf("holder: %+v", ev)
	}
	out, err := holder.Respond(NewOperation(0), 0, mdocID, `[["org.example.test.1","family_name"]]`)
	if err != nil {
		t.Fatal(err)
	}
	answer := sent(t, decode[struct{ Send string }](t, out).Send)
	if got := decode[readerEvent](t, s.TryHandleMessage(answer)); got.Event != "verified" || got.Verified == nil {
		t.Fatalf("the holder's answer after rejected ones: %+v", got)
	}
	// The answer that decrypted ended the session.
	if got := decode[readerEvent](t, s.TryHandleMessage(answer)); got.Event != "ended" || got.Reason != "error" {
		t.Errorf("after the holder's answer: %+v", got)
	}
}
