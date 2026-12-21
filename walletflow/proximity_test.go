package walletflow_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/dcql"
	"go.idfoundry.dev/oid4vcgo/mdocdcapi"
	"go.idfoundry.dev/oid4vcgo/proximity"
	"go.idfoundry.dev/oid4vcgo/verifier"
	"go.idfoundry.dev/oid4vcgo/walletflow"
	"go.idfoundry.dev/oid4vcgo/walletflow/walletflowtest"
)

// proximityRequest has a reader scan p's QR code and send its request
// for family_name and given_name, signed with reader's key if reader
// isn't nil.
func proximityRequest(t *testing.T, p *walletflow.ProximityPresentation, reader *mdocReader) (*proximity.ReaderSession, []byte) {
	t.Helper()
	opts := []proximity.ReaderOption{proximity.WithAssurance(verifier.AssuranceDevelopment), proximity.WithIssuerRevocation(certrevocation.NoCheck{})}
	if reader != nil {
		opts = append(opts, proximity.WithReaderAuth(reader.key.Signer, reader.key.Chain))
	}
	r, err := proximity.NewReaderSession(p.QRCode(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	if r.ServiceUUID() != p.ServiceUUID() {
		t.Fatalf("reader UUID %s, holder %s", r.ServiceUUID(), p.ServiceUUID())
	}
	msg, err := r.Establishment(walletflowtest.DocType, map[string][]string{walletflowtest.NameSpace: {"family_name", "given_name"}})
	if err != nil {
		t.Fatal(err)
	}
	return r, msg
}

func heldMdoc(t *testing.T, held []walletflow.StoredCredential) string {
	t.Helper()
	for _, c := range held {
		if c.Format == "mso_mdoc" {
			return c.ID
		}
	}
	t.Fatal("no mdoc held")
	return ""
}

func TestProximityPresentation(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	reader := newMdocReader(t)
	w := mdocWallet(t, f, reader.roots, walletflow.CopyPerPresentation)
	mdocID := heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
	ctx := context.Background()

	p, err := w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	r, msg := proximityRequest(t, p, &reader)
	ev := p.HandleMessage(ctx, msg)
	if !ev.Request || ev.Ended || ev.Send != nil || ev.Err != nil {
		t.Fatalf("event %+v", ev)
	}
	if got := p.Reader(); got.Status != proximity.ReaderTrusted || !got.Chain[0].Equal(reader.key.Chain[0]) {
		t.Errorf("Reader = %v (%v)", got.Status, got.Err)
	}
	requests := p.Requests()
	// In the request's order: proximity's reader encodes them sorted.
	want := []walletflow.MdocElement{{Namespace: walletflowtest.NameSpace, Identifier: "given_name"}, {Namespace: walletflowtest.NameSpace, Identifier: "family_name"}}
	if len(requests) != 1 || len(requests[0].Elements) != 2 || requests[0].Elements[0] != want[0] || requests[0].Elements[1] != want[1] {
		t.Fatalf("Requests = %d, elements %+v", len(requests), requests[0].Elements)
	}
	if len(requests[0].Credentials) != 1 || requests[0].Credentials[0].ID != mdocID {
		t.Fatalf("%d credentials, want %s", len(requests[0].Credentials), mdocID)
	}
	if p.Linkable(mdocID) {
		t.Error("an unused copy is linkable")
	}
	if _, err := p.Respond(ctx, 0, mdocID, [][2]string{{walletflowtest.NameSpace, "birth_date"}}); !errors.Is(err, walletflow.ErrInvalidSelection) {
		t.Errorf("an unrequested element: %v", err)
	}
	if _, err := p.Respond(ctx, 1, mdocID, familyName()); !errors.Is(err, walletflow.ErrInvalidSelection) {
		t.Errorf("no request 1: %v", err)
	}

	presented, err := p.Respond(ctx, 0, mdocID, familyName())
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.Verify(context.Background(), presented.Send, f.env.IssuerRoots, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if v.Claims[walletflowtest.NameSpace]["family_name"] != walletflowtest.FamilyName || len(v.Claims[walletflowtest.NameSpace]) != 1 {
		t.Errorf("disclosed %v, want only family_name", v.Claims)
	}
	if _, err := p.Respond(ctx, 0, mdocID, familyName()); !errors.Is(err, walletflow.ErrWrongStep) {
		t.Errorf("a second Respond: %v", err)
	}
	if ev := p.HandleMessage(ctx, msg); !ev.Ended || ev.Err == nil {
		t.Errorf("a message after the response: %+v", ev)
	}

	// The same reader again is known by its certificate; an unsigned
	// one never is.
	again, err := w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	if _, msg := proximityRequest(t, again, &reader); !again.HandleMessage(ctx, msg).Request {
		t.Fatal("no request")
	}
	if !again.ShownTo(mdocID) {
		t.Error("ShownTo is false for the reader it was shown to")
	}
	anon, err := w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	if _, msg := proximityRequest(t, anon, nil); !anon.HandleMessage(ctx, msg).Request {
		t.Fatal("no request")
	}
	if anon.ShownTo(mdocID) {
		t.Error("ShownTo is true for an unsigned reader")
	}
}

// An unsigned request is shown as unauthenticated, unless the wallet
// requires a trusted reader: then the session ends before the holder
// sees it.
func TestProximityPresentationReaderTrust(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	reader := newMdocReader(t)
	other := newMdocReader(t)
	ctx := context.Background()

	for name, tc := range map[string]struct {
		require bool
		signer  *mdocReader
		want    proximity.ReaderStatus
		refused bool
	}{
		"unsigned":                 {false, nil, proximity.ReaderUnauthenticated, false},
		"another CA":               {false, &other, proximity.ReaderUntrusted, false},
		"unsigned, trust required": {true, nil, proximity.ReaderUnauthenticated, true},
		"another CA, required":     {true, &other, proximity.ReaderUntrusted, true},
		"trusted, required":        {true, &reader, proximity.ReaderTrusted, false},
	} {
		t.Run(name, func(t *testing.T) {
			w, err := walletflow.New(walletflow.Config{
				ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
				MdocReaderRoots: reader.roots, RequireTrustedMdocReader: tc.require, Development: true,
			}, walletflow.Dependencies{Keys: f.keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
			if err != nil {
				t.Fatal(err)
			}
			p, err := w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			r, msg := proximityRequest(t, p, tc.signer)
			ev := p.HandleMessage(ctx, msg)
			if tc.refused {
				if !ev.Ended || !errors.Is(ev.Err, walletflow.ErrUntrustedVerifier) || ev.Send == nil {
					t.Fatalf("event %+v", ev)
				}
				if _, err := r.Verify(context.Background(), ev.Send, x509.NewCertPool(), time.Now()); !errors.Is(err, proximity.ErrDeclined) {
					t.Errorf("reader: %v, want declined", err)
				}
				return
			}
			if !ev.Request {
				t.Fatalf("event %+v", ev)
			}
			if got := p.Reader().Status; got != tc.want {
				t.Errorf("Reader = %v, want %v", got, tc.want)
			}
		})
	}
}

// The holder declines; the reader ends the session first; or the
// reader's message isn't one: each ends the session.
func TestProximityPresentationEnds(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	reader := newMdocReader(t)
	w := mdocWallet(t, f, reader.roots, walletflow.CopyPerPresentation)
	mdocID := heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
	ctx := context.Background()
	start := func(t *testing.T) (*walletflow.ProximityPresentation, *proximity.ReaderSession) {
		t.Helper()
		p, err := w.StartProximityPresentation()
		if err != nil {
			t.Fatal(err)
		}
		r, msg := proximityRequest(t, p, &reader)
		if ev := p.HandleMessage(ctx, msg); !ev.Request {
			t.Fatalf("event %+v", ev)
		}
		return p, r
	}

	t.Run("declined", func(t *testing.T) {
		p, r := start(t)
		if _, err := r.Verify(context.Background(), p.Terminate(), f.env.IssuerRoots, time.Now()); !errors.Is(err, proximity.ErrDeclined) {
			t.Errorf("reader: %v, want declined", err)
		}
		if _, err := p.Respond(ctx, 0, mdocID, familyName()); !errors.Is(err, walletflow.ErrWrongStep) {
			t.Errorf("Respond after Terminate: %v", err)
		}
	})
	t.Run("reader ended", func(t *testing.T) {
		p, r := start(t)
		ev := p.HandleMessage(ctx, r.Termination())
		if !ev.Ended || !errors.Is(ev.Err, walletflow.ErrReaderEnded) || ev.Send != nil {
			t.Errorf("event %+v", ev)
		}
	})
	t.Run("a second request", func(t *testing.T) {
		p, _ := start(t)
		// Not encrypted for this session: a session encryption error.
		ev := p.HandleMessage(ctx, []byte{0xa1, 0x64, 'd', 'a', 't', 'a', 0x41, 0x00})
		if !ev.Ended || ev.Err == nil || ev.Send == nil {
			t.Errorf("event %+v", ev)
		}
	})
	t.Run("not a SessionEstablishment", func(t *testing.T) {
		p, err := w.StartProximityPresentation()
		if err != nil {
			t.Fatal(err)
		}
		// Rejected, the session left waiting, however many there are:
		// a limit would let a device that never saw the QR code end the
		// session. The reader's request timeout bounds the wait.
		for i := range 100 {
			if ev := p.HandleMessage(ctx, []byte{0x01}); !ev.Rejected || ev.Ended || ev.Send != nil || !errors.Is(ev.Err, proximity.ErrCBORDecoding) {
				t.Fatalf("message %d: event %+v", i, ev)
			}
		}
	})
}

// A device that never saw the holder's QR code — any device in BLE range
// can be the first to write to the advertised GATT service — sends a
// well-formed SessionEstablishment made for another engagement. It is
// rejected without a reply, and the session waits on for the reader
// that scanned the QR code.
func TestProximityPresentationIgnoresABlindPeer(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	reader := newMdocReader(t)
	w := mdocWallet(t, f, reader.roots, walletflow.CopyPerPresentation)
	heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
	ctx := context.Background()

	p, err := w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	other, err := proximity.NewDeviceSession(nil)
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := proximity.NewReaderSession(other.QRCode(),
		proximity.WithAssurance(verifier.AssuranceDevelopment), proximity.WithIssuerRevocation(certrevocation.NoCheck{}))
	if err != nil {
		t.Fatal(err)
	}
	blind, err := attacker.Establishment(walletflowtest.DocType, map[string][]string{walletflowtest.NameSpace: {"family_name"}})
	if err != nil {
		t.Fatal(err)
	}
	// However many blind messages arrive, from one device or many: none
	// ends the session for the reader that scanned the QR code.
	var blinds [][]byte
	for range 64 {
		blinds = append(blinds, blind, []byte{0xa0})
	}
	for _, msg := range blinds {
		ev := p.HandleMessage(ctx, msg)
		if !ev.Rejected || ev.Ended || ev.Request || ev.Send != nil || !errors.Is(ev.Err, proximity.ErrEstablishmentRejected) {
			t.Fatalf("blind peer's message: event %+v", ev)
		}
		if status, ok := proximity.StatusFor(ev.Err); ok {
			t.Errorf("a rejected message has status %d to send", status)
		}
	}
	_, msg := proximityRequest(t, p, &reader)
	if ev := p.HandleMessage(ctx, msg); !ev.Request || ev.Ended || ev.Rejected {
		t.Fatalf("the genuine reader after the blind peer: event %+v", ev)
	}
}

// agreeingKeys is a KeyStore whose keys also agree keys
// (proximity.KeyAgreer), or refuse to with proximity.ErrNoKeyAgreement
// when signOnly: a hardware key created for signing only.
type agreeingKeys struct {
	*walletflow.MemoryKeyStore
	signOnly bool
	agreed   int
}

// ecdhKey is a MemoryKeyStore key: an *ecdsa.PrivateKey underneath.
type ecdhKey interface {
	ECDH() (*ecdh.PrivateKey, error)
}

type agreeingKey struct {
	walletflow.Key
	s *agreeingKeys
}

func (s *agreeingKeys) NewKey(ctx context.Context, purpose walletflow.KeyPurpose) (walletflow.Key, error) {
	k, err := s.MemoryKeyStore.NewKey(ctx, purpose)
	if err != nil {
		return nil, err
	}
	return agreeingKey{k, s}, nil
}

func (s *agreeingKeys) Key(ctx context.Context, id string) (walletflow.Key, error) {
	k, err := s.MemoryKeyStore.Key(ctx, id)
	if err != nil {
		return nil, err
	}
	return agreeingKey{k, s}, nil
}

func (k agreeingKey) Agree(peer *ecdsa.PublicKey) ([]byte, error) {
	if k.s.signOnly {
		return nil, fmt.Errorf("test key: %w", proximity.ErrNoKeyAgreement)
	}
	k.s.agreed++
	priv, err := k.Key.(ecdhKey).ECDH()
	if err != nil {
		return nil, err
	}
	pub, err := peer.ECDH()
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

// With ProximityDeviceMACPreferred, a holder key that agrees keys
// answers with deviceMac; one that can't, or a wallet left at the
// default, signs.
func TestProximityPresentationDeviceAuth(t *testing.T) {
	for _, tc := range []struct {
		name     string
		auth     walletflow.ProximityDeviceAuth
		signOnly bool
		want     mdoc.DeviceAuthType
	}{
		{"MAC preferred", walletflow.ProximityDeviceMACPreferred, false, mdoc.DeviceAuthMAC},
		{"MAC preferred, sign-only key", walletflow.ProximityDeviceMACPreferred, true, mdoc.DeviceAuthSignature},
		{"default", walletflow.ProximityDeviceSignature, false, mdoc.DeviceAuthSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, walletflowtest.Options{})
			keys := &agreeingKeys{MemoryKeyStore: f.keys, signOnly: tc.signOnly}
			reader := newMdocReader(t)
			w, err := walletflow.New(walletflow.Config{
				ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
				MdocReaderRoots: reader.roots, Development: true, ProximityDeviceAuth: tc.auth,
			}, walletflow.Dependencies{Keys: keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
			if err != nil {
				t.Fatal(err)
			}
			mdocID := heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
			ctx := context.Background()
			p, err := w.StartProximityPresentation()
			if err != nil {
				t.Fatal(err)
			}
			r, msg := proximityRequest(t, p, &reader)
			if ev := p.HandleMessage(ctx, msg); !ev.Request {
				t.Fatalf("event %+v", ev)
			}
			presented, err := p.Respond(ctx, 0, mdocID, familyName())
			if err != nil {
				t.Fatal(err)
			}
			v, err := r.Verify(context.Background(), presented.Send, f.env.IssuerRoots, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if v.DeviceAuth != tc.want {
				t.Errorf("DeviceAuth = %v, want %v", v.DeviceAuth, tc.want)
			}
			if v.Claims[walletflowtest.NameSpace]["family_name"] != walletflowtest.FamilyName {
				t.Errorf("disclosed %v", v.Claims)
			}
			if (keys.agreed > 0) != (tc.want == mdoc.DeviceAuthMAC) {
				t.Errorf("agreed %d times", keys.agreed)
			}
		})
	}
}

// ProximityDeviceMACPreferred is for in-person presentation only: an
// OpenID4VP presentation, over the web or the DC API, and an org-iso-mdoc
// DC API one have no EReaderKey (ISO/IEC TS 18013-7 Annex B and C), so
// they sign even with a holder key that agrees keys — the verifiers here
// accept only deviceSignature.
func TestDeviceMACPreferredOnlyInPerson(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	v := f.env.StartVerifier(t)
	reader := newMdocReader(t)
	keys := &agreeingKeys{MemoryKeyStore: f.keys}
	w, err := walletflow.New(walletflow.Config{
		ClientID: walletflowtest.ClientID, RedirectURI: walletflowtest.RedirectURI, CredentialIssuers: []string{f.env.IssuerURL}, IssuerRoots: f.env.IssuerRoots,
		VerifierTrust: v.Trust, MdocReaderRoots: reader.roots, Development: true,
		ProximityDeviceAuth: walletflow.ProximityDeviceMACPreferred,
	}, walletflow.Dependencies{Keys: keys, Credentials: f.store, Provider: f.env.Provider, HTTP: f.env.HTTP})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	query := dcql.Query{Credentials: []dcql.CredentialQuery{mdocQuery(t, "mdl", "family_name")}}

	t.Run("OpenID4VP", func(t *testing.T) {
		receive(t, f, w, walletflowtest.MdocConfigurationID)
		id, link := v.Begin(t, query)
		p, err := w.StartPresentation(ctx, link)
		if err != nil {
			t.Fatal(err)
		}
		sel, err := p.DefaultSelection(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Respond(ctx, sel); err != nil {
			t.Fatal(err)
		}
		if view := v.Lookup(t, id); view.Status != verifier.TransactionDone {
			t.Fatalf("verifier = %+v", view)
		}
	})
	t.Run("OpenID4VP DC API", func(t *testing.T) {
		receive(t, f, w, walletflowtest.MdocConfigurationID)
		r := v.BeginDCAPI(t, query, dcapiOrigin)
		p, err := w.StartDCAPIPresentation(ctx, r.Protocol, r.Data, r.Origin)
		if err != nil {
			t.Fatal(err)
		}
		sel, err := p.DefaultSelection(ctx)
		if err != nil {
			t.Fatal(err)
		}
		presented, err := p.Respond(ctx, sel)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyDCAPIResponse(ctx, r, presented.DCAPIResponse); err != nil {
			t.Fatalf("the page refused the response: %v", err)
		}
	})
	t.Run("org-iso-mdoc DC API", func(t *testing.T) {
		mdocID := heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
		data, pending := reader.ask(t, shopOrigin)
		p, err := w.StartMdocPresentation(ctx, data, shopOrigin)
		if err != nil {
			t.Fatal(err)
		}
		presented, err := p.Respond(ctx, 0, mdocID, familyName())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mdocdcapi.VerifyResponse(ctx, mdocdcapi.VerifyParams{
			Pending: pending, Response: base64.RawURLEncoding.EncodeToString(presented.EncryptedResponse),
			IssuerKeys: verifier.X5ChainIssuerKeyResolver{Roots: f.env.IssuerRoots, Revocation: certrevocation.NoCheck{}},
			Assurance:  verifier.AssuranceDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
	})
	if keys.agreed != 0 {
		t.Errorf("agreed keys %d times outside proximity", keys.agreed)
	}
}

// RequestInfo is published with the accepted request and no sooner: nil
// while waiting and after a refused request; nil for a request without
// information, and present but empty for an empty one; a copy each time;
// kept after the holder declines.
func TestProximityPresentation_RequestInfoSnapshot(t *testing.T) {
	pw := newProximityWallet(t)
	r := pw.reader
	docs := []proximityDoc{harmless(nil), held(nil)}

	p, err := pw.wallets[false].StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	if p.RequestInfo() != nil {
		t.Error("RequestInfo before any request isn't nil")
	}
	ev := p.HandleMessage(context.Background(), deviceRequest{docs: docs, all: []mdocReader{r}, info: purposeInfo(t)}.establishment(t, p))
	if !ev.Request {
		t.Fatalf("event %+v", ev)
	}
	info := p.RequestInfo()
	info.Signed = false
	info.UseCases[0].Mandatory = false
	info.UseCases[0].DocumentSets[0][0] = 9
	info.UseCases[0].PurposeHints["org.example.controller"] = 0
	info.UseCases = nil
	again := p.RequestInfo()
	if !again.Signed || len(again.UseCases) != 1 || !again.UseCases[0].Mandatory || again.UseCases[0].DocumentSets[0][0] != 0 || again.UseCases[0].PurposeHints["org.example.controller"] != 3 {
		t.Errorf("RequestInfo changed through a returned copy: %+v", again)
	}
	p.Terminate()
	if p.RequestInfo() == nil {
		t.Error("RequestInfo gone after the holder declined")
	}

	if p, ev := pw.start(t, false, deviceRequest{docs: docs, all: []mdocReader{r}}); !ev.Request || p.RequestInfo() != nil {
		t.Errorf("no information: %+v, RequestInfo %+v; want nil", ev, p.RequestInfo())
	}
	p, ev = pw.start(t, false, deviceRequest{docs: docs, all: []mdocReader{r}, info: requestInfo(t, map[string]any{})})
	if got := p.RequestInfo(); !ev.Request || got == nil || got.UseCases == nil || len(got.UseCases) != 0 || !got.Signed {
		t.Errorf("empty information: %+v, RequestInfo %+v; want present, empty, signed", ev, got)
	}
}

// Information that isn't #6.24(bstr .cbor map) is refused with the
// existing protocol error response (status 12), publishing no request
// and no information.
func TestProximityPresentation_MalformedRequestInfo(t *testing.T) {
	pw := newProximityWallet(t)
	p, ev := pw.start(t, false, deviceRequest{docs: []proximityDoc{harmless(nil), held(nil)}, all: []mdocReader{pw.reader}, info: []byte{0xa0}})
	if ev.Request || !ev.Ended || ev.Send == nil || !errors.Is(ev.Err, proximity.ErrCBORValidation) {
		t.Fatalf("event %+v, want ended with an error response for a validation error", ev)
	}
	if p.RequestInfo() != nil || len(p.Requests()) != 0 {
		t.Error("a refused request published information or documents")
	}
}

// Information whose known fields this side can't read (the second
// edition's final text may shape them otherwise) doesn't refuse the
// request: it stands, its whole-request signature checked over the
// information as received, and no information is shown.
func TestProximityPresentation_UnreadableRequestInfo(t *testing.T) {
	pw := newProximityWallet(t)
	odd := requestInfo(t, map[string]any{"useCases": []any{map[string]any{"mandatory": "yes", "documentSets": [][]int{{0}}}}})
	p, ev := pw.start(t, true, deviceRequest{docs: []proximityDoc{harmless(nil), held(nil)}, all: []mdocReader{pw.reader}, info: odd})
	if !ev.Request || ev.Err != nil {
		t.Fatalf("event %+v, want the request", ev)
	}
	if got := p.Reader().Status; got != proximity.ReaderTrusted {
		t.Errorf("reader %v, want trusted: the signature covers the information as received", got)
	}
	if p.RequestInfo() != nil || len(p.Requests()) != 2 {
		t.Errorf("RequestInfo %+v, %d requests; want none shown, both documents", p.RequestInfo(), len(p.Requests()))
	}
}

// Nor is a credential every copy of which a reader would refuse offered
// in person: the request lists only those with a copy a reader could
// accept now (StoredCredential.Presentable).
func TestProximityPresentation_SkipsUnpresentableCredentials(t *testing.T) {
	f := newFixture(t, walletflowtest.Options{})
	reader := newMdocReader(t)
	w := mdocWallet(t, f, reader.roots, walletflow.CopyPerPresentation)
	revoked := heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
	usable := heldMdoc(t, receive(t, f, w, walletflowtest.MdocConfigurationID))
	revokeEveryCopy(t, f, revoked)
	ctx := context.Background()

	p, err := w.StartProximityPresentation()
	if err != nil {
		t.Fatal(err)
	}
	r, msg := proximityRequest(t, p, &reader)
	if ev := p.HandleMessage(ctx, msg); !ev.Request || ev.Err != nil {
		t.Fatalf("event %+v", ev)
	}
	if reqs := p.Requests(); len(reqs) != 1 || len(reqs[0].Credentials) != 1 || reqs[0].Credentials[0].ID != usable {
		t.Fatalf("Requests offer %v, want only the presentable credential %s", offeredIDs(reqs), usable)
	}
	if _, err := p.Respond(ctx, 0, revoked, familyName()); !errors.Is(err, walletflow.ErrInvalidSelection) {
		t.Errorf("Respond with the revoked credential = %v, want ErrInvalidSelection", err)
	}
	presented, err := p.Respond(ctx, 0, usable, familyName())
	if err != nil {
		t.Fatalf("Respond with the presentable credential: %v", err)
	}
	if _, err := r.Verify(context.Background(), presented.Send, f.env.IssuerRoots, time.Now()); err != nil {
		t.Errorf("the reader refused the presentable credential: %v", err)
	}
}
