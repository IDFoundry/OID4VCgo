package walletflow

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"sync"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/mdocage"
	"go.idfoundry.dev/oid4vcgo/internal/mdocresponse"
	"go.idfoundry.dev/oid4vcgo/mdocdcapi"
	"go.idfoundry.dev/oid4vcgo/proximity"
)

// MdocRequest is one document an org-iso-mdoc request asks for.
//
// Experimental: see COMPATIBILITY.md.
type MdocRequest struct {
	// DocType is the requested document type.
	DocType string
	// Elements are the requested data elements, by namespace then
	// identifier.
	Elements []MdocElement
	// Credentials are the held mdocs of DocType a reader could accept
	// now (StoredCredential.Presentable); none when nothing held can
	// answer. One every copy of which has expired, or that CheckStatus
	// found revoked, suspended or signed under a refused issuer
	// certificate, isn't offered: the reader would refuse it once the
	// holder had disclosed its elements, as DefaultSelection never
	// picks one for an OpenID4VP request.
	Credentials []StoredCredential
	// RequestInfo is an in-person request's document request
	// information (proximity.DocRequest.RequestInfo): the alternatives
	// the reader accepts for its elements, and the issuers it accepts.
	// It is nil when the reader sent none or it couldn't be read, and
	// always for an org-iso-mdoc request. Nothing in it is enforced,
	// and an answer still discloses only Elements: an alternative
	// can't be disclosed in place of the element it stands for.
	RequestInfo *proximity.DocRequestInfo
}

// MdocElement is one requested data element.
//
// Experimental: see COMPATIBILITY.md.
type MdocElement struct {
	// Namespace and Identifier name the element.
	Namespace, Identifier string
	// Retain is whether the reader says it will keep the value. It is
	// the reader's word, which nothing enforces: show a true one whoever
	// asks, and never a false one as a promise. Whose word it is, is
	// who asks: an org-iso-mdoc request's origin
	// (MdocPresentation.Origin), and in person the reader, whose
	// unsigned or untrusted request is as unproven as its name
	// (ProximityPresentation.Reader).
	Retain bool
}

// MdocAgeAttestation is the actual issuer-signed statement a holder can
// show for an age question asked of an mDL or a Photo ID. When no statement answers it, both fields
// are empty. A response names Identifier explicitly in the holder's consent.
//
// Experimental: see COMPATIBILITY.md.
type MdocAgeAttestation struct {
	Identifier string `json:"identifier,omitempty"`
	Value      *bool  `json:"value,omitempty"`
}

// AgeAttestations returns the signed answer to each requested age threshold
// for c, an mDL or a Photo ID (org.iso.23220.photoid.1). Each map key is the
// reader's original age identifier, in the mDL's namespace or the Photo ID's
// org.iso.23220.1. Ordinary data elements use their requested identifier.
func (r MdocRequest) AgeAttestations(c StoredCredential) map[string]MdocAgeAttestation {
	resolved, values := r.ageAnswers(c)
	answers := resolved.All()
	if len(answers) == 0 {
		return nil
	}
	out := make(map[string]MdocAgeAttestation, len(answers))
	for request, id := range answers {
		attestation := MdocAgeAttestation{Identifier: id}
		if id != "" {
			value := values[id].(bool)
			attestation.Value = &value
		}
		out[request] = attestation
	}
	return out
}

func (r MdocRequest) ageAnswers(c StoredCredential) (mdocage.Answers, map[string]any) {
	namespace := mdocage.Namespace(r.DocType)
	if namespace == "" || c.DocType != r.DocType {
		return mdocage.Answers{}, nil
	}
	requested := map[string]bool{}
	for _, el := range r.Elements {
		if mdocage.IsQuestion(r.DocType, el.Namespace, el.Identifier) {
			requested[el.Identifier] = el.Retain
		}
	}
	if len(requested) == 0 {
		return mdocage.Answers{}, nil
	}
	var values map[string]any
	if c.Credential != "" {
		// The signed copy is authoritative even if an imported store's
		// display claims have changed since it was issued.
		if raw, err := base64.RawURLEncoding.DecodeString(c.Credential); err == nil {
			if signed, err := mdoc.UnmarshalIssuerSigned(raw); err == nil {
				values = mdocresponse.SignedAges(r.DocType, signed)[namespace]
			}
		}
	} else {
		values, _ = c.Claims[namespace].(map[string]any)
	}
	return mdocage.Resolve(r.DocType, map[string]map[string]bool{namespace: requested}, map[string]map[string]any{namespace: values}), values
}

func (r MdocRequest) checkDisclosure(c StoredCredential, elements [][2]string) error {
	if len(elements) == 0 {
		return fmt.Errorf("walletflow: %w: no element to disclose", ErrInvalidSelection)
	}
	age, _ := r.ageAnswers(c)
	for _, pair := range elements {
		asked := slices.ContainsFunc(r.Elements, func(e MdocElement) bool {
			return e.Namespace == pair[0] && e.Identifier == pair[1]
		})
		if !age.Allows(pair[0], pair[1], asked) {
			return fmt.Errorf("walletflow: %w: %s/%s wasn't requested", ErrInvalidSelection, pair[0], pair[1])
		}
	}
	return nil
}

// MdocPresentation answers one org-iso-mdoc request: an mdoc asked for
// over the Digital Credentials API (ISO/IEC TS 18013-7 Annex C), as iOS
// hands one to a document provider.
//
// Experimental: see COMPATIBILITY.md.
type MdocPresentation struct {
	w        *Wallet
	in       mdocdcapi.Incoming
	reader   *x509.Certificate
	requests []MdocRequest
	byID     map[string]StoredCredential

	mu       sync.Mutex
	answered bool
}

// StartMdocPresentation parses data, an org-iso-mdoc request, from the
// page at origin — both as the platform reports them — checks who
// signed it against Config.MdocReaderRoots and MdocReaderLeafPolicy,
// and finds the held mdocs that can answer it and a reader could
// accept (MdocRequest.Credentials), without answering. With
// Config.RequireTrustedMdocReader, a request no recognized reader
// signed is refused with an error wrapping ErrUntrustedVerifier. Show the holder Origin,
// Reader and Requests, then Respond; to decline, the app cancels the
// platform's request: nothing is sent to the reader.
//
// Experimental: see COMPATIBILITY.md.
func (w *Wallet) StartMdocPresentation(ctx context.Context, data []byte, origin string) (*MdocPresentation, error) {
	in, err := mdocdcapi.ParseRequest(data, origin)
	if err != nil {
		return nil, fmt.Errorf("walletflow: %w: %w", ErrMalformedRequest, err)
	}
	p := &MdocPresentation{w: w, in: in, byID: map[string]StoredCredential{}}
	if w.cfg.MdocReaderRoots != nil {
		reader, err := in.VerifyReaderTrustContext(ctx, mdocdcapi.ReaderTrust{
			Roots: w.cfg.MdocReaderRoots, LeafPolicy: w.cfg.MdocReaderLeafPolicy, Revocation: w.cfg.MdocReaderRevocation, Clock: w.deps.Clock,
		})
		if err != nil && w.cfg.RequireTrustedMdocReader {
			return nil, fmt.Errorf("walletflow: %w: %w", ErrUntrustedVerifier, err)
		}
		// Otherwise an unrecognized reader isn't refused: the holder sees
		// the origin instead.
		p.reader = reader
	}
	stored, err := w.presentableMdocs(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range in.Documents {
		r := MdocRequest{DocType: d.DocType, Elements: mdocElements(d)}
		for _, c := range stored {
			if c.DocType == d.DocType {
				r.Credentials = append(r.Credentials, c)
				p.byID[c.ID] = c
			}
		}
		p.requests = append(p.requests, r)
	}
	return p, nil
}

// presentableMdocs are the held mdocs an mdoc request may offer
// (MdocRequest.Credentials): those a reader could accept now
// (StoredCredential.Presentable). One expired, revoked or suspended
// isn't, as DefaultSelection never picks one for an OpenID4VP request:
// the reader would refuse it once the holder had disclosed its
// elements.
func (w *Wallet) presentableMdocs(ctx context.Context) ([]StoredCredential, error) {
	stored, err := w.deps.Credentials.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("walletflow: list credentials: %w", err)
	}
	now := w.deps.Clock.Now()
	var out []StoredCredential
	for _, c := range stored {
		if c.Format == mdoc.CredentialFormat && c.Presentable(now) {
			out = append(out, c)
		}
	}
	return out, nil
}

// mdocElements lists d's elements, sorted.
func mdocElements(d mdocdcapi.RequestedDocument) []MdocElement {
	var out []MdocElement
	for ns, els := range d.Elements {
		for el, retain := range els {
			out = append(out, MdocElement{Namespace: ns, Identifier: el, Retain: retain})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Identifier < out[j].Identifier
	})
	return out
}

// Origin is the requesting page's origin, which the platform reported.
func (p *MdocPresentation) Origin() string { return p.in.Origin }

// Reader is the certificate of the reader that signed the request, when
// it chains to Config.MdocReaderRoots; nil otherwise, when all the
// holder can be shown is Origin.
func (p *MdocPresentation) Reader() *x509.Certificate { return p.reader }

// Requests are the requested documents, in the request's order.
func (p *MdocPresentation) Requests() []MdocRequest { return p.requests }

// Linkable reports whether presenting the credential id names to this
// origin now would hand it a copy another Verifier has seen, as
// Presentation.Linkable does. Copies are keyed by the origin, not the
// Reader: two readers one origin serves share a copy, which this
// doesn't report.
func (p *MdocPresentation) Linkable(id string) bool {
	c, ok := p.byID[id]
	return ok && p.w.linkable(c, p.verifier())
}

// MdocLinkable reports whether presenting c to the page at origin over
// the Digital Credentials API now would use a copy another Verifier has
// seen, as MdocPresentation.Linkable does: for a consent screen shown
// before the request itself is available — iOS releases it to a
// document provider only once the holder agrees.
//
// Experimental: see COMPATIBILITY.md.
func (w *Wallet) MdocLinkable(c StoredCredential, origin string) bool {
	return w.linkable(c, originVerifier(origin))
}

// verifier identifies the origin among the Verifiers credential copies
// were shown to.
func (p *MdocPresentation) verifier() string { return originVerifier(p.in.Origin) }

// originVerifier is the VerifierHash a page at origin is known by, as
// an OpenID4VP Verifier without a client_id of its own is known over
// the Digital Credentials API ("origin:" prefix, OpenID4VP 1.0
// Appendix A.2).
func originVerifier(origin string) string {
	return VerifierHash("origin:" + origin)
}

// MdocPresented is Respond's answer.
//
// Experimental: see COMPATIBILITY.md.
type MdocPresented struct {
	// EncryptedResponse is the CBOR EncryptedResponse to return to the
	// platform: on iOS, ISO18013MobileDocumentResponse's responseData.
	EncryptedResponse []byte
	// Linkable is whether a copy presented had been seen by another
	// Verifier (Linkable said so): for several documents, whether any
	// was.
	Linkable bool
	// LinkableCredentials are the credentials presented with such a
	// copy, by ID, in the order of the documents they answer.
	LinkableCredentials []string
}

// MdocAnswer is one document request an mdoc presentation answers:
// request number Request, with the held mdoc CredentialID, disclosing
// exactly Elements, each a [namespace, identifier] the request asked
// for.
//
// Experimental: see COMPATIBILITY.md.
type MdocAnswer struct {
	Request      int
	CredentialID string
	Elements     [][2]string
}

// Respond presents the held mdoc credentialID for request number
// request, disclosing exactly elements — each a [namespace, identifier]
// the request asked for (ErrInvalidSelection otherwise) — with the
// credential's next unused copy, its holder key signing over the
// session transcript. A KeyStore that requires user presence prompts
// now. An MdocPresentation is answered once. It is RespondDocuments
// with one answer.
func (p *MdocPresentation) Respond(ctx context.Context, request int, credentialID string, elements [][2]string) (MdocPresented, error) {
	return p.RespondDocuments(ctx, []MdocAnswer{{Request: request, CredentialID: credentialID, Elements: elements}})
}

// RespondDocuments presents several of the request's documents in one
// EncryptedResponse, each answer as Respond presents one, in the
// request's order, each signed by its own holder key. A document the
// holder doesn't answer is left out. It refuses (ErrInvalidSelection)
// no answers, a request answered twice, a credential answering two
// requests, and answers to two requests of one document type (a
// Document names only its type), as Respond refuses each answer. Every
// copy is reserved before any key signs; each KeyStore that requires user presence
// prompts in turn, and if one fails or the holder cancels, nothing is
// returned and every copy is released.
func (p *MdocPresentation) RespondDocuments(ctx context.Context, answers []MdocAnswer) (MdocPresented, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.answered {
		return MdocPresented{}, ErrWrongStep
	}
	ordered, err := orderAnswers(answers, func(i int) string { return p.requests[i].DocType }, func(a MdocAnswer) error { return p.checkSelection(a.Request, a.CredentialID, a.Elements) })
	if err != nil {
		return MdocPresented{}, err
	}
	verifier := p.verifier()
	reserved, err := p.w.reserveAnswers(ctx, ordered, verifier, p.Linkable, p.byID)
	if err != nil {
		return MdocPresented{}, err
	}
	encrypted, err := p.respond(ctx, ordered, reserved)
	if err != nil {
		// Nothing left the wallet: the copies weren't seen.
		p.w.release(ctx, reserved, verifier)
		return MdocPresented{}, err
	}
	p.answered = true
	linkable := linkableCredentials(reserved)
	return MdocPresented{EncryptedResponse: encrypted, Linkable: len(linkable) > 0, LinkableCredentials: linkable}, nil
}

// orderAnswers checks answers — each with check, then that no request
// is answered twice, no credential answers two, and no two answer
// requests of one document type (docType gives a checked request's) —
// and returns them in the request's order.
func orderAnswers(answers []MdocAnswer, docType func(request int) string, check func(MdocAnswer) error) ([]MdocAnswer, error) {
	if len(answers) == 0 {
		return nil, fmt.Errorf("walletflow: %w: no document to answer", ErrInvalidSelection)
	}
	requests, credentials, types := map[int]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range answers {
		if err := check(a); err != nil {
			return nil, err
		}
		if requests[a.Request] {
			return nil, fmt.Errorf("walletflow: %w: document request %d answered twice", ErrInvalidSelection, a.Request)
		}
		// One mdoc twice would show the reader the same holder key and
		// status entry in two documents, telling it nothing new.
		if credentials[a.CredentialID] {
			return nil, fmt.Errorf("walletflow: %w: credential %q answers two document requests", ErrInvalidSelection, a.CredentialID)
		}
		// A response's Document names only its docType, nothing ties it
		// to a DocRequest: a reader couldn't tell which of two requests of
		// one type each document answers, and this repository's readers
		// refuse a response with two documents of one type.
		dt := docType(a.Request)
		if types[dt] {
			return nil, fmt.Errorf("walletflow: %w: two document requests of type %q answered; answer one", ErrInvalidSelection, dt)
		}
		requests[a.Request], credentials[a.CredentialID], types[dt] = true, true, true
	}
	out := slices.Clone(answers)
	slices.SortStableFunc(out, func(a, b MdocAnswer) int { return a.Request - b.Request })
	return out, nil
}

// reserveAnswers reserves a copy of each answer's credential, as
// reserve does, returning them in answers' order.
func (w *Wallet) reserveAnswers(ctx context.Context, answers []MdocAnswer, verifier string, linkable func(id string) bool, shown map[string]StoredCredential) ([]reservedCopy, error) {
	sel := Selection{}
	for i, a := range answers {
		sel[strconv.Itoa(i)] = []string{a.CredentialID}
	}
	reserved, err := w.reserve(ctx, sel, verifier, linkable, shown)
	if err != nil {
		return nil, err
	}
	out := make([]reservedCopy, len(answers))
	for _, r := range reserved {
		i, _ := strconv.Atoi(r.query)
		out[i] = r
	}
	return out, nil
}

// linkableCredentials are the reserved copies' credentials another
// Verifier has seen, by ID, in order; nil when none.
func linkableCredentials(reserved []reservedCopy) []string {
	var out []string
	for _, r := range reserved {
		if r.linkable {
			out = append(out, r.id)
		}
	}
	return out
}

// heldMdoc is the reserved copy's mdoc and its holder key.
func (w *Wallet) heldMdoc(ctx context.Context, r reservedCopy) (mdoc.IssuerSigned, Key, error) {
	raw, err := base64.RawURLEncoding.DecodeString(r.c.Credential)
	if err != nil {
		return mdoc.IssuerSigned{}, nil, fmt.Errorf("walletflow: credential %q: %w", r.id, err)
	}
	issuerSigned, err := mdoc.UnmarshalIssuerSigned(raw)
	if err != nil {
		return mdoc.IssuerSigned{}, nil, fmt.Errorf("walletflow: credential %q: %w", r.id, err)
	}
	k, err := w.holderKey(ctx, r)
	if err != nil {
		return mdoc.IssuerSigned{}, nil, err
	}
	return issuerSigned, k, nil
}

// checkSelection refuses a request, credential or elements Respond
// can't present.
func (p *MdocPresentation) checkSelection(request int, credentialID string, elements [][2]string) error {
	if request < 0 || request >= len(p.requests) {
		return fmt.Errorf("walletflow: %w: no document request %d", ErrInvalidSelection, request)
	}
	c, ok := p.byID[credentialID]
	if !ok || c.DocType != p.requests[request].DocType {
		return fmt.Errorf("walletflow: %w: credential %q doesn't answer document request %d", ErrInvalidSelection, credentialID, request)
	}
	return p.requests[request].checkDisclosure(c, elements)
}

// respond builds the EncryptedResponse answering answers with the
// copies reserved for them.
func (p *MdocPresentation) respond(ctx context.Context, answers []MdocAnswer, reserved []reservedCopy) ([]byte, error) {
	out := make([]mdocdcapi.Answer, 0, len(answers))
	for i, a := range answers {
		issuerSigned, k, err := p.w.heldMdoc(ctx, reserved[i])
		if err != nil {
			return nil, err
		}
		out = append(out, mdocdcapi.Answer{Document: a.Request, IssuerSigned: issuerSigned, Holder: k, Elements: a.Elements})
	}
	// ctx too: once it ends, no further holder key signs, as in person.
	encrypted, err := p.in.RespondDocuments(ctx, out)
	if err != nil {
		return nil, fmt.Errorf("walletflow: %w", err)
	}
	return encrypted, nil
}
