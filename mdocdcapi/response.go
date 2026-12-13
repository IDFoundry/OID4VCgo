package mdocdcapi

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/assurancecheck"
	"go.idfoundry.dev/oid4vcgo/internal/b64url"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/mdlage"
	"go.idfoundry.dev/oid4vcgo/internal/mdocresponse"
	"go.idfoundry.dev/oid4vcgo/internal/weborigin"
	"go.idfoundry.dev/oid4vcgo/oid4vpmdoc"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// ErrRequestExpired is VerifyResponse's error for a response to a
// request past its Pending.ExpiresAt.
var ErrRequestExpired = errors.New("mdocdcapi: the request has expired")

// MaxResponseBytes bounds the base64url response VerifyResponse
// decodes: room for a document with a sizeable portrait, base64url
// encoded.
const MaxResponseBytes = 2 * oid4vpmdoc.MaxBytes

// VerifyParams is the input to VerifyResponse.
type VerifyParams struct {
	// Pending is the request's, from BuildRequest. REQUIRED.
	Pending Pending
	// Response is the credential's data.response: the base64url
	// EncryptedResponse (Annex C.3). REQUIRED.
	Response string
	// IssuerKeys resolves the document's issuer key from its
	// IssuerAuth x5chain — verifier.X5ChainIssuerKeyResolver against
	// the trusted issuers' roots. REQUIRED.
	IssuerKeys verifier.MdocIssuerKeyResolver
	// Now supplies the time used to check MSO validity. If nil, verification uses
	// the instant supplied by verifier.WithVerificationTime, or the host clock.
	// AssuranceProduction requires a nonzero reading within one minute of host
	// time unless AllowClockOffset permits a deliberately corrected clock.
	Now func() time.Time
	// MaxClockSkew is how far Now may be from the issuer's clock (see
	// mdoc.VerifyOptions.MaxClockSkew).
	MaxClockSkew time.Duration
	// Assurance is as verifier.Config.Assurance. REQUIRED. Under
	// verifier.AssuranceProduction, VerifyResponse requires the
	// decisions verifier.VerifyResponse does: IssuerKeys must declare
	// verifier.KeySourceAssurance with LiveFetchHardened and verify
	// issuer chains (a verifier.MdocIssuerChainResolver, as
	// verifier.X5ChainIssuerKeyResolver is); IssuerAuthorized or
	// AnyIssuerForAnyType must decide which issuers may issue the
	// doctype; Status or NoStatusCheck must decide revocation; Origins
	// must be set, with Pending.Origin https; and IssuerKeys' roots
	// mustn't be the system root pool (one built from it by adding
	// certificates is detected on Linux and the other Unix systems,
	// not on macOS or Windows: see verifier.AssuranceProduction).
	Assurance verifier.AssuranceLevel

	// AllowClockOffset permits an explicitly corrected production clock.
	AllowClockOffset bool
	// Origins are the origins of the Verifier's own pages, each
	// normalized as RequestParams.Origin is: a response to a request
	// built for any other (Pending.Origin) is refused, so one built from
	// an origin taken from the request can't be answered. Each must be
	// https, or under verifier.AssuranceDevelopment loopback http.
	// REQUIRED under verifier.AssuranceProduction; under
	// verifier.AssuranceDevelopment, empty allows any https or loopback
	// http origin.
	Origins []string
	// IssuerAuthorized, if set, decides whether the verified document's
	// issuer may issue its doctype, as
	// verifier.VerifyResponseRequest.IssuerAuthorized does; an error
	// refuses the response. Decide by its IssuerAnchor, the root among
	// IssuerKeys' that verified the issuer chain, comparing its key with
	// the anchors you assign to the doctype (verifier.AnchorIs), never by
	// names or key identifiers in IssuerChain, which any trusted root can
	// copy from another; X5ChainIssuerKeyResolver.RootsByDocType makes
	// the same separation without a hook. It gets the document's claims,
	// and as its CredentialQueryID the one the verified document carries:
	// its type, as Verified.Credential's, or, through
	// verifier.Transactions, the request's
	// verifier.MdocDCAPIRequest.CredentialQueryID, which Accept and
	// Status see there.
	IssuerAuthorized func(ctx context.Context, a verifier.IssuerAuthorization) error
	// AnyIssuerForAnyType declares that every issuer IssuerKeys trusts
	// may issue the requested doctype, so IssuerAuthorized is
	// deliberately unset (verifier.VerifyResponseRequest.AnyIssuerForAnyType).
	AnyIssuerForAnyType bool
	// Status, if set, checks the verified document's revocation status
	// (verifier.StatusPolicy) before Accept, with its status list's or
	// identifier list's signer bound to the document's issuer through
	// Verified.IssuerChain; its error refuses the response. Nothing else
	// checks revocation.
	Status *verifier.StatusPolicy
	// NoStatusCheck declares that this Verifier deliberately checks no
	// revocation status, so Status is unset (verifier.CheckStatusDecision).
	// An Accept doesn't decide it.
	NoStatusCheck bool
	// Accept, if set, runs on the verified document after Status,
	// before VerifyResponse returns it, as
	// verifier.VerifyResponseRequest.Accept does, and its error refuses
	// the response: result holds the one credential,
	// Verified.Credential, and id is "".
	Accept func(ctx context.Context, id string, result verifier.VerifyResponseResult) error

	// MinimizeResult omits each MSO status reference after Status and Accept run.
	MinimizeResult bool

	// credentialQueryID, when set (ForTransactions), is the
	// CredentialQueryID IssuerAuthorized gets in place of the document's
	// type: the one Transactions gives the verified document.
	credentialQueryID string
}

// Verified is a verified document.
type Verified struct {
	// DocType is the document's type, the one requested.
	DocType string
	// NameSpaces are the disclosed data elements, by namespace — each
	// one requested, issuer signed and bound to this request.
	NameSpaces map[string]map[string]any
	// AgeAnswers maps each answered mDL age question to its issuer-signed claim in NameSpaces.
	AgeAnswers map[string]string
	// Missing are the requested data elements the document didn't
	// disclose, by namespace, sorted: a holder can withhold any of them,
	// so a caller relying on one checks it's there, not just that its
	// value isn't a refusal.
	Missing map[string][]string
	// ValidityInfo is the MSO's: when it was signed, and its validity.
	ValidityInfo mdoc.ValidityInfo
	// IssuerChain is the issuer certificate path IssuerKeys (an
	// verifier.MdocIssuerChainResolver) verified, document signer first,
	// without the trust anchor; nil when IssuerKeys verifies no chain.
	// Never the IssuerAuth x5chain itself, which is unprotected
	// (verifier.CheckMdocIssuer).
	IssuerChain [][]byte
	// IssuerAnchor is the trust anchor IssuerChain was verified to, as
	// DER: the root among IssuerKeys' that verified it, the one to
	// decide the issuer by (verifier.IssuerAuthorization.IssuerAnchor).
	// nil when IssuerKeys verifies no chain.
	IssuerAnchor []byte
	// Status is the MSO's revocation reference, nil if it has none;
	// VerifyParams.Status checks it.
	Status *mdoc.Status
}

// Credential is v as a verifier.VerifiedCredential, of Format
// "mso_mdoc" — its NameSpaces as Claims, its Status, IssuerChain, IssuerAnchor and Missing (as
// Withheld) — for what takes one, such as
// verifier.StatusPolicy.Check. An Annex C request has no DCQL query, so
// its CredentialQueryID is the document's type, which names it: a
// response has at most one document of each type. Namespaces aren't
// tied to a type, so tell the documents of a response apart by it, not
// by the namespaces their claims are in.
func (v Verified) Credential() verifier.VerifiedCredential {
	claims := make(map[string]any, len(v.NameSpaces))
	for ns, elements := range v.NameSpaces {
		claims[ns] = elements
	}
	return verifier.VerifiedCredential{CredentialQueryID: v.DocType, Format: mdoc.CredentialFormat, Claims: claims, AgeAnswers: v.AgeAnswers, MdocStatus: v.Status, IssuerChain: v.IssuerChain, IssuerAnchor: v.IssuerAnchor, Withheld: v.Missing}
}

// encryptedResponseData is Annex C.3's EncryptedResponseData.
type encryptedResponseData struct {
	Enc        []byte `cbor:"enc"`
	CipherText []byte `cbor:"cipherText"`
}

// VerifyResponse decrypts and verifies the response to the request
// Pending describes: one document of the requested type, issued by a
// trusted issuer, presented by the device it was issued to for this
// origin and encryption key, disclosing only requested elements.
//
// It keeps no state, so it can't tell a response it has verified
// before: a response verifies as often as it's presented with the same
// Pending. Remove the Pending atomically before calling it, so each
// request is answered at most once (see Pending).
func VerifyResponse(ctx context.Context, p VerifyParams) (Verified, error) {
	if err := p.captureClock(ctx); err != nil {
		return Verified{}, err
	}
	if len(p.Pending.Documents) > 1 {
		return Verified{}, fmt.Errorf("mdocdcapi: %d documents requested: use VerifyResponseDocuments", len(p.Pending.Documents))
	}
	transcript, deviceResponse, err := openResponse(p)
	if err != nil {
		return Verified{}, err
	}
	doc, err := oid4vpmdoc.UnmarshalDeviceResponseMax(deviceResponse, MaxResponseBytes)
	if err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: %w", err)
	}
	req := p.Pending.documents()[0]
	if doc.DocType != req.DocType {
		return Verified{}, fmt.Errorf("mdocdcapi: the document is a %q, not the requested %q", doc.DocType, req.DocType)
	}
	verified, err := verifyDocument(ctx, p, verifier.NewResponseIssuerChains(), doc, req, transcript)
	if err != nil {
		return Verified{}, err
	}
	credential := verified.Credential()
	if p.Status != nil {
		if err := p.Status.Check(ctx, credential); err != nil {
			return Verified{}, err
		}
	}
	if p.Accept != nil {
		if err := p.Accept(ctx, "", verifier.VerifyResponseResult{Credentials: []verifier.VerifiedCredential{credential}}); err != nil {
			return Verified{}, err
		}
	}
	if p.MinimizeResult {
		verified.Status = nil
	}
	return verified, nil
}

// VerifyResponseDocuments is VerifyResponse for a request of several
// documents (RequestParams.Documents): it verifies each document of
// the response as VerifyResponse does, against the request for its
// type, checks each one's Status, then runs Accept once with them all.
// Both Accept and the result have the documents in the order of
// Pending.Documents, not the holder's; each credential Accept gets has
// its document's type as its CredentialQueryID (Verified.Credential).
// The holder may answer any of the requested documents and leave the
// others out, so check each one you need came back, by its type, not by
// its position. A document of a type not requested, or one that doesn't
// verify, refuses the response. It verifies a one-document request's
// response too.
func VerifyResponseDocuments(ctx context.Context, p VerifyParams) ([]Verified, error) {
	if err := p.captureClock(ctx); err != nil {
		return nil, err
	}
	transcript, deviceResponse, err := openResponse(p)
	if err != nil {
		return nil, err
	}
	reqs := p.Pending.documents()
	docs, err := mdocresponse.Unmarshal(deviceResponse, MaxResponseBytes, len(reqs))
	if err != nil {
		return nil, fmt.Errorf("mdocdcapi: %w", err)
	}
	type answered struct {
		request  int
		verified Verified
	}
	got := make([]answered, 0, len(docs))
	chains := verifier.NewResponseIssuerChains()
	for _, doc := range docs {
		i := slices.IndexFunc(reqs, func(r DocumentRequest) bool { return r.DocType == doc.DocType })
		if i < 0 {
			return nil, fmt.Errorf("mdocdcapi: the response has a %q document, which wasn't requested", doc.DocType)
		}
		verified, err := verifyDocument(ctx, p, chains, doc, reqs[i], transcript)
		if err != nil {
			return nil, err
		}
		if p.Status != nil {
			if err := p.Status.Check(ctx, verified.Credential()); err != nil {
				return nil, err
			}
		}
		got = append(got, answered{request: i, verified: verified})
	}
	slices.SortFunc(got, func(a, b answered) int { return a.request - b.request })
	out := make([]Verified, 0, len(got))
	credentials := make([]verifier.VerifiedCredential, 0, len(got))
	for _, a := range got {
		out = append(out, a.verified)
		credentials = append(credentials, a.verified.Credential())
	}
	if p.Accept != nil {
		if err := p.Accept(ctx, "", verifier.VerifyResponseResult{Credentials: credentials}); err != nil {
			return nil, err
		}
	}
	if p.MinimizeResult {
		for i := range out {
			out[i].Status = nil
		}
	}
	return out, nil
}

// openResponse checks p and decrypts its response, returning the
// session transcript and the DeviceResponse.
func openResponse(p VerifyParams) (transcript, deviceResponse []byte, err error) {
	if p.IssuerKeys == nil {
		return nil, nil, errors.New("mdocdcapi: IssuerKeys is required")
	}
	if err := validIssuerKeys(p.IssuerKeys); err != nil {
		return nil, nil, fmt.Errorf("mdocdcapi: IssuerKeys: %w", err)
	}
	if err := checkAssurance(p); err != nil {
		return nil, nil, err
	}
	if err := checkPendingOrigin(p); err != nil {
		return nil, nil, err
	}
	if p.MaxClockSkew < 0 || p.MaxClockSkew > verifier.MaxAllowedClockSkew {
		return nil, nil, fmt.Errorf("mdocdcapi: MaxClockSkew %s is outside 0..%s", p.MaxClockSkew, verifier.MaxAllowedClockSkew)
	}
	if p.Pending.RecipientKey == nil || p.Pending.EncryptionInfo == "" || p.Pending.ExpiresAt.IsZero() {
		return nil, nil, errors.New("mdocdcapi: Pending is incomplete")
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	if !now().Before(p.Pending.ExpiresAt) {
		return nil, nil, ErrRequestExpired
	}
	transcript, err = sessionTranscript(p.Pending.EncryptionInfo, p.Pending.Origin)
	if err != nil {
		return nil, nil, err
	}
	deviceResponse, err = decrypt(p.Response, p.Pending.RecipientKey, transcript)
	if err != nil {
		return nil, nil, err
	}
	return transcript, deviceResponse, nil
}

// captureClock establishes one verification time for every document in a response.
func (p *VerifyParams) captureClock(ctx context.Context) error {
	read := p.Now
	if at := certchain.TimeFrom(ctx); read == nil && !at.IsZero() {
		read = func() time.Time { return at }
	}
	now, err := assurancecheck.Clock(read, p.Assurance == verifier.AssuranceProduction, p.AllowClockOffset)
	if err != nil {
		return fmt.Errorf("mdocdcapi: %w", err)
	}
	p.Now = func() time.Time { return now }
	return nil
}

// checkAssurance validates the role's assurance level and trust decisions.
func checkAssurance(p VerifyParams) error {
	switch p.Assurance {
	case verifier.AssuranceDevelopment, verifier.AssuranceProduction:
	default:
		return errors.New("mdocdcapi: Assurance is required: verifier.AssuranceDevelopment or verifier.AssuranceProduction")
	}
	if p.Assurance == verifier.AssuranceDevelopment {
		return checkStatusDecision(p)
	}
	if asserter, ok := p.IssuerKeys.(verifier.KeySourceAssurance); !ok || !asserter.Capabilities().LiveFetchHardened {
		return errors.New("mdocdcapi: under AssuranceProduction, IssuerKeys must implement verifier.KeySourceAssurance and declare LiveFetchHardened")
	}
	if !verifiesChains(p.IssuerKeys) {
		// Without the chain, ISO/IEC 18013-5's document signer checks
		// don't run, and status can't be bound to the document's issuer.
		return errors.New("mdocdcapi: under AssuranceProduction, IssuerKeys must verify issuer chains (verifier.MdocIssuerChainResolver, or Unwrap to one)")
	}
	if anchoredBySystemPool(p.IssuerKeys) {
		return errors.New("mdocdcapi: under AssuranceProduction, IssuerKeys' Roots or RootsByDocType holds the system root pool: it anchors every public CA's certificates; trust the IACAs")
	}
	if p.IssuerAuthorized == nil && !p.AnyIssuerForAnyType && !verifier.IssuerRootsConfinedToTypes(nil, p.IssuerKeys) {
		return errors.New("mdocdcapi: under AssuranceProduction, set IssuerAuthorized (which issuers may issue which doctypes) or AnyIssuerForAnyType: required for issuer resolvers with fallback roots or without per-doctype roots")
	}
	if len(p.Origins) == 0 {
		return errors.New("mdocdcapi: under AssuranceProduction, set Origins: the origins of the pages that make Digital Credentials API requests")
	}
	return checkStatusDecision(p)
}

// checkStatusDecision is verifier.CheckStatusDecision for p.
func checkStatusDecision(p VerifyParams) error {
	if err := verifier.CheckStatusDecision(p.Assurance, p.Status, p.NoStatusCheck); err != nil {
		return fmt.Errorf("mdocdcapi: %w", err)
	}
	return nil
}

// checkPendingOrigin refuses a Pending.Origin that isn't a serialized
// origin as the browser gives it, that isn't one of p.Origins when
// they're set, or that is http, except loopback http under
// verifier.AssuranceDevelopment: browsers offer the Digital Credentials
// API to secure contexts only, and an http page's is no secure binding.
func checkPendingOrigin(p VerifyParams) error {
	development := p.Assurance == verifier.AssuranceDevelopment
	if err := weborigin.CheckPage(p.Pending.Origin, development); err != nil {
		return fmt.Errorf("mdocdcapi: the request's %w", err)
	}
	return checkAllowed(p.Pending.Origin, p.Origins, development)
}

// checkAllowed refuses origin, a checked serialized origin, when
// allowed is set and doesn't hold it once normalized; an entry of
// allowed that isn't an origin a page can use the Digital Credentials
// API from is refused too.
func checkAllowed(origin string, allowed []string, allowLoopbackHTTP bool) error {
	if len(allowed) == 0 {
		return nil
	}
	normalized, err := weborigin.NormalizeAll(allowed, allowLoopbackHTTP)
	if err != nil {
		return fmt.Errorf("mdocdcapi: Origins: %w", err)
	}
	if !slices.Contains(normalized, origin) {
		return fmt.Errorf("mdocdcapi: origin %q isn't one of Origins %q", origin, normalized)
	}
	return nil
}

// anchoredBySystemPool reports whether resolver is, or wraps, a
// verifier.X5ChainIssuerKeyResolver with a system root pool as a trust
// anchor set (certchain.IsSystemPool).
func anchoredBySystemPool(resolver verifier.MdocIssuerKeyResolver) bool {
	for range 16 {
		if r := asX5ChainResolver(resolver); r != nil && hasSystemPool(r) {
			return true
		}
		wrapper, ok := resolver.(verifier.MdocIssuerKeyResolverWrapper)
		if !ok {
			return false
		}
		resolver = wrapper.Unwrap()
	}
	return false
}

// asX5ChainResolver is resolver as a verifier.X5ChainIssuerKeyResolver,
// by value or pointer, or nil if it's neither.
func asX5ChainResolver(resolver verifier.MdocIssuerKeyResolver) *verifier.X5ChainIssuerKeyResolver {
	switch v := resolver.(type) {
	case verifier.X5ChainIssuerKeyResolver:
		return &v
	case *verifier.X5ChainIssuerKeyResolver:
		return v
	}
	return nil
}

// hasSystemPool reports whether r's Roots, or any of its RootsByDocType,
// is a system root pool.
func hasSystemPool(r *verifier.X5ChainIssuerKeyResolver) bool {
	if certchain.IsSystemPool(r.Roots) {
		return true
	}
	for _, roots := range r.RootsByDocType {
		if certchain.IsSystemPool(roots) {
			return true
		}
	}
	return false
}

// verifiesChains reports whether resolver is a
// verifier.MdocIssuerChainResolver, or wraps one.
func verifiesChains(resolver verifier.MdocIssuerKeyResolver) bool {
	for range 16 {
		if _, ok := resolver.(verifier.MdocIssuerChainResolver); ok {
			return true
		}
		wrapper, ok := resolver.(verifier.MdocIssuerKeyResolverWrapper)
		if !ok {
			return false
		}
		resolver = wrapper.Unwrap()
	}
	return false
}

// validIssuerKeys runs Validate on resolver, and on each resolver it
// wraps, that has one (verifier.X5ChainIssuerKeyResolver's refuses a
// missing Revocation), as verifier.VerifyResponse does.
func validIssuerKeys(resolver verifier.MdocIssuerKeyResolver) error {
	for range 16 {
		if v, ok := resolver.(interface{ Validate() error }); ok {
			if err := v.Validate(); err != nil {
				return err
			}
		}
		wrapper, ok := resolver.(verifier.MdocIssuerKeyResolverWrapper)
		if !ok {
			return nil
		}
		resolver = wrapper.Unwrap()
	}
	return nil
}

// decrypt opens response's EncryptedResponse (Annex C.4) with key,
// returning the CBOR DeviceResponse.
func decrypt(response string, key *ecdh.PrivateKey, transcript []byte) ([]byte, error) {
	if len(response) > MaxResponseBytes {
		return nil, fmt.Errorf("mdocdcapi: response is %d bytes, more than %d", len(response), MaxResponseBytes)
	}
	// Strictly: one response has one encoding (b64url).
	raw, err := b64url.Encoding{}.DecodeString(response)
	if err != nil {
		return nil, fmt.Errorf("mdocdcapi: response isn't base64url: %w", err)
	}
	var wire struct {
		_        struct{} `cbor:",toarray"`
		Protocol string
		Data     encryptedResponseData
	}
	if err := encryptedResponseDecMode.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("mdocdcapi: decode EncryptedResponse: %w", err)
	}
	if wire.Protocol != "dcapi" {
		return nil, fmt.Errorf("mdocdcapi: EncryptedResponse protocol %q, want \"dcapi\"", wire.Protocol)
	}
	recipientKey, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("mdocdcapi: response encryption key: %w", err)
	}
	recipient, err := hpke.NewRecipient(wire.Data.Enc, recipientKey, hpke.HKDFSHA256(), hpke.AES128GCM(), transcript)
	if err != nil {
		return nil, fmt.Errorf("mdocdcapi: HPKE: %w", err)
	}
	plaintext, err := recipient.Open(nil, wire.Data.CipherText)
	if err != nil {
		return nil, fmt.Errorf("mdocdcapi: decrypt the response: %w", err)
	}
	return plaintext, nil
}

// verifyDocument checks doc's issuer signature and digests, its device
// signature over transcript, and that it disclosed only requested
// elements. chains is the response's (verifier.ResponseIssuerChains):
// IssuerAuth's signature is checked with its x5chain leaf's key before
// the chain is verified, and each distinct chain is verified once per
// response.
func verifyDocument(ctx context.Context, p VerifyParams, chains *verifier.ResponseIssuerChains, doc oid4vpmdoc.Document, req DocumentRequest, transcript []byte) (Verified, error) {
	if p.Now != nil {
		// Certificates are valid, or not, at the verification's instant.
		ctx = verifier.WithVerificationTime(ctx, p.Now())
	}
	issuer, err := chains.ResolveMdocIssuer(ctx, p.IssuerKeys, doc.IssuerSigned.IssuerAuth, doc.DocType)
	if err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: resolve the issuer key: %w", err)
	}
	mso, err := mdoc.Verify(doc.IssuerSigned, doc.DocType, issuer.Key, issuer.Alg, mdoc.VerifyOptions{Now: p.Now, MaxClockSkew: p.MaxClockSkew})
	if err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: %w", err)
	}
	issuerChain, issuerAnchor, err := issuer.CheckAnchored(ctx, mso)
	if err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: document signer: %w", err)
	}

	// No reader key was exchanged, so only a device signature can bind
	// the document to this request.
	if doc.DeviceSigned.AuthType != mdoc.DeviceAuthSignature {
		return Verified{}, errors.New("mdocdcapi: the document must be authenticated by a device signature")
	}
	deviceAlg, err := deviceAlgFor(mso.DeviceKey)
	if err != nil {
		return Verified{}, err
	}
	stBytes, err := sessionTranscriptBytes(transcript)
	if err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: encode SessionTranscriptBytes: %w", err)
	}
	if err := mdoc.VerifyDeviceSignature(doc.DeviceSigned, mso.DeviceKey, deviceAlg, stBytes, doc.DocType); err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: %w", err)
	}
	if err := mdoc.CheckKeyAuthorizations(doc.DeviceSigned.NameSpaces, mso.KeyAuthorizations); err != nil {
		return Verified{}, fmt.Errorf("mdocdcapi: %w", err)
	}
	age := mdlage.Resolve(req.DocType, req.Elements[mdlage.Namespace], mso.NameSpaces[mdlage.Namespace])
	if err := checkRequested(mso.NameSpaces, req.Elements, age); err != nil {
		return Verified{}, err
	}
	verified := Verified{
		DocType: mso.DocType, NameSpaces: mso.NameSpaces, AgeAnswers: age.Disclosed(), Missing: missing(mso.NameSpaces, req.Elements, age), ValidityInfo: mso.ValidityInfo,
		IssuerChain: issuerChain, IssuerAnchor: issuerAnchor, Status: mso.Status,
	}
	if p.IssuerAuthorized != nil {
		credential := verified.Credential()
		if p.credentialQueryID != "" {
			credential.CredentialQueryID = p.credentialQueryID
		}
		if err := p.IssuerAuthorized(ctx, verifier.IssuerAuthorization{
			CredentialQueryID: credential.CredentialQueryID,
			Format:            mdoc.CredentialFormat, Type: mso.DocType, RequestedTypes: []string{req.DocType}, MatchedTypes: []string{mso.DocType},
			IssuerChain: issuerChain, IssuerAnchor: issuerAnchor, Claims: credential.Claims,
		}); err != nil {
			return Verified{}, fmt.Errorf("mdocdcapi: issuer authorization: %w", err)
		}
	}
	return verified, nil
}

// checkRequested refuses a disclosed element that wasn't requested: a
// document provider must disclose no more than was asked.
func checkRequested(disclosed map[string]map[string]any, requested map[string]map[string]bool, age mdlage.Answers) error {
	for ns, elements := range disclosed {
		for el := range elements {
			_, ok := requested[ns][el]
			if !age.Allows(ns, el, ok) {
				return fmt.Errorf("mdocdcapi: the document disclosed %s/%s, which wasn't requested", ns, el)
			}
		}
	}
	return nil
}

// missing are the requested elements not disclosed, by namespace,
// sorted; nil when every one was.
func missing(disclosed map[string]map[string]any, requested map[string]map[string]bool, age mdlage.Answers) map[string][]string {
	var out map[string][]string
	for ns, elements := range requested {
		for el := range elements {
			if id := age.Identifier(ns, el); id != "" {
				if _, ok := disclosed[ns][id]; ok {
					continue
				}
			}
			if out == nil {
				out = map[string][]string{}
			}
			out[ns] = append(out[ns], el)
		}
	}
	for ns := range out {
		slices.Sort(out[ns])
	}
	return out
}

// deviceAlgFor is the COSE algorithm the MSO's device key signs with
// (cose.AlgForKey).
func deviceAlgFor(pub crypto.PublicKey) (cose.Alg, error) {
	alg, err := cose.AlgForKey(pub)
	if err != nil {
		return 0, fmt.Errorf("mdocdcapi: device key: %w", err)
	}
	return alg, nil
}
