package proximity

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.idfoundry.dev/oid4vcgo/certrevocation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/cose"
	"go.idfoundry.dev/oid4vcgo/internal/mdlage"
	"go.idfoundry.dev/oid4vcgo/internal/readerauth"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// ReaderSession is the mdoc reader (verifier) side of one proximity
// session: it reads the mdoc's QR engagement, sends one request and
// verifies the response. It isn't safe for concurrent use.
type ReaderSession struct {
	// replyToVerified is set after an authenticated DeviceResponse left the session open.
	replyToVerified bool
	eReaderKey      *ecdh.PrivateKey
	eReaderKeyBytes []byte // the COSE_Key, as sent in EReaderKeyBytes
	engagement      parsedEngagement

	sessionTranscriptBytes []byte
	cipher                 *cipherState
	readerAuth             *readerKey
	maxClockSkew           time.Duration
	signerPolicy           func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	issuerRevocation       certrevocation.Checker
	rootsByDocType         map[string]*x509.CertPool
	assurance              verifier.AssuranceLevel
	issuerAuthorized       func(ctx context.Context, a verifier.IssuerAuthorization) error
	status                 *verifier.StatusPolicy

	// requests are what the DeviceRequest asked for, one per document
	// type, in its order.
	requests []readerRequest
	sent     bool
	closed   bool
}

type readerConfig struct {
	readerAuth          *readerKey
	maxClockSkew        time.Duration
	signerPolicy        func(leaf *x509.Certificate, chains [][]*x509.Certificate) error
	issuerRevocation    certrevocation.Checker
	rootsByDocType      map[string]*x509.CertPool
	assurance           verifier.AssuranceLevel
	issuerAuthorized    func(ctx context.Context, a verifier.IssuerAuthorization) error
	anyIssuerForAnyType bool
	status              *verifier.StatusPolicy
	noStatusCheck       bool
}

// ReaderOption configures NewReaderSession.
type ReaderOption func(*readerConfig)

// WithReaderAuth signs the request as the reader whose key is signer —
// ECDSA on P-256, P-384 or P-521, or Ed25519 — and whose certificate
// chain, leaf first, is chain (§9.1.4): Establishment adds a
// readerAuth, which the holder verifies to show who is asking. The
// leaf certifies signer's public key, and should carry
// ReaderAuthenticationEKU.
func WithReaderAuth(signer crypto.Signer, chain []*x509.Certificate) ReaderOption {
	return func(c *readerConfig) { c.readerAuth = &readerKey{signer: signer, chain: slices.Clone(chain)} }
}

// MaxReaderClockSkew is the most WithMaxClockSkew allows: a larger
// allowance would all but switch off the MSO's validity check.
const MaxReaderClockSkew = time.Hour

// WithMaxClockSkew tolerates a reader clock up to d off the issuer's:
// Verify accepts an MSO up to d before its validFrom and after its
// validUntil (credential/mdoc.VerifyOptions.MaxClockSkew). Without it,
// a freshly issued mdoc is refused when the reader's clock runs behind
// the issuer's. NewReaderSession refuses more than MaxReaderClockSkew.
func WithMaxClockSkew(d time.Duration) ReaderOption {
	return func(c *readerConfig) { c.maxClockSkew = d }
}

// WithDocumentSignerPolicy runs policy on the chain-verified document
// signer certificate and its verified paths, in place of
// DefaultDocumentSignerPolicy, and Verify refuses the document when it
// fails. Chain validation accepts a leaf with any key usage; the
// default refuses the certificates an IACA issues for other jobs,
// requiring the extended key usage ISO/IEC 18013-5 Annex B.1.4
// profiles an mDL document signer with. mdoc.LenientDocumentSignerPolicy also accepts a certificate
// with no extended key usage extension, and AnyDocumentSigner checks
// nothing.
func WithDocumentSignerPolicy(policy func(leaf *x509.Certificate, chains [][]*x509.Certificate) error) ReaderOption {
	return func(c *readerConfig) { c.signerPolicy = policy }
}

// WithIssuerRevocation checks the document signer's certificate chain
// for revocation with checker: Verify accepts the document only through
// a verified path the document signer policy approves and checker
// passes, and refuses one whose signer or intermediate is revoked with
// an error wrapping certrevocation.ErrRevoked. checker is asked with
// Verify's context. It's REQUIRED, as a verifier's issuer trust's
// Revocation is: certrevocation.CRLs{...} (a certrevocation.Refresher's
// Checker), a certrevocation.Checker of your own, or
// certrevocation.NoCheck{} to decline checking explicitly; without it,
// or with nil, NewReaderSession fails. It's the document signer's
// certificate; the document's own revocation is its status list
// (WithStatus).
func WithIssuerRevocation(checker certrevocation.Checker) ReaderOption {
	return func(c *readerConfig) { c.issuerRevocation = checker }
}

// WithAssurance sets the reader's assurance level, as
// verifier.Config.Assurance does a Verifier's: REQUIRED,
// verifier.AssuranceDevelopment or verifier.AssuranceProduction. Under
// verifier.AssuranceProduction, NewReaderSession requires the decisions
// a Verifier makes there, so none is left to a default that silently
// accepts what it shouldn't:
//
//   - which issuers may issue which document types: WithIssuerAuthorization,
//     or WithAnyIssuerForAnyType;
//   - the documents' revocation status: WithStatus, or WithNoStatusCheck
//     (verifier.CheckStatusDecision);
//   - neither Verify's roots nor WithIssuerRootsByDocType's may be the
//     system root pool, which anchors every public CA's certificates.
//
// The document signer's revocation (WithIssuerRevocation) is required
// at either level.
func WithAssurance(level verifier.AssuranceLevel) ReaderOption {
	return func(c *readerConfig) { c.assurance = level }
}

// WithIssuerAuthorization decides whether a verified document's issuer
// may issue its document type, as verifier.VerifyResponseRequest's
// IssuerAuthorized does: Verify calls authorized with the document's
// type (Type, RequestedTypes and MatchedTypes, all the requested
// doctype), claims, issuer chain and trust anchor (Verified.Credential's
// IssuerChain and IssuerAnchor), and an error refuses the document.
// Decide by IssuerAnchor, the IACA among Verify's roots that verified
// the chain, comparing its key with the IACAs you assign to the
// doctype (verifier.AnchorIs), never by names or key identifiers in
// the chain: any trusted IACA can write another's name and authority
// key identifier into the document signer certificates it issues.
// WithIssuerRootsByDocType makes the same separation without a hook.
func WithIssuerAuthorization(authorized func(ctx context.Context, a verifier.IssuerAuthorization) error) ReaderOption {
	return func(c *readerConfig) { c.issuerAuthorized = authorized }
}

// WithAnyIssuerForAnyType declares that every issuer the reader's roots
// trust may issue every document type it requests, so
// WithIssuerAuthorization is deliberately left out
// (verifier.VerifyResponseRequest.AnyIssuerForAnyType): where the roots
// are one ecosystem's, or WithIssuerRootsByDocType gives each type its
// own.
func WithAnyIssuerForAnyType() ReaderOption {
	return func(c *readerConfig) { c.anyIssuerForAnyType = true }
}

// WithStatus checks the verified document's revocation status with
// policy, as mdocdcapi.VerifyParams.Status does: Verify refuses a
// document that isn't valid on its status list, is on its identifier
// list, or whose status can't be read, with the list's signer bound to
// the document's issuer through Verified.Credential's IssuerChain
// (ISO/IEC 18013-5 §12.3.6.2). The check fetches the list, with
// Verify's context.
func WithStatus(policy *verifier.StatusPolicy) ReaderOption {
	return func(c *readerConfig) {
		c.status = nil
		if policy != nil {
			p := *policy
			c.status = &p
		}
	}
}

// WithNoStatusCheck declares that this reader deliberately checks no
// revocation status, so WithStatus is left out
// (verifier.CheckStatusDecision): a caller checking Verified.Status
// itself, after Verify, sets it too.
func WithNoStatusCheck() ReaderOption {
	return func(c *readerConfig) { c.noStatusCheck = true }
}

// WithIssuerRootsByDocType holds each document type to its own trust
// anchors: Verify checks a document of a type roots names against that
// type's anchors instead of the roots it's given. Without it, every
// anchor Verify is given may sign every document type, a PID issuer's
// an mDL, say: where the anchors come from different ecosystems, name
// each one's types here.
func WithIssuerRootsByDocType(roots map[string]*x509.CertPool) ReaderOption {
	return func(c *readerConfig) { c.rootsByDocType = maps.Clone(roots) }
}

// DefaultDocumentSignerPolicy is the document signer check Verify makes
// unless WithDocumentSignerPolicy replaces it: mdoc.DefaultDocumentSignerPolicy,
// which refuses the end-entity certificates an IACA issues for other
// jobs, and requires MDLDocumentSignerEKU.
func DefaultDocumentSignerPolicy(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
	return mdoc.DefaultDocumentSignerPolicy(leaf, chains)
}

// AnyDocumentSigner is a WithDocumentSignerPolicy policy accepting any
// certificate chain validation accepts.
//
// It tells no role's certificates apart, so walletflow.New doesn't
// count it as a leaf policy separating a trust pool from another
// role's that shares an anchor with it (walletflow.Config): there
// it's as if unset.
func AnyDocumentSigner(*x509.Certificate, [][]*x509.Certificate) error { return nil }

func init() { certchain.RegisterNonSeparating(AnyDocumentSigner) }

// MDLDocumentSignerEKU is the extended key usage of an mDL document
// signer certificate (ISO/IEC 18013-5 Annex B: id-mdl-kp-mdlDS,
// 1.0.18013.5.1.2): mdoc.MDLDocumentSignerEKU.
var MDLDocumentSignerEKU = certchain.MDLDocumentSignerEKU()

func init() { certchain.RegisterSeparating(RequireMDLDocumentSignerEKU) }

// RequireMDLDocumentSignerEKU is a WithDocumentSignerPolicy policy
// refusing a document signer certificate without MDLDocumentSignerEKU,
// or whose every verified path has an intermediate CA whose own
// extended key usage excludes it. It is DefaultDocumentSignerPolicy,
// which requires the same: a policy named for requiring the extended
// key usage mustn't accept what the default refuses, an OCSP signer's
// certificate or one whose key usage doesn't allow digital signatures.
//
// Deprecated: DefaultDocumentSignerPolicy, which a reader without
// WithDocumentSignerPolicy uses, already requires the mDL document
// signer extended key usage; passing this changes nothing.
func RequireMDLDocumentSignerEKU(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
	return DefaultDocumentSignerPolicy(leaf, chains)
}

// NewReaderSession decodes the mdoc's QR code (§8.2.2.3), checks its
// DeviceEngagement offers cipher suite 1, generates the reader's
// ephemeral key (EReaderKey) and derives the session keys (§9.1.5).
func NewReaderSession(qr string, opts ...ReaderOption) (*ReaderSession, error) {
	var cfg readerConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	de, err := decodeQR(qr)
	if err != nil {
		return nil, err
	}
	r, err := newReaderSession(nil, de, nullHandover)
	if err != nil {
		return nil, err
	}
	if !r.engagement.ble {
		return nil, fmt.Errorf("proximity: DeviceEngagement offers no BLE retrieval method")
	}
	if err := configureReader(r, cfg); err != nil {
		return nil, err
	}
	return r, nil
}

// configureReader applies the same authentication, trust and policy
// decisions to every engagement mechanism.
func configureReader(r *ReaderSession, cfg readerConfig) error {
	if cfg.maxClockSkew > MaxReaderClockSkew {
		return fmt.Errorf("proximity: clock skew allowance %s is more than %s", cfg.maxClockSkew, MaxReaderClockSkew)
	}
	if cfg.signerPolicy == nil {
		cfg.signerPolicy = DefaultDocumentSignerPolicy
	}
	if err := checkDecisions(cfg); err != nil {
		return fmt.Errorf("proximity: %w", err)
	}
	if err := certchain.ValidateRevocation(cfg.issuerRevocation); err != nil {
		return fmt.Errorf("proximity: issuer revocation: %w", err)
	}
	if cfg.readerAuth != nil {
		if _, err := readerauth.CheckKey(cfg.readerAuth.signer, cfg.readerAuth.chain); err != nil {
			return fmt.Errorf("proximity: reader authentication: %w", err)
		}
	}
	r.readerAuth, r.maxClockSkew, r.signerPolicy = cfg.readerAuth, cfg.maxClockSkew, cfg.signerPolicy
	r.rootsByDocType, r.issuerRevocation = cfg.rootsByDocType, cfg.issuerRevocation
	r.assurance, r.issuerAuthorized, r.status = cfg.assurance, cfg.issuerAuthorized, cfg.status
	return nil
}

// checkDecisions refuses a configuration without an assurance level or
// a revocation choice for the document signer, and under
// verifier.AssuranceProduction one that leaves a decision WithAssurance
// lists undecided.
func checkDecisions(cfg readerConfig) error {
	switch cfg.assurance {
	case verifier.AssuranceDevelopment, verifier.AssuranceProduction:
	default:
		return errors.New("an assurance level is required: WithAssurance(verifier.AssuranceDevelopment) or WithAssurance(verifier.AssuranceProduction)")
	}
	if cfg.issuerRevocation == nil {
		return fmt.Errorf("WithIssuerRevocation is required: %s", certchain.RevocationChoices)
	}
	if err := verifier.CheckStatusDecision(cfg.assurance, cfg.status, cfg.noStatusCheck); err != nil {
		return fmt.Errorf("status decision: %w", err)
	}
	if cfg.assurance != verifier.AssuranceProduction {
		return nil
	}
	if cfg.issuerAuthorized == nil && !cfg.anyIssuerForAnyType {
		return errors.New("under AssuranceProduction, set WithIssuerAuthorization (which issuers may issue which document types) or WithAnyIssuerForAnyType: without either, any trusted issuer is accepted for any document type")
	}
	for docType, roots := range cfg.rootsByDocType {
		if certchain.IsSystemPool(roots) {
			return fmt.Errorf("under AssuranceProduction, WithIssuerRootsByDocType's roots for %q are the system root pool: it anchors every public CA's certificates; trust the IACAs", docType)
		}
	}
	return nil
}

// newReaderSession is the engagement-independent constructor, as for
// newDeviceSession. A nil key generates EReaderKey on EDeviceKey's
// curve, as cipher suite 1 has both ephemeral keys on one (§9.1.5.2).
func newReaderSession(key *ecdsa.PrivateKey, deviceEngagement []byte, handover cbor.RawMessage) (*ReaderSession, error) {
	pe, err := parseDeviceEngagement(deviceEngagement)
	if err != nil {
		return nil, err
	}
	var agreement *ecdh.PrivateKey
	if key == nil {
		agreement, err = pe.eDeviceKey.Curve().GenerateKey(rand.Reader)
	} else {
		agreement, err = key.ECDH()
	}
	if err != nil {
		return nil, fmt.Errorf("proximity: generate EReaderKey: %w", err)
	}
	eReaderKeyBytes, err := encodeAgreementKey(agreement.PublicKey())
	if err != nil {
		return nil, err
	}
	transcript, err := buildSessionTranscriptBytes(deviceEngagement, eReaderKeyBytes, handover)
	if err != nil {
		return nil, err
	}
	cs, err := newCipherState(agreement, pe.eDeviceKey, transcript, true)
	if err != nil {
		return nil, err
	}
	return &ReaderSession{
		eReaderKey: agreement, eReaderKeyBytes: eReaderKeyBytes, engagement: pe,
		sessionTranscriptBytes: transcript, cipher: cs,
	}, nil
}

// ServiceUUID is the BLE service UUID from the mdoc's engagement, in
// 8-4-4-4-12 form.
func (r *ReaderSession) ServiceUUID() string { return formatUUID(r.engagement.uuid) }

// BLEMode is the BLE mode the mdoc's engagement offers: with
// PeripheralServer the reader scans for ServiceUUID as central; with
// CentralClient it advertises it as peripheral.
func (r *ReaderSession) BLEMode() BLEMode { return r.engagement.bleMode }

// BLEIdent is the value to serve on the Ident characteristic in mdoc
// central client mode (§8.3.3.1.1), where the reader is the GATT
// server. Peripheral server mode doesn't use it.
func (r *ReaderSession) BLEIdent() []byte { return bleIdent(r.engagement.eDeviceKeyBytes) }

// SessionTranscriptBytes is §9.1.5.1's SessionTranscriptBytes, which
// the mdoc's device authentication covers.
func (r *ReaderSession) SessionTranscriptBytes() []byte { return r.sessionTranscriptBytes }

// DocumentRequest is one document a reader asks for: its type, and its
// elements by namespace. Every element declares IntentToRetain false.
// Use DocumentRequestWithRetention to declare retention per element.
type DocumentRequest struct {
	DocType  string
	Elements map[string][]string
}

// DocumentRequestWithRetention is one document a reader asks for. Elements
// maps each namespace and element identifier to its IntentToRetain flag
// (ISO/IEC 18013-5 §8.3.2.1.2.1). Only request retention for data the
// verifier intends to keep.
type DocumentRequestWithRetention struct {
	DocType  string
	Elements map[string]map[string]bool
}

func (d DocumentRequest) withoutRetention() DocumentRequestWithRetention {
	elements := make(map[string]map[string]bool, len(d.Elements))
	for ns, names := range d.Elements {
		flags := make(map[string]bool, len(names))
		for _, name := range names {
			flags[name] = false
		}
		elements[ns] = flags
	}
	return DocumentRequestWithRetention{DocType: d.DocType, Elements: elements}
}

// readerRequest is a DocumentRequest as the reader checks the answer
// against it.
type readerRequest struct {
	docType   string
	requested requestedSet
}

// Establishment builds the reader's first message (§9.1.1.4): a
// SessionEstablishment carrying EReaderKey and the encrypted
// DeviceRequest for docType and elements (namespace → element
// identifiers). Verify then accepts only these elements back. It is
// EstablishmentDocuments with one document. The reader must not retain the returned elements.
func (r *ReaderSession) Establishment(docType string, elements map[string][]string) ([]byte, error) {
	return r.EstablishmentDocuments([]DocumentRequest{{DocType: docType, Elements: elements}})
}

// EstablishmentDocuments is Establishment asking for several documents
// at once, a DocRequest each, in order: at most MaxDocRequests, each of
// a different type. VerifyDocuments then accepts any of them back, each
// with only its own elements. Each declares IntentToRetain false; do not retain the data.
func (r *ReaderSession) EstablishmentDocuments(docs []DocumentRequest) ([]byte, error) {
	if err := r.canRequest(len(docs)); err != nil {
		return nil, err
	}
	requests := make([]DocumentRequestWithRetention, len(docs))
	for i, d := range docs {
		requests[i] = d.withoutRetention()
	}
	return r.establishDocuments(requests)
}

// EstablishmentDocumentsWithRetention builds a SessionEstablishment for one
// or more documents with per-element retention flags. Document order, reader
// authentication and response verification follow EstablishmentDocuments.
// The holder sees the flags before deciding what to disclose.
func (r *ReaderSession) EstablishmentDocumentsWithRetention(docs []DocumentRequestWithRetention) ([]byte, error) {
	if err := r.canRequest(len(docs)); err != nil {
		return nil, err
	}
	return r.establishDocuments(docs)
}

func (r *ReaderSession) canRequest(count int) error {
	if r.closed {
		return ErrSessionClosed
	}
	if r.sent {
		return fmt.Errorf("proximity: SessionEstablishment already sent")
	}
	if count == 0 {
		return fmt.Errorf("proximity: request at least one document")
	}
	if count > MaxDocRequests {
		return fmt.Errorf("proximity: %d documents requested, over %d", count, MaxDocRequests)
	}
	return nil
}

func (r *ReaderSession) establishDocuments(docs []DocumentRequestWithRetention) ([]byte, error) {
	requests := make([]readerRequest, 0, len(docs))
	for i, d := range docs {
		for _, prev := range docs[:i] {
			if prev.DocType == d.DocType {
				return nil, fmt.Errorf("proximity: %q requested twice", d.DocType)
			}
		}
		requests = append(requests, readerRequest{docType: d.DocType, requested: newRequestedSet(d.Elements)})
	}
	var sign func([]byte) ([]byte, error)
	if r.readerAuth != nil {
		sign = func(items []byte) ([]byte, error) { return r.readerAuth.sign(r.sessionTranscriptBytes, items) }
	}
	req, err := encodeDeviceRequestDocuments(docs, sign)
	if err != nil {
		return nil, err
	}
	msg, err := r.establishment(req)
	if err != nil {
		return nil, err
	}
	r.requests = requests
	return msg, nil
}

// establishment encrypts deviceRequest into a SessionEstablishment.
func (r *ReaderSession) establishment(deviceRequest []byte) ([]byte, error) {
	ct, err := r.cipher.encrypt(deviceRequest)
	if err != nil {
		return nil, err
	}
	eReaderKeyBytes, err := wrapTag24(r.eReaderKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("proximity: encode EReaderKeyBytes: %w", err)
	}
	msg, err := encMode.Marshal(sessionEstablishment{EReaderKey: eReaderKeyBytes, Data: ct})
	if err != nil {
		return nil, fmt.Errorf("proximity: encode SessionEstablishment: %w", err)
	}
	r.sent = true
	return msg, nil
}

// Verified is a verified proximity presentation.
type Verified struct {
	// DocType is the document's type, the one requested.
	DocType string

	// Claims are the disclosed issuer-signed elements: namespace →
	// element identifier → value, as credential/mdoc decodes them.
	Claims map[string]map[string]interface{}

	// AgeAnswers maps each answered mDL age question to its issuer-signed claim in Claims.
	AgeAnswers map[string]string

	// DeviceSignedClaims are any device-signed elements (§8.3.2.1.2.2),
	// nil when there are none.
	DeviceSignedClaims map[string]map[string]interface{}

	// IssuerCN is the document signer certificate's subject common
	// name; TrustAnchorCN is the common name of the root in roots its
	// chain verified to. Both are for display: any document signer
	// under any trusted root names itself, and any root can share
	// another's name, so authorize by IssuerChain's root.
	IssuerCN      string
	TrustAnchorCN string

	// IssuerChain is the document signer's verified certificate path,
	// leaf first, ending at the trusted root: the one ISO/IEC 18013-5's
	// document signer checks passed on. Decide which issuers to accept
	// by that root, its last certificate, comparing its key with the
	// IACAs you assign to the doctype (verifier.AnchorIs), never by the
	// names or authority key identifiers of the certificates below it,
	// which any trusted IACA can copy from another. Bind the status
	// list's signer to it with mdoc.StatusTrust(Status.StatusList,
	// IssuerChain).
	IssuerChain []*x509.Certificate

	// ValidFrom and ValidUntil are the MSO's validity, which Verify
	// checked against the reader's clock and its allowed skew.
	ValidFrom  time.Time
	ValidUntil time.Time

	// DeviceAuth is how the mdoc authenticated: DeviceAuthSignature or
	// DeviceAuthMAC.
	DeviceAuth mdoc.DeviceAuthType

	// Status is the MSO's revocation reference (§12.3.6), nil when it
	// has none. WithStatus checks it in Verify, as §9.3.3's verification
	// includes revocation; under WithNoStatusCheck, nothing has.
	Status *mdoc.Status
}

// Credential is v as a verifier.VerifiedCredential, of Format
// "mso_mdoc" — its Claims, Status and IssuerChain — for what takes one, such as
// verifier.StatusPolicy.Check or verifier.RequireValidStatus. Its
// IssuerChain is v's as DER without the trust anchor, as a Verifier's
// mdoc's is (the anchor stays when it's the only certificate), and its
// IssuerAnchor that anchor, IssuerChain's last certificate; its
// CredentialQueryID is "": an ISO/IEC 18013-5 request has no DCQL
// query.
func (v Verified) Credential() verifier.VerifiedCredential {
	claims := make(map[string]any, len(v.Claims))
	for ns, elements := range v.Claims {
		claims[ns] = elements
	}
	path := v.IssuerChain
	var anchor []byte
	if len(path) > 0 {
		anchor = path[len(path)-1].Raw
	}
	if len(path) > 1 {
		path = path[:len(path)-1]
	}
	chain := make([][]byte, len(path))
	for i, c := range path {
		chain[i] = c.Raw
	}
	return verifier.VerifiedCredential{Format: mdoc.CredentialFormat, Claims: claims, AgeAnswers: v.AgeAnswers, MdocStatus: v.Status, IssuerChain: chain, IssuerAnchor: anchor}
}

// Verify decrypts the mdoc's reply and verifies the DeviceResponse in
// it, at now (zero means the current time):
//
//   - the issuer's certificate chain (IssuerAuth's x5chain) verifies to
//     a root in roots, through a path the document signer policy
//     approves and WithIssuerRevocation's checker passes;
//   - the document's docType is the one requested, and the MSO's;
//   - credential/mdoc.Verify passes: issuer signature, value digests,
//     validity;
//   - device authentication — signature or MAC — verifies against the
//     MSO's device key over this session's transcript, and any
//     device-signed elements are within the MSO's key authorizations;
//   - every returned element was requested;
//   - WithIssuerAuthorization, if set, accepts the issuer for the
//     document type;
//   - WithStatus, if set, finds the document not revoked.
//
// It doesn't check that the requested elements came back: the holder
// may withhold any of them, and an empty Claims verifies. Check each
// element you need is there. ctx bounds the revocation and status
// checks, which may fetch from the network.
//
// A reply carrying only status 20 is ErrDeclined; a DeviceResponse with
// no documents is ErrNoDocument. Errors that wrap ErrSessionEncryption
// or ErrCBORDecoding have a status reply (StatusFor). Any reply ends
// the session, since this reader sends one request. After
// EstablishmentDocuments asked for more than one document, use
// VerifyDocuments.
//
// Where the device answering needn't be the holder — BLE in mdoc
// peripheral server mode, where the reader connects to whichever device
// advertises the holder's service UUID — use TryVerify instead: here
// one reply from a device that never saw the engagement ends the
// session.
func (r *ReaderSession) Verify(ctx context.Context, msg []byte, roots *x509.CertPool, now time.Time) (Verified, error) {
	if len(r.requests) > 1 {
		return Verified{}, fmt.Errorf("proximity: %d documents requested: use VerifyDocuments", len(r.requests))
	}
	vs, err := r.VerifyDocuments(ctx, msg, roots, now)
	if err != nil {
		return Verified{}, err
	}
	return vs[0], nil
}

// VerifyDocuments is Verify for a request of several documents
// (EstablishmentDocuments): it verifies each Document of the
// DeviceResponse as Verify does, against the request for its type, and
// returns them in the response's order. The holder may answer any of
// the requested documents and leave the others out, so check each one
// you need came back. A document of a type not requested, or a
// document that doesn't verify, fails them all.
func (r *ReaderSession) VerifyDocuments(ctx context.Context, msg []byte, roots *x509.CertPool, now time.Time) ([]Verified, error) {
	return r.verifyReply(ctx, msg, roots, now, false)
}

// TryVerify is Verify for a reply whose sender isn't yet known to be
// the holder. A reply that doesn't decode or decrypt — its sender
// doesn't hold the key this session's EReaderKey agrees — or that
// carries only a status, which anyone in radio range can send
// (§9.1.1.4), returns an error wrapping ErrResponseRejected and leaves
// the session waiting for the holder's reply: send nothing back, pass
// over the device that sent it, and send the same SessionEstablishment
// to the next device advertising the holder's service UUID. The holder
// takes it once. A rejected bare status 20 wraps ErrDeclined too: if no
// other device answers, report it as Verify's ErrDeclined, which is no
// more authenticated.
//
// There is no limit on rejections: any limit would let devices that
// never saw the engagement end the session, by sending that many. What
// bounds the search is the caller's own time budget for finding the
// holder. A reply that decrypts ends the session as Verify's does,
// whether it verifies or not.
//
// In mdoc peripheral server mode the reader connects to whichever
// device advertises the holder's service UUID, which the holder's
// adverts carry in the clear (§8.3.3.1.1), so use TryVerify there. Over
// NFC the device in the field is the one the reader sent its request
// to, and Verify does.
func (r *ReaderSession) TryVerify(ctx context.Context, msg []byte, roots *x509.CertPool, now time.Time) (Verified, error) {
	if len(r.requests) > 1 {
		return Verified{}, fmt.Errorf("proximity: %d documents requested: use TryVerifyDocuments", len(r.requests))
	}
	vs, err := r.TryVerifyDocuments(ctx, msg, roots, now)
	if err != nil {
		return Verified{}, err
	}
	return vs[0], nil
}

// TryVerifyDocuments is VerifyDocuments for a reply whose sender isn't
// yet known to be the holder, as TryVerify is Verify.
func (r *ReaderSession) TryVerifyDocuments(ctx context.Context, msg []byte, roots *x509.CertPool, now time.Time) ([]Verified, error) {
	return r.verifyReply(ctx, msg, roots, now, true)
}

// verifyReply is VerifyDocuments, or, rejectable, TryVerifyDocuments.
func (r *ReaderSession) verifyReply(ctx context.Context, msg []byte, roots *x509.CertPool, now time.Time, rejectable bool) ([]Verified, error) {
	if r.closed {
		return nil, ErrSessionClosed
	}
	if !r.sent {
		return nil, fmt.Errorf("proximity: no request sent")
	}
	if r.assurance == verifier.AssuranceProduction && certchain.IsSystemPool(roots) {
		r.close()
		return nil, errors.New("proximity: under AssuranceProduction, roots is the system root pool: it anchors every public CA's certificates; trust the IACAs")
	}
	// receive changes nothing on an error: the cipher's counter moves
	// only once a message decrypts.
	data, status, err := receive(r.cipher, msg)
	if rejectable {
		switch {
		case err != nil:
			return nil, fmt.Errorf("%w: %w", ErrResponseRejected, err)
		case data == nil && *status == StatusSessionTermination:
			return nil, fmt.Errorf("%w: status 20 alone, unauthenticated: %w", ErrResponseRejected, ErrDeclined)
		case data == nil:
			return nil, fmt.Errorf("%w: status %d alone, unauthenticated", ErrResponseRejected, *status)
		}
	}
	r.closed = true
	defer r.close()
	if now.IsZero() {
		now = time.Now()
	}
	if err != nil {
		return nil, err
	}
	if data == nil {
		if *status == StatusSessionTermination {
			return nil, ErrDeclined
		}
		return nil, fmt.Errorf("proximity: mdoc ended the session with status %d", *status)
	}
	docs, err := parseDeviceResponseDocuments(data, len(r.requests))
	if err != nil {
		return nil, err
	}
	out := make([]Verified, 0, len(docs))
	for _, doc := range docs {
		req, err := r.requestFor(doc.docType)
		if err != nil {
			return nil, err
		}
		v, err := r.verifyDocument(ctx, doc, req, roots, now)
		if err != nil {
			return nil, err
		}
		if err := r.authorize(ctx, v, req); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	r.replyToVerified = status == nil || *status != StatusSessionTermination
	return out, nil
}

// requestFor is the request for documents of docType.
func (r *ReaderSession) requestFor(docType string) (readerRequest, error) {
	for _, req := range r.requests {
		if req.docType == docType {
			return req, nil
		}
	}
	if len(r.requests) == 1 {
		return readerRequest{}, fmt.Errorf("proximity: document docType %q, requested %q", docType, r.requests[0].docType)
	}
	return readerRequest{}, fmt.Errorf("proximity: document docType %q wasn't requested", docType)
}

// authorize runs the reader's issuer authorization and status check on
// v, a verified document answering req.
func (r *ReaderSession) authorize(ctx context.Context, v Verified, req readerRequest) error {
	credential := v.Credential()
	if r.issuerAuthorized != nil {
		if err := r.issuerAuthorized(ctx, verifier.IssuerAuthorization{
			Format: mdoc.CredentialFormat, Type: v.DocType, RequestedTypes: []string{req.docType}, MatchedTypes: []string{v.DocType},
			IssuerChain: credential.IssuerChain, IssuerAnchor: credential.IssuerAnchor, Claims: credential.Claims,
		}); err != nil {
			return fmt.Errorf("proximity: issuer authorization: %w", err)
		}
	}
	if r.status != nil {
		if err := r.status.Check(ctx, credential); err != nil {
			return fmt.Errorf("proximity: %w", err)
		}
	}
	return nil
}

func (r *ReaderSession) verifyDocument(ctx context.Context, doc responseDocument, req readerRequest, roots *x509.CertPool, now time.Time) (Verified, error) {
	if doc.docType != req.docType {
		return Verified{}, fmt.Errorf("proximity: document docType %q, requested %q", doc.docType, req.docType)
	}

	// The size credential/mdoc verifies IssuerAuth up to.
	protected, unprotected, _, err := cose.DecodeUnverified(doc.issuerSigned.IssuerAuth)
	if err != nil {
		return Verified{}, fmt.Errorf("proximity: decode IssuerAuth: %w", err)
	}
	chain := cose.X5ChainOf(protected, unprotected)
	if len(chain) == 0 {
		return Verified{}, fmt.Errorf("proximity: IssuerAuth has no x5chain")
	}
	if byType, ok := r.rootsByDocType[doc.docType]; ok {
		// A document type named with no roots falls back to none: the
		// general roots weren't chosen for it.
		if byType == nil {
			return Verified{}, fmt.Errorf("proximity: no issuer roots for %q", doc.docType)
		}
		roots = byType
	}
	// Verify with the presented leaf before doing trust or revocation work.
	// Once the chain is trusted, Proof.For binds the check to its verified key.
	var issuerAlg cose.Alg
	var proof *cose.Proof
	err = certchain.CheckLeafSignature(chain, func(key crypto.PublicKey) error {
		alg, err := keyAlg(key)
		if err != nil {
			return fmt.Errorf("proximity: document signer key: %w", err)
		}
		issuerAlg = alg
		proof, err = cose.VerifyProof(alg, key, doc.issuerSigned.IssuerAuth, nil)
		if err != nil {
			return fmt.Errorf("proximity: mdoc: verify IssuerAuth: %w", err)
		}
		return nil
	})
	if err != nil {
		return Verified{}, err
	}
	leaf, chains, err := certchain.VerifyChainsAt(chain, roots, now)
	if err != nil {
		return Verified{}, fmt.Errorf("proximity: issuer certificate: %w", err)
	}
	// Only the paths the policy approves on their own, and revocation
	// passes: the issuer chain reported, and the status list's signer
	// bound to, is one of them.
	if chains, err = certchain.ApprovedChains(leaf, chains, r.signerPolicy); err != nil {
		return Verified{}, fmt.Errorf("proximity: document signer certificate: %w", err)
	}
	if chains, err = certchain.NotRevokedChains(ctx, chains, r.issuerRevocation, now); err != nil {
		return Verified{}, fmt.Errorf("proximity: document signer certificate: %w", err)
	}
	verified, err := mdoc.Verify(doc.issuerSigned, req.docType, proof.For(leaf.PublicKey, issuerAlg), issuerAlg, mdoc.VerifyOptions{
		Now: func() time.Time { return now }, MaxClockSkew: r.maxClockSkew,
	})
	if err != nil {
		return Verified{}, fmt.Errorf("proximity: %w", err)
	}
	// ISO/IEC 18013-5:2021 §9.3.3's IACA subject checks, §9.3.1 step 5's signed date, and
	// an mDL's issuing_country and issuing_jurisdiction.
	anchored, err := mdoc.CheckDocumentSigner(verified, chains)
	if err != nil {
		return Verified{}, fmt.Errorf("proximity: %w", err)
	}

	switch doc.deviceSigned.AuthType {
	case mdoc.DeviceAuthSignature:
		alg, err := keyAlg(verified.DeviceKey)
		if err != nil {
			return Verified{}, fmt.Errorf("proximity: MSO device key: %w", err)
		}
		if err := mdoc.VerifyDeviceSignature(doc.deviceSigned, verified.DeviceKey, alg, r.sessionTranscriptBytes, req.docType); err != nil {
			return Verified{}, fmt.Errorf("proximity: %w", err)
		}
	case mdoc.DeviceAuthMAC:
		deviceKey, ok := verified.DeviceKey.(*ecdsa.PublicKey)
		if !ok {
			return Verified{}, fmt.Errorf("proximity: DeviceMAC needs an EC device key, the MSO has %T", verified.DeviceKey)
		}
		if r.eReaderKey.Curve() == ecdh.X25519() {
			return Verified{}, errors.New("proximity: X25519 sessions require a device signature")
		}
		if err := mdoc.VerifyDeviceMACWithReaderKey(doc.deviceSigned, deviceKey, r.eReaderKey, r.sessionTranscriptBytes, req.docType); err != nil {
			return Verified{}, fmt.Errorf("proximity: %w", err)
		}
	default:
		return Verified{}, fmt.Errorf("proximity: unknown device authentication type %d", doc.deviceSigned.AuthType)
	}
	if err := mdoc.CheckKeyAuthorizations(doc.deviceSigned.NameSpaces, verified.KeyAuthorizations); err != nil {
		return Verified{}, fmt.Errorf("proximity: %w", err)
	}

	age := mdlage.Resolve(req.docType, req.requested[mdlage.Namespace], verified.NameSpaces[mdlage.Namespace])
	if extra := req.requested.unrequested(verified.NameSpaces, age); len(extra) > 0 {
		return Verified{}, fmt.Errorf("proximity: response carries unrequested elements %v", extra)
	}
	for namespace, elements := range doc.deviceSigned.NameSpaces {
		for name := range elements {
			if _, exists := verified.NameSpaces[namespace][name]; exists {
				return Verified{}, fmt.Errorf("proximity: element %q in %q has both issuer and device signatures", name, namespace)
			}
		}
	}
	if extra := req.requested.unrequested(doc.deviceSigned.NameSpaces, nil); len(extra) > 0 {
		return Verified{}, fmt.Errorf("proximity: response carries unrequested device-signed elements %v", extra)
	}

	out := Verified{
		DocType:     verified.DocType,
		Claims:      verified.NameSpaces,
		AgeAnswers:  age.Disclosed(),
		IssuerCN:    leaf.Subject.CommonName,
		ValidFrom:   verified.ValidityInfo.ValidFrom,
		ValidUntil:  verified.ValidityInfo.ValidUntil,
		DeviceAuth:  doc.deviceSigned.AuthType,
		Status:      verified.Status,
		IssuerChain: anchored,
	}
	if len(doc.deviceSigned.NameSpaces) > 0 {
		out.DeviceSignedClaims = doc.deviceSigned.NameSpaces
	}
	// The root of the path the §9.3.3 checks passed on.
	out.TrustAnchorCN = anchored[len(anchored)-1].Subject.CommonName
	return out, nil
}

// VerifiedTermination returns the reader's status 20 reply to a verified
// DeviceResponse that left the session open. It returns nil when the holder
// already terminated or the reader has not verified a response.
func (r *ReaderSession) VerifiedTermination() []byte {
	if !r.replyToVerified {
		return nil
	}
	return StatusMessage(StatusSessionTermination)
}

// Termination builds a SessionData carrying only status 20 and closes
// the session.
func (r *ReaderSession) Termination() []byte {
	r.close()
	return StatusMessage(StatusSessionTermination)
}

// close ends the session and drops its secrets: EReaderKey and the
// session keys. A closed session refuses every further message, so
// nothing needs them, and a later compromise of the process can't
// decrypt what was recorded.
func (r *ReaderSession) close() {
	r.closed = true
	r.eReaderKey, r.cipher = nil, nil
}
