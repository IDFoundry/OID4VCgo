package issuer

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"

	"go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/attestation"
	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/credential/sdjwtvc"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
	"go.idfoundry.dev/oid4vcgo/internal/jwk"
	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
	"go.idfoundry.dev/oid4vcgo/statuslist"
)

// jwtProofTyp is the required JOSE "typ" header of a jwt-type key proof
// (Appendix F.1).
const jwtProofTyp = "openid4vci-proof+jwt" //nolint:gosec // an OID4VCI typ value, not a credential

// AuthorizedRequest is what a Credential Request needs from an
// already-verified access token — ordinarily
// fapigo/resource.Verifier.Verify's own AuthorizationContext, adapted
// by the caller. RequestCredential doesn't verify the access token
// itself: token verification needs full HTTP request context (method,
// URL, DPoP proof or mTLS certificate) that has nothing to do with
// Credential Request/Response protocol logic, the same separation
// FAPIgo's own resource package draws from its client/server roles —
// see the package doc comment. See resource_verifier.go for the
// worked adaptation recipe.
type AuthorizedRequest struct {
	// AuthorizationServer is the issuer identifier from the verified
	// access token. It scopes Subject and ClientIdentity. A verifier for
	// several Authorization Servers must supply it. A single-server
	// deployment may leave it empty to use its configured identifier.
	AuthorizationServer string

	// ClientIdentity is checked against a jwt-type key proof's "iss"
	// claim when that claim is present (Appendix F.1); via
	// IssueNotificationID, binds any notification_id this request
	// causes to be issued to this same client, later re-checked by
	// RequestNotification; and binds a deferred transaction to this
	// client, re-checked by RequestDeferredCredential. REQUIRED —
	// RequestCredential/RequestDeferredCredential/RequestNotification/
	// IssueNotificationID all reject an AuthorizedRequest whose
	// ClientIdentity is nil: a caller must set it to KnownClientID(the
	// token's subject/client_id), or explicitly to NoClientIdentity{}
	// — found in a repo-vs-FAPIgo trust-boundary comparison, mirroring
	// FAPIgo's own explicit-opt-out idiom (server.NoRevocation{},
	// server.NoClientCertificateChainTrust{}): declining is a
	// conscious, visible value, not a Go zero value silently falling
	// back to weaker behavior — see NoClientIdentity's own doc comment
	// for what that would otherwise silently disable.
	ClientIdentity ClientIdentity

	// Subject is who the access token was issued for: its "sub". A
	// Credential Request that defers (CredentialRequest.Defer) requires
	// it, because the transaction is bound to it and
	// RequestDeferredCredential answers only a request with the same
	// Subject (§9: "an Access Token that is valid for the issuance of
	// the Credential(s) previously requested"). A client_id can't do
	// that alone: under HAIP it names a Wallet solution, shared by every
	// install.
	Subject string

	// Scopes is every scope the access token grants. A Credential
	// Request using CredentialRequest.CredentialConfigurationID is
	// granted when the configuration's Scope is included here (§8.2:
	// "The corresponding object in the credential_configurations_supported
	// map MUST contain one of the value(s) used in the scope parameter in
	// the Authorization Request"), or when AuthorizationDetails names the
	// configuration; a configuration without a Scope only the latter way,
	// never by default. Ignored for a CredentialIdentifier-based request,
	// which AuthorizationDetails governs instead.
	Scopes []string

	// AuthorizationDetails is every "openid_credential"-typed entry of
	// the access token's own "authorization_details" claim (RFC 9396
	// §2, OID4VCI 1.0 §5.1.1/§6.2) — REQUIRED exactly when a Credential
	// Request presents CredentialIdentifier instead of
	// CredentialConfigurationID (§8.2's own MUST). For a
	// CredentialConfigurationID request, an entry naming that
	// configuration grants it — unless the entry carries
	// CredentialIdentifiers, in which case the Wallet MUST use one of
	// those instead (§8.2) and the request is refused. An entry whose
	// Locations is present and doesn't include Config.Issuer is for
	// another resource server and grants nothing here (§5.1.1), as does
	// one without Locations when Config.AuthorizationServers is set.
	// RequestCredential resolves CredentialRequest.CredentialIdentifier
	// against this to find which CredentialConfiguration applies,
	// entirely bypassing the CredentialConfigurationID/Scopes check —
	// the matched entry is itself the grant. This package never mints
	// or verifies this claim itself, the same "resolving trust is the
	// caller's job" split every other field here already takes; see
	// resource_verifier.go for how it feeds in from a verified token's
	// own claims. oid4vci.AuthorizationDetail is JSON-tagged so a caller
	// can json.Unmarshal an already-decoded token claim's raw
	// "authorization_details" array directly into this field, rather
	// than hand-rolling an equivalent wire type themselves.
	AuthorizationDetails []oid4vci.AuthorizationDetail

	// Audience is the access token's audience ("aud", RFC 7519 §4.1.3;
	// RFC 8707 §2), as its verifier read it. When it isn't nil,
	// RequestCredential, RequestDeferredCredential, RequestNotification
	// and IssueNotificationID refuse the token, 401 invalid_token,
	// unless it names Config.Issuer or one of
	// Config.AcceptedAccessTokenAudiences: an Authorization Server
	// serving several Credential Issuers issues each one's tokens with
	// the same "iss", and a Subject that's meaningful to one issuer
	// only, so a token issued for one Credential Issuer must not be
	// accepted by another. issuer/fapiresource always sets it. Under
	// AssuranceProduction a nil Audience is refused, as a plain error
	// (500): the check can't be skipped by a verifier that forgot it.
	// Otherwise nil leaves the audience to the caller's own token
	// verification, which must then accept only tokens issued for this
	// Credential Issuer itself.
	Audience []string
}

// ClientIdentity is who AuthorizedRequest's caller resolved the access
// token's client identity to be: KnownClientID, or NoClientIdentity{}
// to explicitly decline. See AuthorizedRequest.ClientIdentity's own
// doc comment.
type ClientIdentity interface {
	isClientIdentity()
}

// KnownClientID is the access token's own subject/client_id. Set this
// from your own access-token verification.
type KnownClientID string

func (KnownClientID) isClientIdentity() {}

// NoClientIdentity explicitly declines to bind requests to a client
// identity — for a deployment whose access tokens genuinely never
// carry a subject/client_id. Every one of KnownClientID's bindings
// (jwt proof "iss" check, notification_id binding, deferred
// transaction client check — see AuthorizedRequest.ClientIdentity's
// own doc comment) is silently skipped for every request using this
// value, not just the one that happens not to exercise a given check.
type NoClientIdentity struct{}

func (NoClientIdentity) isClientIdentity() {}

// ClientID resolves ClientIdentity to a comparison string: the
// KnownClientID's own value, or "" for NoClientIdentity (also ""
// if ClientIdentity is nil/invalid, but every public method that
// consumes it calls requireClientIdentityDecision first to reject
// that case — see that function's own doc comment).
func (auth AuthorizedRequest) ClientID() string {
	if v, ok := auth.ClientIdentity.(KnownClientID); ok {
		return string(v)
	}
	return ""
}

// requireClientIdentityDecision rejects auth if ClientIdentity wasn't
// explicitly set to KnownClientID or NoClientIdentity{} — see
// AuthorizedRequest.ClientIdentity's own doc comment for what a nil
// ClientIdentity would otherwise silently disable. Called
// unconditionally by every public method that consumes
// AuthorizedRequest.ClientIdentity, regardless of whether the specific
// request at hand would actually exercise one of those checks (e.g. a
// jwt proof that happens not to set "iss") — a deployment's decision
// to track client identity or not is made once, not re-derived per
// request from content an attacker partly controls.
func requireClientIdentityDecision(auth AuthorizedRequest) error {
	switch auth.ClientIdentity.(type) {
	case KnownClientID, NoClientIdentity:
		return nil
	default:
		return fmt.Errorf("issuer: authorized_request.client_identity is required; set it to issuer.KnownClientID(...) or issuer.NoClientIdentity{} to acknowledge this deployment doesn't bind requests to a client")
	}
}

// checkAuthorized is what every public method consuming an
// AuthorizedRequest checks first: its ClientIdentity was decided
// (requireClientIdentityDecision), and its Audience, when known, names
// this Credential Issuer (AuthorizedRequest.Audience), and is known
// under AssuranceProduction.
func (iss *Issuer) checkAuthorized(auth AuthorizedRequest) error {
	if err := requireClientIdentityDecision(auth); err != nil {
		return err
	}
	if iss.authorizationServerID(auth.AuthorizationServer) == "" {
		return newError(ErrorInvalidToken, 401, "the access token must identify a configured Authorization Server", nil)
	}
	if auth.Audience == nil {
		if iss.cfg.Assurance == AssuranceProduction {
			return fmt.Errorf("issuer: authorized_request.audience is required under AssuranceProduction: set it to the access token's audience, as issuer/fapiresource does")
		}
		return nil
	}
	if iss.acceptsAudience(auth.Audience) {
		return nil
	}
	return newError(ErrorInvalidToken, 401,
		"the access token wasn't issued for this Credential Issuer: its audience doesn't name it", nil)
}

// acceptsAudience reports whether audience names Config.Issuer or one
// of Config.AcceptedAccessTokenAudiences.
func (iss *Issuer) acceptsAudience(audience []string) bool {
	if slices.Contains(audience, iss.cfg.Issuer.String()) {
		return true
	}
	return slices.ContainsFunc(iss.cfg.AcceptedAccessTokenAudiences, func(u fapi.URL) bool {
		return slices.Contains(audience, u.String())
	})
}

// CredentialRequest is a Credential Request (§8.2).
//
// Only the jwt and attestation proof types are supported (di_vp needs W3C VCDM,
// which this repo doesn't implement). A jwt proof's key_attestation
// header is verified when Dependencies.AttestationVerifier is set,
// which a proof type with key_attestations_required requires; an
// issuer without one ignores the header and binds the proof's own key,
// as without one (OpenID4VCI 1.0 Appendix D has an Issuer announce the
// need to evaluate key attestations through its metadata;
// SPECIFICATIONS.md's "Known leniencies" records this). A jwt proof's own binding key may
// be conveyed as jwk (always available), or as kid/x5c when
// Dependencies.ProofBindingKeys is configured — this package takes no
// position on how kid/x5c actually resolve to a trusted key (DID
// resolution, certificate-chain validation, ...); see
// ProofBindingKeyResolver's own doc comment. Request and response
// encryption (§10) are supported via the separate
// DecryptRequestBody/EncryptResponseBody — see their own doc comments
// and ResponseEncryption/RequestWasEncrypted below for how a caller
// wires them in; RequestCredential itself enforces §8.2's "Credential
// Request encryption MUST be used if the credential_response_encryption
// parameter is included", and the encryption_required this issuer's
// RequestEncryption and ResponseEncryption declare. RequestCredential
// issues immediately unless Defer is set, when it starts a deferred
// transaction (§9) that IssueDeferredCredential or
// DenyDeferredCredential resolves and RequestDeferredCredential
// answers. A CredentialConfiguration with no
// ProofTypesSupported at all (an unbound credential, §14.2) isn't
// supported either, since credential/mdoc's Claims.DeviceKey is
// unconditionally required — there is no way to satisfy "no binding"
// for that format today.
type CredentialRequest struct {
	// CredentialConfigurationID selects a key in
	// Config.CredentialConfigurationsSupported directly, checked against
	// AuthorizedRequest.Scopes (§8.2). REQUIRED unless CredentialIdentifier
	// is present instead — exactly one of the two must be set.
	CredentialConfigurationID string

	// CredentialIdentifier is §8.2's own alternative to
	// CredentialConfigurationID: an opaque value naming one entry of
	// AuthorizedRequest.AuthorizationDetails' own CredentialIdentifiers,
	// which is what actually determines the CredentialConfiguration
	// used — REQUIRED exactly when AuthorizedRequest.AuthorizationDetails
	// carries a matching entry (an authorization_details-based grant,
	// RFC 9396), and MUST NOT be present otherwise (§8.2's own MUST on
	// both directions). Unrecognized (not present in any
	// AuthorizationDetails entry's own CredentialIdentifiers) fails with
	// ErrorUnknownCredentialIdentifier.
	CredentialIdentifier string

	// ResolvedConfigurationID is the key of the
	// CredentialConfigurationsSupported entry the request resolves to,
	// through CredentialConfigurationID or, for CredentialIdentifier, the
	// token's authorization_details. CredentialHandler sets it before
	// Prepare, so Prepare builds the claims of the configuration the
	// token authorized; it's ignored on input. A direct caller of
	// RequestCredential finds it with ResolveCredentialConfiguration.
	ResolvedConfigurationID string

	// AuthorizedClaims are the claims the access token's authorization
	// detail for the request asks for (its "claims", §5.1.1, Appendix
	// B.1), nil when it names none, or the token grants the
	// configuration by scope: then every claim is asked for.
	// CredentialHandler sets it before Prepare, with
	// ResolvedConfigurationID; it's ignored on input. Prepare should
	// issue only these, and the claims the Credential always carries,
	// rather than the whole dataset. Nothing else narrows issuance to
	// them: the Issuer issues what Prepare sets.
	// NarrowToAuthorizedClaims narrows claims Prepare built from the
	// whole dataset. A direct caller of RequestCredential finds them
	// with ResolveAuthorizedClaims.
	//
	// Their paths are checked for form alone — each a claims path
	// pointer, none described twice, by
	// oid4vci.AuthorizationDetailRARDefinition at the Authorization
	// Server or, for a pre-authorized code, by the issuer's Token
	// Endpoint — never against the configuration's
	// credential_metadata: the Wallet chose them, and they may name
	// claims the configuration doesn't describe, or select array
	// elements or members it doesn't have. Match each against the claims
	// you know and leave out what matches none, rather than taking a
	// path as a claim to look up or issue. They only narrow what's
	// issued: a path matching nothing selects nothing, so it never
	// widens issuance beyond what nil (every claim) would give.
	AuthorizedClaims []oid4vci.ClaimsDescription

	// Proofs is §8.2's own "proofs" parameter: exactly one proof type
	// (a key in this map, either oid4vci.ProofTypeJWT or
	// oid4vci.ProofTypeAttestation) mapped to a non-empty array of raw
	// proof values. One Credential is
	// issued per resolved binding key — a jwt proof contributes exactly
	// one key each; an attestation proof contributes one key per entry
	// in its own attested_keys claim (Appendix F.3's own "SHOULD issue a
	// Credential for each cryptographic public key" guidance) — this is
	// what makes a multi-entry array (or a multi-key attestation) a
	// batch issuance request.
	Proofs map[string][]string

	// SDJWTClaims is the caller-supplied credential content — REQUIRED,
	// and used, exactly when the requested CredentialConfiguration's
	// Format is credential/sdjwtvc.CredentialFormat. This package has no
	// user database of its own; resolving what data belongs in the
	// credential is the caller's job, the same division
	// credential/sdjwtvc.Verify itself draws for key resolution. Leave
	// CNF unset — RequestCredential overwrites it per issued instance,
	// once per resolved binding key. Every Credential of a batch is
	// built from these; set anything that must differ between them —
	// a Status reference, in particular — in PerCredential.
	SDJWTClaims *sdjwtvc.Claims

	// MdocClaims is SDJWTClaims' mso_mdoc counterpart. Leave DeviceKey
	// unset — RequestCredential overwrites it per issued instance. Set
	// Signed, ValidFrom and ValidUntil with mdoc.RoundedValidity, as
	// sdjwtvc.RoundedExp for an SD-JWT VC's exp, so the MSO's validity
	// doesn't date each issuance to the second.
	MdocClaims *mdoc.Claims

	// PerCredential, if set, is called once for each Credential
	// RequestCredential issues, in batch order, to vary what each one
	// carries: for every Credential of the batch before the first is
	// signed (since v0.69.0; before, it ran between signings). A batch's Credentials (one per binding key) are
	// otherwise all built from the same SDJWTClaims or MdocClaims, so a
	// value there repeats across the batch. For a status reference that
	// breaks HAIP 1.0 §6.1 ("Each Credential MUST have its own unique,
	// unpredictable status list index") and links the batch's
	// Credentials, defeating why a Wallet asks for a batch: set Status
	// (or an mdoc's IdentifierList) here instead. RequestCredential
	// refuses a batch in which two Credentials would carry the same
	// status reference. An error fails the request.
	PerCredential func(ctx context.Context, instance *CredentialInstance) error

	// PerBatch, if set, is called once with every Credential
	// RequestCredential issues, in batch order, after PerCredential and
	// before any is signed: what PerCredential does one Credential at a
	// time, for the whole batch at once. Set a batch's status references
	// here from one statuslist.Allocator.AllocateN, which reserves them
	// in one store round trip rather than one Allocate per Credential.
	// The same checks follow it as follow PerCredential. An error fails
	// the request.
	PerBatch func(ctx context.Context, batch []*CredentialInstance) error

	// NotificationReference is an optional, issuer-assigned handle for this
	// immediate issuance or batch. CredentialHandler's Prepare may set it.
	// When the issuer publishes a Notification Endpoint, it stores this
	// value in NotificationRecord.Reference alongside the notification_id
	// it sends to the wallet. The reference stays private to the issuer.
	// For deferred issuance, set DeferredIssuance.NotificationReference
	// when issuing the credentials.
	NotificationReference string `json:"-"`

	// Defer, if set, defers issuance (§9): RequestCredential checks the
	// request and its proofs as usual, consuming the nonce, but instead
	// of issuing it saves a DeferredTransactionRecord holding the
	// configuration and the proofs' binding keys, and returns a
	// CredentialResponse with its TransactionID and Interval — sent as
	// HTTP 202. SDJWTClaims/MdocClaims/PerCredential/PerBatch are then unused:
	// IssueDeferredCredential takes them when the deployment is ready.
	// Requires Endpoints.DeferredCredential, and AuthorizedRequest.Subject
	// to bind the transaction to. If the Credential Response then can't
	// be sent, deny the transaction (DenyDeferredCredential) so nothing
	// is issued that no Wallet can collect; CredentialHandler does.
	Defer *Deferral

	// ResponseEncryption is this request's own optional
	// "credential_response_encryption" object (§8.2) — set this from
	// the decrypted request body's own JSON, the same as every other
	// field here. Nil means the Credential Response isn't encrypted;
	// pass whatever RequestCredential doesn't reject on to
	// EncryptResponseBody afterward.
	ResponseEncryption *ResponseEncryptionRequest

	// RequestWasEncrypted reports whether this Credential Request
	// itself arrived as a JWE (§10) — set this from
	// DecryptRequestBody's own second return value.
	// RequestCredential rejects ResponseEncryption being set unless
	// this is also true (§8.2-18).
	RequestWasEncrypted bool
}

// CredentialInstance is one Credential of a batch — possibly of one — as
// CredentialRequest.PerCredential and PerBatch see it, before it's
// issued.
type CredentialInstance struct {
	// Index is its position in the batch, from 0.
	Index int

	// BindingKey is the Wallet key it will be bound to.
	BindingKey crypto.PublicKey

	keyAttestation *KeyAttestationEvidence

	// SDJWTClaims or MdocClaims — whichever the requested format uses;
	// the other is nil — is this Credential's own copy of the
	// CredentialRequest's claims. Assign its fields (Status, Exp, …) to
	// change this Credential alone. Its maps (Additional, NameSpaces)
	// are still shared with the rest of the batch: replace one rather
	// than modify it in place. A validity changed here should stay
	// rounded too (sdjwtvc.RoundedExp, mdoc.RoundedValidity).
	SDJWTClaims *sdjwtvc.Claims
	MdocClaims  *mdoc.Claims
}

// KeyAttestation returns a snapshot of the verified Appendix D.1 attestation
// for BindingKey, or nil for an unattested key. Each call returns an independent
// copy, including to batch hooks and after deferred re-verification.
func (c CredentialInstance) KeyAttestation() *KeyAttestationEvidence {
	if c.keyAttestation == nil {
		return nil
	}
	view := *c.keyAttestation
	view.KeyStorage = slices.Clone(view.KeyStorage)
	view.UserAuthentication = slices.Clone(view.UserAuthentication)
	return &view
}

// KeyAttestationEvidence contains the verified facts relevant to one
// credential's binding key. Certification is the attester's assertion;
// the application must decide whether its value meets ecosystem policy.
type KeyAttestationEvidence struct {
	Issuer string
	// SignerThumbprint identifies the actual verification key (RFC 7638, SHA-256).
	SignerThumbprint string
	IssuedAt         time.Time
	// ExpiresAt is zero if the attestation carries no expiry. An ecosystem
	// may cap SDJWTClaims.Exp or MdocClaims.ValidUntil at this time.
	ExpiresAt          time.Time
	KeyStorage         []attestation.AttackPotentialResistance
	UserAuthentication []attestation.AttackPotentialResistance
	Certification      string
}

func (v *VerifiedKeyAttestation) evidence() (*KeyAttestationEvidence, error) {
	if v == nil {
		return nil, nil
	}
	digest, err := jwk.Thumbprint(v.SignerKey)
	if err != nil {
		return nil, fmt.Errorf("issuer: key attestation signer thumbprint: %w", err)
	}
	c := v.Claims
	out := &KeyAttestationEvidence{
		Issuer: c.Issuer, SignerThumbprint: base64.RawURLEncoding.EncodeToString(digest),
		IssuedAt: c.IssuedAt, KeyStorage: c.KeyStorage,
		UserAuthentication: c.UserAuthentication, Certification: c.Certification,
	}
	if c.ExpiresAt != nil {
		out.ExpiresAt = *c.ExpiresAt
	}
	return out, nil
}

// resolvedKey is one Wallet-supplied binding key extracted from a
// Credential Request's proofs, ready to bind one issued Credential
// instance to. JWKRaw is always populated: Public re-encoded as a JWK
// with its public members only (publicJWK), never the Wallet's own
// bytes, whether the key came from a jwt proof's "jwk" header, a
// kid/x5c resolution, or an attestation's attested_keys.
// KeyAttestation is the compact Key Attestation JWT that attested the
// key, "" for a key no attestation vouched for: a deferral keeps it so
// IssueDeferredCredential can check it again.
type resolvedKey struct {
	Public              crypto.PublicKey
	JWKRaw              json.RawMessage
	KeyAttestation      string
	verifiedAttestation *VerifiedKeyAttestation

	// ProofKeyHeader is the JOSE header, in JSON, of the jwt proof that
	// conveyed this key by kid or x5c, resolved through
	// Dependencies.ProofBindingKeys; nil for a key conveyed otherwise.
	ProofKeyHeader json.RawMessage
}

// RequestCredential implements the Credential Endpoint (§8): it
// resolves the requested CredentialConfiguration — via
// req.CredentialConfigurationID checked against auth's granted scope,
// or via req.CredentialIdentifier resolved against auth's own
// AuthorizationDetails, whichever req uses (see resolveCredentialConfiguration) —
// checks the proofs parameter's own array size against
// Config.BatchCredentialIssuance (see checkBatchSize), verifies every
// key proof in req.Proofs (consuming this issuer's own c_nonce once
// per request, not once per proof — see NonceStore's own doc comment),
// and issues one Credential per resolved binding key by dispatching
// into credential/sdjwtvc.Issue or credential/mdoc.Issue. See
// CredentialRequest's own doc comment for what's out of scope.
func (iss *Issuer) RequestCredential(ctx context.Context, auth AuthorizedRequest, req CredentialRequest) (oid4vci.CredentialResponse, error) {
	return iss.requestCredentialAudited(ctx, auth, req, nil)
}

// preparer fills in what to issue for a checked Credential Request —
// CredentialHandlerConfig.Prepare, for CredentialHandler: its claims,
// PerCredential or Defer, given its ResolvedConfigurationID.
type preparer func(ctx context.Context, req *CredentialRequest) error

// requestCredentialAudited is RequestCredential, calling prepare, if
// not nil, once req is authorized and its proofs verified.
func (iss *Issuer) requestCredentialAudited(ctx context.Context, auth AuthorizedRequest, req CredentialRequest, prepare preparer) (oid4vci.CredentialResponse, error) {
	resp, err := iss.requestCredential(ctx, auth, req, prepare)
	iss.audit(ctx, AuditEventRequestCredential, auth.ClientID(), err)
	return resp, err
}

func (iss *Issuer) requestCredential(ctx context.Context, auth AuthorizedRequest, req CredentialRequest, prepare preparer) (oid4vci.CredentialResponse, error) {
	if err := iss.checkCredentialRequestTransport(auth, req); err != nil {
		return oid4vci.CredentialResponse{}, err
	}
	configID, cc, err := iss.resolveCredentialConfiguration(auth, req)
	if err != nil {
		return oid4vci.CredentialResponse{}, err
	}
	// The identifier configID was resolved from, before prepare could
	// change req: a deferred transaction stays bound to it.
	identifier := req.CredentialIdentifier
	if err := iss.requireDeferral(auth, req.Defer); err != nil {
		return oid4vci.CredentialResponse{}, err
	}

	if err := iss.checkCredentialSigner(cc); err != nil {
		return oid4vci.CredentialResponse{}, err
	}
	proofType, keys, err := iss.requestProofKeys(ctx, auth, req, cc)
	if err != nil {
		return oid4vci.CredentialResponse{}, err
	}
	if prepare != nil {
		if err := iss.runPrepare(ctx, auth, &req, configID, prepare); err != nil {
			return oid4vci.CredentialResponse{}, err
		}
	}
	if req.Defer != nil {
		return iss.startDeferral(ctx, auth, configID, identifier, proofType, keys, *req.Defer)
	}

	credentials, err := iss.issueBatch(ctx, cc, req, keys)
	if err != nil {
		return oid4vci.CredentialResponse{}, err
	}
	notificationID, err := iss.notificationIDFor(ctx, NotificationRecord{
		AuthorizationServer: auth.AuthorizationServer, ClientID: auth.ClientID(),
		Subject: auth.Subject, Reference: req.NotificationReference,
	})
	if err != nil {
		return oid4vci.CredentialResponse{}, fmt.Errorf("issuer: request credential: %w", err)
	}
	return oid4vci.CredentialResponse{Credentials: credentials, NotificationID: notificationID}, nil
}

// checkCredentialRequestTransport checks what comes before the request
// itself: auth's client identity was decided and its audience names
// this issuer, and req's request and
// response encryption meet this issuer's requirements.
func (iss *Issuer) checkCredentialRequestTransport(auth AuthorizedRequest, req CredentialRequest) error {
	if err := iss.checkAuthorized(auth); err != nil {
		return err
	}
	if err := iss.requireRequestEncryption(req.RequestWasEncrypted, req.ResponseEncryption != nil); err != nil {
		return err
	}
	return iss.requireResponseEncryption(req.ResponseEncryption)
}

// requestProofKeys checks req's proofs against cc — one proof type, the
// batch size, a proof type cc supports — and verifies them, returning
// the proof type and the binding keys they establish.
func (iss *Issuer) requestProofKeys(ctx context.Context, auth AuthorizedRequest, req CredentialRequest, cc CredentialConfiguration) (string, []resolvedKey, error) {
	proofType, values, err := singleProofType(req.Proofs, cc)
	if err != nil {
		return "", nil, err
	}
	if err := iss.checkBatchSize(values); err != nil {
		return "", nil, err
	}
	ptc, ok := cc.ProofTypesSupported[proofType]
	if !ok {
		// An unsupported parameter value (§8.3.1.2), not an invalid proof.
		return "", nil, newError(ErrorInvalidCredentialRequest, 400,
			fmt.Sprintf("proof type %q is not supported for this credential_configuration_id", proofType), nil)
	}
	keys, err := iss.resolveProofKeys(ctx, auth, proofType, values, ptc, bindingKeyAlgs(cc, proofType))
	if err != nil {
		return "", nil, err
	}
	return proofType, keys, nil
}

// runPrepare calls prepare for a checked req of configuration configID,
// and checks again that this issuer can defer it if prepare deferred
// it.
func (iss *Issuer) runPrepare(ctx context.Context, auth AuthorizedRequest, req *CredentialRequest, configID string, prepare preparer) error {
	req.ResolvedConfigurationID = configID
	req.AuthorizedClaims = iss.authorizedClaims(auth, *req, configID)
	if err := prepare(ctx, req); err != nil {
		return err
	}
	return iss.requireDeferral(auth, req.Defer)
}

// notificationIDFor binds a notification_id to the original authorization
// when the Issuer publishes a Notification Endpoint.
func (iss *Issuer) notificationIDFor(ctx context.Context, record NotificationRecord) (string, error) {
	if iss.cfg.Endpoints.Notification.IsZero() {
		return "", nil
	}
	return iss.issueNotificationID(ctx, record)
}

// maxBatchSize returns this issuer's own effective batch_size ceiling
// (§12.2.4) — Config.BatchCredentialIssuance's own doc comment reads
// §12.2.4's "the presence of this parameter means the issuer supports
// more than one key proof" as implying absence means exactly one, so
// nil caps at 1, not unlimited. Shared by checkBatchSize (the proofs
// parameter's own array size) and resolveAttestationProofKeys (the
// resolved-key count an attestation's own attested_keys fan-out can
// produce independently of that array size) — both are real bounds on
// how many Credentials/signing operations one request can force this
// issuer to perform, so both enforce the identical ceiling.
func (iss *Issuer) maxBatchSize() int {
	if b := iss.cfg.BatchCredentialIssuance; b != nil {
		return b.BatchSize
	}
	return 1
}

// checkBatchSize enforces §12.2.4's own "batch_size" as an actual cap
// on the proofs parameter's own array size (values, from
// singleProofType). This alone doesn't bound the number of Credentials
// ultimately issued when the proof type is attestation — see
// resolveAttestationProofKeys's own doc comment for the second,
// independent cap attested_keys' own fan-out needs.
func (iss *Issuer) checkBatchSize(values []string) error {
	maxBatchSize := iss.maxBatchSize()
	if len(values) > maxBatchSize {
		return newError(ErrorInvalidProof, 400,
			fmt.Sprintf("proofs array has %d entries, which exceeds this issuer's own batch_size (%d)", len(values), maxBatchSize), nil)
	}
	return nil
}

// resolveCredentialConfiguration implements §8.2's own two mutually
// exclusive ways a Credential Request identifies which
// CredentialConfiguration it wants: exactly one of
// req.CredentialConfigurationID/req.CredentialIdentifier must be set —
// the former checked against auth.Scopes directly, the latter resolved
// against auth.AuthorizationDetails first (resolveCredentialIdentifier),
// which then names the CredentialConfiguration without any further
// Scopes check, since the matched authorization detail is itself the
// grant.
func (iss *Issuer) resolveCredentialConfiguration(auth AuthorizedRequest, req CredentialRequest) (string, CredentialConfiguration, error) {
	switch {
	case req.CredentialIdentifier != "" && req.CredentialConfigurationID != "":
		return "", CredentialConfiguration{}, newError(ErrorInvalidCredentialRequest, 400,
			"credential_identifier and credential_configuration_id must not both be present", nil)

	case req.CredentialIdentifier != "":
		configID, err := iss.resolveCredentialIdentifier(auth.AuthorizationDetails, req.CredentialIdentifier)
		if err != nil {
			return "", CredentialConfiguration{}, err
		}
		cc, ok := iss.cfg.CredentialConfigurationsSupported[configID]
		if !ok {
			return "", CredentialConfiguration{}, newError(ErrorUnknownCredentialConfig, 400,
				"the credential_configuration_id authorized for this credential_identifier is not supported", nil)
		}
		return configID, cc, nil

	case req.CredentialConfigurationID != "":
		cc, ok := iss.cfg.CredentialConfigurationsSupported[req.CredentialConfigurationID]
		if !ok {
			return "", CredentialConfiguration{}, newError(ErrorUnknownCredentialConfig, 400, "unknown credential_configuration_id", nil)
		}
		if err := iss.authorizeCredentialConfigurationID(auth, req.CredentialConfigurationID, cc); err != nil {
			return "", CredentialConfiguration{}, err
		}
		return req.CredentialConfigurationID, cc, nil

	default:
		return "", CredentialConfiguration{}, newError(ErrorInvalidCredentialRequest, 400,
			"exactly one of credential_configuration_id or credential_identifier is required", nil)
	}
}

// credentialDetail reports whether d is an "openid_credential"
// authorization detail for this Credential Issuer: one whose locations
// include its identifier (§5.1.1, RFC 9396 §2.2). A detail meant for
// another location grants nothing here. One without locations does
// only when this issuer lists no authorization_servers: with them,
// §5.1.1 and §6.2 say locations "MUST be set to the Credential Issuer
// Identifier", and an Authorization Server they share would otherwise
// grant one issuer's configuration at every issuer with a configuration
// of that ID.
func (iss *Issuer) credentialDetail(d oid4vci.AuthorizationDetail) bool {
	return detailForIssuer(d, iss.cfg.Issuer.String(), len(iss.cfg.AuthorizationServers) > 0)
}

// detailForIssuer is credentialDetail for the Credential Issuer
// identified by issuerID, which lists authorization_servers when
// listsAuthorizationServers.
func detailForIssuer(d oid4vci.AuthorizationDetail, issuerID string, listsAuthorizationServers bool) bool {
	if d.Type != oid4vci.AuthorizationDetailsTypeOpenIDCredential {
		return false
	}
	if len(d.Locations) == 0 {
		return !listsAuthorizationServers
	}
	return slices.Contains(d.Locations, issuerID)
}

// authorizeCredentialConfigurationID checks the access token grants
// credential_configuration_id id: either an "openid_credential"
// authorization detail for this issuer names it, or the token carries
// cc's scope. A configuration without a scope is therefore only ever
// granted through authorization_details — never by default. When any
// of the token's authorization details for id carries
// credential_identifiers, the Wallet MUST use one of those instead
// (§8.2: credential_configuration_id "MUST NOT be used otherwise"),
// whatever order the details come in and whatever else grants id.
func (iss *Issuer) authorizeCredentialConfigurationID(auth AuthorizedRequest, id string, cc CredentialConfiguration) error {
	detailed := false
	for _, d := range auth.AuthorizationDetails {
		if !iss.credentialDetail(d) || d.CredentialConfigurationID != id {
			continue
		}
		if len(d.CredentialIdentifiers) > 0 {
			return newError(ErrorInvalidCredentialRequest, 400,
				"the access token grants this credential_configuration_id through credential_identifiers: use credential_identifier", nil)
		}
		detailed = true
	}
	if detailed || cc.Scope != "" && slices.Contains(auth.Scopes, cc.Scope) {
		return nil
	}
	return newError(ErrorInsufficientScope, 403,
		"access token does not authorize this credential_configuration_id (by its scope or an authorization_details entry)", nil)
}

// resolveCredentialIdentifier finds identifier among the
// CredentialIdentifiers of every "openid_credential" entry for this
// issuer in details (RFC 9396 §5.1.1/§6.2; credentialDetail), returning
// that entry's own CredentialConfigurationID — entries of any other
// Type are ignored, matching §5.1.1's own tolerance for coexisting
// authorization details types. No match (including details being
// empty — a credential_identifier presented against an access token
// that never carried one) fails with ErrorUnknownCredentialIdentifier
// (§8.3.1.2's own "Requested Credential identifier is unknown").
func (iss *Issuer) resolveCredentialIdentifier(details []oid4vci.AuthorizationDetail, identifier string) (string, error) {
	for _, d := range details {
		if !iss.credentialDetail(d) {
			continue
		}
		if slices.Contains(d.CredentialIdentifiers, identifier) {
			return d.CredentialConfigurationID, nil
		}
	}
	return "", newError(ErrorUnknownCredentialIdentifier, 400, "credential_identifier is not authorized for this access token", nil)
}

func singleProofType(proofs map[string][]string, cc CredentialConfiguration) (proofType string, values []string, err error) {
	if len(cc.ProofTypesSupported) == 0 {
		return "", nil, newError(ErrorInvalidCredentialRequest, 400,
			"this credential_configuration_id requires no cryptographic binding, which is not supported", nil)
	}
	// A missing proofs is invalid_proof; a malformed one is
	// invalid_credential_request (§8.3.1.2).
	switch {
	case len(proofs) == 0:
		return "", nil, newError(ErrorInvalidProof, 400, "proofs is required", nil)
	case len(proofs) > 1:
		return "", nil, newError(ErrorInvalidCredentialRequest, 400, "proofs must contain exactly one proof type", nil)
	}
	for pt, v := range proofs {
		if len(v) == 0 {
			return "", nil, newError(ErrorInvalidCredentialRequest, 400, "proofs value must be a non-empty array", nil)
		}
		proofType, values = pt, v
	}
	return proofType, values, nil
}

// resolveProofKeys verifies values, proofs of proofType configured by
// ptc, and returns the binding keys they establish. keyAlgs are the
// algorithms a key a key attestation attests may be of
// (bindingKeyAlgs).
func (iss *Issuer) resolveProofKeys(
	ctx context.Context, auth AuthorizedRequest, proofType string, values []string, ptc oid4vci.ProofTypeConfiguration, keyAlgs []string,
) ([]resolvedKey, error) {
	var keys []resolvedKey
	var err error
	switch proofType {
	case oid4vci.ProofTypeJWT:
		keys, err = iss.resolveJWTProofKeys(ctx, auth, values, ptc, keyAlgs)
	case oid4vci.ProofTypeAttestation:
		keys, err = iss.resolveAttestationProofKeys(ctx, values, ptc, keyAlgs)
	default:
		// Unreachable through a configuration New accepted, which
		// advertises only the two above (validateBindingAndProofTypes);
		// kept as defence in depth.
		return nil, newError(ErrorInvalidProof, 400, fmt.Sprintf("proof type %q is not supported", proofType), nil)
	}
	if err != nil {
		return nil, err
	}
	return keys, checkDistinctKeys(keys)
}

// checkDistinctKeys refuses a batch that proves one key twice: "Each key
// provided by the Wallet is used to bind to, at most, one Credential"
// (OpenID4VCI §8.3), or the batch's copies, meant to be unlinkable,
// would share a holder key.
func checkDistinctKeys(keys []resolvedKey) error {
	for i := range keys {
		for j := range i {
			if certchain.SameKey(keys[i].Public, keys[j].Public) {
				return newError(ErrorInvalidProof, 400, fmt.Sprintf("proofs %d and %d are for the same key: each key binds at most one credential", j, i), nil)
			}
		}
	}
	return nil
}

// checkCredentialSigner checks the credential signing chain before consuming
// a proof nonce or beginning deferred issuance. The signer is checked again
// after deployment callbacks, immediately before signing each credential.
func (iss *Issuer) checkCredentialSigner(cc CredentialConfiguration) error {
	return iss.deps.checkCredentialCertificate(cc.Format, iss.deps.Clock.Now())
}

// issueBatch issues one Credential per key, each from its own copy of
// req's claims as req.PerCredential left it, refusing a batch in which
// two would carry the same status reference.
func (iss *Issuer) issueBatch(ctx context.Context, cc CredentialConfiguration, req CredentialRequest, keys []resolvedKey) ([]oid4vci.IssuedCredential, error) {
	instances, err := buildInstances(ctx, cc, req, keys)
	if err != nil {
		return nil, err
	}
	credentials := make([]oid4vci.IssuedCredential, 0, len(keys))
	statusRefs := make(map[string]int, len(keys))
	for i, instance := range instances {
		if err := checkBatchInstance(cc, i, instance, statusRefs); err != nil {
			return nil, err
		}
		credential, err := iss.issueInstance(cc, instance, keys[i])
		if err != nil {
			// The signer's failure, or claims the deployment built that
			// can't be signed: a server error the Wallet may retry, not
			// credential_request_denied, which it SHOULD treat as
			// unrecoverable (§8.3.1.2).
			return nil, fmt.Errorf("issuer: credential issuance failed: %w", err)
		}
		credentials = append(credentials, oid4vci.IssuedCredential{Credential: credential})
	}
	// The signer or the random source can take the batch past certificate
	// expiry after the final pre-sign check.
	if err := iss.checkCredentialSigner(cc); err != nil {
		return nil, fmt.Errorf("issuer: credential issuance failed: %w", err)
	}
	return credentials, nil
}

// buildInstances builds one CredentialInstance per binding key from
// req's claims, and lets req.PerCredential, then req.PerBatch, complete
// them.
func buildInstances(ctx context.Context, cc CredentialConfiguration, req CredentialRequest, keys []resolvedKey) ([]CredentialInstance, error) {
	instances := make([]CredentialInstance, len(keys))
	for i, key := range keys {
		instance, err := newCredentialInstance(cc, req, i, key)
		if err != nil {
			return nil, newError(ErrorCredentialRequestDenied, 400, "credential issuance failed", err)
		}
		if req.PerCredential != nil {
			if err := req.PerCredential(ctx, &instance); err != nil {
				return nil, fmt.Errorf("issuer: request credential: per-credential claims: %w", err)
			}
		}
		instances[i] = instance
	}
	if err := runPerBatch(ctx, req, instances); err != nil {
		return nil, err
	}
	return instances, nil
}

// runPerBatch lets req.PerBatch, if set, complete instances together.
func runPerBatch(ctx context.Context, req CredentialRequest, instances []CredentialInstance) error {
	if req.PerBatch == nil {
		return nil
	}
	batch := make([]*CredentialInstance, len(instances))
	for i := range instances {
		batch[i] = &instances[i]
	}
	if err := req.PerBatch(ctx, batch); err != nil {
		return fmt.Errorf("issuer: request credential: per-batch claims: %w", err)
	}
	return nil
}

// checkBatchInstance checks the i-th instance of a batch before it's
// signed: it still has claims of cc's format only, a status reference
// no earlier instance has (statusRefs records them), and cc's type.
func checkBatchInstance(cc CredentialConfiguration, i int, instance CredentialInstance, statusRefs map[string]int) error {
	if (cc.Format == sdjwtvc.CredentialFormat) != (instance.SDJWTClaims != nil) || (cc.Format == mdoc.CredentialFormat) != (instance.MdocClaims != nil) {
		return fmt.Errorf("issuer: request credential: credential %d's claims for format %q were removed or replaced by another format's, in PerCredential or PerBatch", i, cc.Format)
	}
	if ref, ok := instance.statusRef(); ok {
		if first, dup := statusRefs[ref]; dup {
			return fmt.Errorf("issuer: request credential: credentials %d and %d of the batch carry the same status reference; HAIP 1.0 §6.1 requires each its own — set it in CredentialRequest.PerCredential or PerBatch", first, i)
		}
		statusRefs[ref] = i
	}
	if err := checkInstanceType(cc, instance); err != nil {
		return fmt.Errorf("issuer: request credential: %w", err)
	}
	return nil
}

// newCredentialInstance copies the claims cc's format uses for the i-th
// Credential of a batch.
func newCredentialInstance(cc CredentialConfiguration, req CredentialRequest, i int, key resolvedKey) (CredentialInstance, error) {
	evidence, err := key.verifiedAttestation.evidence()
	if err != nil {
		return CredentialInstance{}, err
	}
	instance := CredentialInstance{Index: i, BindingKey: key.Public, keyAttestation: evidence}
	switch cc.Format {
	case sdjwtvc.CredentialFormat:
		if req.SDJWTClaims == nil {
			return CredentialInstance{}, fmt.Errorf("issuer: CredentialRequest.SDJWTClaims is required for format %q", cc.Format)
		}
		claims := *req.SDJWTClaims
		instance.SDJWTClaims = &claims
	case mdoc.CredentialFormat:
		if req.MdocClaims == nil {
			return CredentialInstance{}, fmt.Errorf("issuer: CredentialRequest.MdocClaims is required for format %q", cc.Format)
		}
		claims := *req.MdocClaims
		instance.MdocClaims = &claims
	default:
		return CredentialInstance{}, fmt.Errorf("issuer: format %q is not supported", cc.Format)
	}
	return instance, nil
}

// statusRef is a comparable encoding of the instance's status reference
// — an SD-JWT VC's status claim, or an mdoc's status_list or
// identifier_list — and false if it has none.
func (c CredentialInstance) statusRef() (string, bool) {
	var ref any
	switch {
	case c.SDJWTClaims != nil && len(c.SDJWTClaims.Status) > 0:
		ref = c.SDJWTClaims.Status
	case c.MdocClaims != nil && c.MdocClaims.Status != nil:
		ref = c.MdocClaims.Status
	case c.MdocClaims != nil && c.MdocClaims.IdentifierList != nil:
		ref = c.MdocClaims.IdentifierList
	default:
		return "", false
	}
	// json.Marshal orders map keys, so equal references encode equally.
	encoded, err := json.Marshal(ref)
	if err != nil {
		return fmt.Sprintf("%v", ref), true
	}
	return string(encoded), true
}

// issueInstance issues instance's claims bound to key.
func (iss *Issuer) issueInstance(cc CredentialConfiguration, instance CredentialInstance, key resolvedKey) (string, error) {
	if instance.SDJWTClaims != nil {
		return iss.issueSDJWT(*instance.SDJWTClaims, key, cc.TypeMetadata)
	}
	return iss.issueMdoc(*instance.MdocClaims, key)
}

// issueSDJWT binds claims to key's public key via cnf.jwk (RFC 7800),
// using key.JWKRaw — the key's public members only, so nothing the
// Wallet chose beyond its key ends up in the signed credential. A
// credential Prepare gave no iss names Config.Issuer: a Wallet refuses
// one naming an issuer other than the one it asked, so a credential
// another issuer relays to it as its own isn't stored as that issuer's.
func (iss *Issuer) issueSDJWT(claims sdjwtvc.Claims, key resolvedKey, typeMetadata *sdjwtvc.TypeMetadata) (string, error) {
	var cnfJWK map[string]any
	if err := strictjson.Unmarshal(key.JWKRaw, &cnfJWK); err != nil {
		return "", fmt.Errorf("issuer: unmarshal jwk for cnf: %w", err)
	}
	claims.CNF = map[string]any{"jwk": cnfJWK}
	if claims.Iss == "" {
		claims.Iss = iss.cfg.Issuer.String()
	}

	decoys, err := iss.deps.SDJWTSigner.Decoys.count(iss.deps.Random)
	if err != nil {
		return "", fmt.Errorf("issuer: issue sd-jwt vc: %w", err)
	}
	var nestedDecoys func() (int, error)
	if nested := iss.deps.SDJWTSigner.NestedDecoys; nested != nil {
		nestedDecoys = func() (int, error) { return nested.count(iss.deps.Random) }
	}
	if err := iss.checkPreparedValidity(sdjwtvc.CredentialFormat, claims.Exp); err != nil {
		return "", err
	}
	sdjwt, _, err := sdjwtvc.Issue(iss.deps.SDJWTSigner.Signer, iss.deps.SDJWTSigner.Alg, claims, sdjwtvc.IssueOptions{
		Decoys:              decoys,
		NestedDecoys:        nestedDecoys,
		KeyID:               iss.deps.SDJWTSigner.KeyID,
		IssuerCertificate:   iss.deps.SDJWTSigner.IssuerCertificate,
		IssuerIntermediates: iss.deps.SDJWTSigner.IssuerIntermediates,
		TypeMetadata:        typeMetadata,
	})
	if err != nil {
		return "", fmt.Errorf("issuer: issue sd-jwt vc: %w", err)
	}
	return sdjwt, nil
}

// issueMdoc binds claims to key's public key via DeviceKeyInfo.DeviceKey,
// then encodes the result per Appendix A.2.4: base64url(CBOR(IssuerSigned)).
func (iss *Issuer) issueMdoc(claims mdoc.Claims, key resolvedKey) (string, error) {
	claims.DeviceKey = key.Public
	if err := iss.addMdocDecoys(&claims); err != nil {
		return "", fmt.Errorf("issuer: issue mdoc: %w", err)
	}
	exp := claims.ValidUntil.Unix()
	if err := iss.checkPreparedValidity(mdoc.CredentialFormat, &exp); err != nil {
		return "", err
	}
	signed, err := mdoc.Issue(iss.deps.MdocSigner.Signer, iss.deps.MdocSigner.Alg, claims, mdoc.IssueOptions{
		X5Chain: iss.deps.MdocSigner.X5Chain,
		KeyID:   iss.deps.MdocSigner.KeyID,
	})
	if err != nil {
		return "", fmt.Errorf("issuer: issue mdoc: %w", err)
	}
	wire, err := signed.Marshal()
	if err != nil {
		return "", fmt.Errorf("issuer: marshal IssuerSigned: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(wire), nil
}

// addMdocDecoys adds MdocSigner.Decoys' decoy counts, one drawn for
// each namespace, to claims.Decoys — a copy, as the map may be shared
// with the rest of the batch.
func (iss *Issuer) addMdocDecoys(claims *mdoc.Claims) error {
	d := iss.deps.MdocSigner.Decoys
	if d == nil {
		return nil
	}
	decoys := make(map[string]int, len(claims.NameSpaces))
	for namespace, n := range claims.Decoys {
		decoys[namespace] = n
	}
	for namespace := range claims.NameSpaces {
		n, err := d.count(iss.deps.Random)
		if err != nil {
			return err
		}
		decoys[namespace] += n
	}
	claims.Decoys = decoys
	return nil
}

// jwkHeaderKey extracts the JSON bytes of a jwt proof's "jwk" header
// (Appendix F.1). Only called once resolveProofBindingKey has already
// established header carries exactly one of jwk/kid/x5c and this is
// the jwk case, so header["jwk"]'s own presence is the only thing left
// to check.
func jwkHeaderKey(header map[string]any) (json.RawMessage, error) {
	jwkVal, hasJWK := header["jwk"]
	if !hasJWK {
		return nil, fmt.Errorf("jwk header is required")
	}
	raw, err := json.Marshal(jwkVal)
	if err != nil {
		return nil, fmt.Errorf("marshal jwk header: %w", err)
	}
	return raw, nil
}

// ResolveCredentialConfiguration is the key of the
// CredentialConfigurationsSupported entry req resolves to under auth,
// as RequestCredential resolves it (§8.2), with the same errors: for
// building the claims of the configuration the token authorized.
func (iss *Issuer) ResolveCredentialConfiguration(auth AuthorizedRequest, req CredentialRequest) (string, error) {
	id, _, err := iss.resolveCredentialConfiguration(auth, req)
	return id, err
}

// ResolveAuthorizedClaims is what CredentialHandler sets as
// req.AuthorizedClaims: the claims auth's authorization detail for req
// asks for, nil for every claim. It resolves req as
// ResolveCredentialConfiguration does, with the same errors.
func (iss *Issuer) ResolveAuthorizedClaims(auth AuthorizedRequest, req CredentialRequest) ([]oid4vci.ClaimsDescription, error) {
	id, _, err := iss.resolveCredentialConfiguration(auth, req)
	if err != nil {
		return nil, err
	}
	return iss.authorizedClaims(auth, req, id), nil
}

// authorizedClaims are the claims the authorization details granting
// req, for configuration configID, ask for: those of the detail holding
// req.CredentialIdentifier, or, for a request by
// credential_configuration_id, of every detail for this issuer naming
// configID without credential_identifiers — those with them grant
// their identifiers, never that request. nil, every claim, when one of
// them names none, or none grants it (a scope does).
func (iss *Issuer) authorizedClaims(auth AuthorizedRequest, req CredentialRequest, configID string) []oid4vci.ClaimsDescription {
	var claims []oid4vci.ClaimsDescription
	for _, d := range auth.AuthorizationDetails {
		if !iss.credentialDetail(d) || d.CredentialConfigurationID != configID {
			continue
		}
		if req.CredentialIdentifier != "" && !slices.Contains(d.CredentialIdentifiers, req.CredentialIdentifier) {
			continue
		}
		if req.CredentialIdentifier == "" && len(d.CredentialIdentifiers) > 0 {
			continue
		}
		if len(d.Claims) == 0 {
			return nil
		}
		claims = append(claims, d.Claims...)
	}
	return cloneClaims(claims)
}

// cloneClaims is a copy of claims Prepare can change freely.
func cloneClaims(claims []oid4vci.ClaimsDescription) []oid4vci.ClaimsDescription {
	if claims == nil {
		return nil
	}
	return cloneCredentialMetadata(&oid4vci.CredentialMetadata{Claims: claims}).Claims
}

// checkInstanceType refuses to sign a credential of another type than
// cc's: its claims come from the deployment (Prepare, PerCredential),
// but the token authorized cc (OpenID4VCI §8: "Credentials of the same
// Credential Configuration"). An SD-JWT VC's vct must be cc's, as
// OpenID4VCI A.3.2 has vct designate the Credential's type, and a
// Wallet checks it against the configuration it asked for; an mdoc's
// docType must be cc's. A credential of a derived type listing cc's in
// aka_vcts is a configuration of its own.
func checkInstanceType(cc CredentialConfiguration, instance CredentialInstance) error {
	switch {
	case instance.SDJWTClaims != nil:
		c := instance.SDJWTClaims
		if c.VCT != cc.VCT {
			return fmt.Errorf("the credential's vct %q isn't the configuration's %q", c.VCT, cc.VCT)
		}
		if err := checkStatusClaim(c.Status); err != nil {
			return err
		}
	case instance.MdocClaims != nil:
		if instance.MdocClaims.DocType != cc.DocType {
			return fmt.Errorf("the credential's docType %q isn't the configuration's %q", instance.MdocClaims.DocType, cc.DocType)
		}
	}
	return checkMandatoryClaims(cc, instance)
}

// checkStatusClaim checks the optional HAIP status_list reference (§6.1).
// This issuer publishes HTTPS references that its relying parties can fetch.
func checkStatusClaim(status map[string]any) error {
	if status == nil {
		return nil
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("status claim: %w", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return fmt.Errorf("status claim: %w", err)
	}
	ref, err := statuslist.ParseStatusClaim(decoded)
	if err != nil {
		return fmt.Errorf("status claim: %w", err)
	}
	u, err := fapi.ParseEndpointURL(ref.URI)
	parsed := u.URL()
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("status claim: status_list.uri must be an absolute HTTPS URL without user information or a fragment")
	}
	return nil
}

// checkMandatoryClaims refuses a credential missing a claim cc's
// credential_metadata marks mandatory: "the Credential Issuer will
// always include this claim" (Appendix B.2). An SD-JWT VC's path is
// resolved as its Type Metadata's would be; an mdoc path starts with the namespace and
// data element and can select nested CBOR values (Appendix C.2).
func checkMandatoryClaims(cc CredentialConfiguration, instance CredentialInstance) error {
	if cc.CredentialMetadata == nil {
		return nil
	}
	var mandatory []sdjwtvc.ClaimMetadata
	for _, c := range cc.CredentialMetadata.Claims {
		if c.IsMandatory() {
			mandatory = append(mandatory, sdjwtvc.ClaimMetadata{Path: c.Path, Mandatory: true})
		}
	}
	if len(mandatory) == 0 {
		return nil
	}
	if instance.SDJWTClaims != nil {
		if err := sdjwtvc.CheckTypeMetadata(*instance.SDJWTClaims, sdjwtvc.TypeMetadata{Claims: mandatory}); err != nil {
			return fmt.Errorf("credential_metadata: %w", err)
		}
		return nil
	}
	for _, c := range mandatory {
		if !instance.MdocClaims.HasClaimPath(c.Path) {
			return fmt.Errorf("credential_metadata: claim %v is mandatory, but the credential doesn't include it", c.Path)
		}
	}
	return nil
}
