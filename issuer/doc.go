// Package issuer implements the OID4VCI 1.0 Credential Issuer role
// (the server side): the Nonce Endpoint (§7), Credential Issuer
// Metadata (§12.2), the Credential Endpoint (§8), the Credential Offer
// (§4), the Deferred Credential Endpoint (§9), the Notification
// Endpoint (§11), and the Pre-Authorized Code Flow's own Token
// Request/Response (§6.1/§6.2).
//
// Serve the Credential Endpoint with Issuer.CredentialHandler: it checks
// each request's access token and DPoP proof with an
// AccessTokenVerifier — issuer/fapiresource.New's, sharing the
// Authorization Server's keys through fapigo's resource verifier —
// parses and checks the Credential Request, has its Prepare callback
// decide what to issue for the token's subject, and writes the
// Credential Response, encrypted when asked (see
// ExampleIssuer_CredentialHandler). Call RequestCredential directly
// only where something else serves the endpoint: the caller then
// verifies the access token itself, with the full HTTP request context
// (method, URL, DPoP proof or mTLS certificate) — ordinarily
// fapigo/resource.Verifier.Verify — and adapts its result into
// AuthorizedRequest; resource_verifier.go has that recipe. This
// package never reaches into fapigo's internal packages; see
// ARCHITECTURE.md's "Relationship to FAPIgo" for why that's a hard
// boundary, not a style choice.
//
// Running several replicas in production: DEPLOYING.md in the
// repository is the checklist — sqlstore, Dependencies.NonceKeys,
// statuslist.Allocator and Publisher.Tokens, sweeping, sizing.
// Config.Assurance gates what every deployment needs
// (AssuranceProduction refuses what production must not run with);
// Config.Profile adds a profile's own requirements, haip.IssuerProfile{}
// for HAIP 1.0, under either assurance level — such as the SD-JWT VC
// signing certificate HAIP 1.0 §6.1.1 puts in x5c, which production
// requires too unless Config.AllowUnanchoredSDJWTVC.
// Dependencies.Audit, the audittrail.Recorder the Verifier and the
// Wallet Provider take too, records each operation as an
// audittrail.Event named by its AuditEventType; AssuranceProduction
// requires it.
//
// # Status
//
// The Nonce Endpoint, a Metadata shape covering SD-JWT VC and mso_mdoc
// issuance, the Credential Endpoint (both formats, both the jwt and
// attestation proof types, immediate issuance with batch support),
// Credential Offer construction/dereferencing (§4: both by value and
// by reference), the Deferred Credential Endpoint's own polling
// protocol (§9), and the Notification Endpoint (§11) all exist now.
// See CredentialRequest's own doc comment for exactly what the
// Credential Endpoint doesn't implement yet (di_vp, unbound
// credentials — and note it never defers issuance itself; New refuses
// a Credential Configuration advertising a proof type other than jwt
// and attestation, since the endpoint could only refuse it), and its
// PerCredential and PerBatch hooks for what must differ between a
// batch's Credentials, such as a Token Status List reference; both
// credential_configuration_id- and credential_identifier-based
// requests are supported (§8.2 — see AuthorizedRequest's own
// AuthorizationDetails field for the latter's own authorization
// source); a jwt-type proof's binding key may be conveyed as jwk, or as
// kid/x5c when Dependencies.ProofBindingKeys is configured (see
// ProofBindingKeyResolver's own doc comment).
//
// For a batch with a verified multi-key attestation (HAIP §4.5.1), a
// wallet can send one JWT proof carrying it or repeat it in a proof
// per key. Each proof carrying it must be signed by an attested key.
// Where key attestations are optional, a plain proof can add a distinct
// binding key. This issuer rejects a plain proof for a key the attestation
// already supplies, in either order. Where required, each JWT proof must
// carry its own key_attestation header.
//
// Encrypted Requests and Responses (§10) are supported for both the Credential and Deferred
// Credential Endpoints via DecryptRequestBody/EncryptResponseBody —
// see their own doc comments, and Config.RequestEncryption/
// Config.ResponseEncryption for how an issuer opts in (published in
// Metadata's own credential_request_encryption/credential_response_encryption).
// CreatePreAuthorizedOffer generates the pre-authorized code and stores its
// grant. IssuePreAuthorizedCode accepts a caller-chosen code in development
// and tests. For authorization-code offers, the caller supplies issuer_state
// to CreateCredentialOffer and binds it to the end-user at consent. See
// CredentialRequest.Defer and DeferredTransactionRecord's own doc
// comment for deferring a request (RequestCredential creates the
// transaction; the deployment resolves it with IssueDeferredCredential
// or DenyDeferredCredential). NotificationHandler delegates the reaction to
// each notification event to the application. [Issuer.AuthorizationServerHandlers]
// pairs the issuer with FAPIgo for discovery and token exchange. The application
// supplies login and consent at the authorization endpoint. Register
// oid4vci.IssuerStateExtension for the shared §4.1.1 issuer_state parameter.
// ExchangePreAuthorizedCode is the one grant entirely outside
// fapigo/server's own scope (the same way it's outside
// fapigo/client's own scope on the wallet side) — it's this package's
// own server-side redemption, bound to the DPoP key the Authorization
// Server verified (fapigo/server's VerifyTokenRequestBinding, or
// VerifyTokenRequestDPoP for a redemption without client
// authentication) — see its own doc comment, and the ordering
// guarantee that makes it safe to combine with a single-use
// pre-authorized_code.
// ARCHITECTURE.md
// describes what's still missing elsewhere.
package issuer
