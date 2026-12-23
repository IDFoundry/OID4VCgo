// Package wallet implements the OID4VCI 1.0 Wallet role (the client
// side): resolving a Credential Offer (§4), generating jwt-type and
// attestation-type key proofs (Appendix F.1/F.3), and driving the
// Credential Endpoint (§8), Nonce Endpoint (§7), Deferred Credential
// Endpoint (§9) and Notification Endpoint (§11). It is built on fapigo/client
// for everything OAuth 2.0/FAPI 2.0-level — this package never
// reimplements PAR, DPoP, or client authentication itself; see
// ProtectedResourceClient's own doc comment for the boundary.
//
// This package deliberately doesn't wrap fapigo/client's own
// BeginAuthorization, HandleAuthorizationResponse or ExchangeCode —
// driving the Authorization Code Flow, and turning its result into a
// sender-constrained client via (*client.Client).ProtectedResource, is
// squarely fapigo/client's own public API, the same way issuer never
// wraps fapigo/server's Authorization/Token Endpoints.
// BuildAuthorizationRequest exists only because translating a resolved
// Credential Offer's own authorization_code grant (its issuer_state)
// into that call's own request shape is genuinely OID4VCI-specific
// logic fapigo/client has no reason to know about; calling
// BeginAuthorization itself with the result, and everything after it,
// is on the caller. That includes keeping the SessionHandle
// BeginAuthorization returns with the user agent the Wallet sends to the
// authorization URL, and passing it back as AuthorizationCallback.Session
// when the callback arrives: fapigo/client completes only a callback
// bound to the user agent that began the flow (RFC 9700 §4.7). The
// passport-vdc example's walletapp and webwallet show it with a cookie,
// for a browser and for a loopback redirect URI.
//
// fapigo/client's own defaults already satisfy HAIP 1.0 §4's
// Authorization Code Flow requirements without any override: Profile
// ProfileFAPISecurity always uses PAR and PKCE with S256; its
// SenderConstrain zero value is already SenderConstrainDPoP; and
// client.RecommendedAlgorithms already picks ES256 for
// ClientAuthentication/DPoP, matching HAIP §7's own minimum.
//
// For Wallet Attestation client authentication (HAIP 1.0 §4.4.1),
// obtain a separate Wallet Attestation for each Credential Issuer, even
// when two issuers use the same Authorization Server. Create a fresh
// Client Instance Key and ask the Wallet Provider to attest its public
// key. Configure the FAPIgo client for the selected Authorization Server with
// storage.ClientAuthMethodAttestation, Config.Algorithms.ClientAttestationPoP
// and the matching signer for keys.ClientAttestationPoPSigning. Supply
// the JWT through Dependencies.Attestation. client.StaticAttestation
// can hold it for that issuer until it expires. FAPIgo signs a fresh
// proof of possession for each request to the Authorization Server.
// The [ClientAttestationSource] example shows this setup. The higher-level
// walletflow package obtains a fresh key and attestation for each issuance
// that uses Wallet Attestation. See
// cmd/conformance-issuer's own TestFullFlow_RealClientDrivesAttestationAuth
// for a genuine end-to-end proof — a real fapigo/client wallet
// authenticating this way against a real fapigo/server-based
// Authorization Server and issuer-based Credential Issuer.
//
// The Pre-Authorized Code Flow's own Token Request (§6.1/§6.2) is
// fapigo/client's too: client.Client.ExchangePreAuthorizedCode for a
// Wallet authenticating with its Wallet Attestation, as HAIP 1.0 §4.4.1
// requires (§6.1 makes client authentication OPTIONAL; the issuer side
// is issuer.VerifiedPreAuthorizedCode), and
// client.PublicClient.ExchangePreAuthorizedCode for one that
// authenticates no client, where the Authorization Server allows that
// (§12.3; issuer.AnonymousPreAuthorizedCode). Either client's
// RefreshTokens and RevokeToken keep and end the grant, and its
// ProtectedResource presents the access token — a Bearer one, which a
// PublicClient takes only under client.BearerTokensAccepted, with no
// proof — to the Credential, Deferred Credential and Notification
// Endpoints, as the ProtectedResourceClient RequestCredential,
// RequestDeferredCredential and RequestNotification take; a Nonce
// Response's DPoP nonce (NonceResult.DPoPNonce) goes to its
// UseDPoPNonce. client.NewResourceClient presents a stored access token
// once that client is gone, to poll for a deferred credential after a
// restart, say. walletflow drives every grant that way. This package's
// own RequestPreAuthorizedCodeToken, RequestRefreshToken, RevokeToken,
// DPoPResourceClient, BearerResourceClient and DPoPNonceUser predate
// FAPIgo v0.96.0's support for the grant, and are deprecated: the
// legacy direct-use path, kept for callers still sending through it
// until a later release removes it, not the supported one. They build
// their DPoP proofs with GenerateDPoPProof and DPoPAccessTokenHash,
// which stay for a caller building sender-constrained requests of its
// own.
//
// GenerateAttestationProof builds the other key proof this package
// supports: a Key Attestation JWT (Appendix D.1) for the attestation
// proof type (Appendix F.3), by delegating to the attestation
// package's own Issue — the same package issuer's Credential Endpoint
// already verifies an attestation proof against. Unlike a jwt-type
// proof, RequestCredential doesn't build this one itself: the c_nonce
// must already be baked into the signed attestation before the
// Credential Request is sent, so a caller drives RequestNonce, then
// GenerateAttestationProof, then RequestCredential (passing the result
// as CredentialRequest.Attestation), in that order. Building a Key
// Attestation is, in most real deployments, a secure element's or an
// OS attestation service's job rather than pure application logic;
// GenerateAttestationProof exists for the cases where the caller's own
// signer can produce one directly.
//
// GenerateProofWithKeyID and GenerateProofWithX5C sign a jwt-type
// proof (Appendix F.1) the same way GenerateProof does, but binding it
// via a "kid" or "x5c" header instead of embedding the key material as
// "jwk" — for a Credential Issuer that trusts a key by identifier or
// certificate rather than needing it conveyed inline. This package
// takes no position on how kid/x5c actually resolve to a trusted key
// on the issuer's own side; see issuer.ProofBindingKeyResolver's doc
// comment for that half. Since RequestCredential's own Keys field only
// ever builds jwk-conveyed proofs, a caller wanting kid/x5c passes the
// result of either method through CredentialRequest.JWTProofs instead.
//
// GenerateProofWithKeyAttestation signs a jwt-type proof the same way
// GenerateProof does, jwk-conveyed, but also embeds a Key Attestation
// JWT as the proof's own "key_attestation" header member — Appendix
// D.1's nested-attestation case for the jwt proof type, distinct from
// GenerateAttestationProof's standalone attestation proof type above.
// Like GenerateProofWithKeyID/GenerateProofWithX5C, the result goes
// through CredentialRequest.JWTProofs, not Keys.
//
// RequestCredential/RequestDeferredCredential also implement §10's
// Encrypted Requests/Responses, symmetric with issuer's own
// DecryptRequestBody/EncryptResponseBody: setting
// CredentialRequest.RequestEncryption (or DeferredCredentialRequest's
// own field) encrypts the outbound request body to the Issuer's own
// published credential_request_encryption key (the caller supplies one
// JWK from it via RequestEncryption.RecipientJWK, or lets
// EncryptionFromMetadata choose one from the Issuer's metadata); setting
// .ResponseEncryption additionally requests an encrypted Response —
// RequestCredential generates a fresh ephemeral P-256 key pair per
// call and decrypts the Response transparently, so the CredentialResult
// a caller receives is always plaintext regardless. Setting
// ResponseEncryption without RequestEncryption is rejected (§8.2-18:
// "Credential Request encryption MUST be used if the
// credential_response_encryption parameter is included, to prevent it
// being substituted by an attacker"), and so is a Response that
// doesn't honor a requested encryption or that arrives encrypted when
// none was requested — §8.3's own "this is done regardless of the
// content" means the Issuer must always follow through on what was
// asked for either way.
//
// # Status
//
// ResolveCredentialOffer, RequestNonce, GenerateProof,
// GenerateProofWithKeyID, GenerateProofWithX5C, GenerateAttestationProof,
// GenerateProofWithKeyAttestation, RequestCredential, BuildAuthorizationRequest,
// RequestDeferredCredential, RequestNotification,
// RequestAttestationChallenge, GenerateDPoPProof and DPoPAccessTokenHash
// exist so far, beside the deprecated RequestPreAuthorizedCodeToken,
// RequestRefreshToken, RevokeToken, DPoPResourceClient and
// BearerResourceClient. This package does not yet cover:
//
//   - di_vp proofs (needs W3C VCDM, which this repo doesn't implement,
//     matching issuer's own scope).
//   - transaction_data (OpenID4VP 1.0 §8.4): ParseAuthorizationRequestContext
//     and ParseDCAPIRequestDataContext refuse a request carrying it with
//     invalid_transaction_data (§8.5), as §8.4 has a Wallet that doesn't
//     support the parameter do, rather than present without it; the
//     verifier package doesn't build one either.
//
// A Wallet MUST treat a Credential Offer's contents as untrustworthy
// (§13.5: unauthenticated, integrity-unprotected) — ResolveCredentialOffer
// only checks structural well-formedness (oid4vci.CredentialOffer.Validate),
// never who sent it.
//
// The links and references that serve what they refer to to whoever has
// them never appear in an error, which ends up in logs: a Credential
// Offer link, its credential_offer_uri (which serves the offer, a
// pre-authorized code included, until the issuer retires it), and an
// OpenID4VP invocation link and its request_uri. A *url.Error from
// parsing or fetching one names a placeholder instead, such as
// "(the credential_offer_uri)", and keeps its Op and cause, so errors.Is
// and errors.As still tell a refused connection, a timeout or a refused
// address. Errors from other requests quote the endpoint they failed
// at: metadata, nonce, token, credential, deferred credential,
// notification and status list URLs, which carry no secret.
//
// # OID4VP (presentation)
//
// PlanAuthorization (authorization_plan.go) works out, from a
// Credential Offer and its issuer's metadata, which Authorization Server
// to use (OID4VCI 1.0 §12.2.4, §4.1.1), the scopes to request and the
// offer's issuer_state; AuthorizationServerMetadata.ClientEndpoints
// turns that server's metadata into fapigo/client's endpoint types, and
// TokenClientEndpoints does so for a client that never starts an
// authorization, needing only the token endpoint.
// PlanPreAuthorizedCode does the same for the pre-authorized code grant:
// its server's token endpoint is where the code and the holder's PIN go
// (fapigo/client's ExchangePreAuthorizedCode), so an offer naming a
// server the issuer doesn't list is refused.
//
// VerifyIssuedCredential (issued_credential.go) checks each credential a
// Credential Response returns before the Wallet keeps it: the issuer
// signature, with its x5c/x5chain certificate chaining to the caller's
// issuer trust anchors (HAIP 1.0 §6.1.1), the requested vct or doctype
// and validity, and the binding to the key the Wallet proved possession
// of.
//
// This package also implements the Wallet side of OID4VP:
// ParseAuthorizationRequestLink reads an openid4vp:// (or https)
// invocation link; HeldCredential, MatchDCQLQuery and PresentCredentials
// (presentation.go) build a VP Token from a DCQL query and this Wallet's
// own held credentials, and PreviewPresentation reports beforehand
// exactly which credentials and claims that would present, for the
// holder's consent;
// ParseAuthorizationRequestContext and BuildDirectPostResponse
// (authorization_request.go, direct_post_response.go) verify an
// incoming redirect-flow Authorization Request and build its encrypted
// direct_post.jwt response — the exact mirror image of verifier's own
// BuildAuthorizationRequest/ParseDirectPostJWTResponse. Both functions
// are pure (no HTTP). The two HTTP steps around them have defaults:
// SubmitDirectPostResponse POSTs the built response to response_uri and
// returns the Verifier's redirect_uri, which the Wallet must then follow
// (OID4VP §8.2), unless its scheme is one the Wallet never follows —
// (*Wallet).SubmitDirectPostResponse, Respond and RespondSelection send
// through the Wallet's own hardened client, and refuse a scheme
// Config.VerifierRedirectSchemes doesn't allow, and the package-level
// forms need one fapihttp.NewClient built in production — and fetching
// request_uri —
// (*Wallet).FetchAuthorizationRequest performs §5.10's plain GET, and
// FetchAuthorizationRequestPost its POST with a fresh wallet_nonce (a
// link's request_uri_method=post), both through this Wallet's own
// hardened fapihttp.Client, since request_uri comes from a QR code or
// deep link anyone can make, and verify the result with the Wallet's
// VerifierTrust; (*Wallet).ParseAuthorizationRequestContext does that
// verification alone for a Request Object obtained otherwise. The
// "x509_hash" Client Identifier Prefix is supported (HAIP's own
// mandate, and the only one verifier itself produces), and with
// Config.AcceptX509SANDNS "x509_san_dns" too (OpenID4VP 1.0 §5.9.3),
// which New allows only with a VerifierTrust that verifies chains. A DC API request arrives through the platform instead:
// (*Wallet).ParseDCAPIRequestDataContext takes it as delivered, in any of
// the three forms HAIP §5.2 requires a Wallet to support — unsigned,
// signed, or multi-signed (JWS JSON Serialization, authenticated by the
// first signature VerifierTrust accepts) — verifies a signed one the
// same way, with the Wallet's VerifierTrust, checks the origin the
// platform reports against its expected_origins, and PresentCredentials
// builds its response when given that Origin. An unsigned request is
// identified by that origin alone; with Config.RequireSignedDCAPIRequests
// it's refused instead (ErrUntrustedVerifier). An mdoc requested with the
// "org-iso-mdoc" protocol isn't OpenID4VP: package mdocdcapi answers
// that. This package supports no other Client Identifier Prefix, and no
// di_vp presentations.
//
// Which Verifiers to trust is the caller's policy, a
// VerifierTrust (OID4VP §5.9.3's trust chain validation):
// X5CVerifierRoots for a fixed set of trust anchors, or the explicit
// NoVerifierTrust opt-out, which AssuranceProduction rejects.
package wallet
