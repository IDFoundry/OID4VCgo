# conformance-issuer

`cmd/conformance-issuer` pairs a real `fapigo/server.Server` (FAPI 2.0
Security Profile Final, Wallet Attestation client authentication,
DPoP) with a real `oid4vcgo/issuer.Issuer` behind real HTTP, for the
OIDF conformance suite's own `oid4vci-1_0-issuer-haip-test-plan`
("OpenID for Verifiable Credential Issuance 1.0 Final/HAIP: Test an
issuer", confirmed against the suite's own source at
`gitlab.com/openid/conformance-suite`,
`VCIIssuerTestPlanHaip.java`).

## What not to copy

This binary is a conformance-suite harness. It runs `fapigo/server` and
`issuer` under development assurance with in-memory stores (except in
its production setup, below: "Production setup"), and some of its
settings exist only for the suite:

- **Credentials valid for a year, their status lists in memory.**
  It issues each credential with a 365-day `exp`. With `status_lists`
  set, as every OIDF run sets it (see "Credential status"), each also
  names its own entry in the issuer's Token Status List, drawn at
  random by a `statuslist.Allocator` and served by `statuslist.Publisher`
  at `/statuslists/1` (JWT by default, for SD-JWT VCs) and
  `/statuslists/1/cwt` (CWT by default, for mdocs): one 1-bit list
  of 2^16 entries, its reservations and statuses in memory
  (`statuslist.MemoryIndexStore`) at development and in `sqlstore`
  under the production setup, with a signed cache lifetime of five minutes
  by default. Without
  it, credentials carry no `status` claim. A Credential Issuer keeps
  its reservations durably, sizes and rotates its lists, and sets an
  `exp` matching its own policy.
- **In-memory stores**, refused under `issuer.AssuranceProduction`
  (see `issuer/issuertest` for the contracts a durable store passes).
- **Certificate revocation only against the CRLs its config names**
  (`crl`): Wallet Attestation and key attestation signers are checked
  against them when it's set, as every run here sets it (see
  "Certificate revocation" below), and declined
  (`server.NoClientCertificateRevocationCheck{}`,
  `certrevocation.NoCheck{}`) when it isn't. A 24-hour Wallet
  Attestation lifetime suits the suite's fixtures. The production
  setup declines revocation for the signers of the status lists the
  attestations' `status` claims name (`certrevocation.NoCheck{}` in
  `production.go`'s `statusChecker`).
- **No HAIP profile check in `issuer.New`**: it doesn't set
  `Config.Profile: haip.IssuerProfile{}`, except in the production
  setup.
- **No refresh tokens**: under the VCI plans the suite takes the scope
  from the credential configuration's single scope-token and never
  asks for `offline_access`, and `fapigo/server` grants no scope that
  wasn't requested, so it issues none and the suite skips
  `fapi2-security-profile-final-refresh-token`; the `refresh_token`
  grant at `/token` is never driven (see "Status: the generic FAPI2SP
  battery").
- **The `attestation` proof type** (development runs): it offers the
  standalone `attestation` proof type besides `jwt`, which `issuer.New`
  refuses under production without `AllowAttestationProofType`; it is
  the suite's only coverage of the Appendix F.3 path (see "Runs"). Key
  attestations are trusted by their `x5c` chain in every run.

`examples/passport-vdc`'s issuer shows the HAIP profile, status lists
and deferred issuance together.

## Credential status

Every OIDF run (`run-fapi2sp-battery`'s `buildServerConfig`) sets
`status_lists`, so every SD-JWT VC and mdoc the suite is issued names
an entry in the issuer's Token Status List, each credential of a batch
its own (`CredentialRequest.PerBatch`, one `Allocator.AllocateN`),
deferred issuance included. Set `status_lists.ttl_seconds` to choose the signed
list cache lifetime in seconds, up to the one-hour token lifetime. Its default
is five minutes. The suite checks them on every issued
credential, as of its 2026-11-13 `master`:

- **SD-JWT VC** (`ValidateSdJwtVcCredentialClaims`): it fetches the
  `status.status_list.uri` with `Accept: application/statuslist+jwt`
  (`FetchStatusListToken`), requires that media type
  (`EnsureContentTypeStatusListJwt`), validates the token's `x5c`
  chain to `credential.status_list_trust_anchor_pem` and its signature
  under HAIP (`ValidateStatusListTokenX5cCertificateChain`: the leaf
  not self-signed, the anchor not in the chain), and requires the entry
  at `idx` to be VALID (`CheckCredentialStatus`). The list is signed by
  the SD-JWT VC issuer's own key, its certificate in `x5c`, so the plan
  config's `status_list_trust_anchor_pem` is the issuer's CA.
- **mdoc** (`ValidateMdocCredential`): it requires a `status_list` or
  `identifier_list` MSO status under HAIP
  (`ValidateMdocMsoRevocationMechanism`), fetches the list
  (`FetchMdocRevocationList`) and requires `application/statuslist+cwt`,
  checks the CWT's format, its signature, its signer certificate
  against ISO/IEC 18013-5 Table B.9 (a WARNING) and its `x5chain` to
  the IACA (`credential.trust_anchor_pem`, §12.3.6.2), and requires
  the entry to be VALID (`EnsureMdocNotRevoked`). The list mdocs name
  is signed by an MSO revocation list signer the IACA issues
  (`conformancecert.GenerateMdocRevocationListSigner`, the plan's
  `status_lists.mdoc_signer_key_pem`), not the Document Signer, whose
  critical extended key usage Table B.9 doesn't allow.
- **Batches** (`batch-issuance`): every credential's reference distinct
  (`VCIEnsureBatchStatusReferencesAreDistinct`), the indices no
  predictable sequence (`VCIEnsureBatchStatusListIndicesAreUnpredictable`),
  and the URIs shared (`VCIWarnBatchStatusListUrisProvideHerdPrivacy`).

What it doesn't check: any status but VALID. The issuer plans have no
module that has the issuer revoke or suspend a credential and expects
the list to say so, so the revocation path (`Allocator.SetStatus`,
served at the offers listener's `POST /status` when `offers` is set)
is exercised only by the interop runs whose verifiers check status
(`conformance/README.md`). Nor does it fetch an SD-JWT VC's list in
the CWT form, or an mdoc's in the JWT form, or check a `ttl`.

## Why this is a full FAPI 2.0 AS, not just OID4VCI endpoints

Unlike the OID4VP Verifier/Wallet plans (Phase 1), the Issuer-role
plan's own module list literally reuses the suite's entire
`FAPI2SPFinalTestPlan` module set (PAR, DPoP, grant management, ...)
on top of VCI-specific modules — the suite's own imports in
`VCIIssuerTestPlanHaip.java` include dozens of `FAPI2SPFinal*` classes
directly. So this binary needs to *be* a real FAPI 2.0 AS, not stand
one up separately: `wiring.go` builds one from FAPIgo's own
`server`/`resource`/`storage/memstore` packages, adapted from FAPIgo's
own OpenID-Certified `cmd/conformance-as` (which has never itself been
run with `AttestationBasedClientAuthentication` enabled — this binary
is the first real exercise of that mode in either repo), trimmed to
this plan's own fixed variant selection:
`FAPI2SenderConstrainMethod=dpop`, `ClientAuthType=client_attestation`,
`FAPI2AuthRequestMethod=unsigned` (→ `server.ProfileFAPISecurity`, not
message-signing), `VCIGrantType=authorization_code` (the suite's own
docs confirm pre-authorized code isn't testable at all: "HAIP mandates
the use of the authorization code flow"), `FAPIOpenIDConnect=plain_oauth`
(→ `Config.OAuthOnly = true`: no ID tokens, no UserInfo endpoint, a
real simplification `cmd/conformance-as` itself doesn't get to make).

`issuer.Issuer`'s own Credential/Nonce endpoints are layered on top via
a real `fapigo/resource.Verifier`, per `issuer/resource_verifier.go`'s
own integration recipe — the first time that recipe has been compiled
and run anywhere in this repo, not just documented.

## Endpoints

AS side (FAPIgo, `server.Server`): `GET /.well-known/openid-configuration`,
`GET /jwks`, `POST /par`, `GET /authorize` + `POST /authorize/decision`
(a real HTML consent form, auto-filled — mirrors `cmd/conformance-as`'s
own `consentHandler`), `POST /token` (`authorization_code`/`refresh_token`).

OID4VCI side (`issuer.Issuer`): `GET
/.well-known/openid-credential-issuer`, `POST /nonce`, `POST
/credential` (`credentialHandler` verifies the presented access token
via `resource.Verifier`, then calls `RequestCredential` with this
binary's own fixed, static claim content — `issuer.Issuer` has no user
database of its own, per `CredentialRequest.SDJWTClaims`'s own doc
comment — narrowed to the claims the token's authorization detail
names, if any, by `Issuer.NarrowToAuthorizedClaims`; the OIDF suite's
details name none), `POST /deferred_credential`, `POST /notification`.

Options the HAIP plan doesn't use, for
[`interop/eudi/run-issuer.sh`](../../interop/eudi/run-issuer.sh) and
[`interop/waltid/run.sh`](../../interop/waltid/run.sh), whose
wallets need more than the plan tests: `offers` adds the
pre-authorized code grant at `/token` (the Wallet authenticated by its
Wallet Attestation, as for the authorization code), `GET
/credential-offer/{reference}`, and a plain-HTTP, loopback-only
listener whose `POST /offers` mints Credential Offers;
`authorization_details` has PAR take openid_credential
`authorization_details` and the consent grant each with a
`credential_identifier` it mints; `dpop_nonces` has PAR, `/token` and
the protected endpoints require DPoP nonces (`run-fapi2sp-battery`
turns it on in every OIDF run too: see "Runs"); and
`key_attestation.jwt_proof_requires_key_attestation` has the jwt proof
type require a key attestation.

## Status

**Confirmed live, end to end**: `flow_test.go`'s
`TestFullFlow_ParAuthorizeTokenNonceCredential` drives the entire
stack against a real `newServerMux` instance — PAR (with a real Client
Attestation + PoP JWT pair and a DPoP proof), the consent-form
`GET /authorize` → `POST /authorize/decision` round trip, `POST
/token` (Client Attestation authentication, DPoP-bound access token
issuance), `POST /nonce`, and finally `POST /credential` (a fresh
jwt-type key proof, DPoP-bound resource access) — and receives back a
real issued credential. Also confirmed: `TestNewServerMux_ServesRealMetadataAndJWKS`
(both metadata documents + JWKS, as a lighter-weight check).

Deferred issuance (OID4VCI §9): with `"deferred": true` in its config,
this binary answers every Credential Request 202 with a
`transaction_id` and `interval`, and its Deferred Credential Endpoint
issues on the Wallet's first poll. `TestFullFlow_DeferredIssuance`
drives that end to end, and the daily OID4VCI conformance workflow's
"Issuer deferred" and "Issuer mdoc deferred" runs
(`run-fapi2sp-battery -deferred`, with and without
`-credential-format mdoc`) drive the plan's 21 OID4VCI-specific
modules against it (23 runs: see "Runs"): each one that makes a
Credential Request follows the 202 to the Deferred Credential
Endpoint.

Building the full-flow test surfaced three real bugs, all fixed
alongside it:
- `par.go`/`token.go` never forwarded the
  `OAuth-Client-Attestation`/`OAuth-Client-Attestation-PoP` headers to
  `fapigo/server` at all — `PushAuthorizationRequest`/
  `AuthorizationCodeExchangeRequest`/`RefreshTokenRequest` all have
  `ClientAttestations`/`ClientAttestationPoPs` fields distinct from
  `DPoPProofs`, and the original wiring simply never set them. Every
  attestation-authenticated request would have failed outright.
- `Config.Client` only carried `ExpectedAttesterIssuer` (a string
  identity for the attestation's own `iss` claim check) with no actual
  key material — but `fapigo/server` resolves an attestation's
  *verification* key via `Dependencies.ClientKeys`, keyed by client ID,
  regardless of that issuer string (confirmed against
  `server/client_auth_attestation.go`'s own `resolveClientKey` call).
  Added `Config.Client.AttesterJWKS` and wired it into
  `ephemeral.NewClientKeySource`. (Superseded: FAPIgo now resolves an
  attester's keys by the attester's own issuer, never from the client's
  keys, which would let a client attest for itself —
  `server.RegisteredAttesterKeys.Keys`. `attester_jwks` is registered
  there as a `keys.StaticAttesterKeys` under the client's
  `expected_attester_issuer`, and the clients have no keys of their own.)
- `credentialHandler` passed the incoming request's own `r.URL`
  straight into `resource.Verifier.Verify` for DPoP's own "htu" check
  — but a `net/http` server request's `URL` has no Scheme/Host
  populated (only what's on the request line), so the comparison
  always failed. Fixed to pass a pre-built, fully-qualified URL
  instead, matching FAPIgo's own `cmd/conformance-as/resource.go`
  precedent (`userinfoURL`/`accountsURL`, never `r.URL`) — this repo's
  own `par.go`/`token.go` never hit the equivalent bug only because
  `fapigo/server` resolves its own endpoint URLs from `Config.Endpoints`
  internally rather than trusting the incoming request's URL at all.

**Deliberately out of scope for this first pass** (see the suite's own
module list for what each would additionally cover): request/response
encryption (§10), `mso_mdoc` format, `client2`
(PS256/RSA-negative-test un-skipping), and CIBA/client_credentials/
Grant Management modules the base `FAPI2SPFinalTestPlan` module list
carries but this specific HAIP variant selection may not actually
exercise. All of these were later closed — see the "Update:" notes
below.

**Notification Endpoint and Deferred Credential Endpoint**: the
Notification Endpoint has its own suite module —
`oid4vci-1_0-issuer-happy-flow-skip-notification` — confirmed live
under `fapi_profile=vci_haip` specifically (not just the base,
non-HAIP profile it was first driven under) via
`run-fapi2sp-battery`'s own `haipBattery` list. The Deferred Credential
Endpoint has no module of its own among the plan's
`oid4vci-1_0-issuer-*` modules, and the plan has no issuance-mode
variant (`vci_credential_issuance_mode` belongs to the Wallet plan);
the suite takes whichever response the issuer gives
(`VCICheckForDeferredCredentialResponse`). It's covered by the deferred
runs instead (`run-fapi2sp-battery -deferred`, see "Runs" below):
`cmd/conformance-issuer` defers every Credential Request, and every
OID4VCI-specific module follows the 202 to the Deferred Credential
Endpoint, checks its `interval`, and validates what it returns.

## Runs

`conformance/scripts/run-oid4vci.sh` (and `run-all.sh`) drive this role
through `run_issuer` in `conformance/scripts/lib.sh`: ten runs of
`run-fapi2sp-battery`, each regenerating the keys and config,
restarting `cmd/conformance-issuer` and creating its own plan.

Every run's `cmd/conformance-issuer` is configured as a deployment
would be in two respects that used to be left to the production run
or off altogether:

- **DPoP nonces** (`dpop_nonces`): the Authorization Server's PAR and
  Token Endpoints and the Credential Endpoint each require a DPoP
  nonce of their own issuing (RFC 9449 §8, §9), as FAPIgo's own
  `cmd/conformance-as` does by default; under the production setup
  the nonces are kept in the sealed `fapigo/sqlstore` stores. The
  suite answers a `use_dpop_nonce` challenge by retrying with the
  nonce at each of them (`AbstractFAPI2SPFinalServerTestModule`'s PAR
  and token endpoint loops, `AbstractVCIIssuerTestModule.requestProtectedResourceUsingDpop`;
  the Nonce Endpoint takes no DPoP proof), and every module's
  verdict is unchanged with them on.
- **Key attestations trusted by their `x5c` chain** to
  `key_attestation.trust_anchor_pem` (`issuer.X5CAttestationVerifier`),
  not by the suite's signing key itself: development runs used to
  trust one fixed public key whatever `x5c` the attestation carried.
  The development setup still offers the `attestation` proof type
  besides `jwt` (`haip.RecommendedAttestationProofType`): the HAIP
  plan doesn't need it, since `fail-invalid-key-attestation-signature`
  passes with `jwt` proofs carrying a key attestation under the
  production setup, but it is the only coverage the issuer's Appendix
  F.3 path gets from the suite, which picks it for that module
  whenever it is offered.

Each run drives every entry of the plan's module list whose module is
in its battery. The plan lists `happy-flow` and
`fail-unknown-credential-configuration` twice, under
`vci_credential_encryption=plain` and again, with
`fail-unsupported-encryption-algorithm`, under `encrypted`, so a
battery's 61 or 21 modules are 63 or 23 runs. The script reports an
OID4VCI-specific module as `<testName> [plain]` or
`<testName> [encrypted]` (`moduleKey`), and `lib.sh`'s exceptions
name it that way. (Until this was fixed, the script ran each module
name once, so the two encrypted entries never ran.)

| Run | Flags | Modules |
| --- | --- | --- |
| Issuer haip-battery | none | `haipPlanBattery`: `haipBattery` and `fail-invalid-key-attestation-signature`, 61 (63 runs) |
| Issuer issuer-initiated | `-issuer-initiated` | `haipPlanBattery`, 61 (63 runs) |
| Issuer mdoc | `-credential-format mdoc` | `vciBattery`, 21 (23 runs) |
| Issuer mdoc issuer-initiated | `-credential-format mdoc -issuer-initiated` | `vciBattery`, 21 (23 runs) |
| Issuer deferred | `-deferred` | `vciBattery`, 21 (23 runs) |
| Issuer mdoc deferred | `-credential-format mdoc -deferred` | `vciBattery`, 21 (23 runs) |
| Issuer production | `-production` | `productionBattery`: `haipPlanBattery`, 61 (63 runs) |
| Issuer production issuer-initiated | `-production -issuer-initiated` | `productionBattery`, 61 (63 runs) |
| Issuer production mdoc | `-production -credential-format mdoc` | `vciBattery`, 21 (23 runs) |
| Issuer production deferred | `-production -deferred` | `vciBattery`, 21 (23 runs) |

The first four are the role's four certification profiles
(`sd_jwt_vc`/`mdoc` × `wallet_initiated`/`issuer_initiated`); the
deferred runs are extra coverage of the Deferred Credential Endpoint,
and the production runs of the production setup (see "Production
setup" below) along each axis the certification profiles vary.
Every module must end `PASSED`, except in the two
`haipPlanBattery` runs and the two `productionBattery` runs
`refresh-token` (`SKIPPED`)
and `par-attempt-to-use-request_uri-for-different-client` (`REVIEW`),
both explained under "Status: the generic FAPI2SP battery" below,
the three modules "Production setup" lists in the two
`productionBattery` runs, and the encrypted `happy-flow` in the three
deferred runs (`WARNING`, the suite's; see below).

`vciBattery` is the plan's 21 OID4VCI-specific modules, every
`oid4vci-1_0-issuer-*` one. The plan's `credential_format` variant
(`sd_jwt_vc` or `mdoc`) changes how the suite validates what these
modules are issued (`ParseMdocCredentialFromVCIIssuance` and the mdoc
MSO, Document Signer and CRL checks; in `batch-issuance` the mdoc
dataset and device-key checks), and deferral changes every Credential
Request they make; the 40 `fapi2-security-profile-final-*` modules
don't declare `credential_format` (the plan's last module-list entry
leaves it out of their variants) and never reach issuance, so those
runs don't repeat them. `fail-invalid-key-attestation-signature`
selects the `attestation` proof type itself when the issuer offers
it, as `cmd/conformance-issuer`'s development setup does, so it runs
in every `vciBattery` run, and in the two `haipPlanBattery` runs, with
a key attestation whose signature it breaks.

Each module's verdict in the `vciBattery` runs, against the `sd_jwt_vc`
immediate-issuance run ("Issuer haip-battery"):

| Module | sd_jwt_vc immediate | mdoc | mdoc issuer-initiated | sd_jwt_vc deferred | mdoc deferred |
| --- | --- | --- | --- | --- | --- |
| `metadata-test` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `metadata-test-signed` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `happy-flow` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `happy-flow-additional-requests` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `happy-flow-multiple-clients` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `happy-flow-skip-notification` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `batch-issuance` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-invalid-nonce` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-invalid-jwt-proof-signature` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-invalid-key-attestation-signature` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-invalid-client-attestation-signature` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-invalid-client-attestation-pop-signature` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-client-attestation-exp-in-past` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-client-attestation-no-sub` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-client-attestation-pop-wrong-aud` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-mismatched-client-attestation-pop-key` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-missing-proof` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-unsupported-encryption-algorithm` (encrypted only) | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-unknown-credential-configuration` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `happy-flow` (encrypted) | `PASSED` | `PASSED` | `PASSED` | `WARNING` | `WARNING` |
| `fail-unknown-credential-configuration` (encrypted) | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-unknown-credential-identifier` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |
| `fail-on-access-token-in-query` | `PASSED` | `PASSED` | `PASSED` | `PASSED` | `PASSED` |

(Module names without their `oid4vci-1_0-issuer-` prefix; the rows
without "(encrypted)" are the `plain` entries.) The encrypted entries'
verdicts are from a fresh local suite (`release-v5.3.4`, revision
`410812e`, image built 2026-11-13); they're the same in the
`issuer_initiated` and production runs.

The encrypted `happy-flow`'s `WARNING` in the deferred runs is the
suite's, not the issuer's. Its second Credential Request asks for its
response compressed (`credential_response_encryption.zip` `DEF`), and
is deferred; the Deferred Credential Request the suite then sends
carries a `credential_response_encryption` without `zip`, and OID4VCI
§9.1 has that request's own parameters encrypt the Deferred Credential
Response, so the issuer doesn't compress it.
`VCICheckCredentialResponseCompression` checks the response against
the first request's `zip` and warns. `lib.sh` expects that `WARNING`
for that module in the deferred runs, production's included, and `run-fapi2sp-battery` fails
it if its log holds any other warning (`knownSuiteWarnings`). Every
other module needs no exception, so `lib.sh` grades it against
`PASSED`.
Confirmed live twice against a fresh local suite (commit `410812ef`,
image built 2026-11-12), with the other three runs on the same suite
matching their own expectations: in the deferred runs every Credential Request
was answered 202 with `transaction_id` and `interval`
(`VCICheckForDeferredCredentialResponse`,
`VCIEnsureIntervalPresentInDeferredResponse`) and the credential
validated from the Deferred Credential Endpoint's response, and in the
mdoc runs the suite parsed and validated an `mso_mdoc` credential,
`batch-issuance` included.

## Certificate revocation

The CAs the suite's Wallet Attestations and key attestations are
certified under are `run-fapi2sp-battery`'s (`crl.go`): each names an
https CRL distribution point on `conformance-issuer:8444` in every
certificate it issues, `cmd/conformance-issuer` publishes their CRLs
there (`crl_publisher`), and checks the attester's certificate
(`server.ClientCertificateCRLs` on `X5CAttesterChain`) and the key
attestation's (`issuer.X5CAttestationVerifier`) against them (`crl`),
fetched over the Docker network with a `certrevocation.Refresher`,
https only, each distribution point bound to its CA. So every module
that authenticates a client, or takes a key attestation, also shows a
current CRL fetched and the certificate unrevoked, in every leg.

Every leg but `-base-plan` ends with two negative controls, each the
plain `happy-flow` under a plan of its own whose Client Attestations
are signed under: an attester certificate the CA's CRL revokes, and
one from a CA whose distribution point serves only a CRL past its
`nextUpdate`. The Authorization Server must refuse PAR, with
`invalid_client` "attester certificate is revoked", or `server_error`
"failed to check the attester certificate's revocation status"
(FAPIgo's refusals for a revoked certificate and for one whose
revocation can't be decided). The suite stops the module there
(`INTERRUPTED=FAILED`; under `issuer_initiated`, where it makes the PAR
within the Credential Offer's submission, it answers that submission
400 instead); the script reads that error response from the
module's log and reports `CONTROL=REFUSED`, or an `ERROR` line for any
other outcome, which `conformance/scripts/lib.sh` expects.

Key attestation revocation has no control here: the Credential
Endpoint answers any key attestation it can't verify with
`invalid_proof` "attestation 0: verification failed", by design, so
the suite's log can't tell a revoked certificate from any other
failure.

## Production setup

With a `production` object in its configuration, `cmd/conformance-issuer`
runs what a deployment runs (`ProductionConfig`, `production.go`), not
its development wiring:

- `fapigo/server` and `issuer` under `AssuranceProduction`, so
  `server.New` and `issuer.New` refuse anything production must not run
  with, and `issuer.New` runs the HAIP profile check
  (`haip.IssuerProfile{}`).
- Their stores in one SQLite file, created fresh in the container's
  `/tmp` each run: `sqlstore`'s for the issuer (c_nonces, notifications,
  deferred transactions) and `fapigo/sqlstore`'s for the Authorization
  Server (clients, PAR transactions, grants, replay, revocation) and
  the Credential Endpoint's DPoP nonces, every record sealed with one
  AES-256-GCM key (`sealing.AESGCMSealer`), as sqlstore's "A whole
  issuer deployment" wires them. One instance:
  `server.DeploymentSingleInstance`.
- The access token signing key loaded from the configuration and
  declared durable, rather than one made per process.
- An audit sink for each, logging every event.
- Proof types `haip.RecommendedIssuerConfig()` gives: `jwt` proofs
  that must carry a key attestation in their `key_attestation` header
  (`key_attestations_required`), and no `attestation` proof type,
  which `issuer.New` refuses under production without
  `AllowAttestationProofType`. Key attestations are trusted by their
  `x5c` chain against `key_attestation.trust_anchor_pem`
  (`issuer.X5CAttestationVerifier`, one Wallet Provider), as in every
  run.
- DPoP nonces at PAR, `/token` and the Credential Endpoint, as in
  every run, kept in `fapigo/sqlstore`'s sealed nonce stores: the
  Authorization Server's in one, the Credential Endpoint's in another
  (`fapigo_rs_` tables), never shared.
- Wallet Attestations' and key attestations' status checked
  (`haip.WalletAttestationStatusList`,
  `issuer.StatusListAttestationStatus`, sharing one
  `statuslist.Cache`), each checker's configuration checked as
  production requires: the Authorization Server's by the binary, as
  `server.New` doesn't. The suite's attestations carry no `status`
  claim, so no list is ever fetched.

It checks attestation signers' certificates against their CAs' CRLs,
as the development wiring does, declines revocation for the
attestations' status list signers, and issues credentials without
status (see "What not to copy").

`sqlstore` and `fapigo/sqlstore` are modules this one doesn't require,
so the production setup builds only with the `conformance_production`
build tag, in a Go workspace holding `./sqlstore`:

```sh
go work init . ./sqlstore
go build -tags conformance_production ./cmd/conformance-issuer
```

A binary built without the tag refuses a `production` configuration.
`run-fapi2sp-battery -production` writes the configuration and builds
the container with the tag (the Dockerfile's `GO_BUILD_TAGS`), and
drives `productionBattery`: the HAIP plan's whole module list, all 63
entries (see "Runs"), the 60 `haipBattery` modules and
`fail-invalid-key-attestation-signature`,
which runs here with `jwt` proofs carrying a key attestation (its
signature broken) rather than with the `attestation` proof type
production doesn't offer. CI's `conformance-issuer-production` job
builds it and runs its tests (`production_test.go`), and the daily
OID4VCI workflow runs it against the suite ("Issuer production" in
`run_issuer`).

Every module ends as in "Issuer haip-battery", and
`fail-invalid-key-attestation-signature` `PASSED`, except three,
expected `REVIEW` rather than `PASSED`:

| Module | Development | Production | Why |
| --- | --- | --- | --- |
| `fapi2-security-profile-final-ensure-unsigned-authorization-request-without-using-par-fails` | `PASSED` | `REVIEW` | The authorization request didn't use PAR, so the server refuses it before the user has authenticated. |
| `fapi2-security-profile-final-par-attempt-reuse-request_uri` | `PASSED` | `REVIEW` | The `request_uri` was already used. |
| `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` | `PASSED` | `REVIEW` | The `request_uri` has expired. |

In each, the error comes before the user has authenticated, so under
production the Authorization Server shows it on its own page instead
of redirecting it to the client's redirect URI
(`serverconformance.BuildAuthorizationErrorRedirect` refuses there; see
[SPECIFICATIONS.md](../../SPECIFICATIONS.md#known-strictness)'s
"Authorization errors before the user is authenticated"), and the
suite, with no error back at the redirect URI, waits for a screenshot
of the page. At development `consent.go` redirects these errors to the
registered redirect URI, and the suite grades them `PASSED`
itself. `TestProductionSetup_ShowsAuthorizationErrorsLocally` checks
the production side. As for every `REVIEW` module, the script fails
the module if its log holds a `FAILURE` or `WARNING`.

Confirmed live against a fresh local suite (commit `410812ef`,
2026-11-10), twice: every module as expected, no `FAILURE` or
`WARNING` in any log; the development run on the same suite matched
its own expectations.

The production setup runs along the certification profiles' other
axes too: `-production -issuer-initiated` drives `productionBattery`
with the same exceptions (the three error-page modules are
`fapi2-security-profile-final-*` ones, which ignore the flow variant),
and `-production -credential-format mdoc` and `-production -deferred`
drive `vciBattery`, every module ending as at development (the
encrypted `happy-flow` `WARNING` in the deferred run, every other
`PASSED`): none of the 21 ends on the Authorization Server's own
error page. Their 21 plain entries were confirmed live (commit
`410812ef`, 2026-11-13), all `PASSED`; the encrypted entries run in
CI.
`fail-invalid-key-attestation-signature` runs in all three with `jwt`
proofs carrying the broken key attestation.

`-issuer-initiated` selects the plan's
`vci_authorization_code_flow_variant=issuer_initiated`. For each
`oid4vci-1_0-issuer-*` module that goes through the authorization flow
(not the two metadata modules) the script plays the Credential
Issuer's side of the offer: it reads the module's exposed
`credential_offer_endpoint` and sends it a by-value Credential Offer
with a fresh `issuer_state` (`submitCredentialOffer`; a second one for
`happy-flow-multiple-clients`). The `fapi2-security-profile-final-*`
modules ignore the variant and run as they do without it.

`-base-plan`, `-credential-encryption encrypted` and
`-credential-proof-type-hint attestation` aren't certification
profiles and are run by hand (see the sections below).

## Status: live run against the real OIDF suite

**Update**: `credential.go` now sets an `exp` claim on every issued
credential (`issuedCredentialLifetime`, a year out — HAIP/SD-JWT VC
§11.2.3's own RECOMMENDED-not-required validity limit), fixing the one
WARNING every module below used to carry. Re-run live: `happy-flow` is
now a clean `FINISHED`/`PASSED` with zero log entries at `WARNING` or
worse, not just zero `FAILURE`s — every "same soft `exp`-claim note"
mention below predates this fix.

Plan creation succeeds (`oid4vci-1_0-issuer-haip-test-plan`, 61
modules, `sd_jwt_vc` variant) once the plan config supplies: a
throwaway self-signed cert wrapping this binary's own credential-issuer
key (`credential.trust_anchor_pem`/`status_list_trust_anchor_pem`), a
*private* EC JWKS for `client_attestation.attester_jwks` (the suite
signs its own emulated Client Attestation JWTs with it — this binary's
own config trusts them by the CA that issued the attester key's `x5c`
leaf, `client.attester_trust_anchors_pem`/`client2.attester_trust_anchors_pem`,
verified by fapigo's `X5CAttesterChain` — the leaf must name
`expected_attester_issuer` as a URI SAN (`AttesterIssuerInCertificate`),
so another attester certified by the same CA can't attest for these
clients; `attester_jwks` with the
matching *public* half still works, verified by `kid`), and a second throwaway
private JWKS for `client_attestation.key_attestation_jwks`. The
attester JWK itself must also carry an `x5c` entry (RFC 7517's own JWK
member, not the JWS header) — the suite's own `CreateClientAttestationJwt`
step rejects one without it ("A x5c entry is required in the client's
signing key but isn't present in the configuration"); a **CA-signed**
leaf works (a self-signed one wasn't tried here, but see the
`credential/sdjwtvc` x5c finding elsewhere in this session for why a
CA-signed leaf was used from the start).

**`oid4vci-1_0-issuer-metadata-test`: confirmed live, full PASS**
(`status: FINISHED, result: PASSED`). This module's first attempt
surfaced a real, now-fixed gap: this binary's credential issuer
metadata omits the OPTIONAL `authorization_servers` field, so the
suite falls back to RFC 8414 derivation from the credential issuer URL
and requests `GET /.well-known/oauth-authorization-server` — which
404d, since only `router.go` decides which paths serve this binary's
FAPI 2.0 AS metadata, and it only wired
`/.well-known/openid-configuration` (OIDC Discovery's own path).
**This turned out to be entirely fixable inside this binary, not a
FAPIgo-side gap**: `authorizationServerMetadataHandler` just wraps
`srv.Metadata()`, a plain data method with no opinion on which path
serves it — `router.go` now registers the same handler at both paths,
matching RFC 8414 §3.1's own stance that a plain-OAuth AS (this one:
`Config.OAuthOnly = true`) should be identifiable at its own
plain-OAuth well-known path, not only the OIDC one. Re-run live after
the fix: full pass.

**Update: `oid4vci-1_0-issuer-metadata-test-signed` — real support
added, not just made to pass.** Previously self-`SKIPPED`: HAIP §4.1
only conditions signed metadata on ecosystem policy ("When Ecosystem
policies require Issuer Authentication to a higher level than possible
with TLS alone, signed Credential Issuer Metadata... MUST be
supported"), so it stayed genuinely optional and out of scope — this
was scoped as a deliberate coverage improvement, not a compliance fix.
`credentialIssuerMetadataHandler` (`credential.go`) now does real
content negotiation per OID4VCI §12.2.2/§12.2.3: it always supports
plain `application/json` (unchanged default), and when a request's own
`Accept` header names `application/jwt`, signs the same
`issuer.Metadata()` value as a compact JWS instead — every metadata
parameter flattened as top-level JWS payload claims (§12.2.3's own
requirement), plus `sub` (the Credential Issuer Identifier) and `iat`,
under a `typ: "openidvci-issuer-metadata+jwt"` header and the same
`x5c` convention this binary's issued credentials already use, signed
with the same credential-issuer key/cert pair
(`issuer.Dependencies.SDJWTSigner` already trusts). Confirmed live:
`FINISHED`/`PASSED`, zero log entries at `WARNING` or worse, with the
suite's own independent check
(`VCIDecodeSignedCredentialIssuerMetadata`: "Successfully decoded and
verified signed credential issuer metadata using x5c certificate")
confirming the signature itself, not just the `Content-Type` header.
Re-verified `metadata-test` (the plain-JSON module) and `happy-flow`
still pass unchanged.

**`client2`: fixed, confirmed both as a unit test and live.** Even
this plan's own `happy-flow` module (not just multi-client variants)
lists `client2.client_id`/`client2.scope`/`client2.jwks` in its own
`configurationFields` — `client2` is structurally required, matching
FAPIgo's own `client_credentials` precedent. `Config.Client` was a
single struct (deliberately out of scope, per its own prior doc
comment); added `Config.Client2 *ConfigClient` (optional — nil
registers only `Client`) and extended `wiring.go` to register both as
independent `storage.ClientAuthMethodAttestation`-authenticated
clients sharing one `Dependencies.ClientKeys` source.
`TestFullFlow_Client2CanAuthenticatePAR` proves client2 can PAR-
authenticate for real, with client1 also registered alongside it. Live
confirmation: the suite's own `happy-flow` module attempt got past
`SUCCESS | Generated JWKS for client2` and all the way to actually
building and sending a PAR request as client1 (see below) — client2's
own registration didn't block or interfere with anything.

**`oid4vci-1_0-issuer-happy-flow`: PAR blocker raised with FAPIgo,
fixed upstream, pinned, and re-confirmed live — `FINISHED`, result
`WARNING`, zero `FAILURE`s.** The suite's own PAR-2.1–PAR-2.4 check
(RFC 9126/6749: "the authorization server MUST ignore unrecognized
request parameters") was traced into `fapigo/server`'s own
`Config.Extensions` — a strict allowlist that used to reject any
unregistered parameter outright rather than ignore it. Raised with
FAPIgo's maintainers as the design question this file previously
flagged it as; they agreed and shipped
`fix!: ignore unrecognized authorization request parameters at
PAR/CIBA` (commit `597f2a7`, FAPIgo PR #304) — an unregistered
authorization request parameter is now silently dropped (deleted from
the request, per `extension.Registry.Parse`'s own updated doc comment)
rather than failing the whole request. Pinned `go.mod` to this exact
commit (no tagged release yet) and re-ran the suite: PAR now succeeds,
and the module runs all the way through the consent redirect, token
exchange, nonce, and credential issuance.

That full run surfaced one more real, now-fixed gap along the way: the
issued credential itself hit the exact same x5c requirement
`conformance/wallet-vp/README.md` already documents for
`cmd/conformance-wallet-vp` (`FAILURE | Credential MUST contain an x5c
in the header`) — `issuer.SDJWTSigner` had no `IssuerCertificate` field
at all, unlike `MdocSigner`'s own `X5Chain`, which already existed.
Fixed by adding `issuer.SDJWTSigner.IssuerCertificate *x509.Certificate`
(mirrors `credential/sdjwtvc.IssueOptions.IssuerCertificate` exactly,
since `issueSDJWT` just forwards it) and wiring `cmd/conformance-issuer`
to issue its own credential-signing key's certificate under a
throwaway CA (`conformancecert.GenerateCA`/`IssueLeafCertPEM`), the
same self-signed-leaf lesson already learned on the wallet-vp side.
Re-run live after this second fix: `status: FINISHED, result: WARNING`
— the only remaining log entry is a soft `RECOMMENDED` note ("issuers
are RECOMMENDED to limit the validity of a credential using an exp
claim, status claim or both"), not a `FAILURE`; this binary's own
issued SD-JWT VC doesn't set `exp`.

`issuer/authorization_server.go`'s own "Registering issuer_state"
recipe section is updated to match the new behavior: skipping
`oid4vci.IssuerStateExtension` registration no longer produces a loud
PAR-time rejection, it silently drops `issuer_state`'s value instead —
a worse failure mode to discover later, not a better one to skip.
`TestAuthorizationServerRejectsIssuerStateWithoutExtensionRegistered`
(now `...Ignores...`) is updated to match.

## Status: all 21 OID4VCI-specific modules run live

Beyond `happy-flow`, every `oid4vci-1_0-issuer-*` module in the plan
(21 of 61 total — the other 40 are the generic
`fapi2-security-profile-final-*` FAPI 2.0 battery, run separately: see
"Status: the generic FAPI2SP battery" below) has now been run against
the real suite. This also settled
the consent-flow-compatibility and `Config.OAuthOnly`-compatibility
open questions originally listed here: both are confirmed working —
the consent-form round trip this binary's own `flow_test.go` already
proved end to end against a hand-rolled client also works driven by
the real suite, and the suite's own `openid=plain_oauth` variant
completed successfully throughout every module below.

**One more real, high-value gap found and fixed: TLS cipher suite
configuration.** `happy-flow-additional-requests` (and, transitively,
anything requiring a second live TLS handshake mid-flow) failed with
`FAILURE | Server accepted a cipher that is not on the list of
permitted ciphers` — the suite's own FAPI-RW-8.5-1/-2 probe. Root
cause: `cmd/conformance-issuer/main.go`'s own `tls.Config` set only
`Certificates`, no `MinVersion`/`CipherSuites` — Go negotiates TLS 1.3
by default, whose three built-in AEAD suites always include
ChaCha20-Poly1305, which this specific FAPI-RW probe flags as "not
permitted" (it hardcodes the narrower FAPI-RW §8.5 AES-GCM-only list,
per `fapigo/server.FAPIRWTLSCipherSuites`'s own doc comment — even
though the broader FAPI2-SP-FINAL-5.2.2/BCP195 profile does permit
ChaCha20-Poly1305). FAPIgo's own OpenID-Certified `cmd/conformance-as`
already solves this (`server/tls.go`'s exported
`FAPIRWTLSCipherSuites`) but this binary never wired it in. Fixed by
setting `MinVersion: tls.VersionTLS12, CipherSuites:
server.FAPIRWTLSCipherSuites` on the listener — mirrors
`cmd/conformance-as/main.go` exactly. Re-confirmed live: zero
`FAILURE`s across everything this fix touched.

**Final results, 21/21 modules run live:**

- `metadata-test`: `PASSED`. `metadata-test-signed`: **`PASSED`** —
  real signed-metadata support added (see the "Update" note above),
  confirmed live with the suite independently verifying the JWS
  signature via its own `x5c` header, not just a `Content-Type` flip.
- `happy-flow`, `happy-flow-additional-requests`,
  `happy-flow-skip-notification`: all `FINISHED`/`PASSED`, zero log
  entries at `WARNING` or worse (see the "Update" note above).
- `happy-flow-multiple-clients`: **`FINISHED`/`PASSED`, zero log
  entries at `WARNING` or worse.** Getting here needed two real fixes.
  First, a config detail: client2's own registered `redirect_uris`
  must be the suite's *exact* string, including its fixed
  `?dummy1=lorem&dummy2=ipsum` query component — `fapigo/server`'s own
  exact-match redirect_uri check, per RFC 6749 §3.1.2.3, is correct
  here, this was an AS-side config gap, not a code bug. Second, a real
  privacy finding: issuing credentials for both clients moments apart
  surfaced `WARNING | Credential time information [exp] advanced by
  ~the real inter-issuance gap between two same-dataset credentials,
  indicating the issuer embeds the precise issuance time... RFC 9901
  §10.1` — two credentials issued seconds apart carried two `exp`
  values differing by exactly that gap, a linkability side-channel a
  party holding both could exploit. Fixed by rounding `exp` down to
  the start of the issuance day before adding the lifetime
  (`sdjwtvc.RoundedExp`, shared with
  `cmd/conformance-wallet-vp`) — every credential issued on the same
  calendar day now carries an identical `exp`, closing the channel
  while still bounding validity. Driving both clients' own
  consent/implicit-submission rounds through this manual curl-driven
  harness (not the suite's own headless browser) turned out to be
  straightforward once done in the right order: complete client1's
  entire round (authorize → decision → follow redirect → implicit
  submit) before starting client2's — the suite's own
  `/api/runner/browser/{id}` endpoint accumulates a `urls` array across
  both clients rather than replacing it, so drive the *last* entry for
  the second client's own round, not `urls[0]` again.
  Under `issuer_initiated`, the suite (since commit `2f97fd5c`, its
  issue #1988) no longer reuses the first offer's `issuer_state` for
  the second client: once client1 has its credential it logs that "a
  new Credential Offer for the second client is needed" and returns to
  `WAITING`. `run-fapi2sp-battery` watches for that message and
  delivers a second offer, with a fresh `issuer_state`; a suite that
  doesn't ask finishes the module without one.
**Update: `batch-issuance` — real support added, not just made to
pass.** Previously self-`SKIPPED`: HAIP only requires an Issuer to
*advertise* support or non-support via the `batch_credential_issuance`
metadata parameter, never a MUST to actually implement it, so this
stayed genuinely optional — scoped as a deliberate coverage
improvement, not a compliance fix. Turned out `issuer.RequestCredential`
already fully implements OID4VCI §3.3.2 batch issuance end to end
(resolves one binding key per proof in the `proofs` array, issues one
Credential per key, shares one consumed `c_nonce` across the whole
request) — `cmd/conformance-issuer` just never opted in.
`wiring.go` now sets `BatchCredentialIssuance: &issuer.BatchCredentialIssuance{BatchSize: conformanceBatchSize}`
(5) on the `issuer.Config` it builds. Confirmed live:
`FINISHED`/`PASSED`, zero log entries at `WARNING` or worse, with the
suite sending a real 5-proof batch and independently verifying: all 5
credentials share the same Credential Dataset
(`VCIEnsureBatchSdJwtCredentialDatasetsMatch`), no two share a
disclosure salt (`VCIEnsureBatchSdJwtDisclosureSaltsAreDistinct`), each
credential's own `cnf` binding key matches one of the 5 sent proof
keys and all 5 are mutually distinct
(`VCIEnsureBatchBindingKeysMatchSentProofKeys`/
`VCIEnsureBatchBindingKeysAreDistinct`), and the batch's own time
claims are non-linkable (`VCIEnsureBatchTimeClaimsNotLinkable` —
confirms the RFC 9901 §10.1 `exp`-rounding fix from earlier in this
role's own work holds up under a real multi-credential batch, not just
across separate multi-client requests). Re-verified `happy-flow`,
`metadata-test`, and `metadata-test-signed` all still `FINISHED`/`PASSED`
with no regression.

*(Verification note: an earlier "happy-flow re-confirmed, no
regression" claim in this session's own PR description for the signed-
metadata change was driven with an incomplete script — one that never
followed the `/authorize/decision` redirect back to the suite, so the
run silently stopped partway through rather than actually completing.
It showed zero `WARNING`/`FAILURE` only because it never got far enough
to hit one, not because it passed. No functional regression resulted —
this round's proper, complete re-drive above confirms `happy-flow`
genuinely still passes — but the earlier claim itself wasn't backed by
what it said it was.)*
- 10 of 10 `fail-*` negative tests that apply to this binary's own
  configuration all `PASSED`: `fail-invalid-nonce`,
  `fail-invalid-jwt-proof-signature`,
  `fail-invalid-client-attestation-signature`,
  `fail-invalid-client-attestation-pop-signature`,
  `fail-client-attestation-exp-in-past`,
  `fail-client-attestation-no-sub`,
  `fail-client-attestation-pop-wrong-aud`,
  `fail-mismatched-client-attestation-pop-key`, `fail-missing-proof`,
  `fail-unknown-credential-configuration`,
  `fail-unknown-credential-identifier`,
  `fail-on-access-token-in-query`.
- `fail-invalid-key-attestation-signature` used to self-`SKIPPED` here
  (this binary didn't wire an `AttestationVerifier`; only the `jwt`
  proof type was configured, not `attestation`) — HAIP §4.5.1's own
  key-attestation MUST falls on Wallets, not Issuers, so that skip was
  legitimate for the Issuer role specifically, not a bug (the
  Wallet-side MUST is real and unconditional, but it's
  `cmd/conformance-wallet`'s job, not this binary's — see
  `wallet/README.md`'s own "Status" section for both conveyance
  methods confirmed live there, all 22 module instances per method).
  **Update: this binary now supports the `attestation` proof type
  too**, closing the skip for real — see the base-plan section below
  for the fix and live verification (this module isn't in this
  battery's own default driven list; it runs there and, dedicated, via
  `-credential-proof-type-hint=attestation`).

**Update: `fail-unsupported-encryption-algorithm` — real support
added, not just made to pass.** Previously self-`SKIPPED`: HAIP never
references OID4VCI §10 encryption anywhere, so it stayed fully
optional — scoped as a deliberate coverage improvement, not a
compliance fix. Turned out `issuer.RequestCredential`'s own
`DecryptRequestBody`/`EncryptResponseBody` already fully implement §10
JWE-based request decryption/response encryption, tested end to end —
`cmd/conformance-issuer` just never opted in. `wiring.go` now sets
`Config.RequestEncryption`/`ResponseEncryption`, advertising
`A128GCM`/`A256GCM` (deliberately excluding `A192GCM`, which
`internal/jwe` genuinely implements, so "unsupported" stays a real
condition, not a vacuous one); `credential.go`'s own handler now calls
`DecryptRequestBody` before parsing the wire request and
`EncryptResponseBody` before writing the response.

Driving this live surfaced three more real, pre-existing gaps in the
already-implemented `issuer` package — none of them were exercised by
any test before this binary's own wiring made this code path reachable
for the first time:

- **`credential_request_encryption.jwks` was a bare JSON array.**
  §12.2.4 requires "A JSON Web Key Set" — RFC 7517 §5's own
  `{"keys": [...]}` object — not a bare array. The suite's own
  `VCICheckCredentialRequestEncryptionSupported` check rejected it
  outright. Fixed by adding `metadataJWKSet` (`issuer/encryption.go`)
  and wrapping every published key in one.
- **Published request-encryption keys had no `"alg"` member.** §10's
  own "The alg parameter MUST be present" — the suite rejected a key
  with no alg ("expected at least one key with... an asymmetric JWE
  alg"). Fixed by adding `Alg jwe.Alg` to `metadataJWK` and always
  publishing `"ECDH-ES"` (the only alg `internal/jwe` implements).
- **`EncryptResponseBody` never validated the Wallet's own
  `credential_response_encryption.jwk`'s own declared `"alg"`.** A
  Wallet can publish a response-encryption key whose `enc`/`kty`/`crv`
  are all valid but whose own `alg` names something this issuer can't
  actually use (the suite's own literal probe: `"UNSUPPORTED_ALG"`) —
  before this fix, `EncryptResponseBody` ignored that field entirely
  and encrypted the response anyway with its own ECDH-ES, silently
  accepting a Wallet-declared mismatch rather than rejecting it per
  §10's own "The JWE alg algorithm used MUST be equal to the alg value
  of the chosen JWK." Fixed by validating the JWK's own `alg` (when
  present) against `jwe.ECDHES`.
- **Every §10 failure used the generic `invalid_credential_request`
  error code, not §8.3.1.2's own dedicated
  `invalid_encryption_parameters`.** The suite specifically checks for
  the latter and fails the module on any other code, even a correctly-
  4xx one. Added `ErrorInvalidEncryptionParameters` and switched every
  encryption-related error site in `issuer/encryption.go`,
  `credential_endpoint.go`, and `deferred_credential_endpoint.go` to
  use it.

Confirmed live after all four fixes: `FINISHED`/`PASSED`, zero log
entries at `WARNING` or worse — the suite's own driving recipe sends a
validly-encrypted outer request whose inner
`credential_response_encryption.jwk` declares
`"alg":"UNSUPPORTED_ALG"`, gets back `EnsureHttpStatusCodeIs400`
(SUCCESS), `VCIEnsureCredentialResponseIsNotAnEncryptedJwe` (SUCCESS —
confirms the error came back as plain JSON, not an encrypted body),
and the expected `invalid_encryption_parameters` error code. Also
added a genuine positive round trip
(`TestFullFlow_EncryptedCredentialRequestAndResponse`) proving a real
encrypt→issue→encrypt→decrypt cycle works through the actual HTTP
binary, not just the library's own already-tested internals, plus two
more negative tests mirroring the suite's own two distinct failure
modes (unsupported outer/inner `enc`, and the JWK `alg` mismatch) —
none of this was suite-satisfying theater; every fix closes a real gap
a genuine encryption-aware client would have hit. Re-verified
`happy-flow`, `batch-issuance`, `metadata-test`, and
`metadata-test-signed` all still pass with no regression.

## Status: the generic FAPI2SP battery run live

`VCIIssuerTestPlanHaip.java`'s own 5th `ModuleListEntry` reuses
`FAPI2MessageSigningFinalTestPlan.testModules` minus
`FAPI2SPFinalTestPlan`'s own 16 signing-only removals minus this VCI
plan's own further 33 removals (Discovery — separate entry — plus
nonce/OIDC-only, private_key_jwt-only, and profile-specific modules
not reachable under `ClientAuthType=client_attestation`) — a precise
39-module set (derived directly from the Java source, cross-checked
against each class's own `@PublishTestModule` annotation, not
guessed), plus Discovery as its own entry: 40 total. Driven via a new
tool, `conformance/issuer/scripts/run-fapi2sp-battery`, which also
runs 2 already-known-working modules first as a sanity check that the
freshly generated config is behavior-preserving — 42 modules driven in
total at the time. `haipBattery` has since grown to 60 modules: the
40 above, plus all 20 of the plan's OID4VCI-specific modules except
`fail-invalid-key-attestation-signature` (2 metadata, `happy-flow`
and 17 more happy-flow/negative-test modules, among them
`happy-flow-skip-notification` and the encrypted-only
`fail-unsupported-encryption-algorithm`), so one run covers the whole
plan bar that one module.

**Architecturally, this role needs no custom flow-driving Go code at
all** — unlike `cmd/conformance-wallet`, where the suite plays server
and this repo's own Go code drives the client side, here the suite
itself plays client/wallet against this binary's own passive HTTP
server. The suite's own internal headless browser (HtmlUnit) drives
PAR → authorize → consent → callback → token entirely on its own,
given a plan config supplying a `browser` automation-script array —
the exact same mechanism FAPIgo's own OpenID-Certified
`cmd/conformance-as` already relies on. `run-fapi2sp-battery` generates
both sides — this binary's own server config (`config.go`'s
`buildServerConfig`) and the suite's plan config (`buildPlanConfig`) —
from the same freshly generated key material in one run, then restarts
`cmd/conformance-issuer` with the new config before driving the suite.

**Real findings, all confirmed live:**
- **`client_attestation.attester_jwks` needs an embedded `x5c`.** The
  suite's own `CreateClientAttestationJwt` step (it mints Client
  Attestation JWTs on the client's behalf for every module in this
  battery) rejects a signing key with no `x5c` member outright ("A x5c
  entry is required in the client's signing key but isn't present in
  the configuration") — HAIP 1.0 §4.4.1 requires it in what the suite
  signs. Fixed by generating a CA-issued leaf for the attester key and
  embedding its DER (base64) as the JWK's own `x5c` entry. At the time
  this binary's server-side verification ignored `x5c` (a per-client
  trusted-JWKS lookup by `kid`); since fapigo's `AttesterTrust` (FAPIgo
  PR #384), `run-fapi2sp-battery` registers that CA as the attester
  trust anchor and the `x5c` chain is what's verified.
- **`credential.status_list_trust_anchor_pem` is required.** The
  suite's own HAIP variant unconditionally requires this field
  ("`'Status List Trust Anchor' field is missing from the 'Credential'
  section... required for HAIP"). It was first filled with a throwaway
  CA, while this binary issued no status; it is now the SD-JWT VC
  issuer's CA, which the suite validates the issuer's status lists
  against (see "Credential status").
- **The suite's own `implicitCallback.html` page has a universal,
  suite-side JS bug affecting every module needing a real browser
  round trip.** It loads Bootstrap 5.3.3 from a CDN, which the suite's
  own bundled HtmlUnit JS engine cannot parse
  (`org.htmlunit.ScriptException: syntax error`), which — depending on
  script execution order — silently prevents the page's own critical
  inline auto-submission script from ever running, leaving the module
  `WAITING` forever (no timeout fires; `abortIfRedirectFragmentNotReceived`
  defaults to `false` for this whole module family). Confirmed not a
  network/CDN reachability issue (the file loads fine, 200, full size,
  from inside the suite's own container) and confirmed universal, not
  a config gap: FAPIgo's own OpenID-Certified `cmd/conformance-as`
  needs the identical workaround
  (`conformance/server/scripts/unblock-implicit-callback.py`) to drive
  this same module family reliably, and no suite release exists with
  both the FAPI2SP plan and a working Bootstrap bundle. Ported that
  script's own two-part logic into Go
  (`run-fapi2sp-battery/unblock.go`, run as a background goroutine
  alongside the driving loop): (1) polls each active module's own log
  for a "Created random implicit submission URL" entry and POSTs an
  empty body to it itself, after a one-cycle deferral to let the
  browser's own JS win the race first when it can (except the very
  first such URL in a run, which gets extra deferral cycles for the
  browser's own one-time cold-start cost), skipping if the browser
  already submitted it (submitting twice corrupts the flow into two
  racing token exchanges over the same code); (2) polls for
  browser-interaction "upload" placeholders (negative tests that would
  otherwise ask a human to upload a screenshot) and fills them itself
  after a grace period, moving the module to `FINISHED`/`REVIEW`. One
  non-obvious wire-format detail cost real debugging time: the
  placeholder-fill endpoint expects the *literal text* of a
  `data:image/png;base64,...` URI as its request body, not
  base64-decoded binary image bytes — sending correctly-decoded PNG
  bytes gets a flat `400 "Only jpeg/png files accepted"` every time;
  only the data-URI string itself, sent as `text/plain`, is accepted.
- **`docker compose up -d --force-recreate` does not rebuild the
  image.** `cmd/conformance-issuer`'s own compiled binary (including
  whatever `go.mod`-pinned FAPIgo version it was built against) is
  baked into the image; only the bind-mounted config JSON refreshes
  without `--build`. This produced one full false-negative
  investigation of an apparently-real server bug (a PAR request
  carrying a `request_uri` form parameter returned `201` instead of
  the expected `400`) before being traced to a 10-hours-stale image
  still running pre-fix code — `resolveAuthorizationParameters`'s own
  check was correct and complete the whole time. `restartIssuerContainer`
  now always passes `--build`.

**Update: `attempt-reuse-authorization-code-after-one-second` is now a
clean `PASSED`, not a `WARNING`.** The module's own log named the real
cause directly: after correctly rejecting the reused code (`400
invalid_grant`), it checks "was the access token revoked too" (RFC
6749 §4.1.2's own SHOULD-level guidance) — and it wasn't, because
`wiring.go` wired up two *separate* `memstore.NewRevocationStore()`
instances, one for `srvDeps` (which records a revocation when the AS
detects reuse) and a different, unconnected one for `resourceVerifier`
(which checks it on every Credential Endpoint call). Fixed by sharing
one `revocationStore` instance between both, the same pattern
`replayStore` already used two lines above it — and the same fix
FAPIgo's own `cmd/conformance-as/wiring.go` already made for its own
identical conformance finding. The library-level revocation machinery
(`storage.RevocationStore`/`resource.RevocationChecker`,
`memstore.RevocationStore`) already existed and was already wired in
on both sides; this was purely a "two stores instead of one" wiring
bug, not a missing feature.

**Final result, 42/42 modules run live, twice for stability — identical
outcomes both times** (and what `lib.sh` expects of today's
60-module `haipBattery`): every module `PASSED` except one expected
`SKIPPED` (`refresh-token` — see below), and one expected `REVIEW`
(`par-attempt-to-use-request_uri-for-different-client` — a negative
test the suite grades via human-review screenshot upload, which
`unblock.go`'s own placeholder-fill path resolves to `REVIEW` rather
than `PASSED` by design — the module's own log shows this binary
already returns the correct `400 invalid_request_uri` error locally,
this is purely an unresolved suite-side grading limitation, the same
class already documented for Wallet-VP/Verifier's own negative
tests). No `FAILURE`s, no modules left `WAITING`.

**`refresh-token` stays `SKIPPED`, and can't be made to run by
configuration on this side.** The module skips when the
authorization code exchange returns no refresh token
(`ExtractRefreshTokenFromTokenResponse`), and `fapigo/server` issues
one only for a grant whose scope includes `offline_access`
(`issueOptionalRefreshToken`), granting no scope the client didn't
request (`validateGrantedScopeSubset`). Registering `offline_access`
for the clients isn't enough: under the VCI plans the suite never asks
for it. `AbstractVCIIssuerTestModule` hides `client.scope` and
`client2.scope` for `fapi_profile` `vci` and `vci_haip`, and
`VCIDetermineCredentialConfigurationTransferMethod` sets the scope to
the requested credential configuration's own `scope`, which
`VCIValidateCredentialConfigurationScopeSyntax` requires to be a single
RFC 6749 scope-token, so `IdentityCredential offline_access` can't be
smuggled in through the metadata either (confirmed against the suite
at commit `410812ef`). Running it would take the issuer issuing
refresh tokens without `offline_access`, a library policy change, not
a harness one.

## Status: the base (non-HAIP) `oid4vci-1_0-issuer-test-plan` (21 modules)

`VCIIssuerTestPlan.java` — the suite's own "alpha version - may be
incomplete or incorrect" plan — reuses the exact same 21 module classes
(2 metadata + 19 happy-flow/negative tests; no FAPI2SP battery at all,
unlike the HAIP plan) already run live above, just under
`fapi_profile=vci` instead of `fapi_profile=vci_haip`. Driven via
`run-fapi2sp-battery -base-plan`, reusing the exact same server config
generation and `unblock.go` mechanism — no new Go logic needed beyond
plan-name/variant selection, since this plan's own module list entries
pin no variant at all (`testModulesWithVariants()`'s own selector lists
are empty), so every axis `VCIIssuerTestPlanHaip.java` already pins for
the equivalent modules (`ClientAuthType=client_attestation`,
`FAPI2SenderConstrainMethod=dpop`, `FAPI2AuthRequestMethod=unsigned`,
`VCIGrantType=authorization_code`, `AuthorizationRequestType=simple`,
`VCICredentialEncryption=plain`, `FAPIOpenIDConnect=plain_oauth`,
`FAPIResponseMode=plain_response`) had to be supplied explicitly
instead, confirmed against each variant's own `@VariantParameter
name=` in the suite's Java source rather than guessed.

**Update: both of this section's own two expected skips are now closed
for real.**

`fail-invalid-key-attestation-signature` is now genuinely `PASSED`,
not self-`SKIPPED` — `cmd/conformance-issuer` now wires a real
`AttestationVerifier` (then `fixedKeyAttestationVerifier`, trusting
one fixed public key; every run now trusts key attestations by their
`x5c` chain, `issuer.X5CAttestationVerifier`, see "Runs") and
additively advertises the `attestation` proof
type (OID4VCI Appendix F.3) alongside `jwt` on the same `dc+sd-jwt`
`CredentialConfiguration` — a Wallet may use either, and
`issuer.RequestCredential` already dispatches per-request on which
proof type key an actual Credential Request's own `proofs` object
contains, so this is purely additive: every existing `jwt`-proof
module keeps working exactly as before. `issuer.resolveAttestationProofKeys`
and `haip.RecommendedAttestationProofType()` already existed and
already fully implemented this — `cmd/conformance-issuer` just never
opted in, the same "library already had it, binary never turned it
on" shape as `batch-issuance` above. The Issuer-side skip really was
legitimate before (see the spec analysis a few paragraphs up — the
HAIP §4.5.1 MUST falls on Wallets, not Issuers), so this is a genuine
coverage improvement, not a bug fix: the Issuer role now proves both
conveyance methods work, matching the Wallet role's own long-standing
coverage. Confirmed live at the time: the suite auto-selects
`attestation` for this one module whenever it's available in
metadata, regardless of `credential_proof_type_hint`. The default
battery (`haipBattery`) now leaves the module out, as its own comment
says; `run-fapi2sp-battery -credential-proof-type-hint=attestation`
(`keyAttestationBattery`: `metadata-test`, `happy-flow`,
`fail-invalid-key-attestation-signature`) drives it, run by hand
(`run-all.sh` doesn't drive it) — `happy-flow` under it is a positive sanity check that
genuine, validly-signed Key Attestation JWTs actually issue a
credential, not just that an invalid one is correctly rejected.

`fail-unsupported-encryption-algorithm` is now genuinely `PASSED`
too, not self-`SKIPPED` — `run-fapi2sp-battery` gained a
`-credential-encryption=encrypted` flag (default `plain`, unchanged)
driving `vci_credential_encryption=encrypted` for `-base-plan`, so
this module can actually run instead of self-skipping with "This test
requires vci_credential_encryption=encrypted variant." Driving the
whole base plan under this variant for the first time surfaced one
real, separate wiring gap along the way: `oid4vci-1_0-issuer-happy-flow`
itself started failing with `invalid_encryption_parameters: unsupported
zip "DEF"` — `internal/jwe` and `issuer/encryption.go` already fully
implement RFC 7516's only registered `zip` value (raw DEFLATE), gated
behind a `ZipValuesSupported` field `wiring.go` never set (nil, so
`slices.Contains` always failed) — the same "built but never turned
on" shape as the key attestation fix above, and the shared-revocation-store
bug before that. Fixed by setting `ZipValuesSupported:
[]jwe.Zip{jwe.DEF}` on both `RequestEncryption`/`ResponseEncryption`.
Confirmed live, twice for stability: all 21 base-plan modules
`FINISHED`/`PASSED` under `-credential-encryption=encrypted`, zero
regressions under the still-default `plain` variant, and the default
HAIP battery/mdoc battery both unaffected.

One real, if minor, config gap found live: `run-fapi2sp-battery`'s own
`buildPlanConfig` already carries `client_attestation.key_attestation_jwks`
as a required-but-unused placeholder (added during the HAIP battery
work above) — reused unchanged here, confirming the same
required-but-unused reasoning holds under the base profile too.

## Status: `mso_mdoc` credential format

Neither role in this repo had ever exercised `credential_format=mdoc`
against the real suite — every module above always used
`credential_format=sd_jwt_vc`. Unlike the base-plan work above, this
isn't a lower-priority "alpha" track: `mso_mdoc` is a first-class
crossing of the exact same certifiable HAIP plan already driven — its
own module list pins no `credential_format` at all, so it's always
supplied externally, matching `sd_jwt_vc`'s own treatment.

`credential/mdoc` (CBOR/COSE_Sign1/MSO) and `issuer.RequestCredential`'s
own `MdocClaims`/`MdocSigner` dispatch were already fully implemented
and unit-tested — this binary's own wiring had just never opted in
(the same "already implemented, driver never wired it" pattern as
batch-issuance and §10 encryption earlier). Added: a second
`issuer.CredentialConfiguration` (`Config.Mdoc`, `wiring.go`) issued
from the *same* `CredentialIssuerSigningKeyPEM`/`CredentialIssuerCertificatePEM`
this binary already holds for `dc+sd-jwt` — one issuer identity, two
formats, not a second throwaway key — and `credentialHandler` now
always builds both `SDJWTClaims` and `MdocClaims` per request (whichever
one the requested `CredentialConfiguration`'s own `Format` actually
needs; `issueOne`'s own dispatch silently ignores the other).

**Confirmed both ways, matching this repo's own two-tier verification
discipline:**
- **Unit-level**: `TestFullFlow_MdocCredentialIssuance` drives the
  entire stack (PAR → consent → token → nonce → credential) against a
  real `newServerMux` instance requesting the mdoc
  `CredentialConfiguration`, then fully verifies the response via
  `credential/mdoc.Verify` — IssuerAuth signature, digest-per-element,
  DocType, disclosed claims, DeviceKey binding to the proof's own key,
  validity window — not just "did we get a non-empty string back."
  Surfaced one real gap along the way: `wiring.go`'s own client
  registration hardcoded `AllowedScopes: []string{cfg.Scope}` (the
  `dc+sd-jwt` configuration's own scope only) — a second
  `CredentialConfiguration` under a different scope was rejected at PAR
  ("scope is not valid for this client") before ever reaching the
  Credential Endpoint. Fixed by appending `cfg.Mdoc.Scope` when present.
- **Live, twice for stability**: `run-fapi2sp-battery -credential-format
  mdoc` drove the 2 already-known-working sanity modules
  (`metadata-test`, `happy-flow`) under the mdoc crossing (**update**:
  it now drives all 21 OID4VCI-specific modules, `vciBattery`, see
  "Runs"); the other 40 FAPI2SP-generic battery modules don't
  exercise credential issuance format at all (`vciCredentialFormat` is
  read into `AbstractVCIIssuerTestModule` but never branched on
  anywhere else in the suite's own source), so re-running them under
  mdoc would just re-prove what the `sd_jwt_vc` battery already proved.
  Both modules `FINISHED`/`PASSED`, zero log entries at `WARNING` or
  worse, both runs. This battery's mdoc fixture issues a real
  `org.iso.18013.5.1.mDL` doctype under the `org.iso.18013.5.1`
  namespace, with all 11 ISO/IEC 18013-5 §7.2.1 Table 5 mandatory data
  elements populated (`family_name`, `given_name`, `birth_date`,
  `issue_date`, `expiry_date`, `issuing_country`, `issuing_authority`,
  `document_number`, `portrait`, `driving_privileges`,
  `un_distinguishing_sign`) — so the suite's own
  `EnsureMdocMdlMandatoryDataElementsPresent` check now runs its real
  logic against this doctype (rather than trivially passing for a
  doctype it doesn't apply to) and genuinely succeeds, confirmed
  directly in the module log: "The issued mDL contains all the data
  elements that ISO/IEC 18013-5 defines as mandatory." An earlier
  version of this fixture used a PID-shaped doctype
  (`eu.europa.ec.eudi.pid.1`) specifically to sidestep this check
  rather than satisfy it — replaced once the ISO/IEC 18013-5 draft
  spec's own Table 20 (this repo's local, untracked reference copy)
  was consulted directly for the exact mandatory-element list and
  types, the same "real spec-derived structures, not guessed"
  discipline the rest of this repo already holds itself to.
  `credential/mdoc.Claims.NameSpaces` already accepted any
  CBOR-encodable value with no library change needed; only this
  binary's own JSON fixture-config plumbing
  (`conformanceconfig.MdocConfig.Claims`, widened from
  `map[string]string` to `map[string]any`) and its own read-side
  reinterpretation (`mdocNameSpaceElementsFor` in
  `cmd/conformance-issuer/credential.go`, wrapping `birth_date`/
  `issue_date`/`expiry_date` in a `cbor.Tag` full-date and
  base64-decoding `portrait`) needed to change.

**Confirmed regression-free**: the full `sd_jwt_vc` HAIP battery (42
modules at the time) re-run clean after `buildServerConfig` started always
including the mdoc `CredentialConfiguration` alongside the SD-JWT
one — identical outcome to before this work (same one `WARNING`, one
`SKIPPED`, one `REVIEW`, rest `PASSED`).

## Status: mdoc signing certificates now ISO/IEC 18013-5 Annex B compliant

A suite upgrade (see `conformance/README.md`'s own "Conformance suite
version" section) added `ValidateMdocDsCertificateProfile`/
`ValidateMdocDsCertificateKeyUsage`/`ValidateMdocTrustAnchorIacaCertificateProfile`
checks against every mdoc's own `issuerAuth` certificate chain — this
repo's mdoc `CredentialConfiguration` had always reused the same
generic, non-ISO-compliant self-signed cert
(`internal/conformancecert.GenerateSignerAndCert`) the `dc+sd-jwt`
`CredentialConfiguration` also uses, which fails essentially every
Annex B Table B.1/B.3 requirement — confirmed live as a `WARNING`
("strict verifiers will reject credentials signed with it"), not yet
a `FAILURE`.

Fixed with a genuinely separate, dedicated mdoc-only identity rather
than trying to make the shared multi-format issuer identity comply:
Annex B's own requirements (a ≤457-day leaf validity, an mdlDS-only
extended key usage, a digitalSignature-only key usage) are specific to
mdoc document signing and would be actively wrong to impose on a
general-purpose Credential Issuer identity also used for SD-JWT VC
signing — mirroring the mdoc `CredentialConfiguration`'s own existing
separateness (distinct namespace/doctype/claims/scope/
`credential_configuration_id` from the SD-JWT one).

- `internal/conformancecert.GenerateMdocIACA`/`GenerateMdocDocumentSigner`
  build the exact certificate profile the suite's own decompiled
  source requires (not guessed from the spec text alone) — self-signed
  EC P-256 IACA root (`keyCertSign`+`cRLSign` only, `pathLenConstraint`
  exactly 0, both critical) signing a Document Signer leaf
  (`digitalSignature` only, the `1.0.18013.5.1.2` mdlDS extended key
  usage, Authority Key Identifier/CRL Distribution Points/Issuer
  Alternative Name all present) — re-implemented as regression coverage
  in `internal/conformancecert/mdoc_test.go` rather than left to only a
  live suite run to catch.
- `conformanceconfig.MdocConfig` gained three new optional fields
  (`SignerKeyPEM`/`CertificatePEM`/`TrustAnchorCertificatePEM`) —
  empty falls back to the original shared-identity behavior, so
  `cmd/conformance-issuer/mdoc_test.go`'s own minimal `MdocConfig`
  (which never sets them) keeps working unchanged.
- `run-fapi2sp-battery`'s own `generateRun` now mints this dedicated
  identity every run and threads its IACA root into `buildPlanConfig`'s
  own `credential.trust_anchor_pem` specifically for the mdoc-format
  invocation — the `sd_jwt_vc`-format invocation keeps trusting the
  original shared CA cert, since it never requests an mdoc credential.

**Live-verified, twice for stability** (`run-fapi2sp-battery
-credential-format mdoc`, full container rebuild each time): both
sanity modules `FINISHED`/`PASSED` with the certificate-profile
`WARNING` gone and every one of the suite's own ISO/IEC 18013-5
certificate checks now genuinely succeeding, confirmed directly in the
module log ("Document signer certificate complies with the ISO
18013-5 document signer certificate profile", "The configured trust
anchor complies with the ISO 18013-5 IACA root certificate profile",
"Validated the mdoc x5chain document signer certificate chain").

One further live-only gap the unit tests couldn't catch: a same-length
validity window for the Document Signer certificate and every mdoc's
own MSO (both 365 days) still triggered the suite's own
"MSO validUntil is later than the certificate's notAfter" WARNING,
because a credential is always minted some time strictly *after* the
certificate that signs it — an equal-length window guarantees the
MSO's later start time pushes its own end past the certificate's.
Fixed by widening `mdocDocumentSignerValidity` to 400 days (comfortably
under Annex B's own 457-day cap), giving enough margin over the
365-day `issuedCredentialLifetime` for any realistic gap between
config generation and credential issuance.

**Confirmed regression-free**: the default `sd_jwt_vc` HAIP battery,
the key-attestation battery (`-credential-proof-type-hint attestation`),
and the base (non-HAIP) plan (`-base-plan`) all re-run clean — every
one of those paths still uses the original shared issuer identity
unchanged (the new dedicated identity is only ever selected for the
mdoc `CredentialConfiguration`).

## Status: the Document Signer's CRL is served

Since suite commit `a84ae855` (merged 2026-10-20) the suite fetches
the CRL named by every issued mdoc's Document Signer certificate's
CRL distribution point and checks it (`FetchMdocDsCertificateCrl`,
`EnsureContentTypeMdocDsCertificateCrl`, `ValidateMdocDsCertificateCrl`,
`EnsureMdocDsCertificateCrlNextUpdateWithin90Days`,
`EnsureMdocDsCertificateNotRevokedByCrl`; ISO/IEC 18013-5 12.8.3,
Annex B.2, Table B.10). For issuance a CRL it can't fetch is a
`FAILURE`, so both mdoc sanity modules failed while the distribution
point was a placeholder `https://example.com/...` URI.

`run-fapi2sp-battery`'s `generateRun` now has the IACA issue an empty
CRL (`conformancecert.MdocCRLPEM`) and names
`http://<issuer host>:8080/mdoc-iaca.crl` — the host of `-issuer`,
`conformance-issuer` by default — as the distribution point;
`cmd/conformance-issuer` serves it (`mdoc.crl_pem`, on the plain-HTTP
`mdoc.crl_listen_addr`) inside the suite's Docker network.
