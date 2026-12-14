# Architecture

> **Status: every planned package is `(done)`**, including `conformance`
> (all four OIDF conformance-suite binaries built and each
> confirmed live against a real, locally-run OIDF conformance suite
> instance — see its own bullet below for the one deliberate, permanent
> gap). See "Package layout" below for the per-package detail;
> don't re-list packages here — that list drifted stale once before
> (it kept claiming packages were still unbuilt long after they
> individually landed) precisely because it duplicated what the
> per-package `(done)` tags below already say. Update a package's own
> bullet when it changes; this banner should only ever need to flip
> between "still some `(started)`/planned entries below" and "every
> entry below is `(done)`."

## Scope

OID4VCgo implements the full [HAIP 1.0](SPECIFICATIONS.md) profile: both
its issuance half (OID4VCI 1.0, HAIP §4) and its presentation half
(OID4VP 1.0, HAIP §5). See [SPECIFICATIONS.md](SPECIFICATIONS.md) for the
exact spec and Internet-Draft versions this targets.

HAIP is opted into rather than unconditional. Production assurance
(`AssuranceProduction`, or `walletflow` without `Development`) enforces
the HAIP requirements that bind any deployment; package `haip` gives
HAIP's configuration (its `Recommended*` functions) and checks an
issuer's HAIP-specific profiling (`haip.ValidateIssuerConfig`, which
`issuer.New` runs when `issuer.Config.Profile` is
`haip.IssuerProfile{}`); and `walletflow.ProfileHAIP` holds a
wallet to HAIP issuers. See "Relationship to FAPIgo" below for HAIP's
overrides of FAPI 2.0.

A mobile wallet SDK sits on top of this library: `walletflow`, a
session-oriented wallet over key, credential and Wallet Provider
interfaces, and `mobile`, its gomobile façade, published for iOS as the
OID4VCWallet Swift package and for Android as a Kotlin library (an AAR
released from OID4VCgo-wallet-kotlin, with no Maven repository).
[mobile/MOBILE.md](mobile/MOBILE.md) records its design and phases.

Beyond HAIP, the library also covers what a wallet meets outside
OpenID4VC's redirect flows: Safari's `org-iso-mdoc` protocol over the
Digital Credentials API (ISO/IEC TS 18013-7 Annex C, `mdocdcapi`), and
in-person presentation over BLE (ISO/IEC 18013-5, `proximity`).

## Relationship to FAPIgo

HAIP requires compliance with the applicable provisions of FAPI 2.0
Security Profile Final, with specific overrides (DPoP mandatory, PAR only
where the Authorization Endpoint is used, Wallet Attestation in place of
`private_key_jwt`/mTLS client auth, HAIP §7's own algorithm requirements —
see SPECIFICATIONS.md's "HAIP's deviations from plain FAPI 2.0"). Neither
`issuer` nor `wallet` reimplements PAR, DPoP, PKCE, or client
authentication: a Credential Issuer pairs `issuer` with a
`fapigo/server.Server` for PAR and the Authorization/Token Endpoints
(`issuer/authorization_server.go`'s recipe) and verifies the Credential
Endpoint's access tokens with `fapigo/resource` (`issuer/fapiresource`,
or `issuer/resource_verifier.go`'s recipe for a handler of your own);
a Wallet drives the Authorization Code Flow with `fapigo/client`. The one
grant FAPIgo doesn't cover, the Pre-Authorized Code Flow, is implemented
here (`issuer.ExchangePreAuthorizedCode`, `wallet.RequestPreAuthorizedCodeToken`).
`go.mod` requires a tagged FAPIgo release; a bump that passes on a
breaking or security change of FAPIgo's is itself a `fix(deps)!:`.

OID4VCgo cannot import `go-fapi/internal/*` — Go's `internal/` visibility
rule is scoped to the importing path's own module tree, and this is a
separate module (`go.idfoundry.dev/oid4vcgo` vs.
`go.idfoundry.dev/fapigo`) even though both live under the same GitHub
org. Anything this repo needs from FAPIgo's protocol core has to already
be, or become, one of FAPIgo's *public* packages (e.g. `server`,
`server/interactioncookie`, `client`, `resource`, `serverresource`,
`keys`, `keys/ephemeral`, `storage`, `storage/memstore`, `fapihttp`,
`extension`, the root `fapigo` value types) — never a reason to vendor
or reimplement FAPIgo's internals
here instead.

**`keys.KeyManager` turned out not to be reusable for credential-level
signing.** Its `SigningPurpose` is a closed `iota` enum defined entirely
inside FAPIgo (`keys/signing.go`) — `SigningRequest.Purpose` is typed to
it directly, so OID4VCgo cannot construct a request for a purpose FAPIgo
hasn't defined (credential signing, Key Binding JWT signing, key/wallet
attestation signing). Rather than block `credential/sdjwtvc` on a
FAPIgo change, it signs and verifies through this repo's own
`internal/jose` (RFC 7515 compact JWS: signing ES256 and EdDSA,
verifying ES384 and ES512 as well) against a
plain `crypto.Signer` instead. This is a real, deliberate divergence from
"reuse FAPIgo's `keys` package everywhere" — revisit it if/when FAPIgo
grows the purposes credential issuance needs, but don't assume that will
happen automatically; someone has to decide it's worth another
cross-repo change.

`storage.ClientAuthMethod` had the identical closed-enum problem for
Wallet Attestation client authentication — that one *was* worth a
cross-repo change: FAPIgo now has `storage.ClientAuthMethodAttestation`
and `internal/clientattestation` (draft-07 Client Attestation + PoP JWT
verification), gated behind `server.Config.AttestationBasedClientAuthentication`
(default off). `attestation` (below) builds the OID4VCI-specific pieces
on top of that — Key Attestation is fully self-contained here since
FAPIgo has no reason to know about it at all, while the Wallet Attestation
extra claims (`wallet_name`/`wallet_link`/`status`) needed their own
reader in this repo because FAPIgo's `clientattestation.VerifiedAttestation`
only exposes `ClientID`/`ExpiresAt`/`ConfirmationJWK` — it discards every
claim it doesn't itself model, the OID4VCI-specific ones included.

## Package layout

Every package below is marked `(done)` once it's actually implemented
and tested, `(started)` once work has begun but isn't finished, or left
unmarked if it's still just planned layout, not a finished system —
update a bullet's own tag as its package's status actually changes,
and update the status block at the top of this file only if that
changes whether *every* bullet below is `(done)`.

- **`credential/sdjwtvc`** (done) — SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc-13`, as HAIP 1.0 §9.4 pins)
  on top of base SD-JWT (RFC 9901): `Issue`/`Verify`, `SD`/`SDElement`
  markers with full recursive-disclosure support, `Parse`/`Presentation`,
  Key Binding JWT creation/verification, and `SelectDisclosures` (RFC
  9901 §7.2's own Holder-side trimming): given a Holder's own
  not-yet-resolved Issuer JWT payload and full Disclosure set, plus a
  set of paths (each a sequence of object-property names), it returns
  exactly the Disclosures needed to reveal those paths — walking
  mandatory (already-plaintext) properties directly and
  selectively-disclosable ones via the current level's own `_sd`
  array, then, once a path is fully walked, including every Disclosure
  the target value itself transitively references (§4.2.6's own
  "recursive Disclosures", array elements included) so the disclosed
  value comes through intact. `SelectDisclosuresAt` does the same for
  OpenID4VP §7.1 claims path pointers that also walk into arrays: a
  non-negative integer selects one element and `nil` (a wildcard) every
  element, an element's `{"...": digest}` placeholder bringing its
  Disclosure (RFC 9901 §4.2.4.2), indices counting only the elements
  the holder's credential has (not decoys).
  `wallet.PresentSDJWTVCSelective` is its real caller — see the
  `wallet` bullet below. Its
  tests include RFC 9901's own known-answer disclosure/digest vectors,
  not just round-trip checks.
  There's deliberately still no separate `credential` package defining a
  format-profile interface: now that `credential/mdoc` also exists, the
  two formats' `Issue`/`Verify` shapes are similar (signer/alg/claims/opts
  in, an issued artifact and a verified-claims value out) but not
  identical enough (JWS-compact string vs. a Go struct plus a separate
  `Marshal`; CBOR's namespace-scoped digest IDs have no SD-JWT VC
  analog) to derive a real interface from yet — revisit once a third
  format or an actual multi-format caller (`issuer`) needs one, rather
  than guessing at the shape now.
- **`internal/cose`** (done) — small, self-contained COSE_Sign1 (RFC 9052
  §4.2) and COSE_Mac0 (RFC 9052 §6.2) signers/verifiers, the CBOR/COSE
  equivalent of `internal/jose`: ES256 and EdDSA for signing, as there,
  plus ES384 and ES512 for the P-384 and P-521 keys ISO/IEC 18013-5 has
  an mdoc reader verify (`AlgForKey` picks one from a key's curve), and
  HMAC256 ("HMAC 256/256") for MACing, same
  `Sign`/`Verify`/`DecodeUnverified` shape, but with COSE's
  protected/unprotected header split (`Headers{Alg,KID,Typ,X5Chain}`)
  instead of JOSE's single header object. Handles the untagged COSE_Sign1
  form (matching mdoc's own `IssuerAuth = COSE_Sign1` CDDL) via
  `Sign`/`Verify`/`DecodeUnverified`; `COSE_Sign1_Tagged`
  (`#6.18(COSE_Sign1)`, which `statuslist`'s CWT-format Status List Token
  uses) via `SignTagged`/`VerifyTagged`/`DecodeUnverifiedTagged`; a
  detached COSE_Sign1 payload (mdoc's DeviceSignature, §12.4.6) via
  `SignDetached`/`VerifyDetached`; and COSE_Mac0 (mdoc's DeviceMac,
  §12.4.5, always detached — no embedded-payload form exists here) via
  `ComputeMAC`/`VerifyMAC`. Built on `github.com/fxamacker/cbor/v2` for
  raw CBOR encoding — Go's stdlib has none, and this is the repo's first
  non-FAPIgo dependency; hand-rolling CBOR itself was ruled out as
  materially riskier than hand-rolling JWS was (CBOR's major-type/
  indefinite-length/canonical-encoding surface is much larger, and a
  subtle bug there would silently break every COSE signature). It knows
  nothing about `IssuerSigned`, the MSO, `DeviceAuthentication`,
  `StatusList`, or any other caller-specific structure, nor about key
  agreement (`ComputeMAC`/`VerifyMAC` take an already-derived HMAC key —
  deriving mdoc's EMacKey via ECKA-DH/HKDF is `credential/mdoc`'s job) —
  those are `credential/mdoc`'s and `statuslist`'s own CBOR struct
  definitions on top of `fxamacker/cbor` directly, calling into this
  package only for the COSE envelope itself. Its ECDSA DER/fixed-width
  R||S conversion (the one piece of logic identical to `internal/jose`'s
  own ES256 handling, since JWS and COSE made the same encoding choice)
  lives in `internal/ecdsafixed`, shared by both rather than duplicated.
- **`internal/hkdf`** (done) — HKDF (RFC 5869) using the standard library crypto/hkdf with SHA-256
  and checked against the RFC's own three SHA-256 test vectors
  (Appendix A.1-A.3) — the one piece of key-agreement machinery
  `credential/mdoc`'s DeviceMac needs (deriving EMacKey from an ECDH
  shared secret) that `internal/cose` deliberately doesn't own.
- **`internal/jwe`** (done) — a small, self-contained JWE Compact
  Serialization (RFC 7516) encryptor/decryptor for OID4VCI 1.0 §10's
  Encrypted Credential Requests and Responses: `Encrypt`/`Decrypt` (plus
  `DecodeHeader`, mirroring `internal/jose.DecodeUnverified`'s own role
  — read `kid` to pick a private key before calling `Decrypt`). Scope is
  deliberately narrow, matching `internal/jose`'s own "curated set, not
  the full JWA registry" restraint: ECDH-ES (RFC 7518 §4.6, Direct Key
  Agreement only — no key wrapping) over a P-256 EC key for key
  management, A128GCM/A192GCM/A256GCM (RFC 7518 §5.3) for content
  encryption, and optional raw-DEFLATE compression
  (`"zip":"DEF"`) — exactly §10's own worked example combination
  (Appendix I.1). `crypto/ecdh` does the actual scalar multiplication;
  this package only implements the Concat KDF (NIST SP 800-56A §5.8.1,
  as profiled by RFC 7518 §4.6.2 — single-round only, since every `Enc`
  this package supports needs at most 32 output bytes against SHA-256's
  32-byte output) and the JWE framing around AES-GCM, the same
  narrow-primitive restraint `internal/hkdf` set for RFC 5869.
  Decryption feeds a sender's apu/apv (Agreement PartyUInfo/PartyVInfo)
  header members into the Concat KDF's OtherInfo — the OIDF suite's
  `direct_post.jwt` responses always set both; this package's own
  encryption leaves them empty, as OID4VCI's examples do. Decompression
  is capped (`maxInflatedSize`), and the Verifier refuses a compressed
  response outright, since anyone who sees a Request Object can encrypt
  to its response key. The offline Go tests decrypt six compact JWEs from
  Python's `jwcrypto`, covering each AES-GCM key size with and without
  raw DEFLATE and with distinct agreement party identifiers. The
  [fixtures and generator](internal/jwe/testdata) accompany the published
  OpenID4VP response and RFC 7518 Appendix C key derivation tests. Wired into
  both `issuer` (`DecryptRequestBody`/`EncryptResponseBody`,
  `Config.RequestEncryption`/`Config.ResponseEncryption`) and `wallet`
  (`CredentialRequest.RequestEncryption`/`.ResponseEncryption` and
  `DeferredCredentialRequest`'s own — see each package's own bullet
  below).
- **`internal/jwk`** (done) — a small, self-contained JWK (RFC 7517)
  marshaler/parser for the two key types `internal/jose` signs with
  (P-256 EC, Ed25519 OKP). Originally `attestation`'s own private
  `marshalJWK`/`matchesPublicKey` (encode-and-compare only); factored
  out once `issuer`'s Credential Endpoint also needed the reverse
  direction — parsing a Wallet-supplied `jwk` proof header into a
  `crypto.PublicKey` — rather than duplicating the encoding logic a
  second time. `attestation`'s own functions are now thin wrappers
  calling into this package, keeping their existing signatures (and
  every one of `attestation`'s own already-merged tests) unchanged.
  `JWK.Thumbprint()` computes the RFC 7638 JWK thumbprint (SHA-256
  digest of the key's required members in lexicographic order,
  base64url-encoded) directly from `JWK`'s own already-base64url X/Y/Crv
  fields, rather than re-deriving coordinates from a parsed
  `crypto.PublicKey` the way `fapigo/internal/jose`'s own equivalent
  does (that package isn't reusable here — a different module's
  `internal/` package). Cross-checked against Python's `jwcrypto`
  (`JWK(**jwk).thumbprint()`), the same independent-verification
  discipline `internal/jwe`'s own ECDH-ES tests already apply, since
  this is exactly the same kind of precisely-specified-but-easy-to-get-
  subtly-wrong construction.
- **`internal/certchain`** (done) — the one certificate-chain primitive
  every X5C-shaped resolver shares: parse a leaf-first chain and verify
  it against trust anchors (at a caller-given time, `VerifyChainsAt`),
  refusing a self-signed leaf even when it is itself a root.
  `VerifyTrustedChainsAt` narrows the verified paths to those the leaf
  policy approves and a `certrevocation.Checker` passes, so the issuer
  chain a resolver reports never runs through a revoked certificate.
- **`internal/strictjson`** (done) — the JSON decoder every trust
  boundary uses: encoding/json's decoding, refusing what parsers
  disagree on (duplicate members, compared unescaped; a member name
  matching a struct field only case-insensitively; text that isn't
  UTF-8; an escaped lone surrogate). One pass over the bytes checks all
  of it, with json.Valid's syntax, before encoding/json decodes, and
  refuses a document at its first token over a bound
  (`DefaultMaxTokens`, 131,072 values and member names; a caller with a
  tighter or a looser bound passes its own), so a document of many
  small tokens costs about what a string of its size does. Its tests
  hold it to the separate passes it replaced, kept as a test-only copy,
  on adversarial and fuzzed documents.
- **`certrevocation`** (done) — X.509 certificate revocation for a
  relying party: the `Checker` interface over a verified chain, `CRLs`
  (RFC 5280 CRLs the caller fetches and refreshes, used only when
  complete, current and signed by the certificate's issuer; a missing or
  stale list fails closed with `ErrNoCurrentCRL`, a listed serial with
  `ErrRevoked`), `Refresher` (an optional helper that fetches configured
  distribution points over FAPIgo's `fapihttp` hardened transport and
  holds the last good list from each, refusing one a configured CA
  didn't sign or that's older than the held one; its `Run` loop is
  started by the caller, never by the package), and `NoCheck`, the
  explicit opt-out. Its design mirrors
  FAPIgo's `server.ClientCertificateCRLs` for client certificates. No
  OCSP client: OCSP, or any other source, implements `Checker`. The
  verifier's issuer key resolvers require one; every other trust role
  (wallet issuer, Verifier and metadata trust, registrars, mdoc readers
  and document signers, status list signers, key attestations and
  proofs) takes an optional one, nil checking nothing, and `walletflow`
  configures each role separately.
- **`internal/readerauth`** (done) — ISO/IEC 18013-5 §9.1.4 mdoc
  reader authentication, shared by `mdocdcapi` and `proximity` so what
  a reader signs is what a holder checks: a COSE_Sign1 with a detached
  payload and the reader's chain in `x5chain`, the algorithm taken from
  the certificate's key, and Annex B's reader EKU (1.0.18013.5.1.6).
  `AuthenticationBytes` and `AuthenticationAllBytes` are the one
  construction of the detached ReaderAuthentication and the second
  edition's ReaderAuthenticationAll bytes, from the unwrapped
  SessionTranscript and the ItemsRequestBytes and DeviceRequestInfoBytes
  as received. Only the bytes are shared: each package keeps its own
  acceptance policy.
- **`credential/mdoc`** (done) — ISO/IEC 18013-5 mdoc, both roles:
  - **Issuer side**: `Issue`/`Verify` for `IssuerSigned`
    (namespace/data-element digest+salt selective disclosure, §10.3.3),
    the Mobile Security Object (§12.3.4), and `IssuerAuth` (built on
    `internal/cose`), plus `CoseKey` for `DeviceKeyInfo.DeviceKey` (the
    mdoc analog of SD-JWT VC's `cnf.jwk`). Field order in
    `IssuerSignedItem`/`MobileSecurityObject` matches §10.3.3/§12.3.4's
    own CDDL exactly and the package's CBOR encoder isn't configured for
    canonical/sorted map keys — both deliberate, since together they
    make the encoding reproduce a real issuer's byte-for-byte: its tests
    include five of ISO/IEC 18013-5's own Annex D.4.1.2 worked-example
    digests (string, tagged-date, and array-of-structs element values),
    checked against the exact SHA-256 values that worked example
    publishes, not just round-trip checks. `IssuerSigned.Marshal`/
    `UnmarshalIssuerSigned` handle the actual §10.3.3 CBOR wire form.
  - **Holder/presentation side**: `SignDeviceSignature`/
    `VerifyDeviceSignature` (ECDSA/EdDSA mdoc authentication, §12.4.6)
    and `ComputeDeviceMAC`/`VerifyDeviceMAC` (ECDH-agreed MAC
    authentication, §12.4.5, P-256, P-384 or P-521 with both keys on
    one curve — see `deriveEMacKey`'s own doc
    comment for why Ed25519 can't do this one) for `DeviceSigned`
    (§10.3.3), plus `CheckKeyAuthorizations` (§12.8.2 step 1) — now a
    real consumer, `verifier.VerifyResponse`'s own mdoc path, via the
    `VerifiedMSO.KeyAuthorizations` field `Verify` populates from the
    verified MSO's own `DeviceKeyInfo.KeyAuthorizations` (added
    alongside `oid4vpmdoc`, since `CheckKeyAuthorizations` existed
    before but nothing exposed the field it needs to call it).
    `SessionTranscript` construction (`DeviceEngagement`, `EReaderKey`,
    `Handover`, §12.7.1) is explicitly out of scope — every function
    that needs it takes `SessionTranscriptBytes` as an opaque,
    caller-supplied value, since building it for an OID4VP presentation
    is that spec's own "Handover" concern, not ISO/IEC 18013-5's
    proximity-flow one; see `oid4vpmdoc` for that caller.
    `DeviceSigned.Marshal`/`UnmarshalDeviceSigned` handle the actual
    §10.3.3 CBOR wire form.
  - Both `IssuerSigned` and `DeviceSigned` cache the exact bytes they
    authenticated (`rawItems`/`nameSpacesBytes`) rather than re-deriving
    them from the decoded Go value on every `Marshal`/`Verify` call —
    necessary because Go randomizes map iteration order, so a
    native-map-typed element value could otherwise encode differently
    each time, breaking a previously-valid digest or signature purely
    from re-encoding, not any real tampering. Both types' own doc
    comments cover this; both have a regression test (a multi-key native
    map element, verified reliably across many Issue/Sign →
    Marshal/Unmarshal → Verify cycles) that fails deterministically
    without the cache and passes reliably with it.
  - MSO revocation (the optional `status` member, §12.3.6) is wired in
    for both of its mechanisms: `Status` on
    `MobileSecurityObject` now carries either `StatusListRef`
    (status_list, matching draft-ietf-oauth-status-list's own
    `StatusListInfo` `{idx, uri}` shape plus §12.3.6.2's own additional
    optional `certificate` field) or the new `IdentifierListRef`
    (identifier_list, §12.3.6.4's ISO-specific alternative — `{id, uri,
    ?certificate}`, revoking by ID membership in an externally-hosted
    list rather than a bit index), each flattened onto `Claims`
    (`Claims.Status`/`Claims.IdentifierList`) and surfaced on
    `VerifiedMSO.Status *Status` the same way. §12.3.6 itself presents
    these as two alternative ways to implement MSO revocation, not a
    pair whose simultaneous use it explicitly forbids (the CDDL marks
    both members independently optional, with no stated exclusivity);
    `Issue` nonetheless rejects a `Claims` value that sets both, as
    this package's own conservative default. This package still never
    imports
    `statuslist` — resolving a `Status` pointer into an actual fetch
    and bit/identifier check against the referenced list is entirely
    the caller's own job, the same split `credential/sdjwtvc.Claims.Status`
    already draws; for status_list, `statuslist` has the CWT/COSE
    encoding that needs (`StatusListRef.CWTStatusClaim`/
    `ParseCWTStatusClaim`), and for identifier_list, `identifierlist`.
- **`statuslist`** (done) — Token Status List (`draft-ietf-oauth-status-list-14`, as HAIP 1.0 §9.4 pins),
  both encodings: bit-packing and ZLIB compression (`Pack`/`Unpack`,
  `New`/`Decode`, shared by both; compressed at zlib's default level and
  Huffman-only, keeping the smaller, since the highest level the draft
  recommends takes seconds over a large, sparse list), Status List Token issuance/verification
  in JWT/JOSE (§5.1, §6.2 — `IssueToken`/`VerifyToken`, built on
  `internal/jose` for the same `keys.KeyManager`-isn't-reusable reason
  `credential/sdjwtvc` is) and CWT/COSE (§5.2, §6.3 —
  `IssueTokenCWT`/`VerifyTokenCWT`, built on `internal/cose`; issued as
  COSE_Sign1_Tagged, the form draft-12's example used, while
  `VerifyTokenCWT` accepts either form, since draft-14's example is
  untagged and the normative text requires neither), HAIP 1.0 §6.1's
  certificate-chain form of both (`IssueTokenX5C`/`IssueTokenCWTX5Chain`
  put the signer's chain in `x5c`/protected `x5chain`, without the trust
  anchor; `CheckX5C`/`CheckCWTX5Chain` verify that chain to a trust
  anchor pool, refuse a self-signed signer, and check the token with the
  leaf's key), the Referenced Token `status` claim for each
  (`StatusListRef`/`ParseStatusClaim` and
  `StatusListRef.CWTStatusClaim`/`ParseCWTStatusClaim` — the same shape
  `credential/sdjwtvc`'s `Claims.Status` expects for JOSE, and covered by
  a test that wires the two packages together), and `Check`/`CheckCWT`,
  the §8.3 steps 3-7 orchestration for each. Around those, `Fetcher`
  fetches a Status List Token over https (at most three https redirects, content type
  checked, size capped, and only from public addresses unless
  `AllowLoopback`/`AllowPrivate` is set, checked when the connection
  is dialled, through a transport built once per address policy and
  reused, so connections and TLS sessions are kept alive), `Checker`
  fetches and checks a Referenced Token's status against a trust anchor
  pool in one call, and `Cache` keeps the tokens Checkers verified, by
  uri and media type, until the earliest of the token's exp, its iat
  plus ttl, and its `MaxAge` (5 minutes by default), bounded in entries
  and bytes. It keeps what a full verification found that depends on
  the token's bytes alone (the signer's chain the token carries, whose
  leaf's key its signature verified under, its parsed claims, and its
  list decompressed), not the token. A kept token is never trusted for
  being kept: every hit verifies that chain again to the calling
  Checker's own roots at its own clock, with its policy, revocation and
  issuer binding, and checks the token's iss, sub, size and times again.
  Only the signature, typ, parse and decompression aren't redone, so a
  hit costs a chain verification, whatever the list's size. Concurrent
  misses share one fetch, which the first to verify it decompresses for
  all. A failed fetch, or a token a check refused, is kept for
  `MaxFailureAge` (30 seconds): the checks in that time fail with the
  fetch's error, or verify the kept token again rather than fetch it. An
  `identifierlist.Checker` takes the same `Cache`. `Publisher` is an
  `http.Handler` serving a signed token in either encoding by
  `Accept`, cached for `CacheFor` so unauthenticated requests don't
  each cost a signature (`Invalidate` drops the cache when a status
  changes), with one signature per form for concurrent requests, made
  off the request; it keeps serving an unexpired token when re-signing
  fails (`OnError`), and answers an `If-None-Match` naming its strong
  ETag with 304 — `internal/listhttp`, shared with `identifierlist`'s
  `Publisher`. Each replica signs its own tokens unless
  `Publisher.Tokens` (a `TokenStore`) shares them: then one
  replica at a time holds a lease and signs the list's token, and the
  others serve the stored one. `Allocator` hands out a Referenced
  Token's index: uniformly
  random and never reused (draft-14 §12.4, §12.5.1, §13.3), reserved
  atomically in an `IndexStore` (`MemoryIndexStore` for tests; a
  durable store in production), moving to the next list at its
  `FillLimit` and returning `ErrListsFull` when none has room; its
  `Statuses` feeds a `Publisher` and its `SetStatus` refuses an index
  never handed out. `IndexStore.Delete` forgets a list retired for
  good, which no token in circulation names (`statuslisttest` checks
  a store of your own). The CWT profile's ttl/
  status_list/status claim keys (65534/65533/65535) are still "TBD
  (requested assignment)" in the IANA CWT Claims Registry as of the
  draft version this targets — see `cwt.go`'s own comment, and update if
  IANA finalizes different values before this package is relied on in
  production. Tests include draft-14 §4.1's own known-answer bit-packing
  vectors, its Appendix's 2^20-entry compressed vector, and (for the CWT
  profile) draft-12's two tagged §5.2/§6.3 examples and draft-14's
  untagged §5.2 example, decoded and checked field-by-field — not just
  round-trip checks. The passport-vdc demo issues and checks real
  revocation with it (`examples/passport-vdc`'s README, "Revocation").
- **`identifierlist`** (done) — ISO/IEC 18013-5 §12.3.6.4's identifier
  list, a profile of the Token Status List CWT (§12.3.6.3's Status List
  Token rules apply): a COSE_Sign1_Tagged with typ
  `application/identifierlist+cwt`, the signer's x5chain protected, and
  an identifier set at claim 65530, `{"identifiers": {bstr => {}}}`
  (Annex D.6's shape), in place of `status_list`. `IssueToken` signs one with no cache and no I/O, so
  an issuer can pre-sign it on a schedule and serve the bytes statically
  (as `application/identifierlist+cwt`, exactly); it refuses what a
  reader would (no exp, an empty identifier, an oversized list).
  `Publisher` is optional sugar over it (`Token`, and a cached
  `ServeHTTP` that keeps serving an unexpired token when re-signing
  fails, reports failures to `OnError`, and answers `If-None-Match` by
  a strong ETag). `VerifyToken` verifies the
  protected x5chain to roots, the signature, typ, the claims (no
  `status_list`) and `statuslist`'s time rules with exp required
  (§12.3.6.3; the rules are shared, in `internal/jwtdate`, as is the
  x5chain signer step, in `internal/cose`); `Check` adds §12.3.6.2's binding — the
  MSO reference's `certificate` as sole anchor when it names one, else a
  path through the CA that signed the document signer
  (`mdoc.IdentifierListTrust`, `StatusTrust`'s sibling), given the MSO's
  verified document signer path, and refuses a check with neither unless
  `VerifyOptions.UnboundSigner` decides the signer — then sub, and
  reports revocation fail-closed. `Checker` adds fetching through `statuslist.Fetcher`, and
  serves any number of credentials. Its CBOR claims are its own, on
  `internal/cose` for the envelope, like `statuslist`'s. Verification
  accepts the typ without its `application/` prefix too, and
  `IssueOptions.Typ` issues that non-conformant form for Relying Parties
  that require it. `verifier.StatusPolicy` (and `RequireValidStatus`)
  checks a presented mdoc's identifier list with an
  `identifierlist.Checker` built from its `statuslist.Checker`.
- **`attestation`** (done) — OID4VCI Appendix D, Key Attestation: fully
  self-contained `Issue`/`Parse`/`Verify`, plus `VerifiedClaims.KeyAttested`
  implementing Appendix D.1's own MUST ("the Credential Issuer MUST
  validate that the JWT used as a proof is signed by a key contained in
  the attestation") via a minimal JWK marshal/match for the two key types
  `internal/jose` supports (P-256 EC, Ed25519 OKP). Also Appendix E's
  three OID4VCI-specific Wallet Attestation claims
  (`ParseWalletAttestationClaims`) — deliberately *not* the base
  Client Attestation JWT handshake itself, which lives in FAPIgo's
  `internal/clientattestation` (see "Relationship to FAPIgo" above for
  why this package only reads claims FAPIgo's own verification discards,
  never re-verifies a signature FAPIgo already checked). Tests include
  OID4VCI 1.0's own Appendix D.1 and Appendix E worked examples.
- **`walletprovider`** (done) — the Wallet
  Provider role, which decides whether to mint what `attestation`
  mints: it registers wallet instances from platform evidence, records
  their per-issuance instance keys, issues HAIP §4.4.1 Wallet
  Attestations and §4.5.1 (OID4VCI Appendix D) Key Attestations
  claiming only what that evidence proved, and revokes instances
  through its own Token Status List, which issuers already
  check (`haip.WalletAttestationStatusList`,
  `issuer.StatusListAttestationStatus`). `Config`/`Dependencies`/`New`
  in `issuer`'s shape; `New` refuses a signer whose certificate isn't
  the chain HAIP and FAPIgo's `X5CAttesterChain` expect (not
  self-signed, no anchor, naming `Config.Identifier` as a URI SAN, no
  other role's extended key usage). Rules:
  - **Evidence in production.** A registration, a Wallet Attestation for a
    new instance key, or a Key Attestation request without evidence is
    refused. Development permits a test verifier, and omitting the
    assurance level selects development with a startup warning. Tests
    and emulators plug in an `EvidenceVerifier` of
    their own (`walletprovidertest.FakeVerifier`, never for
    production). Under `Config.Assurance = AssuranceProduction`, `New`
    refuses `FakeVerifier`, or a type embedding it, by a mark it
    embeds (`internal/testonly`), so no exported interface gains a
    method for it. Production also requires sealed stores, unless
    `Config.UnsealedStores`, as the issuer's does, and has each evidence
    verifier check its own settings through the optional
    `ConfigurationCheck`, as `issuer.New` has its dependencies do:
    `appattest` refuses `AllowDevelopment`, and `androidkey` a
    `StatusSource` with `AllowLoopback`.
  - **Evidence is pluggable, by `Kind`.** An `EvidenceVerifier` is
    given the evidence, the consumed challenge (one-use, short-lived,
    bound to a `Purpose`), the keys the request names and, after
    registration, the instance; it returns what it proved per key
    (security level, `KeyBinding`, user authentication) and of the app
    and device. Android Key Attestation attests each key itself
    (`KeyBindingAttested`); Apple App Attest attests the app, which
    then signs for keys (`KeyBindingAppAssertion`), with its App
    Attest key kept as `Instance.Credential` and its assertion counter
    advanced through `InstanceStore.Update`'s compare-and-swap.
  - **Claims come from policy, never the app.** `Policy` sets the
    accepted platforms, security levels, minimum app versions and
    verified boot, and is applied again at every attestation, so
    tightening it refuses existing instances. A Key Attestation's
    `key_storage`/`user_authentication` come only from
    `Policy.KeyStorage`, keyed by verified evidence; an app-asserted
    (iOS) key matches only a row naming `KeyBindingAppAssertion`, so
    nothing is claimed for one unless the integrator says so.
  - **An installation, and a key per issuance.** An `Instance` (HAIP's
    Wallet Instance, one installation) registers once with a
    *registration key* that signs its requests and is never named to
    an issuer. A Wallet Attestation's `cnf` is an *instance key*
    (`InstanceKey`) the wallet makes per issuance, so no two
    Credential Issuers see the same attestation, key or status entry
    (HAIP §4.4.1, attestation-based client auth §11.1): platform
    evidence vouches for it at its first Wallet Attestation, after
    which it's recorded against the instance (`InstanceKeyStore`) and
    reused without evidence. Only the provider knows which instance
    keys are whose.
  - **Status is per instance key, and lists rotate by period.** Each
    instance key holds a `statuslist.Allocator` index (two bits, so
    SUSPENDED fits) that its Wallet Attestations and the Key
    Attestations issued with it (`KeyAttestationRequest.InstanceKey`)
    reference. Indices come from the current period's lists
    (`Config.StatusListPeriod`, at least every attestation TTL, so a
    live attestation names the current period's list or the
    previous one's): a key used in a later period moves to a fresh
    index there, keeping the old one, while its list is served, as
    `InstanceKey.PreviousStatus`, through `InstanceKeyStore.Update`'s
    compare-and-swap. So capacity is per period, not for every key
    ever recorded. `Suspend`/`Resume`/`Revoke` and `RevokeWhere` act
    on the instance and set both indices of every one of its keys:
    the state first, then the statuses, then `Instance.KeyStatusesFor`,
    so a transition whose status writes fail part-way stays pending
    until a retry, a `FinishTransitions` or `RevokeWhere` run or the
    instance's next (refused) request sets the rest. `FinishTransitions`
    also reads back a recently suspended or revoked instance's
    statuses (`RevokeWhere` a revoked one's), which a racing
    transition whose process died may have overwritten. Status writes aren't
    transactional with the instance's record, so pending is a state of
    its own, not one rolled back. `Provider.StatusLists` serves the
    lists of the periods a live
    attestation may name (and only those with an index handed out),
    signed with the attestations' own key, the binding issuers check
    by default.
  - **Nothing grows for good.** A key's record carries `RetainUntil`,
    its last period's start plus `Config.InstanceKeyRetention` (at
    least three periods, 90 days by default), after which the store
    may delete it (sqlstore's `Sweep` does): a key used again after
    that is a new key, needing evidence. `Provider.SweepStatusLists`
    keeps the oldest period a slower replica may still serve, then
    deletes retired lists through `statuslist.IndexStore.Delete`.
    It walks back until eight consecutive periods are empty. A later
    sweep finishes any interrupted deletion. A record naming a deleted list is fine:
    the list isn't served, so status changes pass it by and the key
    moves on its next use. The same sweep gives a key recorded before
    retention the `RetainUntil` its last use would have set, when the
    store can list such keys (`UnretainedInstanceKeyLister`): from its
    list's period, or, on the single list from before periods, from
    the current one, since any use since would have moved it. That
    single list is deleted by hand, once. Instances themselves are
    kept.
  - **Later requests are signed.** `SignRequest`/`VerifyRequest` are a
    short JWT over method, path, body hash and a `PurposeRequest`
    challenge, signed with the registration key. The signature is
    checked before the instance's state is reported or the challenge
    consumed, so a forged request learns nothing and burns nothing.
  - **A key is one instance's, once.** `InstanceStore.Create` refuses
    a second instance with the same registration key thumbprint, and
    `InstanceKeyStore.Create` a second record of an instance key,
    atomically, as a unique column does; a registration key is never
    an instance key (`ErrInstanceKeyRegistered`).
  - **Its own versioned HTTP protocol.** No standard defines how a
    wallet talks to its provider, so `Provider.Handler` serves a small
    JSON protocol under `/v1/` (challenge, instances,
    wallet-attestation, key-attestation, the status lists) and
    `walletprovider.Client` speaks it, over fapihttp's hardened
    transport and following no redirect. Bodies are bounded in bytes
    (`MaxRequestBytes`) and in JSON tokens (a few dozen per key a Key
    Attestation request may name), and decoded strictly (unknown,
    duplicate or case-folded members refused, a key's members among
    them); refusals are fixed error codes and
    descriptions, the internal error going to `Dependencies.Logger`
    only; every signed request that doesn't verify — unknown instance,
    wrong key, used challenge — gets one identical 401. Rate limiting
    is the integrator's: wrap the handler.
    [`mobile/WALLET_PROVIDER.md`](mobile/WALLET_PROVIDER.md) is the
    protocol's contract: the Kotlin and Swift libraries'
    `HttpWalletProvider` and this package's `Client` are its clients.
  - **`walletprovider/androidkey`** verifies Android Key Attestation
    chains (Google's roots and attestation status list, authorization
    lists, root of trust, the calling app with every signing
    certificate digest allowed), and `androidkey.EvidenceVerifier`
    makes it the provider's `EvidenceVerifier` for evidence of kind
    `android-key`: one key's chain, DER certificates concatenated. It
    lives in the subpackage, importing `walletprovider`, so the core
    imports no platform code.

  `sqlstore` keeps its durable stores (`DB.WalletProviderInstances`,
  `DB.WalletProviderInstanceKeys`, `DB.WalletProviderChallenges`, with
  `DB.StatusIndices` for its status list indices and
  `DB.StatusListTokens` for the lists' tokens its replicas share).

  `walletprovider/appattest` verifies Apple App Attest: the
  attestation object at registration, then assertions over client data
  naming the request's keys, the counter stored by the provider's
  compare-and-swap. The Swift library's `HttpWalletProvider` is its
  client.
- **`issuer`** (done) — the OID4VCI Credential Issuer role (server
  side). Done so far: `Config`/`Dependencies`/`New` (mirrors
  `fapigo/server.Config`/`server.New`'s own shape — required fields, no
  implicit defaults, an opt-in-gated Nonce Endpoint the same way
  FAPIgo gates CIBA on `Endpoints.BackchannelAuthentication` being set);
  `NonceStore`/`RequestNonce` implementing the Nonce Endpoint (§7),
  mirroring `fapigo/storage.NonceStore`'s own Issue/Consume,
  single-use-on-consume shape exactly, or, with
  `Dependencies.NonceKeys`, stateless HMAC-tagged nonces that the
  unauthenticated endpoint issues without writing and the Credential
  Endpoint spends once (`NonceSpender`); `Metadata` (§12.2.4) covering
  `credential_issuer`, `credential_endpoint`, `nonce_endpoint`, and
  `credential_configurations_supported` with `format`/`scope`/
  `cryptographic_binding_methods_supported`/`proof_types_supported`
  (including `key_attestations_required`), plus both formats'
  format-specific parameters: `vct` (`credential/sdjwtvc`, JOSE-alg-string
  `credential_signing_alg_values_supported`) and `doctype`
  (`credential/mdoc`, numeric-COSE-alg-number
  `credential_signing_alg_values_supported` via a distinct
  `CredentialSigningAlgValuesSupportedCOSE []cose.Alg` field — the wire
  form needs bare JSON numbers here, not JOSE strings, per OID4VCI 1.0
  Appendix A.2.2, checked against that appendix's own non-normative
  example), and `credential_request_encryption`/`credential_response_encryption`
  (§10, §12.2.4 — `Config.RequestEncryption`/`Config.ResponseEncryption`,
  see below), `batch_credential_issuance` (§12.2.4 —
  `Config.BatchCredentialIssuance`): besides what `Metadata` advertises,
  `RequestCredential`'s own `checkBatchSize` now enforces `BatchSize` as
  an actual cap on a Credential Request's own `proofs` array size —
  nil caps at exactly 1 (reading §12.2.4's own "the presence of this
  parameter means the issuer supports more than one key proof" as
  implying absence means it doesn't), a set value caps at `BatchSize`.
  The cap is on the array's own size, not the number of Credentials
  ultimately issued: an attestation proof's own `attested_keys` can
  still fan out to more Credentials than that, since the fan-out
  happens *within* one array entry, not across it (confirmed by a
  dedicated test sending one attestation proof with two attested keys
  against an issuer with no `BatchCredentialIssuance` configured at
  all, which still succeeds). Top-level `display` (§12.2.4 —
  `Config.Display`), and
  `credential_metadata` (Appendix A — `CredentialConfiguration.CredentialMetadata`,
  covering its own `display` and `claims` arrays, shared verbatim by
  both formats — mdoc's own claims use the same `credential_metadata`
  mechanism, just with a two-element `path` of `[namespace, element]`
  per Appendix A.2.2's own example, not a separate mdoc-specific
  member; the `path`'s own Claims Path Pointer, per Appendix C, is kept
  as a plain `[]any` rather than reusing `dcql.Path`, since describing
  display metadata never needs that OID4VP-specific package's own
  `Select`/evaluation behavior); and `RequestCredential` implementing the
  Credential Endpoint (§8) for immediate (non-deferred) issuance, both
  formats and both the `jwt` and `attestation` proof types, with batch
  support native to §8.2's own `proofs` parameter (one Credential per
  resolved binding key — a `jwt` proof contributes one, an `attestation`
  proof contributes one per entry in its own `attested_keys`, per
  Appendix F.3's own "SHOULD issue a Credential for each cryptographic
  public key" guidance). `RequestCredential` takes an `AuthorizedRequest`
  as an already-verified-access-token input rather than verifying the
  token itself — that needs full HTTP request context this package has
  no reason to touch, ordinarily built from
  `fapigo/resource.Verifier.Verify`'s own result — and a
  `CredentialRequest` carrying caller-supplied `sdjwtvc.Claims`/
  `mdoc.Claims` templates (this package has no user database; resolving
  what data belongs in a credential is the caller's job), with `CNF`/
  `DeviceKey` overwritten once per resolved binding key. Every
  Credential of a batch is built from those templates, so anything that
  must differ between them — a Token Status List reference above all,
  which HAIP 1.0 §6.1 requires to be unique per Credential — is set in
  `CredentialRequest.PerCredential`, called once per Credential with its
  own copy of the claims (`CredentialInstance`); a batch in which two
  Credentials would still carry the same status reference is refused.
  Authorization is checked per request: a `credential_configuration_id`
  is issued only when the access token grants it, by the configuration's
  `scope` or an `openid_credential` authorization detail naming it, so a
  configuration without a scope is never issued by default; when that
  detail carries `credential_identifiers`, only `credential_identifier`
  is accepted (§8.2). An `attestation` proof must assert one of the
  `key_storage`/`user_authentication` levels the configuration's
  `key_attestations_required` accepts, and each key a key attestation
  attests must be a key for an algorithm the configuration lists for
  it: beside a `jwt` proof, the `jwt` proof type's
  `proof_signing_alg_values_supported`, as for the proof's own key;
  under the `attestation` proof type, whose list is the attestation's
  own signature's (Appendix F.3), either proof type's. A `jwt` proof
  is dated by the consumed `c_nonce` or, with no Nonce Endpoint, by
  its `iat` within `Limits.MaxProofAge` (Appendix F.4). Signing keys
  (`SDJWTSigner`/`MdocSigner`) and the attestation trust policy
  (`AttestationVerifier`) are new `Dependencies` fields, each required
  only when a configured credential/proof type actually needs it — see
  their own doc comments. A jwt-type proof's own binding key may be
  conveyed as `jwk` (always available, resolved inline), or as `kid`/
  `x5c` when the new `Dependencies.ProofBindingKeys`
  (`ProofBindingKeyResolver`) is configured — this package takes no
  position on how a `kid` or `x5c` header actually maps to a trusted
  key (DID resolution, an x5c chain's own trust anchor, a private
  registry, ...), the same "resolving trust is the caller's job" split
  `AttestationVerifier` already draws for a Key Attestation's own
  `kid`/`x5c`/`trust_chain`. A verified key attestation's revocation is
  `Dependencies.AttestationStatus`'s (`AttestationStatusChecker`);
  `StatusListAttestationStatus` checks a Token Status List `status`
  claim with a `statuslist.Checker`, binding the list's signer to the
  attestation's own key (or, with `ListSignerUnderAttesterCA`, to the CA
  that issued its signing certificate) so that under shared roots one
  Wallet Provider can't decide another's attestations. Its engine is
  `internal/attestationstatus`, which `haip.WalletAttestationStatusList`
  reaches through it. Refusals (not VALID, an unreadable claim, none
  where `RequireStatus` wants one) wrap `ErrKeyAttestationRevoked`;
  anything undecided is a server error, and under production assurance
  `New` requires its Fetcher hardened, its signers' `Revocation`
  decided and a `Cache`; the binding key is re-encoded as a JWK of
  its public members only for `cnf.jwk`, however it was conveyed — a
  `jwk` header too, so nothing else a Wallet put there reaches the signed
  credential, and one carrying a private key is refused (Appendix F.4). `DecryptRequestBody`/`EncryptResponseBody`
  implement §10's Encrypted Requests/Responses on top of `internal/jwe`,
  shared verbatim by both the Credential Endpoint and Deferred
  Credential Endpoint (§9.1's own "using the parameters from the
  credential_request_encryption object" — the same
  `Config.RequestEncryption` governs both). `DecryptRequestBody`
  resolves which of `Config.RequestEncryption.Keys` to decrypt an
  incoming request with from the JWE header's own `kid`, rejecting an
  unencrypted request when `Required` is set (§10's own "SHOULD be
  rejected"); its second return value, `wasEncrypted`, must be passed
  through to `CredentialRequest.RequestWasEncrypted` (or
  `DeferredCredentialRequest`'s own field), which `RequestCredential`/
  `RequestDeferredCredential` check against `ResponseEncryption` being
  set, enforcing §8.2-18's own "Credential Request encryption MUST be
  used if the credential_response_encryption parameter is included, to
  prevent it being substituted by an attacker." `EncryptResponseBody`
  encrypts a marshaled Response per the Wallet's own
  `credential_response_encryption` object (a single `jwk`/`enc`/`zip`),
  validating both against `Config.ResponseEncryption`'s own declared
  support — Metadata's own `alg_values_supported` is always exactly
  `["ECDH-ES"]`, the only alg `internal/jwe` implements, so there's no
  Go field to set it from. Both functions operate purely on bytes/
  Content-Type, deliberately not on `http.ResponseWriter`: a caller's
  own glue calls `DecryptRequestBody` before unmarshaling a request and
  `EncryptResponseBody` after marshaling a Response, the same
  "expose the pieces" boundary `AuthorizedRequest`'s own doc comment
  already draws for access token verification. The package also
  offers ready-made handlers built from those pieces:
  `(*Issuer).CredentialHandler` (the Credential Endpoint, access token
  check, request decryption, proof verification, issuance and
  response encryption), `DeferredCredentialHandler`,
  `NotificationEndpointHandler`, and `NewMetadataHandler` (the
  Credential Issuer Metadata, signed per §12.2.3 to a Wallet that
  asks for `application/jwt`). New error type `Error` (§8.3.1.2's own
  closed set of Credential Request/Response error codes, all HTTP 400) with a
  `WriteJSON` mirroring `fapigo/resource.Error`'s own shape (Code/
  PublicDescription safe to expose, Unwrap for logs only). See
  `CredentialRequest`'s own doc comment for what's deliberately out of
  scope (`di_vp`, unbound credentials — add each when a concrete
  consumer needs it; `RequestCredential` itself never defers issuance,
  see the Deferred Credential Endpoint below for that half).
  `credential_identifier`-based requests (§8.2, RFC 9396's own
  `authorization_details` mechanism) are supported too: a new
  `AuthorizedRequest.AuthorizationDetails []oid4vci.AuthorizationDetail`
  (parsed by the caller from the verified access token's own
  `authorization_details` claim — see `resource_verifier.go`'s own
  updated recipe) and `CredentialRequest.CredentialIdentifier`, resolved
  by a new private `resolveCredentialConfiguration`/
  `resolveCredentialIdentifier` pair — exactly one of
  `CredentialConfigurationID`/`CredentialIdentifier` may be set; the
  latter bypasses the `Scopes` check entirely, since the matched
  `AuthorizationDetail` is itself the grant.
  `oid4vci.AuthorizationDetail` (RFC 9396 §2/§5.1.1/§6.2's own
  `openid_credential` type) lives in the root package, not here — once
  `wallet` needed the exact same wire shape too (see its own bullet
  below), this became the same "shared value types only where
  semantics match" split `CredentialOffer` and friends already live
  there for; it started out as `issuer`'s own type in the PR that added
  this, moved here immediately after.
  *Minting* `credential_identifier` values into a Token Response is the
  Authorization Server's own job: for the Authorization Code Flow
  that's `fapigo/server`, already RAR-capable; for the Pre-Authorized
  Code Flow, `ExchangePreAuthorizedCode` does it itself, via a new
  `PreAuthorizedCodeRecord.CredentialConfigurationIDs` — when
  non-empty, a new private `mintAuthorizationDetails` generates one
  fresh `credential_identifier` per entry (the same `randomID` helper
  `RequestNonce`/`currentDPoPNonce` already used, factored out of both
  once a third near-identical inline copy would otherwise have existed)
  and embeds the result both in the issued access token's own claims
  (`AccessTokenParams.Claims["authorization_details"]`, for a later
  `RequestCredential` call to recover via a caller's own
  `AuthorizedRequest.AuthorizationDetails` adaptation) and directly on
  `ExchangePreAuthorizedCodeResult.AuthorizationDetails`, which
  `WriteJSON` echoes in the Token Response (§6.2) — this package never
  round-trips a self-contained token's own claims back out of itself,
  so the result carries the same value independently.
  Also implements the
  Credential Offer (§4): `CreateCredentialOffer` builds and validates a
  `CredentialOffer` (`credential_issuer`, `credential_configuration_ids`,
  and `Grants` — the `authorization_code` and pre-authorized_code Grant
  Types, including `tx_code`) and returns it either embedded by value in
  an `openid-credential-offer://` deep-link URI, or — when
  `CreateCredentialOfferRequest.ByReference` is set — stored via a new
  `Dependencies.CredentialOffers` (`CredentialOfferStore`) and returned
  as a `credential_offer_uri` reference, mirroring FAPIgo's own PAR
  request_uri pattern (random 256-bit reference, `Config.Limits.CredentialOfferLifetime`-bounded).
  `GetCredentialOffer` is the domain method behind the HTTP GET request
  a Wallet makes to dereference one (§4.1.3) — served at
  `Config.CredentialOfferEndpoint`, deliberately not part of `Endpoints`
  since, unlike Credential/Nonce, this URL is never advertised in
  Credential Issuer Metadata. A pre-authorized_code grant's own code
  (and an authorization_code grant's own issuer_state) remain
  caller-supplied at offer-construction time — issuing one is still the
  caller's job (see `PreAuthorizedCodeStore`'s own doc comment) — but
  redeeming a pre-authorized_code is now this package's own job too,
  via `ExchangePreAuthorizedCode` (see below); redeeming issuer_state
  is still the Authorization Endpoint's job, via
  `oid4vci.IssuerStateExtension`.
  Also implements the Deferred Credential Endpoint's own polling
  protocol (§9): `RequestDeferredCredential` retrieves a
  `DeferredTransactionRecord` by its `transaction_id` from a new
  `Dependencies.DeferredTransactions` (`DeferredTransactionStore`),
  checks it's bound to the requesting client (when both the record and
  the request resolve to a known `ClientID`), and either returns the finished
  `credentials` (invalidating the transaction per §9.1's own MUST), a
  `transaction_id`/`interval` pair (`Config.Limits.DeferredIssuancePollInterval`)
  when still pending, or `credential_request_denied` when this issuer
  can no longer issue it. `Endpoints.DeferredCredential` is now
  advertised in Metadata's own `deferred_credential_endpoint`, unlike
  `CredentialOfferEndpoint`. This package never creates or resolves a
  Deferred Issuance transaction itself — deciding a Credential isn't
  ready yet, and later deciding it is, is an entirely deployment-
  specific business process that writes directly to the store; see
  `DeferredTransactionRecord`'s own doc comment. Also implements the
  Notification Endpoint (§11): `RequestNotification` validates a
  Notification Request's shape (`notification_id`, one of the three
  `NotificationEvent` values, and an `event_description` restricted to
  §11.1's own character set), retrieves its `NotificationRecord` from a
  new `Dependencies.Notifications` (`NotificationStore`), checks it's
  bound to the requesting client the same way Deferred Issuance does,
  and — only if `Dependencies.NotificationHandler` is configured, since
  §11 makes reacting to an event optional even for a Credential Issuer
  that supports the endpoint — hands the event off to it; this package
  has no notification-triggered business logic of its own. Unlike
  `NonceStore`/`DeferredTransactionStore`, `NotificationStore` has no
  `Consume`/`Invalidate`: §11's own idempotency requirement means a
  repeated Notification Request for the same `notification_id` must
  keep succeeding. `IssueNotificationID` generates and persists a fresh
  `notification_id` (256-bit, matching this package's other reference
  values) bound to the requesting client; `RequestCredential` now calls
  it once per issuance flow when `Endpoints.Notification` is
  configured, setting `CredentialResponse.NotificationID` — a caller
  resolving a Deferred Issuance transaction should call it too, before
  setting `DeferredTransactionRecord.NotificationID`, since an
  unregistered value fails validation at `RequestNotification`.
  `Endpoints.Notification` is advertised in Metadata's own
  `notification_endpoint`. With this, every OID4VCI 1.0 Credential
  Issuer endpoint this repo scoped in exists. An issuer can pair with a
  FAPIgo Authorization Server.
  `Issuer.AuthorizationServerHandlers` serves discovery and token requests.
  FAPIgo owns PAR, authorization, client authentication, DPoP and its OAuth
  grants. The issuer owns pre-authorized code redemption. Register
  `oid4vci.IssuerStateParameter()` on the server and read the offer's
  `issuer_state` at the application's consent step.
  `issuer/resource_verifier.go` is the matching documentation-only
  recipe for the other side of that same handshake: adapting
  `fapigo/resource.Verifier.Verify`'s own `AuthorizationContext` — not
  `ExchangeAuthorizationCode`'s result, which mints the token rather
  than verifies one presented back to the Credential/Deferred
  Credential/Notification Endpoint, where DPoP/mTLS proof-of-possession
  actually gets checked — into `RequestCredential`'s own
  `AuthorizedRequest`. `CredentialHandler` serves the whole Credential
  Endpoint (token check, parse and decrypt, issue, encrypt, errors)
  with the caller deciding only what to issue, in `Prepare`, which runs
  only once the request is authorized and its proofs verified.
  The application must limit the claims it issues to the grant. In
  `Prepare`, call `Issuer.NarrowToAuthorizedClaims` with the request's
  `ResolvedConfigurationID` and `AuthorizedClaims`, or perform equivalent
  narrowing. The handler checks
  tokens through the `AccessTokenVerifier` interface, which
  `issuer/fapiresource` implements with a `fapigo/resource.Verifier`,
  so `issuer` itself still doesn't import `fapigo/resource`. With the
  Authorization Server in the same process, that verifier comes from
  `fapigo/serverresource.NewVerifier`, built from the server's own
  config and stores, as `cmd/conformance-issuer` and the passport-vdc
  issuer do, with `Options.Resource` set to the Credential Issuer.
  The token's audience travels on `AuthorizedRequest.Audience`, and
  the Issuer refuses one that doesn't name it, so Credential Issuers
  sharing an Authorization Server each take only the tokens issued for
  them. Which one a token is issued for is the Wallet's `resource`
  choice unless the Authorization Server is wired to keep it to the
  Credential Issuer that authorized it: `Issuer.AuthorizationResources`
  is the consent step's grant, denying a request that names another
  issuer, and `RedeemedPreAuthorizedCode.Resource` restricts a
  pre-authorized token to the issuer that redeemed the code, whose
  `ExchangePreAuthorizedCodeRequest.Resources` refuses any other
  `resource` the Token Request names.
  `DeferredCredentialHandler` and `NotificationEndpointHandler` do the
  same for the Deferred Credential (§9) and Notification (§11)
  Endpoints, over `ProtectedEndpointConfig{URL, Tokens}`: the first
  answers 200 with the Credentials or 202 with `transaction_id` and
  `interval`, encrypted when asked; the second answers 204.
  Deferral starts in the Credential Request itself: setting
  `CredentialRequest.Defer` (from `Prepare`, or a direct
  `RequestCredential` caller) makes `RequestCredential` check the
  request and its proofs, consuming the nonce, then save a pending
  `DeferredTransactionRecord` — the configuration, the proofs' binding
  keys as public JWKs, the key attestations that attested them, the
  client, a deployment `Reference` and an `ExpiresAt`
  (`Limits.DeferredTransactionLifetime`) — and answer 202 with a random
  256-bit `transaction_id` and `interval`.
  Preserve the original authorized paths or already narrowed claims in the
  application's deferral record. Use them when constructing `DeferredIssuance`.
  `CredentialInstance.KeyAttestation` gives immediate and deferred hooks the
  verified attester, signing-key thumbprint, dates and protection levels for
  the instance's own binding key. A missing attestation yields nil.
  `IssueDeferredCredential` later verifies those key attestations again
  (signature, `exp`, status), denying the transaction if one no longer
  verifies, and holds the stored keys to the configuration as it is
  then (the algorithms their proof type takes, its
  `key_attestations_required`), denying it if they no longer meet it,
  then issues one Credential per stored key from the content
  it's given, exactly as an immediate issuance would, with a
  `notification_id` bound to the stored client;
  `DenyDeferredCredential` refuses it. `DeferredCredentialHandlerConfig.Resolve`
  lets a deployment decide at poll time instead, only for the polling
  client's own transaction. `DeferredTransactionStore` gained `Create`
  and an atomic `Update` for this (with `issuertest` contract cases),
  and `cmd/conformance-issuer`'s `deferred` config runs the whole flow
  against the OIDF suite, which follows the 202 with one poll.
  `ParseDeferredCredentialRequest`/`ParseNotificationRequest` are their
  parsers, for a handler of your own. A request's
  `credential_response_encryption` is checked before its nonce is
  consumed or its deferred transaction invalidated, so one the issuer
  can't encrypt to doesn't use either up.
  `ExchangePreAuthorizedCode` (done) implements the Pre-Authorized Code
  Flow's own Token Request/Response (§6.1/§6.2) — the one grant type
  entirely outside `fapigo/server`'s scope, the same way it's outside
  `fapigo/client`'s (see `wallet.RequestPreAuthorizedCodeToken`'s own
  doc comment for the client-side half of that same boundary), so this
  is genuinely new code rather than a wrapper. It consumes a
  `PreAuthorizedCodeRecord` via a new `Dependencies.PreAuthorizedCodes`
  (single-use, the same shape `NonceStore` already establishes), checks
  a `tx_code` match, then expiry and the requested
  `authorization_details` in `Consume`'s `accept` callback — in the
  store's own atomic step, before the code is consumed, so a request
  the code doesn't allow leaves it redeemable — and mints an access
  token via a new `Dependencies.AccessTokens` (`AccessTokenIssuer`)
  bound to the request's DPoP key by its RFC 7638 thumbprint.
  `AccessTokenIssuer` is this package's own independent interface
  rather than a reuse of `fapigo/server.AccessTokenIssuer` directly —
  Go interface satisfaction needs an exact parameter-type match, so a
  deployment already using `server.JWTAccessTokens` for its paired
  Authorization Server writes a thin adapter (shown in
  `AccessTokenIssuer`'s own doc comment) rather than this package
  importing `fapigo/server`. The Token Request's DPoP proof is the
  Authorization Server's to verify, before the code is consumed, and
  arrives as `ExchangePreAuthorizedCodeRequest.Verified`: with
  `VerifiedPreAuthorizedCode`, `fapigo/server`'s
  `AuthenticateAttestedClient` and `VerifyTokenRequestBinding` verify
  the client and the proof; with `AnonymousPreAuthorizedCode`,
  `fapigo/server.Server.VerifyTokenRequestDPoP` (FAPIgo v0.66.0)
  verifies the proof without a client, after the embedder has refused
  a request that authenticates one. Either way the Token Endpoint has
  one DPoP replay record and one nonce policy (RFC 9449 §8, §11.1), so
  a proof accepted at one grant is refused at the other, and its
  `use_dpop_nonce` challenge is `fapigo/server`'s. Up to v0.56.0 the
  issuer verified an anonymous redemption's proof itself
  (`internal/dpop`, with its own `DPoPReplay` and `DPoPNonces`); that
  separate record let one proof be used at both grants. The DPoP nonce
  challenge surfaced a real wire-format bug in
  `wallet.RequestPreAuthorizedCodeToken`'s own retry logic — see the
  `wallet` bullet below.
  `NewError` builds an `*Error` for a caller's own handler to return
  (e.g. `credential_request_denied`), and `issuertest` holds contract
  tests for a caller's own implementation of each store interface.
- **`wallet`** (done) — the Wallet's OID4VCI role (client side): credential-offer
  resolution, proof-of-possession generation, deferred/notification
  handling. Built on `fapigo/client`. `ResolveCredentialOffer` decodes a
  Credential Offer either by value or by reference (§4.1.2/§4.1.3), the
  latter via `fapigo/fapihttp.Client.Fetch`'s own SSRF/size/redirect
  hardening — appropriate given §13.5's own warning that an offer is
  unauthenticated, untrustworthy input regardless of how it arrived.
  `GenerateProof` signs a jwt-type key proof (Appendix F.1), binding it
  via a "jwk" header — the common case, embedding the key material
  inline. `GenerateProofWithKeyID`/`GenerateProofWithX5C` sign the same
  proof shape but bind via "kid"/"x5c" instead, for a Credential Issuer
  that already trusts a key by identifier or certificate rather than
  needing it conveyed inline; this package takes no position on how
  kid/x5c resolve to a trusted key on `issuer`'s own side (see
  `issuer.ProofBindingKeyResolver`'s doc comment above). Since
  `RequestCredential`'s own `Keys` field only ever builds jwk-conveyed
  proofs, a caller wanting kid/x5c passes either method's result
  through the new `CredentialRequest.JWTProofs` field instead — appended
  alongside `Keys`' own generated proofs in the outbound "jwt" array, so
  a request may mix both binding styles in one batch.
  `GenerateProofWithKeyAttestation` signs a jwt proof carrying a Key
  Attestation in its `key_attestation` header (key in `jwk`), and
  `GenerateProofWithAttestedKeyIndex` the same proof naming the key by
  its index in the attestation's `attested_keys` (`kid` `"0"` for the
  first, no `jwk`), the form ETSI TS 119 472-3 has issuers require.
  `GenerateAttestationProof`
  builds the other key proof this package supports: a Key Attestation
  JWT (Appendix D.1) for the attestation proof type (Appendix F.3), by
  delegating to `attestation.Issue` — the same package `issuer`'s
  Credential Endpoint already verifies an attestation proof against —
  after setting `iat` and, when a c_nonce is given, `nonce` (Appendix
  F.3's own "the c_nonce value provided by the Credential Issuer MUST
  be provided in the key attestation's nonce parameter"). Unlike a
  jwt-type proof, `RequestCredential` doesn't build this one itself
  (the nonce must already be baked into the signed attestation before
  the Credential Request goes out), so a caller drives `RequestNonce`,
  then `GenerateAttestationProof`, then `RequestCredential` — passing
  the result as `CredentialRequest.Attestation` — in that order.
  Building a Key Attestation is, in most real deployments, a secure
  element's or an OS attestation service's job rather than pure
  application logic; `GenerateAttestationProof` exists for the cases
  where the caller's own signer can produce one directly (e.g.
  testing, or a software-only wallet). `RequestCredential` accepts
  either or both of `CredentialRequest.Keys`/`.JWTProofs` (jwt proof
  type — one generated proof per `crypto.Signer` in `Keys`, plus
  `JWTProofs`' own pre-built proofs, concatenated into one batch) or,
  mutually exclusive with both, `.Attestation` (attestation proof
  type — a single pre-built Key Attestation JWT, itself requesting a
  batch whenever it attests multiple keys, per Appendix F-5.2's "SHOULD
  issue a Credential for each cryptographic public key"), POSTs the
  Credential Request, and parses the Credential Response — completed
  Credentials (HTTP 200) or, if the Issuer instead defers issuance at
  this very first response (HTTP 202, transaction_id/interval — §8.3's
  own deferred-at-first-response case), a polling hint to pass to
  `RequestDeferredCredential`. `CredentialRequest.CredentialIdentifier`
  is §8.2's own alternative to `CredentialConfigurationID` — exactly
  one of the two may be set — for presenting a
  `credential_identifier` a prior Token Response's own
  `authorization_details` (RFC 9396 §6.2) granted; for the
  Pre-Authorized Code Flow, `RequestPreAuthorizedCodeToken`'s own
  `PreAuthorizedCodeTokenResult.AuthorizationDetails` parses that
  parameter out (`issuer.ExchangePreAuthorizedCode`'s own
  counterpart, see the `issuer` bullet above); for the Authorization
  Code Flow, parsing it out of whatever `fapigo/client` returns is the
  caller's own job, the same split this package already draws for
  acquiring that token in the first place. This closes the loop a
  same-session `issuer`-side PR left open (client-side support was
  its own explicitly flagged follow-up) — proven with a genuine
  mint-then-consume round trip, not just each side's own unit tests,
  in `TestWalletPreAuthorizedCodeRoundTrip_WithCredentialIdentifier`.
  `RequestCredential` POSTs the request and parses the response via a
  narrow `ProtectedResourceClient` interface
  (`Do(ctx, *http.Request) (*http.Response, error)`) rather than
  importing `fapigo/client`'s own `*client.ResourceClient` type by
  name — satisfied by it directly (identical method signature), but
  this package's own tests don't need `fapigo/client`'s TokenSet/DPoP
  machinery just to exercise the wire format. `RequestNonce` covers the
  Nonce Endpoint's own client side (§7.1), and
  `RequestAttestationChallenge` fetches an Authorization Server's
  Attestation Challenge (attestation-based client auth §8) for the next
  Client Attestation PoP. `FetchCredentialIssuerMetadata` fetches the
  Credential Issuer Metadata (§12.2) over the hardened fetcher; with
  `Config.IssuerMetadataRoots` it asks for the signed form (§12.2.3,
  HAIP 1.0 §4.1) and uses it only once its `x5c` chains to those roots
  and its `sub` names the issuer, and `Config.RequireSignedIssuerMetadata`
  refuses metadata that isn't signed that way. `BuildAuthorizationRequest`
  translates a resolved Credential Offer's own `authorization_code`
  grant (its `issuer_state`, via `fapigo/extension.Set`) and the
  caller's own resolved scope(s) into a `client.BeginAuthorizationRequest`
  — the only Authorization Code Flow wiring this package adds, since
  driving `BeginAuthorization`/`HandleAuthorizationResponse`/`ExchangeCode`
  themselves, and turning the result into a sender-constrained client
  via `(*client.Client).ProtectedResource`, is squarely `fapigo/client`'s
  own public API (the `issuer`-side mirror of never wrapping
  `fapigo/server`'s own Authorization/Token Endpoints).
  `fapigo/client`'s own defaults already satisfy HAIP 1.0 §4's
  Authorization Code Flow requirements with no override needed
  (`ProfileFAPISecurity` always uses PAR+PKCE; its `SenderConstrain`
  zero value is already DPoP; `client.RecommendedAlgorithms` already
  picks ES256), and HAIP §4.4.1's Wallet Attestation client
  authentication is now supported too: `storage.ClientAuthMethodAttestation`
  (added so `fapigo/server` can verify one — see "Relationship to
  FAPIgo" above) is paired with `fapigo/client`'s own
  `Dependencies.Attestation`/`Config.Algorithms.ClientAttestationPoP`,
  which build and sign the Client Attestation + PoP JWT pair per
  request. Proven end to end (a real `fapigo/client` wallet against a
  real `fapigo/server` Authorization Server) by
  `cmd/conformance-issuer`'s own `TestFullFlow_RealClientDrivesAttestationAuth`.
  `RequestDeferredCredential` polls the Deferred Credential Endpoint
  (§9.1/§9.2) via the same `ProtectedResourceClient` and access token
  as `RequestCredential`. Both share one result type, `CredentialResult`,
  and one parsing helper, `parseCredentialResult` — §9.2's own text
  ("the Deferred Credential Response MUST use the credentials parameter
  as defined in Section 8.3 ... MUST use the interval and transaction_id
  parameters as defined in Section 8.3") means the two endpoints'
  responses are one wire shape, not two; a caller inspects which of
  `CredentialResult`'s own fields are set to know whether a result is
  the completed Credentials or a `transaction_id`/`interval` polling
  hint — `interval` arrives as a plain JSON number of seconds,
  converted to `time.Duration`. `RequestCredential`/`RequestDeferredCredential`
  both also implement §10's Encrypted Requests/Responses, symmetric
  with `issuer`'s own `DecryptRequestBody`/`EncryptResponseBody`:
  setting the new `CredentialRequest.RequestEncryption` (or
  `DeferredCredentialRequest`'s own field) encrypts the outbound
  request body to the Issuer's own published
  `credential_request_encryption` key — the caller supplies one JWK
  from it via `RequestEncryption.RecipientJWK`, or has
  `EncryptionFromMetadata` choose one — and setting
  `.ResponseEncryption` additionally requests an encrypted Response:
  `prepareResponseEncryption` generates a fresh ephemeral P-256 key
  pair per call, and `postCredentialResult` (the shared POST/parse
  helper both endpoints already used) decrypts the Response
  transparently, so the `CredentialResult` a caller receives is always
  plaintext regardless. Setting `ResponseEncryption` without
  `RequestEncryption` is rejected client-side (§8.2-18's own
  substitution-attack-prevention MUST), and so is a Response that
  doesn't honor a requested encryption, or one that arrives encrypted
  when none was requested — §8.3's own "this is done regardless of the
  content" means the Issuer must always follow through either way. A
  Credential Error Response is never decrypted (§8.3.1.2's own
  "Credential Error Responses are never encrypted, even if a valid
  Credential Response would have been"), so `postCredentialResult` only
  attempts decryption for a 200/202 status.
  `RequestNotification` implements the
  Notification Endpoint's own client side (§11.1): naturally
  repeatable, matching §11's own idempotency requirement, so there is
  nothing here to track as "already sent" — a `NotificationHandler`-style
  callback belongs to `issuer`'s own side, not a Wallet's.
  `RequestPreAuthorizedCodeToken` implements the Pre-Authorized Code
  Flow's own Token Request/Response (§6.1/§6.2) directly, rather than
  through `fapigo/client`: that grant type
  (`urn:ietf:params:oauth:grant-type:pre-authorized_code`) is entirely
  outside `fapigo/client`'s own scope (OID4VCI-specific, not a FAPI 2.0
  or base OAuth 2.0 grant), and `fapigo/client` exposes no generic
  DPoP-signed Token Request primitive for a grant type it doesn't itself
  implement. It builds the RFC 9449 DPoP proof itself via the new
  `GenerateDPoPProof`, reusing the same `internal/jose`/`internal/jwk`
  primitives `GenerateProof` already relies on, and retries exactly once
  on a DPoP nonce challenge — the same one-retry behavior
  `(*client.ResourceClient).Do` applies for its own resource requests.
  `dpopNonceChallenge` originally checked for a `WWW-Authenticate:
  ... use_dpop_nonce` header, RFC 9449 §9's own resource-server-only
  challenge shape; §8's Authorization-Server-side challenge (what a
  Token Request actually gets) is HTTP 400 plus a plain JSON
  `{"error":"use_dpop_nonce",...}` body instead, no `WWW-Authenticate`
  at all. This went undetected until `issuer.ExchangePreAuthorizedCode`
  actually implemented nonce-challenge support (see the `issuer` bullet
  above) and its real `Error.WriteJSON` output was fed through this
  same retry logic in a genuine round-trip test — the two test fixtures
  that had hand-crafted a `WWW-Authenticate` header to exercise this
  path were themselves testing the bug, not real Authorization Server
  behavior. Fixed to check the JSON body's own `"error"` member
  (reusing `parseError`) instead. Client authentication is opt-in:
  §6.1 makes it OPTIONAL for this grant, but HAIP 1.0 §4.4.1 requires
  it, so `PreAuthorizedCodeTokenRequest.ClientAttestation` (an
  `fapigo/client` `*client.Client` configured for
  `storage.ClientAuthMethodAttestation` is one) adds the Wallet
  Attestation and a fresh Client Attestation PoP, built as for the
  Authorization Code Flow. `PreAuthorizedCodeTokenRequest.Resource`
  sends RFC 8707 resource indicators. No `authorization_details` is
  sent. `(*Wallet).DPoPResourceClient` is the sender-constrained
  `ProtectedResourceClient` for the access token this returns: each
  request carries `Authorization: DPoP` and a fresh DPoP proof with
  `ath`, retried once on a `use_dpop_nonce` challenge (the
  Authorization Code Flow's token goes through `fapigo/client`'s
  `(*client.Client).ProtectedResource` instead). `GenerateDPoPProof`
  and `DPoPAccessTokenHash` stay exported for a caller building its
  own resource client.
- **`dcql`** (done) — the Digital Credentials Query Language
  (OID4VP §6/§7): `Query`/`CredentialQuery`/`CredentialSetQuery`/
  `ClaimsQuery`/`TrustedAuthoritiesQuery`, each with a `Validate()`
  checking the spec's own structural MUSTs (non-empty arrays, `id`
  uniqueness, `meta` presence as an object, `claim_sets` referencing
  only declared claim ids, no two `claims` entries addressing the same
  `path`), `SDJWTVCMeta`/`MdocMeta` (Appendix B.3.5/B.2.3, the two
  Credential Format Identifiers this repo issues), and `Path`/
  `PathElement` (§7's own Claims Path Pointer: string/wildcard/
  non-negative-integer components, custom JSON marshaling for the
  string-or-null-or-integer wire form). Deliberately a *shared* package
  rather than living inside `verifier` — both `verifier` (construction)
  and `wallet` (evaluation — matching a Query against held credentials)
  need the identical wire shape, the same split the root `oid4vci`
  package already draws for OID4VCI's own wire types. `Path.Select`
  implements §7.1's own JSON-based evaluation semantics
  (object-key/wildcard/array-index selection, left to right, tested
  against §7.3's own worked "Arthur Dent" example verbatim) — the one
  shared low-level primitive both `verifier.VerifyResponse` (checking a
  returned Presentation actually carries what a Claims Query asked for)
  and `wallet.MatchDCQLQuery` (deciding which held credential satisfies
  a whole Query) need identically; the higher-level decision each makes
  with its result stays role-specific. mdoc's §7.2 form has no
  `Select` equivalent — `MdocNamespaceAndElement` already reports its
  only two possible components; looking those up is a plain map access
  once a caller has decoded the mdoc's own namespace structure.
  `CredentialQuery.SatisfiedBySDJWTVCClaims` goes one level up from
  `Path.Select` itself: given a "dc+sd-jwt" credential's own already-
  resolved claims, it checks the *whole* Credential Query is satisfied
  (`vct` among `SDJWTVCMeta`'s own `VCTValues`, plus `Claims`/
  `ClaimSets` per §6.4.1's own "Selecting Claims" rule — see
  `selectedClaimPaths` below) — again one shared check both `verifier`
  (does a returned Presentation satisfy what was asked) and `wallet`
  (does a held credential satisfy a Credential Query at all) need
  identically, factored out after the two were caught duplicating it.
  It's now a thin wrapper around `SelectedSDJWTVCClaimPaths`, its own
  richer twin: on success, that one also returns exactly which
  `Claims` entries' own `Path`s the winning combination resolved (the
  no-`ClaimSets` case's own `Claims`, or the first satisfiable
  `ClaimSets` option's own `Path`s) — `wallet.PresentSDJWTVC`'s own
  minimal-disclosure trimming (see the `wallet` bullet below) needs
  precisely this to know which Disclosures to keep, not just whether
  the Credential Query is satisfiable at all.
  `CredentialQuery.SatisfiedByMdocClaims`/`SelectedMdocClaimPaths` are
  the "mso_mdoc" twins: `docType` must match `MdocMeta`'s own
  `DoctypeValue`, and `Claims`/`ClaimSets` the same way, each `Claims`
  entry a `Path.MdocNamespaceAndElement`-shaped two-component path
  checked against the given namespace/element-value map — its own
  consumer is `wallet.presentMdocSelectively` (see the `wallet` bullet
  below), the mdoc-side counterpart to `SelectedSDJWTVCClaimPaths`'s
  own `wallet.PresentSDJWTVC` consumer.
  `selectedClaimPaths` (private, shared by both `Selected*` methods via
  a format-specific `present(Path) error` closure) implements §6.4.1
  exactly: when `ClaimSets` is empty, every `Claims` entry must
  resolve (and every one of their own `Path`s is returned); when both
  are set, at least one `ClaimSets` option must resolve *in full*,
  checked in the given order and returning satisfied as soon as one
  does (§6.4.1's own "the Wallet SHOULD return the first option that
  it can satisfy"), returning exactly that option's own `Path`s.
- **`mdocdcapi`** (done) — both sides of `org-iso-mdoc`, ISO/IEC TS
  18013-7 Annex C: an mdoc requested and presented over the W3C Digital
  Credentials API without OpenID4VP, the only protocol Safari supports.
  `BuildRequest` builds the `DeviceRequest` (one `DocRequest`, signed by
  each reader as a `ReaderAuthAll` and by the first as its
  `ReaderAuth`) and the `EncryptionInfo` (a nonce and a fresh P-256
  key); `VerifyResponse` opens the HPKE-encrypted `DeviceResponse`
  (`crypto/hpke`: DHKEM P-256, HKDF-SHA256, AES-128-GCM, the session
  transcript as `info`) and verifies the document with
  `credential/mdoc`, the device signature over the Annex C session
  transcript `[null, null, ["dcapi", SHA-256([EncryptionInfo,
  origin])]]`, and that only requested elements were disclosed. It
  reuses `oid4vpmdoc`'s DeviceResponse codec and `verifier`'s issuer
  key resolvers. A separate package rather than part of `verifier`:
  it's an ISO protocol, not OpenID4VP. `ForTransactions` hands the
  Verifier side to `verifier.Transactions` (`BeginMdocDCAPI`,
  `HandleMdocDCAPIResponse`), which keeps each request's `Pending` for
  the caller and, as for an OpenID4VP answer, requires every requested
  element unless the request sets `AllowWithheld`. The wallet side, for an iOS
  document provider: `ParseRequest` decodes the request for the origin
  the platform reports; `VerifyReader` checks its `ReaderAuthAll` (or,
  from a first-edition reader, every `DocRequest`'s `ReaderAuth`)
  against the wallet's reader roots (`ReaderTrust`, with an optional
  `LeafPolicy`: `RequireReaderAuthenticationEKU` requires ISO/IEC
  18013-5 Annex B's reader authentication EKU, 1.0.18013.5.1.6),
  taking the algorithm from the certificate's key, never the
  signature's header; `Respond` discloses
  only consented, requested elements, device-signs the session
  transcript and seals the `DeviceResponse` to the request's key,
  returning the `EncryptedResponse` iOS hands back. Both sides build
  `ReaderAuthentication`/`ReaderAuthenticationAll` with the same
  functions (`internal/readerauth`), so what one signs is what the
  other checks. `ParseRequest` takes a web origin only
  (`scheme://host[:port]`), and bounds the work a request can cause
  (`MaxRequestBytes`, `MaxDocRequests`, `MaxReaderSignatures`,
  `MaxRequestedElements`). The iOS demo wallet's document provider
  answers it in Safari (see [mobile/MOBILE.md](mobile/MOBILE.md)).
- **`oid4vpmdoc`** (done) — the OID4VP-specific wire structures the
  "mso_mdoc" Credential Format's own Presentation needs on top of
  `credential/mdoc`'s own ISO/IEC 18013-5 primitives:
  `BuildSessionTranscriptBytes` implements Appendix B.2.6.1's own
  `OpenID4VPHandover`/`SessionTranscript` construction (redirect flow
  only — `DeviceEngagementBytes`/`EReaderKeyBytes` both CBOR null,
  `Handover = ["OpenID4VPHandover", sha256(CBOR(OpenID4VPHandoverInfo))]`
  where `OpenID4VPHandoverInfo = [client_id, nonce, jwkThumbprint,
  response_uri]`) — checked byte-for-byte against Appendix B.2.6.1's
  own published worked hex example, not just round-tripped.
  `MarshalDeviceResponse`/`UnmarshalDeviceResponse` implement ISO/IEC
  18013-5 §10.3.2/§10.3.3's own `DeviceResponse`/`Document` CBOR
  structures (a thin wrapper around `credential/mdoc.IssuerSigned`/
  `DeviceSigned`, which already handle their own inner CBOR forms),
  always exactly one `Document` per `DeviceResponse` (HAIP §5.3.1's own
  MUST for multiple returned mdocs: "each ISO mdoc MUST be returned in
  a separate DeviceResponse") and `status` always `0` ("OK").
  Deliberately a **shared** package (imported by both `verifier` and
  `wallet`) rather than duplicated per role, for a stronger reason than
  `dcql`'s own shared checks: `DeviceSigned` is a cryptographic
  signature/MAC *over* `SessionTranscriptBytes`, so the Wallet building
  a Presentation and the Verifier checking it MUST compute byte-for-byte
  identical bytes or verification fails outright — a drift here isn't
  just an inconsistency, it silently breaks interop.
  `BuildDCAPISessionTranscriptBytes` implements Appendix B.2.6.2's own
  `OpenID4VPDCAPIHandover`/`SessionTranscript` construction for the DC
  API flow — same null `DeviceEngagementBytes`/`EReaderKeyBytes`,
  `Handover = ["OpenID4VPDCAPIHandover", sha256(CBOR(OpenID4VPDCAPIHandoverInfo))]`
  where `OpenID4VPDCAPIHandoverInfo = [origin, nonce, jwkThumbprint]` —
  an Origin/nonce/response-encryption-key-thumbprint triple instead of
  `BuildSessionTranscriptBytes`'s own client_id/nonce/thumbprint/
  response_uri quadruple, since Appendix A.2's own supported-parameter
  list for the DC API drops `response_uri` entirely (the response comes
  back through the DC API's own platform transport, never an HTTP
  POST) and unsigned DC API requests drop `client_id` too (Appendix
  A.2's own "the client_id parameter MUST be omitted in unsigned
  requests") — checked byte-for-byte against Appendix B.2.6.2's own
  published worked hex example, the same rigor
  `BuildSessionTranscriptBytes` was held to. Wired into both
  `verifier` (`buildMdocSessionTranscriptBytes`) and `wallet`
  (identically named) — see their own bullets below.
- **`proximity`** (done, BLE and NFC) — ISO/IEC 18013-5 in-person
  presentation, both roles, as bytes in and bytes out: `DeviceSession`
  (mdoc) and `ReaderSession` (reader). QR device engagement with one BLE
  retrieval method (mdoc peripheral server or central client mode), the
  SessionTranscript with a null Handover, SKReader/SKDevice derivation,
  and AES-256-GCM SessionEstablishment/SessionData with implicit
  per-direction counters, so replayed or reordered messages fail to
  decrypt. `ParseDeviceRequest` keeps the request's element order and
  exact `ItemsRequestBytes`. `BuildDeviceResponse` reuses
  `credential/mdoc`'s `SelectNameSpaces`/`SignDeviceSignature` and
  `oid4vpmdoc.MarshalDeviceResponse`, whose encoding is the
  single-document DeviceResponse exactly. The reader parses responses
  itself, because `oid4vpmdoc.UnmarshalDeviceResponse` refuses a
  response with only `documentErrors`. `ReaderSession.Verify` checks
  the issuer chain at a caller-given time
  (`internal/certchain.VerifyChainsAt`, added for this), `mdoc.Verify`,
  the device signature or MAC over its own transcript, key
  authorizations, and that only requested elements came back; then the
  reader's Verifier decisions (`WithAssurance`, `WithIssuerRevocation`,
  `WithIssuerAuthorization`, `WithStatus` reusing `verifier.StatusPolicy`
  through `Verified.Credential`), required under production as
  `mdocdcapi` requires them. A
  declined or unmatched request is a status-20 termination, not
  `documentErrors`, following Multipaz. Tests reproduce ISO/IEC
  18013-5 Annex D byte for byte (hex from Multipaz's `TestVectors.kt`).
  NFC engagement (`NewNFCDeviceSession`/`NewNFCReaderSession` for
  static handover, `NewNFCNegotiatedDeviceSession`/
  `NewNFCNegotiatedReaderSession` for negotiated handover over TNEP)
  puts the exact Handover Select and Request bytes in the transcript;
  the Annex D tests check the negotiated transcript. NFC data retrieval
  (`NewNFCDataDeviceSession`/`NewNFCDataReaderSession`, and their
  negotiated forms) carries the session over NFC instead of BLE.
  `CombinedDeviceSession` offers QR and NFC at once as independent
  sessions; native code keeps the one the reader connects with.
  Reader authentication (§9.1.4): `WithReaderAuth` signs each request,
  and `VerifyReaderAuth` checks one document's against the holder's
  `ReaderTrust`, sharing `internal/readerauth` with `mdocdcapi`. The
  holder's request-level path, `DecodeDeviceRequest` and
  `VerifyDeviceRequest`, also reads the second-edition draft's
  `readerAuthAll` and `deviceRequestInfo` (use cases, document sets,
  purpose hints, as the CD ballot resolution draft defines them and
  Multipaz 0.102.0 builds them, within fixed resource limits), and
  each document request's `requestInfo` (alternatives and issuer
  identifiers, `DocRequest.RequestInfo`), into an opaque `DeviceRequest` that owns copies of what it
  read. Every signature must verify; with `readerAuthAll` its first
  trusted signer is the reader (no fallback to per-document signers),
  and coverage of the information by a verified whole-request signature
  is reported apart from trust. `mdocdcapi` keeps its own policy (first
  trusted `ReaderAuthAll`, else complete per-document signatures) and
  doesn't expose the information. `walletflow.ProximityPresentation`
  uses the request-level path and exposes `RequestInfo()`; the mobile
  `request_info` JSON and the Kotlin and Swift `requestInfo` carry it.
  A request the holder can't parse or answer gets an in-session
  `ErrorResponse` (status 11 or 12). Over BLE a device that never saw
  the engagement can be the first to write, as the service UUID is in
  the clear: until a message decrypts, `DeviceSession.TrySessionEstablishment`
  and, for a reader in mdoc peripheral server mode,
  `ReaderSession.TryVerify` reject one that doesn't, a bare status
  included, and leave the session waiting, so the app can pass over
  that device. The holder takes an EReaderKey of at most
  `MaxEReaderKeyBytes` with only an ephemeral key's COSE_Key
  parameters, a kid and alg only of RFC 9052's types and at most 64
  bytes, and a negotiated NFC Handover Request of at most
  `MaxHandoverRequestBytes`: its device key signs both as sent.
  The transport — BLE GATT, and chunking — stays in the mobile
  app, as does the NFC radio; see `proximity/README.md`. Not yet:
  BLE L2CAP, and more than one request per session.
- **`proximity/nfcapdu`** (done) — NFC's byte protocols for
  `proximity`, with no I/O: ISO/IEC 7816-4 command APDUs, the Type 4
  Tag the mdoc emulates (`Holder`, which also serves TNEP negotiated
  handover and NFC data retrieval's DO53 ENVELOPE / GET RESPONSE
  chaining), and the reader's side as an `Exchange` that yields one
  command at a time and returns TNEP's waits rather than sleeping, so
  native code keeps cancellation. The native app passes it APDUs.
  Fuzzed at every parser (commands, DO53, TNEP records, the holder
  over command sequences, and the reader over fuzzed responses).
- **`verifier`** (done, `dc+sd-jwt`+`mso_mdoc`) — the OID4VP Verifier role.
  `BuildAuthorizationRequest` builds and signs a HAIP-§5-profiled
  redirect-flow Authorization Request: a JAR Request Object
  (`"typ":"oauth-authz-req+jwt"`, RFC9101) carrying `response_type:
  "vp_token"`, `response_mode: "direct_post.jwt"` (HAIP §5.1's own
  mandatory response encryption for the redirect flow — plain
  `direct_post` isn't HAIP-conformant here), the `x509_hash` Client
  Identifier Prefix (HAIP §5's own mandated prefix for a signed
  request — the only one this package supports; `Config.ClientCertificate`'s
  SHA-256 becomes the Client ID, its DER becomes the JWS `x5c` header
  entry), `aud: "https://self-issued.me/v2"` (§5.8's own Static
  Discovery value — this package does no Dynamic Discovery of its own
  metadata), a fresh `nonce`, the caller's own `dcql.Query`, and a
  `client_metadata.jwks` advertising a fresh ephemeral P-256 ECDH-ES
  response-encryption key (a new `kid`/`use`/`alg` wrapper around
  `internal/jwk.JWK`, since that shared type carries no such fields)
  plus `encrypted_response_enc_values_supported` (`Config.EncValuesSupported`
  — HAIP §5 requires both `jwe.A128GCM` and `jwe.A256GCM`). Notably,
  **the presentation flow touches no FAPIgo package at all** — no PAR,
  no Token Endpoint, no client authentication handshake in the
  OAuth-grant sense (confirmed by grepping HAIP's full text for
  `PAR`/`DPoP`: every hit is inside §4, issuance) — so `verifier`,
  unlike `issuer`/`wallet`'s OID4VCI roles, has no FAPIgo dependency
  whatsoever, built entirely on this repo's own `internal/jose`/
  `internal/jwe`/`internal/jwk`. `TestBuildAuthorizationRequest` drives
  a real round trip: build the signed Request Object, then parse and
  verify it via `internal/jose.Verify`'s own production path, the same
  "real round trip, not a simulation" discipline every other
  cross-package wire-format claim in this repo is held to.
  `BuildDCAPIAuthorizationRequest` builds the DC API flow's own signed
  request (Appendix A.3.2.1, JWS Compact Serialization) instead:
  `response_mode: "dc_api.jwt"` (HAIP §5.2's own mandatory encryption
  for the DC API flow) rather than `direct_post.jwt`, a new REQUIRED
  `expected_origins` in place of `response_uri` (dropped entirely —
  Appendix A.2's own supported-parameter list for the DC API never
  lists it, since the response comes back through the DC API's own
  platform transport, never an HTTP POST to a Verifier-controlled
  endpoint), same `x509_hash` Client Identifier Prefix/`aud`/`nonce`/
  `dcql_query`/`client_metadata` mechanics as the redirect flow.
  Deliberately signed-only, mirroring `BuildAuthorizationRequest`'s own
  posture: unsigned requests (Appendix A.3.1) and multi-signed JWS JSON
  Serialization requests (Appendix A.3.2.2, multiple Client Identifiers
  each with their own signature) aren't offered. The two Build methods
  share `buildResponseEncryptionMetadata` (the ephemeral P-256 key/
  `client_metadata.jwks` construction) and `signRequestObject` (the
  JAR-signing mechanics) — factored out once a second caller needed
  them identically, the same "extract once genuinely reused" restraint
  this repo applies everywhere else. `TestBuildDCAPIAuthorizationRequest`
  checks exactly what differs from the redirect flow (`response_mode`,
  `expected_origins` present, `response_uri` absent); the shared
  mechanics already have their own coverage via
  `TestBuildAuthorizationRequest`'s own assertions, so they aren't
  re-proven a second time.
  `ParseDirectPostJWTResponse` decrypts a Wallet's own `direct_post.jwt`
  response body (`internal/jwe.Decrypt`, using the ephemeral private
  key `BuildAuthorizationRequestResult.ResponseDecryptionKey` returned
  for that same request) and parses its own `vp_token`/`state`, or
  returns a new `*ResponseError` when the Wallet reported one instead
  (§8.1) — reusable as-is for a `dc_api.jwt` response too (its own
  `BuildDCAPIAuthorizationRequestResult.ResponseDecryptionKey`), since
  both response modes carry the exact same encrypted-JWT-wrapping-a-
  vp_token shape; only the transport differs (an HTTP POST body vs. the
  DC API's own resolved `data` object), a caller-side concern this
  function's own byte-in/byte-out signature never touches. These
  low-level `Build*` functions don't host the built Request Object at a
  `request_uri` themselves, or invoke the Digital Credentials API — the
  same "expose the pieces, don't own the transport" split
  `issuer.CreateCredentialOffer`'s own by-reference mode already draws;
  `Transactions` (below) does host it: `RequestObject` and
  `RequestObjectHandler` serve a transaction's Request Object at its
  `request_uri`, and `ResponseHandler` receives the `direct_post.jwt`
  response.
  `VerifyResponse` implements §8.6's own VP Token Validation for the
  `dc+sd-jwt` format: for each `dcql.CredentialQuery` in the original
  `dcql.Query`, it locates the matching Presentation by id, resolves
  the Issuer key via a new caller-supplied `SDJWTVCIssuerKeyResolver`
  (trust — validating the credential's own x5c chain against
  `trusted_authorities`, DID resolution, VCT metadata lookup — stays a
  deployment policy decision, the same split
  `issuer.AttestationVerifier`/`ProofBindingKeyResolver` already draw
  on the issuance side; `X5CIssuerKeyResolver` implements the x5c-chain
  half of that policy for a deployment that just needs a trust anchor
  set — extracts and parses `x5c` (rejecting a missing/empty header,
  HAIP 1.0 §5.3's own MUST), rejects a self-signed leaf outright even
  if that exact certificate is itself a configured root, then verifies
  the chain via `x509.Certificate.Verify`; confirmed against a real
  `credential/sdjwtvc.IssueOptions.IssuerCertificate`-issued credential
  in `cmd/conformance-wallet-vp`'s own
  `TestHandleAuthorize_FullRoundTripAgainstARealVerifier`, and against
  the OIDF conformance suite's own two live checks on this exact
  requirement), derives the Holder Binding key **only** from
  the credential's own already-cryptographically-verified `cnf` claim
  (RFC 7800) — never from an externally supplied value, since accepting
  one without deriving it from the credential itself would make the
  binding check meaningless — verifies via
  `credential/sdjwtvc.Verify` (checking the Key Binding JWT's own
  `aud`/`nonce` against a new `expectedAudience(req.Origin)`/the
  caller's `ExpectedNonce` per §14.1.2 — this Verifier's own `ClientID`
  when `req.Origin` is empty (the redirect flow), or Appendix A.4's own
  `"origin:"`-prefixed value when set (the DC API flow) — requiring it
  exactly when `dcql.CredentialQuery.RequiresCryptographicHolderBinding`
  is true), and checks every one of the Credential Query's own `Claims`
  is actually present via the new `dcql.Path.Select` (§7.1) plus that
  the credential's own `vct` is among `SDJWTVCMeta.VCTValues` (§8.6
  point 3). `TestVerifyResponse`/`TestVerifyResponseDCAPI` are real
  end-to-end round trips, one per flow: build a real Authorization/DC
  API Request, issue and present a real SD-JWT VC bound to its exact
  `aud`/`nonce`, and verify it.
  For `mso_mdoc`, `VerifyResponse` base64url-decodes the Presentation
  into an `oid4vpmdoc.Document`, resolves the Issuer key via a new
  caller-supplied `MdocIssuerKeyResolver` (from the credential's own
  unverified `IssuerAuth` x5chain — `internal/cose.DecodeUnverified`,
  the COSE analog of `jose.DecodeUnverified`; `X5ChainIssuerKeyResolver`
  implements it for real, mirroring `X5CIssuerKeyResolver`'s own
  reject-self-signed-leaf/verify-against-Roots logic exactly — the
  resolver `cmd/conformance-verifier` uses for the certified `iso_mdl`
  profile),
  cryptographically
  verifies `IssuerSigned` (`credential/mdoc.Verify`), rebuilds
  `SessionTranscriptBytes` *exactly* as the Wallet did — a new private
  `buildMdocSessionTranscriptBytes` dispatches to
  `oid4vpmdoc.BuildSessionTranscriptBytes` (redirect flow) or
  `BuildDCAPISessionTranscriptBytes` (DC API flow) on the same
  `req.Origin` check `expectedAudience` uses, both using a new
  `VerifyResponseRequest.ResponseEncryptionKey` — the same ephemeral
  key `BuildAuthorizationRequestResult`/`BuildDCAPIAuthorizationRequestResult`'s
  own `ResponseDecryptionKey` already returned — to recompute its own
  public key's RFC 7638 thumbprint), verifies `DeviceSigned` against
  the now-trusted `DeviceKeyInfo.DeviceKey`
  (`credential/mdoc.VerifyDeviceSignature` — `DeviceAuthMAC` isn't
  supported: it needs an `EReaderKey` for ECDH agreement, but neither
  flow's own `SessionTranscript` ever sets one, so there's no in-band
  reader ephemeral key to agree a MAC key from), checks §12.8.2's own
  key-authorization rule (`credential/mdoc.CheckKeyAuthorizations`),
  and checks the result via
  `dcql.CredentialQuery.SatisfiedByMdocClaims`.
  `TestVerifyMdocResponse`/`TestVerifyMdocResponseDCAPI` are the same
  real end-to-end round trip, for this format, one per flow.
  Scope, explicitly: DCQL's own selection rules are now all
  implemented. `multiple` (§6.1): `verifyCredentialQuery` verifies
  *every* Presentation `req.Response.VPToken` carries for a Credential
  Query's own id — one when `Multiple` is false (§8.1's own "the array
  MUST contain only one Presentation" — more than one is a hard
  error), any number when true — and `VerifyResponse` flattens them
  all into `VerifyResponseResult.Credentials` (several entries can
  share one `CredentialQueryID`). `credential_sets` (§6.4.2): a private
  `satisfiableCredentialSetOption` tries each
  `dcql.CredentialSetQuery.Options` entry in order (most-preferred
  first), returning the first one whose every referenced Credential
  Query id actually verifies; a required
  (`dcql.CredentialSetQuery.IsRequired`) Credential Set with no
  satisfiable option fails `VerifyResponse` entirely, per §6.4.2's own
  "MUST NOT return any Credential(s)", while an optional one is
  silently omitted from `VerifyResponseResult` — and a Credential Query
  not referenced by any Credential Set Query is never checked at all,
  matching §6.4.2's own "otherwise, the Verifier requests presentations
  satisfying credential_sets" (i.e. *only* what `credential_sets`
  references, once it's present). When `req.Query.CredentialSets` is
  empty, behavior is unchanged: every Credential Query in
  `req.Query.Credentials` is required. `claim_sets` (§6.4.1): see the
  `dcql` bullet's own `claimsSatisfiedBy`. A presentation disclosing a
  claim its Credential Query doesn't name — a selectively disclosable
  SD-JWT VC claim (the disclosures `sdjwtvc.SelectDisclosuresAt` would
  pick for the query's paths, the wallet's own selection) or an mdoc
  element — is discarded as `ReasonUnrequestedClaims`, as
  `mdocdcapi` refuses one (§6.4.1: "the Wallet MUST NOT send
  selectively disclosable claims that have not been selected"), unless
  `AllowUnrequestedClaims` is set. `VerifyResponse` now
  verifies either flow: a new `VerifyResponseRequest.Origin` (empty
  for the redirect flow, set for the DC API flow, with
  `ExpectedOrigins` — the request's, from
  `BuildDCAPIAuthorizationRequestResult.ExpectedOrigins` — which
  `Origin` must be one of; never taken from the response's HTTP
  request) drives both
  `expectedAudience` (the Key Binding JWT `aud` check) and
  `buildMdocSessionTranscriptBytes` (which Handover to rebuild) — see
  its own doc comment above. This completes the DC API flow's own
  request-building and response-verification halves
  (`BuildDCAPIAuthorizationRequest` plus this). HAIP formally allows an
  Ecosystem to choose redirect-only, DC-API-only, or both (HAIP §9.3);
  actually *invoking* the W3C Digital Credentials API is still a
  browser/OS platform concern outside a Go library's own transport
  responsibilities regardless. `VerifyResponse` doesn't check
  revocation: each `VerifiedCredential` carries its status reference —
  `Claims["status"]` for an SD-JWT VC, `MdocStatus` (the MSO's
  issuer-signed status) for an mdoc — and `StatusListRef` extracts it
  from either, for the caller to resolve with `statuslist.Checker`;
  a status naming no mechanism this library knows is an error, not "no
  status". Every time check,
  mdoc validity included, uses `VerifyResponseRequest.Now`.
  Revocation is a decision of its own, separate from `Accept` (the
  Verifier's business checks, composed with `Chain`): a `StatusPolicy`,
  as `TransactionsConfig.Status`, `VerifyResponseRequest.Status` or
  `mdocdcapi.VerifyParams.Status`, runs before `Accept`, and
  `AssuranceProduction` requires it, with a hardened fetcher, a
  status-list signer revocation choice and a bound on how long ago a
  list may have been signed (`Options.MaxAge`, or `AnyListAge` to
  decline it), or an explicit `NoStatusCheck` (`CheckStatusDecision`). It passes a credential with no status
  reference unless `RequireReference` is set; `RequireValidStatus` and
  `RequireStatusReference` are the same checks as `Accept`s. Certificate
  revocation is checked for a credential's issuer: `X5CIssuerKeyResolver`
  and `X5ChainIssuerKeyResolver` require a `certrevocation.Checker`
  (`Revocation`, no default — `certrevocation.NoCheck{}` declines it
  explicitly) and accept an issuer or document signer certificate only
  through a verified path that passes it; `VerifyResponse`,
  `NewTransactions` and `mdocdcapi.VerifyResponse` refuse a resolver
  without one before any credential reaches it. The other certificate
  roles check revocation when given an optional `certrevocation.Checker`
  (a status list signer through `statuslist.VerifyOptions.Revocation`,
  which a `StatusPolicy` passes on and `AssuranceProduction` requires
  of it), and are otherwise trusted from
  their chain to the configured roots and their validity period alone; a
  credential itself is revoked only through its own status list.
  `Transactions` runs a whole presentation session over a
  `TransactionStore`: `Begin` creates the signed Request Object and the
  link or QR payload for it, `HandleResponse` routes an encrypted
  `direct_post.jwt` response by its `kid` and verifies it once,
  `Redeem` exchanges a same-device `response_code` only in the browser
  that began the session, and `RequestObjectHandler`/`ResponseHandler`
  expose the two Wallet-facing endpoints. `RequestObjectHandler`
  serves `GET`; with `TransactionsConfig.RequestURIMethodPost` the
  links ask for `request_uri_method=post` and it serves `POST` too
  (OpenID4VP 1.0 §5.10, `RequestObjectPost`): each POST is answered
  with the Request Object re-signed for that fetch, with the
  transaction's own nonce, `state` and response key (so nothing new
  is stored, and `TransactionCodec` is unchanged), its `wallet_nonce`,
  and the credential formats and algorithms shared with the Wallet.
  A posted encryption list must share an `enc` value with the Verifier.
  The production Request Object advertises the configured list, including
  A128GCM and A256GCM (HAIP §5). The opt-in is the
  configuration's, not each request's: the methods an endpoint
  answers are the endpoint's, and a per-request flag would be one more
  field every `TransactionStore` must keep. `BeginDCAPI` and
  `HandleDCAPIResponse` do the same for a signed request over the
  Digital Credentials API: the request is bound to the one page origin
  it's made from (its only `expected_origins` entry, and the answer's
  audience), and the answer comes back through the page with the
  browser binding, never to the response endpoint. `BeginMdocDCAPI` and
  `HandleMdocDCAPIResponse` manage an `org-iso-mdoc` request (ISO/IEC
  TS 18013-7 Annex C) the same way: `TransactionsConfig.MdocDCAPI`
  (`mdocdcapi.ForTransactions`, with the Verifier's reader keys) builds
  and verifies it — `verifier` can't import `mdocdcapi`, which imports
  `verifier`'s issuer key resolvers and `StatusPolicy`, so the protocol
  is handed in as an interface — while `Transactions` keeps the HPKE
  recipient key as the transaction's `ResponseDecryptionKey`, sealed
  as an OpenID4VP request's is, the request's `EncryptionInfo` as
  `MdocEncryptionInfo` (bound into the seal, so neither it nor the
  query can be changed in the store), and what it asked for, one
  doctype and its elements (`MdocDCAPIRequest`, not a `dcql.Query`:
  an Annex C `DeviceRequest` has no values, claim sets or credential
  sets), as a single `mso_mdoc` Credential Query. The answer is
  verified against the transaction's own origin, never the page's
  word for it, then `Status` and `Accept` run as for any answer; each
  kind of request is `ErrTransactionUnknown` to the other kinds'
  handlers. Every request needs a
  browser binding — a secret the caller keeps, as a cookie or
  server-side — since its ID is public in the `request_uri`, and a
  refused answer's `LastError` is kept short and printable, with a
  Wallet's own error response reduced to its error code, and a code no
  specification defines to `unrecognized_error`. The store's capabilities
  (`Durable`, `AtomicUpdate`) are checked against the assurance level,
  as for `issuer`'s stores. `TransactionCodec` encodes a transaction,
  every field with its types, for a store that keeps it outside the
  process, and with a `sealing.Sealer` (`sealing.AESGCMSealer`) seals the
  response decryption key and the holder's claims at rest, each bound
  to its transaction and to the readable fields that say who may read
  it, what it asked, and whether and how it may still be answered —
  owner, browser binding, same-device flag, origin, query, kid, nonce,
  state, status, expiry, and the hash of the signed Request Object it
  serves (record version 3; version 2 records, still read, bound all
  but the Request Object, and version 1 records the first five) — so
  the store is trusted only for its response_code hash, last error and
  retain_until, and not to put back an older copy whole;
  `ForgetResultOnRead` drops a result once it's been read.
  `Begin`, `BeginDCAPI` and `BeginMdocDCAPI` read a created transaction back and refuse a
  store that lost a field, since losing `SameDevice` or `Owner` fails
  open. `verifiertest` holds contract tests for a caller's own
  certificate-chain issuer key resolver and `TransactionStore`, which
  must give back every field as it was saved.
- **`wallet`** (extended, done for `dc+sd-jwt`+`mso_mdoc`) — the naming
  question above is now resolved: OID4VP's Wallet role lives in the
  existing `wallet` package rather than a distinct one — "Wallet" is
  genuinely one real-world actor across both OID4VCI and OID4VP (the
  same app holds credentials and presents them), the same way `issuer`
  already covers everything the Credential Issuer role does in one
  package regardless of internal protocol-section boundaries. The
  presentation-building surface is free functions (no `*Wallet` state
  is needed, the same precedent `BuildAuthorizationRequest`/
  `DPoPAccessTokenHash` already set); the calls that fetch, verify or
  send a request are `*Wallet` methods too (see the end of this
  bullet): `HeldCredential` (a credential
  this Wallet holds — `Format`/`Credential`/`HolderKey`/
  `HolderKeyAlg`/`MdocDocType`, the last two format-specific — paired
  with the key its own proof-of-possession is bound to; this package
  never verifies a held credential's own Issuer signature itself, the
  same "resolving trust is a caller's own job" split
  `RequestCredential`'s own `CredentialResult` already establishes at
  receipt time), `MatchDCQLQuery` (evaluates a `dcql.Query` against
  `[]HeldCredential` via `dcql.CredentialQuery.SatisfiedBySDJWTVCClaims`/
  `SatisfiedByMdocClaims` — the exact same shared checks
  `verifier.VerifyResponse` uses, so a credential that would satisfy a
  Verifier is also what this package picks; this is the `dcql.Path`
  *evaluation* half `dcql` itself deliberately doesn't own — for
  `mso_mdoc`, matching reads `IssuerSigned.NameSpaces` directly, no
  cryptographic verification needed for that, the same "trust by
  possession" stance the `dc+sd-jwt` side already takes), `PresentSDJWTVC`
  (builds one Presentation: a fresh Key Binding JWT bound to the
  caller's own aud/nonce, reusing every one of the held credential's
  own Disclosures — full disclosure, for a caller with no DCQL query
  context to trim against) and its own minimal-disclosure twin
  `PresentSDJWTVCSelective` (RFC 9901 §7.2, §6.4.1's own "the Wallet
  MUST NOT send selectively disclosable claims that have not been
  selected"): given the `[]dcql.Path` a Credential Query's own
  `SelectedSDJWTVCClaimPaths` says are needed, it walks the credential's
  own not-yet-resolved Issuer JWT payload
  (`credential/sdjwtvc.SelectDisclosuresAt`) and keeps only the
  Disclosures actually reachable from those paths — including every
  one transitively referenced *below* a selected path (RFC 9901 §4.2.6's
  own "recursive Disclosures": disclosing `address` also discloses
  whatever `address` itself further selectively discloses internally,
  in full) but never a sibling claim that wasn't asked for. A `Path`
  with an Index or Wildcard component discloses that array element, or
  every element, with what the rest of the path needs inside it, and
  nothing else in the array. `PresentMdoc`
  (builds one Presentation: `oid4vpmdoc.MarshalDeviceResponse` wrapping
  the held `IssuerSigned` plus a fresh `DeviceSigned` — ECDSA/EdDSA
  device signature only, over `SessionTranscriptBytes` built via a new
  private `buildMdocSessionTranscriptBytes`, this package's own
  counterpart to `verifier`'s identically-named helper: dispatches to
  the *same shared* `oid4vpmdoc.BuildSessionTranscriptBytes`/
  `BuildDCAPISessionTranscriptBytes` the Verifier reconstructs, on
  whether the new `PresentMdocParams.Origin` is set — with an empty
  self-asserted `NameSpaces` either way — this package only ever proves
  device-key possession, not additional Holder-asserted claims) and its
  own minimal-disclosure twin `PresentMdocSelective` (ISO/IEC 18013-5's
  own namespace/data-element selective disclosure, §10.3.3 — the mdoc
  analog of `PresentSDJWTVCSelective`): trims held's own `IssuerSigned`
  to exactly `requiredPaths` via a new
  `credential/mdoc.IssuerSigned.SelectNameSpaces([][2]string)` before
  wrapping it. That method lives in `credential/mdoc`, not here, because
  `IssuerSigned`'s own cached `IssuerSignedItemBytes` (`rawItems`, kept
  index-aligned with `NameSpaces` — see that type's own doc comment on
  why `Marshal`/`Verify` must never re-derive an item's bytes from its
  decoded `ElementValue`) is a private field only that package can keep
  correctly aligned while filtering; a `Path` that isn't exactly the
  two-component mdoc form (`dcql.Path.MdocNamespaceAndElement`) falls
  back to full disclosure, the same narrow, currently-costless cut
  `PresentSDJWTVCSelective` takes for a Wildcard/Index component. And
  `PresentCredentials` (dispatches by format, combining `MatchDCQLQuery`
  with a new private `presentSDJWTVCSelectively` (calling
  `SelectedSDJWTVCClaimPaths` then `PresentSDJWTVCSelective`, so its
  own `vp_token` is §6.4.1-compliant by construction rather than by a
  caller remembering to trim)/`presentMdocSelectively` (calling
  `SelectedMdocClaimPaths` then `PresentMdocSelective`, the same way)
  into a ready-to-encrypt `vp_token` map, §8.1's own shape — a new
  `PresentationRequest.Origin`, when set, presents for the DC API flow
  instead of the redirect flow: each Presentation is bound to Appendix
  A.4's own `"origin:"`-prefixed audience rather than `Audience`, and
  `PresentMdocParams.Origin` is threaded through the same way). Same
  scope as
  `verifier.VerifyResponse`, now that both packages implement DCQL's
  selection rules fully: `MatchDCQLQuery` returns `map[string][]HeldCredential`
  (a breaking change from the single-`HeldCredential`-per-id shape
  earlier phases had) — `matchCredentialQuery` collects *every*
  candidate satisfying a Credential Query via the new
  `matchAllSDJWTVCQuery`/`matchAllMdocQuery`, trimming to the first
  when `Multiple` is false (§6.1's own default); `PresentCredentials`
  presents each one, so a `Multiple: true` query's own `vp_token` entry
  naturally carries more than one Presentation. `credential_sets`
  (§6.4.2) orchestration is the same private `satisfiableCredentialSetOption`
  structured identically to `verifier`'s own (matching `HeldCredential`s
  against `candidates` rather than verifying Presentations against a
  response) — so `PresentCredentials`' own `vp_token` naturally omits
  an unsatisfied optional Credential Set without any change to its own
  dispatch logic.
  `TestWalletVerifierPresentationRoundTrip`/
  `TestWalletVerifierDCAPIPresentationRoundTrip`/
  `TestWalletVerifierMdocPresentationRoundTrip` drive the full OID4VP
  flow between this repo's own two independently-built halves, one per
  format/flow — build a real Authorization/DC API Request, match and
  present a real held credential, encrypt the response exactly as a
  real Wallet would (`internal/jwe.Encrypt` against the Verifier's own
  advertised key), then parse/decrypt/verify it — the same "real round
  trip, not a simulation" discipline `TestWalletIssuerRoundTrip`
  already holds OID4VCI to. `ParseDCAPIRequest` is the Wallet's side of
  receiving a DC API request: it verifies the signed Request Object as
  `ParseAuthorizationRequest` does, requires `response_mode`
  `dc_api.jwt`, and refuses unless the origin the platform reports is
  one of the request's `expected_origins` (Appendix A.2) — without that
  check, any site could replay a request another Verifier built. The
  origin is checked first, before the signature and chain: a request
  from a page it doesn't name gets one plain error whatever else is
  wrong with it, never the `invalid_request` a page is answered with, so
  a page replaying a Verifier's Request Object can't learn whether the
  wallet trusts that Verifier. `expected_origins` read before the
  signature only picks that error; acceptance, and any answer for the
  page, wait for the verified payload, which is checked again.
  `ParseDCAPIRequestData` takes the request as the platform delivers
  it, by `protocol`, in all three forms HAIP §5.2 requires a Wallet to
  support: `openid4vp-v1-signed` (the above), `openid4vp-v1-multisigned`
  (JWS JSON Serialization: each signature is checked as a compact JWS
  over the shared payload, the first one `VerifierTrust` accepts
  authenticates the request, and `client_id`/`verifier_info` come only
  from its protected header, Appendix A.3.2.2), and
  `openid4vp-v1-unsigned` (the parameters themselves; `client_id` and
  `expected_origins` are ignored, so the platform's origin is the only
  identity). With
  this, the DC API flow (Appendix A/HAIP §5.2) is done end to end across
  `oid4vpmdoc`/`verifier`/`wallet`. Invoking the W3C Digital
  Credentials API itself is the platform's: the Android demo wallet
  answers OpenID4VP requests as a Credential Manager provider, through
  `walletflow.StartDCAPIPresentation` (see [mobile/MOBILE.md](mobile/MOBILE.md)).
  `Config.RequireSignedDCAPIRequests` refuses an unsigned request
  (`ErrUntrustedVerifier`), and `MaxDCAPIRequestBytes` and
  `MaxDCAPISignatures` bound one, and `dcql`'s `Max*` limits bound its
  query (`MaxMetaBytes` each credential query's `meta`). Opening one
  then costs about its size, however many credentials the wallet
  holds: each `meta` is reduced to its format's own members when the
  request is parsed, and `walletflow` matches all of a request's
  queries at once (`wallet.MatchEachCredentialQuery`), decoding each
  held credential once.
  `ParseAuthorizationRequest` requires the Request Object's
  `response_uri` to be an absolute https URL (loopback http only with
  `AllowLoopbackHTTP`), and `SubmitDirectPostResponse` never follows a
  redirect from it — the Verifier's reply is a 200 carrying JSON
  (§8.2), and following one would resend the response, and take the
  `redirect_uri` the user agent is sent to, from wherever it pointed.
  The wallet refuses the fixed scheme list in
  [the mobile ABI](mobile/ABI.md) (wallet.DirectPostResult documents it too).
  Other schemes pass the default scheme check. `Config.VerifierRedirectSchemes` narrows the rest to https
  and the Verifier apps' schemes it names, in the `*Wallet` forms.
  Every parser binds the `client_id` to the chain-verified signing
  leaf in one place (`bindClientID`): its `x509_hash`, or, with
  `Config.AcceptX509SANDNS`, an `x509_san_dns` one of its dNSNames
  (OpenID4VP §5.9.3), which outside the DC API must also be
  `response_uri`'s host, checked before any error could be answered
  there. `New` refuses the opt-in without a `VerifierTrust` that
  verifies chains: unlike a hash, a name binds the request to whichever
  certificate carries it.
  `Respond` does the whole answer in one call (`PresentCredentials`,
  `BuildDirectPostResponse`, `SubmitDirectPostResponse`), and
  `RespondSelection` does it for the credentials the holder chose.
  `FetchAuthorizationRequest`/`FetchAuthorizationRequestPost`,
  `ParseAuthorizationRequest`, `ParseDCAPIRequest`,
  `ParseDCAPIRequestData`, `SubmitDirectPostResponse`, `Respond` and
  `RespondSelection` are `*Wallet` methods that use the Wallet's own
  checked HTTP client (`Dependencies.HTTP`), `Config.VerifierTrust`,
  `Config.Fetch` and clock; the package-level `ParseAuthorizationRequest`,
  `ParseDCAPIRequest(Data)`, `SubmitDirectPostResponse`, `Respond` and
  `RespondSelection` take those explicitly. `EncryptionFromMetadata`
  picks credential request/response encryption
  from the Issuer's metadata.
- **`haip`** (done) — the profile layer: wires HAIP's own specific
  overrides on top of `issuer`/`wallet`/`verifier` — mirrors
  FAPIgo's `server.RecommendedLimits()`/`RecommendedAlgorithms()` pattern:
  every value traceable to a specific HAIP section, nothing applied
  automatically. `RecommendedJOSEAlgorithm`/`RecommendedCOSEAlgorithm`
  (HAIP §7's minimum: ES256/COSE -7) back `RecommendedJWTProofType()`/
  `RecommendedAttestationProofType()`, two `oid4vci.ProofTypeConfiguration`
  builders — the latter requiring a Key Attestation with no further
  constraint, §4.5.1's own recommended posture for Ecosystems that want
  key-attestation-level interoperability. §4.5.1's other combination,
  "jwt proof type using key_attestation," is
  `RecommendedJWTKeyAttestationProofType()`: `issuer` verifies the
  header's attestation (its signer, exp, the proof's c_nonce, and that
  it attests the proof's key) and issues for each key it attests.
  `RecommendedIssuerConfig()` takes only the jwt combination, since the
  attestation proof type names no audience and so can be relayed between
  issuers (`issuer.New` refuses it under production assurance without
  `Config.AllowAttestationProofType`), and returns an
  `IssuerRecommendations`, deliberately not a complete
  `issuer.Config` — an Issuer's own identifier/endpoint URLs, a
  Credential Configuration's own Format/VCT/DocType/Scope, and every
  `issuer.Limits` duration are all deployment-specific values neither
  OID4VCI nor HAIP number, so padding them with an unlabeled guess
  would violate this package's own "every value traceable" rule.
  `ValidateIssuerConfig(cfg, deps)` separately checks an issuer's
  `Config` and `Dependencies` against HAIP's own additional MUSTs on
  top of plain OID4VCI (a `Scope` on every Credential Configuration,
  mapping to one Credential Type; `Endpoints.Nonce` configured whenever
  any Credential Configuration requires cryptographic key binding;
  ES256 accepted by every proof type; client authentication for
  pre-authorized codes). They're HAIP-specific profiling, not something
  the protocol-generic `issuer` package can assume every deployment
  wants, so `issuer.New` runs them only when `issuer.Config.Profile` is
  `haip.IssuerProfile{}`: `issuer.Profile` is an interface `issuer`
  defines and `haip` implements, since `haip` imports `issuer` and not
  the other way round. `RecommendedWalletConfig()` bundles
  the one part of a `wallet.Config` HAIP actually grounds a value for —
  `ProofSigningAlg`, the same §7 ES256 minimum — into a
  `WalletRecommendations`; `wallet.Config`'s other fields (such as
  `Fetch`, the SSRF/redirect/timeout policy) are deployment-specific
  and HAIP grounds no value for them, so they're left out the same way
  `IssuerRecommendations` leaves out `issuer.Config`'s own ungrounded
  fields. No `ValidateWalletConfig` — HAIP's substantive Wallet-facing
  requirements (§4's PAR+PKCE+DPoP, §4.4.1's Wallet Attestation client
  authentication) are entirely `fapigo/client`-level concerns
  `wallet.Config` doesn't touch at all (see the `wallet` bullet above
  and its own doc comment), so there's nothing in `wallet.Config`
  itself left to structurally validate. `RecommendedVerifierConfig()`
  bundles the two parts of a `verifier.Config` HAIP actually grounds a
  value for — `SigningAlg` (the same §7 ES256 minimum, this time citing
  "signed presentation requests" on the Wallet's own validating side)
  and `EncValuesSupported` (§5's own explicit "MUST be supported by
  Verifiers" pair, `jwe.A128GCM`+`jwe.A256GCM` — unlike a Wallet, which
  HAIP only requires to support one or the other, a Verifier has no
  choice here) — into a `VerifierRecommendations`;
  `verifier.Config`'s other fields (such as `ClientCertificate` and
  `ResponseURI`) are deployment-specific (an Ecosystem's own Verifier
  identity and endpoint URL) the same way `issuer.Config`'s/
  `wallet.Config`'s own ungrounded fields are. No `ValidateVerifierConfig`
  either, for the same reason there's no `ValidateWalletConfig`:
  `verifier.Config` has nothing else HAIP §5 substantively constrains
  beyond what `New` itself already enforces (JAR signing,
  `direct_post.jwt`, both are load-bearing in `verifier`'s own
  implementation, not optional profiling on top of it).
  `RecommendedAuthorizationServerConfig()` returns the HAIP parts of a
  Credential Issuer's `fapigo/server.Config`: `ProfileFAPISecurity`,
  `OAuthOnly`, `AttestationBasedClientAuthentication` with ES256 for the
  Wallet Attestation and its PoP (§4.4.1, §7), the `issuer_state`
  extension registered, and the PoP's maximum age set to the DPoP
  proof's. The Wallet Attestation lifetime is left zero for the caller
  to set, since HAIP doesn't number it, and `server.New` refuses the
  Config until it is. `RecommendedWalletClient(id, attesterIssuer)`
  returns the matching `storage.RegisteredClientConfig`.
  `WalletAttestationStatusList` is a `server.ClientAttestationStatusChecker`
  for a Wallet Attestation's Token Status List `status` claim
  (Appendix E): it checks the attestation through
  `issuer.StatusListAttestationStatus`, so the two "attestation" status
  checks — client authentication's and the key proof's — share one set
  of rules, and wraps `server.ErrClientAttestationRevoked` (invalid_client)
  for a refusal. Its `CheckConfiguration` implements
  `server.ClientAttestationStatusAssurance`, which `server.New` calls
  with the server's assurance level.
- **`sealing`** (done) — sealing records at rest, for every role: the
  `Sealer` interface (`sqlstore.Options.Sealer`,
  `verifier.TransactionCodec.Sealer`), `AESGCMSealer` (AES-256-GCM,
  refusing a key that isn't 32 random bytes), and `Store`, by which a
  store declares whether it seals what it holds: the issuer's, the
  Wallet Provider's and walletflow's, which production refuses
  unsealed unless their `UnsealedStores` is set. It moved out of
  `verifier`, which keeps `AESGCMSealer` and `TransactionSealer` as
  deprecated forwards, since it was always the sealer for every store.
- **`storage`** (done) — in-memory implementations of every store `issuer`
  defines (`NonceStore`, `CredentialOfferStore`, `DeferredTransactionStore`,
  `NotificationStore`, `PreAuthorizedCodeStore`) and `verifier` defines (`TransactionStore`, via
  `NewVerifierTransactionStore`), for local dev/testing only — never production;
  mirrors FAPIgo's `storage/memstore` down to the same non-durable,
  no-garbage-collection caveats and the same M-5 no-aliasing discipline
  (deep-copying every slice/pointer that crosses a Store/Get boundary,
  in both directions — see its own `clone.go` and `aliasing_test.go`).
  `DeferredTransactionStore` has one method beyond
  `issuer.DeferredTransactionStore` itself, `Put`: since `issuer` never
  creates or resolves a Deferred Issuance transaction on its own (see
  `issuer.DeferredTransactionRecord`'s own doc comment), this package's
  reference store needs some way for a caller to actually create one
  and later mark it Issued/Denied.
  The issuer store contracts are shaped for a durable store, such as a
  SQL table per store: every record carries its `Owner` (the
  `Config.Issuer` that saved it, so Credential Issuers sharing a backend
  each honour only their own records, as the verifier's
  `Transaction.Owner` does), pre-authorized codes and Transaction Codes
  arrive only as hashes (the key and `TxCodeHash`), consumption is one
  explicit atomic call, and a per-store sentinel
  (`issuer.ErrNonceUnknown` and its siblings) tells an unknown record,
  the Wallet's error, from a store that couldn't answer, a 500.
  `issuer/issuertest` checks each of these.
- **`sqlstore`** (separate module, `go.idfoundry.dev/oid4vcgo/sqlstore`)
  — durable reference implementations of the issuer's stores
  (`NonceStore`, `PreAuthorizedCodeStore`, `DeferredTransactionStore`,
  `NotificationStore`, `CredentialOfferStore`), the verifier's
  `TransactionStore`, walletflow's five, statuslist's `IndexStore` and
  `TokenStore` (`DB.StatusIndices`, `DB.StatusListTokens`), and
  walletprovider's `InstanceStore`, `InstanceKeyStore` and `ChallengeStore`, over `database/sql` for
  PostgreSQL and SQLite. A module of its own so the library takes no
  driver; its tests bring `pgx` and `modernc.org/sqlite` (pure Go, so
  no cgo). One `DB` wraps a `*sql.DB` and a `Dialect`, and hands out
  each store. Each dialect has a `queries` set with bound parameters
  (`?` or `$n`), `FOR UPDATE` on Postgres and `BEGIN IMMEDIATE` on SQLite.
  `New` qualifies PostgreSQL table references with the validated
  `Options.Schema`. Migrations select that schema inside their transactions,
  and both status triggers use the triggering table’s schema. Table names are fixed
  (`oid4vc_…`): deployments sharing a Postgres database keep apart by
  schema. Behind a pooler each tenant needs its own backend login role with that
  schema as its default `search_path`, or its own database. A DSN-selected
  schema on a shared pool can send queries to another tenant. Each table has the same four columns — `id`, `owner`,
  `sweep_after`, `record` — plus the few a store looks rows up by (a
  pre-authorized code's `tx_code_hash` and `wrong_attempts`, a
  transaction's `key_id` and `response_code_hash`, a wallet instance's
  `UNIQUE` `key_thumbprint` and `credential_id` (an App Attest key ID,
  `NULL` without one) and the `revision` its `Update` compares, an
  instance key's `instance_id`, indexed with its thumbprint for `List`, its
  `sweep_after` its `RetainUntil`); `record` is the
  record as JSON, sealed with an optional `Sealer` (the
  `sealing.Sealer` interface) bound to its table and key,
  or for the verifier `TransactionCodec`'s own encoding. Consumes are
  one `DELETE … RETURNING`, and every read-modify-write one transaction
  holding the row, so the contracts' atomicity holds across processes:
  the tests run every `issuertest`, `verifiertest`, `storetest`,
  `walletprovidertest` and `statuslisttest` contract against both databases, `storetest`'s shared-store ones with
  a `*sql.DB` per goroutine. Migrations are embedded, versioned and run
  only by an explicit `Migrate`; `Sweep` deletes what has expired, which
  no store does on its own. `StatusIndices().Delete` deletes a retired
  list's rows in bounded batches, each its own write, its count last,
  so a Delete that stops part-way is finished by the next. The Authorization Server's stores, and the
  Credential Endpoint's DPoP replay and nonce stores, are FAPIgo's
  interfaces, kept by FAPIgo's own `fapigo/sqlstore` module: a whole
  issuer deployment runs both over one `*sql.DB` and one `Sealer`
  (FAPIgo's tables carry its `TablePrefix`, `fapigo_` by default, and
  a second prefix for the resource server's DPoP nonces; each module
  migrates and seals its own records), which a test in `sqlstore`
  runs on both databases.
- **`registration`** (done) — this library's verifier registration
  attestation: a JWT a registrar issues for a relying party (who it is,
  why it asks, which claims it may request), carried in a request's
  `verifier_info` (OpenID4VP §5.11) and bound to its `client_id`. A
  wallet trusting the registrar (`walletflow.Config.RegistrarRoots`)
  shows the holder who's asking and flags a request for more than the
  registration allows. Not an ecosystem's format (such as the EU's
  relying-party registration certificates).
- **`walletflow`** (done) — a holder's wallet as sessions, over a
  `KeyStore` and `CredentialStore` the app supplies, an optional
  `WalletProvider`, and optional stores so deferred credentials, an
  authorization in progress and refresh tokens survive a restart
  (outside `Development`, the `CredentialStore` and these must seal
  their records, unless `Config.UnsealedStores`, which the mobile
  façade sets, its records kept by the platform's data protection):
  `StartIssuance` (both grants, deferred and batch issuance),
  `RefreshCredential`,
  `StartPresentation` (OpenID4VP links), and over the
  Digital Credentials API `StartDCAPIPresentation` (OpenID4VP's
  `openid4vp-v1-*` protocols) and `StartMdocPresentation`
  (`org-iso-mdoc`), plus in-person ISO/IEC 18013-5 presentation:
  `StartProximityPresentation` (QR engagement, BLE in mdoc peripheral
  server mode, central client mode or both),
  `StartNFCProximityPresentation` and
  `StartNFCNegotiatedProximityPresentation` (static or negotiated NFC
  handover to BLE), `StartNFCDataProximityPresentation` and
  `StartNFCNegotiatedDataProximityPresentation` (NFC engagement with
  NFC-only retrieval), and `StartCombinedProximityPresentation` (QR
  and NFC offered under one consent). `CheckStatus` re-verifies a
  stored credential's signing chain and records its status. Reader
  trust for the mdoc presentations is `Config.MdocReaderRoots`, `MdocReaderLeafPolicy` and
  `RequireTrustedMdocReader`. Each presentation uses a copy chosen by
  `Config.CopyPolicy`, recorded as shown to that Verifier, so the app
  can warn when a presentation is linkable. Issuance follows the
  issuer's and Authorization Server's metadata by default
  (`Config.IssuanceProfile`'s `ProfileOpenID4VCI`): a Wallet
  Attestation or none at the token endpoint, a jwt proof or a key
  attestation, a c_nonce or none, as the metadata asks;
  `ProfileHAIP` also refuses issuers outside HAIP 1.0 §4;
  a key-attested jwt proof names its key by its index in
  `attested_keys` (kid `"0"`), as ETSI TS 119 472-3 issuers require,
  and `Config.ProofKeyByJWK` names it in `jwk` instead, for an issuer
  that takes no index. The checks
  that protect the holder (https, identifiers matching metadata, the
  offer's Authorization Server being one the issuer lists, PKCE/PAR/`iss`
  in the authorization code grant, credentials checked against
  `IssuerRoots`) never relax. `walletflow/walletflowtest` runs a HAIP
  Credential Issuer, its Authorization Server, a Wallet Provider and a
  Verifier in process — or, with `Options.Anonymous`, an issuer outside
  HAIP: an anonymous pre-authorized code and jwt proofs — for
  end-to-end tests of walletflow and the mobile module. See
  [mobile/MOBILE.md](mobile/MOBILE.md).
- **`mobile`** (done; its own Go module) — the gomobile façade over
  `walletflow`: JSON in and out across the boundary, the version and revision in [mobile/ABI.md](mobile/ABI.md)
  ([`mobile/ABI.md`](mobile/ABI.md)), with the platform's keys and
  stores called back through interfaces, plus `ProximityPresentation`
  and `ProximityReader` sessions whose BLE and NFC transports the
  native libraries carry (BLE as whole messages, NFC as single APDUs
  parsed in Go by `proximity/nfcapdu`). `mobile/ios` (the OID4VCWallet Swift package and
  the iOS demo wallet) and `mobile/android` (the Kotlin library and
  the Android demo wallet) build on it. A separate module so the
  library's own consumers never pull in gomobile.
- **`conformance`** (done) — OIDF HAIP conformance suite harness,
  mirroring FAPIgo's own `conformance/` structure (`cmd/conformance-*`
  binaries wiring the real production package behind real HTTP, Docker
  attaching to the suite's own network, a config generator producing
  throwaway key material rather than committing any) and its own
  AGENTS.md documentation convention. All four binaries exist, compile,
  and have each been confirmed live against a real,
  locally-run OIDF conformance suite instance — not just against each
  other, and all four roles are OpenID Certified as of OID4VCgo 0.12.0
  ([`conformance/README.md#oidf-certification`](conformance/README.md#oidf-certification)):
  `cmd/conformance-verifier` (OID4VP 1.0 Final/HAIP Verifier
  role), `cmd/conformance-wallet-vp` (OID4VP Wallet role, the
  `direct_post.jwt` module lists and the three `dc_api.jwt` ones), `cmd/conformance-issuer` (OID4VCI 1.0
  Final/HAIP Issuer role — every OID4VCI-specific module, the generic
  FAPI2SP battery, the base non-HAIP plan, and `mso_mdoc`), and
  `cmd/conformance-wallet` (OID4VCI 1.0 Final/HAIP Wallet role — every
  non-battery module across all issuance-mode/encryption crossings, the
  FAPI2SP battery, both Key Attestation conveyance methods,
  `issuer_initiated`, the base plan, and `mso_mdoc`). Each run has
  surfaced and fixed real gaps, in this repo and (twice) upstream in
  FAPIgo; module counts change as coverage grows, so see
  `conformance/README.md` for current status per role rather than
  trusting a specific number repeated here. `cmd/conformance-wallet`
  is unit-test-free by design, an outbound-driving CLI tool whose own
  verification is the live suite run; the other three are unit-tested.
  The Wallet-VP `dc_api.jwt` lists run with a scripted stand-in for the
  browser's Digital Credentials API (`conformance/wallet-vp/README.md`'s
  "dc_api.jwt"); the Verifier's `dc_api.jwt` lists and the OID4VCI
  Wallet's `issuer_initiated_dc_api` aren't driven. The local suite
  checkout itself needs periodic re-syncing against upstream — it was
  found 569 commits/two releases stale at one point, which had masked
  three real bugs (fixed once the suite was upgraded and the full
  regression pass re-run); see `conformance/README.md`'s "Keeping the
  local suite current" section rather than assuming last session's checkout
  is still current.
- **Interop** — CI workflows that run OID4VCgo against independent
  implementations, each pinned and run on a disposable runner with no
  secrets (see `conformance/README.md`'s "Interop with …" sections and
  `interop/*/README.md`): `polaris-interop.yml`
  (`cmd/conformance-wallet-vp` presenting to polaris-oid4vp's OpenID4VP
  + HAIP verifier) and `polaris-vectors.yml` (polaris-id's SD-JWT VC and
  mdoc negative vectors run through the `verifier` package);
  `eudi-interop.yml` (the EUDI reference Verifier Endpoint, the EUDI
  OpenID4VP and OpenID4VCI wallet libraries, and the EUDI PID Issuer);
  `waltid-interop.yml` (walt.id's Issuer2, Verifier2 and Wallet2, in
  all four directions); `multipaz-interop.yml` (Multipaz in each
  role for ISO/IEC 18013-5 in person, ISO/IEC TS 18013-7 Annex C over
  the DC API, OpenID4VP and OpenID4VCI); `credo-interop.yml`
  (Credo's OpenID4VCI issuer, OpenID4VP Verifier and holder, in all
  four directions); `eudiplo-interop.yml` (EUDIPLO's OpenID4VP
  Verifier, cross-device, over the DC API and over Annex C); and
  `protocolsoup-interop.yml` (ProtocolSoup's OpenID4VCI issuer,
  OpenID4VP Verifier and wallet harness, in all four directions,
  built from a pinned commit). Each also
  checks controls the other side must refuse. Separately, `fuzz.yml` runs the Go fuzz
  targets with mutation, daily.

## Design rules carried over from FAPIgo

These are the rules FAPIgo's own ARCHITECTURE.md establishes that this
repo inherits by construction (building on FAPIgo's role split); restate
them here as OID4VCgo-specific packages land, don't assume they transfer
automatically to code they didn't originally govern:

- Independent public packages per role (`issuer`/`wallet`/`verifier`), no
  generic type that tries to behave as more than one role.
- No implicit defaults; closed sum types over optional fields where a spec
  defines a fixed set of choices (e.g. proof types, credential formats).
- Never hold or pass a raw private key across a package boundary. Where
  FAPIgo's `keys.KeyManager` is reusable (once `issuer`/`wallet` sit on
  `fapigo/server`/`client`), use it; where it isn't — see "`keys.KeyManager`
  turned out not to be reusable for credential-level signing" above —
  `internal/jose`'s `crypto.Signer` parameter is the equivalent boundary:
  a caller adapts whatever backs its key (a static key, an HSM, a future
  KeyManager-based adapter) into that one standard interface, never a
  bare private key value passed around directly.
- **Shared public value types only where semantics match**: the root
  `oid4vci` package (see its own doc comment) holds a type only once two
  or more role packages need the exact same wire semantics for it — never
  speculatively, and never a workflow or configuration type whose meaning
  differs between, say, a credential request a wallet is about to send and
  one an issuer has already validated. Those stay in their respective role
  packages. `CredentialOffer` (and `Grants`/`GrantAuthorizationCode`/
  `GrantPreAuthorizedCode`/`TxCode`), `IssuedCredential`/
  `CredentialResponse`, `ProofTypeJWT`/`ProofTypeAttestation`, and
  `NotificationEvent` moved here from `issuer` once `wallet` needed the
  exact same wire semantics for each; `IssuerStateExtension` — a
  `fapigo/extension.Definition[string]` for OID4VCI 1.0 §4.1.1's own
  `issuer_state` authorization parameter — lives here for the same
  reason, since a real deployment needs the identical value on both
  sides of the Authorization Code Flow: `wallet.BuildAuthorizationRequest`
  attaches it client-side, and a `fapigo/server.Server` paired with
  `issuer` must register it in its own `Config.Extensions` server-side,
  or Pushed Authorization Request validation silently drops it as
  unregistered — see `issuer/authorization_server.go`'s own doc comment
  for the full integration recipe, including reading it back at the
  consent step from `BeginAuthorization`'s
  `InteractionRequest.Extensions`. Each type's own `Validate` method
  (where it has one) checks
  only §4/§8's own structural requirements; a role package's additional,
  role-specific constraints (e.g. `issuer`'s own check that
  `credential_configuration_ids` are actually known to it) stay in that
  role package as a free function over these types, not a method here —
  Go methods can only be defined where a type is declared, and a
  role-specific rule doesn't belong in a package every role imports.
