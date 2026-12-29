# Specification baseline

OID4VCgo implements the **full OpenID4VC High Assurance Interoperability
Profile (HAIP) 1.0** — both the issuance half (OID4VCI, profiled by HAIP §4)
and the presentation half (OID4VP, profiled by HAIP §5) — built on FAPIgo's
FAPI 2.0 Security Profile Final core.

Every version below was confirmed against the specification's own text
(published date + `Status:` header, and, for Internet-Drafts, the exact
`draft-…-NN` string in the citing document's References section) rather than
assumed — see the dated entries. Re-verify before bumping any of these; OID4VCI
and HAIP each pin specific Internet-Draft revisions that are not the latest
available draft at any given time, deliberately (a Final OIDF spec doesn't
track a moving IETF draft).

## Primary

| Spec | Status | Published |
|---|---|---|
| [OpenID for Verifiable Credential Issuance 1.0][oid4vci] | Final | 2025-09-16 |
| [OpenID for Verifiable Presentations 1.0][oid4vp] | Final | 2025-07-09 |
| [OpenID4VC High Assurance Interoperability Profile 1.0][haip] | Final | 2025-12-24 |

## Security profile

HAIP §4 requires compliance with the applicable provisions of FAPI 2.0
Security Profile Final, with explicit overrides — see "HAIP's deviations from
plain FAPI 2.0" below.

| Spec | Status | Published |
|---|---|---|
| [FAPI 2.0 Security Profile][fapi2] | Final | 2025-02-22 |
| [RFC 9449 — DPoP][dpop] | Standards Track | — |
| [RFC 9126 — Pushed Authorization Requests (PAR)][par] | Standards Track | — |
| [RFC 7636 — PKCE][pkce] | Standards Track | — |
| [RFC 9207 — Authorization Server Issuer Identification][iss] | Standards Track | — |
| [RFC 8414 — OAuth Authorization Server Metadata][asmeta] | Standards Track | — |
| [RFC 7009 — OAuth 2.0 Token Revocation][revocation] (a public client's refresh token, outside HAIP) | Standards Track | — |
| [RFC 6750 — Bearer Token Usage][bearer] (an Authorization Server's Bearer access token, outside HAIP) | Standards Track | — |

## Credential formats (HAIP requires at least one; OID4VCgo supports both)

| Spec | Pinned by | Draft |
|---|---|---|
| [SD-JWT-based Verifiable Credentials (SD-JWT VC)][sdjwtvc] | HAIP 1.0 §9.4 (overriding OID4VCI 1.0 §14.7's draft-11) | `draft-ietf-oauth-sd-jwt-vc-13` (2025-11-06) |
| [ISO/IEC 18013-5:2021 — mdoc][iso18013-5] | OID4VCI 1.0 Appendix A.2, HAIP §5.3.1 | — |
| ISO/IEC 23220 series | HAIP §5.3.1 (mdoc presentation specifics) | — |
| [ISO/IEC TS 18013-7:2025 — mdoc online presentation][iso18013-7], Annex C (`org-iso-mdoc` over the Digital Credentials API) | — (`mdocdcapi`; outside HAIP, which uses OpenID4VP over the DC API) | — |
| ISO/IEC 18013-5 second edition: `ReaderAuthAll`, DeviceRequest version "1.1" | — (`mdocdcapi`, which Apple's implementation expects, signs and verifies it; `proximity`'s holder side, `DecodeDeviceRequest`/`VerifyDeviceRequest`, verifies it and decodes `DeviceRequestInfo` use cases, document sets and purpose hints (§10.2.5) and each `DocRequestInfo`'s `alternativeDataElements` and `issuerIdentifiers` (§10.2.4), which `walletflow` and the mobile libraries expose, and advertises ExtendedRequestSupport in its DeviceEngagement (§9.1); `proximity`'s reader still sends the first edition's per-`DocRequest` `ReaderAuth`) | CD ballot resolution draft. The members read match that draft's CDDL, and Multipaz 0.102.0 (interop cases and a checked-in fixture bundle); the proximity validity profile is this library's, not a conformance claim |
| ISO/IEC TS 23220-2 and the 23220-4 draft — Photo ID (`org.iso.23220.photoid.1`) | — (`examples/passport-vdc` only; checked against open implementations, not 23220-4 itself) | — |

## Beyond HAIP

HAIP covers OpenID4VCI and OpenID4VP. These are the other protocols
the library implements, for a wallet's presentations outside the
redirect flow.

| Spec | Used by | Version |
|---|---|---|
| [ISO/IEC 18013-5:2021][iso18013-5] §8.2–§8.3 (device engagement by QR or NFC, §8.2.2; BLE GATT and NFC data retrieval, §8.3.3.1.2), §9.1 (session encryption, §9.1.4 reader authentication), Annex B (reader authentication EKU 1.0.18013.5.1.6), Annex D (test vectors) | `proximity`, `proximity/nfcapdu`, `internal/readerauth` | First edition |
| ISO/IEC 7816-4 command APDUs, and the NFC Forum's Type 4 Tag NDEF application, Connection Handover and TNEP, as ISO/IEC 18013-5:2021 §8.2.2 and §8.3.3.1.2 use them | `proximity/nfcapdu` | As ISO/IEC 18013-5 references them |
| OpenID4VP 1.0 Appendix A — the Digital Credentials API | `verifier`, `wallet`, `walletflow` (HAIP §5.2 profiles it: unsigned, signed and multi-signed requests) | Final |
| OpenID4VP 1.0 §5.9.3 — the `x509_san_dns` Client Identifier Prefix | `wallet`, `walletflow`, `mobile`, opt-in (`AcceptX509SANDNS`, `accept_x509_san_dns`), never `verifier`. HAIP 1.0 §5 has a Verifier use, and a Wallet accept, `x509_hash` for signed requests, and doesn't forbid a Wallet another prefix; the Wallet accepts `x509_hash` either way | Final |
| [W3C Digital Credentials][dcapi] | The browser API the DC API flows run over; this library builds and answers the requests, the platform invokes the API | Not pinned: what Safari and Chrome ship |
| [RFC 9180 — HPKE][hpke] | `mdocdcapi` (ISO/IEC TS 18013-7 Annex C's response encryption) | Informational |

Platform APIs the mobile wallets use, not specifications: Apple's
IdentityDocumentServices (an iOS document provider for `org-iso-mdoc`)
and Android's Credential Manager (`androidx.credentials` registry
providers for OpenID4VP). See [mobile/MOBILE.md](mobile/MOBILE.md).

OID4VCgo maps HAIP §4.3 credential scopes by format and type identifier.
An SD-JWT VC's `vct` and an mdoc's `doctype` identify separate credential
configurations even when both represent the same document. Configure
distinct scopes and include both in one authorization request when needed.

## Attestation

| Spec | Pinned by | Draft |
|---|---|---|
| [OAuth 2.0 Attestation-Based Client Authentication][attclientauth] | OID4VCI 1.0 §14.7, Appendix E | `draft-ietf-oauth-attestation-based-client-auth-07` (2025-09-15) |
| OID4VCI 1.0 Appendix D — Key Attestation | OID4VCI 1.0, HAIP §4.5.1 | — |
| OID4VCI 1.0 Appendix E — Wallet Attestation | OID4VCI 1.0, HAIP §4.4.1 | — |

Wallet Attestation's format is the Client Attestation JWT of §5.1 of the
attestation-based-client-auth draft, plus OID4VCI-specific claims (Appendix
E). This is the client authentication mechanism HAIP requires in place of
FAPI 2.0's normal `private_key_jwt`/mTLS — implemented by FAPIgo's
`server` and `client` (`storage.ClientAuthMethodAttestation`); see
AGENTS.md's "Relationship to FAPIgo". Since FAPIgo v0.66.0,
`server.X5CAttesterChain` refuses a Wallet Attestation whose `x5c`
carries the trust anchor (HAIP 1.0) or whose signer certificate was
issued for another role, and production holds a Client Attestation
PoP's age to 5 minutes. With FAPIgo v0.89.0,
`haip.RecommendedAuthorizationServerConfig` enforces draft-07 §§5.1–5.2.
The attestation's `iss` must name the registered Wallet Provider and its
PoP's `iss` must name the client.

## Status

| Spec | Pinned by | Draft |
|---|---|---|
| [Token Status List (TSL)][statuslist] | HAIP 1.0 §9.4 (overriding OID4VCI 1.0 §14.7's draft-12), OID4VCI Appendices D and E (attestation `status`). An SD-JWT VC with `status` must include `status_list` under [HAIP §6.1][haip-sdjwt-status]. | `draft-ietf-oauth-status-list-14` (2025-12-10) |
| ISO/IEC 18013-5 second edition §12.3.6.4 — identifier list (an mdoc's `status.identifier_list`), Annex D.6 example and [RFC 9360][x5chain] `x5chain` | [HAIP §5.3.1][haip-mdoc-status] requires a second-edition mechanism if the issuer includes MSO revocation. `identifierlist` implements the identifier list option. | CD ballot resolution draft |

HAIP 1.0 §9.4 pins SD-JWT VC draft-13 and Token Status List draft-14,
and states that its versions "overwrite the versions previously
mentioned in" OID4VCI and OID4VP. This library targets HAIP, so it
follows HAIP's. Relative to the drafts OID4VCI names, the changes that
reach this code are SD-JWT VC Type Metadata's (no JSON Schema, `locale`
instead of `lang`, `mandatory` claims, `vct` required) and a Status List
Token CWT that may be untagged; the credential formats and verification
rules are otherwise unchanged.

Section numbers this repository cites for SD-JWT VC and Token Status
List, in code and documentation, are those of the pinned drafts
(draft-13 and draft-14), unless another draft is named alongside them.
Later drafts renumber sections.

As of 26 December 2026, the IETF lists [SD-JWT VC draft-28][sdjwtvc-track]
and [Token Status List draft-22][statuslist-track] in the RFC Editor queue.
The HAIP interoperability target remains draft-13 and draft-14 respectively.

The [IANA CWT Claims registry][cwt-claims] assigns `status_list` (65533)
and `ttl` (65534) to the Status List Token and `status` (65535) to the
referenced token. The [CoAP Content-Formats registry][coap-formats]
assigns 279 to `application/statuslist+cwt`. In a Status List CWT,
draft-14 §5.2 permits either the media type string or that unsigned
integer in the protected COSE `typ` header (label 16).

For ISO/IEC 18013-5, cite the edition with the clause number. The first
edition (2021) defines the mdoc format profiled by HAIP. The
`credential/mdoc` package uses the second-edition CD ballot resolution
draft dated 2025-09-14 for its MSO references, including the optional
MSO revocation mechanisms. The numbering differs between editions.
For example, Annex B.1.7 covers reader certificates in the 2021 edition
and revocation list signer certificates in the second-edition CD.

One later SD-JWT VC addition is implemented ahead of HAIP: draft-19
§2.2.2.2's `aka_vcts`, the other types a credential is of. It's
optional, and draft-13 permits a claim it doesn't define. An Issuer can
set it (`sdjwtvc.Claims.AkaVCTs`). It's always plaintext, and `Verify`
refuses one that's disclosable, empty, or contains the credential's own
`vct`. DCQL `vct_values` matching, in both the wallet and the verifier,
accepts a credential whose `vct` or any `aka_vcts` value is requested;
that is the derived-type answer OpenID4VP 1.0 §B.3.5 allows. A type
matched this way is still no evidence that the Issuer may issue it
(draft-19 §7.7): trusting the Issuer for the type stays the verifier's
own check.

## Query language (OID4VP)

OID4VP 1.0 Final uses **DCQL** (Digital Credentials Query Language, §6) as
its sole credential-request query mechanism — the older Presentation
Exchange draft mechanism is not part of the Final spec and is not
implemented here.

Two corrections of OpenID4VP 1.0's errata draft are applied ahead of its
publication:

- A Credential Query may name the same claim more than once, with other
  `values` or `intent_to_retain`. The draft drops the rule against it,
  which had wallets ignore the repeats, as a wallet built to the final
  text may still do.
- An mDL or a Photo ID (`org.iso.23220.photoid.1`) without the
  `age_over_NN` a query asks for answers with the one that settles the
  question (Appendix B.2, "Data Element Selection Rules"; ISO/IEC 18013-5
  §7.2.5, ISO/IEC TS 23220-2:2024 §6.3.2.2), under its own identifier.
  [mdoc reader inputs](#mdoc-age-answers) says what the Photo ID's rule
  was checked against. `values` and
  `claim_sets` go by that element, and the Verifier names it in
  `VerifiedCredential.AgeAnswers`. A Verifier built to the final text may
  refuse such an answer, as it would an mDL without the element.

## JOSE / crypto foundations

The [FIPS build matrix](DEPLOYING.md#fips-builds) lists the Go cryptographic
module versions and the protocol operations exercised with each.

- [RFC 7515 — JWS][jws], [RFC 7516 — JWE][jwe], [RFC 7517 — JWK][jwk],
  [RFC 7518 — JWA][jwa], [RFC 7519 — JWT][jwt]
- [RFC 9052 — CBOR Object Signing and Encryption (COSE)][cose] — mdoc's
  `IssuerSigned`/`DeviceSigned` structures (ISO 18013-5) are COSE_Sign1-based.

OpenID4VP Appendix B.3.4 uses fully specified SD-JWT algorithm identifiers.
The wallet advertises Ed25519 for issuer signatures and also lists legacy
EdDSA for interoperability. Format selection matches either name with an
Ed25519 issuer key. Signature verification checks the actual protected
identifier and the corresponding key. The default wallet holder key uses
ES256. Issuers can select `oid4vci.Ed25519` explicitly.

## Implemented standards used by the profiles

| Standard | Where it applies |
|---|---|
| [RFC 9901 — Selective Disclosure for JWTs][rfc9901] | `credential/sdjwtvc` issues and verifies disclosures and key binding. HAIP §6.1 references RFC 9901. OpenID4VP §13.4 pins SD-JWT draft-22 for its base profile. The credential format itself follows SD-JWT VC draft-13. |
| [RFC 9864 — Fully-Specified Algorithms for JOSE and COSE][rfc9864] | `internal/cose` uses the final COSE identifiers, including ESP256 (−9), for explicitly named ECDSA curves. OpenID4VP §13.4 and OpenID4VCI reference draft-13 of this specification. |
| [RFC 9101 — JWT-Secured Authorization Request][rfc9101] | The verifier signs OpenID4VP Request Objects and the wallet validates them. |
| [RFC 7800 — Proof-of-Possession Key Semantics for JWTs][rfc7800] and [RFC 7638 — JWK Thumbprint][rfc7638] | Credentials, attestations and tokens bind keys with `cnf`. JWK thumbprints identify the holder or DPoP key. |
| [RFC 9396 — Rich Authorization Requests][rfc9396] and [RFC 8707 — Resource Indicators][rfc8707] | Issuance uses `authorization_details` to identify authorized credentials and `resource` to name the intended issuer. |
| [RFC 8949 — CBOR][rfc8949] | mdoc, identifier lists and CWT status lists use CBOR. Each profile specifies its encoding requirements. |
| [RFC 8392 — CBOR Web Token][rfc8392] and [RFC 9596 — COSE type header][rfc9596] | Status List CWTs and signed identifier lists carry CWT claims in the payload. The protected COSE `typ` header identifies the token type. |
| [RFC 1950 — ZLIB][rfc1950] and [RFC 1951 — DEFLATE][rfc1951] | Status-list bitstrings use the zlib wrapper around DEFLATE. JWE's optional `DEF` compression uses raw DEFLATE. |
| [RFC 8037 — CFRG Curves for JOSE][rfc8037] | JOSE EdDSA signatures and public Ed25519 keys use the OKP JWK representation. |

## Audience and validity claims

| Signed object | Recipient and validity checks |
|---|---|
| SD-JWT VC | At wallet receipt, validate the audience shape and retain it in the processed claims. At presentation, a visible issuer-signed `aud` must include the verifier's client identifier or Digital Credentials API origin audience. Individual array entries may be disclosed. The holder's KB-JWT separately binds its audience and nonce. |
| JWT or CWT status list | A present audience must include `statuslist.VerifyOptions.Audience`. A CWT has a single text audience (claim 3). The checker reapplies that policy to cached lists. Public lists may omit the claim. |
| Key attestation | When `aud` is present it must include the credential issuer. This also applies when the issuer re-verifies a deferred request. |
| Signed issuer metadata | A present `aud` must include `wallet.Config.IssuerMetadataAudience`. Public metadata may omit it. |
| Credential request JWT proof | The required `aud` names the issuer. In addition to the `iat` freshness check, a present `exp` ends validity at that instant and `nbf` starts validity at that instant. |

The audience comparisons are case-sensitive (RFC 7519 §4.1.3, RFC 8392 §3.1.3).
An empty processor identifier accepts only tokens without an audience restriction.

## Known leniencies

Where this library (or FAPIgo, for the OAuth layer) accepts input a
specification says to refuse, or doesn't implement all a specification
asks of a reader, deliberately or not yet. None lets a credential,
presentation or client authentication through that fails a signature or
trust check.

- **Credential Issuer challenges (RFC 9449 §§7.1–7.2).** The protected
  handlers use the access-token verifier's challenge for a verified grant
  when it supplies one. Otherwise they use the presented scheme and omit
  `algs`, since the verifier owns the DPoP algorithm policy. With an
  unknown scheme, including a direct call to `issuer.Error.WriteJSON`,
  token refusals advertise both DPoP and Bearer.

- **Encryption JWKs without `alg`.** OpenID4VP 1.0 §8.3 requires the
  Verifier's response encryption JWK to carry `alg`. The wallet accepts
  an EC P-256 key with `alg` absent and uses it for ECDH-ES, as it does
  for an Issuer's credential request encryption key (OpenID4VCI 1.0
  §10): a key whose `alg` names another algorithm is still passed over.
- **A Verifier's `request_uri_method=post`.** With
  `TransactionsConfig.RequestURIMethodPost`, `verifier.Transactions`
  answers a request_uri POST (OpenID4VP 1.0 §5.10) with a Request
  Object carrying its `wallet_nonce`, and still serves `GET` to a
  Wallet that doesn't support POST (§5.1). Where it reads the spec
  loosely: its links carry no `client_metadata`, which §5.1 says a
  Verifier asking for `post` SHOULD add when it has no other means to
  convey its capabilities (the Request Object carries them, and §5.10.1
  has the Wallet use only its parameters; a link with the response key
  and formats in it makes a denser QR code); a `wallet_metadata`
  without `vp_formats_supported`, which §10.1 makes REQUIRED, is
  accepted and narrows nothing, as is one without
  `client_id_prefixes_supported`, whose §10.1 default,
  `pre-registered`, would refuse §5.10's own example; and a `jwks` for
  an encrypted Request Object is ignored, §5.10.1 answering with "a
  signed, optionally encrypted, request object". A refused POST is an
  HTTP 400 (413, 415) with RFC 6749's `invalid_request`: §5.10.2
  defines no error code, only that the Wallet terminates on any HTTP
  error, and §8.5's codes are the Wallet's.
- **A Request Object without `aud`.** OpenID4VP 1.0 §5.8 has the
  Verifier set a Request Object's `aud` — `https://self-issued.me/v2`
  when Static Discovery metadata is used — a requirement on the
  Verifier's building, which the wallet checks as RFC 7519 §4.1.3
  checks any JWT's `aud`: when present, a string or an array, it must
  contain `https://self-issued.me/v2`, or the Request Object is
  refused. One that carries no `aud` is accepted, in the redirect flow
  and in a signed Digital Credentials API request alike, so a Verifier
  that omits the claim isn't refused; requiring it would refuse such
  Verifiers without closing a gap, since a signed request built for
  another recipient (an Authorization Server's RFC 9101 Request
  Object, say) names that recipient in its `aud` and is refused by it.
  This library's `verifier` sets the claim on every Request Object it
  signs.
- **Request encryption JWKs without `kid`.** OpenID4VCI 1.0 §12.2.4
  requires a `kid` on each key in an Issuer's
  `credential_request_encryption.jwks`. The wallet takes the first EC
  P-256 ECDH-ES key it can encrypt to whether it has one or not, and a
  JWE to a key without one carries no `kid` header (OpenID4VCI 1.0
  §10). This library's `issuer` publishes a `kid` on each of its own
  keys, which it requires, and refuses a JWE that names none
  (`invalid_encryption_parameters`).
- **Unrecognised Credential Request members** are ignored (OpenID4VCI
  1.0 §8.2), but one that differs from a known member only in case is
  refused, deliberately: parsers that fold case would read it as the
  known member.
- **JWE headers.** A `zip` that isn't a string, or is empty, is read as
  no compression rather than refused (RFC 7516 §4.1.3), and an `epk`
  carrying a private `d` member is accepted, its `d` ignored (RFC 7518
  §4.6.1.1).
- **mdoc encoding.** A one-element `x5chain` array is accepted as well as
  the single byte string RFC 9360 §2 asks for, and a `tdate` in an MSO's
  validityInfo is accepted with fractional seconds or a UTC offset,
  which the ISO/IEC 18013-5 second-edition CD §12.3.4 excludes; `mdoc.Issue` produces neither.
  A proximity holder takes a SessionEstablishment whose EReaderKeyBytes
  item writes its byte string length in more bytes than RFC 8949
  §4.2.1's preferred serialization needs, or as an indefinite-length
  string, which the second-edition CD §8.3 requires an encoder not to,
  so long as the item is within `proximity.MaxEReaderKeyBytes` plus
  eleven bytes of tag and head; its session transcript carries the item
  as received (§8.3, §12.7.1; 2021 §9.1.5.1), so such a reader still
  establishes. `proximity`'s reader writes the preferred serialization.
- **mdoc rules for the issuer.** A reader doesn't check that each
  IssuerSignedItem's `random` is at least 16 bytes (ISO/IEC 18013-5 second-edition CD
  §12.3.5), or that an MSO's `validFrom` is no earlier than its
  `signed` (§12.3.4): a credential that breaks either tells a reader
  nothing false, so `mdoc.Verify` accepts it. `mdoc.Issue` meets both.
- **A DeviceResponse's `documentErrors`** are decoded but not read.
  The OpenID4VP and ISO/IEC TS 18013-7 Annex C readers take the
  documents a response carries and ignore its `documentErrors`; the
  proximity reader reports them only when no document came back
  (`proximity.ErrNoDocument`). A request for several documents
  answered with some of them gives the caller those, without the
  reason the others are missing.
- **mdoc status lists with `bits` other than 1.** ISO/IEC 18013-5 second-edition CD
  §12.3.6.5 requires one bit per status for a list an mdoc references.
  Neither `statuslist.Publisher` nor the Checker enforces it; a list
  with any valid `bits` is read correctly.
- **mdoc algorithms.** A reader is to support every algorithm and curve
  ISO/IEC 18013-5 second-edition CD §12.3.4 and §12.7.2 list. Issuer, device and reader
  authentication and CWT status and identifier lists support ES256 (P-256),
  ES384 (P-384), ES512 (P-521) and EdDSA (Ed25519). Proximity sessions
  support P-256, P-384 and P-521 for key agreement and DeviceMAC.
  Readers also accept X25519 and X448 key agreement with a device signature.
  X448 uses CIRCL and is unavailable in FIPS approved-only mode.
  The library refuses Ed448 and the brainpool curves (brainpoolP256r1,
  P320r1, P384r1, P512r1). A proximity reader reports an unsupported
  curve's COSE number and its registered name when available. See the
  `credential/mdoc` package documentation for signature algorithm support.
  A proximity holder generates its own ephemeral key on P-256, and the
  Digital Credentials API's HPKE suite (Annex C) is DHKEM(P-256) as
  specified. JOSE (SD-JWT VC, JWT status lists) verifies ES256, ES384,
  ES512 and Ed25519 public keys. JOSE signs with ES256, Ed25519 or the legacy EdDSA identifier.
- **A jwt proof's `key_attestation` header, where the Issuer evaluates
  none.** An Issuer with no `Dependencies.AttestationVerifier`, serving
  a credential configuration whose `jwt` proof type sets no
  `key_attestations_required`, ignores a `key_attestation` header on a
  jwt proof and binds the proof's own key, as without one: it neither
  parses the header, nor checks that the proof is "signed by a key
  contained in the attestation" (OpenID4VCI 1.0 Appendix D.1), nor
  that the header's `alg` is in `proof_signing_alg_values_supported`
  (Appendix F.1). Appendix D says Issuers "SHOULD evaluate these key
  attestations" and that an Issuer "MUST communicate the need to
  evaluate key attestations through its metadata": one that announced
  no need evaluates none. An Issuer that wants them evaluated sets
  `Dependencies.AttestationVerifier` and `key_attestations_required`
  on the proof type (`haip.RecommendedJWTKeyAttestationProofType`
  does); a header is then verified, and a proof without one refused.
- **`transaction_data` (OpenID4VP 1.0 §8.4) isn't implemented**, by
  either role. The Verifier's request builders and
  `verifier.Transactions` carry none, and no response check evaluates
  a Key Binding JWT's `transaction_data_hashes` (Appendix B.3.3.1) or
  an mdoc's DeviceSigned transaction data (Appendix B.2.1). The wallet
  refuses a request carrying the parameter with
  `invalid_transaction_data` (§8.5), as §8.4 has a Wallet that doesn't
  support it do, rather than present without it. HAIP 1.0 §5 doesn't
  require it.

## Known strictness

The built-in CRL checker requires complete, direct lists. It skips every list with an issuing distribution point, including lists partitioned only by name. Deployments using partitioned CRLs need a custom `certrevocation.Checker`. `AllowNoRevAvail` explicitly permits an RFC 9608 leaf exception. Each issuing intermediate still requires current revocation data.

Where this library refuses input a specification allows, or requires
more than it asks, deliberately. Each can stop an exchange with another
implementation that relies on the latitude. Most aren't needed for the
security of an exchange both sides run as this library does; those that
guard against a third party say so.

- **Credential Issuer selection at consent.** OpenID4VCI 1.0 §5.1.2
  recommends the issuer identifier as the RFC 8707 resource when the metadata
  lists an Authorization Server. The consent helper grants only the intended
  issuer. With no effective resource it grants only when the issuer accepts
  a token addressed to the Authorization Server. A consent refusal reaches the
  wallet as `access_denied`. With resource indicators enabled, FAPIgo uses a
  client's single `AllowedResources` entry as its default. With several entries
  the wallet must name a resource or PAR returns `invalid_target`.
- **Batch proof nonces.** The issuer requires every JWT proof in one Credential
  Request to carry the same `c_nonce`. It consumes the nonce once for the
  request, including when several keys are proved.
- **Proof types the issuer advertises.** `issuer.New` refuses a Credential
  Configuration whose `proof_types_supported` names a proof type other than
  `jwt` and `attestation` (OpenID4VCI 1.0 Appendix F.1 and F.3), the two its
  Credential Endpoint verifies. Appendix F lets additional proof types be
  defined, and `di_vp` (Appendix F.2, W3C Data Integrity proofs) is one this
  library doesn't implement; §12.2.4's `proof_types_supported` describes what
  the Credential Issuer supports, so an advertised type the endpoint can only
  refuse with `invalid_proof` is a configuration error, not a choice.
- **JSON member names and key sets.** OpenID4VCI metadata, offers and token,
  nonce and credential responses, and OpenID4VP Request Objects, client and
  wallet metadata and DCQL queries match known JSON member names exactly.
  A case variant of a known member is refused. Ordinary unrecognised extension
  names are handled by the enclosing protocol. A JWK Set uses the RFC 7517
  object with a `keys` array. A bare array is refused. The JOSE certificate
  path rule below also applies to a JWT proof whose binding key comes from
  `x5c`.
- **Repeated identifiers in a DCQL option.** A `claim_sets` option may name
  each claim once, and a `credential_sets` option may name each credential
  query once. Repeating an identifier within one option adds no alternative.
  A wallet that cannot parse the Request Object fields cannot establish a
  trusted response destination from them. It returns the parse error to the
  caller. The wallet can send protocol errors for supported refusal cases
  after it has validated the request and its response destination.
- **Token authorization details.** In an OpenID4VCI §6.2 token response,
  the wallet and issuer match the RFC 9396 `type` and the registered
  `openid_credential` members by exact JSON name. Case variants of known
  credential members are refused. Other detail types retain their own
  fields and JSON value types, including a field named `claims`. Only
  `openid_credential` entries authorize credential issuance.
- **Credential offer state.** For an authorization-code offer (OpenID4VCI
  §4.1.1), the issuer, wallet and authorization server accept up to 2,048
  bytes for the JSON encoding of `issuer_state`, including quotes and escapes.
  The authorization server's consent cookie must also fit the rest of the
  interaction. Use FAPIgo's `interactioncookie.Options.Lookup` or server-side
  interaction storage when the complete request exceeds the cookie budget.
- **JOSE certificate paths.** For a HAIP `x5c`, the signing certificate is
  required: `issuer.New` requires an SD-JWT VC signer's certificate under
  `haip.IssuerProfile{}` at either assurance level and, unless
  `Config.AllowUnanchoredSDJWTVC` says every Verifier trusts the key by JWKS
  or DID, under `AssuranceProduction`.
  A non-self-signed signing certificate pinned by the relying party
  still undergoes the configured leaf and revocation checks. Beyond the signer,
  omit the trust anchor (§§4.1, 5 and 6.1.1). An intermediate may be sent when a
  verified path continues to an omitted anchor. A cross-certificate or reissued
  certificate with the anchor's subject and public key counts as that anchor
  on that path. A same-name rollover certificate signed by the previous key may
  be part of a path to that key. Self-signed CA certificates in `x5c` are refused.
- **An `x509_san_dns` request's `response_uri` must be on its DNS
  name**, always (outside the DC API). OpenID4VP 1.0 §5.9.3 lets a
  Wallet that "can establish trust in the Client Identifier ... e.g.
  because the Client Identifier is contained in a list of trusted
  Client Identifiers" let the Verifier choose it freely; the wallet
  keeps no such list, so the response never goes to a host the
  certificate doesn't name. The name must also be a dNSName of the
  signing certificate exactly, without regard to case: a wildcard
  dNSName matches no `client_id`, and a `client_id` that isn't a host
  name (an IP address, a wildcard) is refused. And the prefix is
  refused without trust anchors (`NoVerifierTrust`), since the name
  alone binds the request to no one.
- **A key attestation attesting more keys than `batch_size`** is
  refused (`invalid_proof`), though OpenID4VCI 1.0 Appendix F.3 only
  asks the Issuer to issue for each attested key, which `batch_size`
  (§12.2.4) bounds as a `proofs` array. `batch_size` then bounds what
  one request has the Issuer sign, whichever way the keys arrive.
- **An EUDI Wallet's `client_status` and `key_storage_status` are checked
  as `status` is.**
  The EUDI Wallet's TS3 (Wallet Unit Attestation, read at 1.5.2, §2.3
  and §2.4.3) has a Wallet Attestation carry its status in `client_status`
  and a key attestation in `key_storage_status`, not in the `status` of
  OpenID4VCI 1.0 Appendices E and D.1, and has issuers check them before
  issuing. `haip.WalletAttestationStatusList` and
  `issuer.StatusListAttestationStatus` check whichever an attestation has,
  or both. One past the claim's own `exp` is refused:
  the Wallet Provider no longer keeps that status up to date. TS3
  requires that `exp`, but one without it is accepted. A malformed claim
  has the attestation refused. TS3's checks after issuance, every 24
  hours for a PID, are the application's.
- **A key attestation's `nonce` must be the proof's own c_nonce.**
  OpenID4VCI 1.0 Appendix F.1 asks for "a" c_nonce the server provided.
  Tying it to the one the request spends makes such an attestation as
  single-use as the proof. In a `jwt` proof an attestation may have no
  `nonce`: Appendix D.1 has it OPTIONAL, and F.1's "MUST be set to a
  server-provided c_nonce" applies when it's present. The working group
  confirmed that reading (openid/OpenID4VCI issue 676) and wrote it into
  the 1.0 errata and 1.1 drafts (pull request 678, merged 2026-12-10),
  which leave requiring one to the Issuer
  (`issuer.Config.RequireKeyAttestationNonce`). As the `attestation`
  proof type it always needs one, with a Nonce Endpoint (F.3).
- **A presentation may disclose only what its own Credential Query
  selected.** OpenID4VP 1.0 §6.4 lets a presentation carry claims
  another query of the same request selected for the same credential;
  the Verifier checks each presentation against its own query.
- **An empty `vp_token`** (every credential set optional, nothing
  matched; OpenID4VP 1.0 §6.4.2, §8.1) is neither built by the wallet
  nor accepted by the Verifier: a request that can be answered with
  nothing is answered with an error.
- **Answering more than one option of a credential set** is refused
  (`dcql`): §6.4.2 has the wallet return one option.
- **`trusted_authorities` by authority key identifier** matches an
  intermediate only by the key identifiers derived from its own key
  (RFC 5280 §4.2.1.2 method 1, RFC 7093 method 1), where OpenID4VP 1.0
  §6.1.1.1 compares the raw bytes: a declared `subjectKeyIdentifier`
  is something an attacker can copy into a certificate of their own.
  A CA whose key identifiers come from another method is matched only
  as an anchor.
- The wallet and verifier treat `vct` as an issuer-signed identifier. They
  do not retrieve type metadata, resolve its parents or verify `vct#integrity`.
  Issuers can supply resolved claim rules to `sdjwtvc.CheckTypeMetadata`.
  A relying party that depends on type metadata must authenticate and apply
  its own rules when accepting a credential.
- **An SD-JWT VC with the transitional `vc+sd-jwt` typ** is refused
  by the wallet and verifier roles. Direct callers of `sdjwtvc.Verify` and
  `sdjwtvc.VerifyPresentation` can use `VerifyOptions.AcceptLegacyTyp`. SD-JWT
  VC draft-13 §3.2.1, which HAIP 1.0 names, recommends that
  Holders and Verifiers accept it for a transition period. Draft-19
  dropped that; only `dc+sd-jwt` is accepted by default, by the
  verifier and wallet too.
- **A Status List Token without `exp`** issued more than a day ago
  (`statuslist.DefaultMaxAgeWithoutExp`) is refused unless
  `VerifyOptions.Age` says otherwise. `exp` is optional (Token
  Status List draft-14 §5.1) and freshness is the Relying Party's
  policy (§8.3); a list signed before a revocation and replayed from a
  cache would otherwise be accepted for ever.
- **Two documents of the same docType in one DeviceResponse** are
  refused (proximity and ISO/IEC 18013-7 Annex C): documents are
  matched to the reader's requests by docType, so a request can't ask
  for one docType twice. The holder side refuses such a DeviceRequest
  too (`proximity.ParseDeviceRequest` and `DecodeDeviceRequest`,
  `mdocdcapi.ParseRequest`).
- **The `attestation` proof type** (OpenID4VCI 1.0 Appendix F.3, one
  of the two combinations HAIP 1.0 §4.5.1 names) is refused by
  `issuer.New` under `AssuranceProduction` unless
  `Config.AllowAttestationProofType` is set, and then only with a Nonce
  Endpoint. It guards against a third party: a key attestation names
  no audience, so another issuer that fetched a c_nonce here could
  relay a Wallet's attestation. A Wallet that sends only `attestation`
  proofs finds just `jwt` in `proof_types_supported`;
  `haip.RecommendedJWTKeyAttestationProofType` is HAIP's other
  combination, a `jwt` proof carrying the key attestation in its
  `key_attestation` header.
- **DCQL value matching** follows OpenID4VP 1.0 §§6.3–6.4.1. For
  an SD-JWT VC wildcard with `values`, the Wallet selects the matching
  elements by their indices in the held credential. Where the issuer
  made several values inseparable, the consent preview also lists the
  other values that their disclosure carries. The Verifier considers a
  requested path answered when at least one disclosed value matches.
  Applications making an authorization decision must check the values
  they rely on.
- **An mdoc's ECDSA algorithm must match its key's curve**: ES256 with
  P-256, ES384 with P-384, ES512 with P-521, for issuer, device and
  reader authentication and CWT status and identifier lists. RFC 9053
  §2.1 only suggests that pairing: an ES256 signature by a P-384 key,
  say, is refused rather than verified, as is a protected `alg` other
  than the one the key's curve gives (`internal/cose`).
- **Authorization errors before the user is authenticated** are shown
  on the Authorization Server's own page under `AssuranceProduction`,
  not redirected to the client. FAPIgo's `server` can't trust a
  redirect destination for a request it couldn't validate (an unknown,
  expired or reused `request_uri`, another client's, or a client no
  longer registered: `server.LocalErrorResponse`), where RFC 6749
  §4.1.2.1 redirects every error but a bad client or redirect URI.
  `serverconformance.BuildAuthorizationErrorRedirect` sends one to a redirect URI
  the client registered, but only under `AssuranceDevelopment`. Under
  production it refuses, guarding against a third party: any
  registered client could otherwise have the server send users to a
  page of its own, which RFC 9700 §4.11.2 forbids before the user has
  authenticated. The conformance binaries run at development and
  redirect, for the OIDF suite's negative modules; under
  `cmd/conformance-issuer`'s production setup those modules end
  `REVIEW` instead, waiting for a screenshot of the error page
  (`conformance/issuer/README.md`'s "Production setup"). A Wallet sees the
  browser stop at the error page; errors once the user is
  authenticated, a denial among them, are redirected as usual.
- **An `org-iso-mdoc` Digital Credentials API answer that withholds a
  requested element** is refused (`ReasonNotAnswered`), and the request
  stays open, unless `verifier.MdocDCAPIRequest.AllowWithheld` is set.
  ISO/IEC 18013-5 lets a holder withhold any element; refusing makes
  every element of the request required, as each claim of an OpenID4VP
  request's Credential Query is. A Wallet whose holder left an element
  out gets no completed presentation.
- **mdoc reader inputs.** Proximity cipher suite 1 accepts an EC2 reader key
  with its curve and coordinates. Optional `kid` bytes and text `alg` values
  are limited to 64 bytes. An integer `alg` is also accepted. Other key
  parameters are refused and the encoded reader key is limited to 1,024 bytes.
  The MSO decoder requires HTTPS URLs for its status and identifier lists.
  Proximity and Annex C readers refuse unrequested elements, with the signed
  age-over substitution below.
- <a id="mdoc-age-answers"></a>**mdoc age answers.** An `age_over_NN` asked
  of an mDL, in `org.iso.18013.5.1`, or of a Photo ID
  (`org.iso.23220.photoid.1`), in `org.iso.23220.1`, can be answered by the
  nearest other one that settles it. ISO/IEC 18013-5:2021 §7.2.5 has the
  rule for an mDL, and ISO/IEC TS 23220-2:2024 §6.3.2.2 the same one for
  the `org.iso.23220.1` elements. The Photo ID profile, ISO/IEC TS 23220-4,
  and the 2026 editions of both parts haven't been checked, and could
  change it. The limit of two age questions is the mDL's alone. Other
  document types, and an age element in any other namespace, are answered
  only by the element asked for.
- **mdoc document signer purpose.** The default checks the mDL signer EKU.
  Applications that also accept the generic mdoc signer EKU (1.0.23220.4.1.2)
  can configure `mdoc.GenericDocumentSignerPolicy` on the reader or wallet
  issuer resolver. A matching leaf purpose must be permitted through the
  intermediates of one verified path.

- **A presented certificate chain** (`x5c`, `x5chain`, a reader's
  chain, a status list's, a Request Object's, a proof's or Key
  Attestation's) must list its certificates in order, leaf first, each
  named as the issuer of the one before, as RFC 7515 §4.1.6 and RFC
  9360 §2 require, where many path builders accept any order and extra
  certificates. Beyond the specifications, no two of its certificates
  may share a subject name or a public key (so both certificates of a
  cross-certified CA can't be sent together), and it must be anchored
  at one of its top two certificates: its last certificate is a trust
  anchor or is issued by one, and signed the one before it; failing
  that, the one before it is itself an anchor (whatever the last one
  is), or is issued by an anchor whose subject and key the last one
  carries (that anchor re-issued or cross-certified). So at most one
  certificate is past the anchor. An intermediate's P-521 key,
  or RSA key over 3072 bits, is refused unless that anchor has one of
  that type. The chain is checked from the anchor down, so a third
  party's crafted chain costs at most two signature checks per trusted
  root sharing a name with its top, and one or two with keys a trusted
  root vouched for, however long it is
  (`internal/certchain.VerifyPresented`). The
  Wallet Provider's Android Key Attestation and App Attest chains are
  checked to their own, fixed shapes, and a Wallet Attestation's `x5c`
  by FAPIgo, whose rules differ: it accepts both certificates of a CA
  cross-certified to two anchors as the last two, and chains of up to
  10 certificates (8 here).
- **Numbers beyond ±(2^53 − 1) in an SD-JWT VC** are refused, in the
  Issuer-signed JWT's payload and in every disclosure, when issuing
  (`sdjwtvc.Issue`), verifying (`sdjwtvc.Verify`, so by the wallet and
  verifier roles too) and reading disclosures (`sdjwtvc.MaxSafeInteger`).
  RFC 8259 §6 and RFC 7519 §4 put no bound on a JSON number, and I-JSON
  (RFC 7493 §2.2) only says such numbers SHOULD NOT be sent. A claim
  decodes into a float64, which holds every integer up to 2^53 exactly
  and above it lets two integers share one: 2^53 + 1 decodes as 2^53,
  so two values an issuer signed apart would verify as one. Carry an
  identifier, or any number beyond the bound, as a string.
- **A CWT Status List Token under the CWT tag (61)** is refused: the
  token must be a COSE_Sign1, tagged (18) or untagged, with nothing in
  front of it (`statuslist.VerifyTokenCWT`). Token Status List draft-14
  §5.2, which HAIP pins, requires only a CWT per RFC 8392, whose §6 lets
  a CWT carry the tag, and its own example is untagged; draft-22 §5.2
  requires the COSE message tagged and forbids the CWT tag.
  `statuslist.Publisher` issues COSE_Sign1_Tagged, which both accept.
- **An object member named `...` in an SD-JWT VC** is refused by
  `sdjwtvc.ResolveDisclosures`, so by `sdjwtvc.Verify` and the wallet
  and verifier roles: in the Issuer-signed JWT's payload or in a
  disclosed value, anywhere but as the single key of an array element,
  where RFC 9901 §4.2.4.2 has it convey the element's digest. §4.1
  item 7 forbids the Issuer to use `...` for anything else, and §7.1
  has the Verifier reject a Disclosure named `...`, but gives it no
  rule for such a member in the payload: kept, it would surface as a
  claim literally named `...`. `sdjwtvc.Issue` never produces one.
- **A Key Attestation whose `key_storage` or `user_authentication` is
  an empty array** is refused by `attestation.Parse`, so by the
  issuer's proof checks: OpenID4VCI 1.0 Appendix D.1 defines each as "A
  non-empty array of case sensitive strings" when present, so `[]` is
  malformed rather than a way of claiming no level; an absent member
  claims none and is accepted. `attestation.Issue` omits an empty one,
  and the Wallet Provider never claims an empty level, so no
  attestation this library issued is affected.

## HAIP's deviations from plain FAPI 2.0

Confirmed directly against HAIP 1.0's text (not paraphrased from memory):

- **Client authentication.** HAIP §4 permits Wallet Attestation for issuer
  interactions. Under §4.4.1, wallets must authenticate and issuers must
  require client authentication at endpoints that support it, including PAR
  and the token endpoint. §4.3 applies the token endpoint's authentication
  rules to PAR.
- **DPoP**: mandatory — "MUST support DPoP as defined in [RFC9449]" —
  where plain FAPI 2.0 treats sender-constraining as MTLS-or-DPoP.
  mTLS itself is explicitly called out as not generally applicable:
  "some optional parts of [FAPI2_Security_Profile] are not applicable when
  using only OpenID for Verifiable Credential Issuance, e.g., MTLS or
  OpenID Connect."
- **PAR.** HAIP §4 requires PAR when the wallet uses the Authorization
  Endpoint. §4.3 specifies how the wallet authenticates at PAR.
- **Credential refresh.** HAIP §4.4 recommends refresh tokens. Its
  cross-reference to OpenID4VCI §13.5 points to Credential Offers in
  the final specification. [OpenID4VCI §14.5][refresh-issued] describes
  refreshing issued credentials.
- **Cryptography**: HAIP §7 overrides FAPI 2.0 Security Profile Final
  §5.4.1 clause 1's algorithm requirements with its own: ES256 "at a
  minimum", for every entity. OID4VCgo signs its JWSs with ES256 (or
  EdDSA, where a caller configures it), and verifies ES256, ES384
  (P-384), ES512 (P-521) and EdDSA (Ed25519) wherever it verifies one:
  Request Objects, SD-JWT VC Issuer-signed JWTs and Key Binding JWTs,
  Token Status List JWTs, signed Credential Issuer Metadata, jwt
  proofs and key attestations. Each ECDSA algorithm verifies with a
  key on its own curve only (RFC 7518 §3.4), and the algorithm is taken
  from the trusted key, not from the token's header. Ed25519 has two
  identifiers, EdDSA (RFC 8037) and the fully specified Ed25519 (RFC
  9864): an advertised list naming either accepts both, and a trusted
  Ed25519 key verifies a JWS under whichever its header spells. An
  issuer's `proof_signing_alg_values_supported` may list ES384 and
  ES512.

## Scope note

HAIP as a whole spans both OID4VCI (issuance) and OID4VP (presentation);
OID4VCgo's name covers both, not issuance alone — the repo's own scope
is the full HAIP profile: `issuer` + wallet's OID4VCI role, and
`verifier` + wallet's OID4VP presentation role. It also implements the
mdoc protocols in "Beyond HAIP" above, which HAIP doesn't profile. See
ARCHITECTURE.md for the package layout.

[rfc9901]: https://www.rfc-editor.org/rfc/rfc9901.html
[rfc9864]: https://www.rfc-editor.org/rfc/rfc9864.html
[rfc9101]: https://www.rfc-editor.org/rfc/rfc9101.html
[rfc7800]: https://www.rfc-editor.org/rfc/rfc7800.html
[rfc7638]: https://www.rfc-editor.org/rfc/rfc7638.html
[rfc9396]: https://www.rfc-editor.org/rfc/rfc9396.html
[rfc8707]: https://www.rfc-editor.org/rfc/rfc8707.html
[rfc8949]: https://www.rfc-editor.org/rfc/rfc8949.html
[rfc8392]: https://www.rfc-editor.org/rfc/rfc8392.html
[rfc9596]: https://www.rfc-editor.org/rfc/rfc9596.html
[rfc1950]: https://www.rfc-editor.org/rfc/rfc1950.html
[rfc1951]: https://www.rfc-editor.org/rfc/rfc1951.html
[rfc8037]: https://www.rfc-editor.org/rfc/rfc8037.html
[refresh-issued]: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-14.5
[oid4vci]: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
[oid4vp]: https://openid.net/specs/openid-4-verifiable-presentations-1_0.html
[haip]: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html
[haip-mdoc-status]: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5.3.1
[haip-sdjwt-status]: https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-6.1
[fapi2]: https://openid.net/specs/fapi-security-profile-2_0.html
[dpop]: https://www.rfc-editor.org/rfc/rfc9449.html
[par]: https://www.rfc-editor.org/rfc/rfc9126.html
[pkce]: https://www.rfc-editor.org/rfc/rfc7636.html
[iss]: https://www.rfc-editor.org/rfc/rfc9207.html
[asmeta]: https://www.rfc-editor.org/rfc/rfc8414.html
[revocation]: https://www.rfc-editor.org/rfc/rfc7009.html
[bearer]: https://www.rfc-editor.org/rfc/rfc6750.html
[sdjwtvc]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-13
[sdjwtvc-track]: https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/
[iso18013-5]: https://www.iso.org/standard/69084.html
[iso18013-7]: https://www.iso.org/standard/91154.html
[attclientauth]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07
[statuslist]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-14
[statuslist-track]: https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/
[cwt-claims]: https://www.iana.org/assignments/cwt/cwt.xhtml#claims-registry
[coap-formats]: https://www.iana.org/assignments/core-parameters/core-parameters.xhtml#content-formats
[jws]: https://www.rfc-editor.org/rfc/rfc7515.html
[jwe]: https://www.rfc-editor.org/rfc/rfc7516.html
[jwk]: https://www.rfc-editor.org/rfc/rfc7517.html
[jwa]: https://www.rfc-editor.org/rfc/rfc7518.html
[jwt]: https://www.rfc-editor.org/rfc/rfc7519.html
[cose]: https://www.rfc-editor.org/rfc/rfc9052.html
[x5chain]: https://www.rfc-editor.org/rfc/rfc9360.html
[dcapi]: https://www.w3.org/TR/digital-credentials/
[hpke]: https://www.rfc-editor.org/rfc/rfc9180.html
