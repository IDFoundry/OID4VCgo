# OID4VCgo mobile ABI

The API the Go `mobile` package exposes through gomobile: version
**21** (`ABIVersion`). The Swift package `ios/OID4VCWallet` wraps it in
typed Swift (`Wallet`, `Issuance`, `Presentation`, `WalletError`), and
the Kotlin library `android/OID4VCWallet` in Kotlin (the same types,
with suspend functions, `WalletException` and `StateFlow`s); this
document is the contract underneath, for those wrappers or an app
calling the framework directly.

For certificate-authenticated OpenID4VP presentations, the optional wallet
configuration member `verifier_endpoint_dns_names` requires the HTTPS
hosts of request, response and returned redirect URLs, and the origins of
signed Digital Credentials API requests, to match an exact DNS SAN on
the verifier certificate. It requires `verifier_roots`. The verifier view
includes `certificate_der` (standard base64 DER) for signed requests.
Apps requiring certificates for every DC API request also set
`require_signed_dcapi_requests`.

Version 21 names a key-attested jwt proof's key in `jwk` by default, and
replaces a Wallet's `proof_key_by_jwk` with its opposite,
`proof_key_by_index`, which names it by its index in the attestation as
version 20 did by default. Most issuers refuse the index, which
OpenID4VCI 1.0 doesn't define: set the key only for one that requires it,
such as the EUDI reference PID issuer. A configuration naming
`proof_key_by_jwk` is now `invalid_input`: drop the key. The Swift and
Kotlin libraries' `proofKeyByJWK` is `proofKeyByIndex` in the same way,
and the wrappers refuse a framework of another version, as before.

Version 20 (OID4VCWallet 0.52.0) removes the configuration keys that
did nothing: a ProximityReader's `require_mdl_signer_eku` (deprecated
within version 15; the default document signer check already requires
the mDL document signer extended key usage) and a Wallet's
`proof_key_by_index` (naming a key-attested jwt proof's key by its
index has been the default since OID4VCWallet 0.36.0). A configuration
naming either is now `invalid_input`, as naming any unknown key is:
drop the key. `ClassifyNFCCommand` loses the `NFCCommandSelectDataNoFCI`
constant, which it stopped reporting within version 15; its value is
retired, not reused, so the other kinds keep theirs. The Swift and Kotlin libraries drop
`proofKeyByIndex` from their issuance options and refuse both keys in
JSON as unknown; a version-19 configuration setting neither needs no
change, and the wrappers refuse a framework of another version, as
before.

Within version 19, `allow_bearer_access_tokens` and the
`bearer_access_token` code came later. A wallet takes an access token an
Authorization Server issues as a Bearer token in place of a DPoP-bound
one only with `allow_bearer_access_tokens`, which `"issuance_profile":
"haip"` refuses (`invalid_input`). An older wrapper sends no
`allow_bearer_access_tokens`, so its wallet now refuses Bearer tokens,
and shows the new code as a generic failure.

Version 17 requires a freshness decision when a production wallet configures
`issuer_metadata_roots`. Set `max_issuer_metadata_age_seconds` to a positive
age or set `issuer_metadata_any_age` to true. Both native libraries expose
these as `issuerMetadata.maxAgeSeconds` and `issuerMetadata.anyAge`.
Signed metadata and authenticated readers also receive a signer-role check
by default. Applications can configure an ecosystem-specific EKU.

Version 16 has a Wallet that receives credentials (`issuer_roots`,
`mdoc_issuer_roots` or `mdoc_issuer_roots_by_doctype`) decide which
issuers' offers it takes, in development too, or `NewWallet` refuses
its configuration (`invalid_input`): `credential_issuers`, the issuers
it takes offers from; `issuer_metadata_roots` with
`require_signed_issuer_metadata` and `require_issuer_metadata_name`; or
`allow_any_credential_issuer`, which can't be set with either (see the
configuration below). `StartIssuance` refuses an offer from an issuer
outside `credential_issuers` with the new `untrusted_issuer` code. A
version-15 configuration that receives credentials adds one of them;
the wrappers refuse a framework of another version, as before.

Within version 16, proximity readers can select `"status": "require_reference"`.
Each verified document must name a revocation list and have a valid status.
Both native SDKs expose this optional policy. An older framework rejects the
new configuration value as `invalid_input`.

Within version 16, without bumping it (optional configuration keys,
so an older wrapper is unaffected), a Wallet's
`verifier_redirect_schemes` names the only schemes besides https a
Verifier's `redirect_uri` may have, and its `issuer_roots_by_vct` each
SD-JWT VC type's own issuers' roots; the Swift and Kotlin libraries
have them from OID4VCWallet 0.43.0, as
`presentation.verifierRedirectSchemes` and `issuers.rootsByVCT`. From
the same release, the wallet refuses the specific redirect schemes listed
in the configuration below.

Also within version 16, without bumping it (new configuration keys,
and a production configuration refused without them, as one leaving a
trust role's revocation undecided came to be within version 12), a
Wallet's and a ProximityReader's `status_max_age_seconds` bounds how
long ago a status or identifier list `CheckStatus` accepts may have
been signed, and `status_any_age` accepts one of any age instead; the
Swift and Kotlin libraries have them from OID4VCWallet 0.44.0, as
`status.maxAgeSeconds` and `status.anyAge`. Outside `development`, a
Wallet receiving credentials and a reader with `"status": "check"`
need one of the two: `NewWallet` and `NewProximityReader` are
otherwise `invalid_input`, naming the key (see the configuration
below).

Version 15 (OID4VCWallet 0.28.0) gives the `WalletProvider`'s
`KeyAttestation` the issuance's instance key: it's
`KeyAttestation(instanceKeyJWK, keysJWK, nonce)`, `instanceKeyJWK`
the public JWK of the instance key the same issuance's
`WalletAttestation` was asked to attest first (see WalletProvider). A
Wallet Provider that records instance keys
([WALLET_PROVIDER.md](WALLET_PROVIDER.md)'s `POST
/v1/key-attestation`, which requires `instance_key`) gives the Key
Attestation that key's status, so suspending or revoking the
installation withdraws it. A version-14 provider adds the argument;
the wrappers refuse a framework of another version, as before.

Also in version 15 (OID4VCWallet 0.28.0), with added calls and
optional JSON fields: `RespondDocuments` on an MdocPresentation and a
ProximityPresentation answers several of a request's documents in one
response, its result's `linkable_credentials` saying which credentials'
copies could be linked to one shown to another Verifier; `RequestDocuments` on a
ProximityReader asks for several documents at once, and
`HandleMessage`'s `documents` and `CheckStatus`'s `statuses` return
each one answered. A Wallet's and a ProximityReader's
`status_cache_dir` keeps the lists `CheckStatus` verified across
launches. The CredentialStore gains `ListPrefixed`, which the wallet
lists each kind of record with, so a store that decrypts each record
reads only the kind asked for; the Swift and Kotlin `CredentialStore`s
gain `records(where:)` and `records(idFilter)`, which by default return
every record, so an app's own store needs no change.

Within version 15, without bumping it (an optional configuration key,
so an older wrapper is unaffected), a Wallet's `proof_key_by_index`
names a key-attested jwt proof's key by its index; the Swift and Kotlin
libraries have it from OID4VCWallet 0.33.0, as `proofKeyByIndex`.
Later within version 15 (an optional configuration key, so an older
wrapper is unaffected), naming the key by its index is the default,
`proof_key_by_index` has no effect, and `proof_key_by_jwk` names it in
`jwk` instead; the Swift and Kotlin libraries have it from OID4VCWallet
0.36.0, as `proofKeyByJWK`. Also within version 15 (an optional
configuration key, so an older wrapper is unaffected), a Wallet's
`accept_x509_san_dns` answers Verifiers identified by the
`x509_san_dns` Client Identifier Prefix; the Swift and Kotlin libraries
have it from OID4VCWallet 0.36.0, as `acceptX509SANDNS`. Also within
version 15 (an optional configuration key, so an older wrapper is
unaffected), a Wallet's `allowed_private_hosts` names hosts it may
reach at a private address outside `development`; the Swift and Kotlin
libraries have it, as `allowedPrivateHosts`, from the first
OID4VCWallet release after 0.36.1.

Also within version 15, without bumping it (callback marks and a
detail, so an older wrapper is unaffected): a `KeyStore.Sign` or
`KeyAgreement.Agree` error whose message starts with `[cancelled]` —
the holder dismissed the prompt — is `cancelled` rather than
`platform`, and a Wallet Provider callback's (or `CreateKey`'s) starting
with `[refused:code]` is `platform` with the provider's error code as
its detail (`instance_revoked`, say); see Callbacks the app implements.
The Swift and Kotlin libraries mark both from OID4VCWallet 0.35.0.

Version 14 (OID4VCWallet 0.25.0) has a ProximityReader decide whether
a verified document's revocation status is checked: its configuration's
`"status"` is `"check"` or `"decline"`, and outside development one is
required (`invalid_input` otherwise). With `"check"`, the Swift and
Kotlin sessions call `CheckStatus` before reporting a document
verified, and end a session whose document isn't valid with the new
`document_not_valid` code; `Engagement()` carries `check_status`. A
version-13 reader configuration adds `"status"`; the wrappers refuse a
framework of another version, as before.

Within version 14, without bumping it (an added call and optional
configuration keys, so an older wrapper is unaffected),
`RefreshCRLs(op)` on a Wallet and a ProximityReader fetches the
Certificate Revocation Lists the new `crl_distribution_points` (and
`crl_distribution_points_from_roots`, `crl_require_https`) configure
(see Refreshing CRLs); check a library's release notes for it.

Also within version 14, in OID4VCWallet 0.27.0, without bumping it
(optional JSON fields and details, so an older wrapper is unaffected):
`CheckStatus` checks a held credential's issuer certificate chain again,
against the CRLs held then, and a credential's `status` gains a
`reason` (see the summary below), its record's copies an
`issuer_untrusted`; an error caused by a certificate revocation check
carries the detail `certificate_revoked` or `no_current_crl` (see Error
details), as does a proximity presentation's `reader.error_detail`;
`RefreshCRLs` trusts `development_roots` in development, and a
ProximityReader takes `development_roots` for it. A credential with no
status list used to be returned by `CheckStatus` unchecked, with no
`status`; one whose issuer's CA has no current CRL used to fail it
with `protocol`.

Version 13 adds `CompareAndSwap` to the `CredentialStore` the app
implements (see CredentialStore), which the wallet now changes every
record through, so that processes sharing one store (an app and its
extension) never both use one credential copy, complete one
authorization or redeem one refresh token. A version-12 store has no
such call, and the wrappers refuse a framework of another version. It
also adds the `unavailable` error's `refresh_in_progress` detail, and
the records' `reservation`, `redemption` and `redemption_expires_at`
fields.

Version 13 also makes a ProximityReader production by default, as a
Wallet is: `NewProximityReader` refuses a configuration that leaves a
production reader's decisions open — each role's revocation, in
`revocation` or `no_revocation_check`, and which IACAs issue which
document types, `issuer_roots_by_doctype` or `any_issuer_for_any_type`
with `issuer_roots` — unless it sets `"development": true` (see
ProximityReader). A version-12 reader configuration that set
`"production": true` drops it, since the key is gone (`invalid_input`
as unknown); one that didn't either makes those decisions or sets
`development`.

Some additions came within version 12 without bumping it: they add
calls and optional JSON fields, so an older wrapper is unaffected, but
an app can't tell from `ABIVersion` whether a library has them. The
DC API's `StartMdocPresentation` and `MdocCandidates` arrived in
OID4VCWallet 0.7.0 (Swift); `StartDCAPIPresentation`, proximity
(`StartProximityPresentation`, `NewProximityReader`) and
`require_signed_dcapi_requests` came after it, then `tls_pins` and the
`tls_pin` code, later the KeyAgreement (`SetKeyAgreement`,
`CheckKeyAgreement`, `proximity_device_auth`), and then certificate
revocation (`crls`, `revocation`, `SetCRLs` on a Wallet and a
ProximityReader, later `crl_issuers` and a Wallet's
`no_revocation_check`), and later `accept_mdl_signer_without_eku`
on a Wallet and a ProximityReader. An
older wrapper shows a
code it doesn't know as it is. Check a library's release notes for the
calls it has.

Some error classifications changed within version 12 too. A call the
configuration lacks what it needs for — `issuer_roots` or
`redirect_uri` to receive credentials, `verifier_roots` to present, a
provider and `client_id` under `"issuance_profile": "haip"` — was
`protocol` and is now `invalid_input` with the detail
`not_configured` (`DetailNotConfigured`), its message naming the
configuration key. A `redirect_uri` in a form no issuance can
authenticate with is `invalid_input` at `NewWallet` rather than
`protocol` at each issuance (see Wallet). Outside `development`, a
configuration that sets a trust role's roots without naming the role
in `revocation` or `no_revocation_check` is `invalid_input` at
`NewWallet`, where it used to check that role for nothing (see
Wallet).

The version changes whenever a function, object, JSON result, record
format or error code below changes incompatibly.

ABI 18 adds `PreviewOfferLink(link)`. It returns `{abi,host,referenced}`
without network access. Show that host before calling `StartIssuance` on
an external link. For a DC API request with value or authority constraints,
a refusal or decline has no response data. Cancel the platform call.

## Conventions

- **Types:** strings, bools, integers, `[]byte` (`Data`), the objects
  below, and the callback interfaces the app implements.
- **JSON:** every JSON result is an object with `"abi"`, the version it
  was written for. Times are RFC 3339.
- **Errors:** a failing call's error text is `[code] message`, or
  `[code:detail] message` when the issuer, Authorization Server or
  Verifier answered with an OAuth error code of its own (`detail`: for
  example `invalid_grant`, which a wrong PIN gets), or with one of the
  wallet's own (`request_refused`'s, and `invalid_input`'s
  `not_configured`, and `certificate_revoked` or `no_current_crl` on
  any code: see Error details). The code and detail are stable; the
  message is for
  logs. A callback's error comes back to the app as `platform`,
  carrying its message, unless the callback marked it (`[network]`,
  `[cancelled]`, `[refused:code]`: see Callbacks the app implements).
  (Version 1 had no detail.)
- **Threads:** every call blocks. Call from a background thread, never
  the main thread; callbacks run on the calling thread.
- **Cancellation:** a call that waits on the network takes an
  `Operation` (`NewOperation(timeoutMillis)`, 0 for no timeout); `Cancel`
  it from any thread, and the call returns `cancelled`. Its timeout,
  like a request's own, returns `network`. When `StartPresentation`
  fails with `request_refused`, the Operation's `TakeRefusalRedirect()`
  returns, once, the `redirect_uri` the Verifier answered that call
  with, `""` for none (added within ABI 16): ask the holder before
  opening one that isn't https (see the Wallet's `TakeRefusalRedirect`).
  A call waiting in a callback
  — a holder key's prompt in `KeyStore.Sign` — ends at once only with a
  CallbackCanceller (see below), which ends the callback's wait;
  without one, it returns once the callback does.

## Error codes

No exported call lets a recoverable Go panic reach the app. An
error-returning wallet operation reports it as `internal` with a fixed
message. Start a new session after an operation on its handle fails this
way. The original handle can still be closed. A proximity message handler
reports the terminal `ended` event. An NFC holder returns status word
`6F00` after an internal APDU failure and a new holder must be started. A
call that returns no error returns its failure value instead, and fails
its handle the same way: a JSON result is `{"abi", "error"}`, `error` the
`internal` error's text, in place of its usual members (a wrapper's
decoder then reports `internal`); `HandoverSelect` and an `NFCExchange`'s
`Command` are nil, so the exchange is `Done` and its `Result` `internal`;
`WaitMillis` is 0; `IsCombined` and `Negotiated` are false and `Done`
true; `SelectedEngagement`, `DisplayURL` and a refusal redirect are `""`;
`ClassifyNFCCommand` is `NFCCommandOther`; `NFCHolder.RefuseMessage` is
the `6F00` response and `Deactivate` ends the presentation (`Cancel` and
`DataClosed` both set); `NewNFCHandoverRead` and `NewNFCTransact` return
an exchange that is `Done` with an `internal` `Result`; `Close`,
`Operation.Cancel` and the Wallet's setters return. Panic payloads do not
cross the binding.

| Code | Meaning |
|---|---|
| `invalid_input` | an argument or the configuration is malformed, or, with the detail `not_configured`, the configuration lacks what the call needs (`verifier_roots` to present, say): the message names the key |
| `platform` | a callback into the app failed (its message follows); for a Wallet Provider's refusal the callback marked, the detail is the provider's error code, such as `instance_revoked` |
| `network` | a request couldn't be made, got no answer, or timed out; retryable. A token request whose response couldn't be read is `network` too (within ABI 20; before, `protocol`) |
| `unavailable` | the service answered with HTTP 5xx or 429; or, with the detail `refresh_in_progress` (ABI 13), another process sharing the CredentialStore is refreshing with the same refresh grant; or, with the detail `too_many_deferred` (within ABI 16), the wallet holds as many deferred credentials pending as it keeps; retryable later |
| `cancelled` | the Operation was cancelled, or the holder dismissed a holder key's prompt (a `KeyStore.Sign` or `KeyAgreement.Agree` error marked `[cancelled]`) |
| `not_found` | no key, credential or deferred credential with that ID |
| `wrong_step` | a session method called out of turn, or after Close |
| `authorization_denied` | the Authorization Server refused, e.g. the holder declined |
| `credential_denied` | the issuer refused a deferred credential |
| `no_matching_credential` | nothing held answers the Verifier's request |
| `reissue_required` | a credential can't be refreshed: no refresh token was kept, the Authorization Server no longer accepts it, or the Wallet Provider no longer attests its refresh grant's instance key (its `WalletAttestation`, or the `KeyAttestation` of its new holder keys, refused with `[refused:code]` for `instance_key_expired`, `registration_expired` or `instance_key_registered`, or, within ABI 16, its `WalletAttestation` refused for `evidence_required`, or, within ABI 20, either refused for `unknown_instance_key`, when the grant is forgotten; within ABI 15, `platform` with that detail before) |
| `untrusted_verifier` | the Verifier's request is signed with a certificate that doesn't chain to `verifier_roots`: it's refused unread |
| `untrusted_issuer` | the offer names a Credential Issuer outside `credential_issuers`: it's refused before fetching its metadata (a `credential_offer_uri` is fetched first); or, under `require_signed_issuer_metadata` and `require_issuer_metadata_name`, the issuer's metadata isn't signed, or is signed naming another issuer. Resuming an authorization, refreshing a credential or polling a deferred one is refused the same way when `credential_issuers` no longer lists its issuer, before anything is sent there, and what the wallet holds from it is kept (ABI 16) |
| `invalid_selection` | a presentation's selection doesn't answer the request as it asks, or, at `Respond`, what the holder was shown no longer holds (the selected copy could now be linked to one shown to another Verifier, or a selected credential was refreshed or deleted since, even while `Respond` ran): nothing was sent |
| `delivery_unknown` | sending a presentation failed in a way that leaves it unknown whether the Verifier received it; it isn't sent again, which could present twice |
| `tls_pin` | a host in `tls_pins` presented a certificate matching none of its pins; nothing was sent to it |
| `profile_violation` | under `"issuance_profile": "haip"`, the issuer doesn't follow HAIP 1.0: it's refused |
| `bearer_access_token` | the Authorization Server issued a Bearer access token, which the wallet takes only with `allow_bearer_access_tokens`; or a refresh grant or deferred credential was kept with one. Nothing was sent to the issuer with it, and what the wallet keeps is kept (within ABI 19) |
| `client_auth_unsupported` | the offer's Authorization Server takes no client authentication the wallet can give: a Wallet Attestation needs a provider and `client_id` |
| `proof_unsupported` | the wallet can't hold an offered credential, or the issuer takes no proof it can give: one bound to no key (which the wallet doesn't receive) or by a method other than `jwk`/`cose_key`, both refused before the holder sees the offer; or, when the credentials are requested, no proof type signed with ES256, or a key attestation without a provider |
| `request_refused` | the wallet refused an authentic presentation request it must not answer (`transaction_data` it doesn't support, or a parameter OpenID4VP forbids), and sent the Verifier the error OpenID4VP requires: the detail is that error code, such as `invalid_transaction_data`. For a DC API request, the start call's error is what goes back to the platform. For a redirect request, the start call's Operation's `TakeRefusalRedirect` returns the `redirect_uri` the Verifier answered with, to open, asking the holder first when it isn't https |
| `protocol` | an issuer, Authorization Server or Verifier answered with an error, or with something the wallet refuses |
| `document_not_valid` | a document failed the reader’s revocation policy. The detail is its status, including `none` when a reference is required. The native sessions report this error under both checking modes. With `require_reference`, the Go façade also returns it from `CheckStatus` |
| `internal` | a bug |

### Error details

Besides a remote party's OAuth error code, a failing call's detail is
the wallet's own:

| Detail | On | Meaning |
|---|---|---|
| `not_configured` | `invalid_input` | the configuration lacks what the call needs |
| `refresh_in_progress` | `unavailable` | another process is refreshing with the same grant (ABI 13) |
| `too_many_deferred` | `unavailable` | The wallet has 64 pending or in-flight credential requests for this issuer, or 256 in all. Each retained deferred credential counts until collected or abandoned, including after its reported token expiry. Retry after an in-flight request finishes, or poll or abandon a retained record. Added within ABI 16 |
| the Wallet Provider's error code | `platform` | a Wallet Provider callback (or a `CreateKey` that asked the provider for a challenge) failed with `[refused:code]`: the provider refused with that error code of its protocol, such as `instance_not_active` (suspended), `instance_revoked` or `invalid_signed_request` ([WALLET_PROVIDER.md](WALLET_PROVIDER.md)); a refresh refused with `instance_key_expired`, `registration_expired`, `instance_key_registered` or `unknown_instance_key`, or at its `WalletAttestation` with `evidence_required`, is `reissue_required` instead. Added within ABI 15 |
| `certificate_revoked` | any code without a detail of its own, such as `protocol` or `untrusted_verifier` | a certificate in a chain checked under `revocation` is revoked (its CA's CRL names it): a credential's issuer on receipt, a Verifier's or mdoc reader's request signer, a status list's signer, or, from a ProximityReader's `HandleMessage`, the document's signer. The message names the certificate. Added within ABI 14 (OID4VCWallet 0.27.0) |
| `no_current_crl` | likewise | a role named in `revocation` holds no current CRL from the certificate's CA, so its revocation can't be decided and the chain is refused: `RefreshCRLs` (or `SetCRLs`) and try again. Added within ABI 14 (OID4VCWallet 0.27.0) |

An older library gives the last two errors no detail.

An error's message is fit for an app's logs. It never carries a remote
party's own description (`error_description`, an error body), a URL's
path or query (which can carry a pre-authorized code, a `request_uri` or
a `response_code`), what follows the scheme of a URI without `//` (a
`mailto:`, `urn:` or `data:` URI, an `openid4vp:` link, an app's
`com.example.wallet:/cb?code=…` redirect: from OID4VCWallet 0.44.0),
credential claims, control characters, line or paragraph separators,
or invisible format characters. It's at most 300 characters. The
remote party's OAuth error code is the `detail`.

## Callbacks the app implements

A callback that can fail returns `[]byte` or nothing besides its error:
Swift imports those as `throws`. `KeyStore.CreateKey` returns a string,
so Swift sees it with an `NSError` out-parameter instead.

### KeyStore

P-256 keys that never leave the platform: the Secure Enclave on iOS,
Android Keystore (StrongBox, else the TEE) on Android.

| Method | |
|---|---|
| `CreateKey(purpose) → id` | `purpose` is `instance`, `dpop` or `holder` |
| `PublicKey(id) → []byte` | uncompressed X9.63 point; empty if there's no such key |
| `Sign(id, digest) → []byte` | ECDSA over a SHA-256 digest, ASN.1 DER |
| `DeleteKey(id)` | no error if absent |
| `Durable() → bool` | whether keys survive the app quitting (the Keychain): receiving credentials without `development` needs it |

Instance and DPoP keys sign protocol messages silently. Holder keys
sign the Key Binding JWT or DeviceAuth when presenting, and the
Credential Request's jwt proof when receiving or refreshing: one proof
per copy, or one per Credential Request when it carries a key
attestation (none with the `attestation` proof type), and again, with
new holder keys, if the issuer refuses the request's nonce. They may
require user presence, which then asks at those times too. `CheckKeyStore`
exercises an implementation as the wallet will.

A `CreateKey` error whose message starts with `[network]` is reported as
`network` (retryable), and one starting with `[refused:code]` as
`platform` with the detail `code`, as a `WalletProvider`'s are; any
other is `platform`. A `Sign` error whose message starts with
`[cancelled]` — the holder dismissed the store's prompt (Face ID's
cancel, BiometricPrompt's) — is `cancelled`; any other is `platform`.
The Swift package's adapter marks a user cancellation of Face ID or
the passcode (`errSecUserCanceled`, `LAError.userCancel`,
`.systemCancel`, `.appCancel`) and a `CancellationError` this way; the
Kotlin library's a `HolderCancelledException`, which
`BiometricPromptAuthenticator` throws when the holder dismisses its
prompt. The Kotlin library's adapter asks the app's `WalletProvider`
for an attestation challenge before it creates a key, and marks an
`IOException` from it this way. That challenge, and the key's
attestation chain, stay on the Kotlin side: the ABI's calls are
unchanged.

### KeyAgreement

Optional: ECDH with holder keys inside the platform key store, so an
in-person response can authenticate with deviceMac (ISO/IEC 18013-5:2021
§9.1.3.5) instead of a signature. Give one with
`Wallet.SetKeyAgreement(ka)` and set `"proximity_device_auth":
"mac_preferred"`; it's separate from the KeyStore, which is unchanged.

| Method | |
|---|---|
| `Agree(id, peerPublicKey) → []byte` | ECDH between holder key `id` and `peerPublicKey` (uncompressed X9.63 P-256): the 32-byte shared secret |

A key that can't agree keys (Android Keystore keys need
`PURPOSE_AGREE_KEY`, API 31+) fails with a message starting with
`[no_key_agreement]`: the wallet then signs. On iOS, `KeychainKeyStore`
agrees keys with any holder key, in the Secure Enclave or not
(`SecKeyCopyKeyExchangeResult`), and asks for user presence as it
does to sign. An error starting with `[cancelled]` fails the response
as `cancelled`, as `KeyStore.Sign`'s does; any other as `platform`. `CheckKeyAgreement(store, ka)` exercises one.

### CallbackCanceller

Optional, added within ABI 15: ends a wait in another callback when the
call waiting on it is cancelled — its Operation cancelled, or timed
out — so the call returns at once. Give one with
`Wallet.SetCallbackCanceller(c)`; it's separate from the KeyStore and
WalletProvider, which are unchanged. Go calls it on another thread
while the callback runs, again every 50 ms for up to a second until
the callback returns (a callback that hadn't yet begun to wait had
nothing to end), and possibly after the wait has ended: a call that
applies to nothing is ignored.

| Method | |
|---|---|
| `CancelKeyUse(id)` | a `KeyStore.Sign` or `KeyAgreement.Agree` with key `id`, in progress, is for a cancelled call: dismiss the prompt it shows the holder, so it fails. A use that asks nothing may finish |
| `CancelProvider(instanceKeyJWK)` | a `WalletProvider` call for the issuance whose instance key is `instanceKeyJWK` (the argument `WalletAttestation` or `KeyAttestation` was given) is for a cancelled call: cancel its request. Go has already returned without it |

A key use that fails after `CancelKeyUse` fails its call as
`cancelled` (`network` for a timeout), with nothing sent: a
presentation can be answered again. A call cancelled before a key's
use begins doesn't ask to cancel it, since a key can outlive the call
that loaded it (an issuance's DPoP key, across its calls); the wallet
checks for cancellation between holder keys instead.
`KeyStore.CreateKey`, which may wait for a Wallet Provider's
attestation challenge in the Kotlin library, isn't cancelled. The Swift
and Kotlin libraries' `Wallet` gives one over the app's `KeyStore`
(their `cancelKeyUse`) and `WalletProvider` (whose Task or coroutine
they cancel).

### CredentialStore

Opaque records kept by ID, under the platform's data protection.

| Method | |
|---|---|
| `Put(id, record)` | replaces any record with that ID |
| `Get(id) → []byte` | empty if there's none |
| `List() → []byte` | a JSON array of every record |
| `ListPrefixed(prefixes, excluding) → []byte` | as `List`, the records whose IDs begin with one of `prefixes` (comma-separated) or, when `excluding`, with none of them; it may return others too, which Go tells apart (added within ABI 15) |
| `Delete(id)` | no error if absent |
| `CompareAndSwap(id, expected, record) → []byte` | atomically: replaces `id`'s record with `record`, or deletes it when `record` is empty, only if what's stored is byte for byte `expected` (empty: no record); returns what was stored before, either way (added in ABI 13) |
| `Durable() → bool` | whether records survive the app quitting (below) |

`CompareAndSwap` is the one call that must be atomic **across
processes**: between its read and its write, no `Put`, `Delete` or
other `CompareAndSwap` from any process sharing the store may write that
record. The wallet reads a record, changes it and swaps it in with
`CompareAndSwap`, reading again when another write got in first: that
is how it reserves a credential's copy for a presentation, consumes an
authorization (swapping in nothing), records a status or a refresh, and
claims a refresh grant while it redeems the token. `Put` and `Delete`
must hold the same exclusion, so a swap never overwrites a write made
after its read. A store shared with an extension (an app group on iOS)
needs a lock both processes take — a file lock — not one inside each.
Compare the record as stored, after decrypting it if the store encrypts
it: the wallet compares what `Get` returned. A store that doesn't
compare loses the guarantee: two processes may then present one copy
as unused, or redeem one refresh token twice.

A record is JSON the app needn't read: `id`, `credential_issuer`,
`configuration_id`, `format`, `vct`, `doctype`, `credential`,
`holder_key_id`, `received_at`, `claims`, `display`, `valid_until`,
`status_list`, `status_list_cwt`, `status`, `grant_id` and
`credential_identifier` (the dataset a refresh asks for again),
`copies_correlated` (the issuer gave two copies the same `jti`, `sub`,
status list or identifier list entry, disclosure digest, mdoc issuer-signed item random
value, or validity timestamp not rounded to the day. The field is absent when no
such match was detected), and `copies` (each copy's `credential`, `holder_key_id`, `presented`,
`shown_to`, its own `status_list` and `valid_until`, `revoked` (found
revoked by `CheckStatus`; absent when not), `issuer_untrusted` (its
issuer certificate chain refused when `CheckStatus` last checked it;
absent when not; from OID4VCWallet 0.27.0), and `reservation`,
the latest presentation that reserved it and may still undo that). A
record written before a field was kept lacks it.

The store also keeps each **pending deferred credential**, under the ID
`deferred-<id>`, as a record with `"kind": "deferred"`. The record holds
what polling it after a relaunch needs: the issuer, the configuration
and credential_identifier, the transaction ID, the access token and its expiry, the DPoP key ID
and every copy's holder key ID, the interval, when it was deferred,
and the grant it came from and the credential it replaces, if any. The access token is
bound to the DPoP key, which never leaves the KeyStore — unless the
record has `"token_type": "Bearer"` and no DPoP key: a Bearer token,
usable by whoever holds it, which is why the store must keep these
records under the platform's data protection (OpenID4VCI 1.0 §13.10). (A
Bearer record written by OID4VCWallet 0.55.0 names a DPoP key all the
same, which polling doesn't use.) A store keeps
these records like any other; `List` returns them too, and Go tells them
apart.

It keeps each **authorization in progress** too, under the ID
`authorization-<SHA-256 of its state>`, as a record with `"kind":
"authorization"`: FAPIgo's session record (with the PKCE verifier), the
resolved offer, the authorization server, and the instance and DPoP key
IDs. `ResumeIssuance` completes it from the redirect after a relaunch.

Go lists one kind of record at a time with `ListPrefixed`: the
credentials by excluding the prefixes `deferred-`, `authorization-` and
`grant-` (a refresh grant's), and each other kind by its own prefix.
Every prefix has a `-`, which a credential's ID made from this version
on doesn't. A store that decrypts each record, as the Kotlin library's does, then
decrypts only those; one that can't select by ID may return every
record, as `List` does.

`Durable()` says whether records survive the app quitting. Receiving
credentials without `development` needs a durable `CredentialStore` and
`KeyStore`.

The Swift package's `FileCredentialStore` keeps records as files with
complete data protection, excluded from backups. The Kotlin library's
keeps each as a file in `noBackupFilesDir`, encrypted with AES-256-GCM
under an Android Keystore key that works only while the device is
unlocked. Both are durable, and both take an exclusive lock on a file
in their directory (`flock` on iOS, a `FileChannel` lock on Android) for
every write, so their `CompareAndSwap` is atomic across processes using
the directory — on iOS, an app and its extensions sharing an app
group's.

### WalletProvider

The Wallet Provider's backend (HAIP 1.0 §4.4.1, §4.5.1). Keys are public
JWKs; the results are compact JWTs. It's optional: without one, the
wallet gives neither attestation, and receives credentials only from
issuers that ask for neither (OpenID4VCI 1.0 allows both to be left
out). An issuer asking for one is then refused with
`client_auth_unsupported` or `proof_unsupported`.

| Method | |
|---|---|
| `WalletAttestation(clientID, instanceKeyJWK) → []byte` | binds the instance key to the wallet's client ID |
| `KeyAttestation(instanceKeyJWK, keysJWK, nonce) → []byte` | `keysJWK` is a JSON array of JWKs: one, and the issuance requests one copy, unless a Go implementation says it attests batches (`walletflow.BatchKeyAttester`; within ABI 19 — before, all of an issuance's holder keys at once); the attestation carries the issuer's nonce. `instanceKeyJWK` is the issuance's instance key, whose status the attestation carries (ABI 15) |

Each issuance has an instance key of its own, and `WalletAttestation`
is always asked for it before `KeyAttestation` names it. An issuance
redeeming a pre-authorized code with no client authentication has
none to authenticate with, so it makes one for its Key Attestations
and has `WalletAttestation` attest it, sending that Wallet Attestation
nowhere: such an issuance needs `client_id` for a Key Attestation
(`proof_unsupported` without one), and deletes the key when it ends.

These may wait on the network. A cancelled call returns without waiting
for them, and tells the CallbackCanceller, if any, to cancel them. An error whose message starts with `[network]` is a network
failure, reported as `network` (retryable); one starting with
`[refused:code]` — the provider refused with `code`, one of its
protocol's error codes — is `platform` with the detail `code`, except
that a refresh whose `WalletAttestation`, or whose `KeyAttestation`
for its grant's instance key, is refused with
`instance_key_expired`, `registration_expired` or
`instance_key_registered`, or with `unknown_instance_key` (the provider
has no record of the key: deleted after its retention, or never
recorded for the instance the wallet now is; added within ABI 20), or
whose `WalletAttestation` is refused with `evidence_required` (the
provider deleted its record of the key after its retention, and the
callback couldn't send fresh evidence for it; added within ABI 16), is
`reissue_required`: the provider won't attest its grant's instance key
again, so the grant and its key are deleted. A refresh's `KeyAttestation` refused with `evidence_required`
stays `platform`, and keeps the grant: the provider answers it there
for a request with no evidence for the holder keys, before it looks at
the instance key its `WalletAttestation` has just attested. An
issuance's `KeyAttestation` refused with any of them stays `platform`,
and nothing is deleted: its instance key is its own, and the next
issuance makes another (registering again first, where the native
provider forgot its registration). A signed request refused with HTTP 401
`clock_skew` returns `platform` and keeps the registration and refresh
grant. Correct the device time before retrying. Any other is `platform`. The mark
carries no HTTP status, so mark these codes, and `instance_revoked`,
only for an answer with the status the provider gives them (403; 409
for `instance_key_registered`, 400 for `evidence_required` and
`unknown_instance_key`): the same code in a redirect, or a proxy's
answer in front of the provider, isn't the provider's refusal. The mark is the whole `[refused:code] `
(or `[refused:code]` ending the message), `code` a plain token, 1 to 64
ASCII letters, digits and underscores, as the protocol's codes are:
anything else starting `[refused:`, a code with a `]` or a space in it
say, is `platform` without a detail, so mark only a plain-token code
(within ABI 16, from OID4VCWallet 0.44.0: before, the code was read up
to its first `]`). The Swift package's adapter marks a `URLError` as
network and a `WalletProviderRefusedError` with a plain-token error
code as refused, and the Kotlin library's an `IOException` and a
`WalletProviderRefusedException` likewise; their `HttpWalletProvider`
gives such a code only at its status, and never one that isn't a plain
token.

## Wallet

`NewWallet(configJSON, keys, credentials, provider)`:

```json
{"client_id": "…", "redirect_uri": "…",
 "issuer_roots": "<PEM>", "issuer_roots_by_vct": {"urn:eudi:pid:1": "<PEM>"},
 "verifier_roots": "<PEM>", "registrar_roots": "<PEM>",
 "mdoc_reader_roots": "<PEM>", "mdoc_reader_require_eku": false, "require_trusted_mdoc_reader": false,
 "verifier_require_eku": "", "registrar_require_eku": "", "issuer_require_eku": "", "issuer_metadata_require_eku": "",
 "mdoc_issuer_roots": "<PEM>", "mdoc_issuer_roots_by_doctype": {"org.iso.18013.5.1.mDL": "<PEM>"}, "mdoc_issuer_require_eku": "",
 "accept_mdl_signer_without_eku": false,
 "require_signed_dcapi_requests": false, "accept_x509_san_dns": false, "verifier_endpoint_dns_names": false,
 "verifier_redirect_schemes": ["com.example.verifier"],
 "development": false, "development_roots": "<PEM>", "locales": ["en-AU", "en"], "batch_size": 0,
 "request_refresh": false, "copy_policy": "per_presentation", "issuance_profile": "openid4vci",
 "allow_bearer_access_tokens": false,
 "proof_key_by_index": false,
 "tls_pins": {"issuer.example": ["<base64 SHA-256 of an SPKI>"]}, "allowed_private_hosts": ["issuer.corp.example"],
 "proximity_device_auth": "signature",
 "status_issuers": {"https://issuer.example": ["https://status.example"]},
 "status_max_bytes": 0, "identifier_list_max_bytes": 0, "status_max_age_seconds": 86400, "status_any_age": false,
 "status_audience": "", "status_cache_max_age_seconds": 0,
 "status_cache_dir": "/absolute/path", "status_cache_key": "<base64 of 32 random bytes>",
 "require_issuer_name": false, "issuer_metadata_roots": "<PEM>", "require_signed_issuer_metadata": false,
 "require_issuer_metadata_name": false, "max_issuer_metadata_age_seconds": 0, "issuer_metadata_any_age": false, "allow_foreign_iss": false,
 "credential_issuers": ["https://issuer.example"], "allow_any_credential_issuer": false,
 "crls": "<PEM X509 CRLs>", "revocation": ["issuer", "verifier"], "crl_issuers": "<PEM>",
 "no_revocation_check": ["status", "issuer_metadata", "registrar", "mdoc_reader"],
 "crl_distribution_points": [{"url": "http://ca.example/ca.crl", "issuer": "<PEM CA certificate>"}],
 "crl_distribution_points_from_roots": false, "crl_require_https": false}
```

`issuer_roots` is needed to receive credentials, and `verifier_roots` to
present them. `issuance_profile` is `"openid4vci"`, the default, or
`"haip"`. Under `"openid4vci"`, an issuance follows the issuer's and its
Authorization Server's metadata: a Wallet Attestation at the token
endpoint where the server takes one, and none for a pre-authorized code
where it allows that (`pre-authorized_grant_anonymous_access_supported`);
a key attestation where the issuer requires one
(`key_attestations_required`), and a jwt proof otherwise; a c_nonce where
the issuer has a nonce endpoint; a DPoP-bound access token, or, with
`allow_bearer_access_tokens`, a Bearer one where the server issues that
for a pre-authorized code redeemed without a Wallet Attestation
(otherwise `bearer_access_token`, as for a refresh grant or deferred
credential kept with one). With a Wallet Attestation only a DPoP-bound
one is taken: a Bearer one fails with `protocol`, as in the
authorization code flow. `"haip"` also refuses an issuer that
doesn't follow HAIP 1.0 §4 (`profile_violation`), and needs a provider
and `client_id`. A jwt proof with a key attestation names its key in
`jwk`; `proof_key_by_index` names it by its index in the attestation
(`kid` `"0"`) instead, for an issuer that requires that. (`proof_key_by_jwk`
went at ABI 21: it is `invalid_input`, as an unknown key.) A Wallet Attestation needs a provider and `client_id`,
and the authorization code grant a `redirect_uri`: a wallet receiving
credentials only from pre-authorized codes redeemed with no client
authentication needs none of them. Outside `development`, a
`redirect_uri` must be the app's own URI scheme
(`com.example.wallet:/callback`) or loopback http to 127.0.0.1 or
[::1], or `NewWallet` is `invalid_input`: `ResumeIssuance` can't
complete an https one. In `development` too, a private-use scheme must
be a domain name in reverse order followed by a single slash,
`reverse.domain:/path` (RFC 8252 §7.1), or by an authority,
`reverse.domain://name/path` (`com.example.wallet://callback`), whose
name is letters, digits, `-`, `.`, `_` and `~`, with no port, userinfo
or IP address; and no `redirect_uri` may carry a fragment or
credentials: `myapp:/callback`, `com.example.wallet:callback` and
`com.example.wallet://callback:443` are `invalid_input` at
`NewWallet`. (Earlier within ABI 12 `NewWallet` took them, and every
issuance that authenticated then failed as `protocol`. Before
OID4VCgo v0.77.0, which pins FAPIgo v0.73.0, the authority form was
`invalid_input` too.)
`registrar_roots`, if set, are the registrars whose registrations of
Verifiers the wallet checks (OpenID4VP `verifier_info`, OID4VCgo's
`registration` format); without them, registrations are ignored.
`mdoc_reader_roots`, if set, are the mdoc readers recognized when one
signs an `org-iso-mdoc` request (see MdocPresentation); without them,
every such request is shown by its origin. `verifier_require_eku`,
`registrar_require_eku`, `issuer_require_eku` and
`issuer_metadata_require_eku`, dotted object identifiers (each arc in
decimal digits, with no sign or leading zero), recognize only
certificates under `verifier_roots`, `registrar_roots`, `issuer_roots`
and `issuer_metadata_roots` whose extended key usage extension lists
that OID: the one an ecosystem marks its Verifiers', registrars',
issuers' or issuer-metadata signers' certificates with (OpenID4VP and
HAIP define none). `anyExtendedKeyUsage` (2.5.29.37.0) is refused as
one. Without `issuer_require_eku`, a received SD-JWT VC's issuer
certificate is held to the check a Verifier makes by default: one whose
key usage doesn't allow digital signatures, that is an OCSP signer, or
whose extended key usage lists only other roles' purposes (TLS,
code signing, email, time stamping, IPsec) or includes mdoc reader
authentication, is refused; `issuer_require_eku` replaces that check.
`CheckStatus` re-checks a held SD-JWT VC's issuer certificate with the
same check, so one received before it applied becomes
`issuer_untrusted` if it fails it.
Outside `development`, two roles whose roots may vouch for the same
certificates each need theirs (`mdoc_reader_require_eku` for
`mdoc_reader_roots`, whose EKU is 1.0.18013.5.1.6), and the two must
differ: otherwise an issuer's signing certificate would be taken for a
trusted Verifier, a Verifier's for an issuer, or a Verifier's second
certificate for a registrar, and `NewWallet` fails with
`invalid_input`. Roots may vouch for the same certificates when they
share a certificate, a key under the same subject, or a certification
path, and whenever either holds an intermediate (a certificate not
signed by its own key), since where it chains to can't be told. All
four were added within ABI version 12: `issuer_require_eku` and
`issuer_metadata_require_eku` later, as the check grew to cover every
role.

`mdoc_issuer_roots`, `mdoc_issuer_roots_by_doctype` and
`mdoc_issuer_require_eku` give mdocs (`mso_mdoc`) their own issuer
trust, for a wallet receiving both formats, whose SD-JWT VC issuers and
document signers carry different extended key usages and may come from
different trust lists. `mdoc_issuer_roots` (PEM), if set, are the IACAs
a received mdoc must chain to in place of `issuer_roots`, so an
`issuer_roots` anchor alone can't sign an mDL. `mdoc_issuer_roots_by_doctype`
(an object of document type to PEM) are each document type's own: an
mdoc of a type it names must chain to them, not to `mdoc_issuer_roots`
or `issuer_roots`; a type named with an empty string is refused.
`mdoc_issuer_require_eku`, a dotted object identifier, recognizes only
document signer certificates with that extended key usage (the mDL's
is 1.0.18013.5.1.2), in place of `issuer_require_eku`. Unset, an mdoc
under `issuer_roots` gets `issuer_require_eku`, and one under the mdoc
roots ISO/IEC 18013-5's default document signer check, which requires
the mDL document signer extended key usage. With only
`issuer_roots` and none of these, both formats share them, as before.
`issuer_roots` is then optional for a wallet receiving only mdocs. In
the role check above, the issuers' roots of both formats are one role,
and aren't checked against each other; the mdoc ones are checked
against the other roles with `mdoc_issuer_require_eku`. Added within
ABI version 12.

`issuer_roots_by_vct` (an object of vct to PEM) gives each SD-JWT VC
type its own issuers' trust anchors: a credential of a type it names
must chain to them, not to `issuer_roots`, so where `issuer_roots` hold
several providers' CAs (a PID provider's and an attestation
provider's, say) one can't issue a credential of another's type, which
the wallet would show and offer as that type; a type named with an
empty string is refused. With it set, a credential's `aka_vcts`, the
types it says it's of too and can answer a query through, must be its
issuer's too: its chain must verify under each one's anchors,
`issuer_roots_by_vct`'s for a type it names, else `issuer_roots`.
`issuer_require_eku` applies under them. `CheckStatus` checks a held
credential's chain against them again, and its status list's signer
against its vct's. In the role check above they're the issuers' role,
with `issuer_roots`. Added within ABI version 16.

`accept_mdl_signer_without_eku` (default false) also accepts a document
signer certificate with no extended key usage extension, which the
default check refuses, for issuers whose document signers have none.
Any end-entity certificate without one under the same IACAs, such as a
revocation list signer's, can then sign mdocs the wallet accepts. A
certificate with an extended key usage must still list the mDL
document signer's. It can't be set with `mdoc_issuer_require_eku`, or
with `issuer_require_eku` unless `mdoc_issuer_roots` is set: either
already decides which document signers are accepted, and the
combination is `invalid_input`. Added within ABI version 12.

`NewWallet`, and `NewProximityReader`, refuse a configuration with a key
they don't know, one that matches a key only in case, or anything after
the JSON object, so a misspelled option is never silently left at its
default. They refuse an object, at any depth, that names a member twice
too (within ABI 16): only the last would count, so a check of the
configuration's text that reads the first `"development"` could pass
one that sets the second.
`mdoc_reader_require_eku`
recognizes only reader certificates with the ISO/IEC 18013-5 reader
authentication extended key usage (1.0.18013.5.1.6), and
`require_trusted_mdoc_reader` refuses a request no recognized reader
signed, with `untrusted_verifier`; it needs `mdoc_reader_roots`.
`require_signed_dcapi_requests` refuses an unsigned OpenID4VP request
over the Digital Credentials API (`StartDCAPIPresentation`) with
`untrusted_verifier`: off by default, since HAIP requires a wallet to
support unsigned requests. The Kotlin library sets it
(`requireSignedDCAPIRequests`); the Swift package doesn't, since Safari
asks only with `org-iso-mdoc`.
`accept_x509_san_dns` also answers a Verifier whose `client_id` is
`x509_san_dns:<DNS name>` (OpenID4VP 1.0 §5.9.3), besides `x509_hash`,
the prefix HAIP 1.0 §5 has Verifiers use: the name must be a dNSName of
the certificate the request is signed with, which must chain to
`verifier_roots`, and, for a request fetched from a link, the host of
its `response_uri`. A Digital Credentials API request is bound to the
calling origin by its `expected_origins` instead. The wallet metadata
posted for `request_uri_method=post` then lists `x509_san_dns` too. It
needs `verifier_roots` (`invalid_input` without), and is off by default:
every name in a certificate under `verifier_roots` is then a Verifier
the wallet answers, so set it only where those roots certify Verifiers
alone, or with `verifier_require_eku`.
`verifier_redirect_schemes`, if set, are the only URI schemes besides
https a Verifier's `redirect_uri` may have (OpenID4VP 1.0 §8.2): the
schemes of the Verifier apps the wallet returns holders to, or
`["https"]` to allow no other. A redirect with another scheme is
dropped. The wallet always refuses its own redirect scheme and the following
fixed list (case-insensitive):

`http`, `javascript`, `data`, `file`, `vbscript`, `blob`, `about`,
`intent`, `android-app`, `content`, `openid4vp`, `haip-vp`,
`openid-credential-offer`, `haip-vci`, `mdoc-openid4vp`,
`eudi-openid4vp`, `itms-services`, `itms-apps`, `itms-appss`,
`market`, `ms-appinstaller`, `ms-windows-store`, `tel`, `facetime`,
`facetime-audio`, `sms`, `smsto`, `mms`, `mmsto`, `mailto`,
`ms-settings`, `shortcuts`, `geo`, `maps`,
`googlechrome`, `googlechromes`, `x-safari-http`, `x-safari-https`,
`microsoft-edge-http`, `microsoft-edge-https`, `opera-http`, `opera-https`, `firefox`, `brave`,
`prefs`, `app-prefs`, `app-settings`, `x-apple.systempreferences`, `workflow`, `webcal`,
`itms-beta`, `itms`, `itmss`, `macappstore`, `macappstores`, `callto`, `sip`, `sips`, `skype`,
`search`, `search-ms`, `ms-msdt`, `ms-officecmd`, `ms-word`, `ms-excel`, `ms-powerpoint`. `Respond` and `Decline` then fail
with `protocol`, the presentation answered, and `TakeRefusalRedirect`
returns `""`. Unset, a Verifier under `verifier_roots` can send the
holder to whichever app handles the scheme it names. Schemes compare
without case; one that isn't a URI scheme (RFC 3986 §3.1), or that is
never followed, is `invalid_input`. Added within ABI 16; the system
apps' schemes are refused from OID4VCWallet 0.43.0.
`status_issuers` names, for each credential issuer (an SD-JWT VC's
`iss`), the Status Issuers that may sign its status lists on its behalf,
each recognized by a certificate under `issuer_roots` naming it (a URI,
or a DNS name for a `dns:` identifier). Without it, `CheckStatus`
accepts only a status list the credential's issuer signed itself, with
the credential's own key or a certificate naming its `iss`, so another
issuer under the same roots can't decide its status. An mdoc's status
list is bound as ISO/IEC 18013-5 second-edition CD §12.3.6 says instead (under the
certificate its MSO's status names, or else the CA that signed its
document signer), and `status_issuers` doesn't apply to it. Added
within ABI version 12.
`status_max_bytes` and `identifier_list_max_bytes` are the largest
status list and mdoc identifier list `CheckStatus` reads, in bytes: 0
keeps 1 MiB and 4 MiB, and each may be at most 32 MiB
(`invalid_input` otherwise). A larger list fails the check, so raise
them only for issuers whose lists are larger. Added within ABI 15.
`status_audience` is the optional recipient identifier for a JWT or CWT
Token Status List. A wallet defaults it to `client_id`, which is also its
audience for signed issuer metadata. A proximity reader with no configured
audience accepts public lists that omit the claim.

`status_max_age_seconds` bounds how long ago a status or identifier
list `CheckStatus` accepts may have been signed (its `iat`), at most
31622400 (366 days): a list older, fetched or kept, fails the check
(`protocol`). A list signed before a revocation stays valid until its
`exp`, which an issuer may put months ahead, so anyone who can serve
bytes at the list's URI (a CDN, a mirror, a former owner of the
domain) could replay it until then; with the bound, only for that long
after the revocation. Set it above the longest interval the issuers
sign their lists at: 86400, a day, for issuers that sign them at
least daily. `status_any_age` accepts a list of any age instead,
until its `exp`, and can't be set with `status_max_age_seconds`: the
two keys set the wallet's one age limit (`walletflow.Config.StatusAge`,
an `oid4vci.AgeLimit`, as `oid4vci.MaxAge` or `oid4vci.AnyAge()`).
Outside `development`, a wallet receiving credentials (`issuer_roots`,
`issuer_roots_by_vct` or the mdoc ones) needs one of the two; without
either, or with both, or a bound out of range, `NewWallet` is
`invalid_input`. Added within ABI 16, from OID4VCWallet 0.44.0.
`status_cache_max_age_seconds` is how long `CheckStatus` uses a status
or identifier list it fetched before asking its server again: 0 means
5 minutes, and it may be at most 86400 (`invalid_input` otherwise). A
list is never cached past its own `ttl` or `exp`. A Token Status List uses
HTTP freshness when it carries neither signed claim. For an ISO identifier
list, HTTP freshness can also shorten the cache interval. Asking again sends the
list's `ETag` and `Last-Modified` back, so a list its server still
serves costs a `304 Not Modified`, not the list. Longer means fewer
requests, and a revocation seen that much later. Wallets and readers
configured with the same value share their lists. It bounds nothing a
server answers with: a list asked for again may be as old as its server
makes it, which `status_max_age_seconds` bounds. Added within ABI 15.
`status_cache_dir`, an absolute path the app owns (its cache
directory, say), keeps the lists `CheckStatus` verified across
launches, at most 64 MiB of them: a launch then asks each list's
server whether the list it kept is current, a `304 Not Modified`
rather than the list, and verifies it again in full before using it.
A kept list the server doesn't confirm is never used, so offline the
check fails as without it. The platform may clear the directory; that
costs a download. Empty keeps lists in memory only, as before. Not
absolute, or writable by anyone: `invalid_input`. Added within ABI 15.
`status_cache_key`, base64 of at least 32 random bytes, authenticates
the lists `status_cache_dir` keeps: a 304 confirms the `ETag` a kept
list names, not the list kept with it, so without a key anyone able to
write the directory could pair an older list, from before a
revocation, with the `ETag` the server serves now. With a key, a list
anyone else wrote is dropped; without one, a kept list is used only
within `status_cache_max_age_seconds` (five minutes by default) of the
time it was issued, and otherwise downloaded. Keep the key in the
Keychain or Keystore, the same across launches: the Swift and Kotlin
libraries make one and pass it with `statusCacheDir`. Without
`status_cache_dir`, or not base64 of 32 bytes or more: `invalid_input`.
Added within ABI 15, after OID4VCWallet 0.28.0.
`require_issuer_name` refuses a received SD-JWT VC whose `iss` its
signing certificate doesn't name; SD-JWT VC doesn't require them to
correspond, so set it where `issuer_roots` certify several issuers.
It tells them apart only where none of their CAs can certify another's
name: an `https` `iss` is confined by URI name constraints, not by DNS
ones. A received, deferred or refreshed SD-JWT VC whose `iss` isn't the
`credential_issuer` it was requested from is refused, so an issuer
can't hand over another's credential, issued for the holder's keys, as
its own; one without `iss` names nothing to check. `allow_foreign_iss`
receives it: OpenID4VCI §14.4 lets a credential name its issuer
differently, so set it only for issuers that do, where `issuer_roots`
certify them alone. Added within ABI version 12.
`issuer_metadata_roots` are the trust anchors for signed Credential
Issuer Metadata (OpenID4VCI §12.2.3, HAIP 1.0 §4.1): with them, signed
metadata is asked for and verified. `require_signed_issuer_metadata`
refuses an issuer whose metadata isn't signed under them, before the
holder signs in or enters a transaction code;
`require_issuer_metadata_name` refuses signed metadata whose
certificate doesn't name the issuer; and
`max_issuer_metadata_age_seconds` refuses metadata signed longer ago. Production
requires a positive value or `issuer_metadata_any_age` with metadata roots;
the two keys set the wallet's one age limit for signed metadata
(`walletflow.Config.IssuerMetadataAge`, an `oid4vci.AgeLimit`, as
`oid4vci.MaxAge` or `oid4vci.AnyAge()`), and setting both is `invalid_input`.
The two requirements need `issuer_metadata_roots`. Added within ABI
version 12.
A transaction code the holder enters goes to the issuer an offer
names, before `issuer_roots` decide anything about it, when its
credential arrives: an attacker can send an offer for its own issuer
beside a genuine service's PIN, and so phish the PIN (OpenID4VCI 1.0's
Security Considerations, "Transaction Code Phishing"). So a Wallet
that receives credentials (`issuer_roots`, `issuer_roots_by_vct`,
`mdoc_issuer_roots` or `mdoc_issuer_roots_by_doctype`) must decide
which issuers' offers it takes, in development too, in one of three
ways, or `NewWallet` refuses it with `invalid_input`:

- `credential_issuers`, the only Credential Issuer Identifiers it takes
  offers from, each compared exactly with an offer's
  `credential_issuer`: `StartIssuance` refuses another's offer with
  `untrusted_issuer`, before fetching its metadata (a
  `credential_offer_uri` is fetched first, to learn the issuer). Resuming
  an authorization, refreshing a credential and polling a deferred one
  refuse an issuer the list no longer names the same way, before
  sending it anything, and keep what the wallet holds from it. An
  empty identifier is `invalid_input`.
- signed issuer metadata naming its issuer: `issuer_metadata_roots`
  with `require_signed_issuer_metadata` and
  `require_issuer_metadata_name`, all three, so `StartIssuance` refuses
  an issuer whose metadata isn't signed under the roots by a
  certificate naming it, before the holder enters a code. It may be
  combined with `credential_issuers`; both then apply.
- `allow_any_credential_issuer`, which takes any issuer's offer and
  can't be set with either: guarding against the phishing above is
  then the app's.

Either way, lead the PIN prompt with the offer's `credential_issuer`,
never its `issuer_name` alone, which unsigned metadata lets an issuer
choose. Added in ABI 16.
`development`
relaxes what production requires, for a wallet talking to services on a
development machine. Never ship an app with it set, nor set it just to
use memory stores: it also drops the network protections. It lets
issuers, Authorization Servers and Verifiers be on loopback addresses,
over http there too, and status lists on loopback addresses over https
(a status list is fetched over https alone); makes every request through an
ordinary HTTP client, which reaches private network addresses and
follows redirects, instead of the hardened one (with or without
`development_roots`); and skips the checks made in production: durable stores and
keys, the random source, roles' roots sharing no trust anchor, the
private-use or loopback `redirect_uri` rule, and FAPIgo's own client
checks. `development_roots`, only with
`development`, are CAs the wallet's HTTPS requests trust besides the
system's: a development service's own, where the platform's trust store
can't be given it — Go on Android reads only the system's CA files.
`RefreshCRLs`'s fetches trust them too, from OID4VCWallet 0.27.0. `locales` are the holder's
preferred languages (BCP 47, most preferred first) for issuers' display
metadata. Without them, the issuer's entry without a locale is used,
else its first. `batch_size` is how many copies of each credential to
request when an issuer offers batches: 0 means 5, and it's capped at
the issuer's `batch_size`. Where the issuer takes a key attestation, the
copies' keys are attested together in one Key Attestation (one
`KeyAttestation` call), which a Wallet Provider gives only for keys whose
evidence shows they share one storage component — Android Key
Attestation's and App Attest's doesn't — so from the Swift and Kotlin
providers the wallet asks for one key and requests one copy (within ABI
19; before, it asked for the batch, which a Wallet Provider with the
built-in verifiers refused, so `batch_size` had to be 1 — it needn't be
any more). A Go WalletProvider implementing `walletflow.BatchKeyAttester`
is asked for the batch.
`request_refresh` asks Authorization Servers,
in the authorization code grant, for a refresh token (the
`offline_access` scope), so `RefreshCredential` can later replace a
credential's copies without the holder signing in (OpenID4VCI 1.0
§14.5). The
server must allow the wallet that scope, or the authorization fails. In
the pre-authorized code grant there's no scope to ask with: a refresh
token the server issues anyway is kept.
The refresh token is kept in the CredentialStore, as a record of
`"kind": "grant"`, with the wallet instance key ID, the key every
refresh must authenticate with again — or, for a grant that
authenticated no client (`"client_auth": "none"`), the `dpop_key_id`
its refresh token is bound to, whether its access tokens are DPoP or
Bearer (`"token_type": "Bearer"`). A record without `client_auth` is a
Wallet Attestation's. While a refresh redeems the token, the record
holds its claim (`redemption`, until `redemption_expires_at`, two
minutes on): a refresh from another process sharing the store then
fails as `unavailable`, with the detail `refresh_in_progress`, rather
than redeem the token twice. `copy_policy` is which copy of a
credential a presentation uses (OpenID4VCI 1.0: "a unique Credential
per presentation or per Verifier"). With `"per_presentation"`, the
default, every presentation uses a copy no Verifier has seen, so not
even one Verifier can link two presentations. With `"per_verifier"`, a
Verifier is shown the copy it has seen before, and only a new Verifier
an unused one: Verifiers can't link presentations to each other, but
one can recognise a returning holder, and copies last longer. Each copy
records the Verifiers it was shown to as hashes of their client_ids,
never the client_ids. Once every copy has been presented, a copy only
the same Verifier has seen is reused, if there is one, else the one
shown to the fewest Verifiers.

`tls_pins` pins hosts' certificates for the wallet's HTTPS requests:
host → base64 SHA-256 digests of a certificate's SubjectPublicKeyInfo
(`walletflow.TLSPins`). A request to a pinned host fails with `tls_pin`,
before anything is sent, unless a certificate in a chain that verified
has one of its pins: pins add to certificate verification, never
replace it. A host is a name, matched without case, or `*.` and a name,
matching any name one label below it. An IP address can't be pinned,
since a handshake to one names no host. A malformed host or pin, or a
host without pins, is `invalid_input`. The pins cover the requests Go
makes, in development too; an app's own requests, such as to its Wallet
Provider, are the app's to pin.

`allowed_private_hosts` names hosts the wallet may reach at a private
address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7) outside
`development`: issuers, Authorization Servers, Verifiers, status lists
and CRL distribution points inside the deployment's own network, an
enterprise's or a test environment's
(`walletflow.Config.AllowedPrivateHosts`). Each is a host name, matched
exactly and without case; an IP address, a wildcard, a port or a
loopback name (`localhost`, or one under `.localhost`) is
`invalid_input`. Nothing else is lifted: a listed host is still
refused at a loopback, link-local or shared (100.64.0.0/10) address,
each address is checked as it's dialled, and every request is still
https with its certificate verified (a CRL as `crl_require_https`
says, as for any other host). List only hosts the deployment runs:
anyone who can hand the wallet an offer or a request can have it send
a request to any path on them. `development`'s client reaches private
addresses anyway.

`revocation` names the trust roles whose certificate chains must pass a
check against Certificate Revocation Lists (RFC 5280), and `crls` holds
those lists as PEM `X509 CRL` blocks. The roles are `issuer` (a
received, deferred or refreshed credential's signer, under
`issuer_roots`, `issuer_roots_by_vct` and the mdoc roots alike),
`issuer_metadata` (the signer of signed issuer metadata), `registrar`,
`mdoc_reader` (org-iso-mdoc and in-person readers), `verifier` (a
Verifier's request-signing certificate, under `verifier_roots`) and
`status` (a status list's signer, in `CheckStatus`). `no_revocation_check` names the roles that
decline checking revocation, an explicit choice for where something
else stands in for it (certificates too short-lived to be worth
revoking, say). Outside `development`, each role whose roots are set —
`issuer` and `status` for `issuer_roots`, `issuer_roots_by_vct`,
`mdoc_issuer_roots` or `mdoc_issuer_roots_by_doctype`,
`issuer_metadata` for `issuer_metadata_roots`, `registrar` for
`registrar_roots`, `mdoc_reader` for `mdoc_reader_roots` and
`verifier` for `verifier_roots` — must be named in one of the two, or `NewWallet` is
`invalid_input`, its message naming the roots' key; a role named in
both is `invalid_input` too. In `development`, a role in neither checks
no revocation. `no_revocation_check`, and the refusal, were added within
ABI 12: before them, a role not named checked no revocation in
production too. A role named in `revocation` accepts a certificate only through a verified path on which
each certificate below the trust anchor has a current CRL (its
nextUpdate not passed) from its issuer that doesn't list it; the trust
anchor itself isn't checked, unless it's a certificate in the
roots that isn't self-signed (a Verifier's leaf in `verifier_roots`,
say, or an intermediate CA), which is checked against a CRL from the
CA that issued it. That
CA isn't on the path, so its certificate, to verify the CRL with, comes
from `crl_issuers` (PEM CA certificates, used for nothing else: they
aren't trust anchors). Checking an intermediate CA in the roots was
added within ABI 12: before it, one was never checked, so a path
ending at it passed whatever its own CA's CRL said. A certificate a
list names is refused, and so, failing closed, is one whose issuer has
no current list, or a pinned one whose CA isn't in `crl_issuers` — with lists for issuers but not
for Verifiers, name `issuer` alone. `crl_issuers` holding anything but
CA certificates is `invalid_input`; it was added within ABI 12, and
before it a pinned certificate that isn't self-signed was always
refused under its role. A refused credential is `protocol`, a
refused Verifier `untrusted_verifier`, a refused registrar's
registration unverified and a refused reader unrecognized, as for a
certificate outside their roots. A role may be named with no `crls`
yet: it refuses everything until `SetCRLs` supplies lists. An unknown
or repeated role, or `crls` holding anything but CRLs (a certificate,
text outside the PEM blocks, a list that doesn't parse, more than 64),
is `invalid_input`. Lists expire at their nextUpdate: fetch fresh ones
from the CAs' distribution points and pass them to `SetCRLs` before
then, or have `RefreshCRLs` fetch them. Added within ABI version 12.

The wallet and proximity reader accept up to 1 MiB of DER per list, 8 MiB of
DER across the set, 2 MiB per PEM block and 12 MiB of PEM input. These limits cover configuration
at startup and both `SetCRLs` methods. A list naming a configured CA must
verify before its entries are decoded. A bounded intermediate-CA list is
checked when its issuer appears on a verified chain. A failed replacement
leaves the previous set active. Cap an app-managed download before buffering it.

### Refreshing CRLs

`RefreshCRLs(op)` fetches each configured CRL distribution point once
and returns `{"abi", "results", "crls", "next_refresh"}`:

- `results` has one `{"url", "outcome", "error"}` per distribution
  point, in configuration order. `outcome` is `updated` (a new list now
  replaces the one held for its CA, for every check from then on, for
  sessions and presentations already running too), `unchanged` (the
  list served is the one held) or `failed`, with `error` the failure as
  `[code] message`: `network` when the point couldn't be reached
  (outside `development`, a host on a loopback, private or other
  non-public address is unreachable, unless it's in
  `allowed_private_hosts` and the address is private), `protocol` for an HTTP error
  status or a list refused, `cancelled`. A failure never evicts the list
  held.
- `crls` is every list now held, whether fetched or given in `crls` or
  to `SetCRLs`, as PEM `X509 CRL` blocks: persist it and pass it back as
  `crls` (or to `SetCRLs`) at the next launch, so checks work before the
  first refresh and an older list is still refused after a restart.
  Persisting is the app's.
- `next_refresh` (RFC 3339) is when to call it again: for each point
  whose list was just kept, halfway from now to its nextUpdate, at most
  an hour, less a random part of up to a fifth, and no sooner than a
  minute from now; for one that failed, after a backoff that doubles
  with each consecutive failure from 5 minutes to an hour, less a random
  part of up to half, but no later than halfway to the nextUpdate of the
  list held for its CA while that's current; the earliest of these. The
  random parts keep a fleet of devices from fetching together, after an
  outage or when their lists share a nextUpdate. Call it when the app
  comes to the foreground only once `next_refresh` has passed (or the
  last call failed, or a check reported `no_current_crl`), not at every
  foreground. It's a hint for the platform's scheduler
  (BGTaskScheduler, WorkManager), which may run later: the lists in hand
  stay in force until their nextUpdate, and a role named in
  `revocation` refuses a CA's certificates once its list has passed it.

A list is kept only when it was signed by the CA its distribution point
is bound to, is complete and direct (not a delta CRL, no issuing
distribution point, no critical extension it doesn't process), has a
nextUpdate, is current now, and isn't older than the one held for its
CA (a lower CRL number, or an earlier thisUpdate), as `SetCRLs`
refuses; the lists held, from `crls`, `SetCRLs` or an earlier refresh,
are the floor — those a CA the configuration has signed, from
OID4VCWallet 0.29.0 (see below). Fetches are a GET, over `http` or `https` (a CRL is
signed, so distribution points are usually plain `http`), at most
1 MiB (8 MiB before OID4VCWallet 0.44.0), DER or one PEM block,
following at most three redirects on the same host only, from public
addresses only outside `development`, and the private ones of `allowed_private_hosts`
(the hardened client of `certrevocation.Refresher`), over one client
whose connections every refresh of the Wallet or ProximityReader
reuses. Once a list has been fetched from a point, later fetches are
conditional (`If-None-Match`, `If-Modified-Since`, from the ETag and
Last-Modified it came with), and a `304 Not Modified` is `unchanged`:
the list held is checked again as a fetched one is, so one past its
nextUpdate still fails. A new Wallet or ProximityReader fetches each
point in full once. In `development`,
`development_roots` are trusted as for the configuration's other
requests, through the same ordinary development client (from
OID4VCWallet 0.27.0; before, they didn't apply), so a development CA's
`https` points served under its own TLS certificate can be fetched
where the platform's trust store can't be given it (Go on Android).
`tls_pins` don't apply. Distribution points are only ever the
configured ones, never read from a presented certificate.

- `crl_distribution_points` lists `{"url", "issuer"}`: an `http` or
  `https` URL and the PEM certificate of the one CA whose list it
  serves. A URL that isn't one, an `issuer` that isn't exactly one CA
  certificate, or a repeated URL is `invalid_input`; at most 64.
- `crl_distribution_points_from_roots` adds the `http` and `https`
  CRL distribution points named by each self-signed CA certificate in
  `crl_issuers` and in the roots of the roles `revocation` names, each
  bound to that CA: a self-signed CA's own distribution point is where
  it publishes the list covering what it issued, as an IACA does
  (ISO/IEC 18013-5 Annex B). Intermediates' and leaves' points are
  their issuers' lists, so name those explicitly. An explicit entry for
  the same URL wins; two roots naming one URL is `invalid_input`.
- `crl_require_https` refuses `http` URLs (`invalid_input`), and
  leaves `http` points out of `crl_distribution_points_from_roots`:
  over `http`, an attacker on the path picks which still-current list
  of a CA's a fetch gets, though never an older one than held.

With no distribution points configured, `RefreshCRLs` is
`invalid_input` with the detail `not_configured`; a cancelled `op` is
`cancelled`. It's safe to call while presentations and reader sessions
run. Added within ABI 14.

| Method | Result |
|---|---|
| `Credentials()` | `{"credentials": [summary]}` |
| `HolderKeyIDs()` | `{"key_ids": [...]}`: the keys the wallet still needs: the credentials' holder keys, each pending deferred credential's holder and DPoP keys, and each refresh grant's wallet instance key. A refresh grant no credential uses is forgotten, with its key. Any other key in the KeyStore, at launch before any issuance or refresh, is an orphan to delete |
| `Deferred()` | `{"deferred": [pending]}`: the credentials issuers have deferred and not yet settled, oldest first, including ones from before the app last quit. No network calls |
| `PollDeferred(op, deferredID)` | `{"status": "pending" \| "issued", "credential": summary, "interval_seconds"}`; a refusal is `credential_denied`, and is then no longer pending. The first poll after a relaunch fetches the issuer's metadata. One that ends without a credential stored releases its refresh grant once nothing else uses it, revoking the refresh token, best effort |
| `AbandonDeferred(deferredID)` | deletes a pending one and its keys, for example after its access token has expired, and its refresh grant once nothing else uses it, revoking the refresh token at the Authorization Server, best effort: a network request |
| `Credential(id)` | summary with `"claims"`: an SD-JWT VC's claims, or an mdoc's namespace → element → value, byte strings in base64 |
| `DeleteCredential(id)` | deletes it and its holder keys, and its refresh grant with the grant's instance key once no other credential uses it. The refresh token is first revoked at the Authorization Server (RFC 7009), best effort, when it has a revocation endpoint: a network request, so call it off the main thread |
| `RefreshCredential(op, credentialID)` | `{"credential": summary, "deferred": pending or null}`: replaces a `refreshable` credential's copies with a fresh batch, each bound to a new holder key, under the same ID, without the holder signing in; the new holder keys sign the Credential Request's proof, so a KeyStore requiring user presence asks then. If the issuer defers it, the credential is returned as it was, with the deferred one to poll, which replaces it under the same ID once issued (don't delete it meanwhile: the refreshed copies would be discarded). One that can't be refreshed (no refresh token was kept, the Authorization Server no longer accepts it, the Wallet Provider no longer attests its grant's instance key, or its grant issued several datasets of its configuration and the wallet can't ask for the one it holds again) is `reissue_required`: receive it again from a new offer. While its issuer has 64 deferred credentials pending, or the wallet 256 in all, it's `unavailable` with the detail `too_many_deferred` (within ABI 16) |
| `CheckStatus(op, credentialID)` | the summary, with `"status"` checked now. It verifies each live copy's issuer certificate chain again (an SD-JWT VC's `x5c`, an mdoc's `x5chain`) under the issuer roots configured now and, with `issuer` in `revocation`, against the CRLs held now: a copy whose signer, or a CA above it, has been revoked since, or whose chain no longer verifies, isn't presented ahead of one that passes, and once none is left the credential is `invalid` (`reason` `issuer_certificate_revoked` or `issuer_untrusted`). That isn't final: a later check with a CRL that no longer names the certificate makes it valid again. With no current CRL for a CA on the chain it's `unknown` (`reason` `no_current_crl`), not an error; refresh the lists and check again. A credential with no status or identifier list is checked so too, when it carries a chain and the wallet has roots for it (from OID4VCWallet 0.27.0; before, it was returned unchecked). It also fetches the issuer's status list, and an mdoc's identifier list, and checks each list's signature against the roots configured now: `issuer_roots`, or its vct's `issuer_roots_by_vct`, or for an mdoc the `certificate` its MSO names, if any, and otherwise the mdoc roots for its doctype, through its document signer's CA as ISO/IEC 18013-5 §12.3.6.2 requires. A list signed other than with ES256 (P-256), ES384 (P-384), ES512 (P-521) or EdDSA (Ed25519) is a `protocol` error (and so, until OID4VCWallet 0.36.0, was an SD-JWT VC's JWT list signed ES384 or ES512). Each list covers many credentials, so fetching it doesn't tell the issuer which one is checked. A list whose signer's CA has no current CRL under `status` in `revocation` is `unknown` (`no_current_crl`) too (before OID4VCWallet 0.27.0, `protocol`). A credential with neither a list nor a chain to check is returned as it is, as is an expired one: it isn't valid whatever its status, so its lists aren't fetched (draft-ietf-oauth-status-list §8.3). Revocation is final (§12.3.6.1): a copy found revoked is marked so, and while it hasn't expired the credential stays `invalid` without its lists fetched again, so an older list can't make it valid; a refresh replaces it. (Before OID4VCWallet 0.24.0, a later check could record it valid again.) |
| `StartIssuance(op, offerURI)` | an `Issuance`; `unavailable` with the detail `too_many_deferred` while the offer's issuer has 64 deferred credentials pending, or the wallet 256 in all (within ABI 16) |
| `ResumeIssuance(op, redirect)` | an `Issuance` ready for `RequestCredentials`: completes the authorization in progress that the redirect's `state` names, after the app was killed during the browser step. One that matches nothing, has already been used, or has expired is `not_found`. One whose offered configuration the issuer's metadata now maps to another kind of credential (format, `vct` or doctype) than the holder was shown is `reissue_required`, and is forgotten |
| `StartPresentation(op, requestLink)` | a `Presentation`. The `request_uri` is fetched by GET, or, for a link with `request_uri_method=post`, by POST with a fresh `wallet_nonce` and the wallet's metadata (OpenID4VP 1.0 §5.10), the Request Object then having to carry that `wallet_nonce` |
| `SetCallbackCanceller(c)` | gives the wallet a CallbackCanceller (see above), so a call cancelled while it waits for the holder or the Wallet Provider ends that wait; `nil` removes it. Added within ABI 15 |
| `TakeRefusalRedirect()` | once, the `redirect_uri` the Verifier answered the latest `request_refused` with, `""` for none and for one the wallet doesn't follow (see `verifier_redirect_schemes`): open it (OpenID4VP §8.2). The holder has done no more than open the link, so ask them before opening one that isn't https: it opens another app, which can look like the wallet's next step. It holds the latest `StartPresentation`'s, whichever call that was, so with presentations started concurrently one Verifier's redirect can be taken for another's refusal: take the call's own from its `Operation` instead (`Operation.TakeRefusalRedirect()`). Added within ABI 12 |
| `RefreshCRLs(op)` | `{"abi", "results", "crls", "next_refresh"}`: fetches the configured CRL distribution points and keeps each current list its CA signed that isn't older than the one held (see Refreshing CRLs). Network requests. Added within ABI 14 |
| `SetCRLs(pem)` | replaces the lists the `revocation` roles check against, for every check from then on, with `pem`'s `X509 CRL` blocks. Anything but CRLs is `invalid_input`, and the lists are left as they were; so, from OID4VCWallet 0.25.0, is a CA's list older than the one held for it (a lower CRL number, or an earlier thisUpdate where either has none), so a replayed list can't un-revoke a certificate; `""` removes them all, so every role named then refuses. From OID4VCWallet 0.29.0 (within ABI 15), a list naming a CA the configuration has — in `crl_issuers`, a distribution point's `issuer`, or a CA certificate in the roots of a role `revocation` names — that the CA didn't sign is `invalid_input` too, and is dropped from `crls` when a Wallet or ProximityReader is made (an earlier version may have held, and the app persisted, one); and only lists such a CA signed hold later ones to the older-list rule. Before, a forged list with a CA's name and a huge CRL number, from a plain `http` distribution point say, was taken and refused every genuine list after it. A list from a CA the configuration doesn't have (an intermediate CA met only on a chain) is still taken, verified when a certificate is checked, but neither refused as older nor a floor for a later one: give its CA in `crl_issuers` to have it checked. No network calls. Added within ABI 12 |

A credential **summary** is `{"id", "credential_issuer",
"configuration_id", "format", "vct", "doctype", "received_at",
"holder_key_present", "display", "valid_until", "status", "copies",
"copies_left", "linkable", "refreshable", "presentable",
"credential_identifier"}`, and on a presentation's candidates
`"shown_to_verifier"` and `"linkable_here"`.

- `presentable` is whether a Verifier could accept the credential now,
  as far as the wallet knows: a copy is neither expired nor found
  revoked by `CheckStatus`, nor signed under an issuer certificate its
  latest check refused, and its `status` isn't `invalid` or
  `suspended`. A presentation lists the others after it, and
  `DefaultSelection` never picks them; a presentation never uses a
  revoked copy while a valid one is left. Added in ABI 14
  (OID4VCWallet 0.25.0).

- `credential_identifier` is the `credential_identifier` the credential
  was issued for (OpenID4VCI 1.0 §6.2, from the Token Response's
  `authorization_details`): the issuer's opaque value, not for display.
  It's absent when the credential was requested by
  `credential_configuration_id` alone, and for one stored before the
  wallet kept it. It is additive within ABI 21, so `ABIVersion` is
  unchanged. The same member on a pending deferred credential and on
  `RequestCredentials`' `failed` entries is additive too. Swift's
  `CredentialSummary`, `DeferredCredential` and
  `Issuance.FailedCredential`, and Kotlin's, carry it as
  `credentialIdentifier` from the first OID4VCWallet release after
  0.61.0, nil (Kotlin: null) for a Go side that predates it; Kotlin
  code compiled against an earlier release must be rebuilt.

- `holder_key_present` is false when the key store no longer holds the
  credential's key, for example after a restore to another device, so
  it can't be presented. It's set by `Credentials` and `Credential`.
- `display` is how to show the credential, from the issuer's metadata
  when it was received, in `locales`' language: `{"issuer_name",
  "issuer_logo", "name", "description", "logo", "background_color",
  "text_color"}`. A logo is `{"uri", "alt_text"}`, and only an https URL
  of a public host name (no IP address, single label, or name under
  `localhost`, `local`, `home.arpa`, `internal` or `lan`, nor a host
  whose last label isn't ASCII, which a URL parser may map to one) or a
  `data:` image is passed on. The host is judged by its name, and a
  public name can resolve to a private address: load the logo through a
  client that refuses to connect to a loopback, private or link-local
  address. A static SVG data URI is returned as a PNG data URI. For a downloaded
  HTTPS logo, call `LogoImage(bytes)` before passing the result to a bounded
  image decoder. It converts supported static SVG to PNG (at most 256 pixels
  per side), passes through supported raster images, and returns nil for an
  unsupported image. The input limit is 512 KiB, or 64 KiB for SVG. The SVG
  subset supports basic shapes, paths and local gradients with presentation
  attributes. The renderer uses no external resources. An SVG's geometry
  must stay near its viewBox: no coordinate or length may exceed four
  times the viewBox's reach (how far it extends from the origin,
  `max(|x|+w, |y|+h)`), nothing may be drawn, after transforms, more than
  four logo sides outside the logo, and each `stroke-dasharray` entry is
  zero or at least 1/256 of that reach. Drawing has a budget of one
  second and about two million edges. An SVG outside any of these
  bounds is nil from `LogoImage`, and dropped from `display` as a
  `data:` URI, as an unsupported image is.
- `valid_until` is when the credential expires.
- `copies` is how many copies the wallet holds, each bound to its own
  key, and `copies_left` how many no Verifier has seen. A presentation
  can use an unused copy to reduce linking through key reuse. Once none is
  left, a copy is reused.
- `linkable` is whether multiple Verifiers have seen the same copy or copies the
  wallet detected as correlated (`copies_correlated`). Refreshing gives it
  copies no Verifier has seen.
- `shown_to_verifier` and `linkable_here` are set only on a
  presentation's candidates (`Queries`): whether the Verifier asking has
  been shown this credential before, and whether presenting it now would
  hand it a copy another Verifier has seen (or, copies correlated as
  above, any copy another has seen).
- `refreshable` is whether its issuance kept a refresh token
  (`request_refresh`), so `RefreshCredential` can replace its copies.
  The Authorization Server may still refuse it (`reissue_required`).
- `status` is its revocation status as last checked: `{"value": "valid"
  | "invalid" | "suspended" | "0x…" | "unknown", "reason",
  "checked_at"}`. `reason` says why, absent for `valid` and for a
  status recorded before it was kept: `status_list` (its Token Status
  List gives `invalid`, `suspended` or `0x…`), `identifier_list` (an
  mdoc on its identifier list: `invalid`), `issuer_certificate_revoked`
  (`invalid`: its issuer's signing certificate, or a CA above it, is
  on a CRL), `issuer_untrusted` (`invalid`: its issuer's chain no
  longer verifies under the roots configured now, or has expired),
  `no_current_crl` (`unknown`: no current CRL to check its issuer's
  chain, or a status list signer's, against: refresh the lists) or
  `unrecognized_status` (`unknown`, below). An app shows another value
  as it is. Added within ABI 14 (OID4VCWallet 0.27.0).
  An mdoc's identifier list (ISO/IEC 18013-5 second-edition CD §12.3.6.4) is checked as
  its status list is: on it, the mdoc is `invalid`. `unknown` is a
  status naming no mechanism the wallet knows, and no list on which
  it's anything but valid. Within ABI 13, until OID4VCWallet 0.22.0, an
  identifier list wasn't checked and gave `unknown` (and within ABI 12,
  before `unknown` was added, no `status`).

`display`, `valid_until` and `status` are absent when unknown.

## Issuance

Steps, in order: `Offer`; then `BeginAuthorization` and
`CompleteAuthorization` (`grant` `authorization_code`), or
`RedeemPreAuthorizedCode` (`grant` `pre-authorized_code`); then
`RequestCredentials`; `Close`. A deferred credential is polled from the
`Wallet` (`PollDeferred`): it outlives `Close`, and the app quitting.

| Method | Result |
|---|---|
| `Offer()` | `{"credential_issuer", "issuer_name", "issuer_logo", "grant", "tx_code": {"input_mode", "length", "description"}, "credentials": [{"configuration_id", "format", "vct", "doctype", "name", "description", "logo", "background_color", "text_color"}]}`, with display metadata as in a summary |
| `BeginAuthorization(op)` | the authorization URL, to open in `ASWebAuthenticationSession` (iOS) or an Auth Tab, falling back to a Custom Tab (Android) |
| `CompleteAuthorization(op, redirect)` | the redirect back to `redirect_uri`, whole or just its query. After a failed token exchange, start again with `BeginAuthorization`. An oversized token response ends this issuance as described below |
| `RedeemPreAuthorizedCode(op, txCode)` | the PIN, `""` if `tx_code` is absent; a wrong one is `protocol` and can be retried |
| `RequestCredentials(op)` | `{"credentials": [summary], "deferred": [pending], "failed": [{"configuration_id", "credential_identifier", "code", "detail"}]}`. A failed one was refused for good, or failed the wallet's checks, and doesn't hold up the rest; only when nothing was obtained is a refusal an error |
| `Close()` | deletes the issuance's instance key, and its DPoP key unless a pending deferred credential still polls with it |

Both grant flows accept at most 16 distinct credential identifiers per configuration
and 32 in total. An oversized token response ends the issuance before any
credential request. Start a new issuance with a smaller grant.

A **pending** deferred credential is `{"id", "credential_issuer",
"configuration_id", "credential_identifier", "interval_seconds",
"deferred_at", "access_token_expires_at"}`. `access_token_expires_at` is present only
when the issuer reported a positive lifetime. Poll to learn whether the token
is still accepted. The record counts toward the limits until collected or abandoned.
`credential_identifier`, as on a summary, is absent when it was requested
without one.

`interval_seconds` rounds the issuer's minimum wait up to a whole second.
The wallet refuses a new delay beyond its whole-second duration range. If an
older record has a negative or unrepresentable delay, `Deferred` lists it with
`interval_seconds` set to zero. `PollDeferred` returns `reissue_required`. Call
`AbandonDeferred` with its ID and start issuance again.

ABI version 3 moved `PollDeferred` from the `Issuance` to the `Wallet`,
and added `Deferred` and `AbandonDeferred`.

## Presentation

For consent prompts and link labels, pass `response_uri`, a verified
registration's `privacy_policy`, or the verifier's `redirect_uri` to
`DisplayURL`. This also applies to the one-shot refusal redirect.
Open the original URL when the holder chooses to follow a link.

Steps: `Verifier` and `Queries`; choose a selection (or start from
`DefaultSelection`); `Preview` it; then `Respond` or `Decline`, once.

| Method | Result |
|---|---|
| `Verifier()` | `{"client_id", "name", "response_uri", "registration": {"status", "name", "purpose", "privacy_policy", "registrar", "claims", "credentials", "expires"}}`: the registration is the Verifier's, from its request's `verifier_info`, checked against `registrar_roots` — `status` `"verified"` (with the rest: `claims` are the claims paths it's registered to request from any type of credential, and `credentials`, added within ABI version 12, those it's registered to request from given types: `[{"vct_values" or "doctype_value", "claims"}]`), `"invalid"` (it didn't verify, so isn't relied on), or `"none"` (none, or no `registrar_roots`) |
| `Queries()` | `{"queries": [{"query_id", "multiple", "credentials": [summary], "unregistered": [path], "unregistered_all"}], "credential_sets": [{"options": [[query ID]], "required"}]}`: the request's credential queries in its order, each with the credentials that can answer it (none when nothing can), and its sets of alternatives (none: every query must be answered). For a Verifier with a verified registration, `unregistered` are the claims paths a query asks for beyond it, then those its credentials would disclose along with them beyond it (the rest of an array disclosed as one, say), and `unregistered_all` whether it names no claims, flagged in full though OpenID4VP 1.0 §6.4.1 reads such a query as asking for no selectively disclosable claims; nothing is refused for them — the holder decides |
| `DefaultSelection()` | `{"selection": {query ID: [credential ID]}}`: what the wallet would choose itself, the first answerable option of each set and each query's first credential, even when it takes several (`multiple`): the holder adds the others. `no_matching_credential` when the request can't be answered |
| `Preview(selectionJSON)` | `{"disclosures": [{"query_id", "credential_id", "claims": [path], "always_disclosed": [path], "always_sent_registered": [name], "retained": [path]}]}`: `always_disclosed` are the SD-JWT VC claims the Verifier receives beyond `claims`: those its issuer didn't make selectively disclosable, and what shares a Disclosure with a claim: the plaintext members of a disclosed object or array element a claim sits within, and the other elements of an array disclosed as one, each as a leaf (an index counts the credential's elements); show them with `claims` (added within ABI 12). For an mDL without the `age_over_NN` asked for, `claims` names the `age_over_NN` sent in its place, which settles the question (ISO/IEC 18013-5 §7.2.5). For an SD-JWT VC wildcard with a value filter, `claims` identifies matching elements by their indices in the held credential. `always_sent_registered` lists the names of signed credential metadata shared regardless of selection, including the credential identifier, holder key and status reference when present. It is empty for mdocs and absent on older ABI 16 cores. Show these names during consent. `retained` are the claims the Verifier says it will keep (an mdoc query's `intent_to_retain`, OpenID4VP Appendix B.2.4): show that with them (added within ABI 12, later) |
| `Respond(op, selectionJSON)` | `{"query_ids", "redirect_uri"}`. A failure in transit, or a Verifier's server error, is `delivery_unknown`, and the presentation is then answered |
| `Decline(op)` | `{"query_ids": [], "redirect_uri"}`. The Verifier is told `access_denied`, or `vp_formats_not_supported` when no query's format is one the wallet presents (`dc+sd-jwt`, `mso_mdoc`), so `Queries()` offered nothing (within ABI 19). The refusal stands from the first call. If sending it failed in transit, call `Decline` again to send the same refusal |

`selectionJSON` is a JSON object of query ID to an array of credential
IDs: the app's choice, from `Queries`, by whatever policy it applies.
The wallet presents exactly it, after checking it answers the request,
and returns `invalid_selection` otherwise: an unknown query or
credential, a credential that doesn't answer its query, more than one
for a query whose `multiple` is false (OpenID4VP 1.0 §6.1), a required
credential set with no option fully selected, two alternative options
of one set selected, or a query selected outside any fully selected
option (§6.4.2). Each credential's next
unused copy is presented. A claim **path** is a JSON array of keys,
indexes, and `null` for every element. Holder keys sign during
`Respond`, so a key store requiring user presence prompts then. When
`redirect_uri` is set, open it in the browser. One the wallet doesn't
follow (see `verifier_redirect_schemes`) fails `Respond` and `Decline`
with `protocol` instead, the presentation answered.

ABI version 12 added `registrar_roots`, the Verifier's `registration`,
and each query's `unregistered` and `unregistered_all`. Within it,
`issuance_profile`, an optional provider, `profile_violation`,
`client_auth_unsupported` and `proof_unsupported`, the grant record's
`client_auth`, `dpop_key_id` and `token_type`, and the deferred
record's `token_type` came later: each is new, and an older wrapper
shows a new code as a generic failure. An older wrapper sends no
`issuance_profile`, so its wallet follows the default, `"openid4vci"`:
it now receives from issuers outside HAIP 1.0, and redeems a
pre-authorized code anonymously where the Authorization Server allows
it. Set `"haip"` to keep refusing them.

ABI version 11 added `untrusted_verifier`.

ABI version 10 added `copy_policy`, each copy's Verifier record, and the
summary's `linkable`, `shown_to_verifier` and `linkable_here`.

ABI version 9 added `RefreshCredential`, `request_refresh`, the
summary's `refreshable` and `reissue_required`.

ABI version 8 replaced `Candidates` with `Queries` and the credential ID
arrays of `Preview` and `Respond` with a selection, and added
`DefaultSelection` and `invalid_selection`.

### Over the Digital Credentials API

`Wallet.StartDCAPIPresentation(op, protocol, requestData, origin)` takes
an OpenID4VP request delivered through the Digital Credentials API
(OpenID4VP 1.0 Appendix A) as the platform hands it over — on Android,
Credential Manager's protocol (`openid4vp-v1-unsigned`,
`openid4vp-v1-signed` or `openid4vp-v1-multisigned`) and its data — and
the calling page's or app's origin as the platform reports it. It
returns a `Presentation`, answered with the same steps, except:

- `Verifier()` has `"origin"`, and no `response_uri`. An unsigned
  request names no Verifier but its origin (no `client_id` or `name`):
  show that. A signed one's must chain to `verifier_roots`.
- `Respond` and `Decline` send nothing. Each returns, in
  `"dcapi_response"`, the response's data — a JSON object as text,
  `{"response": <the encrypted response>}` — for the platform to hand
  back to the page; `Decline`'s is OpenID4VP Appendix A.4's
  `{"error": "access_denied"}` — or `{"error": "vp_formats_not_supported"}`
  when no query's format is one the wallet presents (within ABI 19) —
  for an unconstrained request. Cancel the platform call when `dcapi_response` is absent.
- Presentations are bound to `"origin:" + origin`. A copy presented
  counts as shown to that origin for an unsigned request, and for a
  signed one to its `client_id` at that origin, so two Verifiers whose
  requests come from one page are two Verifiers
  (`shown_to_verifier`, `linkable_here`). A copy recorded as shown to
  the origin alone, over a signed request by an earlier release,
  counts as another Verifier's: it's `linkable_here`, not
  `shown_to_verifier`.
- A request that can't be parsed, or comes with no origin or one that
  is neither a serialized web origin a page can use the API from
  (https, or http on a loopback host) nor an Android app's
  (`android:apk-key-hash:` and the unpadded base64url SHA-256 of its
  signing certificate) — `null` and plain http elsewhere included —
  is `invalid_input`: what the platform handed over, not a service's
  refusal.
  `StartMdocPresentation`'s is too. (Before OID4VCWallet 0.9.0 both
  were `protocol`.)

`StartDCAPIPresentation` and these fields were added within ABI version
12, without changing anything there.

## MdocPresentation

For an mDL, or a Photo ID (`org.iso.23220.photoid.1`, added within ABI
21), each requested document may include `age_attestations`, keyed first
by credential ID and then by the requested age identifier, in
`org.iso.18013.5.1` for an mDL and `org.iso.23220.1` for a Photo ID. An
answer such as `{"identifier":"age_over_21","value":true}` is the actual
issuer-signed element available for consent. An empty object means the
credential cannot answer that question. Display the question, the signed
identifier and its value. Pass the signed identifier to `Respond` only
when the holder agrees to disclose it. A presentation may omit an age
question. The in-person presentation uses the same shape.

Before the platform releases an Annex C request,
`Wallet.MdocAgeAttestations(credentialID, elementsJSON)` accepts the same
array of namespace/identifier pairs and returns `{"abi", "answers"}` for
that candidate. Compare the preview with the released request and chosen
credential before sharing. Both additions are available within ABI 16.

An mdoc asked for over the Digital Credentials API as `org-iso-mdoc`
(ISO/IEC TS 18013-7 Annex C): what iOS hands a document provider
extension. `Wallet.StartMdocPresentation(op, requestData, origin)`
takes the request's data and the requesting page's origin as the
platform reports them (on iOS, `IdentityDocumentWebPresentmentRawRequest.requestData`
and `ISO18013MobileDocumentRequestContext.requestingWebsiteOrigin`,
serialized as `scheme://host[:port]`, with no trailing slash: the
session transcript binds it byte for byte). Steps: `Request`, then
`Respond` once; to decline, cancel the platform's request — nothing is
sent to the reader.

| Method | Result |
|---|---|
| `Request()` | `{"origin", "reader", "documents": [{"doctype", "elements": [{"namespace", "identifier", "retain"}], "credentials": [summary]}]}`: `reader` is the subject common name of the reader that signed the request when its certificate chains to `mdoc_reader_roots`, without control, line separator or invisible format characters, else `""` — show `origin` then. `reader_certificate`, with `reader`, is that reader's certificate, base64 DER: compare it, not the name, with a reader the app checked itself. Each document is the request's, with the held mdocs of its doctype a reader could accept now (`presentable`; one expired, revoked or suspended isn't listed, within ABI 19; none when nothing can answer); `retain` is whether the reader says it will keep the value: the word of whoever asks (`origin`, unless `reader` names one), which nothing enforces, so show it when true and never its absence as a promise. Each summary has `shown_to_verifier` and `linkable_here`, for this origin |
| `Wallet.MdocCandidates(origin)` | `{"credentials": [summary]}`: every held mdoc, each with `shown_to_verifier` and `linkable_here` for `origin` — for a consent screen shown before iOS releases the request itself. Expired, revoked or suspended ones are listed too, with `presentable` false: offer only the presentable ones |
| `Respond(op, document, credentialID, elementsJSON)` | `{"response", "linkable"}`: `response` is the base64 `EncryptedResponse` to hand back to the platform (on iOS, `ISO18013MobileDocumentResponse(responseData:)`); `linkable` whether the selected copy could be linked to one shown to another Verifier |
| `RespondDocuments(op, answersJSON)` | `Respond`'s result, answering several of the request's documents in one `EncryptedResponse` (additive within ABI 15). `answersJSON` is `[{"document", "credential_id", "elements"}]`, each as `Respond`'s arguments; at least one, no document twice, no credential twice and no two documents of one type (`invalid_selection`); a document left out isn't in the response. `linkable` is whether any presented copy could be linked to one shown to another Verifier, and `linkable_credentials` which, by credential ID (also in `Respond`'s result). Each holder key signs in the request's order; if one fails or the holder cancels, nothing is returned |

`elementsJSON` is a JSON array of `[namespace, identifier]` pairs, each
one the document requested (`invalid_selection` otherwise); an element
that isn't a pair of strings, or anything after the array, is
`invalid_input` (in `answersJSON` too, as is an answer naming a member
twice, within ABI 16), and
`document` an index into `documents`. The credential's next unused copy
is presented, recorded as shown to `"origin:" + origin`. Its holder key
signs during `Respond`. A malformed request is `protocol`.

`mdoc_reader_roots`, `mdoc_reader_require_eku`,
`require_trusted_mdoc_reader`, `MdocCandidates`, MdocPresentation and
`development_roots`, `tls_pins` and `tls_pin` were added within ABI version 12: they add to it without changing anything there.

## ProximityPresentation

### NFC engagement additions

The following calls are additive within ABI 12. They provide Go
handover messages, and (in the next table) the APDU protocols carrying
them; they do not register an Android NFC service or perform NFC I/O. They have not yet
been published in a release.

| Call | Contract |
|---|---|
| `Wallet.StartNFCProximityPresentationWithModes(modesJSON)` | Static NFC handover to BLE; modes use the existing JSON string array |
| `Wallet.StartNFCNegotiatedProximityPresentationWithModes(modesJSON)` | Prepare negotiated handover; finish it before starting the selected BLE transport |
| `Wallet.StartNFCDataProximityPresentation(maxCommand, maxResponse)` | Static NFC-only engagement; APDU data-field limits 255–65535 and 256–65536 (ISO/IEC 18013-5 (second edition) §11.2), excluding headers/status |
| `Wallet.StartNFCNegotiatedDataProximityPresentation(maxCommand, maxResponse)` | Negotiated NFC-only engagement; complete Hr/Hs before retrieval. The Hs carries these limits whatever the reader's Hr holds |
| `ProximityPresentation.HandoverSelect()` | Copy of NDEF Hs without NLEN; nil for QR or before negotiated selection |
| `ProximityPresentation.HandleHandoverRequest(hr)` | Complete NDEF Hr to Hs; freezes the accepted selection; repeated identical Hr is idempotent before establishment |
| `NewNFCHandoverRequest(modesJSON)` | Reader's Hr for supported mdoc BLE modes; retain exact returned bytes |
| `NewNFCHandoverRequestWithNFCData(modesJSON, maxCommand, maxResponse)` | Offer BLE plus classic NFC; retain exact Hr. The limits are checked but not sent: the carrier holds its version alone (ISO/IEC 18013-5 (second edition) §9.2.2), and the reader keeps to the mdoc's limits from the Hs |
| `ProximityReader.StartFromHandover(hs)` | Start a reader from a static NDEF Hs |
| `ProximityReader.StartFromNegotiatedHandover(hs, hr)` | Start from the exact negotiated NDEF messages |
| `ProximityReader.StartFromNFCDataHandover(hs)` | Classic NFC-only reader with the same authentication and issuer policy |
| `ProximityReader.StartFromNegotiatedNFCDataHandover(hs, hr)` | Check Hr offered classic NFC and Hs selected it with the mdoc's limits; bind both exact messages |
| `ParseNfcDataParameters(hs)` | Validate an NFC-only Hs; return `{"abi", "max_command", "max_response"}` |

For NFC, `Engagement().qr_code` is empty. Static roles share one UUID;
negotiated `Engagement` describes the chosen mode after Hr processing.
Reader signing, issuer roots, per-document trust policy and clock skew
remain those of `NewProximityReader`. Consent and response methods are
the existing presentation methods. Malformed handover input is
`invalid_input`; calls after the wallet presentation has progressed are
`wrong_step`. The platform owns lifecycle and radio cleanup; Go does
message staging and TNEP. For NFC-only holders, `ble_modes` is an empty array,
`service_uuid` and `ble_mode` are empty, and no BLE radio is needed.
Reader `Engagement`'s BLE fields are meaningful only for BLE sessions;
the native adapter retains the selected NFC data parameters separately.
Whole encrypted messages still go through `HandleMessage`/`Request`/
`Respond`; Go's `NFCHolder` and `NFCExchange` add and remove DO53 and
chain APDUs.

#### NFC APDUs (additive, ABI 12)

Every byte exchanged over NFC is built and parsed in Go
(`proximity/nfcapdu`). Native code moves APDUs and keeps threads, timers
and cancellation.

| Call | Contract |
|---|---|
| `ProximityPresentation.NFCHolder(negotiated, nfcData)` | The mdoc's NFC tag for this presentation: static (`HandoverSelect`) or TNEP (`HandleHandoverRequest`) handover, and NFC data retrieval when `nfcData`; limits must fit short APDUs. `invalid_input` otherwise |
| `NFCHolder.Process(apdu)` | One command APDU to an `NFCStep`: `Response`; `HandoverRead` (commit NFC-to-BLE now); `DataSelected`; `HasMessage`/`Message` (a session message: `Response` is nil and the answer goes through `Respond`); `Delivered` (the reader read the whole answer) |
| `NFCHolder.Respond(message)` | Answer the pending message: the `NFCStep` whose `Response` is the final ENVELOPE's response (GET RESPONSE fetches the rest). `wrong_step` with no message pending |
| `NFCHolder.RefuseMessage()` | Drop a message the session couldn't take; returns the `6985` response |
| `NFCHolder.Deactivate(handoverCommitted, qrSelected)` | Field loss: `NFCDeactivation.Cancel` (a negotiated Hs was answered but not read: end the presentation) and `DataClosed` (NFC data retrieval ended) |
| `NFCHolder.Close()` | End NFC data retrieval |
| `ClassifyNFCCommand(apdu)` | `NFCCommandOther`, `NFCCommandSelectNDEF`, `NFCCommandSelectData` (a SELECT of the NFC data application with P2 `0C`, ISO/IEC 18013-5 Table 8, or `00`) or `NFCCommandSelectOther`, for QR/NFC arbitration. (`NFCCommandSelectDataNoFCI`, no longer reported since ABI 15, went at ABI 20; its value is retired, not reused, so the others keep theirs) |
| `NewNFCHandoverRead(maxTransceive, hr)` | Reader: an `NFCExchange` reading the Hs, negotiating with `hr` when the tag offers TNEP (refused when `hr` is nil). `Negotiated()` afterwards |
| `NewNFCTransact(maxTransceive, maxCommand, maxResponse, message)` | Reader: an `NFCExchange` sending one session message to the NFC data application and reading the answer. It fails if the whole exchange takes over 3 minutes (`nfcapdu.TransactTimeout`): an mdoc answering a byte at a time can't hold the reader longer |
| `NFCExchange.Done()`, `Command()`, `WaitMillis()`, `Next(response)`, `Result()`, `Close()` | Until `Done`: wait `WaitMillis` (TNEP's waiting time; native code sleeps, so cancellation can interrupt it), send `Command`, pass the response to `Next`. Then `Result` is the Hs or the answer (`invalid_input` on a protocol failure). Safe from any thread: each call waits for one in progress, except `Close`, which ends a waiting `Next`. `Close` an abandoned exchange: until it's done, it holds a goroutine |
| `NFCSelectDataApplication()`, `CheckNFCDataApplicationSelected(response)` | Reader: select the NFC data application (ISO/IEC 18013-5 Table 8: P2 `0C`, no Le) and check its response (success; data in it is ignored) |

### QR and BLE presentation

An ISO/IEC 18013-5 in-person presentation, from the holder's side: the
holder shows a QR code, a reader scans it and connects over BLE, and
the reader asks for an mdoc. The app owns the BLE transport: in mdoc
peripheral server mode it advertises the service UUID and is the GATT
server; in mdoc central client mode it scans for the reader's service
UUID and connects as GATT client. Either way it reassembles each
message from its chunks and hands it to `HandleMessage`. Go does the
rest. `Wallet.StartProximityPresentation()` starts a session in
peripheral server mode; `Wallet.StartProximityPresentationWithModes(modesJSON)`
in the modes a JSON array lists, `"peripheral_server"`,
`"central_client"` or both (`invalid_input` otherwise). Offering both,
the app advertises and scans until the reader connects one way; a
reader offered both should choose central client mode (§8.3.3.1.1). Steps: `Engagement`, then `HandleMessage` for each
message, then `Respond` or `Terminate` on the `request` event. One
request per session. Every method is safe to call from any thread.

| Method | Result |
|---|---|
| `Engagement()` | `{"qr_code", "service_uuid", "ble_mode", "ble_modes", "ident"}`: the QR code's text (`mdoc:` and the DeviceEngagement), and in `ble_modes` each mode offered, `{"mode", "service_uuid"}`, each with its own UUID. In `peripheral_server` mode, advertise `service_uuid` and be the GATT server. In `central_client` mode, scan for `service_uuid`, connect as GATT client, and disconnect from a reader whose Ident characteristic isn't `ident` (base64, present only with that mode). `service_uuid` and `ble_mode` are `ble_modes`' first: peripheral server mode's, when offered |
| `HandleMessage(op, message)` | `{"event", "send", "reason", "error"}`. If `send` is present, it's the base64 message to send the reader. `event` is `request` (show `Request`), `ended` (send `send`, then disconnect), `rejected` or `none`. `rejected` (added within ABI 15) is a first message that didn't decode or decrypt for this engagement: its sender never saw the QR code, so it isn't the reader — any device in range can write to a GATT server. Nothing is sent and the session goes on: drop that device and keep waiting, handing the next first message from any device to `HandleMessage`. However many arrive, none ends the session: the request timeout bounds the wait. NFC data retrieval never rejects: its reader is the device in the field. Before, the first such message ended the session. `reason`, for `ended`, is `reader_ended` (the reader ended the session first) or `error`. `error` is then the failing call's text: `protocol` for a bad message, `untrusted_verifier` for a reader `require_trusted_mdoc_reader` refuses and, whatever the configuration, for a request carrying a reader signature that doesn't verify (within ABI 20; before, such a request was a `request` event with `reader.status` `invalid`) |
| `Request()` | `{"reader": {"status", "name", "claimed_name", "chain", "error", "error_detail"}, "documents": [{"doctype", "elements": [{"namespace", "identifier", "retain"}], "credentials": [summary]}]}`, in the request's order. `reader.status` is `trusted` (its certificate chains to `mdoc_reader_roots` and passes `mdoc_reader_require_eku`), `untrusted` (signed by a certificate that doesn't), `unauthenticated` (not signed) or `invalid` (a signature that doesn't verify for this session: possibly replayed, or on a request changed since it was signed). Within ABI 20 an `invalid` request ends the session and is never shown, so `invalid` is read only after `ended`, with no `chain`, `claimed_name` or documents; before, it was shown, with the certificates its signature carried. `name` is the reader's name, set only when `trusted`; for an `untrusted` request, `claimed_name` is the name its certificate gives itself, which anyone can claim, so never show it as the reader's. Both are the certificate's subject common name without control, line separator or invisible format characters (bidirectional ones among them). (Within ABI 12, `name` was the common name whatever the status, until this was found to let an untrusted reader pass for a trusted one in an app that didn't check `status`.) `chain` is the certificates, leaf first, as base64 DER, and `certificates` their fields, for an app that can't parse them (iOS): `{"subject", "issuer", "not_before", "not_after", "serial", "subject_alt_names", "extended_key_usages", "key_usages", "is_ca", "signature_algorithm", "extensions", "sha256"}`. Their names (`subject`, `issuer`, `subject_alt_names`) are whatever the certificate's maker wrote, so they are cleaned as `name` is, up to 1,024 characters each (within ABI 15; before, they were passed raw). `error` says why the reader isn't `trusted`, and `error_detail` is `certificate_revoked` or `no_current_crl` when that's its certificate's revocation check under `mdoc_reader` in `revocation` (added within ABI 14, OID4VCWallet 0.27.0). Each document lists the held mdocs of its doctype a reader could accept now (`presentable`; one expired, revoked or suspended isn't listed, within ABI 19). Each summary has `shown_to_verifier` (this reader, known by its certificate, was shown it before; never for an unsigned one) and `linkable_here`. `request_info` (additive within ABI 15; see below) is the request's second-edition information, or `null`; each document's own `request_info` (additive within ABI 16; see below) is its document request's information, or `null`. An element's `retain` is whether the reader says it will keep the value: the reader's word, which nothing enforces and its signature covers, so as unproven as `claimed_name` unless `reader.status` is `trusted`. Show it when true, whoever asks, and never its absence as a promise |
| `Respond(op, document, credentialID, elementsJSON)` | `{"send", "linkable"}`: send `send`, the encrypted DeviceResponse, which ends the session, then disconnect. `linkable` is whether the selected copy could be linked to one shown to another Verifier. On an error, nothing is sent and the session goes on |
| `RespondDocuments(op, answersJSON)` | `Respond`'s result, answering several of the request's documents in one DeviceResponse (additive within ABI 15). `answersJSON` is as `MdocPresentation.RespondDocuments`'s; a document left out isn't in the response, with no `documentErrors`. `linkable` is whether any presented copy could be linked to one shown to another Verifier, and `linkable_credentials` which, by credential ID (also in `Respond`'s result). Each holder key signs in the request's order; if one fails or the holder cancels, nothing is sent, the keys after it aren't asked, and the session goes on |
| `Terminate()` | `{"send"}`: the holder declined, cancelled or timed out. Send `send` (status 20) if a reader is connected, then disconnect. Nothing is disclosed: a `Respond` still running (its holder key prompting) fails with `cancelled` and gives nothing to send. Once `Respond` has returned, don't send its `send` after calling `Terminate` |

`elementsJSON` and `document` are as in MdocPresentation. The
credential's next unused copy is presented, recorded as shown to the
reader by its certificate, or to a reader of that session alone when it
didn't sign. The holder key signs during `Respond` — or, with
`"proximity_device_auth": "mac_preferred"` and a KeyAgreement that can
agree with it, agrees a key with the reader's ephemeral key for
deviceMac. The reader can check a MAC but can't prove to anyone else that
the holder's device took part; the issuer-signed elements it receives
stay as provable as with a signature. An mDL must release
its mandatory elements to an unauthenticated reader (ISO/IEC 18013-5
§7.2.1), so `require_trusted_mdoc_reader` suits other documents.

The app enforces the timeouts. ISO/IEC 18013-5:2021 recommends allowing at
least 30 seconds from engagement to the request (§8.2.3), and ending a
session after at least 300 seconds of inactivity (§9.1.1.4). The
transport's own rules (chunking, the State characteristic, not
reconnecting after a disconnect) are in `proximity/README.md`.

ProximityPresentation was added within ABI version 12, and later within
it `StartProximityPresentationWithModes`, `ble_modes` and `ident`.

### Request information (`request_info`)

`Request()`'s `request_info` is what the holder took from a reader's
second-edition request: its DeviceRequestInfo's `useCases` (ISO/IEC
18013-5 second edition, CD ballot resolution draft, §10.2.5):

```json
{"use_cases": [{"mandatory": true,
                "document_sets": [[0], [0, 1]],
                "purpose_hints": {"org.example.controller": 3}}],
 "signed": true, "signed_by_trusted_reader": true}
```

- Wallet presentations advertise ReaderAuthAllSupport (key 3) on QR and NFC.
  The wallet verifies whole-request signatures before consent. Extended document
  alternatives with repeated document types are unsupported, so key 4 is omitted.
  A reader can still send optional request information. `signed_by_trusted_reader`
  is true when a trusted reader signed that information.
- It is `null` before the `request` event, after a request the holder
  refused, when the reader sent no `deviceRequestInfo` (a
  first-edition reader, or one ignoring the capability), and when its known fields aren't in the shape
  above or exceed the library's limits: the request still stands, its
  signatures checked over the information as received. The member is always present, so `null` is an
  explicit "none": a library from before it omits the member, which
  says nothing about the reader.
- Present but empty information is `{"use_cases": [], "signed": …}`;
  a use case with no document sets or purpose hints has `[]` and `{}`,
  never `null`.
- `document_sets` are arrays of indices into `documents`, in order,
  repeats kept. `purpose_hints` maps each controller ID, as the reader
  sent it, to an integer purpose code from −2³¹ to 2³¹−1, neither
  translated nor checked. A controller ID is an identifier, not a
  name, but holds no control, line separator or invisible format
  characters, nor surrounding space: information with one is `null`. What `mandatory` obliges is the app's call.
- `signed` is true only when a verified whole-request signature
  (`readerAuthAll`) covers the information and every signature the
  request carries verified. It is not reader trust: an `untrusted`
  reader can have signed information, and per-document signatures,
  trusted or not, never make it signed. Show `reader.status` for who is
  asking; neither field shows that a purpose is true or that the reader
  may ask for it.
- With a `readerAuthAll`, `reader` is its first trusted signer, else
  the first signer as `untrusted`; one signature that doesn't verify,
  anywhere in the request, makes it `invalid`, which ends the session
  before any `request` event, whatever the configuration.
  `require_trusted_mdoc_reader` ends a session whose reader isn't
  trusted the same way. A request whose information is
  malformed, or over the holder's limits, ends with an error response
  (`[protocol]`), never shown with its information dropped.

`request_info` is additive within ABI 15: no call, error code or
existing member changed, so `ABIVersion` is unchanged, and a wrapper
that predates it ignores it. Kotlin's `ProximityPresentation.Request`
and Swift's `Request` carry it as `requestInfo`; Kotlin code compiled
against an earlier release must be rebuilt (see `README.md`).

### Document request information (`documents[i].request_info`)

Each of `Request()`'s documents has its own `request_info`: what the
holder took from that document request's DocRequestInfo (its
ItemsRequest's `requestInfo`, the draft's §10.2.4):

```json
{"alternative_data_elements": [
   {"requested_element": {"namespace": "org.iso.18013.5.1", "identifier": "resident_address"},
    "alternative_element_sets": [
      [{"namespace": "org.iso.18013.5.1", "identifier": "resident_city"},
       {"namespace": "org.iso.18013.5.1", "identifier": "resident_postal_code"}]]}],
 "issuer_identifiers": ["q6urq6urq6urq6urq6urq6urq6s="]}
```

- It is `null` when the document request has none (a reader that
  ignores the capability, say), and when its known members aren't in
  the shape above or exceed the library's limits: the request still
  stands. A `requestInfo` that isn't a map at all ends the session
  with an error response (`[protocol]`). The member is always present.
- Present information without either member is
  `{"alternative_data_elements": [], "issuer_identifiers": []}`; the
  draft's other members (`uniqueDocSetRequired`,
  `maximumResponseSize`, `zkRequest`, `docResponseEncryption`) and
  extensions aren't read.
- `requested_element` is always one of the document's `elements`.
  `alternative_element_sets` are the alternatives the reader accepts
  in its place, most preferred first, each a set of elements to
  disclose together; they need not be among `elements`.
- `issuer_identifiers` are base64: each the KeyIdentifier of an
  AuthorityKeyIdentifier, the issuers the reader accepts for the
  document. They aren't matched against the held mdocs: `credentials`
  still lists every held mdoc of the doctype.
- Nothing in it is enforced, and `Respond` still discloses only
  elements the document asks for in `elements` (`invalid_selection`
  otherwise): an app can show the alternatives, but can't answer with
  one in place of the element it stands for.

It is additive within ABI 16, so `ABIVersion` is unchanged. Swift's
`MdocPresentation.Document` and Kotlin's carry it as `requestInfo`,
nil for a Go side that predates it and always for an org-iso-mdoc
request; Kotlin code compiled against an earlier release must be
rebuilt.

## ProximityReader

The reader's side of an ISO/IEC 18013-5 in-person presentation: a
verifier asking for an mdoc over BLE. It doesn't need a `Wallet`.
`NewProximityReader(configJSON, keys)` configures a reader, and `keys`
may be nil for a reader that doesn't sign. Its `Start(qrCode)` begins a
`ProximityReaderSession` for the holder's QR code. A QR code the reader
can't use is `invalid_input`.

The reader verifies IssuerAuth and the device signature with ES256
(P-256), ES384 (P-384), ES512 (P-521) or EdDSA (Ed25519), the algorithm
of the key's curve: an mdoc whose document signer or device key is on
another curve (brainpool, Ed448) is refused, with an error naming the
curve. The session's ephemeral keys are on one curve (cipher suite 1):
the reader answers an mdoc's P-256, P-384 or P-521 EDeviceKey, which may
come compressed, with an EReaderKey on the same curve. The holder's own
EDeviceKey is P-256, and it verifies a reader signature (`reader_auth`)
by a P-256, P-384, P-521 or Ed25519 reader key. P-384 and P-521 were
added within ABI 14: before, they were refused.

The configuration is `{"issuer_roots", "issuer_roots_by_doctype",
"reader_key_id", "reader_chain", "max_clock_skew_seconds",
"status_max_bytes", "identifier_list_max_bytes", "status_max_age_seconds", "status_any_age", "status_audience", "status_cache_max_age_seconds", "status_cache_dir", "status_cache_key", "accept_mdl_signer_without_eku", "crls",
"revocation", "crl_issuers", "no_revocation_check",
"crl_distribution_points", "crl_distribution_points_from_roots",
"crl_require_https", "development_roots", "any_issuer_for_any_type",
"status", "development"}`:
- `issuer_roots` (PEM) are the IACAs whose mdocs are accepted, of any
  document type `issuer_roots_by_doctype` doesn't name.
- `issuer_roots_by_doctype` (an object of document type to PEM) are each
  document type's own IACAs: a document of a type it names must chain to
  them, not to `issuer_roots`, so an issuer trusted for one document type
  can't sign another. With it, `issuer_roots` is optional, and then only
  the types it names are accepted. Additive within ABI 12.
- With `reader_key_id` (a P-256 key in `keys`) and `reader_chain` (PEM,
  leaf first, the leaf certifying that key), each request is signed
  (reader authentication, §9.1.4), so the holder sees who is asking.
  The leaf should carry the mdoc reader authentication extended key
  usage (1.0.18013.5.1.6).
- `max_clock_skew_seconds` (at most 3600) tolerates an issuer's clock
  that far off.
- `status_max_bytes` and `identifier_list_max_bytes` bound the lists
  `CheckStatus` reads, as a Wallet's. Added within ABI 15.
- `status_max_age_seconds` bounds how long ago a list `CheckStatus`
  accepts may have been signed, and `status_any_age` accepts one of any
  age instead, as a Wallet's; the two keys set the reader's one age
  limit (`statuslist.VerifyOptions.Age`, an `oid4vci.AgeLimit`).
  Outside `development`, `"status": "check"` needs one of the two.
  Added within ABI 16, from OID4VCWallet 0.44.0.
- `status_cache_max_age_seconds` is how long `CheckStatus` uses a list
  it fetched, `status_cache_dir` where it keeps lists across launches,
  and `status_cache_key` what authenticates them there, as a Wallet's.
  Added within ABI 15 (`status_cache_key` after OID4VCWallet 0.28.0).
- `accept_mdl_signer_without_eku` also accepts a document signer
  certificate with no extended key usage extension, as a Wallet's; the
  default check requires the mDL document signer extended key usage,
  and refuses an OCSP signer's certificate carrying it. Added within
  ABI version 12. (`require_mdl_signer_eku`, which asked for the
  default and so did nothing, was deprecated within ABI 15 and removed
  at ABI 20: it is `invalid_input`, as an unknown key.)
- `crls` (PEM `X509 CRL` blocks) and `revocation` (roles: `issuer`, the
  document signer's chain, so a document whose signer or an IACA
  intermediate is revoked doesn't verify; `status`, a status list
  signer's in `CheckStatus`) work as a Wallet's: a role named fails
  closed for a CA without a current list, `SetCRLs(pem)` replaces the
  lists for sessions started before or after, and anything but CRLs, or
  a CA's list older than the one held, is `invalid_input`. An MSO's status list chaining to the certificate its
  status names needs that certificate's list too. `crl_issuers` are
  the CAs of certificates pinned in the roots, as a Wallet's. Additive
  within ABI 12.
- `crl_distribution_points`, `crl_distribution_points_from_roots` and
  `crl_require_https` configure `RefreshCRLs(op)`, the reader's own,
  which works as a Wallet's (see Refreshing CRLs) and returns the same
  JSON; `crl_distribution_points_from_roots` reads `issuer_roots` and
  `issuer_roots_by_doctype` when `issuer` or `status` is in
  `revocation`. Added within ABI 14.
- `development_roots` (PEM), only with `development` (`invalid_input`
  otherwise), are trusted by `RefreshCRLs`'s `https` fetches beside the
  system's, as a Wallet's: a development CA's distribution points under
  its own TLS certificate, which Go on Android can't otherwise be given.
  Nothing else the reader fetches uses them. Added within ABI 14
  (OID4VCWallet 0.27.0).
- `no_revocation_check` (roles, as `revocation`'s) declines checking a
  role's revocation explicitly, for where something else stands in for
  it; a role can't be in both (`invalid_input`).
  `any_issuer_for_any_type` declares that every IACA in `issuer_roots`
  may issue every document type the reader asks for.
- `status` selects the revocation policy for every presented document.
  With `"check"`, a document can have a valid status or no reference.
  With `"require_reference"`, each document must have a valid status on
  its status list or identifier list. If an MSO names both, both must pass.
  Both modes set `Engagement()`'s `check_status`. After `HandleMessage`
  verifies the answer, the Swift and Kotlin sessions call `CheckStatus`
  before reporting it verified. A direct caller does the same.
  With `"decline"`, the caller handles status independently.
- The reader is a production one (`proximity.WithAssurance` at
  production): `NewProximityReader` is `invalid_input` for a
  configuration whose `issuer` or `status` role is in neither
  `revocation` nor `no_revocation_check`, its message naming the roots'
  key, that sets `issuer_roots` without `any_issuer_for_any_type`
  (name each document type's IACAs in `issuer_roots_by_doctype`
  instead), that leaves `status` unset, or that selects either checking mode
  without `status_max_age_seconds` or `status_any_age`.
- `development` relaxes what production requires, for a reader trying
  out a development issuer's documents. Never ship an app with it set.
  With it, the reader runs at development assurance: a role in neither
  `revocation` nor `no_revocation_check` checks no revocation, any
  IACA in `issuer_roots` may issue any document type, an unset
  `status` is `"decline"`, and a list of any age is accepted unless
  `status_max_age_seconds` bounds it. A role named in both is
  `invalid_input` in development too.

  `HandleMessage` checks no document status either way: `CheckStatus`
  does, called by the wrappers under either checking mode. Within ABI 12, these decisions were an opt-in, `production`;
  ABI 13 makes them the default, with `development` to opt out, and has
  no `production` key (`invalid_input`, as any unknown key).
  `no_revocation_check` and `any_issuer_for_any_type` came within ABI
  12 with `production`.

| Method | Result |
|---|---|
| `Engagement()` | `{"service_uuid", "ble_mode", "ident", "signed", "check_status"}`. `ble_mode` is the BLE mode the reader uses, from those the holder offers, preferring `central_client` (§8.3.3.1.1). In `peripheral_server` mode the holder advertises `service_uuid`, and the reader scans, connects and is the GATT client. In `central_client` mode the reader advertises `service_uuid` and is the GATT server, serving `ident` (base64) on the Ident characteristic. `signed` is whether the request will carry reader authentication. `check_status` is true for `check` and `require_reference`. Call `CheckStatus` once `HandleMessage` verifies, before relying on any document |
| `Request(docType, elementsJSON)` | `{"send"}` contains the base64 SessionEstablishment to send once connected. Each namespace in `elementsJSON` takes either a list of identifiers (all `IntentToRetain` false) or a map of identifiers to boolean retention flags, such as `{"ns":{"family_name":true,"given_name":false}}` (added within ABI 16). The holder sees each flag before consent. A reader key requiring user presence prompts now. Once per session (`wrong_step` otherwise) |
| `RequestDocuments(requestsJSON)` | `Request` asking for several documents at once (additive within ABI 15): `requestsJSON` is `[{"doctype", "elements"}]`, each as `Request`'s, each type once, at most eight. `HandleMessage`'s `documents` then has each one the holder answered: check each one needed came back |
| `HandleMessage(message)` | `{"event", "verified", "documents", "send", "reason", "error"}` for the holder's answer. `documents` are every verified document, in the response's order, `verified` the first (`documents` additive within ABI 15). The session is then over: send `send` if present, write `0x02` to State, and disconnect. `event` is `verified` or `ended`. `reason`, for `ended`, is `declined` (status 20, which isn't authenticated) or `error`, with `error` the failing call's text (`protocol` for a response that doesn't verify; with `issuer` in `revocation`, `[protocol:certificate_revoked]` for a document whose signer, or an IACA intermediate, its CA's CRL names, and `[protocol:no_current_crl]` without a current CRL from its CA: see Error details). In `peripheral_server` mode use `TryHandleMessage` |
| `TryHandleMessage(message)` | `HandleMessage` for an answer from a device not yet known to be the holder (additive within ABI 16). In `peripheral_server` mode the reader connects to whichever device advertises `service_uuid`, which the holder's adverts carry in the clear. Its events are `HandleMessage`'s, and `rejected`: the answer didn't decode or decrypt for this session, or carried only a status, which isn't encrypted, so its sender needn't be the holder. Nothing is sent and the session goes on: disconnect from that device, pass over it, connect to the next one advertising `service_uuid`, send it the same `Request` result, and hand its answer to `TryHandleMessage`. `reason`, for `rejected`, is `declined` (a bare status 20) or `error`, with `error` the failing call's text (`protocol`). However many arrive, none ends the session: the app's own time for finding the holder bounds the search, and when it runs out, report the last rejection's `reason` as `ended`'s. An answer that decrypts ends the session as `HandleMessage`'s does |
| `Terminate()` | `{"send"}`: the reader cancelled or timed out. Send `send` (status 20) if connected, then disconnect |
| `CheckStatus(op)` | `{"status", "statuses"}`: the revocation status of the mdoc `HandleMessage` verified, fetched from the network (see below). With several documents it checks each: `statuses` are theirs, in `documents` order, and `status` is the first that is neither `valid` nor `none`, else `valid` if any is (`statuses` additive within ABI 15). With `require_reference`, each status must be `valid`. The first other status is the detail of `document_not_valid`. `wrong_step` before a verified mdoc |

After a verified BLE response, send the optional final message before writing
GATT End. It carries status 20 when the holder left the session open. The
Android NFC reader completes its final APDU exchange before closing the tag.

`verified` is `{"doctype", "claims", "device_signed_claims", "age_answers", "issuer",
"trust_anchor", "valid_from", "valid_until", "device_auth", "status",
"issuer_chain"}`. It means the issuer's chain reaches `issuer_roots`
(with §9.3.3's country checks), and the digests, validity and device
authentication over this session all verified. The issuer signs the elements in `claims`. The holder's device signs
`device_signed_claims` under the issuer's key authorizations. Each requested
namespace and element can appear in only one of the two maps. `claims` is `{namespace:
{identifier: value}}` with values as a wallet's claims (byte strings as
base64, dates as their text). For an age question asked of an mDL or, added
within ABI 21, a Photo ID (`org.iso.23220.photoid.1`), optional `age_answers`
maps the requested identifier to the issuer-signed identifier in `claims`,
for example `{"age_over_17":"age_over_18"}`. Missing answers have no entry.
The holder may withhold elements, so check
that each one needed is there. `device_auth` is `signature` or `mac`.
`issuer_chain` is the document signer's verified certificate path, leaf
first, ending at the root in `issuer_roots` it chained to, as base64
DER: decide which issuers to accept on it, by that last certificate's
key, never by the names or authority key identifiers of the
certificates below it, which any trusted root can copy from another
(or use `issuer_roots_by_doctype`). `issuer` and `trust_anchor`
are its first and last certificates' common names, which any document
signer under a trusted root can choose, so they're for display only.
`status`, when present, is the MSO's revocation reference, which
`HandleMessage` doesn't check: call `CheckStatus` before relying on the
document. It's `{"type": "status_list", "uri", "idx"}` or `{"type":
"identifier_list", "uri", "id"}` (`id` as base64), with `certificate`
(base64 DER), the list signer's trust anchor, when the MSO names one,
or `{"type": "unknown", "uri": ""}` for an MSO status naming neither (a
mechanism the reader doesn't know, or a misspelt one), which may still
revoke the document. An MSO naming both lists gives the status list's,
with the identifier list's in its `identifier_list` member, as
`CheckStatus` checks both: either may revoke the document. `type` and
the identifier list were added within ABI version 12; before, an
identifier list gave no `status`. `unknown` was added within ABI
version 12 too; before, such a status gave none. `identifier_list` was
added within ABI version 13, in OID4VCWallet 0.24.0; before, an MSO
naming both gave the status list's alone.

```json
{"abi": 12, "event": "verified", "verified": {
  "doctype": "org.iso.18013.5.1.mDL",
  "claims": {"org.iso.18013.5.1": {"family_name": "Doe"}},
  "issuer": "Example DS", "trust_anchor": "Example IACA",
  "valid_from": "2026-10-01T00:00:00Z", "valid_until": "2027-10-01T00:00:00Z",
  "device_auth": "signature",
  "status": {"type": "status_list", "uri": "https://issuer.example/status/1", "idx": 412},
  "issuer_chain": ["MIIB…", "MIIC…"]}}
```

`CheckStatus(op)` fetches the Token Status List `status` names, as a
CWT, and the identifier list it names (second-edition CD §12.3.6.4), over https from
public addresses only, and verifies each as ISO/IEC 18013-5 second-edition CD §12.3.6
requires: signed under `status`'s `certificate` when
there is one, or else under the CA that signed the document signer,
chaining to the same root in `issuer_roots` as the document, not to
another IACA the reader trusts. It returns `{"abi", "status"}`, where
`status` is `valid`, `invalid` (revoked, on either list), `suspended`,
another status the status list defines (`0x` and its value), `none`
(the MSO names no revocation list) or `unknown` (a status naming no
mechanism the reader knows, which within ABI 12 was reported as
`none`). Within ABI 13, until OID4VCWallet 0.22.0, an identifier list
wasn't checked and gave `unknown` unless its status list said otherwise
than valid (and within ABI 12, an MSO naming both was reported by its
status list alone). Under `check`, rely on the document only on `valid` or `none`.
Under `require_reference`, the session fails for an absent reference with detail
`none`, including when another document in the same response is valid. A
failed fetch is `network`, a list that doesn't verify `protocol`, and
cancelling `op` makes it `cancelled`. Each list covers many documents, so
fetching it doesn't tell its publisher which one was presented; it can
be called after the BLE session has ended.

```json
{"abi": 12, "status": "valid"}
```

ProximityReader was added within ABI version 12, and later within it
`issuer_chain` and `CheckStatus`.

## Other functions

| Function | |
|---|---|
| `DisplayURL(raw)` | ASCII label for an absolute wallet URL, with user information omitted and nonprinting and non-ASCII bytes percent-encoded. An empty or unparseable URL returns an empty label. |
| `ParseRequestLink(link)` | `{"client_id", "request_uri", "request_uri_method"}` |
| `CheckKeyStore(store)` | `{"checked": [purposes]}` |
| `CheckKeyAgreement(store, ka)` | `{"key_agreement"}`: `supported`, or `unsupported` for a holder key that can't agree keys |
| `IsTestBuild()` | whether the framework is the `mobiletest` build: an app should refuse to run on one |

## Test build

Built with `-tags mobiletest` (into `build/test/`, apart from the
release build in `build/release/`), the framework adds `StartTestEnv`
and `StartBatchTestEnv`: an in-process HAIP issuer, Wallet Provider and
Verifier, for the Swift and Kotlin libraries' end-to-end tests.
`StartAnonymousTestEnv` starts one whose issuer is outside HAIP: a
pre-authorized code redeemed with no client authentication. A
`TestEnv` gives a wallet its configuration (`ConfigJSON`) and Wallet
Provider (`Provider`), makes offers (`AuthorizationCodeOffer`,
`PreAuthorizedOffer(pin)`, `AnonymousOffer`, and `MultiDocumentOffer`
for mdocs of two document types), approves or denies authorizations and deferred
credentials (`Approve`, `Decide`; `Decide` also passes the issuer's
poll interval, so a poll right after it gets the decision rather than
"still pending"), revokes (`Revoke`, `RevokeGrants`),
and plays a Verifier: `Request`, `RegisteredRequest` and
`RequestResult` for a link, `RefusedRequest(redirectURI)` for the link
to a request the wallet refuses (`request_refused`), whose error
response the Verifier answers with `redirectURI`, `DCAPIRequest` and `DCAPIResult` over the
Digital Credentials API. `CertDirectories` reports `SSL_CERT_DIR` as Go
sees it, for the Android tests. Its `ProximityReader(keys)` creates a key in
`keys` and issues it a reader authentication certificate from a new test
CA ("Test Reader"), returning `{"reader_config", "mdoc_reader_roots"}`:
a `NewProximityReader` configuration and the CA to recognize the reader
by. `IssuerCRL(revokeSigner)` returns a PEM CRL from the issuer's CA,
current for an hour, listing the credentials' signing certificate when
`revokeSigner` is set, for testing `revocation`. `IsTestBuild` is true
in it. `Close` stops a `TestEnv`. An app never ships that build.

## Swift

The Swift package (`ios/OID4VCWallet`) doesn't expose these gomobile
shapes: an app implements its own `KeyStore`, `CredentialStore` and
`WalletProvider` protocols — throwing, non-optional, the provider
`async` — which it adapts, or uses `KeychainKeyStore`,
`FileCredentialStore` and `HttpWalletProvider`, and `WalletError` carries `code`,
`protocolError`, `isRetryable` and a user-facing
`localizedDescription`.

## Kotlin

The Kotlin library (`android/OID4VCWallet`) does the same: an app
implements its `KeyStore`, `CredentialStore` and `WalletProvider`
interfaces (the provider's calls `suspend`), or uses
`AndroidKeystoreKeyStore`, `FileCredentialStore` and
`HttpWalletProvider`. Calls that can
wait on the network or the holder are `suspend` functions run on
`Dispatchers.IO` and cancelled with their coroutine, and failures are `WalletException`s with the same `code`,
`protocolError` and `isRetryable`. In-person sessions add
`ProximityException` for Bluetooth failures, and need the runtime
permissions `ProximityPermissions` lists.

## Combined engagement (additive, ABI 12)

`Wallet.StartCombinedProximityPresentation(modesJSON string, negotiated,
nfcData, omitQR bool) (*ProximityPresentation, error)` creates independent QR
and NFC offers with one wallet consent state machine. Modes use the existing
nonempty JSON array (`peripheral_server`, `central_client`). Classic NFC data
uses command/response maxima 255/256. `omitQR` suppresses QR and BLE construction
when the native application lacks Bluetooth permission for a data-only NFC path.

New methods on `ProximityPresentation`:

| Method | Meaning |
| --- | --- |
| `IsCombined() bool` | Native code must explicitly select an offer before messages. |
| `SelectEngagement(nfc bool) error` | Atomically claim NFC (`true`) or QR (`false`); close the losing Go session. Wrong/closed steps return `wrong_step`. |
| `SelectedEngagement() string` | Empty until selected; then `qr`, `nfc_ble`, or `nfc_data`. |

For a combined presentation, initial `Engagement()` supplies QR transport
metadata (or empty QR/BLE fields if omitted). After NFC selection it supplies
the NFC carrier metadata. `HandoverSelect()` always addresses the NFC offer;
`HandleHandoverRequest()` prepares the independent NFC offer before selection
and is rejected once QR wins. It does not withdraw QR or switch its metadata.
Commit NFC-to-BLE after the complete Hs read; commit NFC data on its data AID
SELECT after handover. Repeated winning claims
are idempotent while waiting for a request. Losing claims and claims after
termination cannot replace keys or transcripts. `Terminate()` closes both offers.
Existing JSON shapes and all existing call signatures are unchanged.

Android adds `Wallet.startCombinedPresentation(context, timeouts, modes, nfc)`
and `NfcEngagementOptions(negotiated, nfcData)`. The returned
`CombinedPresentation` exposes QR text, the existing state flow, respond,
decline, cancel, selected-engagement flow, foreground preference and awaited
close. See `android/docs/PresentingInPerson.md` for resume/pause/exit calls.

## Android platform trust and native compatibility

ABI 19, revision 1, adds NewWalletWithPlatformTrust and NewProximityReaderWithPlatformTrust.
Android production callers supply PlatformTrust.Verify(host, chainDER, ocsp, sctList).
The Kotlin library supplies the application's host-aware trust manager. Go verifies
the peer first. Android production HTTPS requires a DNS hostname for the platform's
per-host policy. A TLS connection without a hostname is refused.
The chain argument contains concatenated DER certificates,
leaf first. OCSP is the stapled response and sctList is the TLS-encoded timestamp
list. Either can be empty. API 36 and later can pass both to the platform.
Older Android versions use hostname-aware validation with the information
available to their trust manager. An explicit development configuration in the
Kotlin wrapper uses its configured development roots.

BindingVersion() and BindingRevision() report the loaded core at runtime.
Within an ABI, increment the revision for added capabilities or stricter
configuration and record their effects here. An incompatible binding increments
the ABI version. Both native wallets and standalone readers check compatibility
before opening stores.
