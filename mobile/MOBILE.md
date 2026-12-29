# OID4VCgo Mobile — design

Status: **Phases 0 to 10 are done: iOS, Android
([#461](https://github.com/IDFoundry/OID4VCgo/issues/461)), the DC API
on both, and proximity in both libraries and both demos
([#482](https://github.com/IDFoundry/OID4VCgo/issues/482)).** The SDK
is published as the OID4VCWallet Swift package and Kotlin library,
released together from one commit with one version. The iOS demo has
issued and presented on a device, against the passport-vdc demo
through a tunnel, and presented to Safari as a document provider. Still
open: in-person runs between an iPhone and an Android phone, in both
directions, and the DC API in Chrome on a physical Android device (it
has run on the emulator); Phase 8's open items list the other checks on
an Android device. Later work is recorded after Phase 7. This is
the design for a mobile wallet SDK built on OID4VCgo, delivered in the
phases below. It records the decisions taken so far, what each phase
found, and the questions still open; update it as phases land.

## Goal

NFC engagement: the Go core/mobile facade implement static
and negotiated Hs/Hr messages for BLE and classic NFC-only carriers, and
(`proximity/nfcapdu`, through `NFCHolder` and `NFCExchange`) every APDU
exchanged over NFC: the Type 4 Tag with its read/write staging, TNEP,
and classic DO53/ENVELOPE/GET RESPONSE transfer, for both roles. Android
adds the app-owned HCE session, the IsoDep reader, QR/NFC arbitration and
demo options, and passes Go one APDU at a time. Go tests cover repeated
reads, partial writes, 180 KB responses, consent delay, field loss and
every refusal's status word, fuzz each parser, and verify credentials and
Annex D; Kotlin host tests cover arbitration, the handover gate,
transports and cancellation.
Physical interop with Multipaz passed in every mode and both directions
at 6aef12e (#659), when the APDU protocols ran in Kotlin; the Go
`nfcapdu` path hasn't been re-tested on phones. A review against the
ISO/IEC 18013-5 second-edition draft (2026-11) found and fixed four
interop gaps:
- **SELECT.** The holder refused the data application SELECT §11.2
  Table 8 specifies (P2 `0C`, no Le), accepting only P2 `00`, and our
  reader sent P2 `00` with an Le. The holder now accepts both, and the
  reader sends Table 8's and tolerates a response with data. Multipaz
  passed because its reader evidently sends P2 `00`.
- **Hr limits.** The data-field limits are the mdoc's alone (§9.2.2
  Table 1): our negotiated holder refused a reader's Hr without them,
  and our reader sent them. The reader's carrier is now its version
  alone, the holder answers with its own limits, and the limits are at
  least 255/256 (§11.2 NOTE 2).
- **Compressed EDeviceKey.** §12.7.2 lets the mdoc compress its
  ephemeral key; the reader now accepts it.
- **LE Role 0x02.** A static Hs offering both roles, peripheral
  preferred, now gets mdoc central client mode, as §11.1.3.1 says the
  reader should take.
A holder from before these fixes refuses our reader's NFC data SELECT
and a negotiated Hr without limits, so both sides need the same
release. Other normative review remains pending. See `ABI.md`'s NFC
additions and `../proximity/README.md`.

The Kotlin owner delays BLE resource creation until all Hs bytes have
been read. Replacing it awaits bounded cleanup; HCE services never
generate keys, UUIDs or sessions. Services answer on an IO worker and
discard responses after deactivation/replacement. Static NFC and
classic NFC-only use the same consent flow. Negotiated BLE transport
settings are read after Hr selection, avoiding stale UUIDs.
Type 4 files are limited to 32767 bytes (32765 NDEF bytes); chunked
NDEF records are rejected. Classic NFC transfer uses short commands
and chaining, including controllers without extended APDUs, with a
2 MiB whole-message cap. NFC-only retrieval supports static and negotiated
engagement; iOS/USB and CCE remain separate work. No conformance or
independent RF interoperability is claimed by simulated tests.

Reader tap actions explain Bluetooth permission behavior and auto-selection;
verified results show the actual NFC-only/Bluetooth data transport and BLE
role. Foreground preference refusal is surfaced to the holder. Focused
Compose instrumentation checks the transport labels separately from RF tests.

The native ProtocolSoup check uses the Swift and Kotlin issuance and
presentation APIs with a pinned independent issuer and verifier. The peer
records the disclosed family name and the holder binding. A separate request
checks the wallet's verifier trust decision. See the [native run instructions](../interop/protocolsoup/README.md#native-wallet-interoperability).

A cross-platform wallet SDK, compiled with `gomobile bind` into an iOS
XCFramework and an Android AAR, covering the wallet's side of the
credential lifecycle:

- **Issuance:** Credential Offer → OID4VCI 1.0 / HAIP 1.0 → Credential →
  wallet storage.
- **Presentation:** Authorization Request → OID4VP 1.0 / HAIP 1.0 → the
  holder's approval → Authorization Response.
- **Digital Credentials API:** a browser's request through the same
  presentation engine: `org-iso-mdoc` from Safari on iOS, OpenID4VP
  from Chrome through Credential Manager on Android.
- **In person:** ISO/IEC 18013-5 over BLE, as the holder or the
  reader.

One principle governs the split: **Go owns the protocols and the
wallet's orchestration; the native app owns platform capabilities and
user interaction.** Go decides what an issuer or verifier is asking for
and builds the protocol messages; the app decides whether the holder
agrees, and holds the keys.

## Layers

```
┌──────────────────────────────────────────────────────────────┐
│ iOS app (Swift)                                              │
│ UI, consent, Face ID / Touch ID, Secure Enclave, Keychain,   │
│ ASWebAuthenticationSession, Universal Links, app lifecycle   │
└──────────────────────────────┬───────────────────────────────┘
                gomobile ABI: primitives, []byte, JSON, small
                callback interfaces — versioned
┌──────────────────────────────▼───────────────────────────────┐
│ mobile/  (separate Go module)                                │
│ Thin façade: JSON in/out, callback adapters, error codes     │
└──────────────────────────────┬───────────────────────────────┘
                      native Go API
┌──────────────────────────────▼───────────────────────────────┐
│ walletflow  (new package in this module)                     │
│ Session-oriented wallet orchestration: issuance and          │
│ presentation sessions; interfaces for keys, credential       │
│ storage, the Wallet Provider and HTTP                        │
└──────────────────────────────┬───────────────────────────────┘
┌──────────────────────────────▼───────────────────────────────┐
│ OID4VCgo core (wallet, credential, dcql, oid4vpmdoc, …) and  │
│ FAPIgo (client: PAR, PKCE, DPoP, Wallet Attestation)         │
└──────────────────────────────────────────────────────────────┘
```

- **`walletflow`** is pure Go and fully testable end to end against
  this repo's own issuer and verifier. It starts as the orchestration
  `examples/passport-vdc/walletapp` already proves (offer resolution,
  PAR, the pre-authorized code with a PIN, deferred polling,
  notifications, received-credential checks, DCQL matching,
  presentation), generalised behind interfaces, and the demo wallets
  move onto it so it stays exercised.
- **`mobile/`** is its own Go module, like `examples/`, so
  `golang.org/x/mobile` never enters this module's `go.mod`, and its
  ABI is versioned separately. It translates between JSON/primitives and
  `walletflow`'s Go types and holds no protocol logic. It's excluded
  from this module's releases (`cliff.toml`, `.gitlab/scripts/release-prep.sh`).
- **`mobile/ios`** holds the Swift package wrapping the XCFramework, and
  a demo app.
- **`mobile/android`** holds the Kotlin library wrapping the AAR, and
  a demo app.

## The gomobile boundary

The ABI is a public, versioned API of its own, deliberately narrow:

- **Types:** `string`, `bool`, integers, `[]byte`, a few exported
  objects, and small callback interfaces the app implements. No maps,
  slices of structs, generics, `context`, channels or Go-specific error
  types.
- **Rich data is JSON**, in a versioned envelope, so the boundary stays
  stable as `walletflow` evolves.
- **Errors** cross as a stable code plus a message (and, where useful,
  the protocol error code an issuer or verifier returned), never as Go
  error types.
- **Calls block.** Swift calls Go from background tasks, never the main
  thread. Go's callbacks into Swift (to sign, or to read the store) run
  on that same background thread, so a Face ID prompt during `Sign`
  simply blocks the goroutine waiting for it.
- **Cancellation** is explicit: each session has `Cancel()`, since no
  `context` crosses the boundary.
- **Panics stay in Go.** Every exported call recovers a Go panic: an
  operation reports `internal`, a call without an error returns its
  documented failure value (ABI.md, "Error codes"), and the handle is
  failed either way. gomobile's generated proxies don't recover, so a
  panic that escaped would end the host process.

## Sessions

Flows are multi-step and wait on the holder, so both are sessions the
app advances:

```
Wallet
 ├── StartIssuance(offer) → IssuanceSession
 │      Offer()                 what's offered, by whom
 │      Next()                  NeedsAuthorization(url) | NeedsPIN(tx_code) | Done
 │      Authorized(callback) / SubmitPIN(pin)
 │      Result()                received credentials, and any deferred ones
 │      Cancel()
 └── StartPresentation(request) → PresentationSession
        Request()               verifier, purpose, what's asked
        Queries()               each query, its matching credentials, credential sets
        Preview(selection)      what the app's chosen selection would disclose
        Respond(selection) / Decline()
        Result()                sent, and where to send the browser
        Cancel()
```

- **Authorization** goes through the issuer's pages: the session hands
  the app an authorization URL, and the app returns the redirect it
  collects (`ASWebAuthenticationSession` or a Universal Link).
- **Suspension:** an authorization in progress is kept in the wallet's
  `AuthorizationStore`, which backs FAPIgo's client `SessionStore`, so
  the redirect can complete it after the app is killed
  (`ResumeIssuance`; see Phase 7 below).

Presentation is protocol-neutral inside `walletflow`: an adapter turns an
OID4VP request (`wallet.ParseAuthorizationRequestContext`) or a DC API request
(`wallet.ParseDCAPIRequestDataContext`, which yields the same
`AuthorizationRequest` with `Origin` set) into one presentation request:
DCQL query, nonce, audience (client_id or origin) and response
encryption key.

## Platform keys

Every wallet-side signing operation in OID4VCgo already takes a
`crypto.Signer`, and passes it a SHA-256 digest expecting a DER ECDSA
signature back — exactly what the Secure Enclave's
`ecdsaSignatureDigestX962SHA256` returns. So a platform key is a Go
`crypto.Signer` whose `Sign` calls Swift: the private key never crosses
the boundary. FAPIgo's client signs DPoP proofs and Wallet Attestation
PoPs through `keys.KeyManager`; the mobile layer provides one backed by
the same bridge.

The bridge (conceptually):

```
PlatformKeys (implemented in Swift)
  NewKey(purpose, requireUserPresence) → key ID, public key (JWK)
  PublicKey(keyID)                     → JWK
  Sign(keyID, digest)                  → DER signature
  Delete(keyID)
```

### Key inventory

| Key | Lifetime | Owner | User authentication |
|---|---|---|---|
| Wallet instance key: the Wallet Attestation's `cnf`, signs PoPs at PAR and the token endpoint | per issuance | Secure Enclave | none |
| DPoP key | per issuance | Secure Enclave | none |
| Holder binding keys: a credential's `cnf` / mdoc `DeviceKey`, signing the Key Binding JWT or DeviceAuth when presenting, and the Credential Request's jwt proof when receiving or refreshing | per credential copy | Secure Enclave | by default for every signature; the demos ask in the app before each presentation instead |
| Credential response decryption key | per request | Go, ephemeral | — |
| OID4VP response encryption (ECDH-ES to the verifier) | per response | Go, ephemeral | — |
| Verification, hashing, JOSE/COSE, DCQL, mdoc transcripts | — | Go | — |

The instance key, with its Wallet Attestation, and the DPoP key are new
for each issuance and deleted when it ends, so issuers can't link one
holder's issuances by them. The exception is a DPoP key that a pending
deferred credential polls with: it's kept until the last such credential
from its issuance is settled. Holder keys sign at issuance too: each
copy's key signs its own jwt proof, or the first copy's key signs one
jwt proof carrying a key attestation of them all; with the
`attestation` proof type none signs. A holder key requiring user
presence therefore asks at issuance and at every refresh, once per
copy with plain jwt proofs (again if the issuer refuses the nonce: the
retry uses new holder keys), which is why the demos turn it off and ask
the holder themselves before each presentation (see the Phase 4
findings and Phase 8's Android Keystore key store findings).

### Attestations

HAIP needs two attestations from a **Wallet Provider** backend, neither
of which the wallet can produce itself:

- a **Wallet Attestation** over the instance key (§4.4.1), authenticating
  the wallet at PAR and the token endpoint;
- **Key Attestations** over holder keys (§4.5.1), proving at the
  Credential Endpoint that they live in secure hardware.

A real Wallet Provider attests only after checking platform evidence
(App Attest on iOS, Key Attestation on Android). During development the
SDK uses the passport-vdc demo's Wallet Provider service, which
verifies the Android demo's key attestation chains (below) and attests
a key sent without one unchecked.

#### Platform evidence for keys

**Android** carries the evidence a Key Attestation needs. Before the
wallet makes an instance or holder key, the Kotlin library asks the
app's `WalletProvider.attestationChallenge(purpose)` for a challenge
from the provider's backend; `AndroidKeystoreKeyStore` makes the key
over it (`setAttestationChallenge`), so Android Keystore certifies the
key's public key, the challenge, its security level (StrongBox or the
TEE), its authorizations, the device's boot state and the app that made
it, in a chain to a Google root (`KeyStore.getCertificateChain`). The
key then reaches the provider's attestation call as `KeyEvidence`: its
JWK, its Keystore key ID and that chain. The provider's backend
verifies the chain before attesting; the Kotlin guide's Going to
production lists the checks. This all happens in Kotlin: Go's
`KeyStore.CreateKey` and `WalletProvider` calls are unchanged, and the
adapter matches the JWKs Go hands the provider to the keys it made.
A challenge the provider can't be reached for fails key creation as
`network`. A key is attested once, when it's made: a later attestation
of the same key (the instance key, at a refresh) brings the same chain,
and the provider recognises a key it verified before.

For a provider built with `walletprovider`, the Kotlin library has a
client: `HttpWalletProvider` speaks its protocol, version 1
([WALLET_PROVIDER.md](WALLET_PROVIDER.md)), with `android-key`
evidence. The installation registers once, at its first Wallet
Attestation: a registration key made over a `registration` challenge,
in a `KeyStore` of its own (`HttpWalletProvider.registrationKeyStore()`,
Android Keystore under an alias prefix the wallet's keys don't share,
so `Wallet.sweepOrphanedKeys` never deletes it; made as a
`KeyPurpose.INSTANCE` key, which signs without the holder), sent to
`POST /v1/instances` with its chain. The instance ID and the key's ID
are kept in an `InstanceRegistry` (by default a file in
`noBackupFilesDir`); a registration whose key is gone is forgotten, and
the next Wallet Attestation registers again with a new key, as it does
after `instance_revoked` (which also deletes the key) or once more after
a `409 instance_key_registered` at registration. On
`registration_expired` (the registration's chain no longer passes the
provider's recheck for a reason fresh evidence fixes: a certificate
past its validity period, which Remote Key Provisioning's short-lived
ones soon are) it forgets the registration and deletes its key as on
`instance_revoked`, registers again and sends the Wallet Attestation
request once more, and no more: refused again, it fails. A Key
Attestation refused so isn't asked again, since its instance key is
the old registration's (`unknown_instance_key` to a new one). The registration key
signs every later request (`KeyStore.sign`'s DER signature becomes the
JWS's r || s). Each issuance's instance key goes as `instance_key`: with
its chain and the `instance` challenge whose bytes are in its
attestation certificate while the client remembers that challenge
(unexpired, in memory), which the provider needs the first time and
ignores once it has recorded the key; without them afterwards, at a
refresh. Tracking which keys the provider recorded isn't needed, since
it ignores the evidence for those. A Key Attestation names
`KeyAttestationRequest.instanceKey` as `instance_key`. The holder keys
of a batch share one `holder` challenge, handed out again until a Key
Attestation uses it or it's within a minute of expiring. Refusals reach
the app as `platform` errors naming the protocol's code; a provider
that can't answer (HTTP 5xx or 429), or a challenge that expired before
it was used (`invalid_challenge`), as `network`. The Kotlin library
then never sends a challenge keys were made over again: holder keys
made over it are refused as `platform` without a request, and an
instance key goes alone, attested if the provider recorded it, refused
(`evidence_required`) if not, so a retry makes new keys. A refresh whose
instance key the provider no longer attests — its own evidence expired
(`instance_key_expired`), or recorded for an instance that expired
(`registration_expired`), was revoked, or that the app lost the
registration of (`instance_key_registered`, once it registered again),
or that the provider has no record of (`unknown_instance_key`: deleted
after its retention, or never recorded for the instance the app now is)
— is reported as `reissue_required`, and its refresh grant and instance
key are deleted: Go recognises those four codes in the
`[refused:code]` marker (`walletprovider.CodeError`), as it does a
`walletprovider.Client` refusal with `errors.Is`, and walletflow's
refresh stops there, since only receiving the credential again, with a
new instance key, helps. That holds whether the refusal comes at the
refresh's Wallet Attestation or, after that passed, at the Key
Attestation of its new holder keys, which names the same instance key
(the provider rechecks the key's evidence there too). Before, it was
`platform`, and every later refresh asked the provider again and failed
alike. A new issuance's Key Attestation refused so stays `platform`,
and walletflow deletes nothing: the instance key is the issuance's own,
and the next issuance makes another, after the native provider, which
forgot its registration on `registration_expired`, registers again. Its JVM
tests run it against a fake provider checking each request as the Go
handler does; it was also run against the Go handler itself
(`walletprovider.Provider.Handler` over HTTP, with an `android-key`
verifier checking the challenge's and each key's bytes are in the fake
chain the JVM key store makes), since real Key Attestation chains need
a device. The ABI is unchanged: it's a `WalletProvider` like any other.

**iOS** can't give that evidence. App Attest attests the app instance,
with an App Attest key of its own that the app can't use for anything
else: it says nothing about where the wallet's Secure Enclave keys
live, and the Secure Enclave has no attestation of its own keys that a
third party can verify. A Wallet Provider can tie an App Attest
assertion to the keys it's asked to attest (by asserting over their
JWKs), proving a genuine app sent them, but must take the app's word
that they're in the Secure Enclave. So iOS's `key_storage` claims rest
on the app's integrity, not on hardware evidence; the Swift guide says
so.

The Swift library's `HttpWalletProvider` is that client, with
`apple-app-attest` evidence (WALLET_PROVIDER.md's client data). It
registers once, at the first Wallet Attestation: a Secure Enclave
registration key under a Keychain tag prefix of its own
(`HttpWalletProvider.registrationKeyStore()`, so
`Wallet.sweepOrphanedKeys` never deletes it) and an App Attest key,
attested over the client data naming the registration key; the
`InstanceRegistry` (by default a file in Application Support, excluded
from backups) keeps the instance ID and both keys' IDs. The Swift
`WalletProvider` protocol hands it JWKs only — no attestation chains,
and no challenge at key creation, since an assertion can be made over a
key that already exists — so no ABI change was needed. A new instance
key's Wallet Attestation carries an assertion over a fresh `instance`
challenge and the key; a key the provider recorded in this process goes
alone, and is asserted again on `evidence_required` (the provider's
retention deleted it). A Key Attestation carries one assertion over a
`holder` challenge and every holder key. Assertions are serialised,
each sent before the next is made, as the provider takes only a larger
counter than the last — by every provider over the same
`FileInstanceRegistry` file in the process, not just one, since the
demo rebuilds its wallet (and provider) when the holder changes the
copy policy. `DCError.invalidKey` (the App Attest key gone:
restored or reinstalled) registers the installation again for a Wallet
Attestation, forgetting only the registration whose key failed, and
forgets the registration for a Key Attestation, whose
instance key is the lost instance's; `registration_expired` is handled
the same way, as on Android, though App Attest's evidence isn't judged
for expiry today; `serverUnavailable` is `network`,
and the App Attest key it left unregistered is attested again by the
next registration, as Apple asks. The provider registers an App Attest
key once (`409 instance_key_registered` for another instance, on its
key ID): a registration whose answer was lost, tried again with the
kept key, is refused, and registers again with new keys.
A registration key is deleted when its registration fails, and before
a revoked registration is forgotten, so a failure leaves no key a
registry doesn't name; the keys a registration the app quit in the
middle of left, or a reinstall (which keeps Keychain items but not the
registry file), are deleted by
`HttpWalletProvider.sweepOrphanedRegistrationKeys()`, which the app
calls at launch. It isn't automatic: it deletes every key in its store
but its registration's, and every provider made with
`registrationKeyStore()` shares that store, so it's safe only with one
Wallet Provider, or with each provider's keys under a prefix of its
own. It refuses a store whose prefix is, covers or falls under the
key store's of a `Wallet` made with a provider over the same registry,
which tells the provider its prefix; the wallet's sweep refuses a
store overlapping the registration key store's of any provider made
over that registry, which each provider records when it's made, or
the default registration prefix. The Kotlin client has the same
calls.
Where `DCAppAttestService.isSupported` is false — the Simulator — it
refuses to register, in development too. Its tests run it against a
fake provider and a fake App Attest, and check its client data against
the Go package's test vectors; a real attestation needs a device.

## Credential storage

A credential store the app implements, from the first release:

```
CredentialStore (implemented in Swift)
  Put(id, credential, metadataJSON)
  Get(id) / List() / Delete(id)
```

Credentials carry personal data, so on iOS they belong under Data
Protection or the Keychain, which only the app can apply. Each stored
credential records its holder key's ID; the key itself stays in the
Secure Enclave.

## Networking

Go makes the HTTPS calls (PAR, token, nonce, Credential and Deferred
Credential Endpoints, request URIs, responses), so protocol state stays
together. It sits behind `walletflow`'s HTTP interface, so a native
transport can replace it if iOS needs one. Go on iOS verifies TLS with
the platform's verifier, against the system trust store (confirmed in
the Phase 1 spike: expired, self-signed and untrusted-root certificates
are refused with Security framework errors). Still to check: behaviour
with proxies and VPNs. App Transport Security doesn't apply to Go's
networking.

**Certificate pinning** (`tls_pins`; Swift and Kotlin `tlsPins`): an
app pins hosts to public keys, base64 SHA-256 digests of the
SubjectPublicKeyInfo. The check runs in Go, as each handshake's
`VerifyConnection` (FAPIgo's `fapihttp.TransportConfig.VerifyConnection`),
over the chains that verified, so a pin only adds to verification. A
mismatch fails before the request is sent, as `tls_pin`.

- **Coverage.** Go applies the pins to protocol requests to issuers,
  authorization servers and verifiers, and to status fetches. The CA CRL
  refresh has a separate HTTP client and verifies the CA's CRL signature.
  For native Wallet Provider requests the app pins the provider using
  the platform configuration, `NSPinnedDomains` on iOS, which `URLSession`
  follows, and a network security configuration's `<pin-set>` on
  Android, which `HttpURLConnection` follows. Until the 2026-11-18
  audit (WPA-3e) the guides told the app to pin "that client"
  (`URLSession` delegate, OkHttp's `CertificatePinner`), which
  `HttpWalletProvider` never exposed. The platforms' own pinning
  doesn't reach Go's requests.
- **Hosts:** a name, or `*.` and a name for one label below it. Not an
  IP address: a handshake to one sends no SNI, so the check has no host
  to look up. Hosts without pins are verified as before.
- **What to pin:** a CA's key (an intermediate's) survives leaf
  renewals; keep a backup pin, since a wrong pin set locks the wallet
  out of that host until an app update.

**Certificate revocation** (`crls` and `revocation`; `SetCRLs` on a
Wallet and a ProximityReader): the trust roles an app names (`issuer`,
`issuer_metadata`, `registrar`, `mdoc_reader`, `verifier`, `status`; a
reader's `issuer` and `status`) check certificate chains against the
CRLs it holds, through `certrevocation.CRLs`.

- **No check fetches a CRL.** A check runs on every credential, request
  and status list, and a slow or unreachable distribution point would
  hold each one up; lists are fetched apart from checks and swapped in
  atomically for the checks that follow, by `SetCRLs` (lists the app
  fetched itself) or `RefreshCRLs`.
- **`RefreshCRLs` fetches; the platform schedules.** Every app needed
  the same code: download each CA's list, keep it current before its
  nextUpdate, refuse a replayed older one. `RefreshCRLs` (on a Wallet
  and a ProximityReader, over one `crlSet` helper) does one pass over
  the configured distribution points with a `certrevocation.Refresher`
  per point, so the hardening is the server side's (public addresses
  only outside development, 1 MiB cap, same-host redirects, signature
  and currency checks, the never-older floor taken from the lists held
  now), and merges what it accepted into the set under the existing
  rule. It runs no loop and starts no goroutine: an app's process is
  suspended in the background, so the Swift and Kotlin libraries leave
  the schedule to BGTaskScheduler and WorkManager, at the result's
  `next_refresh` (Refresher's own rule: halfway to the nextUpdate,
  capped at an hour). The refresher is rebuilt per call with the held
  lists as its floor, so the `crlSet` stays the one source of truth,
  whatever `SetCRLs` did in between.
- **Distribution points are explicit, derivation opt-in.**
  `crl_distribution_points` binds each URL to the CA certificate whose
  list it serves (Refresher's `URLIssuers`): a URL never serves another
  CA's list. `crl_distribution_points_from_roots` derives points only
  from self-signed CA certificates in the roots of roles `revocation`
  names (and `crl_issuers`), each bound to itself: such a CA's own
  CRLDistributionPoints is where it publishes the list covering what it
  issued (an IACA's, ISO/IEC 18013-5 Annex B). An intermediate's point
  names its parent's list, which needs the parent bound, and a point is
  never read from a presented certificate, which would let whoever
  presents one choose where the device connects.
- **Only a verified list is a floor.** The rollback floor compares a
  list with the one held from the same CA's key, and a list is checked
  against its CA's key only when a certificate is, so before
  OID4VCWallet 0.29.0 a list nobody signed could be the floor: a forged
  list with a CA's name and a huge CRL number, from a plain `http`
  point, was taken by `SetCRLs` and refused every genuine list after it,
  across launches through the persisted `crls`. Now a list naming a CA
  the configuration has (`crl_issuers`, a point's issuer, a CA
  certificate in the roots of a role `revocation` names) must verify
  against it — refused by `SetCRLs`, dropped from `crls` at launch —
  and only such lists hold others to the floor. A list from a CA the
  configuration doesn't have, an intermediate met only on chains, is
  still taken (a check verifies it), but can't be a floor: the
  alternative, refusing it, would fail every chain through that CA.
  Within ABI 15: the refusal is new only for forged input.
- **Persistence stays the app's.** The result carries every list held
  as PEM; the app stores it and passes it back as `crls` at launch,
  which also restores the rollback floor. There's no library storage
  hook for it: the CredentialStore holds per-credential records, not
  configuration.
- **Additive within ABI 14:** a new call and optional configuration
  keys, so `ABIVersion` doesn't change.
- **Per role:** a CRL check fails closed for a CA without a current
  list, so a role is named only where its CAs publish lists the app
  fetches. An ecosystem with CRLs for issuers but not Verifiers names
  `issuer` alone.
- **Expiry:** a list is current until its nextUpdate. An app refreshes
  before then (at launch, and on a timer while running); a lapsed list
  refuses until a fresh one arrives, which shows as the role's usual
  refusal (`protocol` for a credential, `untrusted_verifier` for a
  Verifier).
- **Optional field, new call, same ABI:** `crls`, `revocation` and
  `SetCRLs` are additive, so `ABIVersion` stays 12; a wrapper that
  doesn't know them never sends them.
- **Declining is explicit:** outside `development`, a Wallet refuses
  (`invalid_input`) a role whose roots are set unless `revocation` or
  `no_revocation_check` names it, as `walletflow.New` refuses a nil
  Checker for a role in use (`certrevocation.NoCheck{}` to decline) and
  the verifier and issuer refuse one in production. A role left out
  used to check nothing silently. The refusal is a configuration
  `NewWallet` used to take, like the `redirect_uri` forms it refuses,
  not a changed call or JSON shape, so `ABIVersion` stays 12; the
  wrappers ship with the Go library and gain `noRevocationCheck` with
  it. A ProximityReader runs at development assurance unless its
  configuration sets `production`, added within ABI 12 as an opt-in so
  existing reader configurations keep working: with it, each role must
  be in `revocation` or `no_revocation_check`, and `issuer_roots` needs
  `any_issuer_for_any_type` (`issuer_roots_by_doctype` decides which
  IACAs issue which document type). ABI 13, already a breaking version
  (CompareAndSwap), makes production the default, as a Wallet's: the
  `production` key is gone, and `"development": true` opts out,
  relaxing the same checks.

## Phases

| # | Phase | Exit criteria |
|---|---|---|
| 0 ✓ | `walletflow` | Issuance and presentation sessions behind key, store, Wallet Provider and HTTP interfaces; the passport-vdc wallets run on it; their end-to-end tests pass |
| 1 ✓ | gomobile spike | An XCFramework; Swift calls Go and Go calls back into Swift; a JSON envelope; errors and cancellation across the boundary |
| 2 ✓ | Secure Enclave spike | A Swift-generated key signs an ES256 JWS through Go's `crypto.Signer`, verified by OID4VCgo; a platform `KeyManager` for FAPIgo |
| 3 ✓ | ABI foundation | Versioned JSON envelope, error codes and session lifecycle, documented |
| 4 ✓ | OID4VCI slice | HAIP issuance from the iOS demo app against the passport-vdc issuer, with Key Attestations from the Wallet Provider |
| 5 ✓ | Storage | The native credential store, with key references |
| 6 ✓ | OID4VP slice | Request parsing, candidates, consent and presentation from the iOS demo app |
| 7 ✓ | Hardening | Suspension and resumption (deferred credentials, an authorization in progress), cancellation, network failures, issuer and verifier errors, logging without personal data, the demo app's retry and cancel |
| 8 ✓ | Android | The same bridge over Android Keystore, packaged as an AAR, with the demo app and the DC API (below); some checks on a device are open items (Phase 8) |
| 9 ✓ | DC API | A DC API adapter over the presentation engine: `org-iso-mdoc` (MdocPresentation, iOS) and OpenID4VP (`StartDCAPIPresentation`, for Android's Credential Manager) |
| 10 ✓ | Proximity | ISO/IEC 18013-5 device retrieval over BLE in both SDKs: the holder shows a QR code and answers a reader; a reader mode in both demo apps; iPhone ↔ Android in both directions. The SDKs and the demos are done, and two iPhones ran in both directions and both BLE modes (2026-11-12); the runs between an iPhone and an Android phone are open |

### Phase 1 findings

The spike is `mobile/` (the Go package) and `mobile/ios/OID4VCWallet`
(a Swift package wrapping the XCFramework, Swift 6 language mode), built
by `mobile/build-xcframework.sh` and tested by CI on Linux (Go) and
macOS (Swift, against the framework's macOS slice); the same Swift tests
pass on the iOS Simulator.

- **Build:** `gomobile bind -target=ios,iossimulator,macos` makes the
  XCFramework in under a minute; gomobile and gobind are pinned as
  `go.mod` tool directives. Stripped (`-ldflags=-s -w`), the iOS device
  slice is 8.4 MB. The macOS slice's minimum OS comes from
  `MACOSX_DEPLOYMENT_TARGET`, the iOS one from `-iosversion`.
- **Names:** package `mobile` becomes `Mobile…` in Swift. A Go interface
  becomes an Objective-C protocol and class of the same name, so Swift
  sees the protocol as `MobileSignerProtocol`; the Swift package wraps
  everything behind its own names (`OID4VC`, `WalletError`,
  `PlatformSigner`).
- **Calls into Go** return their error through an `NSError`
  out-parameter, which Swift sees as `throws`. Only the error's text
  crosses, so codes travel in it ("[code] message") and the wrapper
  parses them into `WalletError.Code`.
- **Callbacks into Swift:** a Swift class implementing a Go interface is
  called from the Go goroutine's thread; a Swift error it throws reaches
  Go as an `error` carrying the Swift message. A Security framework key
  signing with `.ecdsaSignatureDigestX962SHA256` returns the DER that
  Go's `crypto.Signer` contract expects, so `wallet.GenerateDPoPProof`
  signs with a Swift-held key unchanged; the same call works for a
  Secure Enclave key.
- **Threads:** the wrapper runs each Go call on a global dispatch queue,
  never the caller's; 64 concurrent calls, each calling back into Swift,
  work.
- **Cancellation:** an `Operation` made before the call and passed in;
  Swift Task cancellation calls its `cancel()` through
  `withTaskCancellationHandler`, and the blocked Go call returns a
  `cancelled` error. A timeout works the same way. (A call waiting in a
  callback, such as a holder key's Face ID sheet, waited for it until
  the CallbackCanceller: see
  [Cancelling a callback's wait](#cancelling-a-callbacks-wait-abi-15).)

### Phase 2 findings

The app implements `KeyStore` (create a key for a purpose, return its
public key, sign a digest, delete it), which the `mobile` package turns
into a `walletflow.KeyStore`; the private keys stay in the app.
`KeychainKeyStore` is the Swift implementation, and `CheckKeyStore`
exercises any implementation as the wallet will: for each purpose, a
DPoP proof (`wallet.GenerateDPoPProof`) and a FAPIgo signing request
(`keys.NewKeyManagerFromSigners`, as walletflow's OAuth client signs),
each signature checked, then lookup and deletion.

- **Where it's proven:** Secure Enclave keys on the iOS Simulator (which
  simulates the enclave); Keychain-persisted keys, found again by a new
  store and deleted, on macOS. Neither environment does both: hostless
  Simulator tests have no Keychain (`-34018`, a missing entitlement),
  and a command-line macOS session can't create enclave keys. Persisted
  enclave keys, and the user-presence prompt for holder keys, need a
  signed app on a device: the Phase 4 demo app.
- **Access control:** enclave keys carry `.privateKeyUsage`, holder keys
  `.userPresence` too (`Options.holderUserPresence`), all
  `WhenUnlockedThisDeviceOnly`. On macOS an access control moves a key
  into the data protection keychain, so a key that needs none carries
  none.
- **gomobile and errors in callbacks:** a callback returning `[]byte`
  or only an `error` is a throwing Swift method; one returning a
  `string` is not — its Objective-C form returns a non-null `NSString`,
  which Swift won't import as `throws` — so the app reports failure
  through the `NSError` pointer (`KeychainKeyStore.createKey`). Prefer
  `[]byte` or no result for callbacks that can fail.
- **Naming:** a Go method named `New…` becomes an Objective-C `new…`
  selector, which ARC treats as returning an owned object; the key
  store's method is `CreateKey`.

### Phase 3 findings

The ABI is documented in [mobile/ABI.md](ABI.md) (version 1):
`NewWallet` with a JSON configuration and the app's `KeyStore`,
`CredentialStore` and `WalletProvider`; the issuance and presentation
sessions, each network step taking an `Operation`; eleven error codes.
The Swift package wraps it as `Wallet`, `Issuance` and `Presentation`
with Codable results, async calls and `WalletError`.

- **End to end through the boundary:** `walletflow/walletflowtest` (the
  in-process HAIP issuer, Wallet Provider and Verifier, now public) is
  in a framework built with `-tags mobiletest` as `TestEnv`, so the Swift
  tests run issuance (both grants, deferred approval and denial) and
  presentation (candidates, preview, respond, decline) against a real
  issuer and Verifier, with Go calling back into the Swift key store,
  credential store and Wallet Provider. On the iOS Simulator those runs
  use Secure Enclave keys. A shipped framework is built without the tag.
- **Which gomobile methods throw in Swift:** a method returning an
  object (`StartIssuance`), `[]byte` or nothing is a throwing Swift
  method; one returning a string takes an `NSError` out-parameter, and
  the wrapper turns that into a throw. The generated `MobileWallet`
  initializer drops the error, so the wrapper calls `MobileNewWallet`.
- **Swift 6 concurrency:** the generated session objects are declared
  `@unchecked Sendable`, which they are: gomobile references are
  thread-safe, and walletflow sessions serialize their own steps.
  Four concurrent issuances, each calling back into Swift, work.
- **Still open:** the app's `WalletProvider` callback runs on Go's
  thread, so it may block on its backend; an async provider would need
  the call split in two. Credential claims for display, and session
  persistence across app suspension, belong to Phases 5 and 7.

### Phase 4 findings

`mobile/ios/DemoWallet` is the demo wallet app: SwiftUI, its project
generated by XcodeGen. It opens `openid-credential-offer://` links, uses
Secure Enclave keys in the Keychain, gets Wallet and Key Attestations
from a Wallet Provider over HTTPS (the passport-vdc demo's API), and
keeps credentials in a data-protected file store.

- **Both grants, end to end in the app on the Simulator,** driven by a UI
  test against `mobile/cmd/testservices`. That command serves
  walletflowtest's issuer and Verifier and a Wallet Provider over HTTPS,
  and the Simulator is made to trust its certificate.
  - Authorization code: PAR, the issuer's page in an ephemeral
    `ASWebAuthenticationSession` (no "wants to sign in" prompt), the
    redirect back to the app, a DPoP-bound token, two credentials.
  - Pre-authorized code: the PIN typed in the app.

  `run-passport-vdc.sh` runs the app against the passport-vdc demo.
- **Native-app redirect URIs:** the app's redirect is a private-use
  scheme (RFC 8252 §7.1). fapigo/server accepted only `https`, and
  loopback `http` in development, though FAPI 2.0 forbids only
  non-loopback `http`. Raised with FAPIgo, which added
  `storage.ApplicationTypeNative`: a client registered as native may use
  private-use scheme and loopback redirects, in production too. The
  wallet registrations in walletflowtest and the passport-vdc demo are
  native.
- **Simulator limits:** it can't create a Secure Enclave key requiring
  user presence (OSStatus -25293), so the app requires it of holder keys
  only on a device. Persisted enclave keys work there, in an app.
- **On a device** (first run 2026-10-04, against the passport-vdc demo
  through a tunnel, `run-device.sh`): receiving and presenting work, with
  Secure Enclave holder keys requiring user presence. Face ID needs the
  app's `NSFaceIDUsageDescription`: without it, iOS asks for the
  passcode instead.
- **User presence on the key asks at issuance too** (2026-10-29): once
  the passport-vdc issuer took only jwt proofs carrying the key
  attestation, the holder key signed each Credential Request's proof,
  so receiving asked for Face ID once per Credential Request, and so
  did refreshing used-up copies in the background, where the holder
  expects nothing. The demo now makes holder keys without user
  presence and asks for Face ID or the passcode itself
  (`LAContext.evaluatePolicy`) before each presentation: in the app,
  in person and in the document provider extension. The app enforces
  that check, not the Secure Enclave. `holderUserPresence` stays on by
  default in the library, with the trade-off documented.
- **SwiftUI and XCUITest:** the offer sheet must not treat its dismissal
  as cancelling a receive in progress, because the authorization session
  presents over it. A `Section`'s accessibility identifier overrides its
  rows'.

### Phase 5 findings

- **The native store:** `FileCredentialStore` in the Swift package keeps
  one file per credential record, written with complete data protection
  (readable only while the device is unlocked). The store's directory is
  excluded from backups: a credential is useless without its holder key,
  which stays in this device's Secure Enclave. Both settings are
  options. Records are opaque JSON the app needn't read. IDs are checked
  before they name a file.
- **Key references:** each record names its holder key. A credential
  summary says whether the key store still holds it
  (`holder_key_present`), so an app can flag credentials it can no
  longer present, such as ones restored without their keys.
- **Claims for display:** walletflow keeps the claims it checked on
  receipt (`StoredCredential.Claims`), and `Wallet.Credential(id)`
  returns them. An mdoc's decoded CBOR is made JSON-safe: byte strings
  in base64, dates as their text. The demo app shows them.
- **Encryption at rest beyond data protection** isn't needed on iOS: the
  file protection class does it, keyed to the passcode. An Android store
  (Phase 8) needs its own answer.

### Phase 6 progress

The demo app presents. For an `openid4vp://` request it shows the
Verifier, the credentials that can answer each of its queries (the
first preselected), and exactly which claims sharing them discloses,
previewed as the holder changes the selection. Then it shares them, or
declines. When the Verifier returns a redirect, the app opens it.

- **On the Simulator, end to end:** the UI tests have a received SD-JWT
  VC shared in answer to the test Verifier's request, which then holds
  `family_name`, and an unanswerable request declined, which the
  Verifier records as `access_denied`. The holder key signs in the
  Secure Enclave.
- **Still on a device:** the Face ID or passcode prompt when holder keys
  sign. The Simulator can't make a holder key that requires it.
  Reaching the passport-vdc demo from a phone needs it served on a
  public URL: its services listen on loopback only, its certificate names
  loopback only, and the wallet's fetcher refuses private-network
  addresses.
- **Deferred credentials:** the app polls a deferred credential at the
  issuer's interval, with a Check again button. Since Phase 7 the wallet
  keeps it, so it survives the app quitting (below).
- **XCUITest:** opening a custom-scheme link from a test asks for
  confirmation, so the tests launch the app with the link instead.
- **QR codes and portraits:** the app scans QR codes live with
  VisionKit's `DataScannerViewController` where the device supports it,
  and from a photo or screenshot anywhere. It decodes those with Core
  Image's detector: Vision's barcode detector can't run on an Intel Mac's
  Simulator. Image claims (an SD-JWT VC's `picture` data URL, an mdoc's
  `portrait` bytes) show as images.

### Swift SDK shape (after the 2026-10-03 review)

- **Idiomatic callbacks:** an app implements the package's own
  `KeyStore`, `CredentialStore` and `WalletProvider` protocols: throwing,
  non-optional, with a `KeyPurpose` enum and nil for "none". Internal
  adapters bridge them to gomobile's Objective-C protocols, so the
  `NSError`-pointer special case for string results is gone from the
  app's view.
- **An async Wallet Provider:** `WalletProvider` is `async`. Go calls
  it on its own thread and waits, and the adapter bridges the two. That's
  safe because no Go call is made on the main thread.
- **Structured errors (ABI version 2):** errors carry the remote party's
  OAuth code, `[protocol:invalid_grant]` for a wrong PIN, checked to be a
  plain token. `WalletError` adds `protocolError`, `isRetryable` (network
  failures, a wrong PIN, `temporarily_unavailable`, `slow_down`) and a
  user-facing `localizedDescription`. A malformed result from Go is a
  `WalletError` too.
- **Separate test build:** `build/test/` (with `TestEnv`) and
  `build/release/` are built apart. The package links the test build
  only with `OID4VC_TEST_FRAMEWORK=1`, and `OID4VC.isTestBuild` lets an
  app refuse it.
- **Orphaned keys:** `KeychainKeyStore` labels each key with its purpose
  and can list and sweep the keys under its tag prefix.
  `Wallet.sweepOrphanedKeys(in:)`, at launch, keeps the keys the
  credentials are bound to (`HolderKeyIDs`) and deletes the rest. An
  `Issuance` dropped without `close()` closes itself.
- **Distribution:** the Swift module is `OID4VCWallet`, since it's
  the wallet side. The reader's side of in-person presentation
  (`ProximityReader`, Phase 10) later joined it, so an app can be
  either. SwiftPM fetches a package only from a `Package.swift` at the
  root of a git repository, so integrators get it from
  [OID4VCgo-wallet-swift](https://github.com/IDFoundry/OID4VCgo-wallet-swift).
  That repository is publish-only. Development, the tests (which need
  the test build of the same commit's Go code) and the demo app stay
  here. `wallet-swift-release.yml` publishes a version: it builds the
  release framework, attaches it to the release as
  `Mobile.xcframework.zip`, and commits the sources and a
  `Package.swift` naming that asset by URL and checksum
  (`binaryTarget(url:checksum:)`). The Swift package's versions are
  its own, apart from the Go module's.

## Decisions

Taken 2026-10-02:

1. **Layout:** `walletflow` in this module; `mobile/` a separate Go
   module; `mobile/ios` for the Swift package and demo app.
2. **DPoP key:** held in the Secure Enclave, like the instance key;
   both are per issuance.
3. **Storage:** the app's native credential store from the first
   release.
4. **Wallet Provider:** the passport-vdc demo service during
   development; platform-evidence attestation later.
5. **This document** lives in the repository, next to `ARCHITECTURE.md`.

### Phase 7: deferred credentials survive the app quitting

Polling a deferred credential needs the issuance's access token and the
DPoP key that token is bound to, and nothing else from the issuance. So
that state is what's persisted:

- **Format:** walletflow's `PendingDeferred`, with the ID, the
  credential issuer, the configuration, the transaction ID, the access
  token and its expiry when known, the DPoP and holder key IDs, the
  interval, and when it was deferred. A `DeferredStore` keeps them, and
  `walletflow.Dependencies.Deferred` defaults to one in memory.
- **Where:** on mobile, in the app's own `CredentialStore`, as a record
  marked `"kind": "deferred"` under the ID `deferred-<id>`. It's under
  the same data protection as the credentials (complete protection,
  excluded from backups, with `FileCredentialStore`), and an app
  implements no new protocol. The access token is bound to a DPoP key
  that never leaves the Secure Enclave, so a copy of the record alone
  can't poll.
- **Lifecycle:**
  - `RequestCredentials` stores each deferred credential.
  - `Issuance.Close` keeps the DPoP key while a pending credential
    polls with it.
  - `Wallet.Deferred` lists the pending ones after a relaunch, making
    no network calls. The first poll fetches the issuer's metadata
    again and makes fresh encryption keys.
  - A credential that's issued, denied, refused by the wallet's checks,
    or abandoned (`AbandonDeferred`) leaves the store, with its keys.
  - The launch key sweep keeps a pending credential's keys
    (`KeysInUse`).
- **Limits:**
  - An access token that has expired can't poll. The wallet reports
    the expiry when the issuer gave one, and the credential can then
    only be abandoned. Refresh tokens would lift this, if an issuer
    gives them.

### Phase 7: an authorization survives the app being killed

If iOS kills the app while the holder is at the issuer's pages, the
in-memory issuance goes with it. A redirect that reaches the relaunched
app could then complete nothing. This happens when the flow leaves the
authentication session, through an eID or banking app, say.

- **FAPIgo's extension point:** FAPIgo has no sealed sessions. Its
  client keeps an authorization's state (the PKCE verifier, nonce,
  issuer and redirect URI) in a `SessionStore` the caller provides,
  keyed by the `state` parameter. walletflow implements that store over
  its own `AuthorizationStore`. Each record also holds what rebuilding
  the issuance needs: the resolved offer, the authorization server, and
  the instance and DPoP key IDs.
- **Where:** on mobile, it's the app's `CredentialStore` again: a
  `"kind": "authorization"` record under `authorization-<SHA-256 of
  state>`. The PKCE verifier is no use without the DPoP key the code is
  bound to and the instance key the client authenticates with, both in
  the Secure Enclave.
- **Resuming:** `Wallet.ResumeIssuance(redirect)` finds the record by
  the redirect's `state`. It fetches the issuer's metadata again, loads
  the same keys, gets a fresh Wallet Attestation, and completes the
  authorization. A record is consumed once, under a lock, and expires
  with the session: 5 minutes, about what the issuer allows on its
  side. A redirect that matches nothing, is replayed or has expired is
  `not_found`. The launch key sweep keeps an
  unexpired authorization's keys and forgets expired ones.
- **No session handle needed:** the client a resumed issuance builds
  sets FAPIgo's `Config.CallbackBinding` to
  `CallbackBindingDeviceLocalStore`, so FAPIgo takes the session from
  the callback itself (from the verified signed response, under Message
  Signing). Resuming doesn't depend on the handle being the `state`.
  Every other issuance holds its handle and keeps the default binding.
  Under production assurance FAPIgo (from v0.61.0) takes that binding
  only for a native app's redirect URI — a private-use URI scheme or
  loopback http — so resuming would fail for an https Universal Link or
  App Link redirect, which `walletflow.New` (and so `NewWallet`)
  therefore refuses outside development.
  RFC 9700 §4.7's binding of the session to the user agent holds by
  construction: nothing else writes the app's store, so an attacker's
  session is never in it. walletflow finds its own record by the
  redirect's `state` query parameter, which is enough since it doesn't
  use Message Signing.
- **Production assurance:** FAPIgo's production checks need this store
  to be durable. walletflow at production assurance also needs a
  KeyStore that declares durable custody, and `crypto/rand.Reader`
  itself. Until this change, an issuance couldn't build its OAuth client
  without `development`. The app's stores declare durability
  (`isDurable`): `KeychainKeyStore` when persistent, and
  `FileCredentialStore`.
- **Not covered:** an app killed after the token response and before
  the credential request loses the access token.

### Phase 7: errors fit for logs

The wallet logs nothing itself: there's no logging in walletflow, the
wallet package, the mobile layer, the Swift package or FAPIgo's client.
What reaches an app's logs is the errors it gets. Every error crossing
the gomobile boundary is cleaned in one place, `classify`:

- **Remote text:** a remote party's own text (`error_description`, a
  FAPIgo error built from a whole error body) is replaced by fixed text
  naming who refused, with the HTTP status. The OAuth error code, checked
  to be a plain token, is the `detail`.
- **URLs:** network errors drop their URL, which can carry a
  `request_uri`, a pre-authorized code or a `response_code`. Any other
  URL in a message is cut to its scheme and host, and a URI without
  `//` (`mailto:`, `urn:`, `data:`, an `openid4vp:` link, an app's
  redirect with its `code`) to its scheme; a host and port, an IPv6
  address and a bracketed `[code:detail]` aren't URIs, and are kept.
- **Control characters and length:** control characters and line and
  paragraph separators become spaces and invisible format characters
  are dropped, so a message can't forge log lines, and it's capped at
  300 characters.
- **Timeouts:** they're `network` (retryable), no longer `cancelled`.
  HTTP 5xx and 429 are `unavailable`, retryable later, and
  `invalid_nonce` is retryable too.
- **Swift:** a decoding failure names only the coding path, never the
  decoder's text, which can quote a value.

The credential's claims, the PIN, tokens and codes were never in an
error message.

### Phase 7: cancellation, failures and retries

Each step either can be retried safely, or says it can't:

- **Authorization:** the redirect is used up once its `state` matches,
  whatever fails after it, the token request say. The issuance then
  goes back to `BeginAuthorization`, with the same keys, rather than
  getting stuck.
- **Credentials:** one credential the issuer refuses for good (an HTTP
  4xx other than a stale nonce, token or DPoP proof), or that fails the
  wallet's checks, is reported in `failed` and doesn't block the rest. A
  retry requests only what's still outstanding.
- **Deferred credentials:** a credential the issuer has handed over is
  kept until the wallet has stored it. If storing fails, the next poll
  stores it without asking the issuer again, which wouldn't hand it over
  twice.
- **Presentation:**
  - A Respond that failed in transit, or got a Verifier's server error,
    may have arrived. It's `delivery_unknown` and isn't sent again,
    since a second response with the same nonce could present twice.
  - A Decline that failed in transit is sent again, as is.
- **Cancellation:**
  - It reaches every HTTP request, through the Operation's context. A
    Wallet Provider callback still waiting on the network no longer
    holds up a cancelled call. (A callback's own wait came later:
    [Cancelling a callback's wait](#cancelling-a-callbacks-wait-abi-15).)
  - Clean-up (deleting a key, settling a deferred credential) runs even
    when the call was cancelled.
  - A provider's `URLError` is a network failure, not a platform one.

The demo app shows the pattern:
- A failure `isRetryable` says may pass (the network, a wrong PIN)
  keeps the offer open with the error and a Try again button. A retry
  after the token only requests the credentials.
- Cancel cancels the receive in progress, then closes the issuance.
- Closing the issuer's page leaves the offer as it was.
- A deferred credential whose poll fails retryably keeps being polled,
  less often.
- Anything deferred before a failure is picked up at once.

The protocol can't make some steps idempotent. A lost token or
credential response leaves the issuer to decide whether a retry is
refused (`invalid_grant`) or issues again.

### After Phase 7: display, expiry and status

What a wallet's UI needs to show a credential, from the SDK:

- **Display metadata** (OpenID4VCI 1.0 §12.2.4):
  - **What:** the issuer's name and logo, and each credential's name,
    description, logo and colours.
  - **Where:** in offers, and kept with each credential when it's
    received.
  - **Language:** chosen by the holder's `locales`: an exact match, then
    the same language, then the issuer's entry without a locale.
  - **Logos:** only an https URL or a `data:` image is passed on, since
    an `http`, `javascript:` or custom-scheme logo would be the app's
    to refuse. An https URL naming an IP address, a single-label host
    (`router`) or a name under `localhost`, `local`, `home.arpa`,
    `internal` or `lan` is dropped too: an offer's QR code would
    otherwise make the phone request hosts on its own network. So is
    one whose host isn't ASCII in its last label: an image loader maps
    such a host (IDNA, UTS #46) before resolving it, and full-width or
    other compatibility forms of digits, letters and full stops can
    spell `127.0.0.1` or `printer.local`; an issuer writes an
    internationalized name in its A-labels (`xn--…`). A public name
    whose DNS answers a private address isn't caught; the app's image
    loader is the place to refuse that. A static SVG `data:` logo is
    rendered to a PNG `data:` URI in Go, within bounds on its geometry
    relative to its viewBox and a one-second drawing budget (ABI.md's
    `display`), since the rasterizer's work grows with the drawn
    length, not the file's size; one outside them is dropped. The app
    loads logos itself; Go fetches none. Loading one tells whoever serves it that
    the holder is looking, so fetch it once, when the holder accepts
    the credential rather than on the offer's preview, and keep it,
    rather than on every screen that shows it. The demo apps do this
    in their `LogoStore`: each refuses a redirect and, outside
    development, a host that resolves to a loopback, private or
    link-local address (checked before connecting, so a DNS answer
    that changes in between isn't caught), keeps at most 512 KiB and
    4096 pixels a side, and decodes each logo off the main thread at
    the size it's shown, never at its own: a small file can decode to
    hundreds of megabytes. A portrait or other image claim is the
    issuer's choice of image as well, and they decode it the same way
    (`BoundedImages`).
- **Expiry:** an SD-JWT VC's `exp`, or an mdoc's
  `validityInfo.validUntil`, is kept as `valid_until`.
- **Revocation status:**
  - Each credential's Token Status List reference is kept.
  - `CheckStatus` fetches the list, checks it's signed by a certificate
    chaining to the issuer roots, and records the status with the time
    it was checked.
  - One list covers many credentials, so fetching it doesn't tell the
    issuer which credential, or whose, was checked.
  - The demo app checks every credential at launch, quietly, and on
    demand from a credential's page. Its cards show the issuer's colours
    and logo, the expiry, and a revocation.

### Batch issuance and unlinkability

A credential presented twice is the same signature and the same key,
so two Verifiers, or one Verifier twice, can link the presentations. An
issuer offering batches (OID4VCI 1.0 `batch_credential_issuance`) issues
several copies with the same claims, each bound to its own key.
SD-JWT copies also have their own salts, and mdoc copies their own
MSOs.

- **Requesting a batch:**
  - The wallet asks for `Config.BatchSize` copies (5 by default, capped
    at the issuer's `batch_size`).
  - It creates one holder key per copy, and has the Wallet Provider
    attest them all in one Key Attestation, sent alone or in one jwt
    proof (OpenID4VCI 1.0 Appendix F.1). A provider attests several
    keys together only when platform evidence shows they share one
    storage component, which Android Key Attestation and App Attest
    don't, so from the Swift and Kotlin providers the wallet asks for
    one key and one copy; the Go test environment's provider attests
    batches. The issuer binds one copy to each key.
  - The wallet checks every copy and matches it to its key. One copy
    failing the checks fails the batch.
- **Storing it:** as one credential with `Copies`. The claims are kept
  once, and the first copy also fills the existing single-copy fields,
  so code that reads one credential is unchanged.
- **Presenting:** each presentation uses a copy no Verifier has seen,
  and marks it presented once sent, or once its delivery is unknown.
  When every copy has been presented, one is reused. The app can tell
  from `copies_left`, and the demo warns then.
- **Keys:** a deferred batch keeps every copy's key, deleting a
  credential deletes them all, and the launch sweep keeps them.
- **Not yet:** asking the issuer for fresh copies once they run out,
  which needs a refresh grant.
- **Configuration:** the passport-vdc issuer and the demo's test
  services issue batches of three. The passport-vdc browser and CLI
  wallets ask for one copy, because their file store holds one key per
  credential.

## Phase 8: Android

Decisions taken 2026-10-06 (tracked in [#461](https://github.com/IDFoundry/OID4VCgo/issues/461)):

1. **Layout:** `mobile/android` here: the Kotlin library `OID4VCWallet`,
   the demo app and their tests. [OID4VCgo-wallet-kotlin](https://github.com/IDFoundry/OID4VCgo-wallet-kotlin)
   is publish-only, as the Swift repository is.
2. **Distribution:** release artifacts of that repository — one AAR
   holding the Kotlin API and the Go library, and its sources jar —
   versioned as the Swift package, published from the same commit. No
   Maven repository for now.
3. **Scope:** parity with the Swift SDK and demo, and the DC API in the
   first release: OpenID4VP requests through a new ABI session (Phase
   9's adapter) and `org-iso-mdoc` ones through `MdocPresentation`. The
   Credential Manager integration lives in the demo app, as the iOS
   document provider does. Superseded twice: `org-iso-mdoc` stays
   iOS's route, and Android answers OpenID4VP only, and the
   integration moved into the library as `DigitalCredentials` (see "the
   Digital Credentials API on Android" below).
4. **Platform:** minSdk 30, the first level where a key can require
   biometrics *or* the screen lock for each use, as holder keys do on
   iOS. Since lowered to minSdk 26, for apps that authenticate the
   holder themselves: per-use holder authentication still needs API 30
   (below it, a key store asking for it refuses to be made), and keys
   need the device unlocked from API 28 (see mobile/README.md's table). Keys are P-256 in StrongBox, or else the TEE; credentials are
   files encrypted under a key that needs the device unlocked, kept out
   of backups.
5. **API:** the Swift API's names and shapes, in Kotlin: suspend
   functions, a cancelled coroutine cancelling the Go `Operation`.

### Phase 8 findings: the gomobile spike

`mobile/build-aar.sh` builds the Go package into `mobile.aar`;
`mobile/android/OID4VCWallet` wraps it, and its instrumented tests run
on an emulator, in CI too (`mobile-android`).

- **Build:** `gomobile bind -target=android/arm64,android/arm,android/amd64,android/386
  -androidapi=26` with NDK 30: every Android ABI. The release libraries,
  stripped:

  | ABI | Library | Compressed in the AAR |
  |---|---|---|
  | arm64-v8a | 9.1 MB | 3.6 MB |
  | armeabi-v7a | 9.2 MB | 3.9 MB |
  | x86_64 | 9.9 MB | 4.0 MB |
  | x86 | 9.3 MB | 4.2 MB |

  The AAR is 15.7 MB, or 7.6 MB with `OID4VC_ABIS=64` (arm64-v8a and
  x86_64 only). From an App Bundle, a device downloads its own ABI's
  library only. The 64-bit libraries' segments are 16 KB aligned, as
  Google Play requires, by the NDK's default; the 32-bit ones' are
  4 KB, as 16 KB pages exist only on 64-bit devices.
- **32-bit:** FAPIgo didn't build where `int` is 32 bits
  (`math.MaxUint32` overflowed `int` in its `internal/jwe`) until
  v0.51.0, which fixed it; armeabi-v7a and x86 came then. Play requires
  the 64-bit libraries, but takes 32-bit ones beside them: they serve
  devices that run only 32-bit apps, such as low-end phones with a
  32-bit userland on a 64-bit SoC. From an App Bundle each device
  downloads only its own ABI's, so they cost a 64-bit device nothing;
  a universal APK carries all four (about 16 MB compressed rather than
  8 MB). An app shipping 64-bit only filters them out
  (`ndk { abiFilters += listOf("arm64-v8a", "x86_64") }`). CI runs the
  Go tests at `GOARCH=386` (GitLab's `test-386` job, on a hosted amd64
  runner); GitHub's also runs the instrumented tests on a 32-bit x86
  emulator (`mobile-android-api26`), while GitLab's runs its emulators
  on an Apple-silicon Mac, which runs no 32-bit code, so arm64 only.
  iOS never had a 32-bit target.
- **One library:** the AAR's Java bindings are in
  `dev.idfoundry.oid4vcwallet.gomobile` (`-javapkg`), but gomobile's own
  runtime (`go.Seq`, `libgojni.so`) isn't renamed, so an app can hold
  only one gomobile library. The Kotlin library unpacks the AAR into its
  own, so app developers get one artifact.
- **Errors:** every gomobile method and callback throws on the JVM, with
  the Go error's text, so the `NSError` special case Swift has for
  `CreateKey` doesn't arise. A callback's exception comes back as
  `platform`, carrying its message.
- **Cancellation:** the coroutine's cancellation cancels the
  `Operation`, and the blocked Go call returns as soon as Go next checks
  it; Go's `cancelled` answer becomes the coroutine's
  `CancellationException`. While Go is inside a callback — a holder
  key's signature waiting in `AndroidKeystoreKeyStore` for the holder,
  on Go's thread — Go tells the wallet's CallbackCanceller, which
  dismisses the BiometricPrompt, and the call returns at once (see
  [Cancelling a callback's wait](#cancelling-a-callbacks-wait-abi-15)).
  Until then the call returned only once the holder answered or
  dismissed the prompt.
- **Threads:** 32 concurrent calls, each calling back into Kotlin on
  Go's thread, work.
- **TLS:** Go verifies certificates itself, against CA files: on
  Android, only `/system/etc/security/cacerts`, which Android 14 no
  longer updates ([golang/go#71258](https://github.com/golang/go/issues/71258)),
  and not Network Security Config or user CAs. And Go loaded as an app's
  library starts with an empty environment — its runtime is given no
  envp (`rt0_android_*.s`) — so the app can't set `SSL_CERT_DIR` for it.
  The `mobile` package does, on Android (`certdirs_android.go`): the
  Conscrypt APEX store, then the system one, before anything verifies a
  certificate. On an API 37 emulator, public sites verify and an expired
  certificate is refused.
- **Tests:** Go builds for Android only, so the library's tests are
  instrumented, on an emulator: there's no host slice like the
  XCFramework's macOS one for `swift test`.
  From ABI 19, production connections also pass the verified TLS peer and
  hostname to Android's application trust manager. Domain-specific trust and
  pins apply to background fetches through the same bridge. API 36 and later
  receive stapled OCSP and SCT data when the peer supplies them.

### Phase 8 findings: the Android Keystore key store

`AndroidKeystoreKeyStore` is `KeychainKeyStore`'s counterpart, and
`CheckKeyStore` passes with it.

- **Keys:** P-256 in StrongBox where the device has it (`Options.strongBox`,
  preferred by default; required or off), else the TEE. They sign Go's
  SHA-256 digests with `NONEwithECDSA`, which returns the DER `crypto.Signer`
  expects. On API 28 and later each key needs the device unlocked
  (`setUnlockedDeviceRequired`), as iOS's `WhenUnlockedThisDeviceOnly`.
- **Holder keys:** each signature needs the holder's strong biometric or
  screen lock (`setUserAuthenticationParameters(0, …)`, API 30), and a new
  fingerprint doesn't void them, as iOS's user presence. Keystore
  authorizes one `Signature` at a time, so the store hands it to the app's
  `HolderAuthenticator` before signing, on Go's thread, which waits.
  `BiometricPromptAuthenticator` is the framework prompt over the app's
  activity: from API 30 it takes the screen lock with a CryptoObject, so
  the SDK needs no AndroidX biometric library. A signature the
  authenticator didn't authorize is refused by Keystore itself. The
  demo turns this off, as the iOS demo turns off user presence
  (2026-10-29): holder keys sign issuance proofs too, so it asked at
  every background refresh. The demo shows a BiometricPrompt, without a
  CryptoObject, before each presentation instead.
- **Instance and DPoP keys** sign silently, as on iOS.
- **IDs:** a key's ID, a UUID, is its alias after a prefix; the store
  lists and sweeps only aliases that are its prefix and a UUID
  (`keyIDs()`, `deleteKeys(except:)`), so a store under a prefix that
  extends another's keeps its keys from the other's sweep, which until
  OID4VCWallet 0.43.0 deleted them, or failed on an ID with a `.`.
- **Locked means locked:** with the screen locked, every key's signature
  fails ("Keystore operation failed"), as `setUnlockedDeviceRequired`
  says — so CI unlocks the emulator with its PIN before the tests.
- **The emulator:** its Keystore is software, with no StrongBox; holder
  keys still require authentication there, given a PIN (CI sets one).
  StrongBox, the TEE and the prompt itself are for the device run.
- **On devices (#875):** `AndroidKeystoreKeyStoreTest` passed in
  StrongBox on a Pixel 8a (Android 17; 11 of 12, the other needing a
  PIN unlock in the last five minutes) and a Xiaomi 14 (Android 16; 12
  of 12), and in the TEE on an LG G6 (Android 9, no StrongBox; the 9
  that run on API 28). `FileCredentialStoreTest` passed on all three,
  including its StrongBox `PREFERRED`, `REQUIRED` and `OFF` cases.

### Phase 8 findings: the Kotlin sessions

`Wallet`, `Issuance`, `Presentation` and `MdocPresentation` are the
Swift package's, in Kotlin: suspend functions, results as data classes
(kotlinx.serialization), times as `java.time.Instant`, claims as
`JsonElement`. The Swift session tests pass on the emulator against
`TestEnv`, with Android Keystore keys: both grants, presentation and its
selection rules, deferred credentials across a relaunch, resuming an
authorization after the app was killed, status, batches, registrations,
refresh, the per-Verifier copy policy, cancellation and four concurrent
issuances.

- **A dropped issuance:** Swift's `Issuance` closes itself in `deinit`;
  Kotlin has none, and `java.lang.ref.Cleaner` needs API 33. An issuance
  dropped without `close()` keeps its instance and DPoP keys until
  `sweepOrphanedKeys` at the next launch.
- **Host tests:** what doesn't load Go — error parsing, the provider
  bridge, origins — runs on the host JVM (`testDebugUnitTest`).

### Phase 8 findings: the credential store

Phase 5 left Android's encryption at rest open: Android has no per-file
protection class like iOS's complete protection, only file-based
encryption, readable from the first unlock after a boot. So
`FileCredentialStore` encrypts each record itself:

- **Encryption:** AES-256-GCM under a key of the record's own, which an
  Android Keystore key wraps (AES-256-GCM too), the record's ID as
  associated data in both, so a record copied under another ID, or
  altered, doesn't decrypt. Its file is a version byte (2), the wrapped
  key with its IV, the record's IV and the ciphertext. The Keystore
  handles 32 bytes per record, however long the record: its secure
  hardware is slow, and buggy with long data on some devices (below).
- **Protection:** by default the key works only while the device is
  unlocked on API 28 and later (`setUnlockedDeviceRequired`). On API 26–27 it can
  remain usable after the first unlock until reboot. On the emulator, with the
  screen locked, a record neither reads nor writes; unlocked, it does —
  iOS's complete protection. `Protection.AFTER_FIRST_UNLOCK` drops the
  requirement, for an app that must read credentials while locked: file
  encryption alone, iOS's "until first user authentication".
- **Where the key lives:** in the TEE by default. `Options.strongBox`
  (`PREFERRED`, `REQUIRED`) puts it in StrongBox where the device has
  it, with the holder keys' fallbacks: transient Keystore failures
  retried, a key not really generated counted as failing, leftovers
  deleted, and the last failure the cause of a `StoreException`. A new
  key also wraps and unwraps once before it's kept, so one that
  generates but can't be used fails (or falls back) at once rather than
  on every write. StrongBox isn't the default because the key is used on
  every record read and write, and StrongBox is slow: on a Pixel 8a,
  `records()` over 26 records took about 1.1 s in StrongBox and 0.3 s
  in the TEE, a `put` about 95 ms and 20 ms; on a Xiaomi 14 each
  StrongBox operation took about 0.9 s. Holder keys, used once per
  presentation, stay in StrongBox by default. `keySecurityLevel()` says
  where the key ended up. An existing key stays where it is: moving it
  would make its records unreadable.
- **Listing:** each record read costs a Keystore unwrap (about 10 ms in
  the TEE, 40 ms in StrongBox, on a Pixel 8a), so the wallet lists one
  kind of record at a time (`ListPrefixed`, `records(idFilter)`): a
  credential listing doesn't decrypt the refresh grants, pending
  deferred credentials and authorizations beside them, nor a grant
  listing the credentials. The store holds its Keystore key's handle
  once looked up, which changes nothing about when the key works. Under
  `AFTER_FIRST_UNLOCK` it also holds the record keys it has unwrapped
  (at most 512, by record and wrapped key, so a record another process
  rewrote is unwrapped afresh), and a record read again needs no
  Keystore call. Under `WHEN_UNLOCKED` it holds them only with
  `Options.lockSignal` (`LockSignal.of(context)`): only while
  `KeyguardManager.isDeviceLocked` is false and the screen is on
  (`PowerManager.isInteractive`), checked on each read, and dropped,
  zeroed, on `ACTION_SCREEN_OFF`, which comes before the device locks
  (up to its lock-after-timeout delay later), and whenever a poll every
  10 s finds the device locked or the screen off: lockdown and a work
  profile's own challenge lock with no screen-off broadcast. A key
  unwrapped while they're dropped isn't held. The signal holds each
  store's listener weakly, and stops its receiver and poll once no store
  watches. What it can't do: a cached app gets broadcasts late (Android
  14) and a frozen one runs no poll, so keys held when the app was
  cached stay in memory, unused, until it runs again. Without a
  signal it holds none, since a key held in memory would open records
  while the device is locked. iOS has no such cache: its store reads
  files under data protection, with no key of its own to hold.
- **Backups:** the standard store is in `noBackupFilesDir`, which neither
  backups nor device transfer copy, as iOS's store is excluded from
  backups. A restored record without its key wouldn't decrypt anyway,
  and its holder key doesn't move either.
- **Writes** go to a temporary file renamed over the record, so a
  reader never sees half of one.
- **Long records:** on an LG G6 (API 28, Keymaster 3.0), a single
  AES-GCM `doFinal` of about 80 KB — an mdoc with a portrait — goes
  wrong both ways. 72 KB round-trips. Decrypting 80 KB (81,919 or 81,920
  bytes) returns only the first 64 KB, without an error. Encrypting more
  returns too little ciphertext (65,566 bytes for 81,921). The same data
  fed through `update` in 4 KB pieces round-trips, to 200 KB at least;
  AAD, offsets, the key's unlock requirement and its lookup make no
  difference. Google's Identity Credential library (now Multipaz)
  met the same bug (b/234563696) and encrypts in separate 16 KB pieces.
  Records were the Keystore key's whole ciphertext (version 1) until the
  store gave each its own key (version 2): the Keystore now never sees
  more than 32 bytes. Version 1 records are still read, in 4 KB pieces,
  and written as version 2 when replaced; a library before version 2
  (0.19.0 and earlier) can't read version 2 records. The store also
  opens each record before writing it: one that doesn't come back as
  written fails the write and leaves the record it would replace.
- **Reading a record can fail three ways**, kept apart. A *damaged*
  record (it doesn't decrypt, or is malformed) is
  `UnreadableRecordException`, and `unreadableRecordIDs` lists it for
  the app to delete and receive again. A record in a *newer format*
  than the library reads is `UnsupportedRecordFormatException`: kept,
  listed by `unsupportedRecordIDs`, never as damaged. And a Keystore
  read that comes back shorter than its ciphertext says — the G6's
  failure, which the GCM tag doesn't catch — is a plain
  `StoreException`: the record may be intact, so it's kept and not
  listed. A Keystore that refuses its key (the device locked) throws
  its own exception, from `records` and both lists too. `records`
  skips the first three, so one record never hides the rest.
- **Recovering version 1 records** written on such a device: each is
  read again, and one that authenticates and has the right length is
  intact, whatever its size. On the G6, those up to 80 KB were; those
  over 80 KB were written cut short and are listed as damaged. Other
  devices with the bug may differ: no size is taken as proof.

### Phase 8 findings: the demo app

`mobile/android/DemoWallet` is the iOS demo's counterpart, in Jetpack
Compose: receiving (both grants, deferred credentials, resuming after
the app was killed), the credential list and pages, presenting with the
consent screen and its preview, QR codes, copies, status and refresh.
On the emulator, against `mobile/cmd/testservices`
(`run-test-services.sh`), it has received an SD-JWT VC (three copies,
the PIN refused once and then accepted), and shared it: the system
prompt asked for the screen lock before the holder key signed, and the
Verifier received `family_name`.

- **Go's environment:** Go loaded as an app's library starts with none,
  so neither `SSL_CERT_DIR` (see above) nor a development CA can be
  handed to it through the process environment. The wallet
  configuration's `development_roots`, only with `development`, are CAs
  its HTTPS requests trust besides the system's: the test services' own.
  The app's own requests (the Wallet Provider's) trust it through a
  trust manager of its own. `RefreshCRLs` didn't use them until
  OID4VCWallet 0.27.0, so the passport-vdc demo's `https` CRL
  distribution points, under its self-signed certificate, failed on
  Android, and the demo served copies over plain http on a loopback
  port instead; its fetches now trust them as the wallet's other
  requests do (and a ProximityReader takes `development_roots` for its
  own), and the plain-http copies are gone.
- **The services' ports** reach the device through `adb reverse`, so
  their loopback certificate holds there.
- **The authorization page** opens in an Auth Tab, else an ephemeral
  Custom Tab; closing it leaves the offer open, as on iOS. Beginning the
  authorization again then needed walletflow to allow it (#467), on iOS
  too. Any app can open a link on the redirect's private-use scheme, so
  with an Auth Tab the demo takes the redirect only from the tab's
  result and ignores such links. A Custom Tab's redirect can only arrive
  as one; the demo can't check its `state` itself (the authorization
  URL carries only the pushed request's `request_uri`), but walletflow
  refuses one that isn't the authorization's and keeps it pending, and
  the demo then leaves the offer open rather than ending it.
- **Chrome** doesn't trust the test services' CA, unlike Go and the
  app: the issuer's page shows a certificate warning. The UI tests need
  the CA in the device's user store, which Chrome trusts.
- **Permissions:** the library declares `USE_BIOMETRIC`, for its
  prompt; the demo `INTERNET` and `CAMERA`, and backs nothing up.

### Phase 8 findings: the Digital Credentials API on Android

The demo is a Credential Manager provider for OpenID4VP over the DC API
(`StartDCAPIPresentation`, the OpenID4VP half of Phase 9). On the API 37
emulator with Google Play, end to end: a page served by the test
services asked with a signed request; Chrome asked whether to trust the
site; Credential Manager's chooser offered the registered SD-JWT VC and
the claim asked for; the app's consent screen opened on it; the holder
key signed after the screen lock; and the test Verifier verified the
answer, bound to the page's origin.

- **Registration:** each presentable credential, with its claims, in an
  `OpenId4VpRegistry` (androidx.credentials registry, alpha), whose
  default matcher is Google's: the app writes no matcher. Registering
  again replaces the set, after every change to the credentials.
- **The origin** is Chrome's, which Credential Manager hands over only
  for a browser on the app's privileged list (Chrome's entries from
  Google's published list); an app calling directly is named by its
  signing certificate. Go refuses an origin in any other form, `null`
  included.
- **Only Credential Manager may start the provider activity.** It's
  exported, so any app can start it, and androidx reads the request,
  the calling app's package and certificate, and the origin from the
  intent's extras (on API 30–33 plain bundle keys), which that app
  fills in. Found by review: an app could claim to be Chrome on a
  Verifier's page, relay the page's own signed request, and replay the
  holder's answer into its own session there. `DigitalCredentials.request`
  takes the activity and answers only when `callingPackage` is
  platform-signed or Google Play services, by its signing certificate.
- **The consent screen shows the origin:** the page asking, which a
  signed request's Verifier name doesn't say, and all an unsigned one
  has.
- **One Wallet per process:** the provider activity and the app share
  it. Two over the same store each serialize only their own work: a
  refresh token could be used twice, or a copy's mark lost.
- **The provider activity** opens the wallet without the app's launch
  work: the orphaned-key sweep would take the keys of an issuance the app
  has in progress.
- **`org-iso-mdoc` isn't planned on Android:** Chrome's requests are
  answered over OpenID4VP, mdocs included; `org-iso-mdoc` stays iOS's
  route (#476). passport-vdc's page offers both (#474).
- **In the library since:** `DigitalCredentials` registers the
  credentials (`register`), reads the request and the caller's origin
  in the provider activity (`request`, preferring OpenID4VP when a page
  offers both), and builds the result intent (`response`, `failure`).
  The library depends on the androidx Credential Manager libraries for
  it. `MdocPresentation.Response.responseData` is the Annex C
  `{"response"}` object a platform that takes the whole data member
  wants; iOS takes the bytes themselves.

### Phase 8 findings: publishing

`wallet-kotlin-release.yml` publishes the library as release artifacts
of OID4VCgo-wallet-kotlin — the AAR and its sources jar — as
`wallet-swift-release.yml` publishes the Swift package, from the same
commit and with the same version. No Maven repository for now: an app
adds the AAR as a file, with the two libraries it uses, which the
README lists.

- **One file:** the AAR holds the Kotlin API, the Go bindings (`libs/`)
  and the Go library for every ABI. Only an app module can take a
  local AAR: an Android library can't.
- **Kotlin 2.2:** a library compiled with the newest Kotlin writes
  metadata only that compiler, or the next, can read: an app on AGP 9's
  own Kotlin (2.2) failed to compile against it. The library is built for
  Kotlin 2.2 — language and API version, and its standard library — so
  it can.
- **Checked as published:** the release script builds an app on the AAR
  exactly as the README says — the file, and the libraries the library's
  POM names — before it lays out anything. CI runs it on every change.

### Phase 8 findings: the demo's UI tests

`mobile/android/DemoWalletUITests` ports the iOS demo's XCUITests:
UiAutomator, from a self-instrumenting test app (`com.android.test`), so
a test can quit and relaunch the demo and answer the system's
screen-lock prompt — something an instrumented test inside the app
couldn't do. Compose's test tags are resource IDs
(`testTagsAsResourceId`), named as the iOS accessibility identifiers.
Thirteen tests pass on the emulator, against `testservices`.

- **What they found:** a deferred credential, once issued, didn't appear
  until the app was relaunched. The poll that found it cancelled its own
  job before refreshing the list, and Kotlin's cancellation is
  cooperative, so the refresh was cancelled too; Swift's tasks run on.
- **Two holder keys, two prompts:** sharing two credentials asks the
  holder twice, once per key: Keystore authorizes one signature at a
  time.
- **The authorization code grant,** whose issuer page is Chrome's, came
  later (#478): Chrome accepts the test services' certificate by an SPKI
  pin on its debug command line, which the script sets and removes.

### Open items

- The APEX store on golang/go#71258; drop `certdirs_android.go` once Go
  reads it.
- On a device: the unlocked-device key, BiometricPrompt with a
  fingerprint, and the DC API in Chrome. StrongBox is done (#875,
  above).

## Phase 9 findings: `org-iso-mdoc` on iOS

The demo app is an Identity Document Provider (iOS 26): Safari's
`org-iso-mdoc` requests reach its `DocumentProvider` extension, which
answers through `StartMdocPresentation` (#447–#449). It worked on an
iPhone against the passport-vdc verifier. Safari on macOS has no
document providers, so a page there reports the API unsupported.

- **Registration:** the app registers each held mdoc's doctype with
  `IdentityDocumentServices` (`MobileDocumentRegistration`); iOS offers
  the app only for those. The doctype must be one Apple allows, which
  is why passport-vdc issues an ISO Photo ID (#444). The Digital
  Credentials API – Mobile Document Provider capability goes on both
  App IDs in the Developer portal.
- **The extension is another process:** the credential store and the
  configuration are in an App Group, and holder keys in a shared
  Keychain access group; instance and DPoP keys stay in the app's own,
  so the extension can present but not receive or refresh.
  `KeychainKeyStore`'s `holderAccessGroup` and
  `FileCredentialStore.inAppGroup` set this up.
- **What the holder is shown is what's released:** the extension checks
  that the request iOS releases is the one it showed (the document,
  the elements, the reader).
- **Reader trust** (#452): the reader is named only when its request
  is signed by a certificate under `mdoc_reader_roots`, with the reader
  authentication EKU when `mdoc_reader_require_eku`; otherwise only the
  website's origin is shown. `require_trusted_mdoc_reader` refuses the
  rest.
- **Linkability** (#459): `mdocCandidates` lists every held mdoc, each
  saying whether it's `presentable` (an expired, revoked or suspended
  one isn't: leave it out of the sheet, as the demo does) and whether
  the selected copy could be linked to one shown to another Verifier. The
  sheet can warn before the holder chooses.
- **Resolved in ABI 13:** the app and the extension each wrote a
  credential's record under a lock that only spanned their own process,
  so a refresh in the app could overwrite the extension marking a copy
  presented. Every change is now a `CompareAndSwap` (see "Shared stores
  across processes").

## Phase 10: Proximity

Decisions taken 2026-10-06 (tracked in [#482](https://github.com/IDFoundry/OID4VCgo/issues/482)):

1. **One product:** the holder (`ProximityPresentation`) and the reader
   (`ProximityReader`) are two interfaces in the same SDK and Go
   library, so an app can use either, or both.
2. **BLE modes, as ISO/IEC 18013-5 requires:** the holder supports mdoc
   peripheral server mode (it shows the QR code, advertises and is the
   GATT server). The reader supports both modes (§8.3.3.1.1), choosing
   central client mode when the holder offers both. Since extended: the
   holder offers central client mode too (it scans for the reader and
   connects as GATT client), each mode with its own UUID, and the
   native SDKs offer both by default
   (`StartProximityPresentationWithModes`).
3. **GATT first.** The L2CAP transmission profile (Annex A) is the next
   phase, behind the same transport.
4. **One request per session**, as `proximity` handles.
5. **Reader trust** reuses `mdoc_reader_roots`, `mdoc_reader_require_eku`
   and `require_trusted_mdoc_reader`, as the DC API's `org-iso-mdoc`
   does.
6. **The Go binding is bytes in, bytes out**: the native SDK moves
   whole messages over GATT, chunks them and handles State; Go does
   the rest. The additions are within ABI version 12.
7. **The native API** is a session with a state stream (`Flow`,
   `AsyncSequence`). Apps never see GATT. Every timeout is
   configurable: by default 60 s for a reader to connect, 30 s to its
   request, and 300 s idle (§8.2.3, §9.1.1.4).
8. **Demos:** "Share in person" with a consent screen naming the
   reader and its trust, a reader certificate page, and a reader mode
   behind settings (since moved to a Verify tab in the bottom bar). A presentation history is the app's job, not the
   SDK's.

### Phase 10 findings: the `proximity` gaps

- **Reader authentication** (§9.1.4) now works both ways. The holder's
  `VerifyReaderAuth` sorts a request into trusted, untrusted (it
  verifies by its own certificate, which doesn't chain), unauthenticated
  (no readerAuth) or invalid (it doesn't sign this session's request).
  An invalid request is no longer shown (found from an integrator's
  test, which changed a retention flag after signing): the session
  ends as `untrusted_verifier`, and the certificates on its signature,
  which anyone could have attached, aren't reported.
  Annex D's readerAuth verifies over its own transcript. The signing
  and verification are now shared with `mdocdcapi`, in
  `internal/readerauth`.
- **An mDL must release its mandatory elements to an unauthenticated
  reader** (§7.2.1). So `require_trusted_mdoc_reader` is a wallet's
  policy for other documents, or for optional elements, and stays off
  by default.
- **Status 12:** a DeviceRequest that decrypts but isn't valid is now
  `ErrCBORValidation` (or `ErrCBORDecoding` for bytes that aren't CBOR),
  which `ErrorResponse` answers with an encrypted DeviceResponse of
  status 12 (or 11), and the reader reports as
  `DeviceResponseStatusError`.
- **Map keys are matched case-sensitively.** The CBOR library fell
  back to a case-insensitive match, so `"DocType"` was read as
  `"docType"`.
- **The reader's key was already used as received:** the
  SessionTranscript embeds the EReaderKeyBytes the reader sent, not a
  re-encoding (the Annex D transcript test checks it byte for byte).

### Phase 10 findings: the holder binding

- **A walletflow session, as for the DC API:** `walletflow.ProximityPresentation`
  owns the state (waiting for the request, awaiting consent, ended),
  credential copies and linkability. `mobile.ProximityPresentation` turns
  it into JSON events for the native SDKs.
- **Readers are known by their certificate:** a reader whose signature
  verifies is recorded by its certificate's SHA-256, trusted or not,
  so a returning reader sees `shown_to_verifier`. A reader that didn't
  sign is a new one in every session.
- **Responding ends the session:** the DeviceResponse goes out with
  status 20 in the same message, as one request per session allows. A
  failed `Respond` (the holder cancels the biometric prompt) sends
  nothing, and the holder can try again. The app cancelling while the
  prompt is up used to wait for it and send the response all the same:
  `Terminate` now marks the session before it waits, `Respond` then
  fails as `cancelled`, and the Swift and Kotlin wrappers check their
  own cancellation before sending.
- **The test issuer's certificates named no country.** A proximity
  reader requires the IACA's and the document signer's countryName to
  match (§9.3.3), so `walletflowtest` now names one.

### Phase 10 findings: the reader binding

- Within ABI 16 the reader accepts a boolean retention flag for each
  requested element. The name-list form still declares every flag false.
  Both native SDKs send the flags in the document request. The holder
  exposes them in its existing consent model.
- **Standalone:** `NewProximityReader(configJSON, keys)` needs no
  wallet: the IACAs it accepts, and optionally its key, in the app's
  KeyStore, and certificate chain for reader authentication. It checks
  the key against the chain when configured, not at the first holder.
- **Both BLE modes:** the reader uses whichever mode the holder offers,
  central client mode when it offers both. In that mode the reader is
  the GATT server and serves the Ident characteristic. The holder side
  offered peripheral server mode only at first; it offers either, or
  both, now.
- **Revocation is a separate call:** `HandleMessage` reports the MSO's
  status reference unchecked, as `proximity.Verify` leaves it, since it
  runs on the BLE path and a status list is a network fetch. At first
  that was all, and the result carried only the issuer's and trust
  anchor's common names, so an app couldn't bind a status list's signer
  to the document's CA (ISO/IEC 18013-5 §12.3.6) itself. The result now
  carries `issuer_chain`, and `ProximityReaderSession.CheckStatus(op)`
  fetches and verifies the list (`statuslist.Checker` with
  `mdoc.StatusTrust`, under the root the document chained to, public
  addresses only), reporting `valid`, `invalid`, `suspended`, `none` or
  `unknown` (an identifier list, which isn't checked). From OID4VCWallet
  0.22.0 the reader, like the wallet's `CheckStatus`, checks an
  identifier list too (`identifierlist.Checker`, its signer bound the
  same way), and `unknown` is left for a status naming no mechanism it
  knows.
- **The status check is a production decision (ABI 14):** with status
  a separate, optional call, the Swift and Kotlin sessions reported
  `verified` before any status check, and an app accepting on that
  (an age check, say) accepted a revoked mDL, where Go's production
  reader requires a status decision. A reader configuration now
  decides, `"status": "check"` or `"decline"`, required outside
  development. With `"check"`, the wrappers close the connection, call
  `CheckStatus`, and report the session verified only on `valid` or
  `none`, failing it with `document_not_valid` otherwise. The check
  stays out of `HandleMessage`, which runs on the BLE path; the
  wrappers learn the decision from `Engagement()`'s `check_status`.
  Within ABI 16, `require_reference` also calls `CheckStatus` and requires
  a valid status on every document in a response. The façade returns
  `document_not_valid` with detail `none` for an absent reference.
  The wrappers apply that decision before reporting the session verified.
- **`development` needs the app's consent:** `development` is a field
  of a serialized configuration (Codable, `@Serializable`), so a staging
  configuration from shared defaults or remote config could ship with it
  set, and nothing refused it. The Swift wrapper now refuses it in a
  release build unless the app calls `OID4VC.allowDevelopmentInRelease()`;
  the Kotlin library, which can't see the app's build type, refuses it
  unless the app calls `OID4VC.allowDevelopment(context)`, from a debuggable
  build. The test frameworks need neither.

### Phase 10 findings: the Android SDK

- **The BLE code sits behind a transport interface:** `GattServerTransport`
  (a holder in peripheral server mode, and a reader in central client
  mode) and `GattClientTransport` (a reader in peripheral server mode,
  and a holder in central client mode) carry whole messages, and the
  sessions never see GATT. A holder offering both modes runs both
  through `EitherTransport`, keeps the one a reader connects with, and
  closes the other once it has stopped. The emulator tests pair a
  holder and a reader over an in-memory transport, so everything but
  the radio is tested in CI.
- **Android 13 changed the GATT calls:** writing and notifying take the
  value as an argument and return `BluetoothStatusCodes`, not GATT
  statuses. Both forms are used, by API level.
- **Multipaz's workarounds:** a scan that finds nothing for 10 s is
  restarted, and a connection is tried up to 10 times (GATT error 133
  among others). The MTU asked for is 517, so chunks of up to 512 bytes.
- **The holder lingers after responding:** up to 5 s, until the reader
  disconnects, so its last notification isn't lost to an early
  disconnect.
- **Permissions:** the library declares them, `ProximityPermissions`
  lists the runtime ones (for a holder, advertise and connect in
  peripheral server mode and scan and connect in central client mode,
  so both by default; scan, connect and advertise for a reader; location
  up to Android 11 wherever there's scanning, which it delivers results
  for only with it).
- **The holder's GATT server commits to a peer only once Go accepts its
  first message**, on both platforms. The service UUID is in the clear
  in adverts, so any device in range, without the QR code, can connect,
  subscribe and write 0x01 to State. Until the 2026-11-17 audit
  (F-09), the first device to write 0x01 became the peer: advertising
  stopped, every other device was ignored, `EitherTransport` closed the
  central client path, and one junk SessionEstablishment
  from it then ended the session at once with status 10 (or its
  silence held the session until the request timeout). That needed no
  engagement, repeated for every session and every holder in range,
  and in the default both-modes configuration took the central client
  path down with it. Now each device that writes 0x01 is a candidate
  (`BleCandidates`, the same rules on both platforms), and each
  candidate's first whole message goes to Go
  (`DeviceSession.TrySessionEstablishment`). One that doesn't decode
  or decrypt is the `rejected` event: its sender doesn't hold the
  session's key, nothing is sent, the device is refused for the rest of
  the session (`ProximityTransport.reject`) and the holder keeps
  advertising and waiting. However many such messages arrive, none
  ends the session: a limit would hand devices that never saw the QR
  code a way to end it. The first message Go accepts commits the
  transport (`commit`): advertising stops, the other candidates are let
  go, and `EitherTransport` closes the other mode. Once a message has
  decrypted, a bad one ends the session with status 10 as before.
  A device that writes 0x01 is always listed, whenever it comes,
  unless it was refused, its message is with Go, or it has been listed
  three times already. The list holds 64 devices: when it is full, the
  newcomer displaces the candidate heard from least recently (its 0x01
  or its last chunk), never one whose message is with Go; and a chunk
  that takes the candidates' partial messages past 4 MiB in all (twice
  the largest message) displaces others the same way, so memory stays
  bounded. Until the final audit of the 2026-11-17 fixes, the list
  held eight and refused a newcomer while all eight were partway
  through a message within 10 seconds of their 0x01: eight devices
  that each sent a first chunk, with one more taking each place that
  came free, kept the reader out for the whole request window, and on
  iOS one radio connecting in turn was enough, since a central that
  never subscribes can disconnect without the holder hearing of it, so
  identities cost nothing. A device whose message is queued or being
  judged isn't listed again: State 0x02, unsubscribing or
  disconnecting doesn't refuse a device, so without that one device
  could queue many messages. A full first-message queue (16) refuses
  only the newest message's device, never the messages already queued.
  What remains: displacing the reader partway through its message
  takes writes from about 64 other devices, each listed or listing
  itself, between two of the reader's own writes (tens of
  milliseconds apart at usual connection intervals), so a reader whose
  writes are far apart, or devices that can open dozens of BLE
  connections in that time, can still be pushed out, and the reader
  doesn't start again; nothing in the list can tell the reader from
  devices that never saw the QR code before its message decrypts. Its
  BLE controller's own connection limit, which devices in range can
  fill, is outside the list, as is radio jamming. The request timeout
  (`ProximityTimeouts`' `requestSeconds` or `request`, 30 seconds by
  default) starts when any device first writes 0x01, not necessarily
  the reader: from then on, the reader has that long, not the connect
  timeout as well, and a device that writes 0x01 as soon as the holder
  advertises shortens the reader's time to that. The reader in mdoc
  central client mode (a GATT server too, speaking first) still
  commits to the first device that starts a session; and on Android a
  combined QR and NFC engagement still selects QR when any device
  first writes 0x01 to the QR GATT server. Covered by unit tests with in-memory
  transports (`testBlindPeersDoNotEndTheSession`,
  `EitherTransportTests`; Kotlin `EitherTransportTest`, and
  `blindPeersDoNotEndTheSession` as an instrumented test) and of the
  candidate list (`BleCandidatesTests`; Kotlin `BleCandidatesTest`);
  not yet tried against a second device over the radio.
- **A GATT client starts each connection attempt afresh:** a new message
  queue and chunk reassembler, so a device that disconnects mid-setup,
  or leaves half a message, costs one attempt rather than the session.
- **A holder in central client mode checks the reader's Ident**
  (§8.3.3.1.1.4) before starting the session, and refuses to start
  without one. The Ident tells sessions apart; it doesn't keep out a
  device that copied it. The reader's GATT server serves it to any
  central, its service UUID is in its adverts, and the Ident is a
  function of the QR code's EDeviceKey alone, so a device that never
  saw the QR code can read both from the reader and serve them from
  its own GATT server. Until the 2026-11-18 audit (PRX-2), the holder
  treated a device that passed the check as its reader: when Go
  rejected that device's first message, `reject()` was the protocol's
  no-op in `GattClientTransport`, and the holder went on receiving from
  it until the request timeout. Contrary to the 2026-11-17 audit's
  note, a session in central client mode was never safe from a device
  that hadn't seen the QR code. Now `GattClientTransport.reject()` disconnects,
  passes over the device for 10 seconds (`IgnoredDevices`), and the
  next `receive` scans and connects again, to the next device
  advertising the UUID with the right Ident, within the holder's
  request timeout, as the GATT server transport goes on listening for
  others. A device that connects to the reader first still makes it
  stop advertising (the reader's residual below), and then only it can
  be found. A device whose Ident was read and differs, another
  session's reader advertising the same service, or that has no mdoc
  service, characteristic or Ident, is disconnected and passed over for
  10 seconds (`IgnoredDevices`), and the scan goes on, without costing
  a connection attempt; the same on both platforms. Any other failure
  costs one attempt (10 on Android, 3 on iOS), so a reader with a
  transient failure is tried again: a GATT error, a dropped link or a
  stall at any step, the Ident read included. Until the final audit of
  the 2026-11-17 fixes, an Ident read that failed, a link dropped
  during it, or (on iOS) any stall before it, passed a device over for
  the rest of the session; devices are known by address (on iOS, an
  identifier derived from it), which another device can claim, so a
  device claiming the reader's address could have the reader ignored
  for good. One showing another Ident under the reader's address still
  has it passed over, for 10 seconds at a time, and must win the race
  to it again each time. Callbacks about a connection an attempt gave
  up on, including those that arrive between attempts, are ignored.
  The rule is unit-tested on both platforms (`IgnoredDevicesTests`;
  Kotlin `IgnoredDevicesTest`); the transports around it aren't.
- **A reader in mdoc peripheral server mode passes over devices whose
  answers aren't the holder's.** The reader takes that mode whenever
  the holder offers only it, and is then the GATT client: it connects
  to whichever device advertises the holder's service UUID, which the
  holder's adverts carry in the clear, and that mode has no Ident.
  Until the 2026-11-18 audit (PRX-1), the reader sent its request to
  the first such device and handed its first answer to Go, which ended
  the session on it: junk failed it, and a bare status 20, which isn't
  encrypted, was reported as the holder declining, though the impostor
  needed neither the QR code nor a key. That was F-09's weakness on
  the reader's side. Now the reader hands answers in that mode to
  `TryHandleMessage` (`ReaderSession.TryVerifyDocuments`): one that
  doesn't decode or decrypt, or carries only a status, is the
  `rejected` event and leaves the Go session waiting. The reader then
  passes over that device (`reject()`, the same as the holder's GATT
  client above), as it does one whose link is lost before it answers,
  connects to the next device advertising the UUID, and sends it the
  same SessionEstablishment, which the holder takes once. However many
  devices are passed over, the search stops at the connect timeout
  (`connectSeconds` or `connect`, 60 seconds by default, counted from
  the start of the session), or once no other device advertises the
  holder's service within 5 seconds of passing one over (the GATT
  client's `connect(findWithin:)`; the time to connect to a device
  found isn't counted): the outcome is then the last rejected answer,
  so a bare status 20, the genuine holder's decline among them, is
  reported as declined, or, with none, the lost link. A holder that
  hasn't connected advertises continuously, so a declining holder,
  which has stopped, is reported within seconds, and an impostor's
  status 20 can't end the search early: the holder it got ahead of is
  still advertising. Over NFC, and as the GATT server in central client
  mode, the reader still takes the first answer. What remains: a
  device that answers nothing holds the reader until the idle timeout
  (300 seconds by default), and a decline takes up to the connect
  timeout to report while other devices advertise the service. Covered
  by unit tests with in-memory transports
  (`testReaderPassesOverImpostors`,
  `testReaderReportsADeclineOnceNoOtherDeviceAdvertises`; Kotlin
  `ReaderExchangeTest`), and Go's `TestTryVerifyDocuments_RejectsRepliesNotFromTheHolder`;
  not yet tried against a second device over the radio.
- **A decline reaches the reader in central client mode:** on two
  iPhones (2026-11-21, OID4VCWallet 0.41.0), a holder declining as the
  GATT client showed on the reader as "The connection to the other
  device was lost." The holder wrote its status 20, without response,
  and disconnected at once, so the write could go down with the link,
  and the reader, seeing only the disconnection, couldn't tell a decline
  from a lost link. Peripheral server mode reported it as declined.
  `decline()` now keeps the transport open, as after a response, until
  the reader disconnects or 5 seconds pass; the reader, given the status
  20, reports the decline and disconnects. `cancel()` still closes at
  once. Covered by `testDeclineWaitsForTheReaderToEnd` (Swift) and
  `aDeclineWaitsForTheReaderToEnd` (Kotlin, instrumented).
- **Bluetooth turning off ends the session:** each transport watches
  the adapter's state (`ACTION_STATE_CHANGED`) from `connect` until
  `close`, as the iOS SDK does with CoreBluetooth's state. Without it,
  a holder still waiting for a reader has no link to lose, and an
  Android 9 phone reported no disconnection when the adapter went down,
  so either session stayed open. It fails as `BluetoothUnavailable`,
  before or after a reader connects. A combined QR and NFC presentation
  ends too unless its NFC side is NFC-only retrieval: an NFC handover
  needs BLE as well. An NFC presentation not yet tapped has no
  transport, and stays armed.
- **A chunk that isn't confirmed ends the session:** the GATT server
  waits up to 5 s for `onNotificationSent` after each chunk, and the
  GATT client as long for each write. With a reader whose Bluetooth was
  turned off while the response was being sent, no confirmation came.
  The wait's timeout is a cancellation in Kotlin, so `respond` let it
  pass as its caller's own and the session stayed in `Responding`. The
  transports now throw their own error instead: the session fails as
  `ConnectionLost` (`BluetoothUnavailable` when this device's adapter
  is off), and a GATT server whose session has failed sends no further
  chunk. A disconnection reported while a chunk waits is acted on at
  the next chunk or at that timeout, not sooner: a reader that
  disconnects just after the last chunk has been sent the response,
  and the session stays `Presented`. In a GATT client, a device that
  stops answering mid-setup now costs one attempt, as a disconnecting
  one does.
- **The GATT client paces its writes before Android 13, and never
  repeats a chunk:** below API 33, `onCharacteristicWrite` for a write
  without response fires when Bluedroid queues the packet, not when the
  controller sends it, so 512-byte chunks written back-to-back filled
  its L2CAP queue: an LG G6 on Android 9 sending a 169 KB response to a
  Multipaz reader stalled after a few chunks, the next write was never
  confirmed, and the session failed 5 s later. `GattClientWrites` now
  starts consecutive chunks of one message at least 15 ms apart below
  API 33 (Android 13+ stays unpaced), queues a write again, after a
  short backoff and up to
  six times, when the stack reports it busy (`false` before API 33,
  `ERROR_GATT_WRITE_REQUEST_BUSY` from it: nothing was queued), and
  asks for `CONNECTION_PRIORITY_HIGH` for the session. A callback
  status of 143 (`GATT_CONNECTION_CONGESTED`) is not a dropped write:
  Bluedroid reports it when L2CAP accepted the Write Command and the
  channel congested on it (a write refused while congested fails with
  129, `GATT_INTERNAL_ERROR`). Chunks carry no sequence numbers
  (§8.3.3.1.1.6), so writing that chunk again would corrupt the message
  on the other side; it counts as sent, and the next chunk waits 50 ms
  for the channel to drain. Host tests cover the pacing, the busy
  retries and the congestion backoff; the iOS client already waits for
  `canSendWriteWithoutResponse` and needs none of this.
- **`respond` never leaves the session in `Responding`:** it handled
  only the transport's own error from sending, so anything else left
  the state there, where the idle timeout doesn't run and `decline`
  does nothing: only `cancel()` ended the session. Its caller cancelled
  before anything is sent (while the holder key signs) puts the request
  back, as a `WalletException` does: nothing left the wallet, and the
  holder can answer again or decline. Cancelled as Go's respond
  returns, the session ends as `Cancelled` though nothing was sent:
  `Deferred.await` reports the cancellation even when the call has
  completed, and Go's session is over by then, so the request can't
  stand. Cancelled while the response is being sent, the session ends as
  `Cancelled`: the reader may hold part of the response, so it can't be
  sent again. A cancellation from inside the transport, its caller
  still active (a timeout of its own), ends it as `Failed` with a
  `ProximityException`, not as the caller's cancellation. Any other
  error from sending ends it as `Failed`. The KDoc of `respond` lists what it
  throws and the state each leaves.
- **A reader that ends the session while the holder responds leaves
  `ReaderEnded`, and its termination after the response doesn't fail
  it:** the receive loop runs on through `Responding`, so a reader
  message there went to Go, whose "ended" event ended the session,
  racing `respond`. After the response, a reader's termination (the
  NFC data retrieval reader always answers the response with one, over
  the last APDUs; a BLE reader may send status 20) can reach the loop
  before `respond` has recorded the response sent, while Go's session
  is already over: Go classified it as "session closed" and the session
  ended as `Failed` instead of `Presented` (the flaky
  `combinedEngagementRoundTrips`, in its NFC data retrieval rounds).
  Before the response, Go is busy with `respond`, which holds its
  session, and classified the message only afterwards, as "session
  closed" too: the session ended as `Failed`, or the send to the
  departed reader failed it. Now a message, or a disconnection, while
  `Responding` is noted, since the reader can send nothing but a
  termination then, and `respond` reports the outcome, as it does the
  transport's failures: the response sent, `Presented`; before it was
  sent, nothing is sent, the state is `ReaderEnded`, and `respond`
  throws `ConnectionLost`. Swift mirrors it. Instrumented and XCTest
  cases hold the holder key's signature, or the response's send, to put
  a termination in each window.

### Phase 10 findings: the iOS SDK

- **The same shape as Android's:** `ProximityPresentation` and
  `ProximityReader` sessions with an `AsyncStream` of states, over a
  `ProximityTransport`: `GattServerTransport` (CBPeripheralManager) and
  `GattClientTransport` (CBCentralManager), each on its own serial
  queue, in Swift 6 mode.
- **A peripheral isn't told of disconnections:** iOS reports only the
  central unsubscribing, which the holder takes as the reader leaving.
- **Back-pressure is the platform's:** `updateValue` returning false
  waits for `peripheralManagerIsReady`, and writes without response
  wait for `canSendWriteWithoutResponse`. Chunk sizes come from the
  central's `maximumUpdateValueLength` and the peripheral's
  `maximumWriteValueLength`.
- **A queue that never drains ends the session:** a send waits up to
  5 s for that room. Its timeout was the library's internal one, which
  the sessions don't take as a transport failure: `respond` passed it
  to the app and left the session in `Responding`, and a reader failed
  with an internal error. The transports now throw their own error, so
  the session fails as `ConnectionLost`. A peripheral whose session
  fails (the central unsubscribes or ends it, Bluetooth turns off) also
  fails a send waiting for room at once, as the central already did:
  its chunk was never queued, and sends no later chunk once its
  session has failed, as Android's does: `updateValue` could still
  take one while the queue had room, and a response the reader never
  got would seem sent. This is read from the code: not yet run on a
  device. Not looked into: whether a send can return normally after
  the other device has gone without CoreBluetooth reporting it.
- **Apps need `NSBluetoothAlwaysUsageDescription`** in Info.plist.

### Phase 10 findings: the demos

- **Two Android emulators can try BLE:** the emulator's own Bluetooth
  (netsim) carries a real GATT session between two of them on one Mac.
  The holder's debug build logs its QR code's text, and an `mdoc:` link
  hands it to the reader. A full presentation ran that way:
  - the holder saw the test reader as verified
  - it shared one element after the screen lock prompt
  - the reader verified it

  The iOS Simulator has no Bluetooth, so iOS needs devices.
- **`respond` never leaves the session in `.responding`:** as on
  Android. A cancelled caller before anything was sent already put the
  request back. Cancelled while the response is being sent, the session
  now ends as `.cancelled`, and any other error from sending ends it as
  `.failed`: both used to leave `.responding`, which only `cancel()`
  ended.
- **Two iPhones** (2026-11-12, an iPhone 14 Pro Max and an iPhone 11
  Pro, the demo app built from OID4VCWallet 0.35.0's code, against the
  passport-vdc demo): a full presentation ran each way, each phone in
  turn holder and reader. The reader scanned the holder's QR code, and
  the session ran over BLE in mdoc central client mode (the holder the
  BLE central), as the iPhone 14's reader screen showed. With the
  holder offering only mdoc peripheral server mode (the holder the BLE
  peripheral), it ran each way too. The holder showed the demo reader
  as verified, the responses were device-signed (not deviceMac), and
  the reader verified them. iPhone ↔ Android (#933),
  deviceMac on a device, and the negative cases (cancel while
  connecting, Bluetooth off mid-session, a second reader nearby) are
  still to run.
- **A demo reader identity:** the test services and passport-vdc's demo
  give reader mode a key and certificate under a CA the wallets
  recognize (`mdoc_reader_roots`), so a holder sees it as verified. The
  key arrives in the configuration, a demo shortcut; a real reader makes
  its own in the Secure Enclave or Android Keystore.
- **Each side is a tab:** reader mode was at first a setting, which
  hid it, and sharing in person a button in the top bar. Both demos now
  have a bottom bar in each platform's own component (a Material
  `NavigationBar`, a SwiftUI `TabView`): Wallet, Present (its QR code
  at once, a new session after each, ended on leaving the tab) and
  Verify (the reader, which an `mdoc:` link opens).
- **iOS can't read a certificate's fields:** beyond a subject summary,
  Security has no public API. The request carries each reader
  certificate's fields from Go, for the certificate page.

## Phase 11 findings: issuers outside HAIP

The libraries were HAIP-only: every issuance authenticated with a
Wallet Attestation and proved its keys with a Key Attestation, so an
OpenID4VCI issuer that asks for neither — an in-house mdoc issuer
redeeming pre-authorized codes anonymously, with jwt proofs — couldn't
be received from at all. Issuance now follows the issuer's metadata
(walletflow's `ProfileOpenID4VCI`), with HAIP an opt-in profile.

- **The provider is optional:** `NewWallet` takes a nil
  `WalletProvider`, and the Swift and Kotlin `Wallet`s already took an
  optional one. Without it, the wallet receives only from issuers that
  ask for no attestation. One whose Authorization Server needs a Wallet
  Attestation fails with `client_auth_unsupported` before the holder
  sees the offer; one requiring a key attestation fails with
  `proof_unsupported` when the credentials are requested. The demos'
  `provider_url`, and the configuration's `client_id` and
  `redirect_uri`, are optional to match.
- **`issuance_profile`:** `"openid4vci"` by default, or `"haip"`,
  refusing issuers outside HAIP 1.0 with `profile_violation`. Under the
  default, a HAIP issuer's offers are still received, with a Wallet
  Attestation — but anonymously where its Authorization Server also
  allows that, and with plain jwt proofs where it doesn't require a key
  attestation. A Bearer access token, which an Authorization Server may
  issue in place of a DPoP-bound one, is taken only with
  `allow_bearer_access_tokens` (not under `"haip"`), and otherwise
  fails with `bearer_access_token`.
- **A public client's refresh:** a grant from an anonymous redemption
  has no instance key. Its record says `"client_auth": "none"` and keeps
  the DPoP key its refresh token is bound to, so the refresh needs no
  attestation. Every record from before has no `client_auth`, and still
  refreshes with its instance key.
- **Unbound credentials:** one whose configuration declares no
  cryptographic binding is refused (`proof_unsupported`) before the
  holder sees the offer: anyone holding a copy could present it.
- **Within ABI 12:** each change is a new field, a new code for a new
  situation, or a call that accepted nil and now does something with it,
  so an older wrapper still works (it shows a new code as "Something
  went wrong."). It's still a behaviour change: an older wrapper sends no
  `issuance_profile`, so its wallet follows the default and receives
  from issuers outside HAIP. An app that relied on the old strictness
  sets `"haip"`.

## Shared stores across processes (ABI 13)

The iOS app and its document provider extension open a `Wallet` each
over one App Group store; an Android app may run a store's users in
more than one process too. walletflow's locks were per Wallet, so two
processes could present one copy as unused, complete one authorization
twice, or redeem one refresh token twice.

- **One atomic primitive:** the app's `CredentialStore` gains
  `CompareAndSwap(id, expected, record)`, which replaces (or, with an
  empty record, deletes) a record only if it's still what the wallet
  read, and returns what was there. The Go adapters build walletflow's
  atomic operations on it — `Update`, `UpdateGrant`,
  `ConsumeAuthorization` — reading again when another process got in
  first. A refresh claims its grant in the store while it redeems the
  token; another process's refresh then fails as `unavailable` with
  the detail `refresh_in_progress`.
- **The file stores lock their directory:** `FileCredentialStore` takes
  an exclusive lock on a lock file in its directory for every write and
  swap — `flock` on iOS, a `FileChannel` lock (with a lock per
  directory inside the process, which a `FileChannel` lock isn't) on
  Android. Reads take no lock: each record is replaced by an atomic
  rename, so a reader sees one whole record, and a listing skips a
  record deleted under it.
- **Suspension:** iOS terminates a suspended process that holds a file
  lock in a shared container (0xdead10cc). The lock is held only across
  one record's read, compare and write — never across a network request
  or the holder — so the window is milliseconds, not the whole
  presentation.

## Several documents in one response (ABI 15)

A reader's DeviceRequest can ask for several documents, and ISO/IEC
18013-5 lets the holder answer any subset in one DeviceResponse. The
holder now does, in person and over the Digital Credentials API
(`RespondDocuments`; Kotlin and Swift `respond(answers)`), and the
reader asks for several (`RequestDocuments`). Findings:

- **Where the encoding lives.** `oid4vpmdoc` stays HAIP's
  one-document form (HAIP §5.3.1 returns each mdoc in its own
  DeviceResponse, which OpenID4VP's verifier relies on).
  `internal/mdocresponse` carries several, for `proximity` and
  `mdocdcapi`; with one document its bytes are `oid4vpmdoc`'s.
- **All or nothing.** Every answer is checked and every copy reserved
  before any key signs; the keys sign in the request's order, each
  document choosing MAC or signature on its own. A failure or a
  cancelled prompt releases every copy and sends nothing; Terminate or a
  cancelled operation between keys stops before the next prompt.
- **No `documentErrors`.** A document the holder leaves out is absent,
  as a declined request sends a termination rather than errors: listing
  it would tell the reader the holder declined it.
- **One credential, one document.** A credential answering two
  DocRequests is refused: the reader would see one holder key and
  status entry twice and learn nothing new.
- **Linkability** is reported per credential (`linkable_credentials`),
  as OpenID4VP's `Presented.Linkable` is; `linkable` is whether any.
- **Holder prompts.** Android ties a per-use key's authentication to
  one `Signature` (one `BiometricPrompt.CryptoObject`), so per-use
  holder keys prompt once per document. `holderAuthenticationTimeout`
  (off by default) makes new holder keys time-bound: one
  prompt then covers the response, unlocking the device counts, and any
  code in the app can use the keys during the window. Time-bound keys
  also agree keys, so they can answer with DeviceMac. On iOS an
  authentication belongs to an `LAContext`: `KeychainKeyStore` shares
  one across a `respond(answers:)` call's holder keys and invalidates it
  after, so the keys don't change and the holder is asked once. The
  context is the calling thread's, not the process's: a C call into Go
  keeps its thread until it returns, and Go signs synchronously, so the
  key store is called back on that thread. A holder key any other call
  uses at the same time (another presentation, on another thread) asks
  for itself.
  Developers report the reuse failing in some iOS releases; check it on
  a device.
- **Not yet:** enforcing the second edition's `DeviceRequestInfo`.
  The holder now decodes and shows it (see "Second-edition request
  information (ABI 15)" below), but a reader's alternative document
  sets aren't enforced; an answer list is already their shape.
- **The demo apps** ask for and answer several documents in person,
  and the iOS document provider extension answers several in one
  Safari response, with one holder confirmation. iOS offers the
  extension only the doctypes its entitlement lists and the app
  registers, which in the demo is the Photo ID alone, so until another
  type is added there Safari hands it one document at a time.

## Second-edition request information (ABI 15)

Issue #1017. A reader may sign the whole request (`readerAuthAll`) and
send use cases with purpose hints (`deviceRequestInfo`), in the ISO/IEC
18013-5 second-edition draft's form as Multipaz 0.102.0 builds it.
Before this, the holder parsed only the documents: a request signed
only as a whole looked unsigned, so `require_trusted_mdoc_reader`
refused a reader that could have been recognised, and the hints never
reached the app.

- **Go.** `proximity.DecodeDeviceRequest` and `VerifyDeviceRequest`
  read the whole request and verify every signature in it;
  `walletflow.ProximityPresentation` uses them, and its `RequestInfo()`
  is the accepted request's information. The reader is the first
  trusted whole-request signer, never a per-document one standing in
  for it; whether a verified whole-request signature covers the
  information is reported apart, as `signed`. See `proximity/README.md`.
- **The gomobile ABI** stays at 15. `Request()` gains `request_info`,
  an explicit `null` when there is none (ABI.md). No call or error code
  changed, and the existing wrappers ignore a member they don't know.
- **Kotlin** is where compatibility breaks. `ProximityPresentation.Request`
  is a public data class; a defaulted `requestInfo` constructor
  parameter keeps existing calls compiling, but its constructor,
  `copy` and `componentN` methods change in the binary: an app or
  library compiled against an earlier OID4VCWallet must be rebuilt
  against this one. Its API is otherwise unchanged. Keeping the old
  binary shape would have meant a separate accessor for information
  the consent screen reads with the request; the rebuild was preferred.
- **Swift** gains a stored `requestInfo` property on `Request`, whose
  initializer stays internal: source using the struct keeps compiling.
  Rebuild against the new framework as for any release.
- **Releases.** The gomobile ABI number can't tell a wrapper with
  `request_info` from one without, so the Kotlin and Swift libraries
  carrying it are released from one commit with one version, named in
  their release notes.
- **Evidence.** Go tests, fuzzing, and Multipaz interop cases in
  `interop/multipaz` plus a fixture bundle built and signed by Multipaz
  that the Go tests verify offline. The use cases' shape is the CD
  ballot resolution draft's (§10.2.5); its validity rules are the
  library's profile, not a conformance claim. Not yet: a run on phones
  over BLE.
- **Advertised in the engagement** (issue #1183). The holder's
  engagements were version 1.0 with no capabilities, and some readers
  (Multipaz's Identity Reader among them) send `deviceRequestInfo` only
  to an mdoc advertising the second edition's ExtendedRequestSupport,
  so `request_info` was always `null` against them. Every engagement,
  QR or NFC, is now version 1.1 with `6: {4: true}` and an empty
  originInfos (`5: []`, as Multipaz writes for ISO/IEC TS 18013-7:2024).
  No call, JSON shape or wrapper API changed. The SessionTranscript
  takes the engagement bytes as sent on both sides, which an end-to-end
  test checks. The advertisement follows the CD ballot resolution
  draft's §9.1, under which it means the mdoc parses `useCases`,
  `alternativeDataElements` and `issuerIdentifiers`: the holder parses
  all three, the last two from the next item on.
- **Document request information.** Each document request's
  DocRequestInfo (its ItemsRequest's `requestInfo`, the draft's
  §10.2.4) was ignored. `proximity.DocRequest.RequestInfo` now carries
  its `alternativeDataElements` and `issuerIdentifiers`, within fixed
  limits, nil with `RequestInfoError` when unreadable; `walletflow`'s
  `MdocRequest.RequestInfo` and each document's `request_info` in
  `Request()` (additive within ABI 15) expose it, and Swift's and
  Kotlin's `MdocPresentation.Document` carry it as `requestInfo`
  (Kotlin code compiled against an earlier release must be rebuilt).
  Nothing is enforced, and a response still discloses only requested
  elements: an app can show alternatives but not answer with one, and
  issuer identifiers aren't matched against held mdocs.

## Key Attestations name the issuance's instance key (ABI 15)

The Wallet Provider protocol ([WALLET_PROVIDER.md](WALLET_PROVIDER.md))
records each issuance's instance key with its first Wallet
Attestation and gives it a status list entry of its own; a Key
Attestation carries that entry, so `POST /v1/key-attestation`
requires the issuance's `instance_key`.

- **Through every layer:** walletflow's `WalletProvider.KeyAttestation`
  takes the instance key, and so does the gomobile `KeyAttestation`
  (`instanceKeyJWK`), the Kotlin `KeyAttestationRequest.instanceKey`
  (as `KeyEvidence`, which the adapter finds by key, as it does the
  holder keys; its chain went with the Wallet Attestation) and the
  Swift `keyAttestation(instanceKey:keys:nonce:)`. The JWK-only Kotlin
  `keyAttestation` gains it too, so a provider implementing only that
  can still send it.
- **The issuance that has none:** one that redeems a pre-authorized
  code without client authentication, or refreshes a grant with none,
  never makes an instance key to authenticate with. For a Key
  Attestation it makes one and has `WalletAttestation` attest it,
  sending that Wallet Attestation nowhere, and deletes the key when
  the issuance ends. That needs `client_id`; without one, the request
  fails with `proof_unsupported`.
- **The demo provider:** the passport-vdc service's `/key-attestation`
  takes an optional `instance_key` with `instance_key_proof`, the key's
  signature over the nonce and the holder keys' thumbprints, and issues
  under that key's instance (`400` for one no Wallet Attestation
  recorded, or a proof that doesn't verify). An instance key is no
  secret, so one named without the proof, or none, as an older demo app
  sends, gets its shared holder instance.
- **The demo apps sign the proof** with the instance key in the app's
  key store, through the `KeyStore`'s `sign`. The provider callback
  gets the key's JWK, not a signer: the Kotlin library also names the
  key (`KeyEvidence.keyID`), while the Swift
  `keyAttestation(instanceKey:keys:nonce:)` gives only the JWK, so the
  iOS app compares it with each `KeychainKeyStore` key's public key.
  Instance keys never need user presence, so the proof never prompts.
  A key the app can't sign with fails the Key Attestation: sent without
  the proof, it would come back under the shared instance unnoticed.

## Cancelling a callback's wait (ABI 15)

An `Operation` reaches every request Go makes, but not the app's
callbacks: `crypto.Signer` takes no context, so a holder key's `Sign`
waiting for the holder — a BiometricPrompt, the Face ID sheet — held a
cancelled call until the holder answered. And a Wallet Provider call
Go stopped waiting for ran on in the app.

- **The signal crosses the boundary as a callback:** Go tells a
  `CallbackCanceller`, set with `Wallet.SetCallbackCanceller`, which
  use to end: `CancelKeyUse(id)` for a key's `Sign` or `Agree`,
  `CancelProvider(instanceKeyJWK)` for a provider call. Additive within
  ABI 15: the KeyStore and WalletProvider are unchanged, and a wallet
  without one waits as before. The Swift and Kotlin `Wallet`s set
  theirs, over the app's `KeyStore.cancelKeyUse` (a default that does
  nothing) and their own provider adapters.
- **Which call a key is for:** walletflow loads each key with the
  call's context (`KeyStore.Key(ctx, id)`), and the mobile key keeps
  it. A key outlives that call when a session keeps it, as an
  issuance's DPoP key does across its calls, so a context already done
  when a use begins isn't taken for this call's: only one that ends
  while the use runs is told. Holder keys are loaded by the call that
  signs with them, and walletflow checks for cancellation between them.
- **Keys are named by ID:** a copy's holder key is used by one call at
  a time (its reservation), and instance and DPoP keys are each
  issuance's own, so the ID is enough. A provider call is named by its
  issuance's instance key, which both `WalletAttestation` and
  `KeyAttestation` are given.
- **The race:** a cancel that comes before the callback has begun to
  wait has nothing to end, so Go repeats it every 50 ms for up to a
  second, until the callback returns.
- **The error:** a key use that fails once told is `cancelled` (or
  `network` for the Operation's timeout), not `platform`, and doesn't
  wrap the context's error: wallet's `RespondSelection` signs the Key
  Binding JWT inside the call that sends it, and walletflow counts a
  context error from it as `delivery_unknown`. Nothing was sent, and
  the holder can answer again.
- **Kotlin:** `AndroidKeystoreKeyStore` runs its `HolderAuthenticator`
  in a coroutine it cancels on `cancelKeyUse`, and
  `BiometricPromptAuthenticator` already cancelled its
  `CancellationSignal` on its coroutine's cancellation, which dismisses
  the prompt. The provider adapter cancels the provider's coroutine;
  `HttpWalletProvider`'s `HttpURLConnection` can't be interrupted, so
  its request ends when it does, Go long since returned, and at its
  timeout at the latest, when a watchdog disconnects it.
  (`HttpURLConnection`'s own timeouts bound only the connect and each
  read: until OID4VCWallet 0.43.0 an answer trickled a byte at a time
  held the request, and the `registering` lock every Wallet Attestation
  waits for, as long as its sender liked.) A call waiting for that
  lock, a coroutine `Mutex`, stops when cancelled.
- **Swift:** `KeychainKeyStore` gives each use an `LAContext` of its
  own (or the presentation's shared one) through
  `kSecUseAuthenticationContext`, and `cancelKeyUse` invalidates it,
  which dismisses the sheet. Keys kept only in memory
  (`persistent: false`) are used without one and can't be cancelled.
  The provider adapter cancels the provider's Task, which ends a
  `URLSession` request, and a wait for another call's registration or
  assertion (`HttpWalletProvider`'s `registering` and `asserting`
  locks), which until OID4VCWallet 0.43.0 waited for that call to
  finish.
- **Not cancelled:** `KeyStore.CreateKey`, which in the Kotlin library
  waits for the provider's attestation challenge, and a proximity
  session's `Terminate`, which ends a `Respond` between keys but not
  during a prompt.
- **Verified** by Go tests with a key store that waits as a prompt
  does, end to end through a presentation, and by the Swift and
  Kotlin libraries' unit tests with fakes; the prompts' dismissal on a
  device is yet to be tried.

## Open questions

- The Wallet Provider's production design, and whether it belongs in
  this repository: settled. `walletprovider` is a Wallet Provider that
  attests only after checking platform evidence that it's talking to
  the genuine app: App Attest on iOS (`walletprovider/appattest`), and
  on Android the Android Key Attestation chains the Kotlin library
  hands it (`walletprovider/androidkey`;
  [Platform evidence for keys](#platform-evidence-for-keys)). Both
  libraries' `HttpWalletProvider` is its client. The passport-vdc
  demo's provider attests over that protocol for the apps it's started
  with: `-ios-app` for the iOS demo on a device, with App Attest
  evidence (development environment keys accepted, as a development
  build's are; see [ios/DemoWallet](ios/DemoWallet/README.md)), and
  `-android-app` for an Android app, with Android Key Attestation. Its older API, which the iOS
  demo uses in the Simulator (which has no App Attest), attests any
  caller, and answers `403` once `-ios-app` is set; for Android keys it
  verifies their chains (signatures, the key, the challenge), refusing
  an emulator's only with `-require-hardware-key-attestation`.

## Combined engagement preview

Android added `startCombinedPresentation` as an addition within ABI
version 12 (before version 13), changing no existing public API signature. It reuses the serialized NFC owner registry and proximity
consent state machine. Independent ephemeral keys prevent cross-offer transcript
reuse; the native arbiter claims QR at BLE State-start or NFC at application
SELECT. QR resources stop before gated NFC BLE starts. NFC data can omit QR when
Bluetooth permissions are absent. On phones at 6aef12e, combined engagement passed
with Multipaz (the tap won and QR was withdrawn), and with a second wallet
registered for the same AID the presenting app held foreground preference
and released it once the session ended.

The two offers have independent ephemeral keys, DeviceEngagements and
service UUIDs. QR uses a null Handover; NFC uses exactly `[Hs, null]`
(static) or `[Hs, Hr]` (negotiated). Selection switches the Go session
before any request is processed; consent and response remain one state
machine. This avoids assuming permission to reuse one EDeviceKey across
engagement mechanisms: the Annex D vectors cover transcript
construction, but don't establish that key reuse is permitted. The
additive method keeps the JVM descriptors and default-argument bridges
of the existing QR and NFC APIs unchanged; `CombinedPresentation`
delegates the existing state and consent flow.

## Issuers whose offers a wallet takes (ABI 16)

A pre-authorized offer's transaction code goes to the issuer the offer
names, at `RedeemPreAuthorizedCode`, before the wallet has seen
anything that issuer signs: `issuer_roots` judge it only when its
credential arrives. An attacker can therefore send a holder an offer
naming its own issuer beside a genuine service's PIN prompt, and
collect the PIN (OpenID4VCI 1.0's Security Considerations,
"Transaction Code Phishing"). From ABI 16, a Wallet that receives
credentials decides which issuers' offers it takes, in development
too, or `NewWallet` refuses its configuration (`invalid_input`):

- `credential_issuers` (Swift and Kotlin `issuers.credentialIssuers`)
  lists the Credential Issuer Identifiers it takes offers from:
  `StartIssuance` refuses any other with `untrusted_issuer`, before
  fetching that issuer's metadata or asking for the PIN. Resuming an
  authorization, refreshing a credential and polling a deferred one
  refuse an issuer the list no longer names the same way, keeping what
  the wallet holds from it. The demo apps
  take this way, listing the passport-vdc demo's issuer (the state
  directory's `credential-issuers`, which `cmd/demo` writes), since
  the demo's metadata signer certificate names no issuer.
- `issuer_metadata_roots` with `require_signed_issuer_metadata` and
  `require_issuer_metadata_name` (`issuerMetadata.roots`,
  `requireSigned` and `requireName`) takes only issuers whose metadata
  is signed under those roots by a certificate naming them, also
  checked in `StartIssuance`: the way that scales to an ecosystem whose
  issuers aren't known in advance. It may be combined with the list.
- `allow_any_credential_issuer` (`issuers.allowAnyCredentialIssuer`)
  takes any issuer's offer, alone, and leaves the phishing above to
  the app.

Either way, the PIN prompt leads with the offer's `credential_issuer`:
`issuer_name` is the issuer's own metadata, which unsigned metadata
lets it choose. See SECURITY.md, "Transaction code phishing".

Swift and Kotlin host tests cover committed-peer writes and disconnects in the BLE servers.
After a verified response the reader sends SessionData status 20 before GATT End
when the holder left the session open (ISO/IEC 18013-5 second-edition CD,
clause 12.2.4). Android NFC completes the final APDU exchange before closing the tag.

## A key-attested proof names its key in jwk (ABI 21)

ABI 15 made the index form (`kid` `"0"`) the default for a jwt proof
carrying a key attestation, on the reading that ETSI TS 119 472-3
requires it. It doesn't: it has the proof signed by the first attested
key (CRED-REQ-4.6.1.2-07) and says nothing of how the header names it.
OpenID4VCI 1.0 gives an index in `kid` no meaning, and Credo's,
EUDIPLO's and ProtocolSoup's issuers refuse one, where all three take
`jwk`; only the EUDI reference PID issuer requires it. ABI 21 makes
`jwk` the default, and replaces `proof_key_by_jwk` with
`proof_key_by_index`. The lesson kept here: one implementation's
requirement, and the specification it names for it, are checked against
that specification's text before they become a default.

## No-op configuration keys removed (ABI 20)

Two configuration keys had been kept, accepted and ignored, after the
behaviour they asked for became the default: a ProximityReader's
`require_mdl_signer_eku` (the default document signer check requires
the mDL document signer extended key usage; deprecated within ABI 15
with a removal promised "at the next ABI version", then carried
through four more) and a Wallet's `proof_key_by_index` (naming a
key-attested jwt proof's key by its index has been the default since
OID4VCWallet 0.36.0). An app setting either believed a policy applied
where nothing changed. ABI 20 removes both, with the Go API's own
deprecated identifiers (UPGRADING.md), so `NewWallet` and
`NewProximityReader` refuse them as unknown keys (`invalid_input`),
as the wrappers' strict decoders do; `NFCCommandSelectDataNoFCI`, no
longer reported since ABI 15, goes too, its value retired and not
reused, so the other kinds keep theirs. The Swift and Kotlin libraries drop `proofKeyByIndex` and the
reader's reading of the old key; a configuration setting neither is
unchanged. The lesson kept here: a key kept "for compatibility" past
the version that promised its removal is a false promise in ABI.md
and a trap for an integrator keeping a migration branch for it, so a
removal promised for the next version goes at the next version.
