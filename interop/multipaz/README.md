# Multipaz interop

Interop with [Multipaz](https://github.com/openwallet-foundation/multipaz),
the OpenWallet Foundation's identity library (formerly Google's
identity-credential), from its published JVM library: its mdoc reader,
holder, Annex C verifier and wallet, OpenID4VP wallet and Verifier, and
OpenID4VCI wallet and issuer, against OID4VCgo's.
[`run.sh`](run.sh) runs every case, from
[`.github/workflows/multipaz-interop.yml`](../../.github/workflows/multipaz-interop.yml).

## Cases

| Direction | Case | Expected |
|---|---|---|
| Multipaz reader → OID4VCgo's holder (`walletflow`) | mDL, QR engagement, reader authentication, device signature | Multipaz verifies it; only the requested elements disclosed; the holder recognizes the reader |
| | The same, deviceMac | Multipaz verifies the MAC |
| | The reader requests `age_over_19` from an mDL holding signed `age_over_18` and `age_over_21` true | Multipaz verifies the device signature and the disclosure of `age_over_21` alone |
| | The reader's certificate under a CA the holder doesn't trust | the holder shows the reader as untrusted |
| Multipaz reader, second edition → OID4VCgo's holder (`walletflow`) | A request for the mDL and a second document, signed only as a whole (`readerAuthAll`), with `deviceRequestInfo`: two use cases, purpose hints (one negative), an extension | Multipaz reads `EXTENDED_REQUEST_SUPPORT` in the holder's engagement (each case checks it); the holder recognizes the reader; its request information is the use cases sent, signed; Multipaz verifies the answer |
| | The same, with present but empty information | the reader recognized; the information present, empty, signed |
| | The same, with no information | the reader recognized; no information |
| | Signed per document and as a whole by the trusted reader | the reader recognized; the information signed |
| | Signed as a whole by an untrusted reader, then by the trusted one | the trusted one is the reader |
| | Trusted per-document signatures, the whole request signed only by an untrusted reader | the holder shows the reader as untrusted (no fallback to the documents' signer), the information still signed |
| | The whole-request signature made over another session's transcript | the holder refuses the request unshown (`untrusted verifier`, the signature doesn't verify) and sends a session termination, which Multipaz reads |
| OID4VCgo's reader (`proximity`) → Multipaz holder (`Iso18013Presentment`) | mDL, QR engagement, reader authentication, device signature | OID4VCgo verifies it. Multipaz recognizes the reader and shows retention for `family_name` alone at consent |
| | The same, deviceMac | OID4VCgo verifies the MAC |
| | An X448 engagement and a signature-authenticated mDL | OID4VCgo decrypts the response and verifies the requested elements |
| | The mDL from an IACA the reader doesn't trust | the reader refuses it |
| | A DeviceResponse signed over another session transcript | the reader refuses it |
| Multipaz verifier → OID4VCgo's wallet (`walletflow`), Annex C | `org-iso-mdoc` request signed by the reader | Multipaz decrypts and verifies the answer; the wallet names the reader |
| | Signed under a CA the wallet doesn't trust | the wallet names no reader |
| OID4VCgo's verifier (`mdocdcapi`) → Multipaz wallet, Annex C | `org-iso-mdoc` request signed by OID4VCgo's reader | OID4VCgo decrypts and verifies the answer |
| | An unsigned request, answered as if from another origin | the verifier refuses it (HPKE open fails: its info is the session transcript) |
| | The mDL from an IACA the verifier doesn't trust | the verifier refuses it |
| Multipaz wallet → `cmd/conformance-verifier`, OpenID4VP 1.0 | SD-JWT VC PID, cross-device (`x509_hash`, `direct_post.jwt`, `request_uri_method` `get`) | verified |
| | mDL, cross-device, `request_uri_method` `post` | verified |
| | PID and mDL over the Digital Credentials API (`openid4vp-v1-signed`, `dc_api.jwt`) | verified |
| | The PID from an issuer the verifier doesn't trust | the verifier refuses it |
| `walletflow` → Multipaz Verifier (`VerificationSession`), OpenID4VP 1.0 | PID and mDL, cross-device (signed `x509_hash` request, `direct_post.jwt`) | Multipaz verifies it: the claims asked for, only, under OID4VCgo's IACA |
| | PID and mDL over the Digital Credentials API | Multipaz verifies it |
| | The Verifier under a CA the wallet doesn't trust | the wallet refuses it |
| | An `x509_hash` client_id naming another certificate than the one signing the request | the wallet refuses it |
| | The request's nonce changed (signed again by the Verifier's key), so the SD-JWT VC's Key Binding JWT names another nonce | Multipaz refuses it (`Failed verification of nonce`) |
| | The same for the mDL, so its DeviceSignature is over another session transcript | Multipaz refuses it (`Device authentication signature failed to verify`) |
| | The request names and is signed by another Verifier the wallet trusts, so the Key Binding JWT's `aud` is another client_id | known, not a control: Multipaz accepts it (finding 2); the run fails if that changes |
| | PID and mDL, cross-device: the presentation's status list reference (`VerifiedPresentation.revocationStatus`) checked with Multipaz's `CachingRevocationChecker`, under OID4VCgo's IACA | VALID, the list's signature verified |
| | The same credential revoked by its issuer (the peer's `status_set`) after that presentation, and presented again | Multipaz's checker reads it INVALID, the signature verified |
| Multipaz wallet ← `cmd/conformance-issuer`, OpenID4VCI 1.0 | SD-JWT VC PID and mdoc PID, authorization code (PAR, PKCE, `scope`), Wallet Attestation and PoP, DPoP, Key Attestation proof | issued, under OID4VCgo's CAs |
| | A pre-authorized code: Multipaz asks for the configuration by `authorization_details`, then requests it by `credential_configuration_id` | the issuer refuses it (§8.2: use `credential_identifier`) |
| | A Wallet Attestation from an attester the issuer doesn't trust | the issuer refuses it (`invalid_client`) |
| | A Wallet Attestation valid for 2000 days, as Multipaz's local backend makes them | the issuer refuses it (at most a day) |
| `walletflow` ← Multipaz issuer, OpenID4VCI 1.0 | mDL and PID (mdoc and SD-JWT VC), pre-authorized code, Wallet Attestation and PoP, DPoP, Key Attestation proof | issued, and pass the wallet's checks |
| | A Wallet Attestation from an attester Multipaz's issuer doesn't trust | Multipaz's issuer refuses it |

Each control is checked for its reason, not just for a failure.

### Status lists

The PID and mDL walletflow holds each name an entry in a Token Status
List the peer publishes as an issuer does ([`scripts/peer`](scripts/peer)'s
`status.go`): a `statuslist.Allocator` hands the credential its index,
at random, and keeps its status, and a `statuslist.Publisher` signs
the list from it on each fetch, by the credential's own issuer (the
PID's signer, the mDL's Document Signer, each under OID4VCgo's IACA),
over TLS on loopback, the tokens carrying no `ttl`. Multipaz's Verifier
doesn't check status itself: it hands its app each verified
presentation's status reference (`VerifiedPresentation.revocationStatus`),
and the driver checks it as a Multipaz app does, with
`CachingRevocationChecker` (`onlyTrusted`, `bypassCache`), given
OID4VCgo's IACA: Multipaz fetches the list, verifies its signature and
`x5chain`, and reads the entry. The control then has the issuer side
revoke the credential (`Allocator.SetStatus`), walletflow presents it
again, and Multipaz's checker must read INVALID from a list whose
signature it verified: the two presentations differ in that status
alone. The credential is made valid again after, for the cases that
follow. Multipaz asks for the CWT form first (`Accept:
application/statuslist+cwt, application/statuslist+jwt;q=0.9`), so it
reads both lists as CWTs, the PID's included; neither form's `ttl` nor
a SUSPENDED status is exercised (the lists take 1 bit).

### What Multipaz sends that OID4VCgo is lenient about

OID4VCgo accepts some inputs a specification says to refuse
([SPECIFICATIONS.md](../../SPECIFICATIONS.md#known-leniencies)), so an
implementation that started sending one would pass unnoticed. Where
Multipaz sends OID4VCgo one of them, the run records what it sent, logs
it on the case's `ok` line, and fails an `observed:` case if it differs
from what Multipaz 0.102.0 sends (the values in
[`Observed.kt`](driver/src/main/kotlin/oid4vcgo/interop/multipaz/Observed.kt)).
`scripts/peer` records walletflow's side as the responses arrive; the
driver records the PoPs its Multipaz wallet sends.

| What | From | Multipaz 0.102.0 sends |
|---|---|---|
| The response encryption key's `alg` and `kid` in `client_metadata.jwks` (OpenID4VP 1.0 §8.3 requires `alg`) | its Verifier, cross-device and over the DC API | one key, `alg` `ECDH-ES`, with a `kid` |
| `token_type`, to walletflow's DPoP-proved Token Request (walletflow refuses a `Bearer` token without `AllowBearerAccessTokens`, and always under `ProfileHAIP`, which this driver uses) | its issuer's Authorization Server | `DPoP` |
| `credential_request_encryption.jwks` (OpenID4VCI 1.0 §12.2.4 requires `kid`) | its issuer's metadata | none: request encryption isn't offered, so this isn't exercised |
| The Client Attestation PoP's `iss` (draft-ietf-oauth-attestation-based-client-auth-07 §5.2 requires it) | its wallet, to `cmd/conformance-issuer` | the `client_id` |

Each follows the specification, so none is a finding.

## How it's set up

- **Two programs, whole messages.** [`driver`](driver) is a Kotlin
  program on Multipaz's library; it starts [`scripts/peer`](scripts/peer),
  OID4VCgo's side, and exchanges each message with it as base64url in
  one JSON object per line. Neither side has a radio: the driver hands
  Multipaz's holder the reader's messages through an `MdocTransport` of
  its own, as Multipaz's own tests do.
- **Each side's own certificates.** Multipaz's IACA, document signer
  and reader certificates come from its `MdocUtil` generators; OID4VCgo's
  from the generators its OIDF conformance runs use, to ISO/IEC 18013-5
  Annex B. Each side trusts the other's IACA and reader CA, written to
  the work directory at start.
- **OID4VCgo's holder** is `walletflow`, as the mobile libraries use it,
  with the mDL in its store and a key store whose keys agree keys, as a
  phone's do, for deviceMac. In person and for Annex C it runs at
  production assurance (`Development` false), as a wallet app does,
  and fetches nothing; presenting what it holds needs no durable
  store, and the reader's certificate isn't checked for revocation
  (`certrevocation.NoCheck`, production's explicit decline: Multipaz's
  reader CA names a distribution point nothing serves). The OpenID4VP
  and OpenID4VCI wallets are walletflow instances of their own, in
  development, which do fetch: request objects, metadata, tokens and
  credentials, over TLS to the peer's certificate on loopback, where
  the driver serves Multipaz's Verifier and issuer from its JVM.
  Production's client never dials loopback, and the production legs
  of the other interop runs ([`../prodnet.sh`](../prodnet.sh)) put
  the other side in a container on a network of their own, which this
  run's in-process servers aren't. **Its readers** run
  under production assurance; `proximity`'s
  binds the IACA to the mDL document type and, by default, requires the
  mDL document signer extended key usage.
- **Multipaz's holder** is `Iso18013Presentment` with a
  `SimplePresentmentSource` whose consent prompt agrees to what's
  asked; its mDL is Multipaz's sample mDL, with two credentials, one
  signing and one agreeing keys, and its PID Multipaz's sample SD-JWT
  VC PID. Its wallet is `uriSchemePresentment` (cross-device) and
  `digitalCredentialsPresentment` (DC API) over the same source.
- **OpenID4VP.** OID4VCgo's Verifier is `cmd/conformance-verifier`,
  the binary OIDF-certified as a Verifier, an `x509_hash` client under
  OID4VCgo's reader CA, which the peer starts per case. Multipaz's is a
  `VerificationSession` the driver serves over HTTPS on loopback, signing
  as an `x509_hash` client with its reader certificate. For the negative
  presentations to it, the driver serves the session's request changed
  in one claim and signed again (by the reader's key, or by a second
  reader certificate under the same root), and the session verifies
  walletflow's response as it would any other. Both serve the
  peer's certificate for `localhost`, which `walletflow`'s development
  fetcher reaches by name. `cmd/conformance-verifier` runs its default
  engine at development assurance, over an in-memory session store,
  not as a deployment's `verifier.Transactions` under production as in
  the EUDI and walt.id runs: Multipaz's wallet is presented cross-device
  and over the Digital Credentials API, and the binary's transactions
  engine begins same-device requests alone and routes no Digital
  Credentials API (the package's `Begin` with `sameDevice` false and
  `BeginDCAPI` do).
- **OpenID4VCI.** OID4VCgo's issuer is `cmd/conformance-issuer` as
  [`../eudi/scripts/setup-issuer`](../eudi/scripts/setup-issuer)
  configures it, which the peer starts, trusting an attester the peer
  makes: Multipaz names a Wallet Attestation's `iss` after its
  certificate's common name, so the attester's certificate is named for
  its issuer, and Multipaz's local wallet backend signs Key Attestations
  with the same key, so the issuer trusts that key for them too.
  Multipaz's wallet is `OpenID4VCI.createClientFromOffer` with that
  backend, its Wallet Attestations valid for an hour (the backend is the
  Wallet Provider's side; its own are valid for 2000 days, a control):
  each is the backend's own attestation, every claim kept, signed again
  with its `exp` an hour after its `iat`, so the control's attestation
  differs from the passing one in its lifetime alone. The issuer gives
  every failed check of an attestation the same `invalid_client`
  description, so that's what pins the control's reason. The issuer
  runs its development profile, not its production setup: that takes
  only `jwt` proofs carrying a key attestation, trusted by their `x5c`
  chain, and Multipaz's wallet sends `attestation` proofs whose key
  attestation its local backend signs with a bare key.
  Multipaz's issuer runs in the driver from its published libraries
  (`multipaz-openid4vci`'s routes on Netty, over TLS), signing with the
  driver's document signer and trusting OID4VCgo's Wallet Provider
  ([`../walletprovider`](../walletprovider)), which attests
  `walletflow`'s instance keys and holder keys: `walletprovider.Provider`
  as a deployment runs it, over sealed SQLite stores, its status lists
  served, which [`run.sh`](run.sh) starts and the peer registers with
  over its v1 protocol (`interop/internal/interopwp`; only the platform
  evidence is a stand-in, `walletprovidertest.FakeVerifier`). Its CA is
  named as Multipaz's issuer keys its trusted attesters. The
  untrusted-attester control's attestations are a second such
  provider's, under a CA of its own, naming the same identifier, so the
  control differs from the passing case in the provider's CA alone.

## What it found

Seen running Multipaz 0.102.0; none reported upstream.

1. **Multipaz's wallet doesn't bind an `x509_hash` client_id to the
   request's certificate.** `uriSchemePresentment` checks the request
   object's signature against its `x5c` leaf, but never that the
   `client_id`'s hash is that leaf's (OpenID4VP 1.0 §5.9.3), nor, for a
   cross-device request, that the chain verifies: a request naming
   another Verifier's `x509_hash`, signed under a CA the holder doesn't
   trust, was answered, the app only told (through its trust callback)
   that the requester is unrecognized. OID4VCgo's wallet refuses such a
   request (the control above).
2. **Multipaz's Verifier doesn't check a Key Binding JWT's `aud` or
   `iat`** (`verifyOpenID4VPResponse` passes checks that accept any,
   the audience one marked TODO). The run shows it: walletflow answers
   a request that names, and is signed by, another Verifier under the
   same root, so its Key Binding JWT's `aud` is that Verifier's
   `x509_hash` client_id, and Multipaz's `VerificationSession`, whose
   client_id is its own, verifies it (a `known` line, not a control).
   It does check the nonce, and an mdoc's DeviceSignature over the
   session transcript (the controls above). Its
   OpenID4VP verification takes the SD-JWT VC issuer's key from `x5c`
   without a trust anchor: the run checks the chain itself.
3. **Multipaz's wallet always encrypts with `A128GCM`**, whatever
   `encrypted_response_enc_values_supported` lists. An observation, not
   a deviation: HAIP 1.0 §5 requires a Verifier to support both
   `A128GCM` and `A256GCM`, and a Wallet only one of them (a Wallet with
   both should use `A256GCM`). OID4VCgo's Verifier lists both, so it
   agrees.
4. **Multipaz's wallet can't redeem a pre-authorized code at an issuer
   that follows OpenID4VCI 1.0 §6.2 and §8.2.** Its Token Request always
   names the configuration in `authorization_details`, which the issuer
   must grant with `credential_identifiers`, but it never reads them, and
   requests the credential by `credential_configuration_id`, which §8.2
   forbids once they were granted. Its authorization code flow asks by
   `scope`, and works.
5. **Multipaz's Wallet Attestations are valid for 2000 days**
   (`OpenID4VCIBackendUtil.createWalletAttestation`): an issuer that
   bounds their lifetime refuses them, as OID4VCgo's does past a day. A
   policy difference, not a protocol one, but one a Wallet Provider on
   Multipaz's backend meets.
6. **Multipaz's issuer requires `client_id` in a pre-authorized code
   Token Request** of a client that authenticates by Wallet Attestation.
   That is the specification's default, not a deviation: an
   Authorization Server that doesn't advertise
   `pre-authorized_grant_anonymous_access_supported` (OpenID4VCI 1.0
   §12.3, default `false`) needs the client identified (§6.1), and
   draft-ietf-oauth-attestation-based-client-auth-07 §6.3 has it check
   `client_id` against the Wallet Attestation's `sub`. `walletflow`
   once sent none, and the run's HTTP client added it; OID4VCgo's
   wallet now sends the attestation's `sub` as `client_id` itself, and
   the run sends the Token Request as it is.

Every in-person and Annex C case agreed with ISO/IEC 18013-5 and TS
18013-7 on both sides. One behaviour worth knowing: Multipaz's wallet
won't answer a signed `org-iso-mdoc` request from another origin than
the one it was built for, since the reader authentication covers the
session transcript; so the origin control uses an unsigned request.

## What isn't covered

- The radio transports (BLE, NFC) and NFC engagement: only QR
  engagement.
- Multipaz's servers as deployed: its Verifier here is the library's
  `VerificationSession`, and its issuer the library's routes, without
  its records server or consent pages (so only its pre-authorized
  codes).
- Certificate revocation, on OID4VCgo's side, in any direction
  (`certrevocation.NoCheck`, or none): Multipaz's IACA and reader CA
  are made by the driver through Multipaz's own API, and the CRL
  distribution point it names (`https://github.com/IDFoundry/OID4VCgo/crl`)
  serves nothing; OID4VCgo's own certificates for it name one nothing
  serves either.
- Second-edition requests beyond the cases above: OID4VCgo's reader
  sending `readerAuthAll` or `deviceRequestInfo`, Multipaz's holder
  receiving them from OID4VCgo, and whether Multipaz's request
  representation matches the ISO/IEC 18013-5 second edition text.
- Requests for several documents (beyond the second-edition cases,
  whose second document the holder doesn't hold), transaction data, zero-knowledge
  proofs, and OpenID4VCI's refresh tokens, deferred issuance,
  Transaction Codes, batches, and encryption.
- Status lists beyond the OpenID4VP cases above: Multipaz's reader and
  Annex C verifier would hand the app the same reference, and the run
  doesn't check it there; nor do OID4VCgo's sides check the status of
  Multipaz's credentials, which carry none.

## Running it

```sh
interop/multipaz/run.sh
MULTIPAZ_VERSION=latest interop/multipaz/run.sh
```

It needs Go and a JDK (21 or later), and exits 0 only if every case
behaves as expected. `MULTIPAZ_VERSION` builds the driver against
another Multipaz release (`latest`: Maven Central's newest, found with
`curl`) without the locks and checksums, which are the pinned
release's. `WP_PORT` (22441, and the three ports after) moves the Wallet
Providers and their admin listeners. `WORK` keeps the run's files; `driver.log` has
Multipaz's own logging.

### Offline Annex C response

The [recorded Annex C exchange](../../mdocdcapi/testdata/multipaz/annex_c_response.json)
comes from the pinned Multipaz driver. Multipaz creates the signed request, issues a
sample mDL, encrypts the holder's response, and opens it as the verifier. The
Go test compares the session transcript and the entire decrypted DeviceResponse
with Multipaz's bytes, then verifies the disclosed claims and the issuer chain
at the recorded time. It runs offline with Go alone.

To regenerate the fixture from the repository root, run

```sh
(cd interop/multipaz/driver && ./gradlew --no-daemon installDist)
interop/multipaz/driver/build/install/multipaz-interop/bin/multipaz-interop -annex-c-fixture mdocdcapi/testdata/multipaz/annex_c_response.json
go test -count=1 ./mdocdcapi -run TestMultipazAnnexCResponse
```

The generator creates fresh synthetic keys, certificates and a nonce on each run.
The fixture includes only the test recipient's private key, so Go can open the recorded response.

### The second-edition fixture bundle

The second-edition requests are also checked in, for `proximity`'s Go
tests to verify offline (`proximity/multipaz_test.go`, no JDK or
network): [`proximity/testdata/multipaz/reader_auth_all.json`](../../proximity/testdata/multipaz/reader_auth_all.json).
The driver's `-fixtures` mode writes it and runs no case:

```sh
cd interop/multipaz/driver && ./gradlew --no-daemon installDist && cd ../../..
interop/multipaz/driver/build/install/multipaz-interop/bin/multipaz-interop -fixtures proximity/testdata/multipaz/reader_auth_all.json
go test ./proximity/ -run Multipaz
```

Each request is built and signed by Multipaz's request builder
(`buildDeviceRequest`, `addReaderAuthAll`), never by OID4VCgo's code,
over a fixed synthetic session transcript, and Multipaz verifies every
signature (`verifyReaderAuthentication`) before the bundle is written.
The bundle names the Multipaz release that made it, carries the test
reader root as its trust anchor, and fixes the time the Go tests verify
at (`verification_time`): its certificates are valid from an hour
before it for twenty years, since Multipaz checks validity at the
current time. Its keys are made afresh each time, so a regenerated
bundle has equivalent cases, not the same bytes. The Go tests also
change what the signatures cover, the session, the trust anchor and the
time, and expect each refused.

The bundle is evidence that OID4VCgo reads and verifies what this
Multipaz release builds; it is not a live BLE run, not a check against
the ISO/IEC 18013-5 second edition text, and its purpose codes are test
values from no registry.

## Moving the pin

Multipaz is pinned in [`driver/gradle/libs.versions.toml`](driver/gradle/libs.versions.toml),
with every dependency locked and its checksum recorded. To move it, read
its CHANGELOG, change the version, and from an empty Gradle cache:

```sh
cd interop/multipaz/driver
GRADLE_USER_HOME=$(mktemp -d) ./gradlew --write-verification-metadata sha256 --write-locks resolveAndLockAll installDist
```

Multipaz's API changes between releases, so expect the driver to need
changes with it. Its JVM library also depends on Google's Android Key
Attestation verifier and androidx's annotations, from Google's Maven
repository, and its server library on JDBC drivers: the driver leaves
them out, and raises Netty and logback past known vulnerabilities
([`build.gradle.kts`](driver/build.gradle.kts)); check those again when
the pin moves.
`interop/eudi/presentation` uses the same Multipaz release.

The weekly run tests Multipaz's newest release (`MULTIPAZ_VERSION=latest`)
with the pinned driver, and opens an `interop-multipaz-latest` issue
when it fails: a new release, or one the driver no longer builds
against.
