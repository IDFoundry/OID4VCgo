# Going to production

What a wallet needs before real holders use it.

A wallet holding real credentials is only as trustworthy as the
platform it runs on. The library enforces some of this itself: without
`WalletConfiguration.development`, receiving credentials needs a key
store and a credential store that both say they're durable
(`KeyStore.isDurable`, `CredentialStore.isDurable`), and
services on loopback addresses are refused. The rest is the app's.

## Keys and storage

Use a minimum SDK of 28 if keys or encrypted records must become unavailable
when the screen locks. On API 26–27 the Keystore cannot enforce
`setUnlockedDeviceRequired`: keys can remain usable after the first unlock
until reboot. Apps supporting both OS ranges can check
`AndroidKeystoreKeyStore.supportsUnlockedDeviceRequired` before creating
a holder key or a `FileCredentialStore` with `Protection.WHEN_UNLOCKED`.
This reports OS support for new keys. Check the device's lock state separately
when an operation requires it. Per-use holder authentication has a separate API 30 requirement.

- Keep `AndroidKeystoreKeyStore`'s defaults: keys in StrongBox where the
  device has it, else the TEE, unlock-bound on API 28 and later,
  and holder keys asking for the holder's fingerprint or screen lock
  each time they sign, through `BiometricPromptAuthenticator`. That
  needs Android 11 (API 30) and a secure lock screen.
- Decide where the holder is asked. A holder key signs when presenting,
  and the Credential Request's jwt proof when receiving or refreshing.
  With `AndroidKeystoreKeyStore.Options.holderUserAuthentication` on,
  the default, Keystore enforces the check, but receiving a credential
  asks once per copy (`WalletConfiguration.issuance.batchSize`), or once when the
  jwt proof carries a key attestation (again if the issuer refuses the
  nonce), and a refresh asks too, so it
  can't run in the background. Turned off, as the demo app does (and
  as below API 30 it must be), holder keys sign without asking, and the
  app must ask the holder itself (`BiometricPrompt`) before every
  presentation: in the app and from a link, through Credential Manager
  (the Digital Credentials API), and in person over QR, BLE or NFC. A
  path that doesn't ask presents without the holder: the check is the
  app's code, not the key.
- Use `FileCredentialStore`: each record encrypted under a Keystore key
  that is unlock-bound on API 28 and later, out of backups. The key
  is in the TEE unless `Options.strongBox` asks for StrongBox, which is
  several times slower on every record read and write;
  `keySecurityLevel()` says where it is, to check or log.
  `InMemoryCredentialStore` is for tests.
- Give the store `Options(lockSignal = LockSignal.of(context))` so a
  record read again needs no Keystore call: it then holds the record
  keys it unwraps while the device is unlocked and the screen on, and
  drops them when the screen turns off, and when a check every 10 s or
  a read finds the device locked (lockdown and a work profile's own
  challenge lock it with no screen-off broadcast). Without it every
  record read is a Keystore call (about 10 ms in the TEE, 40 ms in
  StrongBox). The signal runs only while the app's process does:
  Android defers broadcasts to a cached app (from Android 14) and
  freezes its process, so keys held when the app was cached stay in its
  memory, unused, until it runs again. An app that must hold no key in
  memory while the device is locked leaves the signal out.
- Call `Wallet.sweepOrphanedKeys` at launch, before any issuance, so keys
  an interrupted issuance left don't accumulate.
- Make one `Wallet` per key store and credential store in each process,
  and share it for the app's life. Wallets in other processes over the
  same stores coordinate through `CredentialStore.compareAndSwap`: no
  two present the same copy as unused, complete the same authorization,
  or redeem the same refresh token. A refresh while another process
  refreshes with the same refresh token throws `unavailable` with the
  detail `refresh_in_progress`: try again later. The keys an issuance or
  refresh in progress holds are known only to its own Wallet, so sweep
  orphaned keys only while no other Wallet over the stores is receiving
  or refreshing.
- A device restored from a backup, or a new one the app moved to, has no
  holder keys: its credentials show `holderKeyPresent` as false and
  can't be presented. Delete them, and receive them again.

## The Wallet Provider

Issuers trust the wallet because its Wallet Provider attests it: a Key
Attestation's `key_storage` and `user_authentication` tell an issuer
the holder keys can't be copied off the device, and it binds
credentials to them on that word. A provider that attests whatever keys
it's sent lets a modified app, or an emulator, get credentials bound to
software keys anyone can copy. Play Integrity attests the app, not where
its keys live: it doesn't stand in for Key Attestation.

So the provider checks Android Key Attestation of each key before
attesting it:

1. **Give a challenge.** Implement `WalletProvider.attestationChallenge`:
   for `KeyPurpose.INSTANCE` and `KeyPurpose.HOLDER`, fetch a fresh,
   random, single-use challenge from your backend, which remembers it
   with an expiry: at least 16 random bytes (the library takes 1 to
   128). For `KeyPurpose.DPOP`, return null.
   `AndroidKeystoreKeyStore` makes each key over its challenge,
   so Android Keystore certifies the key, the challenge and the app
   that made it.
2. **Receive the evidence.** Implement the `WalletAttestationRequest`
   and `KeyAttestationRequest` versions of `walletAttestation` and
   `keyAttestation`, and send each key's `KeyEvidence` —
   `certificateChain`, DER, the key's certificate first — to your
   backend with its JWK.
3. **Verify the chain, on the backend.** Refuse a key whose chain is
   empty. Otherwise:
   - each certificate is signed by the next, all are within their
     validity, and the last is one of Google's hardware attestation
     roots;
   - no certificate in it is revoked or suspended in Google's
     attestation status list;
   - the first certificate's public key is the JWK being attested;
   - its key description extension (OID 1.3.6.1.4.1.11129.2.1.17)
     has the challenge you issued for this key, unused and unexpired,
     which you then consume;
   - its attestation and KeyMint security levels are
     `TrustedEnvironment` or `StrongBox`, never `Software`;
   - its hardware-enforced list has origin `GENERATED`, an EC P-256 key
     for signing, and a root of trust with `verifiedBootState`
     `Verified` and `deviceLocked` true;
   - its `attestationApplicationId` names your app's package and
     signing certificate digest.
4. **Attest only what you verified.** Claim `key_storage` and
   `user_authentication` levels the attestation supports — StrongBox
   or the TEE; user authentication only for a holder key whose
   hardware-enforced list requires it (`AndroidKeystoreKeyStore`'s
   `holderUserAuthentication`) — and never more.
5. **Keep your own signing key in an HSM,** and sign attestations with
   a certificate made for that alone: no extended key usage for TLS,
   OCSP, code signing or an mdoc role. Put that certificate and its
   intermediates in each attestation's `x5c`, never the root (HAIP 1.0
   §4.4.1): issuers on FAPIgo refuse an attestation that breaks either
   rule (`invalid_client`).

### A backend built with OID4VCgo

OID4VCgo's `walletprovider` package is such a backend:
`walletprovider/androidkey` makes the checks of step 3, and its
`Policy` the claims of step 4. `HttpWalletProvider` is its client, so
steps 1 and 2 need no code of your own (see
[Getting started](GettingStarted.md)). It speaks the package's HTTP
protocol, version 1
([WALLET_PROVIDER.md](https://gitlab.com/idfoundry/oid4vcgo/-/blob/main/mobile/WALLET_PROVIDER.md)):

- The installation registers once, at its first Wallet Attestation,
  with a *registration key* made over a `registration` challenge and
  sent with its chain. The key stays in Android Keystore under an alias
  prefix of its own (`HttpWalletProvider.registrationKeyStore()`), apart
  from the wallet's keys, so `Wallet.sweepOrphanedKeys` never deletes
  it; don't give the wallet's `AndroidKeystoreKeyStore` a prefix that
  covers `HttpWalletProvider.REGISTRATION_KEY_ALIAS_PREFIX`. The
  registration — the instance ID and the key's ID — is kept in an
  `InstanceRegistry`: `FileInstanceRegistry.standard(context)`, out of
  backups, since an instance ID is useless without its key. If either
  is lost, the next Wallet Attestation registers again, with a new key.
  A registration that fails deletes its key, but one the app's process
  ended in the middle of leaves it: call
  `HttpWalletProvider.sweepOrphanedRegistrationKeys()` at launch to
  delete such keys, as `Wallet.sweepOrphanedKeys` does the wallet's —
  with one Wallet Provider, or with each provider's registration keys
  under an alias prefix of its own, since it deletes every key in its
  store but its registration's. Give each wallet's key store and each
  provider's a prefix where neither extends another's. Each sweep
  refuses a store whose prefix overlaps the other's: this one a
  wallet's key store, `Wallet.sweepOrphanedKeys` the registration key
  store of a provider over its provider's registry.
- Every request after registration is signed with the registration key.
- Each issuance's instance key is made over an `instance` challenge.
  Its first Wallet Attestation sends its chain; the provider records the
  key for the installation, and later ones — when a refresh needs a new
  Wallet Attestation — send the key alone.
- The holder keys of one issuance share a `holder` challenge, which
  their Key Attestation uses up. The Key Attestation names the
  issuance's instance key, so the provider gives it that key's status.
- It sends nothing but to the provider's `https` URL, follows no
  redirect, and checks each attestation is for what it asked: the
  client and instance key, the nonce and the keys sent.

Its failures reach the wallet as `WalletException`s. A provider that
can't be reached or answers HTTP 5xx or 429, or a challenge that expired
before it was used, is `network`: try again. A refusal is `platform`,
its `message` naming the protocol's error code (`evidence_rejected`,
`policy_refused`, `unknown_instance_key`, `instance_revoked`, …). On
`instance_revoked` the registration is forgotten and its key deleted:
the next issuance registers the installation again. On
`registration_expired` — the provider no longer accepts the chain the
installation registered with, as when one of its certificates expired,
which Remote Key Provisioning's short-lived ones soon do — it's
forgotten likewise, and the Wallet Attestation registers again and is
asked once more. The old instance's instance keys stay its own
(`instance_key_registered`), so a credential whose refresh needs one
must be received again; so must one whose instance key was recorded by
a registration the app lost, or whose own chain expired
(`instance_key_expired`). Its refresh fails as `reissueRequired`, and
its refresh grant is forgotten. On
`instance_not_active` the instance is suspended: tell the holder, since
the provider may resume it. `invalid_signed_request` is not retried: the
device's clock may be wrong, or the provider no longer knows the
instance.

A key is attested once, when it's made, over that moment's challenge. A
key attested again later — the instance key, when a refresh needs a new
Wallet Attestation — brings the same chain: recognise a key you verified
before (by its JWK thumbprint) rather than asking for a fresh challenge.

Each issuance has an instance key of its own, and a Key Attestation
names it: `KeyAttestationRequest.instanceKey`, the key that issuance's
`walletAttestation` asked for first. Refuse one you didn't attest for
this installation, and give the Key Attestation that instance key's
status list entry, so suspending or revoking the installation withdraws
its Key Attestations along with its Wallet Attestations (the Wallet
Provider protocol's `instance_key`).

A custom `KeyStore` gives the provider no evidence unless it implements
`createKey(purpose, attestationChallenge)` and `attestationChain(id)`:
keep `AndroidKeystoreKeyStore`. The demo wallet's provider (the
passport-vdc demo's) checks a chain's signatures, key and challenge,
but accepts an emulator's software attestation unless told not to,
attests a key sent without a chain, and reads none of the key's
authorizations: it is for development only.

## Trust

- Configure only your ecosystem's roots: `issuers.roots` for
  credentials, `verifiers.roots` for the Verifiers the wallet answers,
  and `verifiers.registrarRoots` only for registrars, never for Verifiers or issuers,
  which could then register themselves.
- For readers, `verifiers.mdocReaderRoots` with
  `verifiers.mdocReaderRequireEKU`, and
  `verifiers.requireTrustedMdocReader` where every reader must be a known one.
- Never ship with `development` set (its `Development.roots` too). A `Wallet`
  or `ProximityReader` refuses a `development` configuration
  (`invalid_input`) unless the process opts in. Call
  `OID4VC.allowDevelopment(this)` in `Application.onCreate`. It enables
  development only for a debuggable host. The deprecated no-argument
  overload requires the caller to enforce its own build check.
- Production wallets and proximity readers check Go HTTPS against both Go's
  roots and the application's Android Network Security Configuration. Per-domain
  restrictions also apply to background CRL and status fetches. API 36 and later
  receive the handshake's OCSP response and signed certificate timestamps.
- To pin your services' certificates, set `network.tlsPins`: host → base64
  SHA-256 digests of a certificate's SubjectPublicKeyInfo. Pin a CA's
  key, so a leaf renewal doesn't break the app, and keep a backup pin:
  a wrong set locks the wallet out of that host until an update. Pins
  cover the SDK's own requests, not your app's. `HttpWalletProvider`'s
  requests to your Wallet Provider are made with `HttpURLConnection`,
  which `network.tlsPins` doesn't reach and which takes no client of
  yours: pin your provider's host with a `<pin-set>` in your app's
  network security configuration (`res/xml/network_security_config.xml`,
  named by the manifest's `android:networkSecurityConfig`), which
  `HttpURLConnection` follows, with a backup pin and an `expiration`.
- Outside `development` the SDK's requests reach public addresses only.
  If your issuers, Verifiers, status lists or CRL distribution points
  are inside your own network (an enterprise's, or a test
  environment's), name those hosts in `network.allowedPrivateHosts`: each host
  name exactly, no wildcard or IP address. Only their private addresses
  are allowed, never loopback or link-local, and TLS is still verified.
  List only hosts you run: anyone who can hand the wallet an offer or a
  request can have it send a request to them.
- To refuse certificates your ecosystem's CAs have revoked, list the
  roles to check in `revocation.roles` and give their CAs' CRLs (PEM
  `X509 CRL` blocks) in `revocation.crls`. A role listed fails closed for any CA it
  has no current CRL from, so list only roles whose CAs publish CRLs.
  Every role whose roots you set must be in `revocation.roles` or in
  `revocation.declined`, which declines checking it, or the wallet isn't
  made (`invalidInput`): decline only where something else stands in
  for revocation, such as certificates too short-lived to be worth
  revoking. `issuers.roots` and the mdoc roots bring two roles, `ISSUER`
  and `STATUS` (the status lists' signers). CRLs expire at their nextUpdate: fetch fresh ones in the background
  and hand them over with `Wallet.setCRLs`, which replaces them all
  (empty text removes them) and throws `invalidInput`, keeping the old
  lists, for anything that isn't a CRL, a CA's list older than the one
  held, or a list naming a CA your configuration has (in `revocation.crlIssuers`, a
  distribution point's issuer, or a CA certificate in the roots) that
  the CA didn't sign. Only lists such a CA signed are held to the
  older-list rule, so give an intermediate CA's certificate in
  `revocation.crlIssuers` to have its lists checked too. A certificate pinned in the
  roots, such as a Verifier's leaf in `verifiers.roots`, is checked
  against its CA's CRL: give that CA's certificate in `revocation.crlIssuers`, or
  it's refused. A `ProximityReader` takes the same, for its document
  signers and status lists. `Wallet.refreshCRLs` can do the fetching:
  see [Keeping revocation lists current](#keeping-revocation-lists-current).
- As a Credential Manager provider, see the open caveat in
  [Presenting to Chrome](PresentingToChrome.md).

### Keeping revocation lists current

Rather than fetching CRLs yourself, name the distribution points in
`revocation.distributionPoints`, each with the certificate of the CA
whose list it serves, or set `revocation.distributionPointsFromRoots` to fetch the points
your roots' self-signed CAs (IACAs, say) name for their own lists.
An app-managed import accepts up to 1 MiB of DER per list, 8 MiB of DER in total and 12 MiB of PEM. Limit the download before buffering it.

`Wallet.refreshCRLs` then fetches each one, keeps every list its CA
signed that is current and not older than the one held, and returns a
`CRLRefreshResult`: each point's outcome, every list now held as `crls`,
and `nextRefresh`. A failed point keeps its list, so a refresh never
makes things worse. Fetches go to public addresses only (outside
`development`), and the private ones of `network.allowedPrivateHosts`, over
`http` or `https`: CRLs are signed, so
distribution points are usually plain `http`; `revocation.requireHTTPS` refuses
those, where your CAs serve `https`. A `ProximityReader` has the same
`refreshCRLs`.

The library schedules nothing and depends on no scheduler. Refresh when
the app starts, when it comes to the foreground once the last result's
`nextRefresh` has passed (not at every foreground: a fleet of devices
adds up), and in the background with WorkManager, and keep `crls` to pass back as `WalletConfiguration.revocation.crls`
at the next launch, so checks work before the first refresh and an
older list is still refused after a restart:

```kotlin
import dev.idfoundry.oid4vcwallet.CRLRefreshResult
import dev.idfoundry.oid4vcwallet.Wallet
import java.io.File
import java.time.Duration
import java.time.Instant

/** The lists kept last time, for `WalletConfiguration.revocation.crls`. */
fun savedCRLs(file: File): String = if (file.exists()) file.readText() else ""

/**
 * One refresh: keeps the lists for the next launch and returns how long
 * to wait before the next one. A failure is retried in 15 minutes.
 */
suspend fun refreshAndKeepCRLs(wallet: Wallet, file: File): Duration {
    val result: CRLRefreshResult = try {
        wallet.refreshCRLs()
    } catch (e: dev.idfoundry.oid4vcwallet.WalletException) {
        return Duration.ofMinutes(15)
    }
    val temp = File(file.parentFile, file.name + ".tmp")
    temp.writeText(result.crls)
    temp.renameTo(file)
    return Duration.between(Instant.now(), result.nextRefresh).coerceAtLeast(Duration.ofMinutes(1))
}
```

In the background, a `CoroutineWorker` (add `androidx.work:work-runtime-ktx`
to your app; the library doesn't depend on it) runs that and enqueues
the next run at the delay it returns. WorkManager runs it when the
system allows, often later, and needs a network connection:

```
class CRLRefreshWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as MyApp
        val delay = refreshAndKeepCRLs(app.wallet, app.crlFile)
        schedule(applicationContext, delay)
        return Result.success()
    }

    companion object {
        fun schedule(context: Context, delay: Duration) {
            val request = OneTimeWorkRequestBuilder<CRLRefreshWorker>()
                .setInitialDelay(delay)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork("crl-refresh", ExistingWorkPolicy.REPLACE, request)
        }
    }
}
```

At the foreground, in `ProcessLifecycleOwner`'s `onStart`, call
`refreshAndKeepCRLs` from the app's scope when the delay it last
returned has run out (keep the `Instant` it pointed to), and schedule
the worker with its result. A list that does pass its nextUpdate unrefreshed fails its
role's checks closed until a fresh one arrives.

### Issuers whose offers you take

A pre-authorized offer's PIN goes to the issuer the offer names, before
the wallet has seen anything that issuer signs: `issuers.roots` judge
it only when its credential arrives. A phishing offer naming an
attacker's issuer, sent beside a genuine service's PIN, would hand the
attacker that PIN (OpenID4VCI 1.0's Security Considerations,
"Transaction Code Phishing"). So a wallet that receives credentials
decides which issuers' offers it takes, or the `Wallet` constructor
throws `invalidInput`:

- `issuers.credentialIssuers` lists them: `Wallet.startIssuance`
  refuses any other issuer's offer with `untrustedIssuer` before asking
  for the PIN. Use it where your issuers are known.
- Signed issuer metadata naming its issuer: `issuerMetadata.roots`
  with `issuerMetadata.requireSigned` and `issuerMetadata.requireName`,
  all three, takes only issuers whose metadata a certificate under
  those roots signs and names them in: the way that scales to an
  ecosystem whose issuers aren't known in advance. It may be combined
  with the list.
- `issuers.allowAnyCredentialIssuer` takes any issuer's offer, and
  leaves this phishing to your app.

Either way, lead the PIN prompt with the offer's `credentialIssuer`,
not its issuer name alone: unsigned metadata lets an issuer choose its
name.

### How old a status list may be

A status or identifier list signed before a revocation verifies until
its `exp`, which an issuer may put months ahead, so anyone who can
serve bytes at the list's URI (a CDN, a mirror, a former owner of the
domain) can hand `checkStatus` an old list that still says valid. A
wallet with issuer roots, and a `ProximityReader` with
`StatusCheck.CHECK`, decide how long ago a list may have been signed,
or the constructor throws `invalidInput`:

- `status.maxAgeSeconds` refuses a list signed longer ago, fetched or
  kept: a revocation takes effect within that long, whatever is served.
  Set it above the longest interval your issuers sign their lists at:
  `86_400`, a day, for issuers that sign them at least daily. A
  shorter one fails the check of every credential on a list signed
  less often.
- `status.anyAge` accepts a list of any age, until its `exp`. Set it
  only where your issuers' lists expire soon after they're signed, or
  where whoever serves them is trusted not to serve an old one.

`status.cacheMaxAgeSeconds` is another setting: how long a list fetched
is used before it's asked for again. It bounds nothing a list's server
answers with.

### Settings to decide

Each of these is off or open by default. Decide each for your
ecosystem, and record why:

- `issuance.profile`: `IssuanceProfile.HAIP` refuses issuers that don't
  follow HAIP 1.0 (`profileViolation`); it needs a `WalletProvider` and
  `clientID`. Set it where every issuer should be a HAIP one.
- `issuance.allowBearerAccessTokens` takes a Bearer access token from
  an Authorization Server that doesn't support DPoP. Anyone holding a
  Bearer token can use it, and an issuer sharing an Authorization
  Server with another may be able to use the token at the other. Leave
  it off unless an issuer you need requires it.
- Signed issuer metadata (`issuerMetadata`): `roots` asks for and
  verifies it; `requireSigned` refuses an issuer without it before the
  holder signs in or enters a code; `requireName` refuses metadata
  whose certificate doesn't name the issuer; `maxAgeSeconds` bounds its
  age; and `requireEKU` its signer's extended key usage. Set them
  together where your issuers sign their metadata. Production requires a positive
  `issuerMetadata.maxAgeSeconds` or an explicit `issuerMetadata.anyAge` with roots.
- `issuers.requireIssuerName`: refuses an SD-JWT VC whose `iss` its
  signing certificate doesn't name. Set it where `issuers.roots` certify several
  issuers, so one can't issue in another's name. That holds only where
  none of their CAs can certify another's name: an `https` `iss` is
  confined by URI name constraints, not by DNS ones.
- `issuers.allowForeignIss`: receives an SD-JWT VC whose `iss` isn't
  the issuer it came from. Leave it off unless an issuer names itself
  differently, and `issuers.roots` certify it alone.
- `issuers.statusIssuers`: the Status Issuers that may sign an issuer's status
  lists for it. Without it, only the issuer's own lists are accepted:
  add only delegations your ecosystem publishes.
- `status.maxBytes` and `status.identifierListMaxBytes`: the largest status list
  (1 MiB) and identifier list (4 MiB) `checkStatus` reads. A larger
  list fails every check of the credentials on it: raise them only for
  issuers whose lists are larger.
- `status.cacheDir`: where `checkStatus` keeps the lists it verified
  across launches. Each launch then revalidates a kept list with its
  server (a `304 Not Modified`) instead of downloading it again, which
  matters for lists of millions of entries; a list the server doesn't
  confirm is never used. Left null, the lists are kept in
  `oid4vcwallet-status-lists` in `context.cacheDir`, and in memory only
  when the key authenticating them can't be had, or when
  `java.io.tmpdir`, which the library finds the cache directory by, has
  been changed to a directory that isn't the app's own cache directory
  (or the process, an isolated one say, doesn't own it). Set a directory
  of the app's own to keep them elsewhere (a failure to get its key then
  fails the wallet), or `""` to keep them in memory only. The directory
  is protected by the app's storage alone, credential-encrypted like
  `cacheDir`, not by the credential store's Keystore key: it shows
  whoever can read it which status lists the wallet checks (their URIs,
  so the issuers of its credentials, not which entries), the lists, and
  when each was last checked. Use `""` if that's too much.
- `issuers.rootsByVCT`: each SD-JWT VC type's own issuers' CAs,
  instead of `issuers.roots`, where those hold several providers' CAs
  (a PID provider's and an attestation provider's, say): otherwise any
  of them can issue a credential of another's type, which the wallet
  shows and offers as that type.
- `issuers.mdocRoots` and `issuers.mdocRootsByDocType`: the IACAs
  mdocs, or each document type, must chain to, instead of
  `issuers.roots`, so an SD-JWT VC issuer's CA can't sign an mDL.
  `issuers.mdocRequireEKU`
  requires document signers' extended key usage (the mDL's is
  1.0.18013.5.1.2).
- `presentation.proximityDeviceAuth`: `MAC_PREFERRED` answers readers with deviceMac,
  which the reader can't show anyone else; it needs
  `holderKeyAgreement`. `SIGNATURE`, the default, signs.
- `issuance.proofKeyByJWK`: names a key-attested jwt proof's key in `jwk`
  instead of by its index in the key attestation (`kid` `"0"`), the
  default, which issuers following ETSI TS 119 472-3 require and refuse
  `jwk` in place of. Set it only for an issuer that takes no index.
  `issuance.proofKeyByIndex`, which named the key by its index before that was
  the default, has no effect.
- `verifiers.acceptX509SANDNS`: also answers Verifiers identified by the
  `x509_san_dns` client ID prefix, as some deployments' Verifiers are,
  besides the `x509_hash` HAIP has Verifiers use. The client ID's DNS
  name must be in the signing certificate, which must chain to
  `verifiers.roots`, and be the host of the request's response URI.
  Every name in a certificate under `verifiers.roots` is then a Verifier
  the wallet answers: set it only where those roots certify Verifiers
  alone, or with `verifiers.requireEKU`. It needs `verifiers.roots`.
- `presentation.verifierRedirectSchemes`: the only schemes besides
  `https` a Verifier's redirect may have, the schemes of your Verifiers'
  apps, or `listOf("https")` for none. Without it, a Verifier under
  `verifiers.roots` can send the holder to whichever app handles a
  scheme, except the wallet's own redirect scheme and the fixed list in the mobile ABI.
  In production, explicitly allow HTTPS and only the Verifier app schemes you trust.
- `issuers.acceptMDLSignerWithoutEKU`, on a `WalletConfiguration` and a
  `ProximityReaderConfiguration`: also accepts a document signer
  certificate with no extended key usage, which the default check
  refuses for lacking the mDL document signer's. Any end-entity
  certificate without one under the same IACAs can then sign mdocs that
  are accepted. Leave it off unless an issuer's document signers carry
  no extended key usage.
- For a `ProximityReader`: `issuers.rootsByDocType` confines each document
  type to its own IACAs.

## Privacy

- Request batches of copies (`issuance.batchSize`) and refresh them as
  they are used (`issuance.requestRefresh`). Warn the holder when
  `linkableHere` indicates that another Verifier may be able to link the presentation.
- Log `WalletException.message`, never claims, credentials or QR codes.
- Set `FLAG_SECURE` on windows that show credentials, so the recents
  thumbnail and screenshots show no claims or portraits.
- Fetch an issuer's `Logo` once, when the holder accepts the credential,
  and keep it: loading it on the offer's preview tells whoever serves it
  that the offer was opened. Fetch it through a client that refuses to
  connect to a loopback, private or link-local address: the library
  judges its host by name only.

## The build

- Ship the release AAR, which carries the release build of the Go
  library. Refuse to run on the test build, which carries an in-process
  issuer and Verifier: check `OID4VC.isTestBuild` at launch.
- Check the AAR against the release’s `SHA256SUMS` and verify its signing
  workflow with the command in [Getting started](GettingStarted.md).
- The AAR carries its own R8 rules (`consumer-rules.pro`), which keep the
  Go library's bindings. A minified build hasn't been tested as widely
  as a debug one: test yours.
