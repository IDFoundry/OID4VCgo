# Presenting in person

Share an mdoc with a reader nearby, or be the reader, with ISO/IEC
18013-5 device retrieval: engaged by a QR code or an NFC tap, then
exchanged over Bluetooth LE or NFC.

In person, the holder first gives the reader its ephemeral key and how
to reach it (engagement): a QR code the reader scans, or an NFC tap the
reader reads. The two devices then exchange encrypted messages over
Bluetooth LE GATT, or, for NFC transfer, over NFC while the phones stay
together. The library carries Bluetooth and NFC itself: your app shows
the QR code or asks for the tap, follows the session's states, and asks
the holder.

| The holder starts | The reader | Data goes over | Phones |
|---|---|---|---|
| `startProximityPresentation` | scans the QR code | Bluetooth | apart |
| `startNfcPresentation` | taps | Bluetooth | apart after the tap |
| `startNfcPresentation(nfcData = true)` | taps | NFC | together until shared |
| `startCombinedPresentation` | scans or taps, whichever comes first | Bluetooth, or NFC with `nfcData` | as above |

Every holder entry point answers with the same `ProximityPresentation.State`s
and the same `respond`/`decline`, so one consent screen serves them all.
NFC needs an `NfcEngagementService` subclass in your manifest
([NFC holder and reader](#nfc-holder-and-reader)); QR alone doesn't.

The library's manifest adds the Bluetooth permissions to your app's:
on Android 11 and earlier `BLUETOOTH`, `BLUETOOTH_ADMIN` and
`ACCESS_FINE_LOCATION`, which a reader needs for scan results; from
Android 12 `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT` and
`BLUETOOTH_SCAN` (with `neverForLocation`). Request
`ProximityPermissions.holder` or `ProximityPermissions.reader` at runtime
before starting a session: without them, starting one throws a
`ProximityException` (`PermissionMissing`).

Keep the app in the foreground during a session: neither side keeps
one going while the app is in the background. A session answers one
request. Bluetooth failures are `ProximityException`s; protocol failures
are `WalletException`s. The emulator has no Bluetooth: use devices.

## Share as the holder

`Wallet.startProximityPresentation` returns a `ProximityPresentation`
whose `qrCode` you show. It offers both `ProximityBLEMode`s by default:
it advertises for the reader and scans for it at once, until a reader
connects either way (a reader offered both should connect in central
client mode). Pass `modes` to offer one, and request
`ProximityPermissions.holder(modes)` for them. Scanning makes the
default ask the holder for more than peripheral server mode alone:
`BLUETOOTH_SCAN` from Android 12, and location on Android 11 and
earlier, where Android delivers scan results only with it. An app that
would rather not ask can offer `setOf(ProximityBLEMode.PERIPHERAL_SERVER)`,
which needs neither. Then its `state` becomes
`RequestReceived`, with who is asking and what: ask the
holder, then respond or decline.

```kotlin
import android.content.Context
import android.app.Activity
import android.nfc.Tag
import dev.idfoundry.oid4vcwallet.CombinedPresentation
import dev.idfoundry.oid4vcwallet.NfcEngagementOptions
import dev.idfoundry.oid4vcwallet.NfcEngagementService
import dev.idfoundry.oid4vcwallet.NfcPresentation
import dev.idfoundry.oid4vcwallet.ProximityBLEMode
import dev.idfoundry.oid4vcwallet.ProximityDiagnostics
import dev.idfoundry.oid4vcwallet.MdocPresentation
import dev.idfoundry.oid4vcwallet.ProximityPresentation
import dev.idfoundry.oid4vcwallet.ProximityReader
import dev.idfoundry.oid4vcwallet.ProximityReaderConfiguration
import dev.idfoundry.oid4vcwallet.ProximityReaderIdentity
import dev.idfoundry.oid4vcwallet.ProximityReaderSession
import dev.idfoundry.oid4vcwallet.StatusLists
import dev.idfoundry.oid4vcwallet.VerifiedMdoc
import dev.idfoundry.oid4vcwallet.Wallet
import java.security.cert.X509Certificate
import kotlinx.coroutines.flow.first
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/** What the holder agreed to share: a requested document, the held mdoc to answer it with, and the elements to disclose. */
data class InPersonAnswer(val document: Int, val credentialID: String, val elements: List<MdocPresentation.Element>)

/**
 * Shares an mdoc in person. `showQRCode` displays the code; `consent`
 * shows the reader's request and returns the holder's answer, or null to
 * decline. Returns whether the copy shared had been seen by another
 * Verifier, or null when nothing was shared.
 */
suspend fun shareInPerson(
    context: Context,
    wallet: Wallet,
    showQRCode: (String) -> Unit,
    consent: suspend (ProximityPresentation.Request) -> InPersonAnswer?,
): Boolean? {
    val session = wallet.startProximityPresentation(context)
    showQRCode(session.qrCode)
    val state = session.state.first { it is ProximityPresentation.State.RequestReceived || it.isFinal }
    if (state is ProximityPresentation.State.Failed) throw state.error
    if (state !is ProximityPresentation.State.RequestReceived) return null
    val answer = consent(state.request)
    if (answer == null) {
        session.decline()
        return null
    }
    // The holder key signs now: the fingerprint or screen lock, if the key store asks.
    return session.respond(answer.document, answer.credentialID, answer.elements)
}
```

Show the request's `reader` on the consent screen. A reader that signs
its request (reader authentication) is named, and `Trusted` when its
certificate chains to `WalletConfiguration.verifiers.mdocReaderRoots`. An
unsigned request could come from anyone who scanned the code.
`WalletConfiguration.verifiers.requireTrustedMdocReader` ends a session from any
other reader before the holder sees it.

A request carrying a reader signature that doesn't verify ends the
session the same way, whatever the configuration: it may have been
changed since it was signed, or replayed.

Each element's `retain` is whether the reader says it will keep the
value. That is the reader's word, and its signature covers it: only a
`Trusted` reader's ties it to a reader you can name, and an `Untrusted`
or `Unauthenticated` reader's is as unproven as its name. Show it when
it's set, whoever asks, and never show its absence as a promise that
nothing is kept.

### Use cases and purpose hints

A reader following the ISO/IEC 18013-5 second-edition draft may sign
the whole request rather than each document, and say why it asks:
`Request.requestInfo` holds its use cases, each with a `mandatory` flag,
`documentSets` (groups of indices into `Request.documents`) and
`purposeHints` (an integer purpose code per controller ID, as the reader
sent it). The wallet advertises whole-request authentication. Readers that require
extended document alternatives can omit this information. Show the consent screen
when it is null and use `signedByTrustedReader` when attributing it to a trusted reader.

Read `signed` together with the reader's status. `signed` is true when
a verified signature over the whole request covers this information;
it says nothing about who signed. `reader.status` says whether that
signer is one the wallet trusts. A trusted reader with signed
information is the only case where the hints are vouched for by a
reader you recognise, and even then they are the reader's claims: the
library doesn't check that a purpose is true, or that the reader's
certificate allows it to ask, and translating purpose codes is the
app's.

```kotlin
/** The purpose hints to show, and whether a reader the wallet trusts vouched for them. */
fun purposeHints(request: ProximityPresentation.Request): Pair<List<String>, Boolean> {
    val info = request.requestInfo ?: return emptyList<String>() to false // a first-edition reader
    val hints = info.useCases.flatMap { useCase ->
        useCase.purposeHints.map { (controller, code) -> "$controller: $code" }
    }
    val vouched = info.signed && request.reader.status == ProximityReaderIdentity.Status.Trusted
    return hints to vouched
}
```

### Alternatives and accepted issuers

Each of the request's documents may carry its own information,
`MdocPresentation.Document.requestInfo`: `alternativeDataElements`,
the elements the reader accepts in place of one it asked for (most
preferred first, each a set to disclose together), and
`issuerIdentifiers`, the issuers it accepts for that document (each an
authority key identifier). It is null when the reader sent none. The
reader signs it with the document's request. Nothing in it is
enforced: `credentials` still lists every held mdoc of the doctype,
and an answer discloses only the document's `elements`, so you can
show the holder that a reader would take, say, `age_in_years` instead
of `age_over_18`, but the wallet can't answer with the alternative.

Apps compiled against an earlier release must be rebuilt for this one:
`Request` gained the `requestInfo` constructor parameter.

### Several documents at once

A reader may ask for several documents in one request: an mDL, a photo
ID and a payment credential, say, each a `Request.documents` entry. Answer
any of them in one response with `respond(answers)`, an
`MdocPresentation.Answer(document, credentialID, elements)` each; a
document left out isn't in the response. It returns
`ProximityPresentation.Responded`: `linkable` indicates whether another Verifier has seen
a shared copy or one the wallet detected as correlated with it, and `linkableCredentials` which. The
same call is on `CombinedPresentation`, and on `MdocPresentation` for
the Digital Credentials API.

Each answer's holder key signs in turn. With holder keys that require
the holder for every signature, the default, that is one fingerprint or
screen-lock prompt per document: Android ties each prompt to one
signature. `AndroidKeystoreKeyStore.Options.holderAuthenticationTimeout`
makes holder keys created from then on usable for a short time after
the holder authenticates, so one prompt covers the whole response. If
the holder cancels any prompt, nothing is sent and the request stands.

### deviceMac

`WalletConfiguration.presentation.proximityDeviceAuth = MAC_PREFERRED` answers with
deviceMac, which the reader can check but can't show anyone else, where
the holder key can agree keys, and signs otherwise — silently: nothing
fails, and the response is a signature. Under
`AndroidKeystoreKeyStore`'s default options it always signs, since
holder keys are made to sign only and require the holder for each use.
A holder key agrees keys when it was made with
`Options.holderKeyAgreement = true`, on API 31 or later, and with either
a positive `Options.holderAuthenticationTimeout` or
`holderUserAuthentication = false` (the app then authenticates the
holder before each presentation). Keys made before keep signing until
their credentials are issued again. A reader's `VerifiedMdoc.deviceAuth`
says which it got: check it with a test reader.

`cancel()` ends a session at any point, as the holder leaves the screen,
say. `ProximityTimeouts` sets how long it waits: by default 60 seconds
for a reader to connect, 30 for its request, and 300 for the holder to
decide. Any device in Bluetooth range can start a session with the
holder, without the QR code, and the 30 seconds run from the first that
does, not necessarily the reader: from then on the reader has that long
to send its request.

The state turns final before the session lets go of Bluetooth: after
`Presented`, it waits up to 5 seconds for the reader to disconnect.
Before starting the next session, wait on `awaitClosed()`, in a
coroutine: it can take those 5 seconds, so don't hold the UI up on it
(show the next session as starting instead):

```kotlin
// Ends presentation and starts the next session once it has let go of Bluetooth.
suspend fun restart(presentation: ProximityPresentation, wallet: Wallet, context: Context): ProximityPresentation {
    presentation.cancel()
    presentation.awaitClosed()
    return wallet.startProximityPresentation(context)
}
```

## Read as the verifier

Requests made with lists of element names declare `IntentToRetain` false for every
element. To retain selected elements, pass a document with explicit flags in
the `documents` list to `start` or `startFromNfc`. The holder sees them before consent.

```kotlin
val document = ProximityReader.DocumentRequestWithRetention(
    "org.iso.18013.5.1.mDL",
    mapOf("org.iso.18013.5.1" to mapOf("family_name" to true, "given_name" to false)),
)
```

A `ProximityReader` needs no `Wallet`: give it the IACAs whose mdocs it
accepts, and, to sign its requests so holders see who is asking, a key
in a `KeyStore` and its certificate chain, with the reader
authentication extended key usage (`ProximityReaderConfiguration`). The
reader is a production one: it refuses (`invalid_input`) a
configuration that leaves a decision open: which IACAs issue which
document types (`issuers.anyIssuerForAnyType`, or
`issuers.rootsByDocType`), each role's revocation (`revocation.roles`
with `revocation.crls`, or `revocation.declined` to decline), whether a document's revocation
status is checked (`statusCheck`) and, when it is, how long ago its status list may have been
signed (`status.maxAgeSeconds`, or `status.anyAge`). `development` relaxes this, for trying
out a development issuer's documents; never ship an app with it set. `start` takes the holder's QR code and what to ask for.

```kotlin
/** A verified mdoc whose issuer the reader doesn't accept. */
class UnacceptedIssuerException : Exception("the reader doesn't accept this document's issuer")

/**
 * Reads an mDL's name and portrait from the holder whose QR code was scanned. `mdlIACAs` are the
 * IACAs (PEM) trusted to issue mDLs, and only mDLs; `accepts` decides on the verified certificate
 * path, leaf first. Returns the verified mdoc, its status checked, or null if the holder declined.
 */
suspend fun readInPerson(
    context: Context, qrCode: String, mdlIACAs: String, crls: String,
    accepts: (List<X509Certificate>) -> Boolean,
): VerifiedMdoc? {
    val reader = ProximityReader(
        ProximityReaderConfiguration(
            issuers = ProximityReaderConfiguration.IssuerTrust(roots = "", rootsByDocType = mapOf("org.iso.18013.5.1.mDL" to mdlIACAs)),
            revocation = ProximityReaderConfiguration.Revocation(
                roles = listOf(ProximityReaderConfiguration.RevocationRole.ISSUER, ProximityReaderConfiguration.RevocationRole.STATUS),
                crls = crls,
            ),
            // A status list signed over a day ago is refused.
            status = StatusLists(maxAgeSeconds = 86_400),
            statusCheck = ProximityReaderConfiguration.StatusCheck.CHECK,
        ),
    )
    val session = reader.start(
        context, qrCode, "org.iso.18013.5.1.mDL",
        mapOf("org.iso.18013.5.1" to listOf("given_name", "family_name", "portrait")),
    )
    return when (val state = session.state.first { it.isFinal }) {
        // Its status was checked first: valid, or it names none. Decide on the verified chain,
        // not the names shown.
        is ProximityReaderSession.State.Verified ->
            state.result.takeIf { accepts(it.issuerChain) } ?: throw UnacceptedIssuerException()
        // A revoked or suspended document is WalletException Code.documentNotValid.
        is ProximityReaderSession.State.Failed -> throw state.error
        else -> null
    }
}
```

`VerifiedMdoc` carries the disclosed elements, the document signer and
the IACA it chains to, and its validity. Decide which issuers to accept
on `issuerChain`, the verified certificate path: `issuer` and
`trustAnchor` are names any document signer under a trusted IACA can
choose, for display.

An mDL or a Photo ID (`org.iso.23220.photoid.1`) can answer an age
question with another age element: one with no `age_over_18` answers with
`age_over_21` when that's true, or `age_over_16` when that's false
(ISO/IEC 18013-5 §7.2.5, ISO/IEC TS 23220-2 §6.3.2.2). The element is
in `claims` under its own name, so look the answer up through
`ageAnswers` rather than by the name you asked for:

```kotlin
/**
 * Whether a verified mDL or Photo ID, asked for `age_over_18`, shows its holder is over 18.
 * One that doesn't answer doesn't.
 */
fun showsOver18(mdoc: VerifiedMdoc): Boolean {
    val namespace = MdocPresentation.ageNamespace(mdoc.doctype) ?: return false
    val answer = mdoc.ageAnswers["age_over_18"] ?: return false
    val elements = mdoc.claims[namespace] as? JsonObject ?: return false
    return (elements[answer] as? JsonPrimitive)?.booleanOrNull == true
}
```

When the holder offers only mdoc peripheral server mode
(`session.mode`), the reader connects to whichever device advertises
the holder's Bluetooth service, which any device can copy from the
holder's adverts. A device whose answer isn't the holder's (it doesn't
decrypt, or is a bare decline, which isn't authenticated), or that
drops the link before answering, is passed over, and the same request
goes to the next one, within `ProximityTimeouts.connect`. So a
holder's decline is reported as `Declined` once no other device
advertises the holder's service for 5 seconds: a holder that hasn't
connected goes on advertising, so another device's decline can't end
the search. While other devices advertise it, a decline can take until
`ProximityTimeouts.connect` ends: up to 60 seconds after the QR code
was scanned, by default.

With `statusCheck = StatusCheck.CHECK`, the session checks the
document's revocation status before it's `Verified`, as
`session.checkStatus()` does: it closes the connection, fetches the
issuer's status list over the network, so the reader needs a connection
then, and verifies the list is signed under the certificate the
document names or the CA that signed the document signer (ISO/IEC
18013-5 §12.3.6). Only a document that's `MdocStatus.Valid`, or names
no status (`MdocStatus.NoStatus`), is `Verified`, with
`VerifiedMdoc.status` set; any other status fails the session with a
`WalletException` `Code.documentNotValid`, its `protocolError` the
status. With `StatusCheck.DECLINE`, nothing checks it: for a reader
where something else stands in, which then calls
`session.checkStatus()` itself or checks otherwise.

Use `StatusCheck.REQUIRE_REFERENCE` when the issuer must supply a status
reference. A document without one fails the session with `documentNotValid`
and `protocolError` equal to `"none"`.

### Reading several documents

`start(context, qrCode, documents)` asks for several documents in one
request, a `ProximityReader.DocumentRequest(docType, elements)` each, of
different types and at most eight. The holder may answer any of them:
`State.Verified.documents` has every document it answered, in the
response's order, and `result` is the first. Check that each one needed
came back. Both checking modes apply to each document. With `REQUIRE_REFERENCE`,
one missing reference fails the whole session even when another document is valid.

```kotlin
/**
 * Asks the holder whose QR code was scanned for an mDL and a photo ID, and returns the documents
 * the holder chose to share.
 */
suspend fun readTwo(context: Context, reader: ProximityReader, qrCode: String): List<VerifiedMdoc> {
    val session = reader.start(
        context, qrCode,
        listOf(
            ProximityReader.DocumentRequest("org.iso.18013.5.1.mDL", mapOf("org.iso.18013.5.1" to listOf("family_name", "portrait"))),
            ProximityReader.DocumentRequest("org.iso.23220.photoid.1", mapOf("org.iso.23220.1" to listOf("family_name", "portrait"))),
        ),
    )
    return when (val state = session.state.first { it.isFinal }) {
        is ProximityReaderSession.State.Verified -> state.documents
        is ProximityReaderSession.State.Failed -> throw state.error
        else -> emptyList()
    }
}
```

## NFC holder and reader

Android only. NFC engagement uses static or negotiated (TNEP) handover,
then Bluetooth LE or NFC-only retrieval. Every combination, with both
Bluetooth roles, interoperated with the independent Multipaz
implementation on physical phones, in both directions, at 6aef12e
(#659), when the APDU protocols still ran in Kotlin. They now run in Go
(`proximity/nfcapdu`), which hasn't been re-tested on phones yet. None of
this is a conformance claim: the licensed ISO/IEC 18013-5 and NFC Forum
texts haven't been reviewed against it. iOS NFC, USB readers, L2CAP and
Concurrent Channel Engagement aren't supported.

The holder answers taps through host card emulation (HCE): Android
routes the reader's commands to your app's NFC service, which hands
them to the presentation your app has started. No presentation started,
no answer. NFC needs no runtime permission; it needs NFC on, and the
device unlocked.

Declare a service subclass, for example `class IdentityNfcService :
NfcEngagementService()`, and its HCE service:

```xml
<service android:name=".IdentityNfcService" android:exported="true"
    android:permission="android.permission.BIND_NFC_SERVICE">
    <intent-filter>
        <action android:name="android.nfc.cardemulation.action.HOST_APDU_SERVICE" />
    </intent-filter>
    <meta-data android:name="android.nfc.cardemulation.host_apdu_service"
        android:resource="@xml/oid4vc_nfc_aids" />
</service>
```

The library declares optional NFC/HCE hardware and the NFC permission.
Its AID resource uses category `other` and requires device unlock. Retain
one `NfcPresentation` at application/view-model level. Start it with:

```kotlin
class IdentityNfcService : NfcEngagementService()

suspend fun startNfcHolder(
    context: Context, wallet: Wallet, modes: Set<ProximityBLEMode>,
): NfcPresentation {
    return wallet.startNfcPresentation(context, modes = modes)
}
// For negotiated NFC-to-BLE, pass negotiated = true.
// For static NFC-only retrieval, pass nfcData = true.
// For negotiated NFC-only, pass both nfcData = true and negotiated = true.
```

Follow `owner.presentation.state` and use the existing `respond`/`decline`
consent flow. On a resumed Activity, call
`owner.preferForeground(activity, IdentityNfcService::class.java)` and
check its Boolean result. Call `releaseForeground(activity)` on pause
and completion, and acquire preference again on every resume while the
session is still going. The platform can refuse preference; the
application should explain how to select its NFC service. Reapply it to
each new presentation.

Another wallet on the phone can register the same NFC application ID;
while your app holds the preference, taps come to it. Don't prefer again
for a session that has ended: the fingerprint or screen-lock prompt
resumes your activity after sharing, and an `onResume` that prefers
unconditionally keeps taps away from other wallets until the screen is
left. Check `state.value.isFinal` first.

`owner.close()` cancels and awaits cleanup. Starting another NFC owner
waits for the previous owner's tasks and radio resources to close.
Use `startCombinedPresentation` below to offer QR and NFC together;
do not combine two independent owners. HCE service
recreation reuses the owner. A process restart leaves it unarmed.
Repeated reads reuse the key/UUID/Hs and trigger BLE only once the whole
Hs has been read. NFC removal after BLE handover leaves BLE running.
Field loss during NFC-only retrieval ends that session; start a new one
to recover. NFC-only mode does not require Bluetooth permissions.

On the verifier, enable Android reader mode with NFC-A/NFC-B and
`FLAG_READER_SKIP_NDEF_CHECK` while the reader screen is resumed, then
start the session from a coroutine with the tag it delivers:

```kotlin
/** Arms the reader screen for a tap: `onTag` gets the holder's tag, on a binder thread. Call on resume. */
fun armNfcReader(activity: Activity, onTag: (Tag) -> Unit): Boolean {
    val adapter = android.nfc.NfcAdapter.getDefaultAdapter(activity)
    if (adapter?.isEnabled != true) return false // Ask the user to turn NFC on.
    adapter.enableReaderMode(
        activity, { tag -> onTag(tag) },
        android.nfc.NfcAdapter.FLAG_READER_NFC_A or android.nfc.NfcAdapter.FLAG_READER_NFC_B or
            android.nfc.NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
        null,
    )
    return true
}

/** Stops listening for taps: call on pause, and on leaving the reader screen. */
fun disarmNfcReader(activity: Activity) {
    android.nfc.NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity)
}

suspend fun startNfcReader(
    context: Context, reader: ProximityReader, tag: Tag,
    docType: String, elements: Map<String, List<String>>,
): ProximityReaderSession = reader.startFromNfc(context, tag, docType, elements)
```

The reader detects static versus negotiated handover and the selected
carrier. BLE retrieval needs `ProximityPermissions.reader` granted.
For NFC-only, keep the phones together through consent and response;
`session.usesNfcData` identifies this path. The BLE `mode` property has
meaning only when `usesNfcData` is false. Disable reader mode on pause
or after leaving the reader screen. Cancellation closes IsoDep and interrupts
blocking transceives and negotiated-handover waits; the coroutine waits for
its worker to exit. A successful handover keeps the tag open for NFC data
selection. Removing the tag after BLE selection is safe.

The APDU protocols run in Go (`proximity/nfcapdu`); Kotlin passes each
command APDU through and sends back the response. The Type 4 Tag serves
a read-only static Hs, or staged TNEP writes,
with a 32767-byte NDEF file limit and chunked NDEF records rejected.
Classic NFC-only uses short APDUs, ENVELOPE command chaining, DO53,
and GET RESPONSE with a Le-only command. It supports a 2 MiB complete
message; the controller's smaller transceive limit is applied as well.
The final ENVELOPE remains asynchronous during consent, so hardware
timeout/WTX behavior must be included in real-device validation.

The [demo wallet](https://gitlab.com/idfoundry/oid4vcgo/-/tree/main/mobile/android/DemoWallet) is a complete app on all of this. Its
presentation settings select QR, QR or NFC (combined), static or
negotiated NFC-to-BLE, or static or negotiated NFC-only, and the
Bluetooth mode, greyed out for NFC-only. Its `InPersonSession` shows one
consent flow over all three holder entry points. Reader presets offer
NFC/Bluetooth and NFC-only actions; the latter does not request
Bluetooth permissions.

## Combined QR and NFC engagement

Use one owner for a screen that displays a QR code and accepts an NFC tap:

```kotlin
suspend fun startCombinedHolder(
    context: Context, wallet: Wallet, showQr: (String) -> Unit,
): CombinedPresentation {
    val owner = wallet.startCombinedPresentation(
        context,
        nfc = NfcEngagementOptions(negotiated = false, nfcData = false),
    )
    showQr(owner.qrCode) // Empty when NFC-only is available but BLE permission is absent.
    return owner
}
// Collect owner.state, the same ProximityPresentation.State used by QR sessions.
// On RequestReceived, use owner.respond(document, credentialID, elements)
// or owner.decline(). owner.selectedEngagement records QR, NFC_BLE or NFC_DATA.
```

Hide the QR once `selectedEngagement` becomes non-null; it cannot accept another
reader after either offer has won.

Retain the owner at application/presentation scope across HCE recreation. Create
it once on entering the screen, after checking NFC availability. Reuse the
declared `NfcEngagementService` and `@xml/oid4vc_nfc_aids` manifest entry above.
The exact activity/screen calls, while that owner exists, are:

```kotlin
// Activity.onResume(), and immediately after creating an owner while resumed:
fun resumeCombinedHolder(
    owner: CombinedPresentation, activity: Activity,
    showNfcServiceSelectionInstructions: () -> Unit,
) {
    // Ended (the consent prompt resumes the activity after sharing): leave taps to other wallets.
    if (owner.state.value.isFinal) return pauseCombinedHolder(owner, activity)
    val preferred = owner.preferForeground(activity, IdentityNfcService::class.java)
    if (!preferred) showNfcServiceSelectionInstructions()
}

// Activity.onPause():
fun pauseCombinedHolder(owner: CombinedPresentation, activity: Activity) {
    owner.releaseForeground(activity)
}

// Screen exit or terminal state, from a retained coroutine that survives navigation:
suspend fun closeCombinedHolder(owner: CombinedPresentation, activity: Activity) {
    owner.releaseForeground(activity)
    owner.cancel() // Withdraw immediately, even if cleanup has to suspend.
    owner.close()  // Await tasks and radio cleanup before dropping/replacing the owner.
}
```

Do not create another owner on each resume or use a coroutine cancelled by the
screen exit to await cleanup. If creation finishes after pause, retain it and
defer foreground preference until resume. A refused foreground preference is a
Boolean result, not proof that NFC routing is available; offer service-selection
instructions and the QR alternative if present. Do not force a different wallet's
routing. Pausing releases preference; explicitly close on screen exit.

QR BLE advertising/scanning starts immediately. A completed QR BLE connection
(the State-start handshake), a complete NFC-to-BLE Hs read, or an NFC data
application SELECT after handover claims the presentation. Type 4 discovery,
reading TNEP parameters, and preparing Hr/Hs do not withdraw QR. Field loss
before Hs creation resets an uncommitted attempt for another tap; QR stays
available. Static partial reads also reset. Once negotiated Hs is produced,
field loss before its full read cancels the presentation to keep Hr/Hs frozen,
unless QR already won. A losing NFC field loss never cancels the winning QR
session. The losing offer cannot attach or be revived after commitment.
After QR wins, further NFC APDUs return `6985`. After NFC wins, QR tasks stop and
their BLE resources close before any NFC BLE transport is created. NFC BLE still
waits until the complete Hs has been read. There are never two offer advertisers
running together. For NFC data, keep the devices together through consent.

Use static handover (`NfcEngagementOptions()`, or `negotiated = false`) for
unknown readers; this is already the combined API default. Negotiated mode
requires a TNEP-capable reader to select the handover service and write Hr.
A reader that only reads the initial NDEF gets service parameters, not Hs;
there is no automatic switch to a different static transcript. Its incomplete
tap leaves QR available, but cannot establish NFC retrieval. To use such a
reader over NFC, close this owner and create a static presentation.

ISO/IEC 18013-5:2021 §6.3.2.3 permits a holder to offer either handover
method or both, and requires both on the reader; NFC Forum's
[Connection Handover overview](https://nfc-forum.org/build/specifications/connection-handover-technical-specification/)
describes them. Choose the mode explicitly: there is no silent fallback
from one to the other.

For opt-in Android lifecycle diagnostics:

```kotlin
fun enableProximityDiagnostics(enabled: Boolean) {
    ProximityDiagnostics.enabled = enabled // Turn off again after troubleshooting.
}
```

Filter logcat by `OID4VCProximity`. Events distinguish Type 4 discovery,
commitment, gate completion, NFC BLE startup with its modes, QR withdrawal
and cleanup, and an aborted attempt that retains QR. Payloads and credentials
are not logged. The default is disabled; existing app behavior is unchanged.

With `nfcData = true`, missing Bluetooth runtime permissions omit the QR offer
(`qrCode == ""`) and no Bluetooth transport is constructed. NFC remains armed.
A QR transport startup failure also leaves the NFC offer available until the
connection timeout. NFC-to-BLE requires Bluetooth permissions as before.
