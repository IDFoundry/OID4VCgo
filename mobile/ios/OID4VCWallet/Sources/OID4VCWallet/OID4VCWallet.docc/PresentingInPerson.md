# Presenting in person

Share an mdoc with a reader nearby over Bluetooth, or be the reader,
with ISO/IEC 18013-5 device retrieval.

## Overview

In person, the holder shows a QR code and the reader scans it: the
code carries the holder's ephemeral key and how to reach it over
Bluetooth LE. The two devices then exchange encrypted messages over
GATT. The package carries the Bluetooth side itself: your app shows or
scans the QR code, follows the session's states, and asks the holder.

Engagement is by QR code only. NFC engagement (a tap instead of the
code) is in OID4VCgo's Kotlin library, not this package: an iOS holder
can't answer a reader's tap, and an iOS reader can't tap a holder. An
Android reader or holder that offers both still works with this
package over the QR code.

Both sides need `NSBluetoothAlwaysUsageDescription` in the app's
Info.plist. Keep the app in the foreground during a session: neither
side keeps one going while the app is suspended. A session answers one
request. Bluetooth failures are ``ProximityError``s; protocol failures
are ``WalletError``s.

### Share as the holder

``Wallet/startProximityPresentation(timeouts:modes:)`` returns a
``ProximityPresentation`` whose ``ProximityPresentation/qrCode`` you
show. It offers both ``ProximityBLEMode``s by default: it advertises
for the reader and scans for it at once, until a reader connects
either way (a reader offered both should connect in central client
mode). Pass `modes` to offer one. It then reports
``ProximityPresentation/State/requestReceived(_:)`` with who is asking
and what: ask the holder, then respond or decline.

```swift
import Foundation
import OID4VCWallet
import Security

/// What the holder agreed to share: a requested document, the held
/// mdoc to answer it with, and the elements to disclose.
struct InPersonAnswer {
    let document: Int
    let credentialID: String
    let elements: [MdocPresentation.Element]
}

/// Shares an mdoc in person. `showQRCode` displays the code; `consent`
/// shows the reader's request and returns the holder's answer, or nil
/// to decline. Returns whether the copy shared had been seen by another
/// Verifier, or nil when nothing was shared.
func shareInPerson(wallet: Wallet, showQRCode: (String) -> Void,
                   consent: (ProximityPresentation.Request) async -> InPersonAnswer?) async throws -> Bool? {
    let session = try wallet.startProximityPresentation()
    showQRCode(session.qrCode)
    for await state in session.states {
        switch state {
        case .requestReceived(let request):
            guard let answer = await consent(request) else {
                await session.decline()
                return nil
            }
            // The holder key signs now: Face ID, if the key store asks.
            do {
                return try await session.respond(document: answer.document, credentialID: answer.credentialID,
                                                 elements: answer.elements)
            } catch {
                // Nothing was sent (Face ID cancelled, say), and the
                // request stands: end the session rather than leave the
                // reader waiting. A consent screen may offer to try again.
                await session.decline()
                throw error
            }
        case .failed(let error):
            throw error
        case let state where state.isFinal:
            return nil
        default:
            continue
        }
    }
    return nil
}
```

Show ``ProximityPresentation/Request/reader`` on the consent screen. A
reader that signs its request (reader authentication) is named, and
``ProximityReaderIdentity/Status/trusted`` when its certificate chains
to ``WalletConfiguration/VerifierTrust/mdocReaderRoots``. An unsigned request could
come from anyone who scanned the code. As over the Digital Credentials
API, ``WalletConfiguration/VerifierTrust/requireTrustedMdocReader`` ends a session
from any other reader before the holder sees it.

A request carrying a reader signature that doesn't verify ends the
session the same way, whatever the configuration: it may have been
changed since it was signed, or replayed.

Each element's ``MdocPresentation/Element/retain`` is whether the reader
says it will keep the value. That is the reader's word, and its
signature covers it: only a ``ProximityReaderIdentity/Status/trusted``
reader's ties it to a reader you can name, and an untrusted or
unauthenticated reader's is as unproven as its name. Show it when it's
set, whoever asks, and never show its absence as a promise that nothing
is kept.

### Use cases and purpose hints

A reader following the ISO/IEC 18013-5 second-edition draft may sign
the whole request rather than each document, and say why it asks:
``ProximityPresentation/Request/requestInfo`` holds its use cases, each
with ``ProximityPresentation/UseCase/mandatory``,
``ProximityPresentation/UseCase/documentSets`` (groups of indices into
``ProximityPresentation/Request/documents``) and
``ProximityPresentation/UseCase/purposeHints`` (an `Int32` purpose code
per controller ID, as the reader sent it). The wallet advertises whole-request authentication. Readers that require
extended document alternatives can omit this information. Show the consent
screen when it is `nil` and use ``ProximityPresentation/RequestInfo/signedByTrustedReader``
when attributing the information to a trusted reader.

Read ``ProximityPresentation/RequestInfo/signed`` together with the
reader's status. `signed` is true when a verified signature over the
whole request covers this information; it says nothing about who
signed. ``ProximityReaderIdentity/status`` says whether that signer is
one the wallet trusts. Even signed by a trusted reader, the hints are
the reader's claims: the library doesn't check that a purpose is true,
or that the reader's certificate allows it to ask, and translating
purpose codes is the app's.

```swift
/// The purpose hints to show, and whether a reader the wallet trusts vouched for them.
func purposeHints(_ request: ProximityPresentation.Request) -> (hints: [String], vouched: Bool) {
    guard let info = request.requestInfo else { return ([], false) } // a first-edition reader
    let hints = info.useCases.flatMap { useCase in
        useCase.purposeHints.map { "\($0.key): \($0.value)" }
    }
    return (hints, info.signed && request.reader.status == .trusted)
}
```

### Alternatives and accepted issuers

Each of the request's documents may carry its own information,
``MdocPresentation/Document/requestInfo``:
``ProximityPresentation/DocumentRequestInfo/alternativeDataElements``,
the elements the reader accepts in place of one it asked for (most
preferred first, each a set to disclose together), and
``ProximityPresentation/DocumentRequestInfo/issuerIdentifiers``, the
issuers it accepts for that document (each an authority key
identifier). It is `nil` when the reader sent none. The reader signs it
with the document's request. Nothing in it is enforced:
``MdocPresentation/Document/credentials`` still lists every held mdoc of
the doctype, and an answer discloses only the document's
``MdocPresentation/Document/elements``, so you can show the holder that
a reader would take, say, `age_in_years` instead of `age_over_18`, but
the wallet can't answer with the alternative.

### Several documents at once

A reader may ask for several documents in one request: an mDL, a photo
ID and a payment credential, say, each a
``ProximityPresentation/Request/documents`` entry. Answer any of them in
one response with ``ProximityPresentation/respond(answers:)``, a
``MdocPresentation/Answer`` each; a document left out isn't in the
response. It returns ``ProximityPresentation/Responded``:
``ProximityPresentation/Responded/linkable`` indicates whether another Verifier has seen
a shared copy or one the wallet detected as correlated with it, and
``ProximityPresentation/Responded/linkableCredentials`` which. The same call
is on ``MdocPresentation`` for the Digital Credentials API.

Each answer's holder key signs in turn, and a ``KeychainKeyStore``
asking for user presence asks the holder once for them all: the keys
share one authentication for that call only. If the holder cancels,
nothing is sent and the request stands.

``ProximityPresentation/cancel()`` ends a session at any point, as the
holder leaves the screen, say. ``ProximityTimeouts`` sets how long it
waits: by default 60 seconds for a reader to connect, 30 for its
request, and 300 for the holder to decide. Any device in Bluetooth
range can start a session with the holder, without the QR code, and
the 30 seconds run from the first that does, not necessarily the
reader: from then on the reader has that long to send its request.
Give them as `TimeInterval`
seconds, on iOS 15 and later
(``ProximityTimeouts/init(connectSeconds:requestSeconds:idleSeconds:)``),
or as `Duration`s, on iOS 16 and later
(``ProximityTimeouts/init(connect:request:idle:)``).

The state turns final before the session lets go of Bluetooth: after
`.presented`, it waits up to 5 seconds for the reader to disconnect.
Before starting the next session, wait on
``ProximityPresentation/awaitClosed()``, in a task: it can take those 5
seconds, so don't hold the UI up on it (show the next session as
starting instead):

```swift
/// Ends `presentation` and starts the next session once it has let go
/// of Bluetooth.
func restart(_ presentation: ProximityPresentation, wallet: Wallet) async throws -> ProximityPresentation {
    presentation.cancel()
    try await presentation.awaitClosed()
    return try wallet.startProximityPresentation()
}
```

### Read as the verifier

Requests made with lists of element names declare `IntentToRetain` false for every
element. To retain selected elements, pass a document with explicit flags to
`start(qrCode:documents:timeouts:)`. The holder sees them before consent.

```swift
let document = ProximityReader.DocumentRequest(
    docType: "org.iso.18013.5.1.mDL",
    intentToRetain: ["org.iso.18013.5.1": ["family_name": true, "given_name": false]]
)
```

A ``ProximityReader`` needs no ``Wallet``: give it the IACAs whose
mdocs it accepts, and, to sign its requests so holders see who is
asking, a key in a ``KeyStore`` and its certificate chain, with the
reader authentication extended key usage
(``ProximityReaderConfiguration``). The reader is a production one: it
refuses (`invalidInput`) a configuration that leaves a decision open:
which IACAs issue which document types (`issuers.anyIssuerForAnyType`,
or `issuers.rootsByDocType`), each role's revocation (`revocation.roles`
with `revocation.crls`, or `revocation.declined` to decline), whether
a document's revocation status is checked (`statusCheck`) and, when it
is, how long ago its status list may have been signed
(`status.maxAgeSeconds`, or `status.anyAge`). `development` relaxes
this, for trying out a development issuer's documents; never ship an
app with it set. ``ProximityReader/start(qrCode:docType:elements:timeouts:)``
takes the holder's QR code and what to ask for.

```swift
/// A verified mdoc whose issuer the reader doesn't accept.
struct UnacceptedIssuer: Error {}

/// Reads an mDL's name and portrait from the holder whose QR code was
/// scanned. `mdlIACAs` are the IACAs (PEM) trusted to issue mDLs, and
/// only mDLs; `accepts` decides on the verified certificate path, leaf
/// first. Returns the verified mdoc, its status checked, or nil if the
/// holder declined.
func readInPerson(qrCode: String, mdlIACAs: String, crls: String,
                  accepts: ([SecCertificate]) -> Bool) async throws -> VerifiedMdoc? {
    let reader = try ProximityReader(configuration: ProximityReaderConfiguration(
        issuers: .init(roots: "", rootsByDocType: ["org.iso.18013.5.1.mDL": mdlIACAs]),
        revocation: .init(roles: [.issuer, .status], crls: crls),
        // A status list signed over a day ago is refused.
        status: .init(maxAgeSeconds: 86_400), statusCheck: .check))
    let session = try reader.start(qrCode: qrCode, docType: "org.iso.18013.5.1.mDL",
                                   elements: ["org.iso.18013.5.1": ["given_name", "family_name", "portrait"]])
    for await state in session.states {
        switch state {
        case .verified(let mdoc):
            // Its status was checked first: valid, or it names none.
            // Decide on the verified chain, not the names shown.
            guard accepts(mdoc.issuerChain) else { throw UnacceptedIssuer() }
            return mdoc
        case .failed(let error):
            // A revoked or suspended document is WalletError
            // .documentNotValid.
            throw error
        case let state where state.isFinal:
            return nil
        default:
            continue
        }
    }
    return nil
}
```

``VerifiedMdoc`` carries the disclosed elements, the document signer
and the IACA it chains to, and its validity. Decide which issuers to
accept on ``VerifiedMdoc/issuerChain``, the verified certificate path:
``VerifiedMdoc/issuer`` and ``VerifiedMdoc/trustAnchor`` are names any
document signer under a trusted IACA can choose, for display.

An mDL or a Photo ID (`org.iso.23220.photoid.1`) can answer an age
question with another age element: one with no `age_over_18` answers with
`age_over_21` when that's true, or `age_over_16` when that's false
(ISO/IEC 18013-5 §7.2.5, ISO/IEC TS 23220-2 §6.3.2.2). The element is
in ``VerifiedMdoc/claims`` under its own name, so look the answer up
through ``VerifiedMdoc/ageAnswers`` rather than by the name you asked for:

```swift
/// Whether a verified mDL or Photo ID, asked for `age_over_18`, shows its
/// holder is over 18. One that doesn't answer doesn't.
func showsOver18(_ mdoc: VerifiedMdoc) -> Bool {
    guard let namespace = MdocPresentation.ageNamespace(doctype: mdoc.doctype),
          let answer = mdoc.ageAnswers["age_over_18"],
          case .object(let elements)? = mdoc.claims[namespace],
          case .bool(let over)? = elements[answer] else { return false }
    return over
}
```

When the holder offers only mdoc peripheral server mode
(``ProximityReaderSession/mode``), the reader connects to whichever
device advertises the holder's Bluetooth service, which any device can
copy from the holder's adverts. A device whose answer isn't the
holder's (it doesn't decrypt, or is a bare decline, which isn't
authenticated), or that drops the link before answering, is passed
over, and the same request goes to the next one, within
``ProximityTimeouts/connectSeconds``. So a holder's decline is reported
as `.declined` once no other device advertises the holder's service
for 5 seconds: a holder that hasn't connected goes on advertising, so
another device's decline can't end the search. While other devices
advertise it, a decline can take until
``ProximityTimeouts/connectSeconds`` ends: up to 60 seconds after the
QR code was scanned, by default.

With `statusCheck: .check`, the session checks the document's
revocation status before it's `.verified`, as
``ProximityReaderSession/checkStatus()`` does: it closes the
connection, fetches the issuer's status list over the network, so the
reader needs a connection then, and verifies the list is signed under
the certificate the document names or the CA that signed the document
signer (ISO/IEC 18013-5 §12.3.6). Only a document that's
``MdocStatus/valid``, or names no status (``MdocStatus/noStatus``), is
`.verified`, with ``VerifiedMdoc/status`` set; any other status fails
the session with ``WalletError`` `.documentNotValid`, its
`protocolError` the status. With `.decline`, nothing checks it:
for a reader where something else stands in, which then calls
``ProximityReaderSession/checkStatus()`` itself or checks otherwise.

Use `statusCheck: .requireReference` when the issuer must supply a status
reference. A document without one fails the session with `.documentNotValid`
and `protocolError` equal to `"none"`.

### Reading several documents

``ProximityReader/start(qrCode:documents:timeouts:)`` asks for several
documents in one request, a ``ProximityReader/DocumentRequest`` each,
of different types and at most eight. The holder may answer any of
them: once the session is `.verified`, whose mdoc is the first,
``ProximityReaderSession/documents`` has every document it answered, in
the response's order. Check that each one needed came back. Both checking modes apply to each document. With `.requireReference`, one
missing reference fails the whole session even when another document is valid.

```swift
/// Asks the holder whose QR code was scanned for an mDL and a photo ID,
/// and returns the documents the holder chose to share.
func readTwo(reader: ProximityReader, qrCode: String) async throws -> [VerifiedMdoc] {
    let session = try reader.start(qrCode: qrCode, documents: [
        ProximityReader.DocumentRequest(docType: "org.iso.18013.5.1.mDL",
                                        elements: ["org.iso.18013.5.1": ["family_name", "portrait"]]),
        ProximityReader.DocumentRequest(docType: "org.iso.23220.photoid.1",
                                        elements: ["org.iso.23220.1": ["family_name", "portrait"]]),
    ])
    for await state in session.states where state.isFinal {
        if case .failed(let error) = state { throw error }
        return session.documents
    }
    return []
}
```
