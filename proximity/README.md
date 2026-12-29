# proximity: driving it from Kotlin or Swift

`proximity` does the ISO/IEC 18013-5 protocol: engagement, session
encryption, request and response. The app does the radio work. Over BLE,
the app's job is to:

1. advertise or scan for the service UUID,
2. connect and set up the GATT characteristics,
3. split each message into chunks and reassemble them, and
4. pass whole messages to and from this package.

This file covers BLE GATT and NFC engagement. Go supports QR, static
and negotiated handover for BLE and NFC-only carriers. Over NFC, the
byte protocols — the Type 4 Tag, TNEP, and classic NFC message transfer
— are Go too, in [`nfcapdu`](nfcapdu): the app only moves APDUs (see
[NFC APDUs](#nfc-apdus) and the
[Android guide](../mobile/android/docs/PresentingInPerson.md)).
BLE L2CAP is not supported.

## NFC engagement messages

For static handover, `NewNFCDeviceSession(nil, WithBLEModes(...))`
creates one stable engagement. Expose `HandoverSelect()` as the Type 4
NDEF file payload, with NLEN added by the platform. Reuse the same
session for repeated reads. `NewNFCReaderSession(hs, readerOptions...)`
selects its BLE carrier. Static roles share the advertised UUID; the
existing BLE GATT transport, reader trust and consent flow then apply.

For negotiated handover, the holder starts with
`NewNFCNegotiatedDeviceSession` and passes a complete Hr to
`HandleHandoverRequest`. The reader retains the exact output of
`NewNFCHandoverRequest`, performs the platform TNEP exchange, and passes
the received Hs and retained Hr to `NewNFCNegotiatedReaderSession`.
The negotiated mdoc central-client UUID comes from Hr; its Hs omits it.
A second identical Hr returns the same Hs before establishment; another
request cannot replace the accepted transcript.

NDEF parsing is bounded by `MaxNDEFBytes` (65535), supports short and
normal-length records, and rejects chunked records and malformed IDs,
references or message boundaries. The exact received Hs/Hr bytes enter
the session transcript; do not parse and regenerate messages before
passing them into the constructors.

For classic NFC-only retrieval, use `NewNFCDataDeviceSession` with
`NFCDataParameters` and `NewNFCDataReaderSession`. Carrier parsing is
available through `ParseNFCDataHandover`. For TNEP NFC-only, use
`NewNFCNegotiatedDataDeviceSession`,
`NewNFCHandoverRequestWithNFCData`, and `NewNFCNegotiatedDataReaderSession`.
The data-field limits are the mdoc's (at least 255 and 256 bytes): the
reader's Hr carries the NFC carrier's version alone, and the mdoc's Hs
its own limits, which the reader keeps to (ISO/IEC 18013-5 second
edition §9.2.2 and §11.2). The reader selects the data application with
P2 `0C` and no Le (§11.2 Table 8); the holder also accepts P2 `00`.
`nfcapdu` wraps complete encrypted messages in DO53 and implements
ENVELOPE/GET RESPONSE. Unit tests include the exact Annex D
negotiated transcript and credential verification for all three paths;
real-device interoperability and specification review remain required
before claiming conformance.

Keys and algorithms: the session uses cipher suite 1, so both ephemeral
keys are on one curve. The mdoc generates its EDeviceKey on P-256; the
reader accepts one on P-256, P-384 or P-521, compressed or uncompressed,
generates its EReaderKey on the same curve, and sends it uncompressed.
The EReaderKeyBytes item enters the session transcript as the
SessionEstablishment carries it, on both sides (ISO/IEC 18013-5:2021
§9.1.5.1; the second-edition CD's §8.3 has every tagged byte string a
cryptographic operation uses taken as sent or received): a holder keeps
the reader's own encoding of it rather than re-encoding the key, so a
reader whose encoder writes a byte string length in more bytes than
RFC 8949 §4.2.1's preferred serialization needs — which §8.3 requires,
so such a reader deviates, but the holder's transcript still matches
its — establishes, and takes an item of at most `MaxEReaderKeyBytes`
plus eleven bytes of tag and head.
IssuerAuth, the device signature and reader authentication are verified
with ES256 (P-256), ES384 (P-384), ES512 (P-521) or EdDSA (Ed25519), the
algorithm of the verified key's curve, as `credential/mdoc` supports;
device MAC needs the device key on the session's curve. The brainpool
curves and Ed448, which ISO/IEC 18013-5 also lists, aren't in Go's
standard library: an mdoc, ephemeral key or reader certificate on one is
refused with an error naming the curve.

The BLE details below follow ISO/IEC 18013-5:2021 §8.3.3.1.1 (Tables 11–13),
cross-checked against [Multipaz](https://github.com/openwallet-foundation/multipaz)'s
BLE transport (`multipaz/src/commonMain/.../mdoc/transport/`).

## Roles

The mdoc picks the BLE modes in its QR code (`WithBLEMode`, or
`WithBLEModes` for both, each with its own service UUID:
`PeripheralServerUUID`, `CentralClientUUID`). The reader
learns it from `ReaderSession.BLEMode()`. If an engagement offers both
modes, the reader picks central client mode, as §8.3.3.1.1.1 recommends.

| | mdoc peripheral server mode (default) | mdoc central client mode |
|---|---|---|
| GATT server, advertises the service UUID | mdoc | reader |
| GATT client, scans and connects | reader | mdoc |
| Characteristic UUID base | `0000000N-a123-48ce-896b-4c76973373e6` | same |
| State | N = `1` | N = `5` |
| Client2Server | N = `2` | N = `6` |
| Server2Client | N = `3` | N = `7` |
| Ident | not used | N = `8` |

The service UUID is `ServiceUUID()` on either session. It's random for
each session.

Characteristic properties:

| Characteristic | Properties |
|---|---|
| State | notify, write without response |
| Client2Server | write without response |
| Server2Client | notify |
| Ident | read |

Each side writes on one characteristic and receives on the other.
Whichever side is the GATT **client** writes its messages to
Client2Server. The GATT **server** sends its messages as Server2Client
notifications.

## Connection sequence

1. **Engage.** The mdoc calls `NewDeviceSession`, then shows `QRCode()`.
   The reader scans the QR code and calls `NewReaderSession(qr, opts...)`, with the decisions step 6 lists.
2. **Connect.** The GATT server advertises `ServiceUUID()`. The GATT
   client scans for it, connects, and negotiates the MTU.
3. **Check Ident (central client mode only).** The reader serves
   `ReaderSession.BLEIdent()` on the Ident characteristic. The mdoc
   reads it and disconnects if it differs from `DeviceSession.BLEIdent()`.
   Ident tells sessions apart; it doesn't authenticate the reader. Any
   central can read it, and the service UUID is in the reader's
   adverts, so a device that never saw the QR code can serve both. Only
   a message that decrypts shows its sender holds the session's keys:
   pass the first to `TrySessionEstablishment`, and on a rejection
   disconnect from that device and look for the next.
4. **Subscribe and start.** The GATT client subscribes to State and
   Server2Client notifications, then writes `0x01` (start) to State.
5. **Request.** The reader sends `Establishment(docType, elements)`. The
   mdoc passes it to `HandleSessionEstablishment` (or, where any
   nearby device can be first to write, as a GATT server can be,
   `TrySessionEstablishment`: a first message that doesn't decode or
   decrypt is `ErrEstablishmentRejected`, gets no reply, and leaves the
   session waiting for its reader, however many arrive: the
   transport's own timeout for the request bounds the wait), then
   `DecodeDeviceRequest`, then `VerifyDeviceRequest` with its trusted
   reader roots, and shows a consent prompt: who is asking, what, and
   whether the reader says it will keep each element. A reader that
   passes `NewReaderSession` `WithReaderAuth(key, chain)` signs its
   request (§9.1.4); a second-edition reader may sign it as a whole
   instead, or as well (see [Second-edition requests](#second-edition-requests)).
   The `Reader.Status` of `VerifyDeviceRequest`, as of the per-document
   `VerifyReaderAuthContext`, is one of:
   - **`ReaderTrusted`:** the signature verifies, by a certificate that
     chains to the roots. `Chain[0]` names the reader.
   - **`ReaderUntrusted`:** the signature verifies, but the certificate
     doesn't chain to the roots, or fails the `LeafPolicy`
     (`RequireReaderAuthenticationEKU`). Show the name it claims, as
     unverified.
   - **`ReaderUnauthenticated`:** no readerAuth. Anyone who scanned the
     QR code can send a request. Reader authentication is optional, and
     an mDL must release its mandatory elements without it (§7.2.1).
   - **`ReaderInvalid`:** a readerAuth that's malformed, or doesn't sign
     this session's request: possibly replayed, or the request changed
     since it was signed. It has no `Chain`. End the session without
     showing the request, as `walletflow` does: nothing in it is
     anyone's word.

   The retention flags (`DocRequest.IntentToRetain`) are the reader's
   word, which nothing enforces. Reader authentication signs them with
   the rest of the request, so they are as good as the status: a
   `ReaderTrusted` reader said them, a `ReaderUntrusted` one's are
   whoever holds that key's, and a `ReaderUnauthenticated` request's
   are anyone's. Show a true flag whoever asks, and never a false one
   as a promise that the value won't be kept.
6. **Respond.** If the user consents, the mdoc sends
   `Encrypt(BuildDeviceResponse(req, ...), false)`, disclosing only
   elements the request lists (any other is refused). If they decline, or
   nothing matches, the mdoc sends `Termination()` instead. The reader
   passes either one to `Verify(ctx, msg, roots, now)`. In mdoc
   peripheral server mode the reader connects to whichever device
   advertises the mdoc's service UUID, which its adverts carry in the
   clear, so pass it to `TryVerify` instead: a reply that doesn't decode
   or decrypt, or carries only a status (which isn't encrypted), is
   `ErrResponseRejected`, gets no reply, and leaves the session waiting
   for the mdoc's. Disconnect from that device, pass over it, and send
   the same SessionEstablishment to the next one advertising the UUID,
   within your own time for finding the mdoc; a rejected status 20
   wraps `ErrDeclined`, to report if no other device answers. An mdoc
   that hasn't connected goes on advertising, so once no other device
   advertises the UUID for a few seconds, report the decline then. A reader
   makes
   a Verifier's decisions when it calls `NewReaderSession`: its
   assurance (`WithAssurance`) and its document signers' revocation
   (`WithIssuerRevocation(certrevocation.CRLs{...})`, or
   `certrevocation.NoCheck{}` to decline) always, and under
   `verifier.AssuranceProduction` which issuers may issue which
   document types (`WithIssuerAuthorization` or
   `WithAnyIssuerForAnyType`) and the documents' status
   (`WithStatus(&verifier.StatusPolicy{...})`, checked in `Verify`
   against the MSO's status list or identifier list, or
   `WithNoStatusCheck`). `Verified.Credential()` is the document as a
   `verifier.VerifiedCredential`, for checking its status after `Verify`.
   `Establishment` and `EstablishmentDocuments` declare `IntentToRetain` false
   for every element. To declare retention, call `EstablishmentDocumentsWithRetention`
   with one or more `DocumentRequestWithRetention` values. Set each document's
   `Elements[namespace][identifier]` to true only for data the verifier intends
   to keep. The holder sees those flags before consent.
   To ask for several documents at once, a reader sends
   `EstablishmentDocuments` (at most `MaxDocRequests`, each of a
   different type) and passes the answer to `VerifyDocuments` (or
   `TryVerifyDocuments`): the
   holder may answer any of them, so check each one needed came back.
   A reader can pass `NewReaderSession`
   `WithMaxClockSkew` — so an mdoc issued by a clock a little ahead of
   the reader's isn't refused as not yet valid. By default only document
   signer certificates issued for that purpose, with the mDL document
   signer extended key usage, are accepted;
   `WithDocumentSignerPolicy(mdoc.LenientDocumentSignerPolicy)` also
   accepts one without an extended key usage.
7. **End.** Either side can end the session. Send a `Termination()`
   message (status 20), or write `0x02` (end) to State. Treat a `0x02`
   from the other side the same way. The GATT client then unsubscribes
   from State and Server2Client and disconnects (§8.3.3.1.1.7).
8. **Lost connection.** Before State was set to `0x01`, reconnect. After
   it, don't: start a new session with a new `NewDeviceSession`
   (§8.3.3.1.1.8).

## Second-edition requests

The ISO/IEC 18013-5 second-edition draft lets a reader sign the whole
request (`readerAuthAll`) and send request-level information
(`deviceRequestInfo`): use cases, each with a `mandatory` flag, document
sets (groups of the request's documents) and purpose hints (an integer
purpose code per controller ID), and per document request information
(each ItemsRequest's `requestInfo`): alternatives for requested
elements and the issuers the reader accepts. This package reads the
members the draft (CD ballot resolution) defines in §10.2.4
(`alternativeDataElements`, `issuerIdentifiers`) and §10.2.5
(`useCases`), as Multipaz 0.102.0 also builds them; the validity rules
below are this library's profile, not a conformance claim.

QR and NFC engagements are version 1.1 with an empty originInfos array.
Wallet presentations advertise ReaderAuthAllSupport (key 3). Low-level callers
can select `WithReaderAuthAll()` when they verify the complete request before consent.
The current response builder supports a single document per type. It omits
ExtendedRequestSupport (key 4) and accepts optional information sent by the reader.
`RequestInfoTrusted` identifies information covered by a trusted reader's signature.

`DecodeDeviceRequest` returns an opaque `*DeviceRequest`. Its
`DocRequests()` and `RequestInfo()` return copies, nil `RequestInfo`
when the reader sent none and an empty one for present but empty
information. It checks what it reads. A present `readerAuthAll` must
be an array of 1 to `MaxReaderSignatures` (8) signatures, and a present
`deviceRequestInfo` must be `#6.24(bstr .cbor map)` of at most
`MaxDeviceRequestInfoBytes`, well-formed; neither may be null, and
duplicate keys are refused anywhere, the embedded information included.
A request failing any of these is refused.

The information's known fields are read only when they have the
types `RequestInfo` describes, document indices name one of the
request's documents, purpose codes fit a signed 32-bit integer,
controller IDs hold no control, line separator or invisible format
characters nor surrounding space (what display text is cleaned of), and the
counts are within the limits below. Otherwise the request isn't
refused, since the second edition is still a draft: it stands
without its information (`RequestInfo()` is nil,
`RequestInfoError()` says why), its signatures still checked over the
information as received, which is then reported unsigned. Nothing is
truncated to fit. Unknown fields are accepted and stay signed as
received; they aren't interpreted.

| Limit | Value |
|---|---:|
| `MaxReaderSignatures` | 8 |
| `MaxDeviceRequestInfoBytes` (tag and byte string head included) | 65,536 |
| `MaxUseCases` | 16 |
| `MaxDocumentSetsPerUseCase` / `MaxDocumentSets` (in all) | 8 / 64 |
| `MaxDocumentReferencesPerSet` / `MaxDocumentReferences` (in all) | 8 / 256 |
| `MaxPurposeHintsPerUseCase` / `MaxPurposeHints` (in all) | 16 / 64 |
| `MaxControllerIDBytes` | 256 |

These are resource policy, not limits from the standard; the existing
2 MiB message, eight-document and 256-element limits still apply.

### Document request information

Each `DocRequest`'s `RequestInfo` is its DocRequestInfo (§10.2.4), from
both `ParseDeviceRequest` and `DecodeDeviceRequest`: nil when the
document request carries none, and an empty one, its lists not nil, for
information without the members read here. `AlternativeDataElements`
keeps each set's requested element and its alternatives, most
preferred first, as `[namespace, element]` pairs; `IssuerIdentifiers`
keeps each authority key identifier's KeyIdentifier byte for byte. The
draft's other members (`uniqueDocSetRequired`, `maximumResponseSize`,
`zkRequest`, `docResponseEncryption`) and extensions are accepted,
signed inside ItemsRequestBytes, and not read.

A `requestInfo` that isn't a map, null included, refuses the request.
A map is read only when each list it carries is non-empty (the draft's
`[+ …]`, which `deviceRequestInfo`'s reading doesn't insist on), each
element reference is a `[namespace, element]` pair of identifiers as
the request's own are, each set has `requestedElement` and
`alternativeElementSets`, its requested element is one the document
request's `nameSpaces` asks for (as the draft requires), each issuer
identifier is a non-empty byte string, and the counts are within the
limits below. Otherwise the document request stands without it
(`RequestInfo` nil, `RequestInfoError` saying why). Alternatives may
name elements the request doesn't ask for: they're kept as sent.

| Limit (per document request) | Value |
|---|---:|
| `MaxAlternativeDataElements` (sets) | 32 |
| `MaxAlternativeElementSets` (alternatives per set) | 8 |
| `MaxElementsPerAlternative` | 8 |
| `MaxAlternativeElements` (element references in all, requested ones included) | 256 |
| `MaxIssuerIdentifiers` | 16 |
| `MaxIssuerIdentifierBytes` | 64 |

Nothing in it is enforced, as for use cases: whether to answer, and
with which credential, is the application's decision, and issuer
identifiers aren't matched against held mdocs. A response still
discloses only elements the document request's `nameSpaces` asks for
(`BuildDeviceResponse` and `BuildDocument` refuse any other), so the
holder can't answer with an alternative in place of the element it
stands for, and this package's reader refuses a response carrying
elements it didn't ask for.

`VerifyDeviceRequest` (or `DeviceSession.VerifyDeviceRequest`) checks
every signature the request carries, each `readerAuthAll` over
ReaderAuthenticationAll and each `readerAuth` over its document:

- One that doesn't verify, or is malformed, makes the reader
  `ReaderInvalid`, with no chain, even if another path would verify.
  A document without its own `readerAuth` isn't invalid when the whole
  request is signed.
- With `readerAuthAll`, only its signers can be the reader: the first,
  in the request's order, whose chain the `ReaderTrust` accepts is
  `ReaderTrusted`; if none is, the reader is `ReaderUntrusted`, with
  the first signer's chain. A trusted per-document signer doesn't stand
  in for an untrusted whole-request one.
- Without it, the first-edition rule holds: trusted only when one
  trusted reader signs every document.

`RequestAuthentication.RequestInfoSigned` is true when the request
carries information and a `readerAuthAll`, and every signature
verified: a verified signature covers the information. It is
independent of trust. A request whose reader is untrusted can have
signed information, and per-document trust never makes it signed.
Neither proves that a purpose is true, or that the reader's
certificate entitles it to ask for it; those decisions, and what
`mandatory` and document sets oblige, are the application's.

`ParseDeviceRequest` and `VerifyReaderAuthContext` stay as they were: a
document-only parser that ignores the second-edition fields, so a
request signed only as a whole looks unsigned to them. Code that needs
whole-request trust or the information moves to the new pair;
`walletflow.ProximityPresentation` has.

This package's reader (`NewReaderSession`) still sends first-edition
requests.

## Chunking

A message can be larger than one characteristic write. Split it into
chunks, each of these:

```
[ 1 prefix byte ][ up to (chunk size − 1) message bytes ]
  0x01 = more chunks follow
  0x00 = last chunk
```

Use a chunk size of `MTU − 3` bytes, prefix included (§8.3.3.1.1.6),
capped at 512 — the most a GATT attribute value can hold, and what
Multipaz and the second-edition draft use. The receiver strips the prefix bytes and appends
the rest. On a `0x00` chunk, it passes the whole message to this
package. Any other prefix value is a protocol error: disconnect.

This package never sees chunks, only whole messages.

## Timeouts

These are the app's to enforce. The spec recommends allowing at least
30 seconds from engagement to the SessionEstablishment (§8.2.3), and at
least 300 seconds of inactivity before ending a session (§9.1.1.4).

## Errors

Each `DeviceSession` and `ReaderSession` method that takes a message
returns an error when the message is bad. Map it to a reply with
`StatusFor(err)`:

- **`ok == true`:** send `StatusMessage(status)` (`{status: 10}` or
  `{status: 11}`, unencrypted), then disconnect. The session is closed.
- **`ok == false`:** the error is a verification failure, or the session
  was already closed. Show the error and disconnect.

A `DecodeDeviceRequest` or `ParseDeviceRequest` error is a request that
decrypted but isn't a valid DeviceRequest: `ErrCBORDecoding` for bytes that aren't CBOR,
`ErrCBORValidation` for CBOR of the wrong shape. The holder can answer
it inside the session instead, with `ErrorResponse(err)`: an encrypted
DeviceResponse with no documents and status 11 or 12 (§8.3.2.1.2.3),
which also ends the session. The reader's `Verify` returns it as a
`*DeviceResponseStatusError`.

`MaxMessageBytes` (2 MiB) caps every message. Reassembly can drop a
message as soon as it grows past that, instead of buffering it.

## Sketch (holder, peripheral server mode)

For an age question asked of an mDL, or of a Photo ID
(`org.iso.23220.photoid.1`), use the nearest eligible issuer-signed
`age_over_NN` statement in the mDL's `org.iso.18013.5.1` namespace or the
Photo ID's `org.iso.23220.1`. The holder can show a
true statement at or above the requested age, or, if none is available,
a false statement at or below it. Choose the closest threshold in that
direction. Readers may ask an mDL at most two age questions in a retrieval. `Verified.AgeAnswers`
maps each answered question to its signed identifier. Read its value from that
namespace in `Claims`. An application requiring an exact threshold can
require that the mapped identifier equals the requested one.
The consent screen should show the requested threshold and the actual
statement. Pass the actual identifier among the consented elements.
The verified claims retain that identifier and its signed boolean value.
See ISO/IEC 18013-5:2021 §7.2.5 and second-edition CD §13.4.6, and
ISO/IEC TS 23220-2:2024 §6.3.2.2 for the Photo ID.

This is pseudocode against this package's API. Apps use the mobile
libraries' `ProximityPresentation` and `ProximityReader` instead (see
[`mobile/`](../mobile)), which wrap it and carry the GATT side.

```kotlin
val session = Proximity.newDeviceSession(null)
showQr(session.qrCode())
gattServer.advertise(session.serviceUUID())

onMessage { msg ->            // a reassembled Client2Server message
  try {
    val req = try {
      Proximity.decodeDeviceRequest(session.handleSessionEstablishment(msg))
    } catch (e: ParseError) {             // decrypted, but not a DeviceRequest
      sendChunked(session.errorResponse(e)); disconnect(); return
    }
    val auth = session.verifyDeviceRequest(req, readerTrust)
    val docs = req.docRequests()
    // auth.reader: who is asking; req.requestInfo() with
    // auth.requestInfoSigned: its use cases and purpose hints.
    val consented = askUser(docs, req.requestInfo(), auth)  // null if declined
    val reply = if (consented == null) session.termination()
      else session.encrypt(Proximity.buildDeviceResponse(
             docs[0], mdoc, deviceKey, session.sessionTranscriptBytes(), consented), false)
    sendChunked(reply)                    // as Server2Client notifications
  } catch (e: Exception) {
    Proximity.statusFor(e)?.let { sendChunked(Proximity.statusMessage(it)) }
    disconnect()
  }
}
```

## NFC APDUs

Package `nfcapdu` does every NFC exchange byte by byte, with no I/O:

- **Holder.** `nfcapdu.NewHolder` serves the handover as a Type 4 Tag:
  the static `HandoverSelect()`, or TNEP with `HandleHandoverRequest`
  as `Negotiate`; with `Data` set, it also serves NFC data retrieval.
  The app's host card emulation service passes each command APDU to
  `Process` and sends back `Step.Response`. `Step.HandoverRead` is the
  moment to commit NFC (for BLE retrieval); `Step.Message` is a session
  message, answered later with `Respond` once the user consents. On
  field loss call `Deactivate`, and end the presentation if it reports
  `Cancel`.
- **Reader.** `nfcapdu.ReadHandover` and `nfcapdu.Transact` return an
  `Exchange`: send `Command()` over the tag connection after waiting
  `Wait()`, pass the response to `Next`, and repeat until `Command()`
  is nil; `Result()` is then the Hs, or the mdoc's answer. TNEP's
  waits come back as `Wait()` so the app can cancel them; `Close` an
  abandoned `Exchange`.

## Combined QR and NFC offers

`NewCombinedDeviceSession(random, CombinedOptions{Negotiated: false}, opts...)`
prepares two independent `DeviceSession` offers. `QROffer()` supplies immediate
QR/BLE metadata; `NFCOffer()` supplies Type 4/TNEP handover bytes. Serialize access
as for `DeviceSession`. On a QR BLE connection call `Select(false)`; on valid NFC
application selection call `Select(true)`. Drive only the returned session, stop
the losing native transport, and call `Close()` on cancellation. A losing claim
fails. QR omission is available for NFC data without Bluetooth permissions.

Each offer has its own key and service UUIDs. QR binds null Handover; NFC binds
the exact static `[Hs, null]` or negotiated `[Hs, Hr]`. No key-reuse exception is
assumed. Annex D transcript tests remain unchanged; combined tests additionally
verify signed round trips and reject device authentication with wrong handovers.
Native Android serializes QR cleanup before NFC BLE creation and preserves the
complete-Hs-read gate. `walletflow.StartCombinedProximityPresentation` and the
additive gomobile/Kotlin APIs share one consent flow. See Android's
[`PresentingInPerson.md`](../mobile/android/docs/PresentingInPerson.md)
for lifecycle integration.
