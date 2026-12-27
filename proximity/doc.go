// Package proximity implements ISO/IEC 18013-5 in-person (proximity)
// presentation, both roles, as bytes in and bytes out: the mdoc
// (holder) side is DeviceSession, the mdoc reader (verifier) side is
// ReaderSession. Device engagement is by QR code or NFC (static or
// negotiated handover), and data retrieval over BLE or NFC. The radio
// transport — BLE GATT, NFC, and message chunking over them — stays in
// the mobile app; it only carries the messages this package builds and
// reads. See README.md for how a Kotlin or Swift app drives it.
//
// CombinedDeviceSession offers independent QR and NFC DeviceSessions. Native
// code selects one at connection/application selection, withdraws the loser,
// and drives only the selected session. QR's null handover and NFC's exact
// static/negotiated handover never share a session key or transcript.
//
// It builds on credential/mdoc (IssuerSigned, the MSO, device
// signature and MAC) and oid4vpmdoc (DeviceResponse encoding), and adds
// what proximity needs on top: device engagement, the session
// transcript, and session encryption.
//
// # Flow
//
//	mdoc (DeviceSession)                        reader (ReaderSession)
//	--------------------                        ----------------------
//	NewDeviceSession
//	  EDeviceKey, service UUID
//	QRCode() ── "mdoc:" + DeviceEngagement ──▶  NewReaderSession(qr, opts...)
//	                                              EReaderKey, SKReader/SKDevice
//	          ◀═════════ BLE connect to ServiceUUID ═════════▶
//	                                            Establishment(docType, elements)
//	HandleSessionEstablishment ◀── SessionEstablishment ──
//	  SKReader/SKDevice                           {eReaderKey, data: E(DeviceRequest)}
//	  → DeviceRequest
//	DecodeDeviceRequest → *DeviceRequest       (WithReaderAuth: signed)
//	VerifyDeviceRequest → who is asking, and
//	  whether its information is signed
//	  (consent prompt)
//	BuildDeviceResponse
//	Encrypt(resp, false) ── SessionData ──────▶  Verify(ctx, msg, roots, now)
//	                        {data: E(DeviceResponse)}  → Verified
//	Termination() ◀──── {status: 20}, either side ────▶ Termination()
//
// If the user declines, or nothing matches the request, the mdoc sends
// Termination instead of a response and Verify returns ErrDeclined —
// as Multipaz does, rather than a DeviceResponse with documentErrors.
//
// # Messages
//
//   - DeviceEngagement (§8.2.1.1), carried in the QR code (§8.2.2.3):
//     {0: "1.1", 1: [1, EDeviceKeyBytes], 2: [[2, 1, BleOptions]],
//     5: [], 6: capabilities}, with one BLE retrieval method in mdoc
//     peripheral server mode (the default) or central client mode
//     (WithBLEMode). A reader offered both selects central client mode
//     (§8.3.3.1.1.1). Version 1.1's originInfos (5) is empty. WithReaderAuthAll
//     advertises whole-request verification (capability 3). The single-document-
//     per-type response path omits ExtendedRequestSupport (4). NFC engagements
//     carry the same members without the BLE method. A
//     reader reads any 1.x engagement, with or without them.
//   - SessionTranscript (§9.1.5.1): [DeviceEngagementBytes,
//     EReaderKeyBytes, Handover], Handover null for QR engagement.
//     Both sides put EReaderKeyBytes in it as the SessionEstablishment
//     carries it (the second edition's CD §8.3 has tagged byte strings
//     used in cryptography taken as sent or received): a holder takes
//     the reader's own encoding of the item, preferred serialization or
//     not, rather than re-encoding its key.
//   - Session keys (§9.1.5.2): ECDH, then HKDF-SHA256 with salt
//     SHA-256(SessionTranscriptBytes) and info "SKReader" or
//     "SKDevice". The mdoc generates its EDeviceKey on P-256; a reader
//     accepts P-256, P-384, P-521, X25519 and X448 and generates its
//     EReaderKey on the same curve. X25519 and X448 sessions use device
//     signatures. The brainpool agreement curves are unsupported.
//   - Signatures: IssuerAuth, the device signature and readerAuth
//     verify with ES256, ES384, ES512 or EdDSA, the algorithm of the
//     verified key's curve (P-256, P-384, P-521, Ed25519); a key on a
//     brainpool curve or Ed448 is refused.
//   - SessionEstablishment and SessionData (§9.1.1.4), encrypted with
//     AES-256-GCM (§9.1.1.5): IV = 8-byte direction identifier (0
//     reader→mdoc, 1 mdoc→reader) || 4-byte big-endian counter, from 1
//     in each direction. The counter isn't sent, so a replayed or
//     reordered message fails to decrypt.
//   - DeviceRequest and DeviceResponse (§8.3.2.1.2). A session carries one
//     request for up to MaxDocRequests distinct document types.
//     ReaderSession.EstablishmentDocuments requests them together. The holder
//     selects which documents to return, authenticates each with BuildDocument
//     (device signature, §9.1.3.6) or BuildDocumentMAC (device MAC, §9.1.3.5),
//     and assembles them with MarshalDeviceResponse. The reader checks the
//     result with ReaderSession.VerifyDocuments or ReaderSession.TryVerifyDocuments.
//   - Reader verification (§9.3.1, §9.3.3): issuer chain to a trust
//     anchor, the IACA's countryName (and stateOrProvinceName) matching
//     the document signer's, the MSO's signed date within the signer
//     certificate's validity, digests, docType and validity window,
//     with the reader's clock allowed WithMaxClockSkew off the issuer's;
//     and the document signer certificate's purpose, by
//     DefaultDocumentSignerPolicy or WithDocumentSignerPolicy's. Then
//     a Verifier's decisions: the document signer's revocation
//     (WithIssuerRevocation), which issuers may issue the document type
//     (WithIssuerAuthorization) and the MSO's status (WithStatus), with
//     WithAssurance requiring each under verifier.AssuranceProduction.
//   - Reader authentication (§9.1.4): WithReaderAuth signs each
//     request's ItemsRequestBytes, with the SessionTranscript, by the
//     reader's key, its certificate chain in x5chain; the holder's
//     VerifyReaderAuthContext checks one DocRequest's signature and chain
//     against its ReaderTrust. The ReaderAuthentication(All) bytes are
//     built by internal/readerauth, shared with mdocdcapi's DC API
//     org-iso-mdoc.
//   - The second edition's whole-request reader authentication and
//     request information, as the ISO/IEC 18013-5 second-edition draft
//     (CD ballot resolution) describes them and Multipaz 0.102.0 builds
//     them: DecodeDeviceRequest reads readerAuthAll and
//     deviceRequestInfo (§10.2.5's use cases with their mandatory
//     flags, document sets and purpose hints), and both parsers each
//     document request's requestInfo (§10.2.4's alternativeDataElements
//     and issuerIdentifiers, DocRequest.RequestInfo), within this
//     package's Max limits, setting aside information whose known
//     fields they can't read rather than refusing the request
//     (RequestInfoError), and
//     VerifyDeviceRequest verifies every signature a
//     request carries. With readerAuthAll, its first trusted signer is
//     the reader, and RequestAuthentication.RequestInfoSigned says
//     whether a verified whole-request signature covers the
//     information: coverage, not trust, and not a check that a purpose
//     is true or permitted. ParseDeviceRequest stays the
//     document-only parser. This package's reader doesn't send
//     second-edition requests.
//   - BLE Ident (§8.3.3.1.1), for mdoc central client mode: BLEIdent.
//   - Map keys are matched case-sensitively, as CBOR's are.
//
// # Errors and status
//
// Status codes come from §9.1.1.4's Table 20. A message that fails to
// decrypt is ErrSessionEncryption (status 10), and one that isn't the
// expected CBOR, or is over MaxMessageBytes, is ErrCBORDecoding (status
// 11). Either one closes the session: send StatusMessage(status) from
// StatusFor, then disconnect. Status 20 ends a session normally.
//
// Over BLE, a device that never saw the engagement can be the first to
// write: to the mdoc's GATT server, or, as the GATT server the reader
// connects to in mdoc peripheral server mode, by advertising the
// mdoc's service UUID, which is in the clear. Until a message has
// decrypted, DeviceSession.TrySessionEstablishment and
// ReaderSession.TryVerify reject one that doesn't (ErrEstablishmentRejected,
// ErrResponseRejected), with no status reply, and leave the session
// waiting for the other side; a bare status, which isn't encrypted, is
// such a reply too. The Ident of mdoc central client mode doesn't keep
// such a device out: anyone can read it from the reader and serve it.
//
// A DeviceRequest that decrypts but doesn't parse — ErrCBORDecoding, or
// ErrCBORValidation for well-formed CBOR of the wrong shape — can be
// answered inside the session instead: DeviceSession.ErrorResponse
// sends a DeviceResponse with status 11 or 12 (§8.3.2.1.2.3 Table 8),
// which the reader's Verify returns as a DeviceResponseStatusError.
//
// # Out of scope
//
//   - BLE, NFC and Wi-Fi Aware radio code, and BLE L2CAP. NFC engagement
//     constructors encode and parse static and negotiated Hs/Hr messages;
//     package proximity/nfcapdu carries them, and NFC data retrieval, over
//     APDUs (the Type 4 Tag, TNEP, DO53 chaining) without doing any I/O.
//   - More than one request per session. (One request may ask for several
//     documents, and one response answer any of them: BuildDocument and
//     MarshalDeviceResponse for the holder, EstablishmentDocuments and
//     VerifyDocuments for the reader.)
//   - Acting on the second edition's DeviceRequestInfo and
//     DocRequestInfo: use cases, document sets, purpose hints,
//     alternative data elements and issuer identifiers are decoded and
//     shown, not enforced, translated, or checked against the reader's
//     certificate or the held mdocs; that is the application's
//     decision. A response discloses only elements a document request's
//     nameSpaces asks for, never an alternative in their place.
//   - ISO/IEC 18013-7 (online presentation), OpenID4VP over the Digital
//     Credentials API, and transaction data.
//
// The mobile module wraps this package for apps (ProximityPresentation
// and ProximityReader in the Swift and Kotlin libraries, through
// walletflow.StartProximityPresentation on the holder's side), and they
// carry the BLE GATT transport and, on Android, the NFC radio.
//
// Experimental: this package may change in any minor release, after v1
// too. See COMPATIBILITY.md.
package proximity
