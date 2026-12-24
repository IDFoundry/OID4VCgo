import Foundation
import Mobile
import XCTest
@testable import OID4VCWallet

/// One end of an in-memory transport: what BLE carries, without the radio.
final class PipeTransport: ProximityTransport, @unchecked Sendable {
    private let inbox = MessageQueue()
    private let connected = Signal()
    weak var peer: PipeTransport?
    /// Whether the other end connects at all: false for a reader that never comes.
    var peerConnects = true
    /// Whether closing this end ends the other's: false for a reader that
    /// stays connected after the response, never disconnecting.
    var closingEndsPeer = true
    /// Whether `close` was called.
    private let closedLock = NSLock()
    private var isClosed = false
    var closed: Bool { closedLock.withLock { isClosed } }

    static func pair() -> (PipeTransport, PipeTransport) {
        let a = PipeTransport()
        let b = PipeTransport()
        a.peer = b
        b.peer = a
        return (a, b)
    }

    func connect() async throws {
        connected.signal()
        // A peer that never comes, or, connecting again, one that has
        // gone: no device is found.
        if !peerConnects || peer?.closed ?? true { try await Signal().wait() }
        try await peer?.connected.wait()
    }

    func send(_ message: Data) async throws {
        guard let peer else { throw ProximityTransportError("the other end is gone", peerEnded: true) }
        guard peer.inbox.push(message) else { throw ProximityTransportError("too many unread messages") }
    }

    func receive() async throws -> Data { try await inbox.receive() }

    func close() {
        closedLock.withLock { isClosed = true }
        let ended = ProximityTransportError("the other end closed", peerEnded: true)
        inbox.end(ended)
        if closingEndsPeer { peer?.inbox.end(ended) }
    }
}

/// A transport whose `send` fails once `lose` was called: the other
/// device has gone.
final class LosingTransport: ProximityTransport, @unchecked Sendable {
    private let inner: PipeTransport
    private let lock = NSLock()
    private var lost = false

    init(_ inner: PipeTransport) { self.inner = inner }

    func lose() { lock.withLock { lost = true } }

    func connect() async throws { try await inner.connect() }

    func send(_ message: Data) async throws {
        if lock.withLock({ lost }) { throw ProximityTransportError("a notification couldn't be queued") }
        try await inner.send(message)
    }

    func receive() async throws -> Data { try await inner.receive() }

    func close() { inner.close() }
}

/// A transport whose `send` never finishes once `stall` was called,
/// until its caller is cancelled: `sending` signals that it waits.
final class StallingTransport: ProximityTransport, @unchecked Sendable {
    private let inner: PipeTransport
    private let lock = NSLock()
    private var stalled = false
    let sending = Signal()

    init(_ inner: PipeTransport) { self.inner = inner }

    func stall() { lock.withLock { stalled = true } }

    func connect() async throws { try await inner.connect() }

    func send(_ message: Data) async throws {
        if lock.withLock({ stalled }) {
            sending.signal()
            try await Task.sleep(nanoseconds: 60_000_000_000)
        }
        try await inner.send(message)
    }

    func receive() async throws -> Data { try await inner.receive() }

    func close() { inner.close() }
}

/// A transport where another device, which never saw the QR code, sends
/// the first message: junk for this session. It counts the `reject`s and
/// `commit`s the session makes.
final class BlindPeerTransport: ProximityTransport, @unchecked Sendable {
    private let inner: PipeTransport
    private let lock = NSLock()
    private var junk: [Data]
    private var rejectCount = 0
    private var commitCount = 0
    var rejects: Int { lock.withLock { rejectCount } }
    var commits: Int { lock.withLock { commitCount } }

    init(_ inner: PipeTransport, junk: [Data]) {
        self.inner = inner
        self.junk = junk
    }

    func connect() async throws { try await inner.connect() }
    func send(_ message: Data) async throws { try await inner.send(message) }

    func receive() async throws -> Data {
        if let next: Data = lock.withLock({ junk.isEmpty ? nil : junk.removeFirst() }) { return next }
        return try await inner.receive()
    }

    func reject() { lock.withLock { rejectCount += 1 } }
    func commit() { lock.withLock { commitCount += 1 } }
    func close() { inner.close() }
}

/// A reader's GATT client in mdoc peripheral server mode, where devices
/// that never saw the QR code advertise the holder's service UUID and
/// win the scan first: each answers the reader's request with `impostors`'
/// next answer (nil: its link drops), until the reader passes it over
/// (`reject`) and connects (`connect`) to the next; then the holder,
/// unless `holderFound` is false: then no other device advertises, and a
/// bounded `connect(findWithin:)` finds none, as the GATT client does.
final class ImpostorTransport: ProximityTransport, @unchecked Sendable {
    private let inner: PipeTransport
    private let lock = NSLock()
    private var impostors: [Data?]
    private var rejectCount = 0
    private var connectCount = 0
    private var sentCount = 0
    private var bounds: [TimeInterval] = []
    private var unboundedCount = 0
    var rejects: Int { lock.withLock { rejectCount } }
    var connects: Int { lock.withLock { connectCount } }
    /// Each bounded connect's time to find a device: passing over one.
    var findWithins: [TimeInterval] { lock.withLock { bounds } }
    /// Connects without that bound.
    var unbounded: Int { lock.withLock { unboundedCount } }
    /// The requests sent, to impostors and the holder.
    var sent: Int { lock.withLock { sentCount } }

    private let holderFound: Bool

    init(_ inner: PipeTransport, impostors: [Data?], holderFound: Bool = true) {
        self.inner = inner
        self.impostors = impostors
        self.holderFound = holderFound
    }

    private var impostor: Data?? { lock.withLock { impostors.first } }

    func connect() async throws {
        lock.withLock { unboundedCount += 1 }
        try await next(bounded: false)
    }

    func connect(findWithin: TimeInterval) async throws {
        lock.withLock { bounds.append(findWithin) }
        try await next(bounded: true)
    }

    private func next(bounded: Bool) async throws {
        lock.withLock { connectCount += 1 }
        if impostor != nil { return }
        if !holderFound {
            if bounded { throw ProximityTransportError("no other device advertises the service") }
            try await Signal().wait()
        }
        try await inner.connect()
    }

    func send(_ message: Data) async throws {
        lock.withLock { sentCount += 1 }
        if impostor == nil { try await inner.send(message) }
    }

    func receive() async throws -> Data {
        guard let answer = impostor else { return try await inner.receive() }
        guard let answer else { throw ProximityTransportError("the other device disconnected", peerEnded: true) }
        return answer
    }

    func reject() {
        lock.withLock {
            rejectCount += 1
            if !impostors.isEmpty { impostors.removeFirst() }
        }
    }

    func close() { inner.close() }
}

/// A `PipeTransport` end that counts each receive's return, message or
/// failure, and can hold each send, once delivered, until released.
final class WatchedTransport: ProximityTransport, @unchecked Sendable {
    private let inner: PipeTransport
    private let lock = NSLock()
    private var count = 0
    private var hold: Signal?

    init(_ inner: PipeTransport) { self.inner = inner }

    /// How many receives have returned.
    var receives: Int { lock.withLock { count } }

    /// Holds every send, once delivered, until `signal` is set.
    func holdSends(until signal: Signal) { lock.withLock { hold = signal } }

    /// Waits until more than `n` receives have returned.
    func receives(moreThan n: Int) async throws {
        while receives <= n { try await Task.sleep(nanoseconds: 10_000_000) }
    }

    func connect() async throws { try await inner.connect() }

    func send(_ message: Data) async throws {
        try await inner.send(message)
        if let hold = lock.withLock({ hold }) { try await hold.wait() }
    }

    func receive() async throws -> Data {
        defer { lock.withLock { count += 1 } }
        return try await inner.receive()
    }

    func close() { inner.close() }
}

/// Holder keys whose next signature, once `arm` was called, waits until
/// `release`: a holder at a prompt. `signing` is set while it waits.
final class WaitingKeyStore: KeyStore, @unchecked Sendable {
    private let inner: KeychainKeyStore
    private let lock = NSLock()
    private var armed = false
    private let released = DispatchSemaphore(value: 0)
    let signing = Signal()

    init(_ inner: KeychainKeyStore) { self.inner = inner }

    func arm() { lock.withLock { armed = true } }
    func release() { released.signal() }

    func createKey(purpose: KeyPurpose) throws -> String { try inner.createKey(purpose: purpose) }
    func publicKey(id: String) throws -> Data? { try inner.publicKey(id: id) }

    func sign(id: String, digest: Data) throws -> Data {
        if lock.withLock({ let was = armed; armed = false; return was }) {
            signing.signal()
            // As a prompt does, until the holder answers.
            released.wait()
        }
        return try inner.sign(id: id, digest: digest)
    }

    func deleteKey(id: String) throws { try inner.deleteKey(id: id) }
    var isDurable: Bool { inner.isDurable }
    func cancelKeyUse(id: String) { inner.cancelKeyUse(id: id) }
}

/// In-person presentation through the Swift API, holder and reader in one
/// process over an in-memory transport: the Go sessions, the key store and
/// both state machines, without BLE.
final class ProximityTests: XCTestCase {
    static let docType = "org.example.test.1"
    static let namespace = "org.example.test.1"
    /// SessionData carrying status 20 alone, as a reader ends a session (CBOR `{"status": 20}`).
    static let sessionTermination = Data([0xa1, 0x66, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x14])

    struct Setup {
        let env: TestEnv
        let wallet: Wallet
        let reader: ProximityReader
        let mdocID: String
        // Pipes are weakly paired: the test keeps both ends.
        var pipes: [PipeTransport] = []
    }

    func keyStore() -> KeychainKeyStore {
        #if targetEnvironment(simulator)
        KeychainKeyStore(options: .init(secureEnclave: true, persistent: false, holderUserPresence: false))
        #else
        KeychainKeyStore(options: .init(secureEnclave: false, persistent: false))
        #endif
    }

    func setup(signed: Bool = true, requireTrusted: Bool = false,
               deviceAuth: WalletConfiguration.ProximityDeviceAuth = .signature,
               testEnv: TestEnv? = nil, statusCheck: ProximityReaderConfiguration.StatusCheck = .check,
               holderKeys: (any KeyStore)? = nil) async throws -> Setup {
        struct ReaderSetup: Decodable {
            let readerConfig: String
            let mdocReaderRoots: String
            enum CodingKeys: String, CodingKey { case readerConfig = "reader_config", mdocReaderRoots = "mdoc_reader_roots" }
        }
        let env = try testEnv ?? TestEnv()
        let keys = keyStore()
        let adapter = KeyStoreAdapter(holderKeys ?? keys)
        let readerSetup = try JSONDecoder().decode(ReaderSetup.self, from: Data(try OID4VC.call { env.env.proximityReader(adapter, error: $0) }.utf8))
        var config = try env.configuration(recognizing: readerSetup.mdocReaderRoots)
        config.verifiers.requireTrustedMdocReader = requireTrusted
        config.presentation.proximityDeviceAuth = deviceAuth
        let wallet = try Wallet(configuration: config, keys: adapter, credentials: CredentialStoreAdapter(InMemoryCredentialStore()),
                                provider: env.env.provider(), agreement: KeyAgreementAdapter(keys))
        let result = try await SessionTests.receive(env, wallet)
        let mdocID = try XCTUnwrap(result.credentials.first { $0.format == "mso_mdoc" }?.id)
        var readerConfig = try JSONDecoder().decode(ProximityReaderConfiguration.self, from: Data(readerSetup.readerConfig.utf8))
        readerConfig.statusCheck = statusCheck
        let reader = signed
            ? try ProximityReader(configuration: readerConfig, keys: adapter)
            : try ProximityReader(configuration: ProximityReaderConfiguration(issuers: .init(roots: readerConfig.issuers.roots), development: Development()), keys: nil)
        return Setup(env: env, wallet: wallet, reader: reader, mdocID: mdocID)
    }

    let timeouts = ProximityTimeouts(connectSeconds: 10, requestSeconds: 10, idleSeconds: 30)

    func start(_ s: inout Setup, modes: Set<ProximityBLEMode> = [.peripheralServer]) throws -> (ProximityPresentation, ProximityReaderSession) {
        let (holderEnd, readerEnd) = PipeTransport.pair()
        s.pipes = [holderEnd, readerEnd]
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts, modes: modes) { _ in holderEnd }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in readerEnd }
        return (holder, reader)
    }

    func final<S: Sendable>(_ states: AsyncStream<S>, _ isFinal: (S) -> Bool) async throws -> S {
        for await s in states where isFinal(s) { return s }
        throw XCTSkip("the stream ended")
    }

    func request(_ holder: ProximityPresentation) async throws -> ProximityPresentation.Request {
        for await s in holder.states {
            if case .requestReceived(let r) = s { return r }
            if s.isFinal { XCTFail("no request: \(s)"); break }
        }
        throw WalletError(code: .internalError, message: "no request")
    }

    /// The request snapshot's decoding of request_info: missing (an older Go side) and null are
    /// both no information; present information keeps empty collections, several use cases,
    /// Int32 boundary codes, and signed apart from the reader's trust.
    func testRequestInfoDecoding() throws {
        let reader = #"{"status":"untrusted","name":"","claimed_name":"Shop","chain":[]}"#
        let documents = #"[{"doctype":"org.iso.18013.5.1.mDL","elements":[],"credentials":[]}]"#
        func request(_ requestInfo: String?) throws -> ProximityPresentation.Request {
            let member = requestInfo.map { #","request_info":"# + $0 } ?? ""
            return try ProximityPresentation.decodeRequest(#"{"abi":15,"reader":"# + reader + #","documents":"# + documents + member + "}")
        }

        XCTAssertNil(try request(nil).requestInfo)
        XCTAssertNil(try request("null").requestInfo)

        let empty = try XCTUnwrap(try request(#"{"use_cases":[],"signed":false}"#).requestInfo)
        XCTAssertEqual(empty, ProximityPresentation.RequestInfo(useCases: [], signed: false))

        let present = try request(
            #"{"use_cases":[{"mandatory":true,"document_sets":[[0],[0,0]],"#
                + #""purpose_hints":{"org.example.max":2147483647,"org.example.min":-2147483648}},"#
                + #"{"mandatory":false,"document_sets":[],"purpose_hints":{},"future_field":1}],"#
                + #""signed":true,"future_member":"x"}"#)
        let info = try XCTUnwrap(present.requestInfo)
        XCTAssertTrue(info.signed)
        XCTAssertFalse(info.signedByTrustedReader)
        let covered = try XCTUnwrap(try request(#"{"use_cases":[],"signed":true,"signed_by_trusted_reader":true}"#).requestInfo)
        XCTAssertTrue(covered.signedByTrustedReader)
        // Signed coverage, yet the reader stays untrusted: the two are separate.
        XCTAssertEqual(present.reader.status, .untrusted)
        XCTAssertEqual(info.useCases, [
            ProximityPresentation.UseCase(mandatory: true, documentSets: [[0], [0, 0]],
                                          purposeHints: ["org.example.max": Int32.max, "org.example.min": Int32.min]),
            ProximityPresentation.UseCase(mandatory: false, documentSets: [], purposeHints: [:]),
        ])
    }

    /// Each document's request_info: missing (an older Go side) and null are both no
    /// information; present information keeps alternatives in order and issuer identifiers as
    /// bytes, empty arrays empty.
    func testDocumentRequestInfoDecoding() throws {
        let reader = #"{"status":"trusted","name":"Shop","chain":[]}"#
        func document(_ requestInfo: String?) throws -> MdocPresentation.Document {
            let member = requestInfo.map { #","request_info":"# + $0 } ?? ""
            let documents = #"[{"doctype":"org.iso.18013.5.1.mDL","elements":[],"credentials":[]"# + member + "}]"
            return try XCTUnwrap(try ProximityPresentation.decodeRequest(#"{"abi":15,"reader":"# + reader + #","documents":"# + documents + "}").documents.first)
        }

        XCTAssertNil(try document(nil).requestInfo)
        XCTAssertNil(try document("null").requestInfo)
        let empty = try XCTUnwrap(try document(#"{"alternative_data_elements":[],"issuer_identifiers":[]}"#).requestInfo)
        XCTAssertTrue(empty.alternativeDataElements.isEmpty && empty.issuerIdentifiers.isEmpty)

        let info = try XCTUnwrap(try document(
            #"{"alternative_data_elements":[{"requested_element":{"namespace":"ns","identifier":"age_over_18"},"#
                + #""alternative_element_sets":[[{"namespace":"ns","identifier":"age_in_years"}],"#
                + #"[{"namespace":"ns","identifier":"birth_date"},{"namespace":"other","identifier":"x"}]]}],"#
                + #""issuer_identifiers":["+/8=","AQ=="],"future_member":1}"#).requestInfo)
        let ref = { (namespace: String, identifier: String) in ProximityPresentation.ElementReference(namespace: namespace, identifier: identifier) }
        XCTAssertEqual(info.alternativeDataElements, [ProximityPresentation.AlternativeDataElements(
            requestedElement: ref("ns", "age_over_18"),
            alternativeElementSets: [[ref("ns", "age_in_years")], [ref("ns", "birth_date"), ref("other", "x")]])])
        XCTAssertEqual(info.issuerIdentifiers, [Data([0xfb, 0xff]), Data([0x01])])
    }

    /// A reader is a production one unless `development` is set: a
    /// configuration leaving its decisions open is `invalidInput`.
    func testReaderIsProductionByDefault() throws {
        let issuerRoots = try TestEnv().configuration.issuers.roots
        XCTAssertThrowsError(try ProximityReader(configuration: ProximityReaderConfiguration(issuers: .init(roots: issuerRoots)), keys: nil)) {
            XCTAssertEqual(($0 as? WalletError)?.code, .invalidInput)
        }
        XCTAssertNoThrow(try ProximityReader(configuration: ProximityReaderConfiguration(issuers: .init(roots: issuerRoots), development: Development()), keys: nil))
        // The status decision is one of a production reader's.
        XCTAssertThrowsError(try ProximityReader(configuration: ProximityReaderConfiguration(
            issuers: .init(roots: issuerRoots, anyIssuerForAnyType: true), revocation: .init(declined: [.issuer, .status])), keys: nil)) {
            XCTAssertEqual(($0 as? WalletError)?.code, .invalidInput)
        }
        // So is, when it checks status, how old a list may be.
        XCTAssertThrowsError(try ProximityReader(configuration: ProximityReaderConfiguration(
            issuers: .init(roots: issuerRoots, anyIssuerForAnyType: true), revocation: .init(declined: [.issuer, .status]), statusCheck: .check), keys: nil)) {
            XCTAssertEqual(($0 as? WalletError)?.code, .invalidInput)
        }
        XCTAssertNoThrow(try ProximityReader(configuration: ProximityReaderConfiguration(
            issuers: .init(roots: issuerRoots, anyIssuerForAnyType: true), revocation: .init(declined: [.issuer, .status]),
            status: .init(maxAgeSeconds: 86_400), statusCheck: .check), keys: nil))
        XCTAssertNoThrow(try ProximityReader(configuration: ProximityReaderConfiguration(
            issuers: .init(roots: issuerRoots, anyIssuerForAnyType: true), revocation: .init(declined: [.issuer, .status]),
            status: .init(anyAge: true), statusCheck: .check), keys: nil))
    }

    /// A reader configuration with a key it doesn't know — a misspelled
    /// option — is refused, not left at its default.
    func testReaderConfigurationRefusesUnknownKeys() throws {
        XCTAssertNoThrow(try JSONDecoder().decode(ProximityReaderConfiguration.self, from: Data(#"{"issuer_roots":"PEM","status":"check"}"#.utf8)))
        XCTAssertThrowsError(try JSONDecoder().decode(ProximityReaderConfiguration.self, from: Data(#"{"issuer_roots":"PEM","statsu":"check"}"#.utf8))) {
            XCTAssertTrue("\($0)".contains("unknown configuration key statsu"), "\($0)")
        }
    }

    /// A reader that checks status never reports a revoked document
    /// verified: the session fails with `.documentNotValid`.
    func testReaderRefusesARevokedDocument() async throws {
        var s = try await setup()
        defer { s.env.close() }
        s.env.env.revoke()
        let (holder, reader) = try start(&s)
        _ = try await request(holder)
        _ = try await holder.respond(document: 0, credentialID: s.mdocID,
                                     elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        let result = try await final(reader.states) { $0.isFinal }
        guard case .failed(let e) = result, let w = e as? WalletError else { return XCTFail("reader: \(result)") }
        XCTAssertEqual(w.code, .documentNotValid)
        XCTAssertEqual(w.protocolError, "invalid")
    }

    func testReaderRequiresAStatusReference() async throws {
        let env = TestEnv(env: try OID4VC.call { MobileStartTestEnvWithoutMdocStatus($0) }!)
        defer { env.close() }
        var s = try await setup(testEnv: env, statusCheck: .requireReference)
        let (holder, reader) = try start(&s)
        XCTAssertTrue(reader.checksStatus)
        _ = try await request(holder)
        _ = try await holder.respond(document: 0, credentialID: s.mdocID,
                                     elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        let result = try await final(reader.states) { $0.isFinal }
        guard case .failed(let cause) = result, let error = cause as? WalletError else { return XCTFail("reader: \(result)") }
        XCTAssertEqual(error.code, .documentNotValid)
        XCTAssertEqual(error.protocolError, "none")
    }

    func testPresentAndVerify() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        XCTAssertTrue(holder.qrCode.hasPrefix("mdoc:"))
        XCTAssertTrue(reader.signed)

        let r = try await request(holder)
        XCTAssertEqual(r.reader.status, .trusted)
        XCTAssertEqual(r.reader.name, "Test Reader")
        XCTAssertEqual(r.reader.chain.count, 2)
        // A first-edition reader sends no request information.
        XCTAssertNil(r.requestInfo)
        XCTAssertEqual(r.reader.certificates.map(\.subject), ["CN=Test Reader,C=US", "CN=Test Reader CA,C=US"])
        XCTAssertEqual(r.reader.certificates.map(\.isCA), [false, true])
        XCTAssertTrue(r.reader.certificates[0].extendedKeyUsages.contains { $0.hasPrefix("mdoc reader authentication") })
        let document = try XCTUnwrap(r.documents.first)
        XCTAssertEqual(document.doctype, Self.docType)
        // In the request's order: the reader encodes them sorted.
        XCTAssertEqual(document.elements.map(\.identifier), ["given_name", "family_name"])
        XCTAssertEqual(document.credentials.map(\.id), [s.mdocID])

        let linkable = try await holder.respond(document: 0, credentialID: s.mdocID,
                                                elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        XCTAssertFalse(linkable)
        let result = try await final(reader.states) { $0.isFinal }
        guard case .verified(let v) = result else { return XCTFail("reader: \(result)") }
        XCTAssertEqual(v.doctype, Self.docType)
        XCTAssertEqual(v.claims[Self.namespace]?["family_name"], .string("Doe"))
        XCTAssertNil(v.claims[Self.namespace]?["given_name"])
        XCTAssertEqual(v.deviceAuth, "signature")
        XCTAssertNotNil(v.statusList)
        XCTAssertTrue(reader.checksStatus)
        XCTAssertEqual(v.status, .valid, "checked before the session reported it verified")
        XCTAssertGreaterThanOrEqual(v.issuerChain.count, 2)
        let held = try await final(holder.states) { $0.isFinal }
        guard case .presented(linkable: false) = held else { return XCTFail("holder: \(held)") }

        // The reader checks the status list the MSO names, and sees a
        // revocation.
        let status = try await reader.checkStatus()
        XCTAssertEqual(status, .valid)
        s.env.env.revoke()
        let revoked = try await reader.checkStatus()
        XCTAssertEqual(revoked, .revoked)
    }

    /// With MAC preferred, the holder key agrees a key with the reader's
    /// and the reader verifies a deviceMac.
    func testDeviceMac() async throws {
        var s = try await setup(deviceAuth: .macPreferred)
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        let r = try await request(holder)
        _ = try await holder.respond(document: 0, credentialID: s.mdocID,
                                     elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        let result = try await final(reader.states) { $0.isFinal }
        guard case .verified(let v) = result else { return XCTFail("reader: \(result)") }
        XCTAssertEqual(r.documents.first?.credentials.map(\.id), [s.mdocID])
        XCTAssertEqual(v.deviceAuth, "mac")
        XCTAssertEqual(v.claims[Self.namespace]?["family_name"], .string("Doe"))
    }

    func testDeclined() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        _ = try await request(holder)
        await holder.decline()
        guard case .declined = holder.state else { return XCTFail("holder: \(holder.state)") }
        let result = try await final(reader.states) { $0.isFinal }
        guard case .declined = result else { return XCTFail("reader: \(result)") }
        try await holder.awaitClosed()
        XCTAssertTrue(s.pipes[0].closed)
    }

    /// A decline, too, leaves the transport open until the reader
    /// disconnects or `readerEndSeconds` pass, so the termination isn't
    /// dropped with the link. In mdoc central client mode the reader
    /// then reports a decline at once, not a lost connection.
    func testDeclineWaitsForTheReaderToEnd() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s, modes: [.centralClient])
        s.pipes[1].closingEndsPeer = false
        _ = try await request(holder)
        await holder.decline()
        guard case .declined = holder.state else { return XCTFail("holder: \(holder.state)") }
        let result = try await final(reader.states) { $0.isFinal }
        guard case .declined = result else { return XCTFail("reader: \(result)") }
        XCTAssertFalse(s.pipes[0].closed, "closed before the reader could end")
        try await holder.awaitClosed()
        XCTAssertTrue(s.pipes[0].closed)
    }

    /// After a response, the state is final at once, but the transport
    /// stays open until the reader disconnects or `readerEndSeconds`
    /// pass: `awaitClosed` returns only after it closed.
    func testAwaitClosedWaitsForTheReaderAfterAPresentation() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        // A reader that stays connected: the holder's end must time out.
        s.pipes[1].closingEndsPeer = false
        _ = try await request(holder)
        try await holder.respond(document: 0, credentialID: s.mdocID,
                                 elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        let started = Date()
        guard case .presented = holder.state else { return XCTFail("holder: \(holder.state)") }
        _ = try await final(reader.states) { $0.isFinal }
        XCTAssertFalse(s.pipes[0].closed, "closed before the reader could end")
        try await holder.awaitClosed()
        XCTAssertTrue(s.pipes[0].closed)
        let waited = Date().timeIntervalSince(started)
        XCTAssertGreaterThan(waited, ProximityPresentation.readerEndSeconds - 1)
        XCTAssertLessThan(waited, ProximityPresentation.readerEndSeconds + 5)
        // Again, once closed: at once.
        try await holder.awaitClosed()
    }

    /// Once the reader disconnects after the response, it closes then,
    /// without waiting out `readerEndSeconds`.
    func testAwaitClosedAfterThePresentationWhenTheReaderEnds() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        _ = try await request(holder)
        try await holder.respond(document: 0, credentialID: s.mdocID,
                                 elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        let started = Date()
        _ = try await final(reader.states) { $0.isFinal }
        try await holder.awaitClosed()
        XCTAssertTrue(s.pipes[0].closed)
        XCTAssertLessThan(Date().timeIntervalSince(started), ProximityPresentation.readerEndSeconds - 1)
    }

    /// `cancel` returns at once; `awaitClosed` once the transport closed.
    /// A cancelled wait throws, and leaves the session closing.
    func testAwaitClosedAfterCancel() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, _) = try start(&s)
        _ = try await request(holder)
        let waiter = Task { try await holder.awaitClosed() }
        waiter.cancel()
        do {
            try await waiter.value
            XCTFail("a cancelled wait returned")
        } catch is CancellationError {
            // Expected: the wait ends; the session doesn't.
        }
        holder.cancel()
        try await holder.awaitClosed()
        XCTAssertTrue(s.pipes[0].closed)
        guard case .cancelled = holder.state else { return XCTFail("holder: \(holder.state)") }
    }

    func testUnrequestedElementRefused() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        _ = try await request(holder)
        do {
            try await holder.respond(document: 0, credentialID: s.mdocID, elements: [.init(namespace: Self.namespace, identifier: "portrait", retain: false)])
            XCTFail("an unrequested element was presented")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .invalidSelection)
        }
        guard case .requestReceived = holder.state else { return XCTFail("the request doesn't stand: \(holder.state)") }
        try await holder.respond(document: 0, credentialID: s.mdocID, elements: [.init(namespace: Self.namespace, identifier: "given_name", retain: false)])
        let result = try await final(reader.states) { $0.isFinal }
        guard case .verified = result else { return XCTFail("reader: \(result)") }
    }

    /// Offered both modes, a reader chooses central client mode; offered
    /// one, that one.
    func testBLEModes() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let cases: [(Set<ProximityBLEMode>, ProximityBLEMode)] = [
            (Set(ProximityBLEMode.allCases), .centralClient), ([.centralClient], .centralClient), ([.peripheralServer], .peripheralServer),
        ]
        for (modes, chosen) in cases {
            let (holder, reader) = try start(&s, modes: modes)
            XCTAssertEqual(reader.mode, chosen, "offered \(modes)")
            _ = try await request(holder)
            holder.cancel()
            let h = try await final(holder.states) { $0.isFinal }
            guard case .cancelled = h else { return XCTFail("holder: \(h)") }
        }
        do {
            _ = try s.wallet.startProximityPresentation(timeouts: timeouts, modes: []) { _ in PipeTransport() }
            XCTFail("started with no mode")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .invalidInput)
        }
    }

    /// First messages Go rejects — from devices that never saw the QR
    /// code — are dropped (`reject`) without ending the session, and the
    /// reader's request after them is taken, committing the transport.
    func testBlindPeersDoNotEndTheSession() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        let blind = BlindPeerTransport(holderEnd, junk: [Data([0xA0]), Data([0x01])])
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in blind }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in readerEnd }
        _ = try await request(holder)
        XCTAssertEqual(blind.rejects, 2)
        XCTAssertGreaterThanOrEqual(blind.commits, 1)
        holder.cancel()
        reader.cancel()
    }

    /// A reader in mdoc peripheral server mode connects to whichever
    /// device advertises the holder's service UUID: devices that answer
    /// with junk, with a bare status 20 (unauthenticated), or that drop
    /// the link, are passed over, and the same request, sent to the
    /// holder next, verifies.
    func testReaderPassesOverImpostors() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        let impostors = ImpostorTransport(readerEnd, impostors: [Data([0x01]), Data(base64Encoded: "oWZzdGF0dXMU")!, nil])
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in holderEnd }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in impostors }
        XCTAssertEqual(reader.mode, .peripheralServer)
        _ = try await request(holder)
        _ = try await holder.respond(document: 0, credentialID: s.mdocID,
                                     elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
        let result = try await final(reader.states) { $0.isFinal }
        guard case .verified(let v) = result else { return XCTFail("reader: \(result)") }
        XCTAssertEqual(v.claims[Self.namespace]?["family_name"], .string("Doe"))
        XCTAssertEqual(impostors.rejects, 3)
        XCTAssertEqual(impostors.connects, 4)
        XCTAssertEqual(impostors.sent, 4, "the same request to each")
        XCTAssertEqual(impostors.findWithins, Array(repeating: ProximityReaderSession.passOverFindSeconds, count: 3),
                       "each pass over waits only to find another device")
        XCTAssertEqual(impostors.unbounded, 1, "the first connect alone")
    }

    /// A bare status 20 from the only device found is reported as
    /// declined once no other device advertises the holder's service,
    /// not at the end of the connect timeout.
    func testReaderReportsADeclineOnceNoOtherDeviceAdvertises() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        let impostors = ImpostorTransport(readerEnd, impostors: [Data(base64Encoded: "oWZzdGF0dXMU")!], holderFound: false)
        let reader = try s.reader.start(qrCode: try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in holderEnd }.qrCode,
                                        docType: Self.docType, elements: [Self.namespace: ["family_name"]],
                                        timeouts: ProximityTimeouts(connectSeconds: 60, requestSeconds: 10, idleSeconds: 30)) { _ in impostors }
        let result = try await final(reader.states) { $0.isFinal }
        guard case .declined = result else { return XCTFail("reader: \(result)") }
        XCTAssertEqual(impostors.rejects, 1)
        XCTAssertEqual(impostors.findWithins, [ProximityReaderSession.passOverFindSeconds])
        XCTAssertEqual(impostors.unbounded, 1, "the first connect alone")
    }

    /// A response the transport can't deliver fails the session as a
    /// lost connection, and `respond` throws that.
    func testAnUndeliveredResponseFailsTheSession() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        let losing = LosingTransport(holderEnd)
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in losing }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in readerEnd }
        _ = try await request(holder)
        losing.lose()
        do {
            _ = try await holder.respond(document: 0, credentialID: s.mdocID,
                                         elements: [.init(namespace: Self.namespace, identifier: "family_name", retain: false)])
            XCTFail("an undelivered response was reported presented")
        } catch let e as ProximityError {
            XCTAssertEqual(e.reason, .connectionLost)
        }
        guard case .failed(let error) = holder.state, let e = error as? ProximityError else { return XCTFail("holder: \(holder.state)") }
        XCTAssertEqual(e.reason, .connectionLost)
        reader.cancel()
    }

    /// Cancelling the caller of `respond` while the response is being
    /// sent ends the session: the reader may hold part of it.
    func testCancellingRespondMidSendEndsTheSession() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        let stalling = StallingTransport(holderEnd)
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in stalling }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in readerEnd }
        _ = try await request(holder)
        stalling.stall()
        let mdocID = s.mdocID
        // Built outside the task: the region-based isolation checker
        // can't follow Self.namespace captured in its closure.
        let elements = [MdocPresentation.Element(namespace: Self.namespace, identifier: "family_name", retain: false)]
        let responding = Task {
            try await holder.respond(document: 0, credentialID: mdocID, elements: elements)
        }
        try await stalling.sending.wait()
        responding.cancel()
        do {
            _ = try await responding.value
            XCTFail("a cancelled response was reported presented")
        } catch is CancellationError {
            // Expected: the response was cancelled.
        }
        guard case .cancelled = holder.state else { return XCTFail("holder: \(holder.state)") }
        reader.cancel()
    }

    func testReaderCancels() async throws {
        var s = try await setup()
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        _ = try await request(holder)
        reader.cancel()
        let r = try await final(reader.states) { $0.isFinal }
        guard case .cancelled = r else { return XCTFail("reader: \(r)") }
        let h = try await final(holder.states) { $0.isFinal }
        guard case .readerEnded = h else { return XCTFail("holder: \(h)") }
    }

    /// The reader ending the session while the holder key signs: Go, busy
    /// with respond, classifies its termination only afterwards, as
    /// "session closed", so the message's arrival is what tells. Nothing
    /// is sent, respond throws, and the session ends as readerEnded, not
    /// as failed.
    func testReaderEndingWhileTheKeySignsEndsAsReaderEnded() async throws {
        let waiting = WaitingKeyStore(keyStore())
        let s = try await setup(holderKeys: waiting)
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in holderEnd }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in readerEnd }
        _ = try await request(holder)
        waiting.arm()
        let mdocID = s.mdocID
        let elements = [MdocPresentation.Element(namespace: Self.namespace, identifier: "family_name", retain: false)]
        let responding = Task { try await holder.respond(document: 0, credentialID: mdocID, elements: elements) }
        try await waiting.signing.wait()
        reader.cancel()
        let r = try await final(reader.states) { $0.isFinal }
        guard case .cancelled = r else { return XCTFail("reader: \(r)") }
        // The termination reached the holder's loop, which hands it to Go
        // once respond lets go of Go's session. The loop records the
        // arrival a step after the transport hands the message over: a
        // key that signed within that step would have respond send.
        let deadline = Date().addingTimeInterval(10)
        while !holder.readerEndedWhileResponding.withLock({ $0 }) {
            guard Date() < deadline else { return XCTFail("the holder never recorded its reader ending") }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        waiting.release()
        do {
            _ = try await responding.value
            XCTFail("a response to a reader that had ended was reported presented")
        } catch let e as ProximityError {
            XCTAssertEqual(e.reason, .connectionLost)
        }
        let h = try await final(holder.states) { $0.isFinal }
        guard case .readerEnded = h else { return XCTFail("holder: \(h)") }
    }

    /// A reader's termination right after the response (the NFC data
    /// retrieval reader always answers with one; a BLE reader may), before
    /// respond has recorded the response sent: the session ends as
    /// presented, not as failed on a message Go, its session over, can't
    /// classify.
    func testReaderEndingRightAfterTheResponseLeavesItPresented() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        // The reader's end stays open after it finishes, so the holder
        // reads its termination rather than a disconnection.
        readerEnd.closingEndsPeer = false
        let watched = WatchedTransport(holderEnd)
        let holder = try s.wallet.startProximityPresentation(timeouts: timeouts) { _ in watched }
        let reader = try s.reader.start(qrCode: holder.qrCode, docType: Self.docType,
                                        elements: [Self.namespace: ["family_name", "given_name"]], timeouts: timeouts) { _ in readerEnd }
        _ = try await request(holder)
        let before = watched.receives
        let hold = Signal()
        watched.holdSends(until: hold)
        let mdocID = s.mdocID
        let elements = [MdocPresentation.Element(namespace: Self.namespace, identifier: "family_name", retain: false)]
        let responding = Task { try await holder.respond(document: 0, credentialID: mdocID, elements: elements) }
        // The reader verifies the response, and its termination (a
        // SessionData of status 20 alone) reaches the holder while respond
        // still waits for its send to return.
        let r = try await final(reader.states) { $0.isFinal }
        guard case .verified = r else { return XCTFail("reader: \(r)") }
        try await readerEnd.send(Self.sessionTermination)
        try await watched.receives(moreThan: before)
        // Time for the holder's loop to hand the termination to Go.
        try await Task.sleep(nanoseconds: 200_000_000)
        hold.signal()
        _ = try await responding.value
        let h = try await final(holder.states) { $0.isFinal }
        guard case .presented = h else { return XCTFail("holder: \(h)") }
    }

    func testUnsignedReader() async throws {
        var s = try await setup(signed: false)
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        XCTAssertFalse(reader.signed)
        let r = try await request(holder)
        XCTAssertEqual(r.reader.status, .unauthenticated)
        XCTAssertEqual(r.reader.name, "")
        holder.cancel()
        let h = try await final(holder.states) { $0.isFinal }
        guard case .cancelled = h else { return XCTFail("holder: \(h)") }
    }

    func testUntrustedReaderRefusedWhenRequired() async throws {
        var s = try await setup(signed: false, requireTrusted: true)
        defer { s.env.close() }
        let (holder, reader) = try start(&s)
        let h = try await final(holder.states) { $0.isFinal }
        guard case .failed(let error) = h, let e = error as? WalletError else { return XCTFail("holder: \(h)") }
        XCTAssertEqual(e.code, .untrustedVerifier)
        let r = try await final(reader.states) { $0.isFinal }
        guard case .declined = r else { return XCTFail("reader: \(r)") }
    }

    func testNoReaderTimesOut() async throws {
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        holderEnd.peerConnects = false
        let holder = try s.wallet.startProximityPresentation(timeouts: ProximityTimeouts(connectSeconds: 1)) { _ in holderEnd }
        let h = try await final(holder.states) { $0.isFinal }
        guard case .failed(let error) = h, let e = error as? ProximityError else { return XCTFail("holder: \(h)") }
        XCTAssertEqual(e.reason, .timedOut)
        _ = readerEnd
    }

    /// As `testNoReaderTimesOut`, with the timeout given as a `Duration`
    /// (iOS 16 and later), which the session waits for just the same.
    func testNoReaderTimesOutWithDuration() async throws {
        guard #available(iOS 16.0, macOS 13.0, *) else { throw XCTSkip("Duration is iOS 16 and later") }
        let s = try await setup()
        defer { s.env.close() }
        let (holderEnd, readerEnd) = PipeTransport.pair()
        holderEnd.peerConnects = false
        let start = Date()
        let holder = try s.wallet.startProximityPresentation(timeouts: ProximityTimeouts(connect: .milliseconds(1500))) { _ in holderEnd }
        let h = try await final(holder.states) { $0.isFinal }
        let elapsed = Date().timeIntervalSince(start)
        guard case .failed(let error) = h, let e = error as? ProximityError else { return XCTFail("holder: \(h)") }
        XCTAssertEqual(e.reason, .timedOut)
        XCTAssertGreaterThanOrEqual(elapsed, 1.5)
        XCTAssertLessThan(elapsed, 10)
        _ = readerEnd
    }

    /// A peer sending messages faster than the session reads them is
    /// refused once `capacity` are unread, and the queue drops them.
    func testMessageQueueIsBounded() async throws {
        let q = MessageQueue()
        for i in 0..<MessageQueue.capacity { XCTAssertTrue(q.push(Data([UInt8(i)]))) }
        XCTAssertFalse(q.push(Data([0xFF])))
        q.end(ProximityTransportError("ended"))
        do {
            _ = try await q.receive()
            XCTFail("receive returned a dropped message")
        } catch is ProximityTransportError {
            // Expected: the queue ended with nothing left to receive.
        }
    }

    /// Two `receive`s waiting at once (a session's idle wait and its
    /// wait for the reader to end, after a response) each return: the
    /// later doesn't replace the earlier, whose task would wait forever.
    /// Messages go oldest first, `end` ends the rest, and a cancelled
    /// one ends only itself.
    func testMessageQueueConcurrentReceives() async throws {
        let q = MessageQueue()
        let first = Task { try await q.receive() }
        try await Task.sleep(nanoseconds: 100_000_000)
        let second = Task { try await q.receive() }
        let third = Task { try await q.receive() }
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertTrue(q.push(Data([1])))
        let got = try await first.value
        XCTAssertEqual(got, Data([1]))
        third.cancel()
        do {
            _ = try await third.value
            XCTFail("a cancelled receive returned")
        } catch is CancellationError {
            // Expected: cancelling it resumes only it, with CancellationError.
        }
        q.end(ProximityTransportError("ended", peerEnded: true))
        do {
            _ = try await second.value
            XCTFail("receive returned after the queue ended")
        } catch let e as ProximityTransportError {
            XCTAssertTrue(e.peerEnded)
        }
    }

    func testReassemblyAtMessageLimitAndReset() throws {
        let bytes = Data(repeating: 0x42, count: 2 << 20)
        let chunks = BleChunks.split(bytes, size: BleChunks.maxCharacteristicSize)
        var r = BleChunks.Reassembler()
        for chunk in chunks.dropLast() { XCTAssertNil(try r.add(chunk)) }
        XCTAssertEqual(try r.add(try XCTUnwrap(chunks.last)), bytes)
        for chunk in chunks.dropLast() { XCTAssertNil(try r.add(chunk)) }
        let overLimit = try XCTUnwrap(chunks.last) + Data([0x00])
        XCTAssertThrowsError(try r.add(overLimit))
        XCTAssertEqual(r.buffered, 0)
        XCTAssertEqual(try r.add(Data([0, 0x7a])), Data([0x7a]))
    }

    func testChunks() throws {
        for size in [0, 1, 18, 19, 20, 512, 10_000] {
            let message = Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 7) })
            let chunks = BleChunks.split(message, size: 20)
            for (i, c) in chunks.enumerated() {
                XCTAssertLessThanOrEqual(c.count, 20)
                XCTAssertEqual(c.first, i == chunks.count - 1 ? 0x00 : 0x01)
            }
            var r = BleChunks.Reassembler()
            for c in chunks.dropLast() { XCTAssertNil(try r.add(c)) }
            XCTAssertEqual(try r.add(chunks.last!), message)
        }
        var r = BleChunks.Reassembler()
        XCTAssertThrowsError(try r.add(Data()))
        XCTAssertThrowsError(try r.add(Data([0x02, 0x41])))
        XCTAssertEqual(try r.add(Data([0x00, 0x42])), Data([0x42]))
    }

    func testVerifiedAgeAnswers() throws {
        func result(_ member: String) throws -> VerifiedMdoc {
            try decode(VerifiedJSON.self, """
                {"doctype":"org.iso.18013.5.1.mDL","claims":{},"issuer":"","trust_anchor":"",
                 "valid_from":"2026-10-01T00:00:00Z","valid_until":"2027-10-01T00:00:00Z",
                 "device_auth":"signature"\(member)}
                """).mdoc
        }
        XCTAssertEqual(try result("").ageAnswers, [:])
        XCTAssertEqual(try result(#","age_answers":{"age_over_17":"age_over_18"}"#).ageAnswers, ["age_over_17": "age_over_18"])
    }

    /// An MSO naming both lists shows both: the identifier list may revoke
    /// the document while the status list says valid.
    func testVerifiedStatusReferences() throws {
        func verified(_ status: String) throws -> VerifiedMdoc {
            try decode(VerifiedJSON.self, """
                {"doctype": "org.iso.18013.5.1.mDL", "claims": {}, "issuer": "", "trust_anchor": "",
                 "valid_from": "2026-10-01T00:00:00Z", "valid_until": "2027-10-01T00:00:00Z",
                 "device_auth": "signature", "status": \(status)}
                """).mdoc
        }
        let both = try verified("""
            {"type": "status_list", "uri": "https://status.example/1", "idx": 412,
             "identifier_list": {"type": "identifier_list", "uri": "https://status.example/ids", "id": "qw=="}}
            """)
        XCTAssertEqual(both.statusList?.index, 412)
        XCTAssertEqual(both.identifierList?.uri, "https://status.example/ids")
        XCTAssertEqual(both.identifierList?.id, "qw==")
        let alone = try verified(#"{"type": "identifier_list", "uri": "https://status.example/ids", "id": "qw=="}"#)
        XCTAssertNil(alone.statusList)
        XCTAssertEqual(alone.identifierList?.id, "qw==")
        XCTAssertNil(try verified(#"{"type": "status_list", "uri": "https://status.example/1", "idx": 3}"#).identifierList)
    }
}

/// A holder offering both BLE modes: the first transport to connect is
/// kept, the others closed.
final class EitherTransportTests: XCTestCase {
    final class Fake: ProximityTransport, @unchecked Sendable {
        let connects: @Sendable (Fake) async throws -> Void
        private let lock = NSLock()
        private var isClosed = false
        private var rejectCount = 0
        var closed: Bool { lock.withLock { isClosed } }
        var rejects: Int { lock.withLock { rejectCount } }
        let stop = Signal()
        /// What `receive` returns, until closed.
        let message: Data

        init(_ message: Data = Data([7]), _ connects: @escaping @Sendable (Fake) async throws -> Void) {
            self.message = message
            self.connects = connects
        }

        /// Connects never: until closed.
        static func never() -> Fake { Fake { try await $0.stop.wait() } }

        func connect() async throws { try await connects(self) }
        func send(_: Data) async throws {
            // These tests send nothing.
        }
        func receive() async throws -> Data {
            if closed { throw ProximityTransportError("closed") }
            return message
        }
        func reject() { lock.withLock { rejectCount += 1 } }
        func close() {
            lock.withLock { isClosed = true }
            stop.fail(ProximityTransportError("closed"))
        }
    }

    /// The transport whose first message Go accepts is kept, and the
    /// others closed only then.
    func testFirstAcceptedWins() async throws {
        let waiting = Fake.never()
        let connecting = Fake { _ in
            // Connects at once.
        }
        let either = EitherTransport([waiting, connecting])
        try await either.connect()
        XCTAssertNil(either.connected, "chosen before any message was accepted")
        XCTAssertFalse(waiting.closed, "the other was stopped on a connection alone")
        let got = try await either.receive()
        XCTAssertEqual(got, Data([7]))
        either.commit()
        XCTAssertTrue(either.connected === connecting)
        XCTAssertTrue(waiting.closed, "the other wasn't stopped")
        XCTAssertFalse(connecting.closed)
        let next = try await either.receive()
        XCTAssertEqual(next, Data([7]))
        either.close()
        XCTAssertTrue(connecting.closed)
    }

    /// A first message Go rejects leaves every transport open: the next
    /// first message, from either, is handed on.
    func testRejectedMessageKeepsEveryWayOpen() async throws {
        let blind = Fake(Data([1])) { _ in
            // Connects at once: a device that never saw the QR code.
        }
        let reader = Fake(Data([2])) { _ in try await Task.sleep(nanoseconds: 50 * 1_000_000) }
        let either = EitherTransport([blind, reader])
        try await either.connect()
        var got = try await either.receive()
        XCTAssertEqual(got, Data([1]))
        either.reject()
        XCTAssertEqual(blind.rejects, 1)
        XCTAssertFalse(blind.closed)
        XCTAssertFalse(reader.closed)
        // The blind transport's next first message, or the reader's.
        repeat {
            got = try await either.receive()
            if got == Data([1]) { either.reject() }
        } while got != Data([2])
        either.commit()
        XCTAssertTrue(either.connected === reader)
        XCTAssertTrue(blind.closed)
        either.close()
    }

    /// One way failing (no advertising, say) leaves the other to connect.
    func testOneFailingLeavesTheOther() async throws {
        let failing = Fake { _ in throw ProximityTransportError("can't advertise") }
        let connecting = Fake { _ in try await Task.sleep(nanoseconds: 50 * 1_000_000) }
        let either = EitherTransport([failing, connecting])
        try await either.connect()
        _ = try await either.receive()
        either.commit()
        XCTAssertTrue(either.connected === connecting)
    }

    func testFailsOnceEveryOneHas() async throws {
        let either = EitherTransport([Fake { _ in throw ProximityTransportError("first") }, Fake { _ in throw ProximityTransportError("second") }])
        do {
            try await either.connect()
            XCTFail("connected")
        } catch let e as ProximityTransportError {
            XCTAssertTrue(["first", "second"].contains(e.message), e.message)
        }
        do {
            try await either.send(Data([1]))
            XCTFail("sent without a connection")
        } catch is ProximityTransportError {
            // Expected: nothing connected.
        }
    }
}
