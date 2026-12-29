import Foundation
import Mobile
import XCTest
@testable import OID4VCWallet

extension MobileTestEnv: @retroactive @unchecked Sendable {}

/// The in-process test issuer, Wallet Provider and Verifier (Go's
/// TestEnv, in a framework built with -tags mobiletest).
final class TestEnv: Sendable {
    let env: MobileTestEnv

    init(deferIssuance: Bool = false, batchSize: Int = 0) throws {
        env = try OID4VC.call { MobileStartBatchTestEnv(deferIssuance, batchSize, $0) }!
    }

    init(env: MobileTestEnv) { self.env = env }

    func close() { env.close() }

    var configuration: WalletConfiguration {
        get throws { try JSONDecoder().decode(WalletConfiguration.self, from: Data(env.configJSON().utf8)) }
    }

    /// The configuration, recognizing only readers under `readerRoots`
    /// with the reader authentication extended key usage.
    func configuration(recognizing readerRoots: String) throws -> WalletConfiguration {
        var config = try configuration
        config.verifiers.mdocReaderRoots = readerRoots
        config.verifiers.mdocReaderRequireEKU = true
        return config
    }

    func approve(_ url: URL) throws -> URL { URL(string: try OID4VC.call { env.approve(url.absoluteString, error: $0) })! }

    func request(format: String = "") throws -> (id: String, link: String) {
        let json = try OID4VC.call { env.request(format, error: $0) }
        let d = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: String]
        return (d["id"]!, d["link"]!)
    }

    /// A request from a Verifier registered for family_name only, asking
    /// for family_name and extra, if set.
    func registeredRequest(format: String = "dc+sd-jwt", extra: String = "") throws -> (id: String, link: String) {
        let json = try OID4VC.call { env.registeredRequest(format, extra: extra, error: $0) }
        let d = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: String]
        return (d["id"]!, d["link"]!)
    }

    /// The link to a request the wallet refuses, whose error response
    /// the Verifier answers with `redirect` as the redirect_uri.
    func refusedRequest(redirect: String) throws -> String {
        try OID4VC.call { env.refusedRequest(redirect, error: $0) }
    }

    func result(_ id: String) throws -> [String: Any] {
        let json = try OID4VC.call { env.requestResult(id, error: $0) }
        return try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
    }
}

final class SessionTests: XCTestCase {
    func testBoundaryFailure() {
        XCTAssertThrowsError(try OID4VC.call { MobileTestBoundaryFailure($0) }) { error in
            XCTAssertEqual((error as? WalletError)?.code.rawValue, "internal")
            XCTAssertFalse(String(describing: error).contains("private callback"))
        }
    }

    func testURLLabelPreservesDestination() {
        let raw = "https://wallet.example/a%2Fb?q=café"
        XCTAssertEqual(OID4VC.displayURL(raw), "https://wallet.example/a%2Fb?q=caf%C3%A9")
    }

    /// A failed credential's credential_identifier decodes, and is nil
    /// when absent.
    func testFailedCredentialIdentifier() throws {
        let with = #"{"configuration_id": "c", "credential_identifier": "pid-1", "code": "protocol"}"#
        let without = #"{"configuration_id": "c", "code": "protocol"}"#
        let decoder = JSONDecoder()
        XCTAssertEqual(try decoder.decode(Issuance.FailedCredential.self, from: Data(with.utf8)).credentialIdentifier, "pid-1")
        XCTAssertNil(try decoder.decode(Issuance.FailedCredential.self, from: Data(without.utf8)).credentialIdentifier)
    }

    /// A key store as the platform allows here: Secure Enclave keys on the
    /// Simulator, software keys on macOS; in memory either way.
    func keyStore() -> KeychainKeyStore {
        #if targetEnvironment(simulator)
        KeychainKeyStore(options: .init(secureEnclave: true, persistent: false, holderUserPresence: false))
        #else
        KeychainKeyStore(options: .init(secureEnclave: false, persistent: false))
        #endif
    }

    func wallet(_ env: TestEnv, keys: KeychainKeyStore? = nil, store: InMemoryCredentialStore = InMemoryCredentialStore()) throws -> Wallet {
        try Wallet(configuration: try env.configuration, keys: KeyStoreAdapter(keys ?? keyStore()),
                   credentials: CredentialStoreAdapter(store), provider: env.env.provider())
    }

    static func receive(_ env: TestEnv, _ w: Wallet) async throws -> Issuance.Result {
        let offer = try OID4VC.call { env.env.authorizationCodeOffer($0) }
        let s = try await w.startIssuance(offer: offer)
        XCTAssertEqual(s.offer.grant, .authorizationCode)
        XCTAssertEqual(s.offer.credentials.map(\.format).sorted(), ["dc+sd-jwt", "mso_mdoc"])
        let url = try await s.beginAuthorization()
        try await s.completeAuthorization(redirect: env.approve(url))
        let result = try await s.requestCredentials()
        try await s.close()
        return result
    }

    /// The whole lifecycle across the boundary: Go drives the protocols,
    /// calling back into the Swift key store, credential store and
    /// Wallet Provider.
    func testIssueThenPresent() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let store = InMemoryCredentialStore()
        let w = try wallet(env, store: store)

        let received = try await Self.receive(env, w)
        XCTAssertEqual(received.credentials.count, 2)
        XCTAssertTrue(received.deferred.isEmpty)
        let held = try await w.credentials()
        XCTAssertEqual(Set(held.map(\.id)), Set(received.credentials.map(\.id)))

        let req = try env.request()
        let p = try await w.startPresentation(request: req.link)
        XCTAssertFalse(p.verifier.name.isEmpty)
        XCTAssertEqual(p.queries.map(\.queryID), ["mdl", "pid"])
        XCTAssertFalse(p.queries.contains { $0.multiple })
        XCTAssertEqual(p.credentialSets.map(\.options), [[["mdl"], ["pid"]]])
        let sdjwt = held.first { $0.format == "dc+sd-jwt" }!.id
        do {
            _ = try await p.preview(selection: ["pid": [sdjwt, sdjwt]])
            XCTFail("two credentials for a query that takes one")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .invalidSelection)
        }
        let selection: Presentation.Selection = ["pid": [sdjwt]]
        let disclosed = try await p.preview(selection: selection)
        XCTAssertEqual(disclosed.first?.claims, [[.key("family_name")]])
        let presented = try await p.respond(selection: selection)
        XCTAssertEqual(presented.queryIDs, ["pid"])
        let result = try env.result(req.id)
        XCTAssertEqual(result["status"] as? String, "done")
        XCTAssertEqual((result["claims"] as? [String: Any])?["family_name"] as? String, "Doe")

        do {
            _ = try await p.respond(selection: selection)
            XCTFail("a second answer")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .wrongStep)
        }

        // Claims for display, and whether the holder key is still there.
        let detail = try await w.credential(id: sdjwt)
        XCTAssertEqual(detail.summary.id, sdjwt)
        XCTAssertEqual(detail.summary.holderKeyPresent, true)
        XCTAssertEqual(detail.claims["family_name"], .string("Doe"))
        let mdoc = held.first { $0.format == "mso_mdoc" }!.id
        let mdocDetail = try await w.credential(id: mdoc)
        XCTAssertEqual(mdocDetail.claims["org.example.test.1"]?["given_name"], .string("Jane"))

        try await w.deleteCredential(id: sdjwt)
        let remaining = try await w.credentials()
        XCTAssertEqual(remaining.count, 1)
        do {
            _ = try await w.credential(id: sdjwt)
            XCTFail("a deleted credential's detail")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .notFound)
        }
    }

    /// The SDK's file store, end to end: credentials survive a new Wallet
    /// over the same directory, and one whose holder key is gone is
    /// listed as such.
    func testFileStoreAcrossWallets() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("creds-\(UUID())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let keys = keyStore()
        let first = try Wallet(configuration: try env.configuration, keys: KeyStoreAdapter(keys),
                               credentials: CredentialStoreAdapter(try FileCredentialStore(directory: dir)), provider: env.env.provider())
        let received = try await Self.receive(env, first)
        let second = try Wallet(configuration: try env.configuration, keyStore: keys,
                                credentialStore: try FileCredentialStore(directory: dir), provider: nil)
        let held = try await second.credentials()
        XCTAssertEqual(Set(held.map(\.id)), Set(received.credentials.map(\.id)))
        XCTAssertTrue(held.allSatisfy { $0.holderKeyPresent == true })

        let other = try Wallet(configuration: try env.configuration, keyStore: keyStore(),
                               credentialStore: try FileCredentialStore(directory: dir), provider: nil)
        let orphaned = try await other.credentials()
        XCTAssertTrue(orphaned.allSatisfy { $0.holderKeyPresent == false }, "another key store holds none of the keys")
    }

    // The runner in interop/protocolsoup supplies fresh offers and checks the
    // independent verifier's result after XCTest returns.
    func testProtocolSoupWallet() async throws {
        guard let encoded = ProcessInfo.processInfo.environment["OID4VC_PROTOCOLSOUP_FIXTURE"] else {
            throw XCTSkip("Run interop/protocolsoup/native.py ios to start the pinned peer")
        }
        struct Fixture: Decodable {
            let config: WalletConfiguration
            let offer: String
            let request: String
            let otherRequest: String
            let otherRoot: String
        }
        let fixture = try JSONDecoder().decode(Fixture.self, from: XCTUnwrap(Data(base64Encoded: encoded)))
        let keys = keyStore()
        let store = InMemoryCredentialStore()
        let wallet = try Wallet(configuration: fixture.config, keyStore: keys, credentialStore: store, provider: nil)
        let issuance = try await wallet.startIssuance(offer: fixture.offer)
        XCTAssertEqual(issuance.offer.grant, .preAuthorizedCode)
        try await issuance.redeemPreAuthorizedCode(pin: "")
        let received = try await issuance.requestCredentials()
        try await issuance.close()
        XCTAssertEqual(received.credentials.map(\.format), ["dc+sd-jwt"])
        let credential = try XCTUnwrap(received.credentials.first)
        var untrusted = fixture.config
        untrusted.verifiers.roots = fixture.otherRoot
        let other = try Wallet(configuration: untrusted, keyStore: keys, credentialStore: store, provider: nil)
        do {
            _ = try await other.startPresentation(request: fixture.otherRequest)
            XCTFail("accepted the verifier under an unrelated CA")
        } catch let error as WalletError {
            XCTAssertEqual(error.code, .untrustedVerifier)
        }
        let presentation = try await wallet.startPresentation(request: fixture.request)
        XCTAssertEqual(presentation.queries.map(\.queryID), ["degree"])
        let result = try await presentation.respond(selection: ["degree": [credential.id]])
        XCTAssertEqual(result.queryIDs, ["degree"])
    }

    func testPreAuthorizedCodeWithPIN() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let w = try wallet(env)
        let offer = try OID4VC.call { env.env.preAuthorizedOffer("493536", error: $0) }
        let s = try await w.startIssuance(offer: offer)
        XCTAssertEqual(s.offer.grant, .preAuthorizedCode)
        XCTAssertEqual(s.offer.txCode?.length, 6)
        do {
            try await s.redeemPreAuthorizedCode(pin: "000000")
            XCTFail("a wrong PIN was accepted")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .protocolError)
        }
        try await s.redeemPreAuthorizedCode(pin: "493536")
        let result = try await s.requestCredentials()
        XCTAssertEqual(result.credentials.count, 1)
        try await s.close()
    }

    /// `issuers.credentialIssuers` refuses another issuer's offer with
    /// `untrustedIssuer` before the holder is asked for its PIN; a
    /// configuration with issuer roots and no decision about which
    /// issuers' offers it takes, or two, is refused.
    func testCredentialIssuers() async throws {
        let env = try TestEnv()
        defer { env.close() }
        var config = try env.configuration
        config.issuers.credentialIssuers = ["https://issuer.other.example"]
        let w = try Wallet(configuration: config, keys: KeyStoreAdapter(keyStore()),
                           credentials: CredentialStoreAdapter(InMemoryCredentialStore()), provider: env.env.provider())
        let offer = try OID4VC.call { env.env.preAuthorizedOffer("493536", error: $0) }
        do {
            _ = try await w.startIssuance(offer: offer)
            XCTFail("an unlisted issuer's offer was taken")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .untrustedIssuer)
        }

        for undecided in [false, true] {
            config.issuers.credentialIssuers = undecided ? [] : ["https://issuer.other.example"]
            config.issuers.allowAnyCredentialIssuer = !undecided
            XCTAssertThrowsError(try Wallet(configuration: config, keys: KeyStoreAdapter(keyStore()),
                                            credentials: CredentialStoreAdapter(InMemoryCredentialStore()), provider: nil)) { error in
                XCTAssertEqual((error as? WalletError)?.code, .invalidInput)
            }
        }
    }

    /// Deferred credentials survive the issuance closing and the app
    /// relaunching: a new Wallet over the same stores lists and polls
    /// them.
    func testDeferredSurvivesARelaunch() async throws {
        let env = try TestEnv(deferIssuance: true)
        defer { env.close() }
        let keys = keyStore()
        let store = InMemoryCredentialStore()
        let w = try wallet(env, keys: keys, store: store)
        let offer = try OID4VC.call { env.env.authorizationCodeOffer($0) }
        let s = try await w.startIssuance(offer: offer)
        try await s.completeAuthorization(redirect: env.approve(try await s.beginAuthorization()))
        let result = try await s.requestCredentials()
        XCTAssertEqual(result.deferred.count, 2)
        try await s.close()

        let relaunched = try wallet(env, keys: keys, store: store)
        let pending = try await relaunched.deferredCredentials()
        XCTAssertEqual(pending.map(\.id), result.deferred.map(\.id))
        XCTAssertEqual(pending.first?.configurationID, result.deferred.first?.configurationID)
        let held = try await relaunched.credentials()
        XCTAssertTrue(held.isEmpty, "pending ones listed as credentials")
        let swept = try await relaunched.sweepOrphanedKeys(in: keys)
        XCTAssertEqual(swept, 0, "the sweep deleted a pending credential's key")

        guard case .pending = try await relaunched.pollDeferred(id: pending[0].id) else { return XCTFail("issued before a decision") }
        env.env.decide(true)
        guard case .issued(let c) = try await relaunched.pollDeferred(id: pending[0].id) else { return XCTFail("still pending") }
        XCTAssertFalse(c.id.isEmpty)
        env.env.decide(false)
        do {
            _ = try await relaunched.pollDeferred(id: pending[1].id)
            XCTFail("a denied credential")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .credentialDenied)
        }
        let left = try await relaunched.deferredCredentials()
        XCTAssertTrue(left.isEmpty)
        XCTAssertEqual(try keys.keyIDs().count, 2, "only the issued credential's key, and its refresh grant's instance key, are left")
    }

    /// The redirect completes an authorization begun before the app
    /// quit: a relaunched wallet over the same stores resumes it, and the
    /// launch sweep keeps its keys.
    func testResumeIssuanceAfterARelaunch() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let keys = keyStore()
        let store = InMemoryCredentialStore()
        let w = try wallet(env, keys: keys, store: store)
        let offer = try OID4VC.call { env.env.authorizationCodeOffer($0) }
        let quit = try await w.startIssuance(offer: offer)
        let redirect = try env.approve(try await quit.beginAuthorization())
        // The app is killed: no close(), and no deinit either (which would
        // close it), so `quit` is kept alive to the end.
        defer { withExtendedLifetime(quit) { XCTAssertFalse($0.offer.credentials.isEmpty) } }
        let relaunched = try wallet(env, keys: keys, store: store)
        let swept = try await relaunched.sweepOrphanedKeys(in: keys)
        XCTAssertEqual(swept, 0, "the sweep deleted the authorization's keys")
        let s = try await relaunched.resumeIssuance(redirect: redirect)
        let result = try await s.requestCredentials()
        XCTAssertEqual(result.credentials.count, 2)
        try await s.close()
        do {
            _ = try await relaunched.resumeIssuance(redirect: redirect)
            XCTFail("the redirect completed twice")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .notFound)
        }
    }

    /// A received credential shows the issuer's display metadata and its
    /// expiry; checkStatus reads its revocation status, and sees a
    /// revocation.
    func testDisplayAndStatus() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let w = try wallet(env)
        let received = try await Self.receive(env, w)
        let held = try await w.credentials()
        XCTAssertEqual(held.count, received.credentials.count)
        for c in held {
            XCTAssertEqual(c.display?.issuerName, "Test Issuer")
            XCTAssertNotNil(c.display?.name)
            XCTAssertNotNil(c.display?.logo?.url)
            XCTAssertEqual(c.display?.backgroundColor, "#12107c")
            XCTAssertFalse(c.isExpired())
            XCTAssertNil(c.status, "status before any check")
        }
        let checked = try await w.checkStatus(id: held[0].id)
        XCTAssertEqual(checked.status?.value, .valid)
        env.env.revoke()
        let revoked = try await w.checkStatus(id: held[0].id)
        XCTAssertEqual(revoked.status?.value, .revoked)
        let listed = try await w.credentials()
        XCTAssertEqual(listed.first { $0.id == held[0].id }?.status?.value, .revoked, "the status isn't kept")
    }

    /// From an issuer offering batches, each credential arrives as
    /// copies, and a presentation uses up one.
    func testBatch() async throws {
        let env = try TestEnv(batchSize: 3)
        defer { env.close() }
        let w = try wallet(env)
        _ = try await Self.receive(env, w)
        let held = try await w.credentials()
        XCTAssertTrue(held.allSatisfy { $0.copies == 3 && $0.copiesLeft == 3 }, "\(held.map { ($0.copies, $0.copiesLeft) })")
        let req = try env.request(format: "dc+sd-jwt")
        let p = try await w.startPresentation(request: req.link)
        _ = try await p.respond(selection: try await p.defaultSelection())
        let after = try await w.credentials()
        XCTAssertEqual(after.map(\.copiesLeft).sorted(), [2, 3])
    }

    /// A registered Verifier's registration, and what a request asks
    /// beyond it, reach the app typed.
    func testRegistration() async throws {
        let env = try TestEnv(batchSize: 3)
        defer { env.close() }
        XCTAssertFalse(try env.configuration.verifiers.registrarRoots.isEmpty)
        let w = try wallet(env)
        _ = try await Self.receive(env, w)

        let within = try await w.startPresentation(request: try env.registeredRequest().link)
        XCTAssertEqual(within.verifier.registration.status, .verified)
        XCTAssertEqual(within.verifier.registration.purpose, "Testing")
        XCTAssertNotNil(within.verifier.registration.privacyPolicy)
        XCTAssertEqual(within.verifier.registration.claims.count, 2)
        XCTAssertTrue(within.queries.allSatisfy { $0.unregistered.isEmpty && !$0.unregisteredAll })
        try await within.decline()

        let over = try await w.startPresentation(request: try env.registeredRequest(extra: "given_name").link)
        XCTAssertEqual(over.queries.first?.unregistered, [[.key("given_name")]])
        try await over.decline()

        let plain = try await w.startPresentation(request: try env.request(format: "dc+sd-jwt").link)
        XCTAssertEqual(plain.verifier.registration.status, Presentation.Registration.Status.none)
        try await plain.decline()
    }

    /// A request the wallet refuses throws `requestRefused` carrying the
    /// redirect_uri the Verifier answered with: this call's own, taken
    /// from its operation, and still the wallet's latest.
    func testRefusedRequestCarriesItsRedirect() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let w = try wallet(env)
        let first = try env.refusedRequest(redirect: "https://verifier.example/first")
        let second = try env.refusedRequest(redirect: "https://verifier.example/second")
        var errors: [WalletError] = []
        for link in [first, second] {
            do {
                _ = try await w.startPresentation(request: link)
                XCTFail("a request carrying transaction_data was answered")
            } catch let e as WalletError {
                errors.append(e)
            }
        }
        XCTAssertEqual(errors.map(\.code), [.requestRefused, .requestRefused])
        XCTAssertEqual(errors.map(\.protocolError), ["invalid_transaction_data", "invalid_transaction_data"])
        XCTAssertEqual(errors.map(\.refusalRedirect), [URL(string: "https://verifier.example/first"), URL(string: "https://verifier.example/second")])
        XCTAssertFalse(errors.contains { $0.description.contains("verifier.example") }, "the redirect stays out of logs")
        XCTAssertEqual(w.takeRefusalRedirect(), URL(string: "https://verifier.example/second"))
        XCTAssertNil(w.takeRefusalRedirect())
    }

    /// A credential received with a refresh token is refreshable: its
    /// copies are replaced, unused again, under the same ID, until the
    /// grant is revoked (reissueRequired).
    func testRefresh() async throws {
        let env = try TestEnv(batchSize: 3)
        defer { env.close() }
        XCTAssertTrue(try env.configuration.issuance.requestRefresh)
        let w = try wallet(env)
        _ = try await Self.receive(env, w)
        let held = try await w.credentials()
        XCTAssertTrue(held.allSatisfy(\.refreshable))
        let req = try env.request(format: "dc+sd-jwt")
        let p = try await w.startPresentation(request: req.link)
        _ = try await p.respond(selection: try await p.defaultSelection())
        let used = try await w.credentials().first { $0.copiesLeft == 2 }!

        let refreshed = try await w.refreshCredential(id: used.id)
        XCTAssertNil(refreshed.deferred)
        XCTAssertEqual(refreshed.credential.id, used.id)
        XCTAssertEqual(refreshed.credential.copiesLeft, 3)

        env.env.revokeGrants()
        do {
            _ = try await w.refreshCredential(id: used.id)
            XCTFail("refreshed with a revoked grant")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .reissueRequired)
        }
    }

    /// Per Verifier, a Verifier is shown the copy it has seen before, and
    /// its candidates say so.
    func testCopyPolicyPerVerifier() async throws {
        let env = try TestEnv(batchSize: 3)
        defer { env.close() }
        var configuration = try env.configuration
        configuration.presentation.copyPolicy = .perVerifier
        let w = try Wallet(configuration: configuration, keys: KeyStoreAdapter(keyStore()),
                           credentials: CredentialStoreAdapter(InMemoryCredentialStore()), provider: env.env.provider())
        _ = try await Self.receive(env, w)
        var candidates: [CredentialSummary] = []
        for _ in 0..<2 {
            let req = try env.request(format: "dc+sd-jwt")
            let p = try await w.startPresentation(request: req.link)
            candidates.append(p.queries[0].credentials[0])
            _ = try await p.respond(selection: try await p.defaultSelection())
        }
        XCTAssertEqual(candidates.map(\.shownToVerifier), [false, true])
        XCTAssertEqual(candidates.map(\.linkableHere), [false, false])
        let used = try await w.credentials().first { $0.format == "dc+sd-jwt" }!
        XCTAssertEqual(used.copiesLeft, 2)
        XCTAssertFalse(used.linkable)
    }

    /// tlsPins reach Go: a malformed one (an IP address, which a
    /// handshake doesn't name) is refused, and a pin for another host
    /// leaves the services' requests as they were.
    func testTLSPins() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let pin = Data(repeating: 0, count: 32).base64EncodedString()
        var configuration = try env.configuration
        configuration.network.tlsPins = ["127.0.0.1": [pin]]
        do {
            _ = try Wallet(configuration: configuration, keys: KeyStoreAdapter(keyStore()),
                           credentials: CredentialStoreAdapter(InMemoryCredentialStore()), provider: env.env.provider())
            XCTFail("took a pin for an IP address")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .invalidInput)
        }
        configuration.network.tlsPins = ["issuer.example": [pin]]
        let w = try Wallet(configuration: configuration, keys: KeyStoreAdapter(keyStore()),
                           credentials: CredentialStoreAdapter(InMemoryCredentialStore()), provider: env.env.provider())
        _ = try await Self.receive(env, w)
    }

    /// With `revocation: [.issuer]`, nothing is received until `setCRLs`
    /// supplies a current CRL from the issuer's CA, and a CRL that isn't
    /// one is refused.
    func testIssuerRevocation() async throws {
        let env = try TestEnv()
        defer { env.close() }
        var configuration = try env.configuration
        configuration.revocation.roles = [.issuer]
        let w = try Wallet(configuration: configuration, keys: KeyStoreAdapter(keyStore()),
                           credentials: CredentialStoreAdapter(InMemoryCredentialStore()), provider: env.env.provider())
        do {
            _ = try await Self.receive(env, w)
            XCTFail("received a credential with no CRL for its issuer's CA")
        } catch {
            XCTAssertTrue(error is WalletError, "\(error)")
        }
        do {
            try await w.setCRLs("not a CRL")
            XCTFail("setCRLs took text that isn't a CRL")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .invalidInput)
        }
        try await w.setCRLs(try OID4VC.call { env.env.issuerCRL(false, error: $0) })
        let result = try await Self.receive(env, w)
        XCTAssertEqual(result.credentials.count, 2)
    }

    func testAbandonDeferred() async throws {
        let env = try TestEnv(deferIssuance: true)
        defer { env.close() }
        let keys = keyStore()
        let w = try wallet(env, keys: keys)
        let offer = try OID4VC.call { env.env.authorizationCodeOffer($0) }
        let s = try await w.startIssuance(offer: offer)
        try await s.completeAuthorization(redirect: env.approve(try await s.beginAuthorization()))
        let result = try await s.requestCredentials()
        try await s.close()
        for d in result.deferred { try await w.abandonDeferred(id: d.id) }
        let left = try await w.deferredCredentials()
        XCTAssertTrue(left.isEmpty)
        XCTAssertEqual(try keys.keyIDs(), [])
    }

    func testDeclineWithNothingToPresent() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let w = try wallet(env)
        let req = try env.request(format: "mso_mdoc")
        let p = try await w.startPresentation(request: req.link)
        XCTAssertFalse(p.isAnswerable)
        do {
            _ = try await p.defaultSelection()
            XCTFail("a selection with nothing held")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .noMatchingCredential)
        }
        _ = try await p.decline()
        XCTAssertTrue((try env.result(req.id)["last_error"] as? String ?? "").contains("access_denied"))
    }

    /// Cancelling the Swift Task cancels the Go call waiting on the
    /// network.
    func testCancellation() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let w = try wallet(env)
        let server = try SilentServer()
        defer { server.stop() }
        let offer = "openid-credential-offer://?credential_offer_uri=" +
            "https://127.0.0.1:\(server.port)/offer".addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        let task = Task { try await w.startIssuance(offer: offer) }
        try await Task.sleep(nanoseconds: 300 * 1_000_000)
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("a cancelled StartIssuance returned")
        } catch let e as WalletError {
            XCTAssertEqual(e.code, .cancelled)
        }
    }

    /// Several issuances at once, each calling back into Swift.
    func testConcurrentIssuances() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let store = InMemoryCredentialStore()
        let w = try wallet(env, store: store)
        try await withThrowingTaskGroup(of: Int.self) { group in
            for _ in 0..<4 {
                group.addTask { try await Self.receive(env, w).credentials.count }
            }
            var total = 0
            for try await n in group { total += n }
            XCTAssertEqual(total, 8)
        }
        let held = try await w.credentials()
        XCTAssertEqual(held.count, 8)
    }

    /// The sweep keeps the keys the wallet's credentials are bound to and
    /// deletes the rest.
    func testSweepOrphanedKeys() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let keys = keyStore()
        let w = try wallet(env, keys: keys)
        let received = try await Self.receive(env, w)
        XCTAssertEqual(received.credentials.count, 2)
        let stray = try keys.createKey(purpose: .dpop)
        let swept = try await w.sweepOrphanedKeys(in: keys)
        XCTAssertEqual(swept, 1)
        XCTAssertNil(try keys.publicKey(id: stray))
        let held = try await w.credentials()
        XCTAssertTrue(held.allSatisfy { $0.holderKeyPresent == true }, "a credential's key was swept")

        // Not the Wallet Provider registration key's store.
        let registration = KeychainKeyStore(options: .init(secureEnclave: false, persistent: false,
                                                           tagPrefix: HttpWalletProvider.registrationKeyTagPrefix))
        let registrationKey = try registration.createKey(purpose: .instance)
        var refused = false
        do {
            _ = try await w.sweepOrphanedKeys(in: registration)
        } catch is StoreError {
            refused = true
        }
        XCTAssertTrue(refused, "swept the registration key's store")
        XCTAssertNotNil(try registration.publicKey(id: registrationKey))
    }

    /// Neither sweep deletes the other's keys: a Wallet Provider's
    /// registration key sweep refuses a store whose prefix is, covers or
    /// falls under the key store's of a wallet made with it, and the
    /// wallet's sweep a store overlapping the provider's registration key
    /// store, deleting nothing.
    func testSweepsRefuseEachOthersStores() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let prefix = "org.idfoundry.oid4vcgo.session.\(UUID())."
        let keys = KeychainKeyStore(options: .init(secureEnclave: false, persistent: false, tagPrefix: prefix))
        let walletKey = try keys.createKey(purpose: .dpop)
        func refused(_ sweep: () async throws -> Int) async -> Bool {
            do {
                _ = try await sweep()
                return false
            } catch {
                return error is StoreError
            }
        }
        for registrationPrefix in [prefix, prefix + "wp.", String(prefix.dropLast())] {
            let registration = KeychainKeyStore(options: .init(secureEnclave: false, persistent: false, tagPrefix: registrationPrefix))
            let left = try registration.createKey(purpose: .instance)
            let provider = try HttpWalletProvider(baseURL: URL(string: "https://wp.example")!, instances: InMemoryInstanceRegistry(),
                                                  registrationKeys: registration)
            let w = try Wallet(configuration: try env.configuration, keyStore: keys, credentialStore: InMemoryCredentialStore(), provider: provider)
            let providerRefused = await refused { try await provider.sweepOrphanedRegistrationKeys() }
            XCTAssertTrue(providerRefused, "the provider swept \(registrationPrefix)")
            let walletRefused = await refused { try await w.sweepOrphanedKeys(in: keys) }
            XCTAssertTrue(walletRefused, "the wallet swept \(prefix) over \(registrationPrefix)")
            XCTAssertNotNil(try registration.publicKey(id: left), registrationPrefix)
            XCTAssertNotNil(try keys.publicKey(id: walletKey), registrationPrefix)
        }
    }

    /// An issuance dropped without close() still deletes its keys.
    func testDroppedIssuanceClosesItself() async throws {
        let env = try TestEnv()
        defer { env.close() }
        let keys = keyStore()
        let w = try wallet(env, keys: keys)
        let offer = try OID4VC.call { env.env.authorizationCodeOffer($0) }
        do {
            let s = try await w.startIssuance(offer: offer)
            _ = try await s.beginAuthorization()
            XCTAssertEqual(try keys.keyIDs().count, 2, "the instance and DPoP keys")
        }
        for _ in 0..<50 where try keys.keyIDs().count > 0 {
            try await Task.sleep(nanoseconds: 100 * 1_000_000)
        }
        XCTAssertEqual(try keys.keyIDs(), [])
    }
}
