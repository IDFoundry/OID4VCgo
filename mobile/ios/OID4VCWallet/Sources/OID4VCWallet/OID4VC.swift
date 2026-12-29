import Foundation
import Mobile
import os

/// An error from OID4VCgo: a stable `code`, the issuer's, Authorization
/// Server's or Verifier's own error code when it gave one
/// (`protocolError`), and a message for logs: it never carries personal
/// data, a remote party's own description, a URL's path or query, or
/// control characters. `localizedDescription` is
/// a sentence fit to show the holder; `isRetryable` says whether trying
/// the same step again may succeed.
public struct WalletError: Error, Equatable, CustomStringConvertible, LocalizedError {
    /// What kind of failure an error is: stable across releases, so an app can
    /// act on it.
    public struct Code: RawRepresentable, Hashable, Sendable {
        /// The code as the Go side names it, such as `network`.
        public let rawValue: String
        /// A code from its raw value.
        public init(rawValue: String) { self.rawValue = rawValue }

        /// An argument, a link or the configuration is malformed.
        public static let invalidInput = Code(rawValue: MobileCodeInvalidInput)
        /// A key store, credential store or Wallet Provider call failed; its
        /// message follows. For the Wallet Provider refusing,
        /// `WalletError.protocolError` is its protocol's error code, such
        /// as `instance_revoked`.
        public static let platform = Code(rawValue: MobileCodePlatform)
        /// A request couldn't be made, got no answer, or timed out. Retryable.
        public static let network = Code(rawValue: MobileCodeNetwork)
        /// The service answered with HTTP 5xx or 429. Retryable later.
        public static let unavailable = Code(rawValue: MobileCodeUnavailable)
        /// The calling task was cancelled, or the holder dismissed a
        /// holder key's prompt (Face ID's or the passcode's cancel).
        public static let cancelled = Code(rawValue: MobileCodeCancelled)
        /// No key, credential, deferred credential or authorization in progress
        /// with that ID.
        public static let notFound = Code(rawValue: MobileCodeNotFound)
        /// A session method was called out of turn, or after the session ended.
        public static let wrongStep = Code(rawValue: MobileCodeWrongStep)
        /// The Authorization Server refused the authorization: the holder
        /// declined, say.
        public static let authorizationDenied = Code(rawValue: MobileCodeAuthorizationDenied)
        /// The issuer refused a deferred credential.
        public static let credentialDenied = Code(rawValue: MobileCodeCredentialDenied)
        /// Nothing held answers the Verifier's request.
        public static let noMatchingCredential = Code(rawValue: MobileCodeNoMatchingCredential)
        /// A presentation's selection doesn't answer the request as it
        /// asks: an unknown query or credential, one that doesn't answer
        /// its query, more than one for a query that takes one, or a
        /// required credential set left unanswered.
        public static let invalidSelection = Code(rawValue: MobileCodeInvalidSelection)
        /// A credential can't be refreshed: no refresh token was kept, or
        /// the Authorization Server no longer accepts it. Receive it again
        /// from a new offer.
        public static let reissueRequired = Code(rawValue: MobileCodeReissueRequired)
        /// Sending a presentation failed in a way that leaves it unknown
        /// whether the Verifier received it: it's not sent again.
        public static let deliveryUnknown = Code(rawValue: MobileCodeDeliveryUnknown)
        /// The Verifier's request is signed with a certificate that
        /// doesn't chain to `verifiers.roots`: it's refused unread.
        public static let untrustedVerifier = Code(rawValue: MobileCodeUntrustedVerifier)
        /// The offer names a Credential Issuer outside
        /// `issuers.credentialIssuers`: it's refused before fetching its
        /// metadata. Also an issuer whose metadata isn't signed, or is
        /// signed naming another issuer, under `issuerMetadata`'s
        /// `requireSigned` and `requireName`; and resuming, refreshing
        /// or polling a deferred credential from an issuer the list no
        /// longer names, which keeps what the wallet holds from it.
        public static let untrustedIssuer = Code(rawValue: MobileCodeUntrustedIssuer)
        /// A pinned host's certificate matched none of its `network.tlsPins`: an
        /// interception, or a server whose keys changed beyond its pins.
        /// Nothing was sent to it.
        public static let tlsPin = Code(rawValue: MobileCodeTLSPin)
        /// Under the `haip` issuance profile, the issuer doesn't follow
        /// HAIP 1.0: it's refused.
        public static let profileViolation = Code(rawValue: MobileCodeProfileViolation)
        /// The Authorization Server issued a Bearer access token, which the
        /// wallet takes only with `issuance.allowBearerAccessTokens`; or a
        /// refresh grant or deferred credential was kept with one. Nothing
        /// was sent to the issuer with it, and what the wallet keeps is kept.
        public static let bearerAccessToken = Code(rawValue: MobileCodeBearerAccessToken)
        /// The offer's Authorization Server takes no client authentication
        /// the wallet can give: a Wallet Attestation needs a
        /// `WalletProvider` and a `clientID`.
        public static let clientAuthUnsupported = Code(rawValue: MobileCodeClientAuthUnsupported)
        /// The wallet can't hold an offered credential — it's bound to no
        /// key, or by a method other than `jwk` or `cose_key` — or the
        /// issuer takes no proof it can give: a key attestation needs a
        /// `WalletProvider`.
        public static let proofUnsupported = Code(rawValue: MobileCodeProofUnsupported)
        /// The wallet refused a Verifier's request it must not answer —
        /// `transaction_data` it doesn't support, or a parameter
        /// OpenID4VP forbids — and told the Verifier.
        /// `WalletError.protocolError` is the error code it sent.
        public static let requestRefused = Code(rawValue: MobileCodeRequestRefused)
        /// An issuer, Authorization Server or Verifier answered with an error,
        /// or with something the wallet refuses. `WalletError.protocolError`
        /// carries its OAuth error code, when it gave one.
        public static let protocolError = Code(rawValue: MobileCodeProtocol)
        /// A reader whose configuration checks status
        /// (`ProximityReaderConfiguration.statusCheck`) verified a
        /// document whose revocation status isn't valid: `protocolError`
        /// is the status, such as `invalid` (revoked) or `suspended`.
        public static let documentNotValid = Code(rawValue: MobileCodeDocumentNotValid)
        /// A bug.
        public static let internalError = Code(rawValue: MobileCodeInternal)
    }

    /// What kind of failure this is.
    public let code: Code
    /// The remote party's OAuth error code, such as `invalid_grant` (a
    /// wrong PIN) or `access_denied`, when it gave one; or the wallet's
    /// own for a revocation check, on any code: `certificate_revoked` or
    /// `no_current_crl` (``isCertificateRevoked``, ``isNoCurrentCRL``). For
    /// ``Code/invalidInput`` it's `not_configured` (`MobileDetailNotConfigured`)
    /// when the wallet's configuration lacks what the call needs — such
    /// as `issuers.roots` or `redirectURI` to receive credentials, or
    /// `verifiers.roots` to present them — rather than an argument being
    /// malformed: the app's configuration to fix, which `message` names
    /// by its JSON key (`issuer_roots`). For ``Code/platform`` it's the
    /// Wallet Provider's error code when the provider refused
    /// (``WalletProviderRefusedError``): `instance_not_active` (the
    /// installation is suspended), `instance_revoked`,
    /// `invalid_signed_request`, and so on. For ``Code/unavailable`` it's
    /// `refresh_in_progress` (`MobileDetailRefreshInProgress`) when
    /// another process sharing the ``CredentialStore`` is refreshing with
    /// the same refresh grant: try again later.
    public let protocolError: String?
    /// Detail for logs: at most 300 characters, with no personal data, no
    /// remote party's own description, and no URL's path or query.
    public let message: String

    /// Where the Verifier asked to take the holder after the wallet
    /// refused its request: for a ``WalletError/Code/requestRefused``
    /// from ``Wallet/startPresentation(request:)``, the `redirect_uri` it
    /// answered the wallet's error with, nil for none. Open it, as
    /// OpenID4VP §8.2 has a wallet do for a same-device request; the
    /// holder has done no more than open the link, so ask them before
    /// opening one that isn't `https`: it opens another app. It's
    /// this call's own, so presentations started concurrently each get
    /// their Verifier's, unlike ``Wallet/takeRefusalRedirect()``. Never in
    /// ``message`` or ``description``. From OID4VCWallet 0.41.0.
    public internal(set) var refusalRedirect: URL?

    /// The destination label for a refusal redirect prompt.
    public var displayRefusalRedirect: String? { refusalRedirect.map { OID4VC.displayURL($0.absoluteString) } }

    /// Whether a certificate revocation check caused this: a certificate
    /// in a chain checked under `revocation.roles` is on its CA's revocation
    /// list — a credential's issuer on receipt, a Verifier's or reader's
    /// request signer, a status list's signer, or a document's signer a
    /// ``ProximityReader`` verified. ``protocolError`` is then
    /// `certificate_revoked` (`MobileDetailCertificateRevoked`), whatever
    /// the ``code``. From OID4VCWallet 0.27.0.
    public var isCertificateRevoked: Bool { protocolError == MobileDetailCertificateRevoked }

    /// Whether a certificate revocation check couldn't be decided for
    /// want of a current revocation list from the certificate's CA, so the
    /// chain was refused: refresh the lists (``Wallet/refreshCRLs()``,
    /// ``ProximityReader/refreshCRLs()``) and try again.
    /// ``protocolError`` is then `no_current_crl` (`MobileDetailNoCurrentCRL`),
    /// whatever the ``code``. From OID4VCWallet 0.27.0.
    public var isNoCurrentCRL: Bool { protocolError == MobileDetailNoCurrentCRL }

    /// The code, the remote party's error code if any, and the message, for
    /// logs.
    public var description: String {
        protocolError.map { "[\(code.rawValue):\($0)] \(message)" } ?? "[\(code.rawValue)] \(message)"
    }

    /// Whether the same step may succeed if tried again: the network
    /// failed or timed out, the service was unavailable, the issuer
    /// refused the PIN (`invalid_grant`, up to its limit) or a stale
    /// nonce (`invalid_nonce`: a retry fetches a fresh one), or asked to
    /// be tried later.
    public var isRetryable: Bool {
        switch code {
        case .network, .unavailable: true
        case .protocolError: ["invalid_grant", "invalid_nonce", "temporarily_unavailable", "slow_down"].contains(protocolError ?? "")
        default: false
        }
    }

    /// A sentence fit to show the holder.
    public var errorDescription: String? {
        if isCertificateRevoked {
            return "A certificate this depends on has been revoked by its authority."
        }
        if isNoCurrentCRL {
            return "The wallet's revocation lists are out of date. Refresh them and try again."
        }
        return switch code {
        case .network: "The service couldn't be reached. Check your connection and try again."
        case .unavailable: "The service is unavailable just now. Try again later."
        case .cancelled: "Cancelled."
        case .authorizationDenied: "The issuer didn't authorize the request."
        case .credentialDenied: "The issuer declined to issue the credential."
        case .noMatchingCredential: "You have no credential that answers this request."
        case .invalidSelection: "Those credentials don't answer this request."
        case .reissueRequired: "This credential can't be refreshed. Receive it again from the issuer."
        case .deliveryUnknown: "Your response may not have reached the verifier. Check with them before sharing again."
        case .untrustedVerifier: "This verifier isn't one your wallet trusts, so its request wasn't opened."
        case .untrustedIssuer: "This issuer isn't one your wallet takes credentials from."
        case .requestRefused: "This verifier's request asks for something this wallet doesn't support, so it was refused."
        case .profileViolation, .clientAuthUnsupported, .proofUnsupported, .bearerAccessToken:
            "This wallet can't receive credentials from this issuer."
        case .protocolError where protocolError == "invalid_grant": "That code or PIN wasn't accepted."
        case .protocolError: "The service refused the request."
        case .documentNotValid where protocolError == "suspended": "This document is suspended."
        case .documentNotValid: "This document has been revoked or can't be confirmed as valid."
        case .tlsPin: "The service's identity couldn't be confirmed, so nothing was sent to it."
        case .platform where protocolError == "instance_not_active": "This wallet is suspended by its provider. Contact them, or try again later."
        case .platform where protocolError == "instance_revoked": "This wallet's registration with its provider was withdrawn. Try again to register it anew."
        case .platform where protocolError == "clock_skew": "Check the device date and time, then try again with your wallet provider."
        case .platform where protocolError == "invalid_signed_request": "The wallet's provider couldn't verify this device's request. Check the date and time, then try again."
        case .platform where protocolError != nil: "The wallet's provider refused the request."
        case .platform: "The wallet couldn't use its keys or storage."
        case .invalidInput where protocolError == MobileDetailNotConfigured: "This wallet isn't set up for that."
        case .invalidInput: "That link or code isn't valid."
        case .notFound: "That credential is no longer in the wallet."
        case .wrongStep: "That step isn't available now."
        default: "Something went wrong."
        }
    }

    init(code: Code, protocolError: String? = nil, message: String) {
        self.code = code
        self.protocolError = protocolError
        self.message = message
    }

    /// Parses an error crossing the boundary: its text is "[code] message"
    /// or "[code:detail] message".
    init(_ error: Error) {
        let text = (error as NSError).localizedDescription
        guard text.hasPrefix("["), let close = text.firstIndex(of: "]") else {
            self.init(code: .internalError, message: text)
            return
        }
        let tag = text[text.index(after: text.startIndex)..<close]
        let message = String(text[text.index(after: close)...]).trimmingCharacters(in: .whitespaces)
        if let colon = tag.firstIndex(of: ":") {
            self.init(code: Code(rawValue: String(tag[..<colon])), protocolError: String(tag[tag.index(after: colon)...]), message: message)
        } else {
            self.init(code: Code(rawValue: String(tag)), message: message)
        }
    }
}

/// The first network destination of an external offer.
public struct OfferLinkPreview: Decodable, Equatable, Sendable {
    /// The host and optional port to show for consent.
    public let host: String
    /// Whether the link refers to an offer held on a server.
    public let referenced: Bool
}

/// An OpenID4VP request link's parts.
public struct RequestLink: Decodable, Equatable, Sendable {
    /// The Verifier's client ID.
    public let clientID: String
    /// Where the request object is fetched from.
    public let requestURI: String
    /// How to fetch it: `post` when the Verifier asks for POST; nil means GET.
    public let requestURIMethod: String?

    enum CodingKeys: String, CodingKey {
        case clientID = "client_id", requestURI = "request_uri", requestURIMethod = "request_uri_method"
    }
}

/// OID4VCgo's mobile API. Every call runs off the caller's thread: Go
/// calls block, and must never run on the main thread.
public enum OID4VC {
    /// An ASCII label for a wallet URL. Use the original URL to open a link.
    public static func displayURL(_ raw: String) -> String { MobileDisplayURL(raw) }

    /// The ABI version of the Go side this package was built against.
    public static let abiVersion = Int(MobileBindingVersion())

    /// Compatible additions in the current Go ABI.
    public static let abiRevision = Int(MobileBindingRevision())

    /// The ABI version these Swift sources were written for. A wallet
    /// isn't made on a framework of another — a stale build, or the Go
    /// side changed without these sources — rather than misreading its
    /// JSON. The Go tests keep it equal to the mobile package's.
    public static let expectedABIVersion = 21

    static func checkABI(_ version: Int = abiVersion) throws {
        guard version == expectedABIVersion else {
            throw WalletError(code: .internalError, message: "the linked framework has ABI \\(version), these sources ABI \\(expectedABIVersion): rebuild it")
        }
    }

    /// Whether the linked framework is the test build, carrying an
    /// in-process test issuer and Verifier (`-tags mobiletest`): an app
    /// should refuse to run on it.
    public static let isTestBuild = MobileIsTestBuild()

    /// Lets a release build make a `Wallet` or `ProximityReader` from a
    /// configuration with `development` set, which it otherwise refuses
    /// (`invalidInput`): `development` relaxes what production requires,
    /// so a staging configuration shipped by mistake must not take
    /// effect. A debug build (the package compiled with `DEBUG`, as
    /// Xcode's Debug configuration compiles it), or one on the test
    /// framework, needs no call. Call it only for an internal build that
    /// must run a development configuration.
    ///
    /// It lasts for this process only. An app extension — a document
    /// provider, say — runs in a process of its own: an internal release
    /// build of it calls this itself, before making its `Wallet`.
    /// (OID4VCWallet for Android has no debug-build exemption: there,
    /// every build with `development` set calls
    /// `OID4VC.allowDevelopment()`.)
    public static func allowDevelopmentInRelease() {
        developmentInRelease.withLock { $0 = true }
    }

    private static let developmentInRelease = Locked(initialState: false)

    /// Refuses a configuration with `development` set in a release build
    /// that hasn't called `allowDevelopmentInRelease()`.
    static func checkDevelopment(_ development: Bool) throws {
        #if DEBUG
        let release = false
        #else
        let release = true
        #endif
        guard development, release, !isTestBuild, !developmentInRelease.withLock({ $0 }) else { return }
        throw WalletError(code: .invalidInput,
                          message: "development is set in a release build: never ship a development configuration (OID4VC.allowDevelopmentInRelease() allows one in an internal build)")
    }

    /// Inspects an offer link without contacting its issuer or reference host.
    public static func previewOfferLink(_ link: String) async throws -> OfferLinkPreview {
        let json = try await offMain { try call { MobilePreviewOfferLink(link, $0) } }
        return try decode(OfferLinkPreview.self, json)
    }

    /// Parses an OpenID4VP request link (`openid4vp://…`) into its parts,
    /// without fetching anything. `Wallet.startPresentation(request:)` does
    /// this itself.
    public static func parseRequestLink(_ link: String) async throws -> RequestLink {
        let json = try await offMain { try call { MobileParseRequestLink(link, $0) } }
        return try decode(RequestLink.self, json)
    }

    /// Exercises `keyStore` as the wallet will — for each purpose: create
    /// a key, sign with it, look it up, delete it — and returns the
    /// purposes checked. A store asking for user presence on holder keys
    /// prompts once.
    public static func checkKeyStore(_ keyStore: some KeyStore) async throws -> [KeyPurpose] {
        let adapter = KeyStoreAdapter(keyStore)
        let json = try await offMain { try call { MobileCheckKeyStore(adapter, $0) } }
        return try decode(KeyStoreReport.self, json).checked.compactMap(KeyPurpose.init(rawValue:))
    }

    /// Exercises `agreement` with a holder key from `keyStore` as the
    /// wallet will in person: true when it agrees keys (deviceMac), false
    /// when it can't (the wallet signs). A store asking for user presence
    /// on holder keys may prompt.
    public static func checkKeyAgreement(_ keyStore: some KeyStore, _ agreement: some KeyAgreement) async throws -> Bool {
        let keys = KeyStoreAdapter(keyStore)
        let ka = KeyAgreementAdapter(agreement)
        let json = try await offMain { try call { MobileCheckKeyAgreement(keys, ka, $0) } }
        return try decode(KeyAgreementReport.self, json).keyAgreement == "supported"
    }

    /// Runs `body` with an Operation, off the caller's thread; cancelling
    /// the calling Task cancels the Operation, and the Go call returns a
    /// `.cancelled` WalletError.
    static func cancellable<T: Sendable>(_ body: @escaping @Sendable (MobileOperation) throws -> T) async throws -> T {
        let op = Operation(MobileNewOperation(0)!)
        return try await withTaskCancellationHandler {
            try await offMain { try body(op.op) }
        } onCancel: {
            op.op.cancel()
        }
    }

    /// Runs body on a background queue.
    static func offMain<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                cont.resume(with: Result { try body() })
            }
        }
    }

    /// Runs a throwing gomobile method, turning its error into a
    /// WalletError.
    static func wrap<T>(_ fn: () throws -> T) throws -> T {
        do {
            return try fn()
        } catch let error as WalletError {
            throw error
        } catch {
            throw WalletError(error)
        }
    }

    /// Calls a gomobile function taking an NSError out-parameter, turning
    /// its error into a WalletError.
    static func call<T>(_ fn: (NSErrorPointer) -> T) throws -> T {
        var error: NSError?
        let value = fn(&error)
        if let error { throw WalletError(error) }
        return value
    }

    /// `call`, inside one holder prompt the call's holder keys share
    /// (`KeychainKeyStore.oneHolderPrompt`). The prompt is scoped to the
    /// calling thread: inside `cancellable`, call this in its body.
    static func callSharingHolderPrompt<T>(_ fn: (NSErrorPointer) -> T) throws -> T {
        try KeychainKeyStore.oneHolderPrompt { try call(fn) }
    }
}

/// CheckKeyStore's result.
struct KeyStoreReport: Decodable { let checked: [String] }

/// CheckKeyAgreement's result.
struct KeyAgreementReport: Decodable {
    let keyAgreement: String
    enum CodingKeys: String, CodingKey { case keyAgreement = "key_agreement" }
}

/// MobileOperation, which Go makes safe to cancel from any thread.
final class Operation: @unchecked Sendable {
    let op: MobileOperation
    init(_ op: MobileOperation) { self.op = op }
}
