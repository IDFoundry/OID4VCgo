# Presenting to Safari

Answer a web page's request for an mdoc over the Digital Credentials
API, as an iOS document provider.

## Overview

From iOS 26, a page in Safari can ask for an ISO mdoc with the W3C
Digital Credentials API, using the `org-iso-mdoc` protocol (ISO/IEC TS
18013-7 Annex C). iOS offers the apps that registered a matching
document, and shows the chosen app's document provider extension for
the holder's consent. The extension answers through
``Wallet/startMdocPresentation(requestData:origin:)`` and
``MdocPresentation/respond(shown:readerCertificate:)``; the
response goes back through Safari, encrypted to the page, with no
network request from the wallet.

Safari sends only `org-iso-mdoc`, not OpenID4VP, and on iOS only:
Safari on macOS has no document providers.

### Set up the app and its extension

- **The extension:** a target whose Info.plist names the extension
  point `com.apple.identity-document-services.document-provider-ui`
  (`EXAppExtensionAttributes`, `EXExtensionPointIdentifier`).
- **The capability:** Digital Credentials API – Mobile Document
  Provider, on both the app's and the extension's App IDs, with the
  doctypes the app presents in the
  `com.apple.developer.identity-document-services.document-provider.mobile-document-types`
  entitlement. Apple allows only certain doctypes, such as the ISO mDL
  and Photo ID.
- **Shared storage:** the extension is another process, so the app
  keeps its credentials in an App Group both list
  (``FileCredentialStore/inAppGroup(_:options:)``), and its holder keys in
  a Keychain access group both list
  (``KeychainKeyStore/Options/holderAccessGroup``). Instance and DPoP
  keys, and ``HttpWalletProvider``'s registration key, stay in the
  app's default group: the extension presents, but doesn't receive.
  The default group is the first in the app's `keychain-access-groups`
  entitlement, so list a group only the app has first and the shared
  group after it; listed first, the shared group becomes the default,
  and those keys land where the extension can use them. The app saves
  its configuration where the extension can read it too.

  A wallet that starts on ``FileCredentialStore/standard(options:)``
  and the default ``KeychainKeyStore`` and adds the extension later
  can't hand the extension what it already holds: its credentials are
  bound to holder keys in the app's own group, and the package has no
  call that moves credentials or keys to the shared ones. Its holder
  would receive each credential again. If the app may ever present to
  Safari, start on the App Group store and the shared holder key group
  from its first release.

  ```
  <key>keychain-access-groups</key>
  <array>
      <string>$(AppIdentifierPrefix)com.example.wallet</string>        <!-- the app's own: the default -->
      <string>$(AppIdentifierPrefix)com.example.wallet.shared</string> <!-- shared with the extension -->
  </array>
  ```

```swift
import Foundation
import IdentityDocumentServices
import IdentityDocumentServicesUI
import OID4VCWallet
import SwiftUI

/// What the app and its document provider extension share.
enum SharedWallet {
    static let appGroup = "group.com.example.wallet"
    static let holderKeyGroup = "ABCDE12345.com.example.wallet.shared"

    /// The configuration the app saved in the group's defaults.
    static func configuration() throws -> WalletConfiguration {
        guard let data = UserDefaults(suiteName: appGroup)?.data(forKey: "configuration") else { throw CocoaError(.fileNoSuchFile) }
        return try JSONDecoder().decode(WalletConfiguration.self, from: data)
    }

    /// The wallet over the shared store and holder keys: the app passes
    /// its Wallet Provider; the extension, which only presents, nil.
    static func open(provider: (any WalletProvider)?) throws -> Wallet {
        try Wallet(
            configuration: try configuration(),
            keyStore: KeychainKeyStore(options: .init(holderAccessGroup: holderKeyGroup)),
            credentialStore: try FileCredentialStore.inAppGroup(appGroup),
            provider: provider)
    }
}
```

### Register the documents

iOS offers the app only for documents it registered. Whenever the
credentials change — and after status checks, which can make one
unpresentable — register each presentable mdoc and remove the rest.
`supportedAuthorityKeyIdentifiers` names the reader CAs, by subject key
identifier, whose requests the document answers.

```swift
/// Registers the held mdocs of `doctypes` with iOS, so Safari offers the
/// app for them. The first registration asks the holder to allow it.
@available(iOS 26.0, *)
func registerDocuments(_ credentials: [CredentialSummary], doctypes: Set<String>, readerAuthorities: [Data]) async throws {
    let store = IdentityDocumentProviderRegistrationStore()
    for registration in try await store.registrations {
        try await store.removeRegistration(forDocumentIdentifier: registration.documentIdentifier)
    }
    // Presentable: unexpired, not found revoked or suspended, and its key still here.
    for credential in credentials where credential.format == "mso_mdoc" && doctypes.contains(credential.doctype ?? "")
        && credential.presentable && credential.holderKeyPresent != false {
        try await store.addRegistration(MobileDocumentRegistration(
            mobileDocumentType: credential.doctype ?? "",
            supportedAuthorityKeyIdentifiers: readerAuthorities,
            documentIdentifier: credential.id,
            invalidationDate: credential.validUntil))
    }
}
```

### Answer in the extension

iOS hands the extension the request in two stages. First,
`ISO18013MobileDocumentRequestContext.request` describes what's asked,
for the consent screen: show it with the website's origin, and the
candidates from ``Wallet/mdocCandidates(origin:)``. Only when the
holder shares does iOS release the request itself, to
`sendResponse`'s closure. Validate it there, parse it, check it's what
the holder was shown, and answer.

```swift
@available(iOS 26.0, *)
struct WalletDocumentProvider: IdentityDocumentProvider {
    var body: some IdentityDocumentRequestScene {
        ISO18013MobileDocumentRequestScene { context in
            ConsentView(context: context)
        }
    }

    func performRegistrationUpdates() async {}
}

@available(iOS 26.0, *)
struct ConsentView: View {
    let context: ISO18013MobileDocumentRequestContext
    @State private var problem: String?
    /// The one wallet this request uses, opened when the screen appears.
    @State private var wallet: Wallet?
    /// The candidate shared, from `Wallet.mdocCandidates(origin:)`.
    @State private var chosen: CredentialSummary?

    /// The request's first document as iOS parsed it: what the consent
    /// screen shows the holder.
    private var shown: (doctype: String, elements: [MdocPresentation.Element])? {
        guard let document = context.request.presentmentRequests.first?.documentRequestSets.first?.requests.first else {
            return nil
        }
        let elements = document.namespaces.flatMap { namespace, elements in
            elements.map { MdocPresentation.Element(namespace: namespace, identifier: $0.key, retain: $0.value.isRetaining) }
        }
        return (document.documentType, elements)
    }

    var body: some View {
        VStack(alignment: .leading) {
            // Who asks, and exactly what `share()` answers: the
            // response is bound to these elements, so the holder must
            // see each one, and whether the website says it keeps it.
            Text("\(context.requestingWebsiteOrigin?.absoluteString ?? "An unknown website") asks for:")
            if let shown {
                Text(shown.doctype)
                ForEach(Array(shown.elements.enumerated()), id: \.offset) { _, element in
                    Text(element.retain ? "\(element.identifier) (the website will keep it)" : element.identifier)
                }
            }
            if let problem { Text(problem) }
            if chosen?.linkableHere == true { Text("This website could link this to another.") }
            Button("Share") { Task { await share() } }.disabled(chosen == nil)
            Button("Cancel") { context.cancel() }
        }
        .task {
            guard let shown, let originURL = context.requestingWebsiteOrigin,
                  let origin = MdocPresentation.origin(of: originURL) else { return }
            do {
                let opened = try SharedWallet.open(provider: nil)
                wallet = opened
                // Every held mdoc is a candidate, an expired or revoked
                // one too: offer only one that can be presented.
                chosen = try await opened.mdocCandidates(origin: origin)
                    .first { $0.doctype == shown.doctype && $0.presentable }
            } catch {
                problem = "Can't read the wallet: \(error)"
            }
        }
    }

    /// Shares the chosen mdoc, for exactly the document and elements the
    /// holder was shown.
    func share() async {
        guard let shown, let chosen, let wallet, let originURL = context.requestingWebsiteOrigin,
              let origin = MdocPresentation.origin(of: originURL) else { return }
        let agreed = MdocPresentation.Shown(doctype: shown.doctype, elements: shown.elements,
                                            credentialID: chosen.id, toldLinkable: chosen.linkableHere == true)
        do {
            try await context.sendResponse { raw in
                _ = try IdentityDocumentWebPresentmentRawRequestValidator()
                    .validateISO18013MobileDocumentRequest(raw.requestData, origin: originURL)
                let presentation = try await wallet.startMdocPresentation(requestData: raw.requestData, origin: origin)
                // Answer only what the holder was shown, or throw
                // RequestChanged. The holder key signs now: Face ID, if
                // the key store asks.
                let response = try await presentation.respond(shown: [agreed], readerCertificate: nil)
                return ISO18013MobileDocumentResponse(responseData: response.response)
            }
        } catch {
            // Nothing was shared: say so, and let the holder cancel.
            problem = "Not shared: \(error)"
        }
    }
}
```

``MdocPresentation/respond(shown:readerCertificate:)`` answers the
elements the holder was shown, not those the released request names,
and refuses, with ``MdocPresentation/RequestChanged``, a request that
changed in between: a shown document no longer asked for, or asked for
with other elements; a chosen credential that no longer answers it; or
one that became linkable here when the holder wasn't told
(``MdocPresentation/Shown/toldLinkable``). Where the consent screen
names the reader (below), pass that reader's certificate as
`readerCertificate`, and a request signed by any other is refused too.
``MdocPresentation/Request/answers(for:readerCertificate:)`` makes the
same check without answering. The demo wallet's `DocumentProvider`
target does all of this, with several documents, a choice of
credential and a linkability warning.

### Name the reader

A page's request may be signed by its reader's certificate (ISO/IEC
18013-5 reader authentication). When the certificate chains to
``WalletConfiguration/VerifierTrust/mdocReaderRoots``, ``MdocPresentation/Request/reader``
names it; otherwise show only the website's origin.
``WalletConfiguration/VerifierTrust/mdocReaderRequireEKU`` accepts only certificates
issued for readers, and ``WalletConfiguration/VerifierTrust/requireTrustedMdocReader``
refuses requests from any other reader before the holder sees them.

Each element's ``MdocPresentation/Element/retain`` is the word of
whoever asks: the website at the origin iOS reports, or the reader
named. Nothing enforces it. Show it when it's set, and never show its
absence as a promise that nothing is kept.

### Warn of linkable presentations

Warn the holder when a candidate's ``CredentialSummary/linkableHere`` is true.
Another Verifier has seen the selected copy or one the wallet detected as
correlated with it. ``MdocPresentation/Response/linkable`` reports whether
this applied to the presentation sent. The
extension doesn't refresh used-up copies: have the app do it when it
next becomes active, after listing its credentials again.
