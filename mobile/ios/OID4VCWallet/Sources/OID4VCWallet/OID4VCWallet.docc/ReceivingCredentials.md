# Receiving credentials

Receive the credentials a Credential Offer offers, with either grant,
and look after them once they're held.

## Overview

An issuer offers credentials with an `openid-credential-offer://` link,
as a QR code or a link the holder opens. Register the
`openid-credential-offer` and `haip-vci` URL schemes in the app's Info.plist so links
open the app, and hand the link to ``Wallet/startIssuance(offer:)``. It
resolves the offer and the issuer's metadata, and returns an
``Issuance`` whose ``Issuance/offer`` you show the holder: who is
offering what.

The offer names one of two grants:

- **Authorization code:** the holder signs in at the issuer's pages, in
  a browser, which redirects back to the wallet's redirect URI.
- **Pre-authorized code:** the issuer has already authenticated the
  holder, and may ask for a PIN it sent them separately
  (``Offer/txCode``).

Either way, ``Issuance/requestCredentials()`` then requests, checks and
stores the credentials, and ``Issuance/close()`` ends the issuance.

### Receive an offer

```swift
import AuthenticationServices
import Foundation
import OID4VCWallet

/// Receives the credentials an offer link offers. `confirm` shows the
/// holder who is offering what, and returns whether they want it;
/// `askPIN` asks for the PIN the issuer sent, when the offer asks for
/// one, or returns nil if they cancel; `signIn` opens the issuer's page
/// and returns the redirect back.
func receive(offerLink: String, wallet: Wallet,
             openHost: (String) async -> Bool,
             confirm: (Offer) async -> Bool,
             askPIN: (Offer.TxCode) async -> String?,
             signIn: (URL) async throws -> URL) async throws -> Issuance.Result? {
    let preview = try await OID4VC.previewOfferLink(offerLink)
    guard await openHost(preview.host) else { return nil }
    let issuance = try await wallet.startIssuance(offer: offerLink)
    do {
        guard await confirm(issuance.offer) else {
            try await issuance.close()
            return nil
        }
        switch issuance.offer.grant {
        case .preAuthorizedCode:
            guard let txCode = issuance.offer.txCode else {
                try await issuance.redeemPreAuthorizedCode() // No PIN asked for.
                break
            }
            while true {
                guard let pin = await askPIN(txCode) else {
                    try await issuance.close()
                    return nil
                }
                do {
                    try await issuance.redeemPreAuthorizedCode(pin: pin)
                    break
                } catch let error as WalletError
                            where error.code == .protocolError && error.protocolError == "invalid_grant" {
                    continue // A wrong PIN: ask again. Anything else, a network failure too, ends here.
                }
            }
        case .authorizationCode:
            let url = try await issuance.beginAuthorization()
            let redirect = try await signIn(url)
            try await issuance.completeAuthorization(redirect: redirect)
        }
        let result = try await issuance.requestCredentials()
        try await issuance.close()
        return result
    } catch {
        // End the issuance whatever failed, deleting its keys.
        try? await issuance.close()
        throw error
    }
}
```

Show the offer before anything is redeemed: the issuer's name and the
credentials it offers, so the holder can turn down an offer they didn't
expect. Close the issuance on every path, as here: its keys are
deleted then, but for those a deferred credential still needs.

``Issuance/Result`` lists what arrived, what the issuer deferred, and
what failed: one credential the issuer refused doesn't hold up the
rest.

### Open the issuer's page

Open the authorization URL in an `ASWebAuthenticationSession`, with the
redirect URI's scheme as its callback scheme. An ephemeral session
keeps the issuer's cookies out of Safari's.

```swift
/// Opens issuers' authorization pages over `window`.
@MainActor
final class IssuerSignIn: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let window: ASPresentationAnchor
    private let callbackScheme: String

    init(window: ASPresentationAnchor, callbackScheme: String) {
        self.window = window
        self.callbackScheme = callbackScheme
    }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { window }
    }

    /// The issuer's redirect back, or `ASWebAuthenticationSessionError`
    /// `.canceledLogin` when the holder closes the page.
    func open(_ url: URL) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { redirect, error in
                if let redirect {
                    continuation.resume(returning: redirect)
                } else {
                    continuation.resume(throwing: error ?? URLError(.unknown))
                }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = true
            session.start()
        }
    }
}
```

If the holder closes the page, the offer stays open:
``Issuance/beginAuthorization()`` can begin again. A redirect is used
up by ``Issuance/completeAuthorization(redirect:)`` whatever happens,
so after a failure there, begin again rather than retrying it.

### Resume after the app is killed

iOS can terminate the app while the holder is at the issuer's pages.
The authorization in progress is kept in the credential store, so when
the redirect arrives at a relaunched app, ``Wallet/resumeIssuance(redirect:)``
completes it and returns an issuance ready for
``Issuance/requestCredentials()``. Handle every redirect this way: in
SwiftUI, from `onOpenURL`. Outside development, resuming needs a
`redirectURI` with the app's own URI scheme, such as
`com.example.wallet:/callback`, so `Wallet` refuses an https Universal
Link there. In development too, the scheme must be a domain name in
reverse order followed by a single slash, `reverse.domain:/path`
(RFC 8252 §7.1), or by an authority, `reverse.domain://name/path`, the
name with no port, userinfo or IP address: `Wallet` refuses
`myapp:/callback`, `com.example.wallet:callback` and
`com.example.wallet://callback:443` as `invalidInput`, and any redirect
URI with a fragment or credentials.

```swift
/// Completes an authorization the app was killed during, from the
/// redirect iOS delivers to the relaunched app.
func resume(redirect: URL, wallet: Wallet) async throws -> Issuance.Result {
    let issuance = try await wallet.resumeIssuance(redirect: redirect)
    let result = try await issuance.requestCredentials()
    try await issuance.close()
    return result
}
```

A redirect that matches no authorization in progress throws
``WalletError/Code/notFound``.

### Wait for a deferred credential

An issuer may issue a credential later, after a review, say. It's kept
in the credential store until it's issued, denied or abandoned, so it
survives the app quitting. ``Wallet/deferredCredentials()`` lists them
without network requests; poll each at the interval the issuer asks for.

```swift
/// Polls a deferred credential until the issuer settles it: the
/// credential, or a `.credentialDenied` error.
func waitFor(_ deferred: DeferredCredential, wallet: Wallet) async throws -> CredentialSummary {
    var interval = deferred.intervalSeconds
    while true {
        try await Task.sleep(nanoseconds: UInt64(max(interval, 5)) * 1_000_000_000)
        switch try await wallet.pollDeferred(id: deferred.id) {
        case .issued(let credential): return credential
        case .pending(let next): interval = next
        }
    }
}
```

``Wallet/abandonDeferred(id:)`` releases a deferred record and its unused keys.
Poll to check whether the issuer accepts the token after its reported expiry (``DeferredCredential/accessTokenExpiresAt``).

### Look after held credentials

- ``Wallet/credentials()`` lists them, and ``Wallet/credential(id:)``
  returns one with its claims, for display. ``CredentialSummary/display``
  carries the issuer's names, logos and colours, in the holder's
  language (``WalletConfiguration/IssuanceOptions/locales``).
- ``Wallet/checkStatus(id:)`` checks revocation against the issuer's
  status list, which covers many credentials, so the issuer can't tell
  which one is checked.
- Each credential arrives as a batch of copies, each bound to its own
  key (``WalletConfiguration/IssuanceOptions/batchSize``), so presentations can't be
  linked by the credential. When ``CredentialSummary/copiesLeft``
  reaches zero, ``Wallet/refreshCredential(id:)`` replaces them, if the
  issuance kept a refresh token (``WalletConfiguration/IssuanceOptions/requestRefresh``).
  Otherwise it throws ``WalletError/Code/reissueRequired``: receive the
  credential again. A refresh needs no sign-in, but the new copies'
  holder keys sign the Credential Request's proof, so with
  ``KeychainKeyStore/Options/holderUserPresence`` on it
  asks the holder too.
- ``Wallet/deleteCredential(id:)`` deletes a credential and its keys,
  revoking its refresh token at the issuer.
