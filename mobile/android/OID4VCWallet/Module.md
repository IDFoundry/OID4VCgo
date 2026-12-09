# Module oid4vcwallet

Receive verifiable credentials and present them from an Android app:
over OpenID4VCI and OpenID4VP under HAIP, to Chrome's Digital
Credentials API through Credential Manager, and in person over
Bluetooth, engaged by a QR code or an NFC tap.

OID4VCWallet is the wallet side of [OID4VCgo](https://gitlab.com/idfoundry/oid4vcgo),
for Android 8.0 (API 26) and later. It handles SD-JWT VC and ISO mdoc
credentials:

- **Receiving** them from a Credential Offer (OpenID4VCI 1.0, HAIP 1.0),
  with the authorization code or the pre-authorized code grant, deferred
  issuance, batches of copies and refresh: [Wallet.startIssuance][dev.idfoundry.oid4vcwallet.Wallet.startIssuance].
- **Presenting** them in answer to an `openid4vp://` request
  (OpenID4VP 1.0, HAIP 1.0): [Wallet.startPresentation][dev.idfoundry.oid4vcwallet.Wallet.startPresentation]; to a page's
  Digital Credentials API request, which Credential Manager hands the
  app: [Wallet.startDCAPIPresentation][dev.idfoundry.oid4vcwallet.Wallet.startDCAPIPresentation]; and in person over Bluetooth
  (ISO/IEC 18013-5), engaged by a QR code: [Wallet.startProximityPresentation][dev.idfoundry.oid4vcwallet.Wallet.startProximityPresentation],
  by an NFC tap: [Wallet.startNfcPresentation][dev.idfoundry.oid4vcwallet.Wallet.startNfcPresentation], or by either:
  [Wallet.startCombinedPresentation][dev.idfoundry.oid4vcwallet.Wallet.startCombinedPresentation]. The app can also be the reader:
  [ProximityReader][dev.idfoundry.oid4vcwallet.ProximityReader], from a QR code or, with [ProximityReader.startFromNfc][dev.idfoundry.oid4vcwallet.ProximityReader.startFromNfc], a tap.

The protocols run in OID4VCgo's Go code, compiled into this library:
every network request, every protocol message and every check on what
comes back. Your app supplies the platform, through three interfaces:
a [KeyStore][dev.idfoundry.oid4vcwallet.KeyStore] whose private keys can't be exported, kept in the device's secure hardware where it has some
([AndroidKeystoreKeyStore][dev.idfoundry.oid4vcwallet.AndroidKeystoreKeyStore]), a [CredentialStore][dev.idfoundry.oid4vcwallet.CredentialStore] under the device's
protection ([FileCredentialStore][dev.idfoundry.oid4vcwallet.FileCredentialStore]), and a [WalletProvider][dev.idfoundry.oid4vcwallet.WalletProvider] that attests
the wallet. It also owns the UI: every session stops where the holder
needs to decide.

Calls that wait on the network or the holder are `suspend` functions,
cancelled with their coroutine. Failures are [WalletException][dev.idfoundry.oid4vcwallet.WalletException]s, and
in-person ones over Bluetooth [ProximityException][dev.idfoundry.oid4vcwallet.ProximityException]s.

The OpenID Foundation certification covers the OID4VCgo 0.12.0 Go wallet harnesses
for OpenID4VCI and OpenID4VP over links under HAIP at development assurance.
The native wallet has separate platform tests. [Certification scope and tested roles](https://gitlab.com/idfoundry/oid4vcgo/-/blob/main/conformance/README.md#oidf-certification)

Start with [the guides](https://gitlab.com/idfoundry/oid4vcgo-wallet-kotlin/-/tree/main/docs): getting started, receiving
credentials, presenting from a link, to Chrome and in person, handling
errors, going to production, and an integration checklist.

See also [OID4VCgo's mobile README](https://gitlab.com/idfoundry/oid4vcgo/-/tree/main/mobile),
for what each platform supports and the in-person guide, and
[the demo wallet app](https://gitlab.com/idfoundry/oid4vcgo/-/tree/main/mobile/android/DemoWallet),
a complete app on this library.

# Package dev.idfoundry.oid4vcwallet

The wallet ([Wallet], [WalletConfiguration]), its sessions ([Issuance],
[Presentation], [MdocPresentation], [ProximityPresentation]), the
reader ([ProximityReader]), the platform interfaces and their standard
implementations, and the results they return.
