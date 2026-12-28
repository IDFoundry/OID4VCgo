# OID4VCgo mobile

The gomobile boundary of OID4VCgo's mobile wallet SDK — see
[MOBILE.md](MOBILE.md) for the design and its phases. This is a
separate Go module (it needs `golang.org/x/mobile`).

- `mobile` (this directory): the Go package `gomobile bind` compiles.
- `ios/OID4VCWallet`: the Swift package wrapping the XCFramework, with
  its tests.
- `android/OID4VCWallet`: the Kotlin library wrapping the AAR, with its
  tests.

The API is described in [ABI.md](ABI.md). The HTTP protocol between a
wallet and a Wallet Provider built with `walletprovider` is described
in [WALLET_PROVIDER.md](WALLET_PROVIDER.md); the Kotlin and Swift
libraries' `HttpWalletProvider`s are clients of it.

The libraries' documentation, for app developers, is published with
each release:

- **Swift:** [the OID4VCWallet documentation](https://idfoundry.gitlab.io/oid4vcgo-wallet-swift/latest/documentation/oid4vcwallet/) — getting started,
  an article for each task, and the API reference.
- **Kotlin:** [the guides](https://gitlab.com/idfoundry/oid4vcgo-wallet-kotlin/-/tree/main/docs) and [the API reference](https://idfoundry.gitlab.io/oid4vcgo-wallet-kotlin/latest/).

## What each platform supports

| | Swift (iOS) | Kotlin (Android) |
|---|---|---|
| Issuance (`openid-credential-offer://` links) | ✓ | ✓ |
| Presentation (`openid4vp://` links) | ✓ | ✓ |
| OpenID4VP over the Digital Credentials API (`startDCAPIPresentation`, with `requireSignedDCAPIRequests`) | — Safari doesn't send it | ✓ Chrome, through Credential Manager |
| `org-iso-mdoc` over the Digital Credentials API (`startMdocPresentation`, `mdocCandidates`) | ✓ Safari, through a document provider extension | in the library, but Chrome sends OpenID4VP instead |
| In person, as the holder (`startProximityPresentation`) | ✓ | ✓ |
| In person, as the reader (`ProximityReader`) | ✓ | ✓ |
| In person by NFC tap, as the holder (`startNfcPresentation`, `startCombinedPresentation` for QR or NFC) | — | ✓ through an app's `NfcEngagementService` |
| In person by NFC tap, as the reader (`ProximityReader.startFromNfc`) | — | ✓ |
| Keys | `KeychainKeyStore` (Secure Enclave) | `AndroidKeystoreKeyStore` (StrongBox or TEE) |
| Credential store | `FileCredentialStore` | `FileCredentialStore` |
| Wallet Provider client (OID4VCgo's `walletprovider` protocol) | ✓ `HttpWalletProvider`, with App Attest | ✓ `HttpWalletProvider`, with Android Key Attestation |
| Certificate pinning for the SDK's requests (`tlsPins`) | ✓ | ✓ |
| Extra development CAs (`developmentRoots`) | ✓ | ✓ |
| Bluetooth permissions | asked by iOS on first use | `ProximityPermissions`, for the app to request |

The Swift library runs on iOS 15 and macOS 13 and later. Presenting to
Safari's Digital Credentials API needs iOS 26. `ProximityTimeouts`
takes its timeouts two ways:

| iOS | `ProximityTimeouts` |
|---|---|
| 15 and later | `TimeInterval` seconds: `ProximityTimeouts(connectSeconds:requestSeconds:idleSeconds:)`, and the `connectSeconds`, `requestSeconds` and `idleSeconds` properties |
| 16 and later | also `Duration`s: `ProximityTimeouts(connect:request:idle:)`, and the `connect`, `request` and `idle` properties |

The Kotlin library runs on Android 8 (API 26) and later. What its keys
guarantee depends on the API level:

| Android | Holder keys | Every key, and the credential store's | Where keys are made |
|---|---|---|---|
| 11 and later (API 30+) | can require biometrics or the screen lock for each use (`holderUserAuthentication`, the default) | work only while the device is unlocked | StrongBox where the device has it, else the TEE |
| 9 and 10 (API 28–29) | can't require the holder: set `holderUserAuthentication` false, which a key store with it true refuses, and authenticate the holder in the app before presenting | work only while the device is unlocked | StrongBox or the TEE |
| 8 (API 26–27) | as API 28–29 | work while the device is locked, once it was unlocked after boot (as `FileCredentialStore`'s `AFTER_FIRST_UNLOCK`) | the TEE; `StrongBox.REQUIRED` fails |

`BiometricPromptAuthenticator` is API 30's, like the per-use holder keys
it serves. Key attestation on API 26–27 can be software-backed on some
devices; the Wallet Provider decides whether to accept it.

The demo apps show each platform's integration with the browser: the
iOS document provider extension, and the Android Credential Manager
provider activity.

## In-person presentation

ISO/IEC 18013-5 device retrieval over BLE. The libraries carry the BLE
GATT transport: an app shows or scans a QR code and follows a session's
states; it never sees GATT.

On Android, an NFC tap can engage instead of the QR code, or alongside
it, with static or negotiated handover, and the data can then go over
BLE or stay on NFC. The holder answers taps through a subclass of the
library's `NfcEngagementService` that the app declares; the reader
passes the tag from Android's reader mode to `startFromNfc`. The
sessions have the same states as QR ones. [Presenting in person](android/docs/PresentingInPerson.md)
has the setup, the lifecycle and the routing rules.

- **The holder:** `wallet.startProximityPresentation()` returns a
  session whose `qrCode` the app shows. It offers both BLE modes by
  default (`modes`): it advertises (mdoc peripheral server mode) and
  scans for the reader (mdoc central client mode, checking the reader's
  Ident) until a reader connects either way. It then reports
  `requestReceived` with the reader's identity (`trusted` under
  `mdocReaderRoots`, `untrusted`, or `unauthenticated` if unsigned,
  with its certificate chain; a request with a reader signature that
  doesn't verify ends the session instead; in Swift also `certificates`,
  each certificate's fields, which iOS has no API to read) and the requested
  documents with the held mdocs that match, and, from a second-edition
  reader, `requestInfo`: its use cases, each with a mandatory flag,
  document sets and purpose hints, and `signed`, whether a verified
  whole-request signature covers them (null/nil when the reader sent
  none). `signed` isn't trust, which is the reader's status, and
  neither proves a purpose. The app asks the holder,
  then calls `respond(document:credentialID:elements:)` or `decline()`.
  `presented(linkable:)` says whether the copy shown had been seen by
  another Verifier. `requireTrustedMdocReader` ends a session from an
  unrecognized reader before anything is shown.
- **The reader:** `ProximityReader(configuration:keyStore:)`, with the
  IACAs whose mdocs it accepts and, to sign its requests, its key and
  certificate chain (with the reader authentication extended key
  usage, 1.0.18013.5.1.6). `start` takes the holder's QR code, the
  doctype and the elements to ask for, or several documents at once (a
  `DocumentRequest` each, at most eight), of which the holder may answer
  any. It connects in whichever mode
  the holder offers, preferring central client mode (`mode` says
  which), and ends in
  `verified` with the issuer-verified elements (each document's, for
  several), or another final state.
- **States** are an `AsyncStream` (`states`) in Swift and a `StateFlow`
  (`state`) in Kotlin; `isFinal` says when a session is over, and
  `cancel()` ends one.
- **Timeouts** (`ProximityTimeouts`): by default 60 s for the other
  device to connect, 30 s for the request, and 300 s for the holder to
  decide or the answer to arrive. In Swift, give them as `TimeInterval`
  seconds (iOS 15 and later) or `Duration`s (iOS 16 and later).
- **Bluetooth failures** are `ProximityError` (Swift) or
  `ProximityException` (Kotlin): Bluetooth off or not allowed, a
  timeout, or a lost connection, each with a sentence to show.
  Protocol failures are `WalletError`/`WalletException`.
- **iOS:** the app's Info.plist needs `NSBluetoothAlwaysUsageDescription`.
- **Android:** the library's manifest adds the Bluetooth permissions
  (up to Android 11, `BLUETOOTH`, `BLUETOOTH_ADMIN` and
  `ACCESS_FINE_LOCATION`, which a reader needs for scan results; from
  Android 12, `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT` and
  `BLUETOOTH_SCAN` with `neverForLocation`). Request
  `ProximityPermissions.holder` (or `.holder(modes)`) or `.reader`
  before starting a session; without them it throws
  `ProximityException` (`PermissionMissing`). A holder in central
  client mode scans, so it needs `BLUETOOTH_SCAN` (location up to
  Android 11) as a reader does.
- **Keep the app in the foreground** during a session: neither library
  declares Bluetooth background modes or keeps a session through the
  app being suspended.
- **Not supported:** the L2CAP transport, NFC on iOS, and more than
  one request per session.

Build the XCFramework (Xcode and Go needed; gomobile and gobind are the
versions `go.mod` pins). The Swift tests need the test build, which adds
an in-process test issuer and Verifier (`TestEnv`) a shipped framework
must not have:

```sh
./build-xcframework.sh -tags mobiletest   # → build/test/Mobile.xcframework
./build-xcframework.sh                    # → build/release/Mobile.xcframework, the one an app ships
cd ios/OID4VCWallet
OID4VC_TEST_FRAMEWORK=1 swift test        # macOS slice, against the test build
OID4VC_TEST_FRAMEWORK=1 xcodebuild test -scheme OID4VCWallet -destination 'platform=iOS Simulator,name=iPhone 16'
```

The package links the release build unless `OID4VC_TEST_FRAMEWORK=1`
is set, and `OID4VC.isTestBuild` says which one an app has.

## Android

Build the AAR (Go and the Android SDK with an NDK needed, `ANDROID_HOME`
set or the SDK in its default place), then the Kotlin library. Its tests
are instrumented: they need the test build, and an emulator or device
attached:

```sh
./build-aar.sh -tags mobiletest   # → build/test/mobile.aar
./build-aar.sh                    # → build/release/mobile.aar, the one an app ships
cd android
./gradlew :OID4VCWallet:connectedDebugAndroidTest -Poid4vc.testFramework=true
./gradlew :OID4VCWallet:assembleRelease   # against the release build
```

The library links the release build unless `-Poid4vc.testFramework=true`,
and `OID4VC.isTestBuild` says which one an app has.

Both AAR builds explicitly link with 16 KB ELF page alignment, including
when using an older NDK. Apps must also package native libraries with
16 KB ZIP alignment (AGP 8.5.1 or later). Check the final APK with
`zipalign -c -P 16 4 app.apk` and inspect every arm64-v8a/x86_64 library's
LOAD segments with the NDK's `llvm-objdump -p`: alignment must be at least
`2**14`. See Android's [16 KB page-size guide](https://developer.android.com/guide/practices/page-sizes).
This preserves the gomobile ABI and the demo app's reader configuration
and trust policy.

## Publishing the Kotlin library

App developers add `dev.idfoundry:oid4vcwallet` from the Maven registry
of [oid4vcgo-wallet-kotlin](https://gitlab.com/idfoundry/oid4vcgo-wallet-kotlin),
which has the releases after 0.49.0; its POM brings the libraries it
uses:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://gitlab.com/api/v4/groups/idfoundry/-/packages/maven") {
            content { includeGroup("dev.idfoundry") }
        }
    }
}

// app/build.gradle.kts
dependencies {
    implementation("dev.idfoundry:oid4vcwallet:<version>")
}
```

Or they take `oid4vcwallet-<version>.aar` from a release (every release
has it) into their app module's `libs/`, with the libraries it uses, at
the versions that repository's README lists:

```kotlin
dependencies {
    implementation(files("libs/oid4vcwallet-<version>.aar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:…")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:…")
    implementation("androidx.annotation:annotation:…")
    implementation("androidx.credentials:credentials:…")
    implementation("androidx.credentials.registry:registry-provider:…")
    implementation("androidx.credentials.registry:registry-provider-play-services:…")
    implementation("androidx.credentials.registry:registry-digitalcredentials-openid:…")
    implementation("androidx.credentials.registry:registry-digitalcredentials-mdoc:…")
    implementation("androidx.credentials.registry:registry-digitalcredentials-sdjwtvc:…")
}
```

Releases up to 0.48.0 were published to
[OID4VCgo-wallet-kotlin on GitHub](https://github.com/IDFoundry/OID4VCgo-wallet-kotlin)
by the `wallet-kotlin-release` workflow.

To publish a version, run the GitLab pipeline on `main` with the
version, the Swift package's, so a Kotlin release goes with a Swift
release from the same commit:

```sh
glab ci run -b main --variables SCHEDULE:wallet-kotlin-release --variables WALLET_KOTLIN_VERSION:1.2.3
```

Each version must be greater than the previous release's.

`mobile-ios`, `mobile-android` and `mobile-android-api26` test the
release commit in the Kotlin release pipeline.
`wallet-kotlin-release-build` runs on a fresh hosted Linux runner, with
fresh caches and without credentials. It runs
`android/package-kotlin-release.sh` (with `OID4VC_WALLET_HOST=gitlab`),
which:
1. builds the release AAR, and the library's AAR and sources jar
2. builds an app on the AAR as the README says: the file, and the
   libraries the library's POM names; and the same app on the Maven
   package (the AAR, the sources jar, the POM and the Gradle module
   metadata, which the build job keeps for the publish job), from a
   local Maven repository
3. mirrors the sources, the guides and the `LICENSE` into the package
   repository, and writes its README with those libraries: edit the
   README in the script, not in the package repository

`wallet-kotlin-release-rebuild` then builds the Go library (the gomobile
AAR) a second time, on another hosted runner, from a checkout and caches
of its own, and compares the two builds file for file
([Rebuild the Go library](#rebuild-the-go-library)).

`wallet-kotlin-release-publish` requires the build, the second build to
match it, the three native
checks above and both native ProtocolSoup jobs to pass on the release commit.
It waits for approval in the `mobile-release` environment, whose
`WALLET_KOTLIN_TOKEN` (the package repository's project access token)
only it sees. It checks the staged files against the build, signs the
AAR, the sources jar, the Maven package's POM and Gradle module
metadata, the inventory and their `SHA256SUMS` with Sigstore (keyless,
as this pipeline on `main`) and verifies the signatures, and commits
the files to the package repository. It checks the Maven package is the
signed AAR, sources jar, POM and module metadata and nothing else,
uploads it to the package repository's Maven registry (which refuses to
replace a file), and downloads it back, as an app's build does, from
the group's Maven endpoint. Then it uploads the signed files,
`SHA256SUMS` and the Sigstore bundles to the generic package
registry, creates the tagged release linking them, and checks that the
published files are the ones it built. CI runs the same script on every
change, without publishing.

### Verify a published Swift or Kotlin SDK

Select the SDK version and its expected full OID4VCgo source commit from
the release you intend to deploy. Download the archive, its CycloneDX
inventory (`.cdx.json`) and both Sigstore bundles (`.sigstore.json`) into
one directory. With cosign and Python 3 installed, run the verifier
from a trusted OID4VCgo checkout. For example, for SDK 0.50.0:

```sh
python3 .gitlab/scripts/wallet-inventory.py downloads/Mobile.xcframework.zip 0.50.0 --verify-release swift --source-commit "$EXPECTED_COMMIT"
python3 .gitlab/scripts/wallet-inventory.py downloads/oid4vcwallet-0.50.0.aar 0.50.0 --verify-release kotlin --source-commit "$EXPECTED_COMMIT"
```

The verifier authenticates both files under the GitLab source project's
main-branch CI identity, then checks the archive's SHA-256, SDK name,
version, platform targets and source commit against the signed inventory.

The library's API reference is built with Dokka
(`./gradlew :OID4VCWallet:dokkaGenerate`, into
`OID4VCWallet/build/dokka/html`), from its KDoc and
`OID4VCWallet/Module.md`, its front page. The guides are Markdown in
`android/docs/`, which the release copies into the package repository's
`docs/`. `android/check-docs.sh` builds the reference, failing on any
Dokka warning (an undocumented public declaration included), and
compiles each guide's `kotlin` code blocks against the library; CI runs
it. The publish job pushes the reference to the package repository's
`pages` branch, under `public/`, the version and `latest/`
(`android/docs-site.sh` lays it out), with `pages-ci.yml` as that
branch's pipeline, which deploys it to
[GitLab Pages](https://idfoundry.gitlab.io/oid4vcgo-wallet-kotlin/). The
README links the version's. `WALLET_KOTLIN_DOCS_ONLY:1` selects
`wallet-kotlin-release-docs` to repair the latest release's documentation.
`WALLET_KOTLIN_DRY_RUN:1` rehearses the release as for Swift (below).

The library is compiled for Kotlin 2.2 (language and API version, and
its standard library), so an app on AGP 9's own Kotlin can use it.

Versions and compatibility: the wrapper's release version, not the
gomobile ABI number, says what it carries. Optional JSON members are
added within an ABI (ABI.md), so two wrappers on ABI 15 can differ:
`requestInfo` on `ProximityPresentation.Request` is one such addition.
It also changed that public data class's constructor and generated
methods, so Kotlin code compiled against a release before it must be
rebuilt, though calls passing `reader` and `documents` compile as they
are; each release's notes say when a rebuild is needed.

### Rebuild the Go library

The Go library in a release (the gomobile AAR inside the Kotlin
library, and the Swift package's `Mobile.xcframework`) is the same bytes
from any build of its source commit with the same toolchain. The build
scripts remove what would otherwise differ from one build to the next:

- gomobile records the checkout's absolute path in the library, so
  `build-aar.sh` and `build-xcframework.sh` build through the path
  `OID4VC_SOURCE_ROOT` names when it is set (a symbolic link to the
  checkout; `source-root.sh`). The release jobs set it to
  `/tmp/oid4vcgo-source`. One build at a time can use a path.
- gomobile gives each framework the build's time as its version:
  `build-xcframework.sh` writes the commit's time instead.
- Apple's `ar` gives each static library's index the build's time, which
  Go's build ID then carries too: `build-xcframework.sh` builds with
  `ZERO_AR_DATE` set.
- The XCFramework's manifest lists its frameworks in the order their
  builds finished: `build-xcframework.sh` sorts them.

`build-listing.sh android` and `build-listing.sh apple` list what a
build holds: each file's SHA-256, whether it is executable, and its
path. Each release pipeline builds twice, on two hosted runners, and
publishes only when the two listings are equal; the
`wallet-kotlin-release-rebuild` and `wallet-swift-release-rebuild` job
logs show the release's listing. That shows the build doesn't depend on
the machine it ran on, and catches one machine's build being altered. It
doesn't check the toolchain, which both builds download from the same
places against the same checksums.

To compare a build of your own, check out the release's source commit
and use the release jobs' toolchain (`.gitlab-ci.yml`: Go from
`mobile/go.mod`, and on Linux for Android the pinned JDK and the SDK
packages `.gitlab/scripts/android-sdk.sh` installs, the NDK among them,
or the pinned Xcode for Apple, which a release's inventory records as
`oid4vcgo:xcode.version`):

```sh
OID4VC_SOURCE_ROOT=/tmp/oid4vcgo-source ./build-xcframework.sh
./build-listing.sh apple > mine.txt
ditto -x -k Mobile.xcframework.zip published
./build-listing.sh apple published/Mobile.xcframework > theirs.txt
diff mine.txt theirs.txt
```

Another Xcode, NDK or JDK compiles the C and Java parts differently, so
their files then differ. The Apple libraries also record the numeric
user and group that built them: 501 and 20 on the hosted runners, a
Mac's first user.

## Publishing the Swift package

Integrators add the package from
[oid4vcgo-wallet-swift](https://gitlab.com/idfoundry/oid4vcgo-wallet-swift),
which SwiftPM can fetch:

```swift
.package(url: "https://gitlab.com/idfoundry/oid4vcgo-wallet-swift", from: "<version>")
```

Releases up to 0.48.0 were published to
[OID4VCgo-wallet-swift on GitHub](https://github.com/IDFoundry/OID4VCgo-wallet-swift)
by the `wallet-swift-release` workflow.

To publish a version, run the GitLab pipeline on `main` with the
version (`1.2.3`, versioned apart from the Go module):

```sh
glab ci run -b main --variables SCHEDULE:wallet-swift-release --variables WALLET_SWIFT_VERSION:1.2.3
```

Each version must be greater than the previous release's.

`wallet-swift-release-build` runs on a hosted macOS runner, without
credentials. It runs `mobile-ios`'s checks on the release commit, then
`ios/package-swift-release.sh` (with `OID4VC_WALLET_HOST=gitlab`), which:
1. builds the release framework and zips it as the release asset
2. copies `ios/OID4VCWallet/Sources` and the `LICENSE` across
3. builds the package against the zipped framework, for macOS and the
   iOS Simulator, with `ios/ReadmeExample.swift` as a target of its own
4. writes a `Package.swift` naming the asset, in the package
   repository's generic package registry, by URL and checksum, and the
   README, whose example is `ios/ReadmeExample.swift`: edit the README
   there, not in the package repository

`wallet-swift-release-rebuild` then builds the framework a second time,
on another hosted runner, from a checkout and caches of its own, and
compares it file for file with the framework in the release's zip
([Rebuild the Go library](#rebuild-the-go-library)).

`wallet-swift-release-publish` requires the build (which runs the iOS
checks), the second build to match it, both Android test jobs and both
native ProtocolSoup jobs to pass on the release commit. It
waits for approval in the `mobile-release` environment, whose
`WALLET_SWIFT_TOKEN` (the package
repository's project access token) only it sees. It checks the staged
files against the build, signs the framework, its inventory and their
`SHA256SUMS` with Sigstore (keyless, as this pipeline on `main`) and
verifies the signatures, and commits the package to the package
repository. It uploads the framework, the inventory, `SHA256SUMS` and
the Sigstore bundles to the generic package registry,
which refuses to replace a published file, creates the tagged release
linking them, and checks that the published files are the ones it
built. CI runs the same script on every change, without publishing.

The package's documentation is a DocC catalog,
`ios/OID4VCWallet/Sources/OID4VCWallet/OID4VCWallet.docc`, so it ships
with the sources. `ios/check-docs.sh` builds it, failing on any DocC
warning, and compiles each article's `swift` code blocks against the
package; CI runs it. The publish job then pushes the documentation to
the package repository's `pages` branch, under `public/`, the version
and `latest/` (`ios/docs-site.sh` lays it out), with
`pages-ci.yml` as that branch's pipeline, which deploys it to
[GitLab Pages](https://idfoundry.gitlab.io/oid4vcgo-wallet-swift/). The
generated README links the version's. If publishing the documentation
fails after the release is made, run the pipeline again with the same
version and `--variables WALLET_SWIFT_DOCS_ONLY:1`: it builds and
publishes only the latest release's documentation, from the commit that
release was built from. The `wallet-swift-release-docs` job handles this
repair. `--variables WALLET_SWIFT_DRY_RUN:1` rehearses a
release: it signs, and pushes the package and the documentation to
throwaway branches it deletes, but uploads and releases nothing.

In GitLab, `mobile-release` is a protected environment that only the
maintainer deploys to, with their approval, and `WALLET_SWIFT_TOKEN` and
`WALLET_KOTLIN_TOKEN` are hidden, protected variables scoped to it.
Each package repository's `main` and `pages` branches, and its tags,
take pushes from its token's bot user alone.

On GitHub, the Kotlin library's and the Swift package's workflows
released from `main`, up to 0.48.0. Before packaging a binary, it requires
successful `mobile-ios`, `mobile-android` and `mobile-android-api26` jobs
from CI on the release commit or its merged PR with the same tested Git tree.
Rerun CI on that commit if the required evidence is missing or a job failed.

Each build runs with fresh Go caches, verifies the root and mobile modules
and, on Android, uses a fresh Gradle home. The publishing job runs on a
separate runner in the `mobile-release` environment. It verifies the build
artifact’s digest, signs the assets and verifies the platform-specific
workflow on `refs/heads/main` before creating a release. The build job has
read permissions and no publishing or signing credentials.

In the repository’s settings (Environments → mobile-release), give the
environment required reviewers, limit its deployment
branches to `main`, and keep `WALLET_SWIFT_TOKEN` and
`WALLET_KOTLIN_TOKEN` as its secrets rather than the repository's, so a
release waits for approval and no other workflow can read the tokens.

## Go tests

The Go package's own tests run anywhere: `go test -tags mobiletest ./...`
for the end-to-end session tests too.
