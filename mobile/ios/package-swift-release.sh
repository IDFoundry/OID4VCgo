#!/bin/sh
# Lays out a release of the OID4VCWallet Swift package for its package
# repository, which SwiftPM fetches it from: builds the release XCFramework (never the mobiletest build),
# zips it as the release asset, and writes the package's sources, its
# README and a Package.swift naming that asset by URL and checksum.
# Before writing the URL manifest, it builds the package against the
# zipped framework for macOS and the iOS Simulator, with the README's
# example (ReadmeExample.swift) as a target of its own, so the example
# compiles against the release.
#
#   ./package-swift-release.sh VERSION PACKAGE_DIR ASSET_DIR
#
# VERSION is the Swift package's own version (1.2.3, no "v"), which the
# release is tagged with; PACKAGE_DIR is a checkout of the package
# repository; Mobile.xcframework.zip is written to ASSET_DIR.
# SKIP_FRAMEWORK_BUILD=1 reuses an existing build/release framework.
#
# OID4VC_WALLET_HOST says where the release is published, which sets the
# links the package carries: github (the default:
# github.com/IDFoundry/OID4VCgo-wallet-swift, its framework a release
# asset, its documentation on GitHub Pages) or gitlab
# (gitlab.com/idfoundry/oid4vcgo-wallet-swift, its framework in the
# project's generic package registry, its documentation on GitLab Pages).
# OID4VC_WALLET_SWIFT_REPO (owner/name) and, for gitlab,
# OID4VC_WALLET_SWIFT_PROJECT_ID override the repository.
set -eu
[ $# -eq 3 ] || { echo "usage: $0 VERSION PACKAGE_DIR ASSET_DIR" >&2; exit 2; }
VERSION="$1"
PKG="$(cd "$2" && pwd)"
mkdir -p "$3"
ASSETS="$(cd "$3" && pwd)"
echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || { echo "not a version: $VERSION" >&2; exit 2; }
case "${OID4VC_WALLET_HOST:-github}" in
github)
    REPO="${OID4VC_WALLET_SWIFT_REPO:-IDFoundry/OID4VCgo-wallet-swift}"
    SOURCE=https://github.com/IDFoundry/OID4VCgo
    TREE="$SOURCE/tree/main"
    BLOB="$SOURCE/blob/main"
    SECURITY="$SOURCE/security/policy"
    PACKAGE="https://github.com/$REPO"
    RELEASES="$PACKAGE/releases"
    BINARY="https://github.com/$REPO/releases/download/$VERSION/Mobile.xcframework.zip"
    DOCS="https://$(echo "${REPO%%/*}" | tr '[:upper:]' '[:lower:]').github.io/${REPO#*/}/$VERSION/documentation/oid4vcwallet/"
    VERIFY="run \`gh attestation verify Mobile.xcframework.zip --repo IDFoundry/OID4VCgo --signer-workflow IDFoundry/OID4VCgo/.github/workflows/wallet-swift-release.yml --source-ref refs/heads/main --deny-self-hosted-runners\`."
    ;;
gitlab)
    REPO="${OID4VC_WALLET_SWIFT_REPO:-idfoundry/oid4vcgo-wallet-swift}"
    PROJECT_ID="${OID4VC_WALLET_SWIFT_PROJECT_ID:-90042292}"
    SOURCE=https://gitlab.com/idfoundry/oid4vcgo
    TREE="$SOURCE/-/tree/main"
    BLOB="$SOURCE/-/blob/main"
    SECURITY="$BLOB/SECURITY.md"
    PACKAGE="https://gitlab.com/$REPO"
    RELEASES="$PACKAGE/-/releases"
    BINARY="https://gitlab.com/api/v4/projects/$PROJECT_ID/packages/generic/OID4VCWallet/$VERSION/Mobile.xcframework.zip"
    DOCS="https://${REPO%%/*}.gitlab.io/${REPO#*/}/$VERSION/documentation/oid4vcwallet/"
    VERIFY="download its Sigstore bundle, \`Mobile.xcframework.zip.sigstore.json\`, from the release and run \`cosign verify-blob --bundle Mobile.xcframework.zip.sigstore.json --certificate-identity https://gitlab.com/idfoundry/oid4vcgo//.gitlab-ci.yml@refs/heads/main --certificate-oidc-issuer https://gitlab.com Mobile.xcframework.zip\`. The signed CycloneDX inventory \`Mobile.xcframework.zip.cdx.json\` records the archive digest, toolchain and selected Go modules. Check both signatures, the SDK version, platform and intended source commit with the [release verifier]($BLOB/mobile/README.md#verify-a-published-swift-or-kotlin-sdk)."
    ;;
*) echo "OID4VC_WALLET_HOST is github or gitlab, not $OID4VC_WALLET_HOST" >&2; exit 2 ;;
esac
NAME="${REPO#*/}"
cd "$(dirname "$0")"
HERE="$PWD"

if [ "${SKIP_FRAMEWORK_BUILD:-}" != 1 ]; then
    ../build-xcframework.sh
fi
FRAMEWORK=../build/release/Mobile.xcframework
[ -d "$FRAMEWORK" ] || { echo "no $FRAMEWORK" >&2; exit 1; }
# Never publish the test build, whatever the directory holds: it carries
# an in-process test issuer and Verifier (TestEnv).
if grep -rqs MobileTestEnv "$FRAMEWORK"; then
    echo "$FRAMEWORK is the mobiletest build: rebuild it without SKIP_FRAMEWORK_BUILD" >&2
    exit 1
fi
# Nor one without its privacy manifest, in every framework. The
# package's own declares the same: Mobile is a static archive, linked
# into each target that uses the package, an app extension too, which
# gets the package's resource bundle but not Mobile.framework's.
cmp -s PrivacyInfo.xcprivacy OID4VCWallet/Sources/OID4VCWallet/PrivacyInfo.xcprivacy || {
    echo "OID4VCWallet/Sources/OID4VCWallet/PrivacyInfo.xcprivacy differs from PrivacyInfo.xcprivacy" >&2
    exit 1
}
for fw in "$FRAMEWORK"/*/Mobile.framework; do
    if ! cmp -s PrivacyInfo.xcprivacy "$fw/PrivacyInfo.xcprivacy" && ! cmp -s PrivacyInfo.xcprivacy "$fw/Versions/A/Resources/PrivacyInfo.xcprivacy"; then
        echo "$fw has no current PrivacyInfo.xcprivacy: rebuild it without SKIP_FRAMEWORK_BUILD" >&2
        exit 1
    fi
done

ZIP="$ASSETS/Mobile.xcframework.zip"
rm -f "$ZIP"
(cd "$(dirname "$FRAMEWORK")" && ditto -c -k --sequesterRsrc --keepParent Mobile.xcframework "$ZIP")
CHECKSUM="$(swift package compute-checksum "$ZIP")"

rm -rf "$PKG/Sources"
mkdir -p "$PKG/Sources"
cp -R OID4VCWallet/Sources/OID4VCWallet "$PKG/Sources/OID4VCWallet"
cp ../../LICENSE "$PKG/LICENSE"

manifest() { # $1: the binary target's source; $2: any further targets
    cat <<MANIFEST
// swift-tools-version:6.0
// Generated by OID4VCgo's mobile/ios/package-swift-release.sh: edit it
// there. Mobile.xcframework is OID4VCgo's Go wallet (the Go "mobile"
// package), built with gomobile; OID4VCWallet is its Swift API.
import PackageDescription

let package = Package(
    name: "OID4VCWallet",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [.library(name: "OID4VCWallet", targets: ["OID4VCWallet"])],
    targets: [
        $1,
        .target(name: "OID4VCWallet", dependencies: ["Mobile"], resources: [.copy("PrivacyInfo.xcprivacy")]),${2:-}
    ]
)
MANIFEST
}

# Build the package as published, against the zipped framework.
CHECK="$(mktemp -d)"
trap 'rm -rf "$CHECK"' EXIT
cp -R "$PKG/Sources" "$CHECK/"
mkdir "$CHECK/Sources/ReadmeExample"
cp ReadmeExample.swift "$CHECK/Sources/ReadmeExample/"
(cd "$CHECK" && ditto -x -k "$ZIP" .)
manifest '.binaryTarget(name: "Mobile", path: "Mobile.xcframework")' '
        .target(name: "ReadmeExample", dependencies: ["OID4VCWallet"]),' > "$CHECK/Package.swift"
(cd "$CHECK" && swift build -q)
(cd "$CHECK" && xcodebuild build -scheme OID4VCWallet -destination 'generic/platform=iOS Simulator' -quiet)

manifest ".binaryTarget(name: \"Mobile\", url: \"$BINARY\", checksum: \"$CHECKSUM\")" > "$PKG/Package.swift"
readme() {
    sed -e "s/@VERSION@/$VERSION/g" -e "s|@DOCS@|$DOCS|g" -e "s|@NAME@|$NAME|g" -e "s|@PACKAGE@|$PACKAGE|g" \
        -e "s|@RELEASES@|$RELEASES|g" -e "s|@SOURCE@|$SOURCE|g" -e "s|@TREE@|$TREE|g" -e "s|@BLOB@|$BLOB|g" \
        -e "s|@SECURITY@|$SECURITY|g" -e "s|@VERIFY@|$VERIFY|g"
}
{
    readme <<'README'
# @NAME@

`OID4VCWallet`: the Swift package of [OID4VCgo](@SOURCE@)'s
mobile wallet, for iOS 15+ and macOS 13+. It receives credentials over
OpenID4VCI 1.0 and presents them over OpenID4VP 1.0, under HAIP 1.0, with
SD-JWT VC and ISO mdoc credentials. The OID4VCgo 0.12.0 Go wallet
harnesses are OpenID Certified for those roles over links at development assurance.
[Certification scope](@BLOB@/conformance/README.md#oidf-certification)

The Swift wallet also presents an mdoc to Safari's Digital Credentials API
(`org-iso-mdoc`, from an iOS document provider extension), and in person
over Bluetooth (ISO/IEC 18013-5), as the holder or as the reader,
engaged by a QR code. NFC engagement is in the Kotlin library only:
an iOS wallet can't answer an NFC tap here.

The protocols run in OID4VCgo's Go code, compiled with gomobile into the
`Mobile` XCFramework this package links. Your app owns the keys, the
storage and the UI:
- **Keys:** `KeychainKeyStore` keeps them in the Secure Enclave. Holder
  keys can require Face ID for each use.
- **Storage:** `FileCredentialStore` uses complete file protection and
  is excluded from backup. Its writes lock a file in its directory, so
  an app and its extension can share one in an App Group.
- **Wallet Provider:** your backend attests the wallet, for issuers
  that ask for attestations, as HAIP issuers do. `HttpWalletProvider`
  is the client of one built on OID4VCgo's `walletprovider`, with App
  Attest evidence; for another backend you implement `WalletProvider`,
  making the checks the Getting started article lists. Pass `nil` for
  issuers that don't ask. Issuance follows each issuer's metadata, or
  with `issuance: .init(profile: .haip)` refuses issuers outside HAIP.

## Install

```swift
.package(url: "@PACKAGE@", from: "@VERSION@")
```

Then, in your app's Info.plist and capabilities:
- `NSFaceIDUsageDescription`, as holder keys ask for Face ID at each
  use; without it, iOS asks for the passcode instead.
- A URL type (`CFBundleURLTypes`) for your redirect URI's private-use
  scheme (`com.example.wallet`), registered with issuers, and for the
  `openid-credential-offer`, `haip-vci`, `openid4vp` and `haip-vp` schemes your app opens.
- The App Attest capability, for `HttpWalletProvider`.
- `NSBluetoothAlwaysUsageDescription`, for in-person presentation.

To verify the downloaded framework, @VERIFY@

## Use

```swift
README
    cat ReadmeExample.swift
    readme <<'README'
```

Errors are `WalletError`s. Each has:
- a stable `code`
- the remote party's own OAuth code in `protocolError`, for example
  `invalid_grant` for a wrong PIN
- `isRetryable`
- a `localizedDescription` you can show the holder

## Compatibility

This package's version, not the Go side's ABI number, says what it
carries: additions to the Go side's JSON results come within one ABI.
In-person requests carry `ProximityPresentation.Request.requestInfo`,
a second-edition reader's use cases and purpose hints, with `signed`
(whether a verified whole-request signature covers them, apart from
whether the reader is trusted), or `nil`. It is a new stored property;
`Request`'s initializer stays internal, so code using it compiles as
before. Rebuild against each release's framework, as always. The
Kotlin library of the same version comes from the same commit.

## Documentation

- [The OID4VCWallet documentation](@DOCS@): getting started, an article
  for each task, and the API reference.
- [The integration checklist](@DOCS@integrationchecklist): every step
  and rule in order, each with how to check it.
- What's new: each [release](@RELEASES@)'s notes.
- [OID4VCgo's `mobile/`](@TREE@/mobile):
  what each platform supports, in-person presentation, the Go side and
  its [ABI](@BLOB@/mobile/ABI.md).
- [`mobile/MOBILE.md`](@BLOB@/mobile/MOBILE.md):
  the design.
- [The demo wallet app](@TREE@/mobile/ios/DemoWallet):
  a complete app on this package, including the document provider.

## For coding assistants

Integrating this package for someone? Follow
[the integration checklist](@DOCS@integrationchecklist), and read the
documentation's Getting started article, then the article for each
feature, before writing code. Use only the public API those name: never the `Mobile` framework's
generated types directly, and don't reimplement the protocols or the
Bluetooth transport the package carries. In person, this package
engages by QR code only: don't add NFC around it. Match the version of
the documentation you read to the package version you depend on.

## Contributing

This repository is generated: OID4VCgo's `wallet-swift-release`
workflow publishes every release here from
[`mobile/ios`](@TREE@/mobile/ios),
README included. Issues and pull requests belong in
[OID4VCgo](@SOURCE@).

Report vulnerabilities privately through the [OID4VCgo security policy](@SECURITY@).

## License

MIT. See [LICENSE](LICENSE).
README
} > "$PKG/README.md"
cd "$HERE/.."
echo "OID4VCWallet $VERSION: ABI $(sed -n 's/^const ABIVersion = //p' mobile.go), Mobile.xcframework.zip $CHECKSUM"
