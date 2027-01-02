#!/bin/sh
# Lays out a release of the OID4VCWallet Kotlin library for its package
# repository, whose releases carry it: builds the release AAR (never the
# mobiletest build), packages the library — the AAR with the Kotlin API
# and the Go library, and its sources jar, with the Maven package's POM
# and Gradle module metadata where there's a Maven registry — into
# ASSET_DIR for the release, and mirrors the
# Kotlin sources and writes the README into the checkout. Before that it
# builds an app on the AAR as the README tells app developers to: the
# file, and the dependencies it lists.
#
#   ./package-kotlin-release.sh VERSION PACKAGE_DIR ASSET_DIR
#
# VERSION is the release's (1.2.3, no "v"): the Swift package's, from the
# same commit. PACKAGE_DIR is a checkout of the package repository.
# SKIP_AAR_BUILD=1 reuses an existing build/release AAR. MAVEN_DIR, when
# set, receives the Maven package's files (the AAR, its sources jar, POM
# and Gradle module metadata) for the publish job to upload.
#
# OID4VC_WALLET_HOST says where the release is published, which sets the
# links the package carries: github (the default:
# github.com/IDFoundry/OID4VCgo-wallet-kotlin, its files release assets
# with build provenance, its API reference on GitHub Pages) or gitlab
# (gitlab.com/idfoundry/oid4vcgo-wallet-kotlin, its files in the
# project's generic package registry with Sigstore bundles, the library
# in its Maven registry too, its API reference on GitLab Pages).
# OID4VC_WALLET_KOTLIN_REPO (owner/name) overrides the repository.
set -eu
[ $# -eq 3 ] || { echo "usage: $0 VERSION PACKAGE_DIR ASSET_DIR" >&2; exit 2; }
VERSION="$1"
PKG="$(cd "$2" && pwd)"
mkdir -p "$3"
ASSETS="$(cd "$3" && pwd)"
echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || { echo "not a version: $VERSION" >&2; exit 2; }
case "${OID4VC_WALLET_HOST:-github}" in
github)
	REPO="${OID4VC_WALLET_KOTLIN_REPO:-IDFoundry/OID4VCgo-wallet-kotlin}"
	SOURCE=https://github.com/IDFoundry/OID4VCgo
	MAVEN_REPO=
	TREE="$SOURCE/tree/main"
	BLOB="$SOURCE/blob/main"
	SECURITY="$SOURCE/security/policy"
	RELEASES="https://github.com/$REPO/releases"
	RELEASE="$RELEASES/tag/$VERSION"
	DOCS="https://$(echo "${REPO%%/*}" | tr '[:upper:]' '[:lower:]').github.io/${REPO#*/}/$VERSION/"
	VERIFY="its provenance with the GitHub CLI:
\`gh attestation verify oid4vcwallet-$VERSION.aar --repo IDFoundry/OID4VCgo --signer-workflow IDFoundry/OID4VCgo/.github/workflows/wallet-kotlin-release.yml --source-ref refs/heads/main --deny-self-hosted-runners\`."
	PUBLISHER="workflow publishes"
	;;
gitlab)
	REPO="${OID4VC_WALLET_KOTLIN_REPO:-idfoundry/oid4vcgo-wallet-kotlin}"
	SOURCE=https://gitlab.com/idfoundry/oid4vcgo
	TREE="$SOURCE/-/tree/main"
	BLOB="$SOURCE/-/blob/main"
	SECURITY="$BLOB/SECURITY.md"
	RELEASES="https://gitlab.com/$REPO/-/releases"
	RELEASE="$RELEASES/$VERSION"
	DOCS="https://${REPO%%/*}.gitlab.io/${REPO#*/}/$VERSION/"
	# The group's Maven endpoint, which serves its projects' packages.
	MAVEN_REPO="https://gitlab.com/api/v4/groups/${REPO%%/*}/-/packages/maven"
	VERIFY="its signature with its Sigstore bundle,
\`oid4vcwallet-$VERSION.aar.sigstore.json\`, from the release:
\`cosign verify-blob --bundle oid4vcwallet-$VERSION.aar.sigstore.json --certificate-identity https://gitlab.com/idfoundry/oid4vcgo//.gitlab-ci.yml@refs/heads/main --certificate-oidc-issuer https://gitlab.com oid4vcwallet-$VERSION.aar\`. The signed CycloneDX inventory \`oid4vcwallet-$VERSION.aar.cdx.json\` records the archive digest, toolchain and selected Go and Maven modules. Check both signatures, the SDK version, platform and intended source commit with the [release verifier]($BLOB/mobile/README.md#verify-a-published-swift-or-kotlin-sdk)."
	PUBLISHER="jobs publish"
	;;
*) echo "OID4VC_WALLET_HOST is github or gitlab, not $OID4VC_WALLET_HOST" >&2; exit 2 ;;
esac
cd "$(dirname "$0")"
HERE="$PWD"

if [ "${SKIP_AAR_BUILD:-}" != 1 ]; then
	../build-aar.sh
fi
AAR=../build/release/mobile.aar
[ -f "$AAR" ] || { echo "no $AAR" >&2; exit 1; }
# Never publish the test build, whatever the directory holds: it carries
# an in-process test issuer and Verifier (TestEnv).
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unzip -p "$AAR" classes.jar > "$WORK/go.jar"
if unzip -l "$WORK/go.jar" | grep -q TestEnv; then
	echo "$AAR is the mobiletest build: rebuild it without SKIP_AAR_BUILD" >&2
	exit 1
fi

# The library and its sources jar, as Gradle publishes them; the POM
# says which libraries an app needs beside the file. Gradle runs quietly
# here and below, and with --stacktrace: that prints nothing when a
# build passes, and when one fails, the causes behind the task Gradle
# names, which -q alone leaves out.
./gradlew -q --console=plain --stacktrace --dependency-verification strict :OID4VCWallet:writeReleaseRuntimeModules :OID4VCWallet:publishReleasePublicationToReleaseRepository \
	-Poid4vc.version="$VERSION" -Poid4vc.publishTo="$WORK/maven"
OUT="$WORK/maven/dev/idfoundry/oid4vcwallet/$VERSION"
LIBRARY="$OUT/oid4vcwallet-$VERSION.aar"
SOURCES="$OUT/oid4vcwallet-$VERSION-sources.jar"
[ -f "$LIBRARY" ] && [ -f "$SOURCES" ] || { echo "nothing published in $OUT" >&2; exit 1; }
# Each dependency the POM names but the Kotlin standard library (which
# an app's Kotlin brings), as group:artifact:version.
DEPS="$(awk '
	/<dependency>/ { g = ""; a = ""; v = "" }
	/<groupId>/ { sub(/.*<groupId>/, ""); sub(/<\/groupId>.*/, ""); g = $0 }
	/<artifactId>/ { sub(/.*<artifactId>/, ""); sub(/<\/artifactId>.*/, ""); a = $0 }
	/<version>/ { sub(/.*<version>/, ""); sub(/<\/version>.*/, ""); v = $0 }
	/<\/dependency>/ { if (a != "kotlin-stdlib") print g ":" a ":" v }
' "$OUT/oid4vcwallet-$VERSION.pom")"
[ -n "$DEPS" ] || { echo "the POM names no dependencies" >&2; exit 1; }
DEPLINES="$(for d in $DEPS; do echo "    implementation(\"$d\")"; done)"

# An app on the AAR, as the README says: the file, and those libraries.
APP="$WORK/consumer"
mkdir -p "$APP/app/src/main/kotlin/consumer" "$APP/app/libs"
cp -R gradle gradlew "$APP/"
# The library's own heap: packaging an APK holds each ABI's Go library in
# memory, and Gradle's default of 512 MB can run out.
grep '^org.gradle.jvmargs=' gradle.properties > "$APP/gradle.properties"
cp "$LIBRARY" "$APP/app/libs/"
cmp "$LIBRARY" "$APP/app/libs/oid4vcwallet-$VERSION.aar"
AGP="$(sed -n 's/^agp = "\(.*\)"/\1/p' gradle/libs.versions.toml)"
cat > "$APP/settings.gradle.kts" <<EOF
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
include(":app")
EOF
# The build tools' dependencies at the versions this build gives them
# (gradle/build-tool-versions.txt, copied with gradle/ above): the app
# shows that the library builds into one, not what the Android plugin
# brings by default.
cat > "$APP/build.gradle.kts" <<EOF
buildscript {
    dependencies {
        constraints {
            rootDir.resolve("gradle/build-tool-versions.txt").readLines()
                .filter { it.isNotBlank() && !it.startsWith("#") }
                .forEach { classpath(it) }
        }
    }
}
plugins { id("com.android.application") version "$AGP" apply false }
EOF
cat > "$APP/app/build.gradle.kts" <<EOF
plugins { id("com.android.application") }
android {
    namespace = "dev.idfoundry.consumer"
    compileSdk = 37
    defaultConfig { applicationId = "dev.idfoundry.consumer"; minSdk = 26; targetSdk = 37 }
}
dependencies {
    implementation(files("libs/oid4vcwallet-$VERSION.aar"))
$DEPLINES
}
EOF
cat > "$APP/app/src/main/AndroidManifest.xml" <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application /></manifest>
EOF
cat > "$APP/app/src/main/kotlin/consumer/Use.kt" <<'EOF'
package consumer

import dev.idfoundry.oid4vcwallet.OID4VC

fun abi(): Int = OID4VC.abiVersion
EOF
cp local.properties "$APP/" 2>/dev/null || true
(cd "$APP" && ./gradlew -q --console=plain --stacktrace --dependency-verification strict :app:assembleDebug)
check_apk() {
	for abi in arm64-v8a armeabi-v7a x86_64 x86; do
		unzip -l "$APP/app/build/outputs/apk/debug/app-debug.apk" | grep -q "lib/$abi/libgojni.so" || { echo "the app has no Go library for $abi ($1)" >&2; exit 1; }
	done
}
check_apk "the AAR file"

# The same app on the Maven package, as the README says when there's a
# Maven registry: the POM and module metadata bring the libraries.
if [ -n "$MAVEN_REPO" ]; then
	MODULE="$OUT/oid4vcwallet-$VERSION.module"
	[ -f "$MODULE" ] || { echo "Gradle wrote no $MODULE" >&2; exit 1; }
	rm -rf "$APP/app/libs" "$APP/app/build"
	cat > "$APP/settings.gradle.kts" <<EOF
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        exclusiveContent {
            forRepository { maven(uri("$WORK/maven")) }
            filter { includeModule("dev.idfoundry", "oid4vcwallet") }
        }
    }
}
include(":app")
EOF
	cat > "$APP/app/build.gradle.kts" <<EOF
plugins { id("com.android.application") }
android {
    namespace = "dev.idfoundry.consumer"
    compileSdk = 37
    defaultConfig { applicationId = "dev.idfoundry.consumer"; minSdk = 26; targetSdk = 37 }
}
dependencies {
    implementation("dev.idfoundry:oid4vcwallet:$VERSION")
}
EOF
	python3 ../../.gitlab/scripts/wallet-consumer-checksums.py "$APP/gradle/verification-metadata.xml" "$VERSION" "$LIBRARY" "$OUT/oid4vcwallet-$VERSION.pom" "$MODULE"
	(cd "$APP" && ./gradlew -q --console=plain --stacktrace --dependency-verification strict :app:assembleDebug)
	check_apk "the Maven package"
	if [ -n "${MAVEN_DIR:-}" ]; then
		mkdir -p "$MAVEN_DIR"
		cp "$LIBRARY" "$SOURCES" "$OUT/oid4vcwallet-$VERSION.pom" "$MODULE" "$MAVEN_DIR/"
	fi
fi

if [ "${COMPARE_ANDROID_BUILD:-}" = 1 ]; then
	./gradlew -q --console=plain --stacktrace --no-build-cache --rerun-tasks --dependency-verification strict \
		:OID4VCWallet:clean :OID4VCWallet:writeReleaseRuntimeModules :OID4VCWallet:publishReleasePublicationToReleaseRepository \
		-Poid4vc.version="$VERSION" -Poid4vc.publishTo="$WORK/repeat"
	for file in "oid4vcwallet-$VERSION.aar" "oid4vcwallet-$VERSION-sources.jar"; do
		cmp "$OUT/$file" "$WORK/repeat/dev/idfoundry/oid4vcwallet/$VERSION/$file"
	done
	echo "The release AAR and sources matched a clean Gradle rebuild using the same gomobile input."
fi

cp "$LIBRARY" "$SOURCES" "$ASSETS/"
# The Maven package's metadata names the libraries an app's build then
# fetches: the release carries it too, for its checksums and signatures.
if [ -n "$MAVEN_REPO" ]; then
	cp "$OUT/oid4vcwallet-$VERSION.pom" "$MODULE" "$ASSETS/"
fi

rm -rf "$PKG/sources"
mkdir -p "$PKG/sources"
cp -R OID4VCWallet/src/main/kotlin OID4VCWallet/src/main/AndroidManifest.xml OID4VCWallet/consumer-rules.pro "$PKG/sources/"
# The guides (docs/*.md), which the repository's host renders there.
rm -rf "$PKG/docs"
cp -R docs "$PKG/docs"
cp ../../LICENSE "$PKG/LICENSE"

# The README's install steps, which depend on the Maven registry.
if [ -n "$MAVEN_REPO" ]; then
	cat > "$WORK/install.md" <<EOF
Add this repository's Maven registry, for \`dev.idfoundry\` only, and the
library, \`dev.idfoundry:oid4vcwallet\`; its POM brings the libraries it
uses, and Android Studio finds its sources jar:

\`\`\`kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("$MAVEN_REPO") {
            content { includeGroup("dev.idfoundry") }
        }
    }
}
\`\`\`

\`\`\`kotlin
// app/build.gradle.kts
dependencies {
    implementation("dev.idfoundry:oid4vcwallet:$VERSION")
}
\`\`\`

The registry's AAR is [the release]($RELEASE)'s, and any module can
depend on it. So are its POM and Gradle module metadata
(\`oid4vcwallet-$VERSION.pom\`, \`oid4vcwallet-$VERSION.module\`), which
name the libraries your build fetches: the release's \`SHA256SUMS\`
lists all three, for Gradle's
[dependency verification](https://docs.gradle.org/current/userguide/dependency_verification.html)
to pin, and each has a Sigstore bundle there. To check the AAR, or to
use the file instead, download
\`oid4vcwallet-$VERSION.aar\` from the release (and
\`oid4vcwallet-$VERSION-sources.jar\`) into your app module's \`libs/\`,
and add it with the libraries it uses:
EOF
	PLACEMENT="An AAR file goes in an app module: an Android library can't depend on a
local AAR. The library holds"
else
	cat > "$WORK/install.md" <<EOF
Download \`oid4vcwallet-$VERSION.aar\` from [the release]($RELEASE)
(and \`oid4vcwallet-$VERSION-sources.jar\`, to browse its sources in
Android Studio) into your app module's \`libs/\`, and add it with the
libraries it uses:
EOF
	PLACEMENT="The AAR goes in an app module: an Android library can't depend on a
local AAR. It holds"
fi

cat > "$PKG/README.md" <<EOF
# ${REPO#*/}

\`OID4VCWallet\`: the Kotlin library of [OID4VCgo]($SOURCE)'s
mobile wallet, for Android 8 (API 26) and later. It receives credentials
over OpenID4VCI 1.0 and presents them over OpenID4VP 1.0, under HAIP 1.0,
with SD-JWT VC and ISO mdoc credentials, from links and, through
Credential Manager, from Chrome's Digital Credentials API. The OID4VCgo 0.12.0 Go wallet
harnesses are OpenID Certified for those roles over links at development assurance.
[Certification scope]($BLOB/conformance/README.md#oidf-certification)

The Kotlin wallet also presents in
person (ISO/IEC 18013-5), as the holder or as the reader: engaged by a
QR code, an NFC tap, or either, then over Bluetooth LE or NFC.

The protocols run in OID4VCgo's Go code, compiled with gomobile into the
library. Your app owns the keys, the storage and the UI:

- **Keys:** \`AndroidKeystoreKeyStore\` keeps them in StrongBox where the
  device has it, else the TEE. Holder keys ask for the holder's
  fingerprint or screen lock for each use (\`BiometricPromptAuthenticator\`),
  from Android 11 (API 30); below it, the app authenticates the holder
  itself. [What each API level guarantees]($BLOB/mobile/README.md#what-each-platform-supports).
- **Storage:** \`FileCredentialStore\` encrypts each record under a key
  that works only while the device is unlocked, out of backups. Its
  writes lock a file in its directory, so the app's processes can share
  one.
- **Wallet Provider:** your backend attests the wallet, for issuers that
  ask for attestations, as HAIP issuers do, after verifying each key's
  Android Key Attestation chain — Google's root, your challenge,
  StrongBox or the TEE, your app's package and signing certificate — as
  [Going to production](docs/GoingToProduction.md#the-wallet-provider)
  says. \`HttpWalletProvider\` is the client of one built on OID4VCgo's
  \`walletprovider\`; for another backend you implement
  \`WalletProvider\`, making the checks
  [Getting started](docs/GettingStarted.md#if-your-backend-isnt-oid4vcgos-walletprovider)
  lists. Pass \`null\` for issuers that don't ask. Issuance follows each
  issuer's metadata, or with \`issuance.profile = IssuanceProfile.HAIP\`
  refuses issuers outside HAIP.

## Install

$(cat "$WORK/install.md")

\`\`\`kotlin
// app/build.gradle.kts
dependencies {
    implementation(files("libs/oid4vcwallet-$VERSION.aar"))
$DEPLINES
}
\`\`\`

Check the download against the release's \`SHA256SUMS\`
(\`sha256sum -c SHA256SUMS\`), and $VERIFY

In-person presentation over Bluetooth needs Bluetooth permissions,
which the library's manifest adds to your app's: request
\`ProximityPermissions.holder\` or \`.reader\` at runtime before starting
a session. Answering an NFC tap as the holder needs your own
\`NfcEngagementService\` subclass declared in your manifest, with the
library's \`@xml/oid4vc_nfc_aids\`; the library adds the \`NFC\` permission.
[Presenting in person](docs/PresentingInPerson.md) has both.

$PLACEMENT the Go library for every Android ABI (arm64-v8a,
armeabi-v7a, x86_64, x86; about 4 MB each, compressed), and an app can
hold only one gomobile library. An app shipping 64-bit only filters the
32-bit ones out: \`ndk { abiFilters += listOf("arm64-v8a", "x86_64") }\`.
It's compiled for Kotlin 2.2 and later.

## Compatibility

This library's version, not the Go side's ABI number, says what it
carries: additions to the Go side's JSON results come within one ABI.
A release can change a public Kotlin class's binary shape while
existing source still compiles: \`ProximityPresentation.Request\`
gained a \`requestInfo\` constructor parameter (the reader's use cases
and purpose hints, with \`signed\`), defaulted, so calls passing
\`reader\` and \`documents\` compile as they are, but code compiled
against a release before it must be rebuilt. Each release's notes say
when a rebuild is needed. The Swift package of the same version comes
from the same commit.

## Documentation

- [Guides](docs/GettingStarted.md): getting started, receiving
  credentials, presenting from a link, to Chrome and in person (QR code
  and NFC), handling errors, and going to production.
- [The integration checklist](docs/IntegrationChecklist.md): every step
  and rule in order, each with how to check it.
- What's new: each [release]($RELEASES)'s notes.
- [The API reference]($DOCS), for this
  release.
- [The Android library's sources]($TREE/mobile/android/OID4VCWallet),
  mirrored in \`sources/\`.
- [OID4VCgo's \`mobile/\`]($TREE/mobile):
  what each platform supports, in-person presentation, the Go side and
  its [ABI]($BLOB/mobile/ABI.md).
- [MOBILE.md]($BLOB/mobile/MOBILE.md): the design.
- [The demo wallet app]($TREE/mobile/android/DemoWallet):
  a complete app on this library.

## For coding assistants

Integrating this library for someone? Follow
[the integration checklist](docs/IntegrationChecklist.md), and read the
guide for each feature first. Use only the public API in
\`dev.idfoundry.oid4vcwallet\` that the guides and the API reference
name: never the generated \`gomobile\` package, and don't reimplement
the protocols, Bluetooth or NFC the library already carries. Match the
version of the guides you read to the AAR you install.

## Contributing

This repository is generated: OID4VCgo's \`wallet-kotlin-release\`
$PUBLISHER every release here from
[\`mobile/android\`]($TREE/mobile/android).
Issues and pull requests belong in [OID4VCgo]($SOURCE).

Report vulnerabilities privately through the [OID4VCgo security policy]($SECURITY).

## License

MIT. See [LICENSE](LICENSE).
EOF
cd "$HERE/.."
echo "OID4VCWallet $VERSION: ABI $(sed -n 's/^const ABIVersion = //p' mobile.go), oid4vcwallet-$VERSION.aar, with $(echo $DEPS | tr ' ' ',')"
