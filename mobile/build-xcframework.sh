#!/bin/sh
# Builds the Go "mobile" package with gomobile bind into an XCFramework
# for iOS, the iOS Simulator and macOS (whose slice runs the Swift
# package's tests with `swift test`):
#
#   ./build-xcframework.sh                   → build/release/Mobile.xcframework
#   ./build-xcframework.sh -tags mobiletest  → build/test/Mobile.xcframework
#
# The test build carries an in-process test issuer and Verifier
# (TestEnv) that a shipped framework must not have; the Swift package
# links it only when OID4VC_TEST_FRAMEWORK=1 (see Package.swift), and
# OID4VC.isTestBuild tells an app which it has. gomobile and gobind are
# the versions go.mod pins (tool directives), built into build/bin.
# Needs Xcode. Other arguments go to gomobile bind.
#
# OID4VC_SOURCE_ROOT builds through a fixed path, so that another build
# of the same commit, with the same Go and Xcode, is the same bytes
# (source-root.sh).
set -eu
cd "$(dirname "$0")"
. ./source-root.sh
go build -o build/bin/ golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
# gomobile sets the iOS minimum with -iosversion; the macOS slice's
# comes from the deployment target. Both match Package.swift.
OUT=build/release
case " $* " in *" -tags mobiletest "*) OUT=build/test ;; esac
rm -rf "$OUT/Mobile.xcframework"
mkdir -p "$OUT"
# ZERO_AR_DATE: Apple's ar gives each static library's index the time of
# the build otherwise, which Go's build ID, a hash of the library, then
# carries too.
PATH="$PWD/build/bin:$PATH" MACOSX_DEPLOYMENT_TARGET=13.0 ZERO_AR_DATE=1 gomobile bind \
	-target=ios,iossimulator,macos -iosversion=15 \
	-trimpath -ldflags="-s -w" "$@" \
	-o "$OUT/Mobile.xcframework" .
# Two more things differ from one build to the next, whatever the
# source. gomobile gives each framework the time of the build as its
# version (0.0.<seconds>): the commit's time instead, where the checkout
# has one. And the XCFramework's manifest lists its frameworks in the
# order their builds happened to finish: by identifier instead.
if stamp="$(git log -1 --format=%ct 2>/dev/null)" && [ -n "$stamp" ]; then
	find "$OUT/Mobile.xcframework" -path '*/Mobile.framework/*' -name Info.plist | while IFS= read -r plist; do
		plutil -replace CFBundleShortVersionString -string "0.0.$stamp" "$plist"
		plutil -replace CFBundleVersion -string "0.0.$stamp" "$plist"
	done
fi
python3 - "$OUT/Mobile.xcframework/Info.plist" <<'MANIFEST'
import plistlib
import sys

with open(sys.argv[1], "rb") as f:
    manifest = plistlib.load(f)
for library in manifest["AvailableLibraries"]:
    library["SupportedArchitectures"].sort()
manifest["AvailableLibraries"].sort(key=lambda library: library["LibraryIdentifier"])
with open(sys.argv[1], "wb") as f:
    plistlib.dump(manifest, f, sort_keys=True)
MANIFEST
# gomobile writes no privacy manifest: each framework gets
# ios/PrivacyInfo.xcprivacy, which declares the required-reason APIs
# the Go archive calls (the runtime's clock, mach_absolute_time;
# statuslist's cache, stat and file timestamps). A framework's resources
# are at its root on iOS, under Resources on macOS.
for fw in "$OUT"/Mobile.xcframework/*/Mobile.framework; do
	if [ -d "$fw/Versions/A/Resources" ]; then
		cp ios/PrivacyInfo.xcprivacy "$fw/Versions/A/Resources/"
	else
		cp ios/PrivacyInfo.xcprivacy "$fw/"
	fi
done
echo "$OUT/Mobile.xcframework"
