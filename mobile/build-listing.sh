#!/bin/sh
# Lists what a release build of the Go library holds, for comparing two
# builds of one commit: each file as its SHA-256, an "x" when it is
# executable, and its path, and each symbolic link as its target, sorted
# by path whatever the locale. Timestamps and owners aren't part of it.
#
#   ./build-listing.sh android [AAR]         → build/release/mobile.aar's entries
#   ./build-listing.sh apple [XCFRAMEWORK]   → build/release/Mobile.xcframework's files
#
# Two listings are equal when the builds are the same bytes, which needs
# the same commit, the same toolchain (Go, and the NDK and JDK or Xcode)
# and the same OID4VC_SOURCE_ROOT (source-root.sh). The release jobs
# build twice, on two machines, and publish only when they are.
set -eu
[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: $0 android|apple [PATH]" >&2; exit 2; }
# The path, if any, is the caller's: resolved before leaving its directory.
target="${2:-}"
case "$target" in
"" | /*) ;;
*) target="$PWD/$target" ;;
esac
cd "$(dirname "$0")"
if command -v sha256sum >/dev/null 2>&1; then
	sum() { sha256sum "$1" | cut -d' ' -f1; }
else
	sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi
list() {
	(cd "$1" && find . \( -type f -o -type l \) -print | LC_ALL=C sort | while IFS= read -r p; do
		if [ -L "$p" ]; then
			printf 'link %s -> %s\n' "$p" "$(readlink "$p")"
		elif [ -x "$p" ]; then
			printf '%s x %s\n' "$(sum "$p")" "$p"
		else
			printf '%s - %s\n' "$(sum "$p")" "$p"
		fi
	done)
}
case "$1" in
android)
	aar="${target:-build/release/mobile.aar}"
	[ -f "$aar" ] || { echo "no $aar: run build-aar.sh" >&2; exit 1; }
	work="$(mktemp -d)"
	trap 'rm -rf "$work"' EXIT
	unzip -q "$aar" -d "$work"
	# The archive itself too: its entries' order and metadata.
	printf '%s - mobile.aar\n' "$(sum "$aar")"
	list "$work"
	;;
apple)
	framework="${target:-build/release/Mobile.xcframework}"
	[ -d "$framework" ] || { echo "no $framework: run build-xcframework.sh" >&2; exit 1; }
	list "$framework"
	;;
*) echo "usage: $0 android|apple [PATH]" >&2; exit 2 ;;
esac
