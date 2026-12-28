#!/usr/bin/env bash
# Checks what COMPATIBILITY.md promises for what is sent, between the
# latest release and this checkout: issuers, wallets and verifiers on
# different releases work together. Each side's own build of
# .gitlab/scripts/crossversion/peer runs one half of two issuances and
# two presentations, in both pairings:
#
#   - the release's issuer and Verifier with this checkout's wallet;
#   - this checkout's issuer and Verifier with the release's wallet.
#
# A release from before the peer existed has nothing to run and the
# check passes.
#
# Exit status: 0 when both pairings pass; 1 when one fails and the
# release is v1.0.0 or later; 3 when one fails and the release is before
# v1.0.0, where COMPATIBILITY.md isn't in force yet (CI shows that as a
# warning).
#
# Usage: .gitlab/scripts/cross-version.sh
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
here=$PWD
peer=.gitlab/scripts/crossversion/peer
work=$(mktemp -d)
serving=""
trap '[[ -z "$serving" ]] || kill "$serving" 2>/dev/null || true; rm -rf "$work"' EXIT

tag=$(git tag --list 'v[0-9]*' | sort -V | tail -n 1)
if [[ -z "$tag" ]]; then
	echo "cross-version: no release to compare with."
	exit 0
fi
mkdir -p "$work/release"
git archive "$tag" | tar -x -C "$work/release"
if [[ ! -f "$work/release/$peer/main.go" ]]; then
	echo "cross-version: $tag is from before the cross-version peer: nothing to compare."
	exit 0
fi

# build DIR OUT: DIR's peer, under the Go version DIR names.
build() {
	(
		cd "$1"
		GOTOOLCHAIN="go$(awk '$1 == "go" { print $2; exit }' go.mod)" GOWORK=off go build -o "$2" "./$peer"
	)
}
build "$work/release" "$work/peer-release"
build "$here" "$work/peer-checkout"

# pair SERVER WALLET WHAT: SERVER's issuer and Verifier with WALLET's
# wallet, sharing one directory.
pair() {
	local dir status=0
	dir=$(mktemp -d "$work/pair.XXXXXX")
	echo "cross-version: $3"
	"$1" serve "$dir" &
	serving=$!
	"$2" wallet "$dir" || status=1
	wait "$serving" || status=1
	serving=""
	return $status
}

failed=0
pair "$work/peer-release" "$work/peer-checkout" "$tag's issuer and Verifier, this checkout's wallet" || failed=1
pair "$work/peer-checkout" "$work/peer-release" "this checkout's issuer and Verifier, $tag's wallet" || failed=1

if [[ $failed -eq 0 ]]; then
	echo "cross-version: $tag and this checkout work together."
	exit 0
fi
if [[ "$tag" == v0.* ]]; then
	echo "cross-version: $tag and this checkout don't work together. Before v1.0.0 that is allowed," >&2
	echo "with an entry in UPGRADING.md saying what an upgrade has to do." >&2
	exit 3
fi
echo "cross-version: $tag and this checkout don't work together, which COMPATIBILITY.md promises from" >&2
echo "v1.0.0: issuers, wallets and verifiers on different v1 releases work together." >&2
exit 1
