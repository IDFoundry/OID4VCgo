#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/wallet-release-package.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export RUNNER_TEMP="$work"
cd "$work"
git init -q -b main build
git -C build config user.name Test
git -C build config user.email test@example.invalid
echo original > build/old
git -C build add old
git -C build -c commit.gpgsign=false commit -qm base
git clone -q build publish
mkdir -p assets wallet-release/docs
echo documentation > wallet-release/docs/.nojekyll
printf '\000\001wallet' > assets/wallet.zip
(cd assets && shasum -a 256 wallet.zip > SHA256SUMS)
echo notes > whats-new.md
echo summary > summary.txt
mv build/old build/new
cp assets/wallet.zip build/binary
chmod +x build/new
bash "$script" stage build
cp wallet-release/assets/wallet.zip intact
echo changed >> wallet-release/assets/wallet.zip
if bash "$script" apply publish; then echo "Accepted damaged assets" >&2; exit 1; fi
mv intact wallet-release/assets/wallet.zip
git clone -q publish moved
git -C moved -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false commit -q --allow-empty -m changed
if bash "$script" apply moved; then echo "Accepted changed package base" >&2; exit 1; fi
bash "$script" apply publish
[[ -x publish/new ]]
[[ ! -e publish/old ]]
cmp build/binary publish/binary
[[ $(git -C build write-tree) == "$(git -C publish write-tree)" ]]
# A new, empty package repository: no HEAD on either side.
git init -q -b main empty-build
git clone -q empty-build empty-publish 2>/dev/null
echo first > empty-build/first
rm -rf wallet-release && mkdir -p assets wallet-release
printf 'wallet' > assets/wallet.zip
(cd assets && shasum -a 256 wallet.zip > SHA256SUMS)
echo notes > whats-new.md
echo summary > summary.txt
bash "$script" stage empty-build
[[ $(cat wallet-release/package-base) == none ]]
bash "$script" apply empty-publish
cmp empty-build/first empty-publish/first
echo "Wallet package transfer checks passed"
