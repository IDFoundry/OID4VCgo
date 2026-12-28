#!/usr/bin/env bash
# Prepares a release merge request. For each component with releasable
# commits since its last tag (see cliff.toml), works out the next version,
# adds its section to the top of its CHANGELOG.md, and records the version
# in .release-manifest.json, then commits that on a new release/ branch.
# UPGRADING.md's "## Unreleased" group, if present, is renamed to the
# library's released range ("## vA → vB") in the same commit.
# Merging the merge request releases: the release job on main tags each
# version .release-manifest.json names that isn't released yet, and
# creates its GitLab release from the CHANGELOG.md section.
#
# Components (tag, CHANGELOG, which commits count):
#   oid4vcgo  vX.Y.Z           CHANGELOG.md           all but examples/, mobile/, sqlstore/, svglogo/
#   sqlstore  sqlstore/vX.Y.Z  sqlstore/CHANGELOG.md  sqlstore/ only
#   svglogo   svglogo/vX.Y.Z   svglogo/CHANGELOG.md   svglogo/ only
#
# A component .release-manifest.json has at 0.0.0 has no release yet:
# its first is 0.1.0, or what --release-as names.
#
# The Swift and Kotlin wallet libraries (mobile/) are released separately.
#
# What a version may be. A Go module's path names its major version from
# v2 on, so a component is released only under the major versions its
# path allows: v0 and v1 for a path without a /vN suffix. From v1.0.0 a
# component keeps its Go API (COMPATIBILITY.md), so a release that
# changes it incompatibly, outside what the release before declared
# experimental, is refused, and so is the major version a commit marked
# as breaking computes.
#
# --release-as COMPONENT=X.Y.Z names a component's version by hand,
# whatever its commits compute: for v1.0.0, which no commit message
# computes, and for a change marked as breaking that COMPATIBILITY.md
# allows in a minor release. It doesn't lift the API check.
#
# Run from a clean, up-to-date main. Needs Go, Python 3, git and curl. Downloads the
# pinned git-cliff release for this platform into a cache directory and
# checks it against the hashes below (or set GIT_CLIFF to a git-cliff
# 2.14.2 binary). With --push, also pushes the branch and opens the merge
# request with glab.
#
# Usage: .gitlab/scripts/release-prep.sh [--push] [--release-as COMPONENT=X.Y.Z]...
set -euo pipefail

usage() { echo "usage: $0 [--push] [--release-as COMPONENT=X.Y.Z]..." >&2; exit 2; }

push=false
release_as=()
while [[ $# -gt 0 ]]; do
	case "$1" in
		--push) push=true ;;
		--release-as)
			shift
			[[ "${1:-}" =~ ^[a-z0-9]+=(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || usage
			release_as+=("$1")
			;;
		*) usage ;;
	esac
	shift
done

cd "$(git rev-parse --show-toplevel)"

if [[ -n "$(git status --porcelain)" ]]; then
	echo "release-prep: the working tree isn't clean" >&2
	exit 1
fi
git fetch --quiet origin main
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]]; then
	echo "release-prep: HEAD isn't origin/main; check out an up-to-date main first" >&2
	exit 1
fi

python3 .gitlab/scripts/isocomments/check.py

cliff_version=2.14.2
git_cliff() {
	if [[ -n "${GIT_CLIFF:-}" ]]; then
		"$GIT_CLIFF" "$@"
		return
	fi
	local target sum
	case "$(uname -s)/$(uname -m)" in
		Darwin/x86_64) target=x86_64-apple-darwin sum=4e647d2deb152aca1e987f225cf42b080b991dd98f3bce4027ef95446d982ac3 ;;
		Darwin/arm64) target=aarch64-apple-darwin sum=a0be97e237d440d34c5e508ec21d070b2c85cbb8be48a46a56f9a4e8bd247f05 ;;
		Linux/x86_64) target=x86_64-unknown-linux-gnu sum=24f397c733add5390fdceee3a2088588ab0d5f944ce00d34cb7029b888cf2db4 ;;
		Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-gnu sum=69e208f6e4baef3a0f9b759d5f44223aa9336b86c691072a3d0c98d35a816e69 ;;
		*) echo "release-prep: no pinned git-cliff for $(uname -s)/$(uname -m); set GIT_CLIFF" >&2; exit 1 ;;
	esac
	local dir="${XDG_CACHE_HOME:-$HOME/.cache}/oid4vcgo-release/git-cliff-$cliff_version-$target"
	if [[ ! -x "$dir/git-cliff" ]]; then
		local tmp
		tmp=$(mktemp -d)
		curl --proto '=https' --proto-redir '=https' -fsSLo "$tmp/cliff.tar.gz" \
			"https://github.com/orhun/git-cliff/releases/download/v$cliff_version/git-cliff-$cliff_version-$target.tar.gz"
		if [[ "$(shasum -a 256 "$tmp/cliff.tar.gz" | cut -d' ' -f1)" != "$sum" ]]; then
			echo "release-prep: the downloaded git-cliff doesn't match its pinned SHA-256" >&2
			rm -rf "$tmp"
			exit 1
		fi
		tar -xzf "$tmp/cliff.tar.gz" -C "$tmp"
		mkdir -p "$dir"
		mv "$tmp/git-cliff-$cliff_version/git-cliff" "$dir/git-cliff"
		rm -rf "$tmp"
	fi
	"$dir/git-cliff" "$@"
}

# component|tag prefix|CHANGELOG|git-cliff path arguments
components=(
	"oid4vcgo|v|CHANGELOG.md|--exclude-path examples/** --exclude-path mobile/** --exclude-path sqlstore/** --exclude-path svglogo/**"
	"sqlstore|sqlstore/v|sqlstore/CHANGELOG.md|--include-path sqlstore/**"
	"svglogo|svglogo/v|svglogo/CHANGELOG.md|--include-path svglogo/**"
)

# The version .release-manifest.json gives a component with no release yet.
unreleased=0.0.0

manifest_version() { sed -nE "s/^[[:space:]]*\"$1\":[[:space:]]*\"([^\"]+)\".*/\\1/p" .release-manifest.json; }

for choice in ${release_as[@]+"${release_as[@]}"}; do
	known=false
	for entry in "${components[@]}"; do
		[[ "${entry%%|*}" == "${choice%%=*}" ]] && known=true
	done
	if ! $known; then
		echo "release-prep: --release-as names ${choice%%=*}, which isn't a component" >&2
		exit 2
	fi
done

# chosen_version NAME: the version --release-as names for NAME, if any
# (the last one, if several do).
chosen_version() {
	local choice version=""
	for choice in ${release_as[@]+"${release_as[@]}"}; do
		if [[ "${choice%%=*}" == "$1" ]]; then
			version=${choice#*=}
		fi
	done
	printf '%s' "$version"
}

# module_path DIR: the module path DIR's go.mod names.
module_path() { awk '$1 == "module" { gsub(/"/, "", $2); print $2; exit }' "$1/go.mod"; }

# releasable_under MODULE VERSION: whether MODULE can be released as
# VERSION. Go names a module's major version in its path from v2 on.
releasable_under() {
	local major=${2%%.*}
	if [[ "$1" =~ /v([0-9]+)$ ]]; then
		[[ "${BASH_REMATCH[1]}" == "$major" ]]
	else
		[[ "$major" -le 1 ]]
	fi
}

released=()
prepared=$(mktemp -d)
trap 'rm -rf "$prepared"' EXIT
cp .release-manifest.json "$prepared/manifest"
changelogs=()
for entry in "${components[@]}"; do
	IFS='|' read -r name prefix changelog paths <<<"$entry"
	# shellcheck disable=SC2206 # the path arguments split on spaces, unglobbed
	set -f; args=(--config cliff.toml --tag-pattern "^${prefix}[0-9]" $paths); set +f
	current=$(manifest_version "$name")
	if [[ "$current" == "$unreleased" ]]; then
		# git-cliff computes a version from the tag before it, and there
		# is none: the first release is 0.1.0, once a commit to release
		# is in.
		next=$current
		computed=""
		if [[ "$(git_cliff "${args[@]}" --unreleased --context 2>/dev/null | python3 -c '
import json, sys
print(sum(len(release["commits"]) for release in json.load(sys.stdin)))')" -gt 0 ]]; then
			next=0.1.0
		fi
	else
		# Calculate the version from the same unreleased commits as its changelog.
		next=$(git_cliff "${args[@]}" --unreleased --bumped-version 2>/dev/null)
		next=${next#"$prefix"}
		computed=$next
	fi
	chosen=$(chosen_version "$name")
	if [[ -n "$chosen" ]]; then
		if [[ "$chosen" == "$current" || "$(printf '%s\n%s\n' "$current" "$chosen" | sort -V | tail -n 1)" != "$chosen" ]]; then
			echo "release-prep: $name: --release-as $chosen isn't later than $prefix$current" >&2
			exit 1
		fi
		next=$chosen
	fi
	if [[ "$next" == "$current" ]]; then
		if [[ "$current" == "$unreleased" ]]; then
			echo "$name: nothing to release yet"
		else
			echo "$name: nothing to release since $prefix$current"
		fi
		continue
	fi
	module=$(module_path "$(dirname "$changelog")")
	if ! releasable_under "$module" "$next"; then
		{
			echo "release-prep: $name: the next version would be $prefix$next, and $module can't be released"
			echo "under that major version: Go names it in the module's path from v2 on."
			if [[ -z "$chosen" ]]; then
				echo "These commits since $prefix$current are marked as breaking:"
				git_cliff "${args[@]}" --unreleased --context 2>/dev/null | python3 -c '
import json, sys
for release in json.load(sys.stdin):
    for commit in release["commits"]:
        if commit["breaking"]:
            print(commit["id"])' | while read -r breaking; do
					git show -s --format='  %h %s' "$breaking"
				done
				echo "A change that breaks the Go API can't be released from this module path (COMPATIBILITY.md):"
				echo "make it compatible, or revert it. If each of them is a change COMPATIBILITY.md allows in a"
				echo "minor release, name the version: $0 --release-as $name=X.Y.Z"
			fi
		} >&2
		exit 1
	fi
	# Build the report before changing the checkout. A failed comparison can be retried.
	if [[ ! -x "$prepared/apidiff" ]]; then
		GOWORK=off GOBIN="$prepared" go install golang.org/x/exp/cmd/apidiff@v0.0.0-20260908205506-85c1c2202aba
	fi
	git_cliff "${args[@]}" --unreleased --context >"$prepared/context.json"
	# --check: from v1.0.0, an incompatible API change ends the preparation here.
	# A first release has no tag to compare with, and the report says so.
	python3 .gitlab/scripts/releasecompat/report.py --check "$prefix$current" "$(dirname "$changelog")" \
		"$prepared/context.json" "$prepared/apidiff" >"$prepared/$name.report"
	if [[ "$next" == "$computed" ]]; then
		section=$(git_cliff "${args[@]}" --unreleased --bump 2>/dev/null)
	else
		section=$(git_cliff "${args[@]}" --unreleased --tag "$prefix$next" 2>/dev/null)
	fi
	# The new section goes right under the CHANGELOG's "# Changelog" title.
	{
		head -n 1 "$changelog"
		echo
		printf '%s\n' "$section" | sed '/./,$!d'
		tail -n +2 "$changelog"
	} >"$prepared/$name.changelog"
	sed -i.bak -E "s/(\"$name\":[[:space:]]*\")[^\"]+\"/\\1$next\"/" "$prepared/manifest"
	changelogs+=("$changelog")
	if [[ "$current" == "$unreleased" ]]; then
		echo "$name: first release, $prefix$next"
	else
		echo "$name: $prefix$current -> $prefix$next"
	fi
	released+=("$name $next")
	if [[ "$name" == oid4vcgo ]]; then
		upgrading_range="$prefix$current → $prefix$next"
	fi
done

if [[ ${#released[@]} -eq 0 ]]; then
	echo "Nothing to release."
	exit 0
fi

title="chore: release $(IFS=,; echo "${released[*]}" | sed 's/,/, /g')"
branch="release/$(printf '%s\n' "${released[@]}" | tr ' ' '-' | paste -sd_ -)"
git switch --quiet -c "$branch"
description=$(git rev-parse --git-path "release-descriptions/${branch#release/}.md")
mkdir -p "$(dirname "$description")"
printf 'Releases %s. Merging tags each version and creates its GitLab release from the changelog.\n' \
	"${title#chore: release }" >"$description"
for i in "${!released[@]}"; do
	name=${released[$i]%% *}
	cp "$prepared/$name.changelog" "${changelogs[$i]}"
	printf '\n' >>"$description"
	cat "$prepared/$name.report" >>"$description"
done
cp "$prepared/manifest" .release-manifest.json
git add .release-manifest.json CHANGELOG.md sqlstore/CHANGELOG.md svglogo/CHANGELOG.md
# Changes documented under "## Unreleased" in UPGRADING.md ship in this
# library release: the group takes the released range as its heading.
if [[ -n "${upgrading_range:-}" ]] && grep -q '^## Unreleased$' UPGRADING.md; then
	sed -i.bak "s/^## Unreleased\$/## $upgrading_range/" UPGRADING.md && rm -f UPGRADING.md.bak
	git add UPGRADING.md
fi
git commit --quiet -m "$title"
echo
echo "Committed \"$title\" on $branch. Review the changelogs and $description."
if $push; then
	git push --quiet -u origin "$branch"
	glab mr create --source-branch "$branch" --target-branch main --title "$title" \
		--description "$(cat "$description")" --yes
else
	echo "  git push -u origin $branch"
	printf '  glab mr create --source-branch %q --target-branch main --title %q --description "$(cat %q)" --yes\n' \
		"$branch" "$title" "$description"
fi
