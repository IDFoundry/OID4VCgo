#!/usr/bin/env bash
# Carry generated files, deletions and executable bits across hosted runners.
# The destination repository's credentials and Git directory stay on their own runners.
set -euo pipefail
operation=${1:?expected stage or apply}
package=${2:?expected the package checkout}
bundle="${RUNNER_TEMP:?}/wallet-release"
case "$operation" in
  stage)
    git -C "$package" rev-parse HEAD > "$bundle/package-base"
    git -C "$package" add -A
    git -C "$package" diff --cached --binary --full-index > "$bundle/package.patch"
    mv "$RUNNER_TEMP/assets" "$RUNNER_TEMP/summary.txt" "$RUNNER_TEMP/whats-new.md" "$bundle/"
    ;;
  apply)
    if [[ $(git -C "$package" rev-parse HEAD) != "$(cat "$bundle/package-base")" ]]; then
      echo "The package repository changed during the build" >&2
      exit 1
    fi
    (cd "$bundle/assets" && shasum -a 256 -c SHA256SUMS)
    git -C "$package" apply --index "$bundle/package.patch"
    ;;
  *) echo "Unknown package operation: $operation" >&2; exit 2 ;;
esac
