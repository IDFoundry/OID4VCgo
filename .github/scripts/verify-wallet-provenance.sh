#!/usr/bin/env bash
# Verify the build attestation before publishing. Both checks use the same
# signed local bundle, artifact, source commit and trust roots.
set -euo pipefail
platform=${1:?expected swift or kotlin}
bundle=${2:?expected a signed attestation bundle}
shift 2
(( $# > 0 )) || { echo "expected an artifact" >&2; exit 2; }
case "$platform" in
  swift) other=kotlin ;;
  kotlin) other=swift ;;
  *) echo "unknown wallet platform: $platform" >&2; exit 2 ;;
esac

repo=IDFoundry/OID4VCgo
trusted_root=$(mktemp)
trap 'rm -f "$trusted_root"' EXIT
gh attestation trusted-root > "$trusted_root"
policy=(--repo "$repo" --bundle "$bundle" --custom-trusted-root "$trusted_root"
        --source-ref refs/heads/main --source-digest "${SOURCE_SHA:?expected the release commit}" --deny-self-hosted-runners)
for artifact in "$@"; do
  gh attestation verify "$artifact" "${policy[@]}" --signer-workflow "$repo/.github/workflows/wallet-$platform-release.yml"
  if gh attestation verify "$artifact" "${policy[@]}" --signer-workflow "$repo/.github/workflows/wallet-$other-release.yml"; then
    echo "Accepted $artifact with the other wallet's signing workflow" >&2
    exit 1
  fi
done
