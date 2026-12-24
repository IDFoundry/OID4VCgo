#!/usr/bin/env bash
# Check the version users see against the recorded deployment and its source.
set -eu
version=$(sed -nE 's/^\*\*OID4VCgo ([0-9]+\.[0-9]+\.[0-9]+) is OpenID Certified.*/\1/p' README.md)
[[ -n "$version" ]] && grep -Fq "$version (Deployment) conforms" conformance/README.md || { echo "Certification version differs between the README and deployment record" >&2; exit 1; }
source_commit=$(sed -nE "s@.*\\[tag v$version at .*\\]\\(https://gitlab.com/idfoundry/oid4vcgo/-/commit/([0-9a-f]{40})\\).*@\\1@p" conformance/README.md)
[[ -n "$source_commit" ]] || { echo "Missing certified release source" >&2; exit 1; }
if git show-ref --verify --quiet "refs/tags/v$version"; then
  [[ "$(git rev-parse "v$version^{commit}")" == "$source_commit" ]] || { echo "Certified release tag points to a different commit" >&2; exit 1; }
fi
