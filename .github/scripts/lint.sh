#!/usr/bin/env bash
# Runs CI's gofmt and golangci-lint checks locally, as the lint jobs of
# .gitlab-ci.yml (and .github/workflows/ci.yml) run them: under the Go
# version each module's go.mod names, with the golangci-lint release CI
# pins. A newer local Go formats and type-checks against another
# standard library, so gofmt can disagree with CI, and a golangci-lint
# built for one Go release can fail to read another's ("export data
# version ... is greater than maximum supported").
#
# golangci-lint is built once, with that Go, into
# ${XDG_CACHE_HOME:-~/.cache}/oid4vcgo-lint. Its release is the exact
# version .gitlab-ci.yml pins as GOLANGCI_LINT_VERSION, which every
# golangci-lint step of .github/workflows/ci.yml pins too: the script
# stops when the two differ, so neither can drift from the other. Set
# GOLANGCI_LINT_VERSION (v2.15.1, say) to lint with another release.
#
# Usage: lint.sh [module-dir...]   (default: every module CI lints)
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

modules=("$@")
if [[ ${#modules[@]} -eq 0 ]]; then
  modules=(. mobile sqlstore svglogo examples/passport-vdc)
fi

# go_version DIR: the version DIR's go.mod names in its go directive.
go_version() {
  local dir=$1
  awk '$1 == "go" { print $2; exit }' "$dir/go.mod"
}

# The golangci-lint release CI pins: .gitlab-ci.yml's GOLANGCI_LINT_VERSION,
# an exact version, which every golangci-lint step of ci.yml pins too.
pinned=$(awk '$1 == "GOLANGCI_LINT_VERSION:" { print $2; exit }' .gitlab-ci.yml)
if [[ ! "$pinned" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "lint.sh: .gitlab-ci.yml's GOLANGCI_LINT_VERSION isn't an exact golangci-lint release: '$pinned'" >&2
  exit 2
fi
github=$(grep -E '^\s+version: v[0-9]+' .github/workflows/ci.yml | awk '{ print $2 }' | sort -u | tr '\n' ' ')
if [[ "$github" != "$pinned " ]]; then
  echo "lint.sh: .github/workflows/ci.yml pins golangci-lint ${github}while .gitlab-ci.yml pins $pinned: pin the same release in both" >&2
  exit 2
fi

root_go=$(go_version .)
lint_version=${GOLANGCI_LINT_VERSION:-$pinned}

fail=0
for dir in "${modules[@]}"; do
  gover=$(go_version "$dir")
  export GOTOOLCHAIN="go$gover"
  bin="${XDG_CACHE_HOME:-$HOME/.cache}/oid4vcgo-lint/golangci-lint-$lint_version-go$gover"
  if [[ ! -x "$bin" ]]; then
    echo "== building golangci-lint $lint_version with go$gover"
    tmp=$(mktemp -d)
    GOBIN="$tmp" go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$lint_version"
    mkdir -p "$(dirname "$bin")"
    mv "$tmp/golangci-lint" "$bin"
    rmdir "$tmp"
  fi

  args=()
  # CI's mobile job lints the mobiletest-tagged files too.
  if [[ "$dir" == mobile ]]; then args=(--build-tags mobiletest); fi

  echo "== $dir: golangci-lint $lint_version, go$gover"
  if ! (cd "$dir" && "$bin" run ${args[@]+"${args[@]}"} ./...); then fail=1; fi
done

# CI's conformance-issuer-production job lints cmd/conformance-issuer's
# and cmd/conformance-verifier's production setups, and the interop
# wallets' production stores (internal/prodwallet) and the database
# those setups open (internal/proddb), too: the
# conformance_production tag, in a workspace holding the root module
# and sqlstore.
if [[ $# -eq 0 ]]; then
  gover=$(go_version .)
  export GOTOOLCHAIN="go$gover"
  bin="${XDG_CACHE_HOME:-$HOME/.cache}/oid4vcgo-lint/golangci-lint-$lint_version-go$gover"
  work=$(mktemp -d)
  printf 'go %s\n\nuse (\n\t%s\n\t%s/sqlstore\n)\n' "$gover" "$root" "$root" >"$work/go.work"
  echo "== cmd/conformance-issuer, cmd/conformance-verifier, the interop wallets (conformance_production): golangci-lint $lint_version, go$gover"
  if ! GOWORK="$work/go.work" "$bin" run --build-tags conformance_production,conformance_fixture ./statuslist ./internal/conformanceconfig ./cmd/conformance-issuer/... ./cmd/conformance-verifier/... \
    ./internal/prodwallet/... ./internal/proddb/... ./interop/eudi/scripts/pidwallet/... ./interop/waltid/scripts/wallet/...; then fail=1; fi
  rm -rf "$work"
fi

# ci.yml runs gofmt once, from the root, over every module.
export GOTOOLCHAIN="go$root_go"
echo "== gofmt, go$root_go"
unformatted=$("$(go env GOROOT)/bin/gofmt" -l .)
if [[ -n "$unformatted" ]]; then
  echo "Not gofmt-formatted:"
  echo "$unformatted"
  fail=1
fi

exit "$fail"
