#!/usr/bin/env bash
# Run the public metadata-key contract from another Go module.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT
cp "$root/public_jwk_test.go" "$consumer/"
cd "$consumer"
export GOWORK=off
go mod init example.org/metadata-consumer
go mod edit -require=go.idfoundry.dev/oid4vcgo@v0.0.0 -replace="go.idfoundry.dev/oid4vcgo=$root"
go test -mod=mod -count=1 ./...
