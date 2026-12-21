#!/usr/bin/env bash
# Install the SQL checkout as a consumer would, resolving the root publicly.
set -euo pipefail

sql_dir=$(cd "$(dirname "$0")/../../sqlstore" && pwd)
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT
cd "$consumer"
export GOWORK=off

root=go.idfoundry.dev/oid4vcgo
sql=$root/sqlstore
minimum=v0.106.1-0.20261221083750-d9a2c17407b3

# Load the full graph so a newer requirement in sqlstore wins over a lower
# direct requirement added by the consumer.
selected_root() {
  go list -mod=mod -m all | awk -v root="$root" '$1 == root { print $2 }'
}

go mod init example.com/sqlstore-consumer
go mod edit -require="$sql@v0.0.0" -replace="$sql=$sql_dir"
selected=$(selected_root)
echo "Standalone sqlstore selects $root $selected"
go build -mod=mod "$sql"
go test -mod=mod -run '^(TestRotatingSealerContract|ExampleDB_production.*)$' "$sql"

# Adding the minimum to the consumer must leave Go's selected version intact.
go mod edit -require="$root@$minimum"
with_minimum=$(selected_root)
if [[ "$selected" != "$with_minimum" ]]; then
  echo "The standalone consumer requires $root $minimum or later, got $selected" >&2
  exit 1
fi
