#!/usr/bin/env bash
# OID4VCgo's verifier against eudi-pcaf (cre8/eudi-pcaf), a functional
# conformance suite for the EUDI Wallet ecosystem's Relying Parties: it
# plays the wallet, the issuers and their status lists, and presents PIDs,
# QEAAs, PuB-EAAs and EAAs, as SD-JWT VCs and mdocs, by redirects
# (direct_post.jwt) and over the Digital Credentials API (dc_api.jwt), most
# of them with one thing wrong that a Relying Party must refuse.
#
# scripts/rp is the Relying Party (verifier.Transactions), adapter/ the
# suite's adapter for it, and suite.patch what the run changes in the suite.
# See README.md for the cases, and the known differences.
#
#   interop/pcaf/run.sh
#   EUDI_PCAF_REF=<commit> interop/pcaf/run.sh
#   PCAF_ONLY='RP_WS_*' interop/pcaf/run.sh
#
# EUDI_PCAF_REF tests another commit of the suite, and PCAF_ONLY (the
# suite's --only) runs some of its cases. EUDI_PCAF_SRC, a checkout of the
# suite, saves cloning it. BASE_PORT (22000) moves the listeners: two for
# each of the four parts the run is split into.
#
# Needs go, node (22.12 or later), npm, git and jq. Exits 0 only if every
# case passes, but for the known differences, each of which must still
# fail.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${OID4VCGO_SRC:-$(cd "$HERE/../.." && pwd)}"
WORK="${WORK:-$(mktemp -d)}"
BASE_PORT="${BASE_PORT:-22000}"
EUDI_PCAF_PIN=381b34d3050b3ffba86e65ed0147803f2191ace6
REF="${EUDI_PCAF_REF:-$EUDI_PCAF_PIN}"
ONLY="${PCAF_ONLY:-}"
# The runs the pinned suite makes of its cases in each flow, and those
# the ICS leaves out: a change means cases were lost, or gained.
PINNED_RUNS="redirect 898 11
dc-api 882 10"

for p in $(seq "$BASE_PORT" $((BASE_PORT + 7))); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
    echo "port $p is in use; set BASE_PORT" >&2
    exit 2
  fi
done

PIDS=()
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  for pid in ${PIDS[@]+"${PIDS[@]}"}; do kill "$pid" 2>/dev/null || true; done
  for pid in ${PIDS[@]+"${PIDS[@]}"}; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

OID4VCGO_COMMIT="$(git -C "$SRC" rev-parse HEAD 2>/dev/null || echo unknown)"
export OID4VCGO_COMMIT
echo "work dir   $WORK"
echo "oid4vcgo   $SRC, commit $OID4VCGO_COMMIT"
echo "eudi-pcaf  $REF"

mkdir -p "$WORK"
SUITE="$WORK/suite"
rm -rf "$SUITE" "$WORK/reports" "$WORK"/*-results.json
git clone -q --no-checkout "${EUDI_PCAF_SRC:-https://github.com/cre8/eudi-pcaf.git}" "$SUITE"
git -C "$SUITE" checkout -q "$REF"
git -C "$SUITE" apply "$HERE/suite.patch"
mkdir -p "$SUITE/adapters/oid4vcgo/src"
cp "$HERE/adapter/index.ts" "$SUITE/adapters/oid4vcgo/src/"
cp "$HERE/adapter/ics.yaml" "$HERE/adapter/known-findings.yaml" "$SUITE/adapters/oid4vcgo/"

(cd "$SRC" && go build -o "$WORK/rp" ./interop/pcaf/scripts/rp)
"$WORK/rp" -make-tls "$WORK/tls"

# The suite's packages, from its lockfile, by the pnpm its package.json
# names; and the Chromium its Playwright release names, which runs the
# Digital Credentials API page.
PNPM="$(jq -r '.packageManager | split("+")[0]' "$SUITE/package.json")"
[[ "$PNPM" =~ ^pnpm@[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "unexpected packageManager: $PNPM" >&2; exit 2; }
npm install --silent --no-audit --no-fund --ignore-scripts --prefix "$WORK/pnpm" "$PNPM"
pnpm() { "$WORK/pnpm/node_modules/.bin/pnpm" --dir "$SUITE" "$@"; }
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$WORK/browsers}"
pnpm install --frozen-lockfile --silent
playwright() { pnpm --filter @eudi-pcaf/dc-api-shim exec playwright "$@"; }
{
  # A container has root and none of Chromium's libraries.
  if [[ "$(uname -s)" = Linux && "$(id -u)" = 0 ]]; then playwright install-deps chromium; fi
  playwright install --only-shell chromium
} > "$WORK/playwright.log" 2>&1 || { tail -20 "$WORK/playwright.log" >&2; exit 2; }

export NODE_EXTRA_CA_CERTS="$WORK/tls/ca.pem" PCAF_TLS_CERT="$WORK/tls/server.pem" PCAF_TLS_KEY="$WORK/tls/server.key"

# part runs the cases $4 in the flow $3, $5 at a time, against a Relying
# Party of its own, $2 the first of its two ports.
part() {  # $1 name, $2 port, $3 flow, $4 cases, $5 concurrency
  local name="$1" port="$2" flow="$3" cases="$4" concurrency="$5" code=0
  "$WORK/rp" -listen "127.0.0.1:$port" -page "http://127.0.0.1:$((port + 1))" -tls "$WORK/tls" > "$WORK/$name-rp.log" 2>&1 &
  local rp=$!
  for _ in $(seq 50); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then break; fi
    sleep 0.1
  done
  (cd "$SUITE" && RP_LISTEN="127.0.0.1:$port" node packages/controller/bin/eudi-pcaf.mjs run \
    --adapter adapters/oid4vcgo/src/index.ts --ics adapters/oid4vcgo/ics.yaml --known-findings adapters/oid4vcgo/known-findings.yaml \
    --flows "$flow" --concurrency "$concurrency" --only "$cases" --report-dir "$WORK/reports/$name") > "$WORK/$name-suite.log" 2>&1 || code=$?
  kill "$rp" 2>/dev/null || true
  wait "$rp" 2>/dev/null || true
  return "$code"
}

if [[ -n "$ONLY" ]]; then
  PARTS="redirect|redirect|$ONLY|4
dcapi|dc-api|$ONLY|2"
else
  PARTS="redirect-wallet|redirect|RP_WS_*|4
redirect-providers|redirect|RP_PP_*,RP_AP_*|4
dcapi-wallet|dc-api|RP_WS_*|2
dcapi-providers|dc-api|RP_PP_*,RP_AP_*|2"
fi
port="$BASE_PORT"
names=()
while IFS='|' read -r name flow cases concurrency; do
  part "$name" "$port" "$flow" "$cases" "$concurrency" &
  PIDS+=($!)
  names+=("$name")
  port=$((port + 2))
done <<< "$PARTS"

fail=0
for i in "${!names[@]}"; do
  name="${names[$i]}"
  code=0
  wait "${PIDS[$i]}" || code=$?
  echo "### $name"
  report="$(find "$WORK/reports/$name" -name report.json 2>/dev/null | head -1)"
  if [[ -z "$report" ]]; then
    echo "  FAIL  the suite made no report:"
    tail -20 "$WORK/$name-suite.log"
    fail=1
    continue
  fi
  # What the artifacts keep: the verdicts, not the credentials.
  jq '[.results[] | {testCase, flow, verdict, knownFinding, reason, steps: [.steps[]? | {step, verdict, reason}]}]' "$report" > "$WORK/$name-results.json"
  jq -r 'group_by(.verdict)[] | "  \(.[0].verdict): \(length)"' "$WORK/$name-results.json"
  jq -r '.[] | select(.knownFinding) | "  note  \(.testCase): \(.knownFinding)"' "$WORK/$name-results.json"
  if [[ "$code" -ne 0 ]]; then
    fail=1
    echo "  FAIL  the suite exited $code; what failed that isn't known, or didn't run to a verdict:"
    jq -r '.[] | select(.verdict != "PASS" and .verdict != "NOT APPLICABLE" and (.knownFinding | not))
      | "    \(.verdict) \(.testCase): \(.reason // ([.steps[] | select(.verdict != "PASS") | .reason] | join("; ")) | .[0:300])"' "$WORK/$name-results.json"
  fi
  if grep '^known finding no longer fails' "$WORK/$name-suite.log"; then
    echo "  FAIL  a known difference is gone: update adapter/known-findings.yaml and the README"
    fail=1
  fi
done

# Nothing went missing, at the pinned suite.
if [[ -z "$ONLY" && "$REF" = "$EUDI_PCAF_PIN" ]]; then
  while read -r flow runs skipped; do
    got="$(jq -rs --arg f "$flow" 'add | map(select(.flow == $f)) | "\(length) \(map(select(.verdict == "NOT APPLICABLE")) | length)"' "$WORK"/*-results.json)"
    if [[ "$got" = "$runs $skipped" ]]; then echo "  ok    $flow: $runs runs, $skipped of them not applicable"
    else echo "  FAIL  $flow: runs and not applicable are $got, not $runs $skipped"; fail=1; fi
  done <<< "$PINNED_RUNS"
fi

if [[ "$fail" -eq 0 ]]; then echo "RESULT: every case behaved as expected"; else echo "RESULT: FAILED (logs in $WORK)"; fi
exit "$fail"
