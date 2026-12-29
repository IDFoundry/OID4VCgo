# Run with jq -n -L interop/protocolsoup -f interop/protocolsoup/test-mdoc-time.jq.
include "mdoc-time";

def received($times): {stage: "done", received: [{copies: ($times|length), mdoc_signed: $times}]};

"2026-12-02T00:00:00Z" as $first | "2026-12-03T00:00:00Z" as $last
| {not_before: "2026-12-01T23:52:08Z", not_after: "2027-12-01T23:52:08Z"} as $signer
| [
    ["batch", received([$first, $first]), true],
    ["batch covering both days", received([$first, $last]), true],
    ["inclusive certificate boundary", received([$last]), true, {not_before: $last, not_after: $last}],
    ["accepted though signed before the certificate", received([$first]), false, {not_before: "2026-12-02T23:52:08Z", not_after: "2027-12-02T23:52:08Z"}],
    ["accepted though signed after the certificate", received([$last]), false, {not_before: $first, not_after: "2026-12-02T23:59:59Z"}],
    ["one copy outside the certificate", received([$first, $last]), false, {not_before: $last, not_after: $last}],
    ["non-midnight copy", received([$last, "2026-12-03T00:00:01Z"]), false],
    ["stale midnight", received(["2026-12-01T00:00:00Z"]), false],
    ["no copies", received([]), false],
    ["missing copy evidence", (received([$last]) | .received[0].copies = 2), false],
    ["refused", {stage: "credential", error: "refused", received: []}, false]
  ][]
| . as [$case, $report, $expected, $custom_signer]
| ([$report | mdoc_outcome($first; $last; ($custom_signer // $signer))] | length == 1) as $actual
| if $actual == $expected then empty else error($case) end
