# Run with jq -n -L interop/protocolsoup -f interop/protocolsoup/test-mdoc-time.jq.
include "mdoc-time";

def received($times): {stage: "done", received: [{copies: ($times|length), mdoc_signed: $times}]};
def refused($at): {stage: "credential", error: "walletflow: credential \"mdoc\" is invalid: wallet: verify issued credential: issuer certificate: mdoc: MSO signed \($at), outside the document signer certificate's validity"};

"2026-12-02T00:00:00Z" as $first | "2026-12-03T00:00:00Z" as $last
| {not_before: "2026-12-02T23:52:08Z", not_after: "2027-12-02T23:52:08Z"} as $signer
| [
    ["before midnight", refused($first), true],
    ["after midnight", received([$last, $last]), true],
    ["wrong refusal after midnight", refused($last), false],
    ["wrong acceptance before midnight", received([$first]), false],
    ["non-midnight copy", received([$last, "2026-12-03T00:00:01Z"]), false],
    ["stale midnight", received(["2026-12-01T00:00:00Z"]), false],
    ["stale refusal", refused("2026-12-01T00:00:00Z"), false],
    ["inclusive certificate boundary", received([$last]), true, {not_before: $last, not_after: $last}],
    ["valid batch covering both days", received([$first, $last]), true, {not_before: $first, not_after: $last}],
    ["past certificate expiry", refused($last), true, {not_before: $first, not_after: "2026-12-02T23:59:59Z"}],
    ["missing copy evidence", (received([$last]) | .received[0].copies = 2), false],
    ["wrong refusal reason", {stage: "credential", error: "request failed"}, false],
    ["partial receipt plus refusal", (refused($first) | .received = [{}]), false]
  ][]
| . as [$case, $report, $expected, $custom_signer]
| ([$report | mdoc_outcome("mdoc"; $first; $last; ($custom_signer // $signer))] | length == 1) as $actual
| if $actual == $expected then empty else error($case) end
