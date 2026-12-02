# Inputs are the wallet outcome and Verifier2's report for the same session.
# Verifier2 1.3.0 gives the wallet a generic error description. Its session
# report retains the policy or exception that caused the refusal.
def oauth_error($status; $code):
  .status == $status and ((.body | fromjson).error == $code);

def failed_pid_policy($name):
  {"dc+sd-jwt/nonce-check": "NONCE_MISMATCH:", "dc+sd-jwt/audience-check": "AUDIENCE_MISMATCH:"}[$name] as $reason
  |
  keys == ["pid"] and
  (.pid | keys == [$name] and
    (.[$name] | .success == false and .policy_executed.policy == $name and
      any(.errors[]; .error == "PresentationValidationException" and (.message | startswith($reason)))));

. as [$wallet, $session]
| $wallet.stage == "response"
  and ($wallet.tampered.changed | startswith($change))
  and $session.status == "FAILED"
  and $session.failure.type == "presentation_validation"
  and (if $policy == "" then
         ($wallet.tampered.reply | oauth_error(503; "temporarily_unavailable"))
         and ($session.failure.reason | startswith("Internal verification error: UnreachableDisclosuresException: Invalid disclosures:"))
       else
         ($wallet.tampered.reply | oauth_error(400; "invalid_request"))
         and ($session.failure.failed_policies | failed_pid_policy($policy))
       end)
