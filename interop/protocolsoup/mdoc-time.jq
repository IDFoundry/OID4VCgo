# All times are canonical UTC. A credential can be signed at either
# midnight bracketing its issuance, including either certificate boundary.
def mdoc_outcome($first; $last; $signer):
  def issuance_midnight: . == $first or . == $last;
  def signer_valid: . >= $signer.not_before and . <= $signer.not_after;
  select(.stage == "done") | .received[0]
  | select(.copies > 0 and (.mdoc_signed | length) == .copies)
  | select(all(.mdoc_signed[]; issuance_midnight and signer_valid))
  | "accepted every copy, signed at \(.mdoc_signed | unique | join(", ")), within the Document Signer certificate's validity";
