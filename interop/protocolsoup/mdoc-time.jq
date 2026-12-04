# All times are canonical UTC. A credential can be signed at either
# midnight bracketing its issuance, including either certificate boundary.
def mdoc_outcome($config; $first; $last; $signer):
  def issuance_midnight: . == $first or . == $last;
  def signer_valid: . >= $signer.not_before and . <= $signer.not_after;
  if .stage == "done" then
    .received[0]
    | select(.copies > 0 and (.mdoc_signed | length) == .copies)
    | select(all(.mdoc_signed[]; issuance_midnight and signer_valid))
    | "wallet accepted the issuance signed at \(.mdoc_signed | unique | join(", ")) within the Document Signer certificate's validity"
  elif .stage == "credential" and ((.received // []) | length == 0) then
    .error as $error
    | [$first, $last] | unique[]
    | select(signer_valid | not)
    | select($error == "walletflow: credential \($config | tojson) is invalid: wallet: verify issued credential: issuer certificate: mdoc: MSO signed \(.), outside the document signer certificate's validity")
    | "wallet refused the mdoc signed at \(.) outside the Document Signer certificate's validity"
  else empty end;
