// Package attestation implements OID4VCI 1.0's two attestation
// mechanisms:
//
//   - Appendix D, Key Attestation: a JWT a Wallet's key storage
//     component (or Wallet Provider) issues, vouching for the security
//     properties of one or more cryptographic keys — fully
//     self-contained in this package (keyattestation.go): issuance,
//     parsing, verification, and matching a Credential Request proof's
//     signing key against the attested set (Appendix D.1's own MUST:
//     "the Credential Issuer MUST validate that the JWT used as a proof
//     is signed by a key contained in the attestation").
//
//   - Appendix E, Wallet Attestation. IssueWalletAttestation issues the
//     Client Attestation JWT with wallet_name, wallet_link and status.
//     FAPIgo verifies the Client Attestation and proof of possession.
//     Its server.ClientAttestationStatusChecker receives the signed claims
//     in server.VerifiedClientAttestation.Claims. The HAIP status checker
//     reads status there. ParseWalletAttestationClaims is a decoder for
//     callers that already authenticated the exact compact JWT.
package attestation
