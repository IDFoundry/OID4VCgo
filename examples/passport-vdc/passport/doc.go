// Package passport turns a gmrtd portable passport file into verified,
// format-neutral Evidence: the holder's identity attributes, portrait,
// and the file itself — which a verifier re-verifies with the same
// Verify call.
//
// It is the only part of the passport-vdc demo that depends on gmrtd.
// Everything downstream — the mso_mdoc and dc+sd-jwt encoders, the
// OID4VCI issuer — works from Evidence alone.
//
// # What verification proves
//
// Verify runs gmrtd's Passive Authentication (SOD signature, data-group
// hashes, Document Signer → CSCA chain) and refuses anything gmrtd does
// not report as DataTrusted. That proves the data is authentic: the
// issuing country signed it. It does not prove the person presenting
// the file holds the passport — a portable file can be copied. Nor
// does it establish chip authenticity: Verify passes gmrtd neither
// WithTrustedSource nor WithAAChallenge, so gmrtd treats the file as
// coming from a reader this issuer doesn't control and counts none of
// the chip authentication evidence it may carry (Chip Authentication,
// PACE-CAM, Active Authentication: a modified reader could record it
// without the chip), and Evidence.Checks.ChipAuthenticity reads "n/a".
// Binding a read to this issuance needs an issuer-chosen Active
// Authentication challenge (gmrtd's reader.Reader.WithAAChallenge,
// checked with verifier.Verifier.WithAAChallenge), the one piece of
// evidence a reader can't record ahead of time without the chip, which
// this demo does not yet use.
package passport
