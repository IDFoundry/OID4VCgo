# Agent guidance

This file is for AI coding agents working in this repo. It doesn't replace
[CONTRIBUTING.md](CONTRIBUTING.md) — read that first for the
conformance-first philosophy, commit message format, and pre-PR checklist.
This file adds agent-specific process notes.

## Workflow

- Never push directly to `main`, even if asked to just "push" — always
  work on a feature branch, open a PR, and wait for CI to go green before
  merging.
- Only sync a local `main` after the user has confirmed the PR is actually
  merged (e.g. via `gh pr view <n> --json state,mergedAt`) — don't assume,
  and don't merge a PR yourself unless explicitly told to.
- Releases are computed from commit messages (git-cliff, `cliff.toml`):
  every commit message must be a real [Conventional Commits](https://www.conventionalcommits.org/)
  type (`fix:`, `feat:`, `feat!:`/`fix!:` for breaking, or `docs:`/
  `chore:`/`test:`/`refactor:`/`ci:` for anything that shouldn't bump the
  version) — see CONTRIBUTING.md's "Commit messages" section. Don't invent
  non-standard types.
- The library is v1, and [COMPATIBILITY.md](COMPATIBILITY.md) is in
  force: every v1 release keeps the Go API, what is sent and what is
  stored. A change that breaks one of those can't be released in v1,
  so raise it before making it. `sqlstore` and `svglogo` are still v0,
  where a breaking change is released as before.
- Once a component is at v1.0.0, no commit to it is marked breaking and
  none changes its Go API incompatibly: CI's `api-compat` job fails
  either (CONTRIBUTING.md's "Commit messages", COMPATIBILITY.md).
- Nothing is released until someone prepares a release merge request
  with `.gitlab/scripts/release-prep.sh` and it's merged (by a human, or
  on explicit instruction); the `release` job then tags it. See
  CONTRIBUTING.md's "Releasing" section.
- Write PR descriptions (and commit messages) as a focused summary of what
  changed and why — never narrate the conversation that produced it.
- Pinning a FAPIgo release that tightens a production check or fixes a
  vulnerability passes that on to OID4VCgo's own users, so it's a
  `fix(deps):` with an UPGRADING.md entry, not a `chore`. FAPIgo is v1
  too, so a pin can't break the Go API, and it is never marked
  breaking.
- Fix a release's wording by editing its `CHANGELOG.md` section in the
  release merge request before merging it: that section becomes the
  GitLab release's notes.

## Relationship to FAPIgo

OID4VCgo is a sister library to [FAPIgo](https://github.com/IDFoundry/FAPIgo)
(`go-fapi` in this checkout's sibling directory), reusing FAPIgo's public
`server`/`client`/`keys`/`storage`/`fapihttp` packages for the FAPI 2.0
Security Profile Final machinery HAIP requires (PAR, DPoP, PKCE S256, `iss`
in the authorization response, RFC 8414 metadata). It cannot import
FAPIgo's `internal/` packages — that's a real Go module boundary, not a
style choice — so anything OID4VCgo needs from FAPIgo's protocol core must
already be, or become, one of FAPIgo's public packages.

One specific dependency, now resolved: HAIP requires Wallet Attestation (a
client-attestation-JWT-based OAuth2 client authentication mechanism,
[`draft-ietf-oauth-attestation-based-client-auth-07`](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-07))
in place of FAPI 2.0's normal `private_key_jwt`/mTLS client auth. FAPIgo's
`server` side supports this — `storage.ClientAuthMethodAttestation`,
`server.Config.AttestationBasedClientAuthentication`, and
`server.Dependencies.AttesterTrust` (`X5CAttesterChain`, whose
`IssuerBinding` ties the attester certificate to the client's attester —
`AttesterIssuerBoundToAnchor` also binds each trust anchor to the
attesters it may vouch for — or `RegisteredAttesterKeys`, whose `Keys` is
a `keys.AttesterKeySource` of the attesters' own keys, never the
clients') — so an Authorization Server pairing with `issuer` can verify
an incoming Wallet Attestation.
The *client* side landed in [FAPIgo PR #317](https://github.com/IDFoundry/FAPIgo/pull/317)
(commit `ca54d10`, `go.mod` is pinned past it): `fapigo/client.Dependencies.Attestation`
(an `AttestationSource` holding the wallet's own out-of-band-issued Client
Attestation JWT) plus `Config.Algorithms.ClientAttestationPoP` drive the
Authorization Code Flow's Client Attestation + PoP JWT pair — see
`wallet/doc.go`'s own note. Proven end to end (a real `fapigo/client`
wallet against a real `fapigo/server`/`issuer` pairing, not just each
side's own unit tests) by `cmd/conformance-issuer`'s own
`TestFullFlow_RealClientDrivesAttestationAuth`.

Separately (found while reviewing the Issuer role's own `SKIPPED`
conformance modules against the actual HAIP text, see
`conformance/issuer/README.md`'s `fail-invalid-key-attestation-signature`
entry): HAIP §4.5.1 has an unconditional "Wallets MUST support key
attestations" requirement, distinct from Wallet Attestation above
(that's client authentication; this is the proof-of-possession key
*format* a Wallet sends in a Credential Request, OID4VCI Appendix D) —
don't conflate the two "attestation" requirements. This is now built
and proven live: `wallet.Wallet.GenerateAttestationProof` plus the
`attestation` package (Key Attestation JWT issuance per Appendix D.1)
implement it, and `cmd/conformance-wallet`'s `-proof-type attestation`
and `-proof-type jwt-key-attestation` drive it against the suite's own independent validation — see
`conformance/wallet/README.md`'s own "Status" section.

See [SPECIFICATIONS.md](SPECIFICATIONS.md) for the exact spec/draft
versions this repo targets, and [ARCHITECTURE.md](ARCHITECTURE.md) for
package layout and design rationale as it's built out.

## Mobile, the DC API and proximity

- `mobile/` is a separate Go module (gomobile's façade over
  `walletflow`), with the Swift package and iOS demo under
  `mobile/ios` and the Kotlin library and Android demo under
  `mobile/android`. [mobile/MOBILE.md](mobile/MOBILE.md) is the design and its
  per-phase findings; record what a phase finds there.
- The gomobile API is versioned: [`mobile/ABI.md`](mobile/ABI.md)
  documents every call and JSON shape, and an incompatible change bumps
  `ABIVersion` in `mobile/mobile.go`.
- The Swift and Kotlin libraries are released by hand, by GitLab's
  `wallet-swift-release-*` and `wallet-kotlin-release-*` jobs, into
  their own publish-only repositories, independently of
  the library releases (mobile/README.md).
  Both release from the same commit with the same version. The scripts
  they run (`mobile/ios/package-swift-release.sh`,
  `mobile/android/package-kotlin-release.sh`) write those repositories'
  READMEs: edit them there, never in the published repository.
- Which entry point answers a Digital Credentials API request depends
  on its `protocol`: `openid4vp-v1-*` is OpenID4VP
  (`walletflow.StartDCAPIPresentation`, `wallet.ParseDCAPIRequestDataContext`;
  Android's route), and `org-iso-mdoc` is ISO/IEC TS 18013-7 Annex C
  (`walletflow.StartMdocPresentation`, `mdocdcapi`; Safari's, so iOS's).
- `proximity` carries no radio: the native libraries carry BLE GATT
  (and chunking) and the NFC tag connection, and hand Go whole messages
  or, for NFC, single APDUs (`proximity/nfcapdu` does the APDU, Type 4
  Tag, TNEP and DO53 protocols without I/O). Keep platform radio APIs,
  threads and timers out of the Go packages.
- The ISO standards these packages implement are paid documents: cite
  their section numbers, but never commit their text.

## Where conformance-suite knowledge lives

All four roles are OpenID Certified (OID4VCI + HAIP Issuer and Wallet,
OID4VP + HAIP Verifier and Wallet, as OID4VCgo 0.12.0) — see
[`conformance/README.md#oidf-certification`](conformance/README.md#oidf-certification).
Certification is done, not future work; what remains is keeping later
releases conformant.

[`conformance/README.md`](conformance/README.md) — mirrors FAPIgo's own
`conformance/*/README.md` documentation convention. All four binaries
(`cmd/conformance-verifier`, `cmd/conformance-wallet-vp`,
`cmd/conformance-issuer`, `cmd/conformance-wallet`) exist, compile,
and have now been run against a real, locally-run OIDF conformance
suite instance. The wallet command also has local tests for its harness.
`cmd/conformance-wallet` — the OID4VCI Wallet role, the one FAPIgo
used to block entirely — drives `oid4vcgo/wallet`/`fapigo/client`
against the suite's own emulated Authorization Server and Credential
Issuer, since for this role the suite plays that side, not this repo's
own binary. Now covers every non-battery module across all three
issuance-mode/encryption crossings, the generic FAPI2SP client
battery, both Key Attestation conveyance methods, `issuer_initiated`,
the base non-HAIP plan, and `mso_mdoc` — including
`client-attestation-challenge`, proof that FAPIgo's Wallet Attestation
support (PRs #317/#318) interoperates with the suite's own independent
implementation, not just this repo's in-process tests. See
`conformance/wallet/README.md`.

One specific historical finding, worth keeping as an example of the
process rather than as current status: `cmd/conformance-issuer`'s own
`happy-flow` module was once blocked on `fapigo/server`'s own
`Config.Extensions` (an `*extension.Registry`) rejecting any
authorization parameter without a pre-registered `extension.Definition`
— the OIDF suite's own PAR-2.1–PAR-2.4 check sends one randomly-named
extra parameter expecting it to be silently ignored (RFC 9126/6749),
which this design couldn't accommodate. Raised with FAPIgo's
maintainers as a design question rather than filed as a plain bug;
they agreed and shipped `fix!: ignore unrecognized authorization
request parameters at PAR/CIBA` (FAPIgo PR #304, commit `597f2a7`) — an
unregistered parameter is now silently dropped instead of failing the
request. This is the pattern this file's own "flag it, don't reach into
`fapigo/server` internals" boundary is meant to enable: OID4VCgo
surfaces a real cross-repo finding via a live conformance run, FAPIgo's
own maintainers decide and fix it upstream, OID4VCgo pins and
re-verifies — not something to work around locally. `cmd/conformance-issuer`
has since gone on to cover every OID4VCI-specific module, the generic
FAPI2SP battery, the base non-HAIP plan, and `mso_mdoc`; see
`conformance/README.md` and each role's own `conformance/*/README.md`
"Status" section for current per-role numbers rather than trusting a
specific module count repeated here — they change as coverage grows,
and this file isn't the place they're kept in sync.

Besides the OIDF suite, `polaris-interop.yml`, `eudi-interop.yml`,
`waltid-interop.yml`, `multipaz-interop.yml`, `credo-interop.yml`,
`eudiplo-interop.yml` and `protocolsoup-interop.yml` run OID4VCgo against independent implementations on each pull
request, daily and on each release, with negative controls asserted
by their reasons: the refusing side's own error, or, where it gives
none that tells, by
elimination, documented beside the control (the refused case differs
from a passing one in one thing alone), as for Keycloak's refusal of a
revoked Wallet Attestation in the EUDI PID Issuer run and Wallet2's
of an untrusted attester's in the walt.id run. Where the other side
accepts what it should refuse, a known upstream gap, the run notes it
instead of failing, and fails once that changes.
GitLab's `interop-pcaf` job runs the verifier against eudi-pcaf, a
conformance suite for EUDI Relying Parties (`interop/pcaf`); its known
differences are OID4VCgo's own, each deliberate or awaiting a decision.
`conformance/README.md`'s "Interop with …" sections and
`interop/<implementation>/README.md` hold their cases, the other
side's deviations (found by these runs, and reported upstream only
when the user says so), and how to move each pin, which is done by
hand after reading the release.
