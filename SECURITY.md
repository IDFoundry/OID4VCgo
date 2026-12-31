# Security Policy

OID4VCgo implements OpenID4VCI + OpenID4VP under the HAIP 1.0 profile —
protocol code intended to run in high-assurance, security-critical
deployments (digital identity wallets, credential issuers and verifiers).
If you believe you've found a vulnerability (a protocol violation, a
cryptographic weakness, an authentication/authorization bypass, or
anything else with security impact), please report it privately rather
than opening a public issue.

## Reporting a vulnerability

Sign in to GitLab and open a new [project issue](https://gitlab.com/idfoundry/oid4vcgo/-/issues/new)
with **This issue is confidential** ticked. A confidential issue is
visible only to you and to project members with at least the Reporter
role, so put the report itself in it: the affected package and version
(or the mobile release's source commit), what you observed and how to
reproduce it. A maintainer answers there, and moves the exchange to
another private channel if the report needs one.

If you can't make the issue confidential, open one with the title
“Request for a private reporting channel” and nothing else. That issue
is public, so include only the request for contact, with no hint of the
area affected. A maintainer will arrange a private channel for the
report, logs and affected versions.

## Supported versions

Security fixes go into the latest release of the library only: see the
[GitLab releases](https://gitlab.com/idfoundry/oid4vcgo/-/releases)
for the current tag. Earlier releases aren't patched. Within v1 the
latest release is a compatible upgrade from any other
([COMPATIBILITY.md](COMPATIBILITY.md)), so taking a fix means updating
the version you require. We accept reports against the latest tag and
`main`, and expedite urgent fixes under the response targets below.
Adopters on a release before v1.0.0 should upgrade to the latest
release for security fixes; [UPGRADING.md](UPGRADING.md) says what each
release on the way changed.
This reporting channel also covers the sqlstore module
and the Swift and Kotlin OID4VCWallet releases, which have versions of
their own. Include the package version
and the mobile release's source commit when applicable.

## Release governance

One maintainer currently administers the project, uses AI assistance and can
merge their own changes. Release approval can be performed by the initiator.
For each security-sensitive change, the merge record names the author,
the people who reviewed it, and whether AI assisted. When the author
performed the review alone, record that explicitly. The release review links
to those records. For a private fix, keep the review record with the private report until
disclosure allows a public reference.
Adopters that require independent review can pin a release and review changes
to the security-sensitive packages before upgrading. The tagged changelog and
linked pull requests record the changes between releases. Since the audit
of `28695e09`, [PR #1201](https://github.com/IDFoundry/OID4VCgo/pull/1201)
changed the shared web-origin host validation. Record security-relevant merges
here until their fixes appear in the advisory index.

## Active advisories

**High severity.** PostgreSQL tenants sharing a PgBouncer transaction pool
and selecting their schemas through the client connection can read or write
another tenant’s records. The affected sqlstore releases are OID4VCgo
v0.1.0–v0.19.1 and FAPIgo v0.1.0–v0.13.0. Isolate tenants by database or
backend role and reconcile earlier writes before resuming traffic.
The first fixed sqlstore releases are OID4VCgo v0.20.0 and FAPIgo v0.13.1.
Set `Options.Schema` on every PostgreSQL tenant handle in both libraries.
Apply OID4VCgo migration 0015 over a verified direct connection before
starting updated replicas.
[Deployment and recovery procedure](DEPLOYING.md#every-role-the-database) ·
[OID4VCgo advisory](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-xgq3-xgg6-qm5g) ·
[FAPIgo advisory](https://github.com/IDFoundry/FAPIgo/security/advisories/GHSA-gg5c-hm54-2v4h)

## Fixed vulnerabilities

| Finding | Severity | Affected deployments and versions | First release with remediation | Operator action |
|---|---|---|---|---|
| [Legacy certificate algorithms under Go FIPS-only enforcement](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-fmc4-qq9x-h97m) | Low overall. The advisory details the CVSS 8.2 background refresher scenario. | Deployments enforcing FIPS-only mode on v0.2.0–v0.95.0 or predecessor module `oid4vcigo` v0.1.0. The CRL path applies from v0.53.0 and key-identifier derivation from v0.84.0. | v0.96.0 on `github.com/idfoundry/oid4vcgo` | Upgrade the Go module and restart services and background CRL refreshers. Migrate from the predecessor module if applicable. |
| [Wallet consent for SD-JWT presentations](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-hf47-8784-m3rx) | Low | Wallets displaying SD-JWT consent previews on v0.18.0–v0.96.0, or selecting array entries by value on v0.42.0–v0.96.0. | Go v0.96.1, Swift and Kotlin 0.48.0 | Display selected claims, claims disclosed with them, and the names of signed credential metadata before asking the holder to approve. |
| [SD-JWT VC verification](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-mh7m-v8j8-3jxh) | Low | SD-JWT VC verifiers on v0.2.0–v0.96.0 and predecessor module `oid4vcigo` v0.1.0. | v0.96.1 on `github.com/idfoundry/oid4vcgo` | Migrate from the predecessor module if applicable. Declare any issuer digest other than SHA-256. Continue to require and verify holder binding wherever the application relies on it. |
| [Attestation status freshness and key rotation](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-xc8w-4hv2-vxmc) | Low | Attestation status checkers on v0.64.0–v0.96.0. HTTP cache interval handling applies from v0.69.0. | v0.96.1 | Set a positive maximum signed list age for bounded freshness. Keep prior attestations checkable throughout rotation using the [Wallet Provider overlap or drain procedure](DEPLOYING.md#wallet-provider). |
| [Credential Issuer grant ownership](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-47xj-x6rq-qfm5) | Low | Issuers accepting tokens from multiple authorization servers on v0.15.0–v0.95.0. The FAPIgo adapter is affected from v0.21.0. | v0.96.0 | Scope holder lookups and stored records to the verified token issuer. Drain or expire outstanding multi-server records before upgrading every reader and writer. |
| [Wallet Provider status-list retirement](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-pmgp-8x4p-q6j3) | Low | Replicas on v0.82.0–v0.94.0 using the same list period, close to the longest attestation lifetime, when the list reaches capacity. | v0.95.0, selected by sqlstore v0.21.1 | Pause older sweep jobs during rollout. Allow one more period of index storage and resume sweeping on the updated binary. |
| [Shared Wallet Provider status-list periods](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-3m5m-cqv3-grm2) | Low | Wallet Provider replicas using different status-list periods on v0.68.0–v0.93.0. Automatic sweeping shipped in v0.69.0. | v0.94.0, with migration 0016 in sqlstore v0.21.0 | Use the same base URI and period on every replica and maintenance job. If periods already differ, pause sweeping while reconciling lists and revocations. |
| [Certificate roles for key attestation](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-pgm9-g4rr-643h) | Medium | Issuers using built-in X.509 resolvers with a multi-role CA on v0.7.0–v0.56.0, or overlapping roots without distinct leaf policies on v0.57.0–v0.86.0. | v0.57.0 adds leaf-role checks. v0.87.0 also checks overlapping roots. | Separate Wallet Provider signer roots from wallet proof-key roots. For a shared CA, require a provider-specific purpose or policy in addition to the default leaf checks. |
| [By-reference issuer offers](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-6q74-5p87-ppjf) | Medium | Issuers serving by-reference credential offers on v0.2.0–v0.93.0, or the predecessor `oid4vcigo` v0.1.0. | v0.94.0 on `github.com/idfoundry/oid4vcgo` | Deploy shared offer-storage keys and follow the migration window for existing references and codes. Restrict access to older backups. |
| [Certificate revocation freshness](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-897q-xv42-qw9p) | Medium | CRL refreshers trusting different CA keys with the same subject name on v0.55.0 or v0.56.0. | v0.57.0 | Keep freshness state for each CA key. During rollover, serve a current CRL for each CA still validating credentials. |
| [Shared Credential Issuer stores](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-vm57-385p-mpvj) | Medium | Issuers sharing nonce, pre-authorized code, deferred transaction or notification records, v0.2.0–v0.56.x and predecessor module `oid4vcigo` v0.1.0. | v0.57.0 on `github.com/idfoundry/oid4vcgo` | Isolate stores during migration. Persist and return each record’s `Owner` and check ownership before consuming a nonce. Expire or reissue records of unknown ownership. |
| [Audience of pre-authorized access tokens](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-rgc9-96pm-m9wr) | Medium | Issuers sharing an Authorization Server and accepting a common audience in the documented pre-authorized flow, v0.40.0–v0.81.x. | v0.82.0 | Pass `RedeemedPreAuthorizedCode.Resource` into `IssueAccessTokenRequest.Resources` and require each Credential Issuer’s own audience when validating tokens. |
| [Consent for Credential Issuer resources](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-xpfm-p5mj-93m4) | Medium | Issuers sharing an Authorization Server and granting RFC 8707 resources through the documented authorization-code consent handler, v0.43.0–v0.81.x. | v0.82.0 | Call `Issuer.AuthorizationResources` during consent. Deny the grant on error and pass the returned resources into `GrantedAuthorization.Resources`. |
| [Status-list signer authorization](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-qx4g-rw9q-9789) | High | Wallets and verifiers checking status across shared trust anchors or with delegated signers, v0.25.0–v0.83.0. The advisory lists the affected versions for each verification path. | v0.84.0 covers all listed paths. | Bind the status signer to the credential issuer and explicitly authorize any delegation for that issuer. |
| [Key Binding JWT time claims](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-922v-vpvp-2x8f) | Medium | SD-JWT presentations relying on the holder proof’s expiration or not-before claim, v0.2.0–v0.43.0 and predecessor module `oid4vcigo` v0.1.0. | v0.44.0 | Upgrade to `github.com/idfoundry/oid4vcgo`. Migrate from the predecessor module if applicable. |
| [Certificate validity at an explicit verification time](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-x2g4-crqq-v8x3) | Low | Credential issuer chains, v0.19.0–v0.43.0, and status-list signer chains, v0.19.0–v0.44.0, when the caller selects a verification time. | v0.44.0 for credentials and v0.45.0 for both paths. | Recheck historical decisions where the signer certificate’s validity differed between the selected time and wall time. |
| [GAP-PG-CONCURRENCY-3](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-93hc-8hjj-3j8f) | Medium | Tenants sharing a sealing key on sqlstore v0.1.0–v0.14.x. On v0.15.0 and later, exposure continues with an empty or shared `SealContext`, or while accepting records sealed without a context. | sqlstore v0.15.0 introduced opt-in tenant binding | Use a separate sealing key per tenant or complete the [migration to a unique tenant context](DEPLOYING.md#every-role-the-database), including disabling `ReadWithoutSealContext`. |
| [VER-1](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-g7f2-mm5p-vr5x) | Medium | Verifiers authorizing by issuer name across co-trusted CAs, v0.44.0–v0.83.x | v0.84.0 | Bind authorization to the verified issuer anchor or use RootsByVCT. |
| [F1](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-hm36-mmjx-p5gp) | Medium–High (review rating) | Android Wallet Providers relying on instance key evidence, v0.66.0–v0.80.x | v0.81.0 | Persist instance key evidence facts in custom stores and renew legacy keys. |
| [F2](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-vmh3-6q96-5hjh) | Medium | App Attest Wallet Providers changing their accepted apps or development policy, v0.72.0–v0.80.x | v0.81.0 | Recheck registered instances and revoke outstanding attestations as needed. |
| [F3](https://github.com/IDFoundry/OID4VCgo/security/advisories/GHSA-h4fg-h356-xfqm) | Medium | Deferred issuance by credential identifier, v0.2.0–v0.80.x (also the predecessor module v0.1.0) | v0.81.0 | Persist the identifier in custom stores. Expire legacy records or use v0.84.0 or later, which refuses unmarked records. |


## Certificate revocation

The built-in CRL checker requires complete, direct lists. It skips every list with an issuing distribution point, including lists partitioned only by name. Deployments using partitioned CRLs need a custom `certrevocation.Checker`. `AllowNoRevAvail` explicitly permits an RFC 9608 leaf exception. Each issuing intermediate still requires current revocation data.

Mobile wallets and proximity readers limit manually supplied CRLs to 1 MiB
of DER per list, 8 MiB of DER per set, and 12 MiB of PEM input. Prefer
`RefreshCRLs` for distribution points. Bound app-managed downloads before
passing them to `SetCRLs`.

A verified X.509 chain says nothing about a certificate its CA has since
revoked. The verifier's issuer trust checks revocation:
`verifier.X5CIssuerKeyResolver` and `verifier.X5ChainIssuerKeyResolver`
require a `Revocation` (a `certrevocation.Checker`) and accept a
credential only through a verified path from its issuer's certificate
to a trust anchor on which no certificate is revoked. Supply your CAs'
CRLs with `certrevocation.CRLs{Lists: ...}`: fetch each CA's CRL from
the distribution point its certificates name (ISO/IEC 18013-5 Annex B
makes one mandatory for an IACA's), keep the parsed lists in memory and
refresh them before their nextUpdate. `certrevocation.Refresher` does
this for you: give it the distribution point URLs and the CA
certificates that sign their CRLs, run `go r.Run(ctx)`, and pass
`r.Checker()`. It fetches only from public addresses by default, keeps
the last good list when a fetch fails, and refuses a list that isn't
signed by one of those CAs (checked before the list is parsed) or is
older than the newest it has accepted from that CA, so an unreachable
or tampered-with distribution point (CRLs are often served over plain
http) can't evict or roll back a good list. Bind each URL to its CA with `URLIssuers`, and persist what
`OnAccept` hands over to pass back as `Floors` on restart. A missing or
stale CRL fails closed, so monitor `OnError` (DEPLOYING.md's
[Observability](DEPLOYING.md#observability) section). A trust anchor that isn't self-signed, a
pinned leaf or an intermediate CA among the roots, is checked against
its CA's CRL too, so that CA's certificate must be in `CRLs.Issuers`
(`r.Checker()` sets the Refresher's own `Issuers` there), or the
anchor is refused. This also applies when an mdoc’s MSO names the certificate for a status list or identifier list. Supply that certificate’s issuer and its current CRL when the named certificate is not self-signed. Where revocation is checked, put only self-signed
roots in the trust anchors, not a CA's whole chain: an intermediate
there needs its own CA's CRL. The Refresher's rollback floor is kept
per CA, by name and key, so one CA can't raise another's by using its
name; `NewRefresher` refuses two `Issuers` by one name with different
keys unless `AllowSameNameIssuers` is set, as for a CA that re-keyed
under its name.
`certrevocation.NoCheck{}` declines the check explicitly, for
short-lived certificates or a trust framework that removes compromised
issuers from the anchor set itself.

Every other X.509 trust decision can check revocation too, through a
`certrevocation.Checker` beside the roots it applies to. Each role is
configured on its own, since `CRLs` fails closed for a CA it has no
current list from and an ecosystem may publish CRLs for some roles and
not others. A wallet must choose for each role it uses: outside
`Development`, `walletflow.New` refuses a role whose roots are set
without a Checker (`certrevocation.NoCheck{}` to decline), as
`wallet.New` does under `wallet.AssuranceProduction` for issuer metadata
and an `X5CVerifierRoots`, and the mobile `NewWallet` refuses a role
named in neither `revocation` nor `no_revocation_check`. Elsewhere — a
development wallet, or the standalone functions and reader-side options
below — a nil Checker checks nothing, and the certificate is trusted
from its chain and validity period alone:

- a wallet's issuer trust on receipt
  (`wallet.VerifyIssuedCredentialParams.IssuerRevocation`,
  `walletflow.Config.IssuerRevocation`);
- a Verifier's request-signing certificate
  (`wallet.X5CVerifierRoots.Revocation`);
- signed issuer metadata (`wallet.Config.IssuerMetadataRevocation`,
  `walletflow.Config.IssuerMetadataRevocation`);
- a registrar's certificate (`registration.Registrars.Revocation`,
  `walletflow.Config.RegistrarRevocation`);
- an mdoc reader's certificate (`proximity.ReaderTrust.Revocation`,
  `mdocdcapi.ReaderTrust.Revocation`,
  `walletflow.Config.MdocReaderRevocation`);
- a proximity reader's document signer
  (`proximity.WithIssuerRevocation`, required at every assurance
  level);
- a status list signer (`statuslist.VerifyOptions.Revocation`,
  `walletflow.Config.StatusRevocation`; `verifier.StatusPolicy`
  passes it on from its `statuslist.Checker`, and requires it under
  `verifier.AssuranceProduction`);
- a key attestation's or jwt proof's certificate, at the issuer
  (`issuer.X5CAttestationVerifier.Revocation`,
  `issuer.X5CProofBindingKeyResolver.Revocation`), which
  `issuer.AssuranceProduction` requires, as `certrevocation.NoCheck{}`
  to decline.

The mobile library exposes them as the wallet's and reader's `crls` and
`revocation` configuration, and the wallet's `no_revocation_check`,
with `SetCRLs` to replace the lists before they expire
(`mobile/ABI.md`). `dcql.AKITrustedAuthoritiesChecker` checks none of
its own: the verifier hands it the path its issuer key resolver already
checked. A Wallet Attestation's signer is verified by
FAPIgo's server (`server.X5CAttesterChain`), whose `Revocation`
(`server.ClientCertificateCRLs`, or
`server.NoClientCertificateRevocationCheck{}` to decline) is required
since FAPIgo v0.62.0; the attestation's own status claim is checked by
`server.Dependencies.ClientAttestationStatus`, which production
requires (`haip.WalletAttestationStatusList` for a Token Status List,
`server.NoClientAttestationStatusCheck{}` to decline), and whose own
configuration `server.New` checks since FAPIgo v0.78.0. A key
attestation's status claim is checked by
`issuer.Dependencies.AttestationStatus`
(`issuer.StatusListAttestationStatus`). Both bind the Status List
Token's signer to the attestation's own key, or with
`ListSignerUnderAttesterCA` to the CA that issued its certificate. Since
FAPIgo v0.66.0 it also refuses a signer certificate issued for another
role (`server.DefaultAttesterLeafPolicy`) and an `x5c` carrying the
trust anchor.

## Wallet Provider revocation storage

The SQL store authenticates each sealed instance-key record returned by
a lookup, including its owning instance. Revoking an installation also
depends on the database returning every key for that instance and
preserving the current, unsealed status-index rows. Restrict database
writes and restore permissions to trusted services and operators. After
restoring a backup, reconcile subsequent revocations before publishing
status lists or resuming issuance. What the provider logs, and the hooks
to alert on, are in DEPLOYING.md's
[Observability](DEPLOYING.md#observability) section.

## Known limitations

On Android, production Kotlin wallets and readers apply the app's hostname-aware
TLS trust policy after Go validates the chain. Wallet status, identifier lists
and background CRL fetches also use it. An Android trust anchor alone cannot
extend Go's trust store. API 36 and later receive stapled OCSP data and TLS
timestamps. Earlier Android versions use their host-aware trust-manager API.

- **Pre-authorized offers.** Someone who obtains an offer or its reference
  can redeem it with an eligible wallet unless a separate Transaction Code
  is required. Deliver that code independently. Protect offer URLs, endpoint
  paths, logs and backups as bearer secrets. Protect unsealed offer bodies.
  Legacy storage exposes live references and uses a Transaction Code verifier
  keyed by the grant code. Complete the [offer storage migration](UPGRADING.md#credential-issuer-after-v0930)
  and restrict access to backups from before the cutover.

These are risks the library documents rather than closes: most because
closing them is up to a party it doesn't control, the rest because
they're not yet closed in the library.

- **Access tokens not restricted to one Credential Issuer.** A wallet
  asks for its access token for the offer's Credential Issuer (RFC 8707
  `resource`), but only the Authorization Server can restrict the token
  to that issuer: one that doesn't addresses it to itself, and every
  Credential Issuer it serves may take it for its own. Any offer's
  metadata can name any Authorization Server (`authorization_servers`),
  so the Credential Issuer a wallet sends its token to needn't be one
  the Authorization Server knows of or trusts. Two cases:
  - Under `walletflow.ProfileOpenID4VCI` a wallet takes a Bearer access
    token where the Authorization Server issues one (OpenID4VCI §13.2).
    The issuer the wallet presents it to can redeem it at another
    Credential Issuer using the same Authorization Server, for a
    credential about the End-User. `walletflow.ProfileHAIP` takes only
    DPoP-bound tokens, which the issuer can't present without the
    wallet's DPoP key.
  - DPoP doesn't stop the token's own holder. A token's subject is
    meaningful to the Credential Issuer it was issued for (a
    pre-authorized code's `Subject`, or the user its consent step
    signed in), and another Credential Issuer on the same Authorization
    Server, taking the token for its own, issues its own holder of that
    subject value's credential, to the token's holder. The wallet
    chooses the token's `resource`: a wallet that isn't honest asks,
    for one Credential Issuer's offer, for a token addressed to
    another. The library closes this only where the deployment wires
    all four of:
    - each `issuer.Issuer` refuses a token whose audience doesn't name
      it (`AuthorizedRequest.Audience`, which `issuer/fapiresource`
      reports, and which `AssuranceProduction` requires;
      `Config.AcceptedAccessTokenAudiences` opts out for an
      Authorization Server serving it alone, one of its
      `AuthorizationServers`). Set `serverresource.Options.Resource` to
      each Credential Issuer's identifier; a verifier of your own must
      report the audience;
    - each Credential Issuer's consent step grants only that issuer
      (`GrantedAuthorization.Resources` from
      `Issuer.AuthorizationResources`), and denies a request naming
      another resource. Left nil, the Authorization Server grants
      every resource the wallet named;
    - each pre-authorized token is issued with
      `RedeemedPreAuthorizedCode.Resource` alone, and so is its refresh
      token (`server.IssueAccessTokenRequest.Resources`), and the
      Token Request's own `resource` parameters go to
      `ExchangePreAuthorizedCodeRequest.Resources`, which refuses any
      other with `invalid_target`;
    - no Credential Issuer shares its identifier with an Authorization
      Server that serves others. Every token the Authorization Server
      issues without a resource is addressed to itself, and a
      Credential Issuer with that identifier takes it for its own,
      whichever issuer's grant it came from: a refresh token issued
      without `Resources`, or any grant from before the upgrade, then
      gets the holder of one issuer's grant another's credential. Give
      the Authorization Server an identifier of its own, or else
      confine every wallet client to the Credential Issuers with
      FAPIgo's `AllowedResources`, listing each: it then issues no
      token addressed to itself, and refuses the refresh of a grant
      made without resources with `invalid_target`. `issuer.New` can't
      tell an Authorization Server that serves others, so it can't
      refuse either setup, nor an `AcceptedAccessTokenAudiences` entry
      naming such an Authorization Server.

    `cmd/conformance-issuer`, the passport-vdc demo and `walletflowtest`
    wire all four: each is its own Authorization Server, serving no
    other Credential Issuer. Where the Authorization Server signs in
    subjects local to each Credential Issuer, a deployment missing any
    of them lets the holder of one issuer's account collect another
    issuer's holder's credentials.
- **Transaction code phishing.** A pre-authorized offer's PIN goes to
  the issuer the offer names, at `RedeemPreAuthorizedCode`, before the
  wallet sees anything that issuer signs: `IssuerRoots` judge an issuer
  only when its credential arrives. A phishing offer naming an
  attacker's issuer, beside a PIN prompt the holder believes is for a
  genuine service, hands the attacker the PIN, or a genuine offer's
  code and PIN once intercepted (OpenID4VCI 1.0's Security
  Considerations, "Transaction Code Phishing"). Credential trust is
  unaffected. So `walletflow.New` refuses a wallet that receives
  credentials without deciding which issuers' offers it takes, in one
  of three ways:
  - `Config.CredentialIssuers` lists them: `StartIssuance` refuses any
    other issuer's offer with `ErrUntrustedIssuer`, before fetching its
    metadata or asking for the PIN;
  - `IssuerMetadataRoots` with `RequireSignedIssuerMetadata` and
    `RequireIssuerMetadataName` takes only issuers whose metadata is
    signed by a certificate under those roots that names them, checked
    in `StartIssuance` too; it may be combined with the list;
  - `AllowAnyCredentialIssuer` takes any issuer's offer, and leaves
    this attack to the application.

  The mobile libraries take the same three, as `credential_issuers`,
  `issuer_metadata_roots` with `require_signed_issuer_metadata` and
  `require_issuer_metadata_name`, and `allow_any_credential_issuer`
  (Swift and Kotlin: `issuers.credentialIssuers`, `issuerMetadata`,
  `issuers.allowAnyCredentialIssuer`), and refuse an unlisted issuer's
  offer with `untrusted_issuer` (mobile/ABI.md). Either way, lead the
  PIN prompt with `Offer.CredentialIssuer`: the issuer's display name
  is its own metadata's, which unsigned metadata lets it choose.
- **Relayed key attestations.** A key attestation names no audience,
  and the `c_nonce` it carries comes from an unauthenticated Nonce
  Endpoint (OpenID4VCI 1.0 Appendix D, §7). An issuer can hand a wallet
  a `c_nonce` it fetched from another issuer, and redeem the key
  attestation the wallet returns there as the `attestation` proof type,
  for a credential about whoever its own access token names, bound to
  the wallet's keys. That works whether the wallet sent the key
  attestation as that proof type or in a jwt proof's `key_attestation`
  header, which carries the same JWT, and against any issuer that takes
  the `attestation` proof type. Two things limit it:
  - an `issuer` under production assurance refuses the `attestation`
    proof type unless `Config.AllowAttestationProofType` takes it, so by
    default only jwt proofs, whose `aud` names the issuer, are redeemed;
  - walletflow refuses an SD-JWT VC whose `iss` isn't the offer's
    (unless `Config.AllowForeignIss`). `issuer` names itself in `iss`
    when `Prepare` sets none, but SD-JWT VC doesn't require `iss`, and
    an mdoc names no issuer: for those, nothing on the wallet's side
    stops the relay but the issuers it trusts.
- **The first CRL fetched over plain http.** `certrevocation.Refresher`
  refuses a list older than one it has accepted from the same CA, or
  than its `Floors`, but nothing bounds the first list it ever accepts
  from a CA. Over plain http, an attacker on the path can answer that
  fetch with any list the CA signed that is still inside its validity,
  one predating a revocation, for as long as the CA's CRL cadence
  allows (ISO/IEC 18013-5 Annex B allows long ones for an IACA). Set
  `RequireHTTPS` where the distribution points serve https; otherwise
  seed `Floors` with a list obtained over a trusted channel.
- **A status list replayed within its age bound.** A status list or
  mdoc identifier list signed before a revocation verifies until its
  exp, which an issuer may put months ahead (ISO/IEC 18013-5 second-edition CD §12.3.6.3
  requires only that there is one), so anyone who can serve bytes at
  its URI (a CDN, a mirror, a former owner of the domain, a
  compromised status host) can answer a check with it. Only a bound on
  a list's age closes that: `statuslist.VerifyOptions.Age` (and
  `identifierlist.VerifyOptions.Age`), an `oid4vci.AgeLimit`,
  refuses a list signed longer ago than its `oid4vci.MaxAge`, and
  under production assurance a `verifier.StatusPolicy` requires it
  set, `oid4vci.AnyAge()` declining the bound explicitly; so does a
  wallet receiving credentials outside development, as
  `walletflow.Config.StatusAge`, and the mobile libraries' wallet and
  reader as `status_max_age_seconds` or `status_any_age`. A revocation
  then takes effect within that bound whatever is served, or within
  the old list's exp where the bound is declined. The Key Attestation
  and Wallet Attestation status checkers read the same
  `Checker.Options.Age`. Where the bound is declined, a list with an
  `exp` can remain acceptable through that expiry while the attestation
  is usable. The AS also applies `MaxClientAttestationLifetime`. See the
  Credential Issuer and Wallet Provider sections of DEPLOYING.md for
  a bounded configuration and signer rotation.
- **Integers beyond 2^53 − 1.** A JSON number decodes to a float64,
  which holds every integer exactly only up to 2^53 − 1: 2^53 + 1
  reads back as 2^53. So none reaches a DCQL `values` filter or an
  SD-JWT VC claim. `dcql.Query.Validate` refuses a `values` integer
  beyond ±(2^53 − 1): a Verifier can't build a filter that would match
  another integer than the one it asked for, a wallet refuses a request
  carrying one, and the query `verifier.Transactions` stores reads back
  as it was built. `sdjwtvc.Issue` won't sign a claim beyond
  ±(2^53 − 1) (`sdjwtvc.MaxSafeInteger`), and `Verify` refuses one
  signed anyway, so that two values an issuer signed apart never verify
  as one. An mdoc element can hold a larger integer, CBOR being exact,
  but no `values` filter can match it: request the element without one
  and compare the value `VerifyResponse` returns. Carry identifiers as
  strings.
- **Relayed cross-device requests.** In the cross-device flow nothing
  ties the device that shows a QR code to the one that started the
  Verifier's session (OpenID4VP 1.0 §14.2). An attacker can start a
  session at a genuine Verifier, show its QR code on a page of their
  own, and receive the result when the holder presents to it: the
  request is genuinely the Verifier's, so the wallet's checks pass.
  `verifier.Transactions` closes this for the same-device flow, where
  the result is released only to the browser that began the request,
  through a single-use `response_code` (HAIP 1.0 §5.1), and for the
  Digital Credentials API, whose response is bound to the requesting
  page's origin (`TransactionsConfig.Origins`). A cross-device
  presentation can only be judged by the holder, from the Verifier the
  wallet names on its consent screen. Where the Verifier's session must
  be bound to the person presenting, such as a login, use the
  same-device flow or the Digital Credentials API, not a QR code; for
  the latter, see the next item.
- **Verifiers sharing a Digital Credentials API origin.** Over the
  Digital Credentials API, an SD-JWT VC presentation is bound to the
  requesting page's origin and the request's nonce, not to the
  Verifier: its Key Binding JWT's `aud` is `origin:` and the origin,
  for a signed request too (OpenID4VP 1.0 Appendix A.4), and nothing it
  signs names the Verifier's key or Client Identifier. So two Verifiers
  whose requests list one origin, a verification platform's say, can
  each use the other's presentations: one that can run script on the
  shared origin reads the other's nonce and response encryption key
  from its signed request, has the holder present to it with that
  nonce, after the holder agreed to present to it, and re-encrypts the
  answer to the other Verifier's key, which completes the attacker's
  session there. Neither side can bind the Verifier without breaking
  interoperability. Serve each Digital Credentials API origin from one
  Verifier (`TransactionsConfig.Origins`,
  `VerifyResponseRequest.Origin`). Where one origin must serve several,
  ask for mdocs: an mdoc's DC API SessionTranscript binds the response
  encryption key (Appendix B.2.6.2), so a presentation made to one
  Verifier doesn't verify at another.
- **Response endpoint timing.** `verifier.Transactions` answers every
  refused or unknown answer to its response endpoint with the same
  reply, so whoever holds a request's QR code can't learn from it
  whether the holder has presented. The time taken still differs: a
  refused answer to a pending request is recorded on the transaction
  (`LastError`), a store write, and one to an answered or expired
  request isn't. Over a quiet network, the timing can tell that party
  whether and when the holder presented.
- **Key storage evidence on iOS.** A Wallet Provider attests the
  wallet's keys to issuers (OpenID4VCI 1.0 Appendix D, HAIP 1.0
  §4.5.1), and its `key_storage` claim is only as good as its evidence.
  The Android library hands the provider each key's Android Key
  Attestation chain, over the provider's challenge, when the keys are
  made by `AndroidKeystoreKeyStore`. iOS has no attestation of Secure
  Enclave keys a provider can verify: App Attest attests the app, not
  where its keys live. An iOS provider's `key_storage` rests on the app
  keeping keys in the Secure Enclave, as `KeychainKeyStore` does, not on
  hardware evidence. The mobile libraries' "Going to production" guides
  say what a provider checks on each platform.
- **One mdoc device key may both MAC and sign.** With
  `walletflow.ProximityDeviceMACPreferred`, a proximity presentation
  MACs with the credential's device key where it can and signs where it
  can't, and OpenID4VP and the DC API always sign. Nothing records which
  mechanism a key has used, though ISO/IEC 18013-5 second-edition CD §12.4.4 has each key
  use one. The deniability a MAC gives is then lost for that key; no
  attack on the key is known.
- **BLE peers aren't known before a message decrypts.** ISO/IEC
  18013-5's BLE retrieval puts each side's service UUID in the clear in
  its adverts, and the reader's Ident, which a holder in mdoc central
  client mode checks, can be read by any device and served by another:
  it tells sessions apart, it doesn't authenticate. Status messages
  aren't encrypted (ISO/IEC 18013-5:2021 §9.1.1.4). Until a message decrypts, the holder
  (`proximity.DeviceSession.TrySessionEstablishment`) and a reader in
  mdoc peripheral server mode (`ReaderSession.TryVerify`) reject what
  doesn't, a bare status included, and the mobile libraries pass over
  the device that sent it and go on looking, within their timeouts.
  What remains is availability: a reader in mdoc central client mode
  still takes the first device that starts a session, a device that
  answers nothing holds a reader until its idle timeout, and a
  holder's decline is reported once no other device advertises the
  holder's service for 5 seconds (or the connect timeout ends): a
  holder that hasn't connected goes on advertising, so an impostor's
  decline can't end the search. `mobile/MOBILE.md` lists the rest.
- **Linkability across credentials.** `walletflow` warns before a
  presentation would hand one Verifier a copy another has seen
  (`Presentation.Linkable`), judging copies of one credential against
  each other. It doesn't compare values an issuer reuses across
  credentials (a status list index, `sub` or `jti` shared by the
  SD-JWT VC and the mdoc of one issuance, or kept by a refresh): two
  Verifiers given those can link the holder with no warning. HAIP 1.0
  §6.1 makes avoiding such values the issuer's job.
- **A credential matched only through `aka_vcts`.** The wallet's DCQL
  matching treats an SD-JWT VC's `aka_vcts` as types it is of, and
  `wallet.DefaultSelection` takes the first matching credential, with no
  preference for one whose own `vct` was asked for. A credential that
  claims another type through `aka_vcts` can be offered, and
  pre-selected, for a request for that type. A Verifier decides whether
  its issuer may issue that type: authorize each of
  `IssuerAuthorization.MatchedTypes`, not only `Type`.
- **Names bound by URI under DNS name constraints.** Several checks
  bind a signer to a party by a URI subject alternative name in its
  certificate: `issuer.AttestationIssuerInCertificate`,
  `verifier.X5CIssuerKeyResolver.RequireIssuerName` and the status
  list signer bound by `statuslist.VerifyOptions.Issuer` for an https
  `iss`, `wallet.Config.RequireIssuerMetadataName`,
  `VerifyIssuedCredentialParams.RequireIssuerName`, and a
  `registration` JWT's `iss` (fapigo's `AttesterIssuerInCertificate`
  is another). Each holds only where no trusted CA can certify that
  URI for another party. RFC 5280 §4.2.1.10 applies each name
  constraint type to names of its own type, and crypto/x509 follows
  it: a CA a trust list confines to its member's DNS domain with
  `dNSName` constraints can still certify any URI, so a member can
  sign in another member's https name. Only `uniformResourceIdentifier`
  constraints, on the member's CA or a CA above it, confine its URIs,
  and only their host, not their path. Under trust lists shared by
  several parties, bind by anchor instead
  (`issuer.AttestationIssuerBoundToAnchor`, fapigo's
  `AttesterIssuerBoundToAnchor`, the verifier's
  `IssuerAuthorization.IssuerAnchor` or `RootsByVCT`), or, where the
  check takes them (a Key Attestation's or SD-JWT VC's `iss`), name
  parties by `dns:` identifiers under `dNSName` constraints.

## What to include

- The affected package/file and, if possible, a minimal reproduction.
- The specific OID4VCI / OID4VP / HAIP / FAPI 2.0 requirement or security
  property you believe is violated (a spec section reference helps — see
  [SPECIFICATIONS.md](SPECIFICATIONS.md) for exact versions).
- Whether the issue is exploitable against a default configuration or
  requires a specific, non-default setup.

## Response

We coordinate fixes and disclosure with reporters and affected upstream
maintainers. For every fixed vulnerability rated Medium or higher, including
findings from maintainers and audits, we publish an advisory in the
[advisory index](#fixed-vulnerabilities). Maintainers track each report privately
and approve its disclosure individually. The advisory identifies the affected
modules, versions and deployment conditions, its severity, the first patched
version and any migration or recovery steps.

We aim to acknowledge each report and provide a fix or documented mitigation
within the following timeframes, measured in calendar days.

| Severity | Acknowledge within | Target for a fix or documented mitigation |
|---|---|---|
| Critical | 1 day | 7 days |
| High | 2 days | 14 days |
| Medium | 5 days | 30 days |
| Low | 7 days | 90 days |

If a coordinated release needs longer, give the reporter an updated timeline
and any available mitigation.

Use `wallet.ParseCredentialOfferLink` or the native `previewOfferLink` and show the host before opening external offers (OpenID4VCI §15.6). The host is supplied by the link and has not been authenticated.

## Wallet request privacy

The wallet omits the HTTP User-Agent when fetching a presentation request and sending a direct-post response, including a declined request. A verifier can still observe the TLS handshake and infer the client implementation. OpenID4VP 1.0 sections 15.6 and 15.8 describe these privacy considerations.
