# eudi-pcaf

OID4VCgo's verifier against [eudi-pcaf](https://github.com/cre8/eudi-pcaf),
an open-source functional conformance suite for the Relying Parties of
the EUDI Wallet ecosystem (TypeScript, EUPL-1.2). Its test cases are
written in the format of the EU's functional conformance assessment
framework (FCAF), and cite OpenID4VP, HAIP, the ARF and the implementing
regulations. Passing it is no certification. [`run.sh`](run.sh) runs it,
as GitLab's `interop-pcaf` job.

The suite plays everyone else: the wallet, the PID and attestation
Providers with their CAs, their status services, and the trust lists.
Its author also maintains EUDIPLO ([`../eudiplo`](../eudiplo/README.md)),
and it builds on some of the same libraries, so the two aren't
independent of each other.

- [`scripts/rp`](scripts/rp) is the Relying Party under test:
  `verifier.Transactions`, with its status policy, behind a small control
  API. Development assurance, since everything is on 127.0.0.1.
- [`adapter/index.ts`](adapter/index.ts) is the suite's adapter for it,
  [`ics.yaml`](adapter/ics.yaml) states what it supports, and
  [`known-findings.yaml`](adapter/known-findings.yaml) lists the known
  differences below.
- [`suite.patch`](suite.patch) is what the run changes in the suite. It
  contains parts of the suite, so it's under the suite's licence.

## Cases

Every case runs in each flow it applies to: by redirects
(`direct_post.jwt`), as a same-device presentation, and over the Digital
Credentials API (`dc_api.jwt`), its page in headless Chromium. That is
1,780 runs at the pinned commit, 21 of them not applicable.

| Cases | What they check |
|---|---|
| `RP_WS_*` | The request, the protocol flow and response encryption; the credentials' formats, encodings and data model; device and session binding; the PID issuer's signature, chain and trust; validity, and status |
| `RP_PP_*` | The PID Provider's status lists (JWT and CWT) and identifier lists: revoked and suspended entries, the list's signature, signer and chain, its age and expiry, size, and failures to fetch it |
| `RP_AP_*` | The same, and the issuer's signature, validity and holder binding, for attestations: a QEAA (`Q`), a PuB-EAA (`PB`) and a non-qualified EAA (`E`) |

Most have a positive control beside them, and one thing wrong that the
verifier must refuse, or must not trip over. The run fails if any case
fails that isn't a known difference, if a known difference no longer
fails, or, at the pinned commit, if the number of runs changes.

## Known differences

1. **An expired status list is refused, whatever the clock tolerance**
   (`Revocation_033a`, `_033b` and `_041`, for each kind of credential).
   The suite holds a Relying Party to the tolerance it declares, for a
   Status List Token's or identifier list's `exp` too. No specification
   requires one there (RFC 7519 §4.1.4 permits it), and OID4VCgo applies
   its `MaxClockSkew` to a credential's dates but not to an expired list:
   see "Clock tolerance" in
   [`DEPLOYING.md`](../../DEPLOYING.md#clock-tolerance).
2. **An mdoc's status list under another intermediate CA is refused**
   (`RP_WS_SM_IssuerIntegrity_044b_UF`, `_048b_UF`, in their first step,
   which expects the mdoc accepted). The document signer and the list's
   signer are under different intermediate CAs of one root, and the MSO
   names no certificate for the list. CIR (EU) 2024/2979 Annex II
   (EAA-6.2.10.1-06.2) then has the list signed under the CA of the
   document signer, which OID4VCgo reads as the CA that issued its
   certificate, and the suite as the root. How to read it is an open
   question:
   [erratum 686](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/issues/686).
3. **A `request_uri` answers until its request expires**
   (`RP_WS_IA_ProtocolFlow_004_UF`, by redirects). The suite expects it to
   stop once the request was answered. OID4VCgo serves it alike throughout,
   since one that stopped would tell anyone holding the QR code that the
   holder had presented. A second answer to the request is refused.

## What the run changes in the suite

- Its status and trust list services use HTTPS, which
  `statuslist.Fetcher` requires.
- The suite's PID Provider `PP-A` signs its status lists under another CA
  than its credentials. For its mdocs, that CA is now named in the MSO's
  status, as CIR (EU) 2024/2979 Annex II (EAA-6.2.10.1-06) requires;
  without it OID4VCgo rightly refuses them, and the cases built on them
  show nothing.
- Where a case names a certificate in the status itself, it names the CA
  above the list's signer, not the signer's own certificate.

The last two are the suite's to correct, and haven't been reported
upstream.

## What isn't covered

- **Trust lists** (`RP_Inf_*`): OID4VCgo takes trust anchors, and reads no
  Trusted Lists or lists of trusted entities. The adapter reads them with
  the suite's own reader, which checks each list's signature, and hands
  over the anchors of the services it selects. So the QEAA cases show that
  OID4VCgo verifies a QEAA under the right anchors, not that it finds them.
- **The issuers' own certificate revocation**: the Relying Party runs with
  `certrevocation.NoCheck`.
- What [`ics.yaml`](adapter/ics.yaml) answers "No": transaction data, an
  encrypted Request Object, COSE algorithm -9 (ESP256), and binding
  combined credentials by their attributes.
- **The suite's issuer cases**, a draft (PID and attestation Providers):
  OID4VCgo's issuer isn't run against them.
- Production assurance, and cross-device presentations by redirects.

## Running it

Go, Node.js (22.12 or later), npm, git and jq:

```sh
interop/pcaf/run.sh
PCAF_ONLY='RP_WS_SM_Revocation_*' interop/pcaf/run.sh
EUDI_PCAF_REF=main interop/pcaf/run.sh
```

It downloads the suite, its packages (by its lockfile) and Playwright's
Chromium. `EUDI_PCAF_SRC`, a checkout of the suite, and
`PLAYWRIGHT_BROWSERS_PATH`, a directory to keep Chromium in, save doing so
each time. `BASE_PORT` (22000) moves the listeners (it and the next
seven), and `WORK` keeps the run's files: `*-results.json`, each part's
verdicts; `*-suite.log` and `*-rp.log`; and `reports/`, the suite's own
reports, whose `report.html` shows every step and its evidence.

## Moving the pin

`run.sh` pins the suite by commit (`EUDI_PCAF_PIN`); it has no releases.
To move it, read the commits since, especially those changing test cases,
the adapter interface or the ICS; run `EUDI_PCAF_REF=<commit>
interop/pcaf/run.sh`; correct `suite.patch` if it no longer applies, and
drop what the suite has fixed; look into each new failure before listing
it; then update the pin, `PINNED_RUNS`, and the counts here and in
[`conformance/README.md`](../../conformance/README.md#conformance-with-eudi-pcaf).
The weekly run tests the suite's main branch, to show a break before the
pin moves.
