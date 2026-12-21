# conformance-wallet-vp

`cmd/conformance-wallet-vp` stands up `wallet`'s own OID4VP
presentation half behind real HTTP for the OIDF conformance suite's
own `oid4vp-1final-wallet-haip-test-plan` ("OpenID for Verifiable
Presentations 1.0 Final/HAIP: Test a wallet") — specifically its
**direct_post.jwt + x509_hash + request_uri_signed** module list, under
either credential format the plan's own `credential_format` variant
offers (`sd_jwt_vc`, the original/default, or `iso_mdl` — see
"credential_format: iso_mdl" below) — and its three `dc_api.jwt`
module lists (W3C Digital Credentials API), with `run-modules`
standing in for the browser — see "dc_api.jwt" below.

## What not to copy

This binary is a conformance-suite harness, not a wallet:

- **It fetches `request_uri` as a wallet does, but from anywhere its
  driver points it.** The fetch is `wallet.Wallet.FetchAuthorizationRequest`
  (or `FetchAuthorizationRequestPost`): its Content-Type checked, its
  body bounded, no redirect followed. But it lets the `request_uri`'s
  host be a loopback or private address, as the suite's and the interop
  runs' Verifiers are, and its TLS client trusts only
  `verifier_tls_trust_anchors_pem` — or, with that unset, any
  certificate (it says so at startup). A wallet keeps `wallet`'s own
  hardened `fapihttp` client, which refuses those addresses.
- **It follows the response's `redirect_uri` itself**, with that same
  client. A wallet hands it to the user's browser, after checking it's
  https.
- **It presents fixture credentials it issues itself at startup**, held
  in memory with their software keys.
- **Verifier trust is optional.** Without `verifier_trust_anchors_pem`
  it uses `wallet.NoVerifierTrust{}`, checking the request object's
  signature and `x509_hash` but no certificate chain.
  `accept_x509_san_dns` also accepts an `x509_san_dns` client_id
  (OpenID4VP 1.0 §5.9.3), as the EUDI interop run's verifier sends; it
  needs `verifier_trust_anchors_pem`. The OIDF HAIP plan uses
  `x509_hash` only.

A wallet app uses `walletflow` (`StartPresentation`,
`StartDCAPIPresentation`), or the mobile libraries over it. The config's
`engine: "walletflow"` answers `/authorize` that way, from the fixture
credential held in a `walletflow.Wallet` (`walletflow.go`); the EUDI
interop run uses it. The conformance plans run the default engine,
which drives the `wallet` package step by step.

`assurance: "production"` runs that engine as a wallet app runs it:
`walletflow` at production assurance, with its own hardened client
(public addresses only, no redirect followed, TLS verified against the
system roots, on Linux `SSL_CERT_FILE`), in place of this binary's;
`allowed_private_hosts` names hosts it may also reach at a private
address (`walletflow.Config.AllowedPrivateHosts`), refused at
development, whose client reaches them anyway.
It needs `engine: "walletflow"`, `verifier_trust_anchors_pem` and
`verifier_crl`, and refuses `verifier_tls_trust_anchors_pem`, whose
pinned certificate is trusted for any host name. The EUDI verifier
run's production job uses it ([`../../interop/eudi`](../../interop/eudi/README.md),
"The wallet at production assurance"). The OIDF plans don't: the
locally run suite is reached as `localhost.emobix.co.uk`, a loopback
address production's client never dials, and its nginx certificate
(`CN=localhost`, no extensions) names no `subjectAltName`, which Go's
verification requires (RFC 9525, which replaced RFC 6125, no longer
matches a name against the Common Name), so production refuses its
TLS: the pin above exists for that.

## How the interaction model was confirmed

This took real digging into the suite's own source
(`gitlab.com/openid/conformance-suite`) before writing any code — the
Wallet-role test plan turned out to have a much more conventional
shape than an early read suggested:

- `AbstractVP1FinalWalletTest.performAuthorizationFlow()`'s
  `DIRECT_POST_JWT` branch calls `performRedirect()`, which does
  `browser.goToUrl(env.getString("redirect_to_authorization_endpoint"))`
  — a real HTTP(S) navigation, not a custom `openid4vp://` scheme
  interception. The suite's own log message ("The wallet should be
  opened via the QR code / proceed with test button...") is generic UI
  text for the suite's manual/human-operator mode; it doesn't apply to
  automated headless testing.
- `redirect_to_authorization_endpoint` is built by
  `AbstractBuildRequestObjectRedirectToAuthorizationEndpoint.buildRedirect`,
  which reads `env.getString("server", "authorization_endpoint")` —
  i.e. the tester's own configured URL (this binary's own
  `/authorize`) — and appends `client_id`/`request_uri` as plain query
  parameters. This is exactly the `GET /authorize?client_id=...&request_uri=...`
  shape `handlers.go` implements.
- A `CreateRandomBrowserApiSubmitUrl`/`SubmitMockWalletBrowserApiResponse`
  pair initially looked like the real wallet-driving mechanism, but
  that condition's own doc comment says it's "Integration-test-only...
  simulating a real wallet's DC API response" — the suite's own
  self-test fixture, not something a real wallet AUT calls. (The
  `dc_api.jwt` lists' real mechanism is in "dc_api.jwt" below.)

## Endpoints

- `GET /authorize` — this binary's own `server.authorization_endpoint`.
  Runs the whole flow synchronously: fetches+verifies the Request
  Object (`requestobject.go`: JWS signature against the `x5c` leaf,
  `x509_hash` client_id cross-check, `typ` header check, and the
  verifier certificate's chain against `verifier_trust_anchors_pem`
  when that's configured — see "What a passing run shows"), presents the
  fixture credential (`wallet.PresentCredentials`), encrypts and POSTs
  the `direct_post.jwt` response to the Verifier's own `response_uri`,
  and — since HAIP requires the response to carry a `redirect_uri` —
  follows it with a plain GET, the same round trip a real same-device
  in-app-browser wallet completes before rendering its own "done"
  page.

## What a passing run shows

This binary is a conformance harness, not a Wallet to judge a
Verifier's security by. For every Verifier it talks to:

- **Checked:** the Request Object's JWS signature against its `x5c`
  leaf; that `client_id` is that leaf's `x509_hash`; the `typ` header;
  and, when the config sets `verifier_trust_anchors_pem`, that the leaf
  is issued (not self-signed) by one of those anchors — OID4VP §5.9.3,
  HAIP 1.0 §5. The response is encrypted to the Request Object's own
  key, and every presentation is bound to its nonce and client_id.
- **Checked against what the config names:** the Verifier's **TLS
  certificate**, on every outbound call (fetching `request_uri`, posting
  the response, following `redirect_uri`), against
  `verifier_tls_trust_anchors_pem`. A server presenting one of those
  certificates itself is trusted for any host name: that pins the OIDF
  suite's nginx certificate. The upstream image has a CN-only certificate,
  and the pinned suite startup supplies one naming its Docker alias.
  Otherwise its chain must reach one of them for the URL's host
  name. `scripts/run-modules` pins the certificate the suite serves it;
  the EUDI interop run, its verifier's. With the field unset (a config
  from `scripts/generate-config`, or polaris-id's interop script) TLS
  isn't verified at all, and the binary logs a warning at startup.
- **Not checked without anchors:** with `verifier_trust_anchors_pem`
  unset (e.g. a config from `scripts/generate-config`), the Request
  Object's certificate chain isn't checked at all. The binary logs a
  warning at startup in that case.
- **Revocation, against what the config names:** with `verifier_crl`
  set, the Request Object's certificate chain is checked against the
  CRLs of its CAs (`X5CVerifierRoots.Revocation`), which a
  `certrevocation.Refresher` fetches over https from the distribution
  points it names, each bound to its CA; a revoked certificate is
  refused, and so is one whose CA has no current CRL. `crl_publisher`
  serves the driver's CRLs from this process. Unset, revocation isn't
  checked, and the binary logs a warning.

This binary is also run daily, and on each release, against
polaris-oid4vp, an independent Verifier, with four controls that must
each be refused: a replayed request, a `client_id` that isn't the signed
request's, an issuer CA the Verifier doesn't trust, and a Verifier CA
this binary doesn't trust (`verifier_trust_anchors_pem`). See
[Interop with polaris-oid4vp](../README.md#interop-with-polaris-oid4vp).

`scripts/run-modules` issues the suite's Request Object signing
certificate from a CA it generates per run and sets that CA as
`verifier_trust_anchors_pem`, so every conformance run exercises the
chain check. That CA names an https CRL distribution point on
`conformance-wallet-vp:8444` in the certificate, and the run sets
`crl_publisher` to serve its CRL there and `verifier_crl` to check it,
so every module, in all four legs, also checks the Verifier's
certificate against a CRL fetched over the Docker network. The
`direct_post.jwt` legs end with two negative controls, each
`happy-flow` under a plan of its own (`driveCRLControl`): a Verifier
certificate the CA's CRL revokes, and one from a CA whose distribution
point serves only a CRL past its `nextUpdate`. The wallet must refuse
each before answering, its refusal naming `untrusted verifier: wallet:
verifier certificate: certchain: revocation: no verified path passes
it: certrevocation: certificate is revoked`, or `…: certchain:
revocation couldn't be decided: certrevocation: no current CRL from
the certificate's issuer`. The suite keeps waiting for a presentation
and the module is stopped: its verdict isn't graded. To point this binary at your own Verifier, set
`verifier_trust_anchors_pem` to your Verifier's CA. A Wallet built on
the `wallet` package verifies TLS through its own `fapihttp` client
and trusts Verifiers through `wallet.X5CVerifierRoots` — the same
check.

## Status

**Confirmed live, end to end, against a real `cmd/conformance-verifier`
instance** (this repo's own other binary from the same phase) — proves
the full cryptographic chain: `verifier.BuildAuthorizationRequest` →
this binary's own JWS/x5c verification → `wallet.PresentCredentials` →
JWE response encryption → `verifier.ParseDirectPostJWTResponse`/
`VerifyResponse`'s own cryptographic checks all passed. Permanent
regression test: `TestHandleAuthorize_FullRoundTripAgainstARealVerifier`
in `integration_test.go`.

**Confirmed live against the real OIDF conformance suite itself**
(locally-run, pre-built Docker images), `oid4vp-1final-wallet-haip-test-plan`'s
`happy-flow` module, `direct_post.jwt` + `x509_hash` +
`request_uri_signed`. The suite (playing Verifier) built and signed a
real Request Object, this binary fetched and verified it, presented the
fixture SD-JWT VC, and encrypted+POSTed a `direct_post.jwt` response —
`GET /api/log` confirms every cryptographic check on the suite's own
receiving side passed: issuer JWT signature, all SD-JWT disclosures,
DCQL match, Key Binding JWT signature/`typ`/`iat`/`aud`/`nonce`/`sd_hash`.

One real gap was found and fixed on this first live run: the suite's
own log reported `FAILURE | Credential MUST contain an x5c in the
header` — `credential/sdjwtvc.Issue` had no `x5c` support at all
(`IssueOptions` only had `HashAlg`/`Decoys`/`KeyID`). Fixed by adding
`IssueOptions.IssuerCertificate *x509.Certificate`: when set, its DER
encoding becomes the issuer JWT's own single-entry `x5c` header (RFC
7515 §4.1.6), and `Issue` rejects a certificate whose public key
doesn't match the signer's. A second, related finding followed
immediately: a *self-signed* leaf is also rejected (`FAILURE | Leaf
certificate in x5c chain must not be self-signed`) — HAIP's trust
model wants the leaf issued by a separate CA, with the CA as the trust
anchor, not a leaf that is its own trust anchor. Fixed by generating a
throwaway CA (`conformancecert.GenerateCA`/`IssueLeafCertPEM`) and
issuing the credential-issuer key's certificate under it, rather than
a bare self-signed cert.

**Re-confirmed live after the fix**: same `happy-flow` module, same
suite instance — `GET /api/log` shows zero x5c-related failures, and
every other cryptographic check (issuer JWT signature, disclosures,
DCQL match, Key Binding JWT) still passes. The module's own overall
`FAILED` status is unrelated (see the pending-screenshot note above);
the one remaining log `FAILURE` (`Found invalid entries in
verifier_info input`) is an artifact of this run's own plan config
passing `client.verifier_info: []` rather than omitting the field
entirely — the suite falls back to a valid default immediately after,
so this never blocked the flow.

This first live run also settled two questions about the suite's plan
configuration: `credential.trust_anchor_pem` is indeed a PEM X.509
certificate — a CA certificate, specifically, per the self-signed-leaf finding above. The
suite's own DCQL query was driven via `client.dcql` (a `dc+sd-jwt` /
`vct_values: ["urn:eudi:pid:1"]` / `given_name`+`family_name` claims
query, matching this binary's own fixture credential) rather than a
built-in named query.

**Both checks are also enforced on the verifying side, not just
satisfied on this binary's own issuing side** — the suite catching
these gaps only proves *the suite* rejects a bad x5c; it says nothing
about whether *our own* Verifier would. `verifier.X5CIssuerKeyResolver`
(new, `verifier/x5c_issuer_key_resolver.go`) implements
`SDJWTVCIssuerKeyResolver` by actually validating a presented `x5c`
chain against a configured trust anchor set: it requires `x5c` to be
present, rejects a self-signed leaf outright (even one that happens to
also be a configured root), and verifies the remaining chain via
`x509.Certificate.Verify`. Seven unit tests
(`verifier/x5c_issuer_key_resolver_test.go`) prove both the accept and
every reject path, including "a self-signed leaf that IS itself a
trusted root is still rejected" — the case that would be easiest to
get wrong. `TestHandleAuthorize_FullRoundTripAgainstARealVerifier`
(`integration_test.go`) now uses this real resolver instead of a
fake that trusted any key unconditionally, so this binary's own
regression test proves its issued credential passes *genuine* x5c
chain validation, not just a stub.

## Scope

All four of the plan's module lists: `direct_post.jwt` + `x509_hash`
+ `request_uri_signed` (the redirect flow, below), and the three
`dc_api.jwt` lists — `web-origin` + `request_uri_unsigned`, and
`x509_hash` with `request_uri_signed` or `request_uri_multisigned` —
over the W3C Digital Credentials API (see "dc_api.jwt"). HAIP §5.2's
DC API requirements are conditional ("The following requirements
apply to OpenID for Verifiable Presentations via the W3C Digital
Credentials API"), but within them "The Wallet MUST support unsigned,
signed, and multi-signed requests as defined in Appendices A": what
the three lists check, and what `wallet.ParseDCAPIRequestDataContext`
implements.

## dc_api.jwt

Under `dc_api.jwt` the suite builds an OpenID4VP request for the
Digital Credentials API and hands it to its own log page, which calls
`navigator.credentials.get()` in the tester's browser and POSTs what
the wallet returned — `{"protocol", "data"}`, or `{"exception"}` when
the promise rejects — to a per-module submit URL. There's no mock in
the way: a real browser and platform wallet would answer it.
`run-modules -response-mode dc_api.jwt` stands in for that browser:
it reads each module's request from `GET /api/runner/{id}`
(`browser.browserApiRequests`), passes it to this binary's
`POST /dcapi` with the origin the page would have had (the suite's
own, the submit URL's — the suite derives the origin it expects from
its base URL, `SetWebOrigin`), and POSTs the answer to the submit URL
as the page would. `POST /dcapi` (`dcapi.go`) parses the request with
`wallet.ParseDCAPIRequestDataContext`, presents the fixture credential bound
to the origin, and returns the encrypted `dc_api.jwt` response; a
protocol error (`RequestRejectedError`, no matching credential) is
returned as Appendix A.4's `{"error": code}`, and a request it can't trust
at all (bad signature, untrusted or mismatched client, another
origin) as a rejected promise.

This proves the wallet's protocol handling — the three request forms,
`expected_origins`, the origin-bound mdoc session transcript and
SD-JWT `origin:` key-binding audience, response encryption, error
responses — against the suite's own Verifier. It can't prove a real
browser's or platform's hand-off of the request and origin, which is
what certifying these profiles would also cover.

Run live against the local suite, both credential formats: all 34
modules of each plan (9 unsigned, 12 signed, 13 multi-signed) end as
expected — every positive module `FINISHED`/`PASSED`, including
`multisigned-one-invalid-signature`; `missing-nonce`,
`unknown-transaction-data-type` and `required-non-matching-credential`
`PASSED` on their error responses (`invalid_request`,
`invalid_transaction_data`, `access_denied`); and
`invalid-request-object-signature`, `wrong-expected-origins` and
`invalid-client-id-prefix` refused without an answer, left for
screenshot `REVIEW` as in the redirect flow. Appendix A.2 says a Wallet SHOULD answer
an origin missing from `expected_origins` with `invalid_request`, but
the suite fails `wrong-expected-origins` when it does (tried
2026-10-14 on both signed plans), so the wallet answers nothing. The first run found the
library gap it was built to find: the wallet accepted only signed
requests (fixed by `ParseDCAPIRequestData`), and refused a request
without a nonce instead of answering `invalid_request`.

## Status: full module run against the real OIDF suite

**Update**: the fixture credential now sets an `exp` claim (`credential.go`'s
own `fixtureCredentialLifetime`, a year out — HAIP/SD-JWT VC §11.2.3's
own RECOMMENDED-not-required validity limit), fixing the one WARNING
every module below used to carry. Re-run live: `happy-flow` is now a
clean `FINISHED`/`PASSED` with zero log entries at `WARNING` or worse,
not just zero `FAILURE`s — every "same soft `exp`-claim note" mention
below predates this fix.

Every module of this binary's own scope (`direct_post.jwt` +
`x509_hash` + `request_uri_signed`) is run live. The plan's DC
API-only modules (`negative-test-wrong-expected-origins`,
`multisigned-one-invalid-signature`) 404 when requested against this
variant, and run under `dc_api.jwt` (see "dc_api.jwt").

They're driven by a committed, repeatable tool,
`conformance/wallet-vp/scripts/run-modules` (the same tool
`conformance/verifier/scripts/run-sdjwt-modules`/`run-mdoc-module` are
for the Verifier role), which creates two plans per credential format
and drives every module each plan's own module list names: the main
plan, then the modules only the second lists. The second plan sets a
real `credential_type` (`eudi_pid` under `sd_jwt_vc`, `mdl` under
`iso_mdl`), in which the suite uses its own built-in DCQL query for
that type: `all-mandatory-claims` is `@VariantNotApplicable` for
`credential_type=custom`, the main plan's implicit value, and so are
the PID claims-path modules and `age-over-18`.

### Expected verdicts

Each module is graded on what the wallet did, the suite's status and
result, and the module's log (`expectations.go`'s `grade`), and the
script exits non-zero on any other outcome. A module the plan lists
that `expectations` doesn't name fails the run: a module the suite
adds is classified before it is trusted.

| Wallet must | Suite verdict | Modules |
| --- | --- | --- |
| present (a local 200, no error response) | `FINISHED=PASSED` | `happy-flow`, `alternate-happy-flow`, `request-uri-method-post`, `ignores-unusable-encryption-key`, `fewer-claims-than-available`, `optional-credential-set`, `no-claims-in-dcql-query`, `all-mandatory-claims`; `pid-claims-path-array-index`, `pid-claims-path-array-all-elements`, `pid-claims-path-object-member` (`eudi_pid`); `age-over-18` (`mdl`); `multisigned-one-invalid-signature` (DC API, multi-signed) |
| send `invalid_request` | `FINISHED=PASSED` | `redirect-uri-with-direct-post`, `missing-nonce` |
| send `invalid_transaction_data` | `FINISHED=PASSED` | `unknown-transaction-data-type` |
| send `access_denied` | `FINISHED=PASSED` | `required-non-matching-credential`, `claim-not-in-credential` |
| refuse without answering the `response_uri` | `FINISHED=REVIEW` | `invalid-request-object-signature`, `invalid-request-object-typ`, `missing-request-object-typ`, `mismatched-client-id`, `invalid-client-id-prefix`, `wrong-expected-origins` (DC API) |

A refusal can only end `REVIEW`: the suite waits for a screenshot of
the wallet's error, which the script fills with a stand-in image. So
for those modules the wallet's own action is the verdict that counts:
a direct_post.jwt refusal is a non-200 from this binary's
`/authorize`, a DC API one an answer carrying an `exception`. A wallet
that presents a request it must refuse used to pass with only a
`WARNING` line in the script's own log; it now fails the run. A
refusal must also be for the module's reason: each refuse module
names what the wallet's refusal text (the non-200's body, or the
exception's message) must hold (`expectation.refusal`): the Request
Object's signature failing, its `typ` (`jwt`, or none), a payload
`client_id` that isn't the request's, a `client_id` with an unknown
prefix (the wallet accepts only `x509_hash`, so it reports it as not
the `x5c` leaf's), or an origin not in `expected_origins`. A wallet
refusing for any other reason, an unreachable `request_uri` say, fails
the module. `REVIEW`
also outranks `WARNING` in a module's result, so the log is read too:
no module may log a `FAILURE` or a `WARNING`.

`invalid-request-object-typ`, `missing-request-object-typ`,
`age-over-18` and the three PID claims-path modules were listed by the
suite's plans but never driven, until the plan's own module list
became what the script drives. All pass. `age-over-18` first ended
`WARNING` (`EnsureMostPreferredMdocDcqlClaimSetReturned`): the mDL
fixture held no `age_over_18`, so the wallet could only return
`birth_date`, the least preferred option. The fixture now carries
`age_over_18`, and the wallet returns it.

**`alternate-happy-flow`'s fragment relay is now automated too.** Its
own fragment-carrying `redirect_uri` needs relaying real fragment
content to the suite's own implicit-submission URL — two earlier
guesses at the POST body shape (`code_verifier=<fragment>` as form
data, and the bare fragment value with no leading `#`) both left the
suite reporting "URL fragment passed to redirect_uri contains more
than the one expected entry." The exact wire shape was pinned down by
decompiling the suite's own `fapi-test-suite.jar` rather than guessed
again: `implicitCallback.html`'s own JS does
`xhr.send(window.location.hash)` with `Content-type: text/plain` — and
critically, `window.location.hash` includes the leading `#` — while
`CheckUrlFragmentContainsCodeVerifier.java` compares the submitted
value literally against `"#" + code_verifier`. `run-modules`'
`driveOne` now extracts the fragment (leading `#` included) straight
out of `cmd/conformance-wallet-vp`'s own "Followed redirect_uri: ..."
response text, polls the module's log for the same
`ImplicitSubmit.FullURL` field `unblock.go` already uses for a
different stuck-point, and POSTs the fragment there as raw
`text/plain` — completing the same round trip a real browser's JS
performs, with no browser needed.

**Driving negative-test and fragment-redirect modules needs one extra
step curl alone can't do.** Two distinct suite mechanisms show up
across this module list, beyond the plain query-string callback
`happy-flow` uses:

- A **fragment-carrying `redirect_uri`** (`alternate-happy-flow`):
  HAIP's own fragment-based response variant puts data after `#`,
  which — by design — never reaches an HTTP server, real browser or
  not; a real browser's own JS reads `window.location.hash` and POSTs
  it to a suite-provided "implicit submission" URL. This binary's own
  `handleAuthorize` correctly follows the redirect (its own response
  text names the exact fragment it tried to send), and the suite's own
  log/api separately records the submission URL it's waiting on
  (`CreateRandomImplicitSubmitUrl`) — relaying the fragment from that
  response text to that submission URL (raw `text/plain`, leading `#`
  included — see the update above for the exact wire shape) completes
  the module without needing an actual browser. `run-modules` now does
  this automatically.
- **Negative-test modules this binary rejects locally** (before
  `response_uri`: `invalid-request-object-signature`,
  `mismatched-client-id`, `invalid-client-id-prefix`) are
  `REVIEW`-gated: the suite's own condition text is explicit ("the
  wallet should display an error, a screenshot of which must be
  uploaded for the test to transition to 'FINISHED'"). This binary has
  no UI to screenshot — the real pass/fail signal is whether its own
  `/authorize` call errored out *before* it ever POSTed to
  `response_uri` (confirmed from its own HTTP response body/status,
  and cross-checked against the suite's own log never showing a
  `responseuri` POST) — not the suite's own overall module verdict.
- **Negative-test modules this binary answers with an OID4VP error
  response** (`missing-nonce`, `redirect-uri-with-direct-post`,
  `unknown-transaction-data-type`, `required-non-matching-credential`,
  `claim-not-in-credential` — see `wallet.BuildDirectPostErrorResponse`) need no screenshot at
  all. The suite logs its `REVIEW` screenshot placeholder (e.g.
  `ExpectRedirectUriErrorPage`) as soon as the Request Object is
  fetched, before the Wallet has responded, then validates the error
  response (`DecryptResponse`, `EnsureErrorFromAuthorizationEndpointResponse`,
  the expected-code check) and, on finishing, marks that placeholder
  `"image_no_longer_required": true` and grades the module `PASSED`
  (`AbstractTestModule.fireTestFinishedInternal`). Confirmed live
  against the local suite (`release-v5.3.1`), 2026-09-26: the four
  then driven (`claim-not-in-credential` was added later)
  `FINISHED`/`PASSED`, zero images uploaded. The placeholder briefly
  visible in the suite's UI is not a real requirement — uploading into
  it anyway downgrades the result to `REVIEW`, which is exactly what
  `run-modules` used to do by racing the suite; it now skips the
  upload for these modules.

**Positive-behavior modules — all clean.** `alternate-happy-flow`,
`ignores-unusable-encryption-key`, `fewer-claims-than-available`,
`optional-credential-set`, `no-claims-in-dcql-query`: every one
`FINISHED`/`WARNING` with zero `FAILURE`s (the same soft `exp`-claim
`RECOMMENDED` note as `happy-flow`).

**Update: `request-uri-method-post` — real support added, not just
made to pass.** Previously self-`SKIPPED` ("the specification permits
this as a fallback when the wallet does not support POST" — this
binary always fetched via GET). Since HAIP itself never mentions
`request_uri_method` (confirmed directly against the spec text — it's
an OPTIONAL OID4VP/RFC 9101 mechanism, not something HAIP elevates),
supporting POST was scoped as a deliberate coverage improvement, not a
compliance fix. `fetchAndVerifyRequestObject` now sends a fresh,
cryptographically random `wallet_nonce` (plus an accurate
`wallet_metadata` declaring this binary's real `dc+sd-jwt`/ES256
support) over POST when the Verifier's own authorization request
carries `request_uri_method=post`, and — the genuine enforcement half,
not just Content-Type/method handling — rejects the fetched Request
Object outright if its own `wallet_nonce` claim doesn't echo back
exactly what was sent (OID4VP §5.10.1: "the Wallet MUST validate
whether the request object contains the respective nonce value... If
it does not, the Wallet MUST terminate request processing"). Confirmed
live: `FINISHED`/`PASSED`, zero log entries at `WARNING` or worse, with
the suite's own independent checks confirming both directions —
`EnsureIncomingRequestMethodIsPost` ("Client correctly used http POST
method") and `AddReceivedWalletNonceToRequestObjectClaims` (the suite
itself echoing the nonce back, which this binary's own validation then
had to accept for the module to pass at all).

**Negative-test modules found two real gaps, now fixed.** Five of
seven correctly rejected from the start (confirmed via this binary's
own error response, not needing the suite's screenshot review):
`invalid-request-object-signature`, `mismatched-client-id`,
`missing-nonce`, `invalid-client-id-prefix`,
`required-non-matching-credential`. Two did not:
`redirect-uri-with-direct-post` and `unknown-transaction-data-type`
both had this binary silently ignore the offending field and *POST to
`response_uri` anyway* — the suite's own log calls this out directly
("Direct post endpoint was called but the wallet should have rejected
the request..."). Root cause: `wireRequestObjectPayload`
(`requestobject.go`) never parsed `redirect_uri` or `transaction_data`
at all, so their presence was invisible to this binary's own
validation. Fixed: both fields are now parsed and, if present, rejected
outright — `redirect_uri` because this binary only ever builds a
`response_uri`-targeted response (the two are mutually exclusive per
RFC 9101 §5/PAR-2.1's own logic, applied here to the Wallet's own
incoming-request validation instead), `transaction_data` because this
binary recognizes no transaction_data type at all, so RFC 9101 semantics
require refusing rather than silently proceeding as if it weren't
there. `TestFetchAndVerifyRequestObject_RejectsRedirectURI`/
`RejectsTransactionData`/`AcceptsWellFormedRequest`
(`requestobject_test.go`) are new permanent regression tests. Re-run
live after the fix: both modules now correctly stop before calling
`response_uri` (the suite's own log shows "Show redirect URI error
page" / "REVIEW" instead of the direct-post-endpoint-was-called
failure).

## credential_format: iso_mdl

Closes the OID4VP Wallet role's own "iso_mdl direct_post.jwt"
certification profile (this repo's own remaining gap at the time,
alongside `dc_api.jwt`'s two profiles — since covered, see
"dc_api.jwt"). Confirmed live via
`GET /api/plan/{id}` before writing any driving code that the plan's
own module list under `credential_format=iso_mdl` is exactly the same
module list `sd_jwt_vc` reaches — no additional exclusions —
learned the hard way from a real mistake made on the Verifier role's
own equivalent gap (`conformance/verifier/README.md`), where one
module (`minimal-cnf-jwk`) turned out to be `sd_jwt_vc`-only despite
looking format-agnostic from its own `@PublishTestModule` alone; a live
`POST /api/plan` + module-instance-creation probe is the only source
this repo now trusts for "does module X apply under format Y", not a
Java-source read alone.

`cmd/conformance-wallet-vp`'s own `Config.CredentialFormat` (`""`/
`"dc+sd-jwt"` or `mdoc.CredentialFormat`/`"mso_mdoc"`) selects between
`issueFixtureCredential` (unchanged) and the new
`issueFixtureMdocCredential` (`credential.go`) — a real, freshly issued
mdl (`org.iso.18013.5.1.mDL`) signed by a Document Signer under a fresh
IACA (`internal/conformancecert.GenerateMdocIACA`/
`GenerateMdocDocumentSigner` — the same ISO/IEC 18013-5 certificate
hierarchy `conformance/issuer/scripts/run-fapi2sp-battery` already uses
for its own mdoc fixtures), never a self-signed leaf — the same
non-self-signed-leaf lesson this file's own SD-JWT VC x5c findings
above already established, confirmed to matter here too via the
suite's own `AbstractVP1FinalWalletTest.java` doc comment: "the
credential trust anchor also serves as the mdoc IACA trust anchor when
no VICAL is configured" — the exact same `credential.trust_anchor_pem`
plan-config field this binary's SD-JWT VC fixture already relies on,
just pointed at the IACA certificate instead of the SD-JWT-VC-issuer CA
for this format.

`handleAuthorize`'s own `wallet.PresentCredentials` call now always
passes `ResponseURI`/`ResponseEncryptionKey` straight from the parsed
Authorization Request — both parameters `wallet.PresentationRequest`
documents as "REQUIRED whenever Query requests any mso_mdoc
Credential", and both harmless to pass unconditionally for a
`dc+sd-jwt`-only session (`presentSDJWTVCSelectively` never reads
them) — so this one code path now serves both credential formats
without a format-conditional branch of its own.
`wallet.PresentMdocParams`/`PresentationRequest` originally took a
pre-computed `ResponseEncryptionJWKThumbprint []byte`, pushing a
marshal→thumbprint→decode dance onto every mdoc-presenting caller;
this binary's own now-deleted `responseEncryptionJWKThumbprint`
function was one of three near-identical copies of that exact logic
across the codebase (`verifier`, `internal/testmdoc`) — a later code
review consolidated all three into `internal/jwk.Thumbprint` and
changed `wallet`'s own public fields to take the `*ecdsa.PublicKey`
directly, matching how `verifier.VerifyResponseRequest.ResponseEncryptionKey`
already worked on the verifying side.

**Confirmed live, twice for stability, via `conformance/wallet-vp/scripts/run-modules -credential-format iso_mdl`**:
the 14/14 result shape `sd_jwt_vc` had at the time, before the
error-response negative tests and `all-mandatory-claims` — all 7
positive-behavior modules `localOK=true FINISHED=PASSED`, all 7
negative-test modules then rejected locally (`localOK=false`,
suite-side `FINISHED=REVIEW`) — proving
the full mdoc cryptographic chain end to end: `mdoc.Issue` →
`PresentMdocSelective`'s own `SessionTranscriptBytes`/`DeviceSigned`
construction → the suite's own independent mdoc verification, including
its own IACA-chain validation of this binary's freshly generated
Document Signer certificate. `run-modules -credential-format iso_mdl`
now drives and grades the same modules as `sd_jwt_vc` (see "Status"
above), with `all-mandatory-claims` under `credential_type=mdl`.

### The Document Signer's CRL

Since suite commit `a84ae855` (merged 2026-10-20), the suite's shared
`ValidateMdocCredential` sequence fetches the CRL named by the
Document Signer certificate's CRL distribution point
(`FetchMdocDsCertificateCrl`) and checks it: content type
`application/pkix-crl` (`EnsureContentTypeMdocDsCertificateCrl`, RFC
2585 §4.2), the ISO/IEC 18013-5 Table B.10 profile and a signature by
the issuing IACA (`ValidateMdocDsCertificateCrl`), nextUpdate within
90 days of thisUpdate (`EnsureMdocDsCertificateCrlNextUpdateWithin90Days`,
Annex B.2), and that the Document Signer isn't revoked
(`EnsureMdocDsCertificateNotRevokedByCrl`, 12.8.3). Under HAIP a CRL
the suite can't fetch fails the module, so every `iso_mdl` module
failed while the distribution point was a placeholder
`https://example.com/...` URI.

`run-modules` now has the IACA issue an empty CRL
(`conformancecert.MdocCRLPEM`) and names
`http://conformance-wallet-vp:8080/mdoc-iaca.crl` (`-mdoc-crl-base`)
as the Document Signer's distribution point; `cmd/conformance-wallet-vp`
serves it (`mdoc_crl_pem`, on the plain-HTTP `mdoc_crl_listen_addr`)
inside the suite's Docker network, so the port isn't published to the
host. When pointing a hosted suite at this binary with
`-dump-plan-config`, set `-mdoc-crl-base` to a URL that suite can
reach.
