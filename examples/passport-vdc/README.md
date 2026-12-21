# Passport → verifiable digital credential demo

Takes a [gmrtd](https://github.com/gmrtd/gmrtd) portable passport file,
verifies it against the issuing country's own signatures, and turns it
into a verifiable digital credential in **both** `mso_mdoc` and
`dc+sd-jwt`, issued over OID4VCI (HAIP).

> **Status:** complete end to end — passport verification, both
> credential formats, the OID4VCI issuer, a browser wallet and a
> command-line wallet, and an OpenID4VP verifier demonstrating both
> trust paths. Wallet apps for iOS and Android are in
> [`mobile/`](../../mobile); live NFC capture is next (see
> [Roadmap](#roadmap)).

This is a separate Go module: it's the only code in this repository
that depends on gmrtd. It builds against this checkout of the library
(`replace` in `go.mod`), and the release tooling ignores it.

## How it works

```
gmrtd portable file ─► passport.Verify ─► passport.Evidence ─┬─► credential.MdocClaims  ─► issuer.RequestCredential ─► mso_mdoc
   (all raw LDS files)   (gmrtd Passive       (identity,      └─► credential.SDJWTClaims ─► issuer.RequestCredential ─► dc+sd-jwt
                          Authentication)      portrait, file)
```

Both credentials carry the same content. The mdoc is a **Photo ID**
(`org.iso.23220.photoid.1`, ISO/IEC TS 23220-4) — one of the document
types an iOS app can present to a website over the Digital Credentials
API:

| Namespace | Elements |
|---|---|
| `org.iso.23220.1` (ISO/IEC TS 23220-2) | `family_name`, `given_name`, `birth_date` (the 23220-2 structure: `birth_date`, `approximate_mask`), `sex` (ISO/IEC 5218: 1 male, 2 female, 0 not known), `nationality` (alpha-3, as the MRZ has it), `issuing_country` (alpha-2), `issuing_authority`, `portrait`, `age_over_NN`, and the mobile document's own `issue_date` and `expiry_date` |
| `org.iso.23220.photoid.1` | `travel_document_number`: the passport's number |
| `dev.idfoundry.passport.1` (the demo's own) | `names_from_mrz`, `passport_expiry_date` |
| `dev.idfoundry.passport.gmrtd.1` (the demo's own) | `gmrtd_verifiable_doc` |

The data model follows the open implementations of the 23220-4 draft
(Multipaz's `PhotoID` document type), checked against ISO/IEC TS
23220-2; 23220-4 itself wasn't available to check against. The SD-JWT
VC keeps its own claim names. Both carry:

- **Identity attributes** — names, date of birth, age claims, sex,
  nationality, issuing country, document number, expiry.
- **The portrait** — DG2's face image as a displayable JPEG (mdoc
  `portrait` bytes, SD-JWT `picture` as a `data:image/jpeg` URL).
  Passports usually store it as JPEG 2000, which browsers can't show, so
  the issuer converts it (pure Go, [go-jpeg2000](https://github.com/mrjoshuak/go-jpeg2000)).
  It's the demo issuer's copy, not country-signed: a verifier that
  needs the country's signature requests the passport file instead.
  Omitted when the passport has no usable face image.
- **The passport file** — `gmrtd_verifiable_doc`: the uploaded gmrtd
  portable file, byte-for-byte. It holds every data group read from the
  chip (DG1 MRZ, DG2 photo, DG11 and the rest, plus the SOD) and any
  chip authentication evidence. It's **one** selectively disclosable
  element (mdoc) or claim (SD-JWT): withheld unless asked for, but
  disclosing it discloses all of that.

## Two ways to trust the credential

A verifier can choose:

1. **Trust this demo's issuer.** Check the credential's issuer signature
   and use the identity attributes. The issuer verified the passport
   before issuing, but the country did not sign this credential — the
   issuer is making a new assertion.
2. **Trust only the issuing country.** Request `gmrtd_verifiable_doc`
   and re-verify it with one call — `passport.Verify`, i.e. gmrtd's
   `verifier.Verify` — against its own CSCA trust anchors. The verifier
   needs no knowledge of the individual data groups: gmrtd runs Passive
   Authentication and its document checks, replays any chip
   authentication evidence, and returns the parsed identity and photo.
   The price is disclosure: the verifier receives the whole passport
   content, not a chosen subset.

## The verifier's scenarios

The verifier page is a set of relying parties, each asking for the
passport credential for its own purpose. Run in order, they show what a
verifier needs growing from one fact to the passport itself, and who is
asking: a verifier the wallet trusts, or one it refuses outright. Each
signs its requests with its own certificate, whose name the wallet
shows as who's asking, and decides something from the answer.

| Scenario | Relying party | Requests | Trusts | Decides |
|---|---|---|---|---|
| 🔞 Age assurance | Corner Bottle Shop | `age_over_18` only | the issuer | sale allowed, or refused under 18 |
| 👤 Low-risk sign-up | Chirp Social | names, `age_over_18`, and the photo when there is one (DCQL `claim_sets`) | the issuer | account created, or refused under 18 |
| 🏦 Bank KYC | Harbour Bank | the passport file | the issuing country | account opened only if the file re-verifies and the passport hasn't expired |
| ❓ Unknown verifier | CheapFlights | the passport file, as the bank | — | nothing: see below |
| 🏨 Family hotel check-in | Grand Hotel | each guest's passport file | the issuing country | guests checked in only if every file re-verifies |
| ⚠️ Over-asking shop | Late Night Liquor | `age_over_18` and the names, though registered only for `age_over_18` | the issuer | sale allowed or refused — and it gets the names, if the holder shares them |

**The unknown verifier** asks for exactly what the bank does, in a
valid request, but its certificate comes from a CA the demo wallets
don't trust (`verifier-ca.pem` holds only the trusted one). A wallet
refuses the request without opening it, so it shows nothing of what was
asked for or who claims to be asking, and sends nothing back: the
verifier's page keeps waiting. Its point is that a well-formed request
doesn't entitle a verifier to your passport.

**Registrations.** Trust says who a verifier is, not what it may ask
for. Each trusted relying party's requests also carry its registration
(OpenID4VP `verifier_info`, OID4VCgo's `registration` format), signed
by a demo registrar (`registrar-ca.pem`): its name, its purpose, and the
claims it's registered to request — exactly what its scenario asks.
A wallet trusting that registrar, such as the iOS demo app, shows the
registration on the consent screen. **The over-asking shop** is
registered for the age check only, but also asks for the holder's
names: the app warns that it asks for more than it's registered for,
and marks each such claim. It doesn't refuse: the holder decides.

**The hotel** sets DCQL `multiple` (OpenID4VP 1.0 §6.1), so the wallet
may answer with several credentials. The web and CLI wallets let the
holder choose whose passports to share, all in one format; the verifier
re-verifies each file and lists every guest. It accepts up to ten, and
refuses one passport presented twice. Every other request takes exactly
one credential.

**Asking in the browser.** Each scenario's page except the hotel's also
offers *Verify with an ID in this browser*: the passport, asked for over
the W3C Digital Credentials API with two requests, of which the browser
and wallet answer one — ISO mdoc's own protocol, `org-iso-mdoc` (ISO/IEC
TS 18013-7 Annex C, the library's `mdocdcapi`), which is what Safari
supports, and a signed OpenID4VP request (`openid4vp-v1-signed`,
OpenID4VP 1.0 Appendix A) with the scenario's own query, which is what
Chrome hands an Android wallet through Credential Manager (the Android
demo wallet, `mobile/android/DemoWallet`, answers it). Either answer is
bound to the page's origin. It asks for the scenario's mdoc claims,
signed with the scenario's own mdoc reader authentication certificate —
issued by the demo's mdoc reader CA (`mdoc-reader-ca.pem` in the state
directory; the untrusted CA for the unknown verifier), with the ISO/IEC
18013-5 reader authentication extended key usage, and separate from its
OpenID4VP request-signing certificate — and
the answer is decided like an OpenID4VP one. It needs a browser with the
API, such as Safari on iOS 26, where the demo iOS wallet answers it as
an Identity Document Provider (`mobile/ios/DemoWallet`, "Presenting to
Safari"). A browser without the API — Safari 26 on macOS 15, for one —
gets the page's "not supported" message. Chrome on a computer hands
such a request to an Android device nearby, whose wallet answers it. Apple Wallet won't answer: it answers only requests signed with a
certificate from Apple Business Connect, and holds no passport-vdc
credential.

What the second path does and doesn't give you:

- It removes trust in this issuer **for the data**: the issuer can't
  invent attributes the country didn't sign.
- It does **not** establish chip authenticity. The file may carry chip
  authentication evidence (Chip Authentication, PACE-CAM, Active
  Authentication) recorded when the chip was read, but a modified
  reader could record it without the chip, so gmrtd counts none of it
  for a file from a reader the verifier doesn't control, except Active
  Authentication over a challenge the verifier itself issued, which
  this demo doesn't issue: the pages show "Chip authentication: n/a"
  for every file.
- It does **not** remove trust in the issuer **for holder binding**.
  Passport data can be copied; what ties it to the person presenting it
  is the credential's device key (mdoc `DeviceKey` / SD-JWT `cnf`) plus
  the issuer's checks at issuance.

## Limitations to be aware of

- **A portable file proves the data is authentic, not that the uploader
  holds the passport.** Chip authentication evidence the file carries
  (Chip Authentication, PACE-CAM, unbound Active Authentication) only
  shows a genuine chip was read at some point, and a modified reader
  could record it without the chip, so gmrtd doesn't count it for a
  file from a reader the verifier doesn't control: the demo's "Chip
  authentication" field reads "n/a" for every file. Binding the read to
  this issuance needs an issuer-chosen Active Authentication challenge
  (gmrtd's `reader.Reader.WithAAChallenge`, checked with
  `verifier.Verifier.WithAAChallenge`), the one piece of evidence a
  reader can't record ahead of time without the chip —
  planned for the live-NFC phase. Note that `WithAAChallenge` only
  rejects a *mismatched* challenge: a file without AA evidence passes,
  so the issuer must itself require that AA ran and succeeded.
- **Date of birth from the MRZ has no century.** Without DG11 (e.g.
  Singapore passports), gmrtd returns `YYMMDD`:
  - one plausible century → `birth_date` is issued, century inferred;
  - both plausible (typical for a child: age 12 or 112) → the mdoc's
    `birth_date` is the **youngest** reading with its century masked
    (`approximate_mask` `11000000`); the SD-JWT has **no `birthdate`**.
    Age claims use the youngest reading, so they can only understate
    age, never overstate it.
- **Age claims go stale.** A child's `age_over_18: false` becomes wrong
  on their 18th birthday. Ending the credential's validity then would
  put that birthday in its always-disclosed `exp` (and the mdoc's
  `validUntil`), so instead a threshold the holder crosses within the
  credential's year of validity gets no age claim at all: a 17-year-old
  can't answer `age_over_18` until their next credential. A decoy
  digest takes the left-out claim's place, in the mdoc's MSO and in the
  SD-JWT's `age_equal_or_over` object, so the number of signed digests
  every verifier sees doesn't give it away. Every
  credential issued on a day is valid from that UTC day's start for a
  year, whoever holds it, and the issuer's status page shows only that
  day.
- **Expired passports are accepted.** Expiry ends a passport's use for
  travel; it doesn't make the chip data any less authentic, and Passive
  Authentication verifies it just the same. The credential's validity
  isn't tied to the passport's: it carries the passport's expiry (the
  SD-JWT's `expiry_date`, the mdoc's `passport_expiry_date`), and the issuer
  and verifier pages flag an expired passport, so a verifier that needs
  a current document checks that claim.
- **MRZ names may be truncated or transliterated.** `names_from_mrz`
  says when names came from the MRZ rather than DG11.
- **The passport file is all-or-nothing.** Disclosing it hands the
  verifier every data group — photo, DG11 personal details, the lot.
  Its SOD is also unique to the passport, so it links presentations
  across verifiers, whatever the credential format.
- **The file format is gmrtd's own** (`gmrtd-verifiable-doc`, versioned),
  not an ICAO standard encoding: a verifier needs gmrtd — a compatible
  version — to read it.
- **The mdoc's data model isn't checked against ISO/IEC TS 23220-4,**
  only against its open implementations and 23220-2 (see above). The
  SD-JWT VC's claim names (in `credential/names.go`) remain the demo's
  own.

### One process each, not a deployment template

The issuer and the verifier are each written to run as one process.
Their library calls are the production ones, but how they hold state
around them isn't how a service that must scale out, or serve millions
of wallets, would hold it:

- **The issuer has one status list of 65,536 entries**
  (`statusListSize` in `issuerapp/status.go`), and the Allocator stops
  at half of it: about 32,000 credentials ever, after which issuance
  fails. A deployment allocates from several lists (`statuslist.Allocator`'s
  `Lists`), adds new ones as they fill, and sizes them for its fleet.
- **The issuer serialises issuance on one mutex** (`statusList.mu`),
  held across the store calls that allocate an index and set a
  status, and, with a state directory, while it rewrites the whole
  file of issued entries (`statusList.save`) on every issuance. A
  deployment keeps what it needs about each credential in its database
  and lets the Allocator and the store coordinate.
- **Revoking a document signer is per process.** `revokeSigner`
  marks the signer in an in-memory map so that credentials a request is
  already signing with it are revoked too; a second process wouldn't
  see that map.
- **The issuer's status list is published by the process that changes
  it.** It calls `Publisher.Invalidate` after each `SetStatus`, which
  reaches only its own Publisher: without a shared store, replicas
  would each sign their own token and show another's revocation only
  after `CacheFor`. A deployment on sqlstore sets each Publisher's
  `Tokens` to `db.StatusListTokens()` (migrations 0011 and 0012): after
  a status change one replica signs the list's token and stores it, and
  the others serve it, picking up a revocation within `TokensCheck`
  (5 s by default), each serving only a token its own signer signed.
  The Wallet Provider takes the same store as
  `Dependencies.StatusListTokens`. This demo sets `Tokens` when it runs
  with `-db` (`statusPublishers` in `issuerapp/status.go`).
- **Passports awaiting issuance, deferred issuances awaiting review
  and offer progress are in memory** (`issuerapp/transactions.go`,
  `review.go`, `progress.go`), as are the Authorization Server's
  signing keys, even with `-db`.
- **The verifier keeps its sessions and outcomes in memory**
  (`verifierapp/app.go`), and its transactions in
  `storage.NewVerifierTransactionStore`, so a wallet's answer must
  reach the process that made the request.
- **The verifier fetches the issuer CA's CRL on the request path** when
  it holds none or the one it holds has passed its nextUpdate, one
  fetch at a time under a mutex (`issuerCRLs.lists` in
  `verifierapp/crl.go`), so a revocation shows at once in the demo. A
  verifier under load runs `certrevocation.Refresher.Run` and never
  fetches while a presentation waits.

For a deployment: `sqlstore` on Postgres for the issuer's, Authorization
Server's (`fapigo/sqlstore`) and verifier's stores, with the pool
sizing in its package documentation; several status lists, each a
`statuslist.Publisher`; and `certrevocation.Refresher` for CRLs.

### Demo-only settings

The demo wires the library's production entry points, but runs them
with settings a deployment must change. Each would be refused, or must
be decided again, under production assurance:

- **Development assurance everywhere.** The Authorization Server
  (`server.AssuranceDevelopment`) and the Credential Issuer
  (`issuer.AssuranceDevelopment`) in `issuerapp/app.go`, the Verifier
  (`verifier.AssuranceDevelopment` in `verifierapp/app.go`) and both
  command-line wallets (`walletflow.Config.Development` in `walletapp`).
  The Wallet Provider
  selects `walletprovider.AssuranceDevelopment` and accepts App Attest
  development credentials with `AllowDevelopment`.
- **Public demo storage.** With public service URLs, `cmd/demo` keeps
  authorization requests, grants, replay records and resource nonces in
  `issuer/authorization.db`, sealed with `issuer/authorization.key` under
  the state directory. Its minute sweep removes expired rows. Existing
  credential status reservations continue to use their original file.
  With `-db`, the full issuer uses `issuer/stores.db` as before.
  On upgrade, start a new verifier request in the browser to obtain the
  host-bound session cookie.
- **Loopback in-memory stores.** The Authorization Server's stores (FAPIgo's
  `memstore`), the issuer's pre-authorized code, nonce, deferred
  transaction and notification stores, the Verifier's transaction store
  (`storage.NewVerifierTransactionStore`), and the command-line wallet's
  credentials and software keys. Production stores are durable and
  atomic; run `issuer/issuertest`, `verifier/verifiertest` and
  `walletflow/storetest` against them. With `-db` (`cmd/demo`: a SQLite
  file in `.demo-state/issuer/stores.db`; `cmd/issuer -db FILE`) the
  issuer's Authorization Server and Credential Issuer stores are
  durable instead, and so are its status list's index reservations
  and statuses, as a deployment's would be: FAPIgo's
  `fapigo/sqlstore` and this repository's `sqlstore` side by side in
  one database. In the demo, `cmd/demo` seals records with
  `issuer/stores.key` in its state directory, and `cmd/issuer -db FILE`
  uses `FILE.key`. A deployment keeps its key in a secret manager or
  KMS. The passports themselves and the Authorization Server's signing
  keys stay in memory, so a restart still ends the offers and grants
  in progress (`issuerapp.Config.Database`).
- **Demo CAs with one-hour CRLs on the servers that use them.** The
  issuer's CA and the verifier's CAs keep their keys in the state
  directory, unencrypted, and serve their own CRLs (see
  [Certificate revocation](#certificate-revocation)); a real CA keeps
  its key offline or in an HSM and publishes from elsewhere. The Wallet
  Provider's CA publishes none, so the Authorization Server declines
  checking its certificates
  (`server.NoClientCertificateRevocationCheck{}`).
- **One issuer for every document type.** The Digital Credentials API
  verifier sets `AnyIssuerForAnyType`, since the demo has one issuer. A
  Verifier that trusts several says which may issue which type
  (`IssuerAuthorized`).
- **A 24-hour Wallet Attestation lifetime** on the Authorization Server,
  and the stand-in Wallet Provider below, which isn't a Wallet Provider
  a production issuer should trust.
- **Status lists fetched from loopback.** The issuer's attestation
  status checks (`statuslist.Fetcher{AllowLoopback: true}` in
  `issuerapp/app.go`) and the verifier's credential status checks
  (`verifierapp/status.go`) may fetch Token Status Lists from
  127.0.0.1, where the local demo serves them; production assurance
  refuses a fetcher that can, since a token could otherwise point the
  checker at its own machine.
- **Legacy Android evidence accepted.** With `-android-app`, the
  stand-in Wallet Provider's Android Key Attestation verifier sets
  `AllowUncheckedLegacyEvidence` (`walletprovider/service.go`), so the
  instances and instance keys its instances file recorded before their
  facts were kept in full stay accepted, each logged as it passes. A
  production provider leaves it unset outside an upgrade window.
- **Authorization pages without FAPIgo's page headers, and no HSTS.**
  Every demo server forbids framing by another origin
  (`demotls.FrameGuard`: `frame-ancestors 'self'`, `X-Frame-Options:
  SAMEORIGIN`), but the authorization and approval pages
  (`issuerapp/oauth.go`) aren't wrapped in FAPIgo's
  `server.AuthorizationPageHeaders` (`frame-ancestors 'none'`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), and no demo
  server sends `Strict-Transport-Security`. `DEPLOYING.md`'s HAIP
  issuance notes ask for both, with preloaded HSTS at the HTTPS origin.
- **No rate limiting on the issuer's OAuth endpoints.** `/par`,
  `/authorize` and `/token` are served as they come; `DEPLOYING.md` has
  a deployment rate-limit them, and its other unauthenticated
  endpoints, in front of the service. Only the stand-in Wallet
  Provider's endpoints are rate-limited, per address
  (`walletprovider/limit.go`).
- **The sample passport is offered on a local demo.** `cmd/demo` runs
  the issuer with `issuerapp.Config.AllowSampleDocument` on while every
  service URL is this machine's (its `-allow-sample-document` decides
  either way), so whoever reaches the upload page can have it issue
  credentials no country signed (the trust-path demonstration under
  [Running the demo](#running-the-demo)); `cmd/issuer` leaves it off
  unless given `-allow-sample-document`. Never turn it on where anyone
  else relies on the issuer.

## Running the demo

From this directory (`examples/passport-vdc`), one command starts the
issuer, verifier and web wallet together, with the Wallet Provider's
service the wallets get their attestations from:

```sh
go run ./cmd/demo
```

It prints the URLs and runs until Ctrl-C. What should survive a
restart is kept in `.demo-state/`: the TLS certificate the servers
share, the stand-in Wallet Provider's key (only its service reads it), the issuer's CA (its key too, which signs its CRL), signing keys,
status list and CRL, the verifier's identities (its CAs, with their keys and CRLs, request-signing,
registrar and mdoc reader keys and certificates, with
`verifier-ca.pem`, `registrar-ca.pem` and `mdoc-reader-ca.pem` for
wallets to trust), and the wallet's credentials. So a restart keeps your credentials verifying and
your revocations in force, wallets configured with the verifier's CA
(the iOS demo app) keep trusting it, and the browser doesn't warn
again. `go run ./cmd/demo -reset` deletes it and starts
over. It holds credentials made from your passport, and their holder
keys, unencrypted: delete it (or `-reset`) when you're done.

**1. Open the demo in a browser.** The servers use a self-signed
certificate. The easiest way past it:

```sh
go run ./cmd/demo -open
```

This starts Chrome (or Chromium; `-chrome` gives its path) on the three
URLs, in a separate profile under `.demo-state/chrome-profile` that
accepts the demo's certificate — only that one, identified by its key —
without a warning. Chrome shows a banner about an unsupported
command-line flag; that's expected. Use that window for the whole demo.

Chrome's exception (`--ignore-certificate-errors-spki-list`) is by key
alone: Chrome has no way to limit it to some host names, so that
profile accepts the demo's certificate for any name. A page whose DNS
rebinds its own name to 127.0.0.1 would therefore get past the
certificate check, but not past the servers: each answers only the
names it's known by (see below) and refuses any other `Host` (421).
What remains is that anyone holding `.demo-state/tls-key.pem` could
pose as any site in that profile; keep the profile for the demo.

Otherwise, in the browser you'll use, open https://127.0.0.1:8543,
https://127.0.0.1:9443 and https://127.0.0.1:7443 and accept the warning,
or trust `.demo-state/tls-cert.pem`. The certificate is reused on every
run, so this is once. The issuer uses 8543 rather than 8443 so it doesn't
collide with a locally running OIDF conformance suite.

**2. Issue, in the browser.** Use the same browser throughout: the
issuer's redirect back is bound to the browser that started receiving
(see below).

1. Open https://127.0.0.1:8543 and upload a gmrtd portable passport
   file. It's verified against gmrtd's built-in ICAO CSCA master list.
2. The offer page shows a QR code, an **Open in web wallet** button and
   a six-digit confirmation code. Click **Open in web wallet**, confirm,
   and continue to the issuer.
3. On the issuer's approval page, enter the confirmation code and
   **Approve**. You're back in the wallet with both credentials, each
   showing the passport photo.

**3. Verify.**

1. Open https://127.0.0.1:9443, click **Ask for this** on a scenario,
   then, under **Choose how to respond**, **Open in web wallet**, then
   **Review the request**. (The wallet
   fetches a request only when you ask it to, so another site linking
   to it can't make it contact anything.)
2. The wallet shows who's asking and exactly which claims each format
   would disclose; choose a format and **Share** (or **Decline**).
3. The wallet brings you back to the verifier's page, which shows the
   relying party's decision, the verified claims beside what the
   scenario asked for, "Not revoked" and, for the country trust path,
   the ICAO Passive Authentication result. **Try again** asks again for
   the same scenario.

While it waits, the request page polls
`GET /demo/requests/{id}/status` — bound to the page's browser session
like the page itself, never cached, and carrying only the request's
state (`waiting`, `awaiting`, `answered`, `closed`, or `ended` with a
404), whether a response was rejected, and its expiry — and reloads
when that changes; without JavaScript it refreshes every two seconds.

**No passport? Issue gmrtd's sample passport, unchecked.** Click
**Issue gmrtd's sample passport without checking it** on the upload page
instead of choosing a file (the counter and review options apply to it
too). It's gmrtd's `document.SampleDocument`: ICAO 9303-10 worked-example
data groups, with an unrelated real security object. Its issuing
country is "UTO", which no country's CSCA covers, so Passive
Authentication fails before it checks a hash or a signature.

The button simulates an issuer that skipped Passive Authentication. The
sample is issued as an ordinary passport credential, so it shows the
difference between the two trust paths:

- **Trusting the issuer** (sign-up): the verifier accepts the sample's
  claims ("JOHN J SMITH"), because the credential carries the demo
  issuer's valid signature. It can't know the issuer didn't check.
- **Trusting only the issuing country** (bank KYC): re-verifying the
  passport file fails Passive Authentication, because no country signed
  this data, so the bank doesn't open the account.

Only the issuer's own pages know. The offer page reads "Sample passport
— issued without checking", and the review and status pages mark its
credentials. The sample isn't one consistent person either: DG11's names
come with DG1's sex and nationality, and the document expired in 2012.

`go run ./cmd/demo` offers it while every service URL is this machine's,
and not once one is public (`-issuer-url` and the others); its
`-allow-sample-document` decides either way. `cmd/issuer` offers it with
`-allow-sample-document`. Never turn it on where anyone else relies on
the issuer.

**Optional: issue at the counter.** Tick **Issue at the counter** when
uploading. The offer then carries a pre-authorized code (OID4VCI's other
grant, §3.5), and the page shows a PIN instead of a confirmation code.
In the web wallet, open the offer and enter the PIN: it's received at
once, with no trip to the issuer's approval page. The CLI wallet asks
for the PIN on the terminal (or takes `-headless -code <PIN>`).

**Optional: issue after a review.** Tick **Hold for an operator's
review** when uploading. The wallet then gets no credentials at once:
the issuer defers them (OID4VCI 1.0 §9), and the web wallet lists them
under **Waiting for the issuer**. Approve or deny each on the issuer's
review page (https://127.0.0.1:8543/demo/review), then click **Check now**
in the wallet: an approved credential is stored, a denied one is
dropped. The CLI wallet waits, polling, until you decide.

**Optional: keep for refresh.** Tick **Keep for refresh (24 hours)**
when uploading, in either flow. A wallet that asks for a refresh token
(the iOS demo app does; `offline_access`, OID4VCI 1.0 §14.5) gets one,
and can then fetch fresh copies of the credentials without the holder:
the issuer keeps the passport's data, in memory, for 24 hours after it
first issues a credential, issuing again on each request. The app does
so by itself once every copy of a credential has been shared. The
issuer deletes the data at that deadline, as soon as the wallet deletes
the credentials (it revokes the refresh token, RFC 7009), or when you
**Forget now** on the kept passports page
(https://127.0.0.1:8543/demo/kept); the wallet's next refresh is then
refused, and the app says to receive the credential again. Without the
option, a wallet asking for a refresh token gets none, and the data is
deleted once the credentials are issued. It can't be combined with
**Hold for an operator's review**.

**4. Revoke.** On the issuer, open **Issued credentials and revocation**
(https://127.0.0.1:8543/demo/status) and **Revoke** one credential. Verify
again sharing that format. The verifier's `TransactionsConfig.Status`
policy checks credential status before the application's acceptance checks.
The revoked credential is refused, and the other format remains usable.

Further down the same page, **Revoke document signer…** revokes the key
that signed every credential so far, as an issuer does when that key
is compromised: every credential it signed is revoked on the status
list, and the issuer's CA lists it on its CRL and certifies a new one.
Verify again with any credential received before: the verifier, which
`cmd/demo` has drop its kept status lists and fetch the CRL at once,
rejects it; receive a new one and it's accepted. A wallet checking the
status of one received before finds it revoked, and a phone's Verify
tab refuses its mdoc once it refreshes its revocation lists (see
[Certificate revocation](#certificate-revocation)).

**From the terminal (CLI wallet)** — `-state` points it at the demo's
store and trust files, so both wallets see the same credentials; like
the web wallet, it shows who's asking and what they'd see, and asks
before sharing:

```sh
go run ./cmd/wallet receive -state .demo-state 'openid-credential-offer://?credential_offer=...'   # the offer page's link
go run ./cmd/wallet list -state .demo-state
go run ./cmd/wallet present -state .demo-state [-format dc+sd-jwt] [-yes] 'openid4vp://?client_id=...&request_uri=...'   # the verifier page's link
```

The CLI's `receive` prints the authorization URL: open it, approve with
the confirmation code, and it picks up the redirect on
`http://127.0.0.1:<port>/callback`, listening on a port the operating
system picks for that authorization (RFC 8252 §7.3; the issuer
registers the wallet as a native app, so it accepts any loopback port).
Add `-headless -code <confirmation code>` to approve automatically.

The issuer's redirect back is bound to the wallet that asked (fapigo's
protection against login CSRF, RFC 9700 §4.7): the web wallet sets a
session cookie when it sends the browser to the issuer, so the approval
must be completed in that same browser; the CLI's flow is bound to its
own process.

Every server — issuer, verifier, web wallet and Wallet Provider —
answers only the host names it's known by: its listen address, this
machine's loopback names for that port (`127.0.0.1`, `localhost` and,
unless it listens on IPv4 loopback, `[::1]`), and the host of its
public URL (`-issuer-url` and so on, which a tunnel forwards with that
`Host`). A request naming any other `Host` is refused (421 Misdirected
Request), so a page whose DNS rebinds its own name to this machine
can't read the web wallet's credentials or the issuer's pages. The web
wallet's form posts (receive, review, share, check a deferred
credential, paste a link) need an `Origin`, or without one a `Referer`,
on the wallet's own origin; one with neither is refused (403), as is
another site's.

On both the issuer and the verifier, the pages people use are under
`/demo/` (`/` redirects there): the upload page and the operator's
review, status and kept-passport pages on the issuer, and the scenarios
and request pages on the verifier. Everything else is the protocol
surface wallets and verifiers call. Exposed through a tunnel, `/demo/`
is the one path to put behind access control; see the iOS demo app's
README ("Restricting the pages with Cloudflare Access").

The servers back that rule themselves (`internal/demoaccess`):

- A page under `/demo/` answers only to its plain path. A
  percent-encoded or uncleaned alias such as `/%64emo/status` or
  `/x/../demo/status`, which Go would otherwise route to the same page
  but an edge rule on the raw path might not match, is refused (400).
  So is a path Go routes to a `/demo/` page by its first segment
  although it decodes to one outside it, such as
  `/demo/requests/..%2F..%2Fx/dcapi`.
- A form post or other state-changing request under `/demo/` needs an
  `Origin` header naming the server's own origin or, without one, a
  `Referer` on it; one with neither is refused (403), as is another
  site's. Browsers send `Origin` on every form post and `fetch`. This
  stops another site's page from posting through the operator's
  browser; a client that isn't a browser can send any `Origin`, so it
  doesn't stop that client: only Access does.
- With `-cf-access-team-domain` (`example.cloudflareaccess.com`) and
  `-cf-access-aud` (the Access application's Application Audience tag)
  on `cmd/demo`, `cmd/issuer` or `cmd/verifier`, every request under
  `/demo/` must carry a `Cf-Access-Jwt-Assertion` header holding a
  token Cloudflare Access signed for that application (checked against
  the team's keys at `https://<team domain>/cdn-cgi/access/certs`), so
  a request reaching the origin some other way than through Access is
  refused (403). The team's keys are fetched at startup, and again an
  hour later or when a token names a key not seen yet, though not
  within a minute of the last fetch: for a minute after a fetch that
  succeeded, or one a request started that failed, a token naming a
  key not held is refused without a fetch, and the keys held stay in
  use. A failed fetch at startup holds nothing off: the first request
  fetches the keys again. Requests share the fetch in flight, and a
  client that hangs up mid-fetch doesn't stop it. Each refusal is
  logged with its reason.
  Leave both flags unset for a local run, which has no Access in front
  of it.

### Running the servers separately

To run each server on its own (for example to restart or debug one),
start them in this order from this directory, each in its own
terminal. Each reads the `.pem` files the previous one wrote here, and
keeps everything else in memory, but for the Wallet Provider's own
state files (below):

**Start the four servers:**

```sh
go run ./cmd/wallet-provider     # terminal 1: https://127.0.0.1:6443 — writes wallet-provider.pem (once), wallet-provider-ca.pem, wallet-provider-tls.pem
go run ./cmd/issuer              # terminal 2: https://127.0.0.1:8543 — writes issuer-tls.pem, issuer-ca.pem; trusts wallet-provider-ca.pem and wallet-provider-tls.pem
go run ./cmd/verifier            # terminal 3: https://127.0.0.1:9443 — writes verifier-tls.pem, verifier-ca.pem, registrar-ca.pem and mdoc-reader-ca.pem; trusts issuer-ca.pem and issuer-tls.pem
go run ./cmd/webwallet           # terminal 4: https://127.0.0.1:7443 — writes webwallet-tls.pem; trusts issuer-ca.pem, verifier-ca.pem and the other TLS certificates
```

For a standalone issuer with persistent stores, run these commands in
terminal 2. Git ignores the entire `.demo-state-issuer/` directory,
including custom database filenames and SQLite's journal files.

```sh
mkdir -p -m 700 .demo-state-issuer
go run ./cmd/issuer -db .demo-state-issuer/issuer.db
```

Keep `issuer.db.key` private. It opens the sealed records in
`issuer.db`. Use the same database path and key on each restart.

The wallets take offers only from the issuers they list
(`-trust-issuer`, default `https://127.0.0.1:8543`, cmd/issuer's;
`cmd/demo` writes its issuer's URL to its state directory's
`credential-issuers`, which `cmd/wallet -state` and the demo apps
read), so a phishing offer naming another issuer is refused before the
holder is asked for a PIN (`walletflow.Config.CredentialIssuers`,
SECURITY.md's "Transaction code phishing"): the pattern to copy into a
wallet whose issuers are known. They keep only credentials whose issuer
certificate chains to a trusted issuer CA (`-trust-issuer-ca`, default
`issuer-ca.pem`), and
answer only verifiers whose request-signing certificate chains to a
trusted verifier CA (`-trust-verifier-ca`, default `verifier-ca.pem`).
The verifier trusts the issuer's CA (`-issuer-ca`) for credentials and
its TLS certificate (`-trust`, default `issuer-tls.pem`) for fetching
its status list. The issuer trusts the Wallet Provider's CA
(`-wallet-provider-ca`) for attestations and its TLS certificate
(`-wallet-provider-tls`, default `wallet-provider-tls.pem`) for
fetching the status lists they name; without it, every attestation's
status is unknown and the wallet is told to retry.

**Restarting.** Every start generates a new CA and TLS certificate, and
the others load them only when they start. The Wallet Provider keeps
its key and CA in `wallet-provider.pem`, but not its TLS certificate:
after restarting it, restart the issuer, then the verifier and the web
wallet. After restarting the issuer,
restart the verifier and then the web wallet; after restarting the
verifier, restart the web wallet. Credentials issued by an earlier
issuer run no longer verify (the CA they chain to is gone), so delete
`wallet-store/` and issue again.

**Accept the certificates.** The servers use self-signed
certificates: in the browser you'll use, open https://127.0.0.1:8543,
https://127.0.0.1:9443 and https://127.0.0.1:7443 once each and accept
the warning (or trust the written `.pem` files). The issuer uses 8543
rather than 8443 so it doesn't collide with a locally running OIDF
conformance suite.

The wallets keep credentials (with their holder keys) in `wallet-store/`
here; the CLI wallet reads it by default. Stop the servers with Ctrl-C.

### The stand-in Wallet Provider

`cmd/demo` (into `.demo-state/wallet-provider.pem`) and
`cmd/wallet-provider` run the demo's **stand-in Wallet Provider**: an
HTTPS service holding a key, and a certificate for it from a demo
Wallet Provider CA, naming
the provider's identifier (`-wallet-provider-issuer`) as a URI SAN. The
issuer registers one wallet client (`passport-vdc-wallet`, with both
wallets' redirect URIs), and trusts that key through the CA
certificate: every attestation it signs carries the provider's
certificate as `x5c`, which must chain to the CA.

A Wallet Attestation is accepted only if that certificate names the
Wallet Provider the client is registered with, and its chain ends at a
CA bound to that Wallet Provider (fapigo's
`AttesterIssuerBoundToAnchor`): a CA on a trust list shared by several
Wallet Providers can't let one attest for another's wallets. A
`wallet-provider.pem` created before this has no such name; delete it
and rerun `cmd/wallet-provider`.

- **Wallet Attestations** authenticate the wallet at PAR and the token
  endpoint (HAIP 1.0 §4.4.1; fapigo's `X5CAttesterChain`). Each one's
  `status` claim names its wallet instance's entry in one of the
  provider's Token Status Lists (OID4VCI 1.0 Appendix E), which the
  Authorization Server fetches and checks
  (`haip.WalletAttestationStatusList` as fapigo's
  `server.Dependencies.ClientAttestationStatus`): a revoked or
  suspended instance's attestation is refused with `invalid_client`,
  and so is one with no `status` claim, which the provider couldn't
  withdraw.
- **Key Attestations** prove each holder key. Each credential
  request must prove its holder key with a Key Attestation, in either
  of HAIP 1.0 §4.5.1's combinations the issuer offers: `jwt` proofs
  carrying it in their `key_attestation` header (OID4VCI 1.0 Appendix
  D.1, F.1), or the `attestation` proof type (Appendix F.3). The
  wallets send `jwt` proofs: their `aud` names this issuer, while a
  bare Key Attestation names no audience, so another issuer handed
  one could redeem it here. The attestation carries the provider's
  certificate as `x5c` and the issuer's `c_nonce`, as HAIP 1.0 §4.5.1
  requires, and its `status` claim is checked as a Wallet
  Attestation's is (`issuer.StatusListAttestationStatus` as
  `issuer.Dependencies.AttestationStatus`): a revoked or suspended
  instance's is refused with `invalid_proof`.

Both checks fetch the lists with `issuerapp.Config.HTTP`, which must
trust the provider's TLS certificate (`cmd/demo` shares one
certificate; `cmd/issuer -wallet-provider-tls`, default
`wallet-provider-tls.pem`), through one `statuslist.Cache`, so a list
is fetched once per its five-minute `ttl` rather than once per
request: a revocation reaches the issuer within that. The list's
signer is bound to the attestation's own key, the arrangement
draft-ietf-oauth-status-list §11.3 describes and the stand-in provider
uses; a list signed over fifteen minutes ago is refused. A list that
can't be fetched or verified makes the status unknown, which the
Authorization Server answers with `server_error` and the Credential
Endpoint with a server error, so the wallet retries rather than
giving up — see `DEPLOYING.md`'s "Key Attestation and Wallet
Attestation status" for what a deployment configures.

The wallets never hold the provider's key. They ask its service
(`walletprovider.Client`, `-wallet-provider-url`):

- `POST /wallet-attestation` with the wallet's `client_id` and the
  instance key it proves possession of at PAR and the token endpoint,
  for a Wallet Attestation.
- `POST /key-attestation` with one fresh holder key and the issuer's
  `c_nonce`, for a Key Attestation over it: a provider attesting one key
  at a time gets one key per Credential Request, so the wallet receives
  one copy, and needs no `BatchSize: 1` (`"batch_size": 1` on mobile)
  override for it. With the issuance's
  instance key (`instance_key`, one a Wallet Attestation recorded) and
  proof the wallet holds it (`instance_key_proof`: the key's ECDSA
  signature with SHA-256, DER, unpadded base64url, over
  `passport-vdc instance key proof`, the nonce and each holder key's
  RFC 7638 thumbprint, one per line), the attestation carries that
  instance key's status, so revoking the instance withdraws it too:
  the issuer refuses it at the Credential Endpoint once it fetches the
  list again, within its five-minute `ttl`. An
  instance key is no secret, since it's the `cnf` of its Wallet
  Attestation, so a request naming one without the proof gets the
  shared holder instance's status instead, as does one naming none.
  The CLI and web wallets send the proof, and so do the mobile demo
  apps' `HTTPWalletProvider`s, signing with the instance key in the
  app's key store: the iOS app finds it by its public key among its
  `KeychainKeyStore`'s keys, the Android app by the `KeyEvidence.keyID`
  the Kotlin library gives it. Neither asks the holder, and a key the
  app can't sign with fails the Key Attestation rather than send it
  without the proof. On the library's `/v1/` protocol, which the iOS
  demo app uses on a device, Key Attestations carry the instance's
  status too.
- `POST /attestation-challenge` with `{"purpose": "instance"}` or
  `{"purpose": "holder"}`, for `{"challenge": "<base64url>",
  "expires_in": 300}`: 32 random bytes, usable once, for 5 minutes, for
  a key of that purpose.

**Android Key Attestation.** The Android demo wallet makes its instance
and holder keys over such a challenge, so Android Keystore certifies
each key, the challenge and where the key lives in a certificate chain,
and sends the chain with the key: `instance_key_certificate_chain` on
`/wallet-attestation`, `certificate_chains` (one per key, in the order
of `keys`) on `/key-attestation`, each certificate base64 DER, the
key's own first, as in `x5c`. The provider (`internal/androidattest`)
then checks that each certificate is signed by the next, that the
leaf's key is the JWK being attested, and that the leaf's key
description extension (OID 1.3.6.1.4.1.11129.2.1.17) carries a
challenge it issued for that purpose, unused and unexpired, which it
uses up. A chain failing any of these is refused (403). A key it
verified is remembered, by JWK thumbprint, for 30 days in
`wallet-provider-keys.json` (in `.demo-state/` under `cmd/demo`), so
its later attestations with the same chain (the instance key, for a
refresh) are accepted after the challenge is used, and after a restart.
Keys whose chains end at a root other than Google's (an emulator's, or
one anyone could make) are kept apart, at most 1,000 of them, and never
displace a key Google's roots vouch for. `/attestation-challenge`
answers each client address (an IPv6 one's /64) 20 requests at once,
then one a second (429 past that), so one client can't use up the
challenges every other one needs. `/wallet-attestation` and
`/key-attestation`, together, take 60 at once, then two a second. It
reads no forwarded-address header, so behind a tunnel every client
shares the tunnel's address, and the limits apply to them all
together. The
instances this protocol registers, one for each new instance key, are
kept to the 1,000 most recently seen, and one unseen for 30 days is
deleted: a wallet whose instance went is registered again with its
next Wallet Attestation.

Whether a verified chain is hardware Google vouches for — it ends at
one of Google's hardware attestation roots (embedded; see
`internal/androidattest/chain.go`), every certificate is within its
validity, and both its security levels are `TrustedEnvironment` or
`StrongBox` — is logged with each attestation. An emulator's software
attestation isn't, and is attested anyway, as is an unknown root:
`-require-hardware-key-attestation` (on `cmd/demo` and
`cmd/wallet-provider`) refuses them instead. A key sent without a chain
(the iOS demo app, which App Attest can't give such evidence for, the
CLI and web wallets, or an older Android build) is attested as before,
unverified, and logged so: the flag doesn't change that. The provider
reads only the security levels and the challenge, not the key's
authorizations, boot state or the app that made it, and doesn't check
Google's revocation list: the Kotlin library's
[Going to production](../../mobile/android/docs/GoingToProduction.md)
guide lists what a real Wallet Provider checks.

**The library underneath.** The service issues every attestation
through the library's Wallet Provider (`oid4vcgo/walletprovider`),
signed with the provider's key and certificate. That library attests
nothing without platform evidence, and the endpoints above carry none
for iOS, the CLI and the web wallet, and name no wallet instance. So
the service vouches for each request it has checked with **demo-only
evidence** (`walletprovider.DemoEvidenceKind`): a single-use token it
mints in memory, which no wallet can present itself. The first time
an instance key is seen, the service registers a library instance for
it (with a registration key of its own, since the demo wallets have
none) and records the instance key for that instance, at the security
level its chain showed (software without one); a Key Attestation is
issued for the instance key its request names and proves it holds,
under that key's instance (one naming none, as an older wallet's, or
not proving the one it names, for one shared instance key of one
shared instance). Every attestation then names its
instance key's entry in one of the provider's Token Status Lists,
served under `/v1/status/`, one set a week (`-url` on
`cmd/wallet-provider`, `-provider-url` on `cmd/demo`), and a revoked
or suspended instance gets no more Wallet or Key Attestations, while
the issuer, which checks those lists at PAR, the token endpoint and
the Credential Endpoint, refuses the ones it already holds
(`walletprovider.Service.RevokeInstance` revokes an instance by its
instance key; the demo has no page for it).
Instances and
their instance keys are kept in `wallet-provider-instances.json` and
the instance keys' status list indices and statuses in
`wallet-provider-status-indices.json` (`-instances` and
`-status-indices` on `cmd/wallet-provider`; in `.demo-state/` under
`cmd/demo`), so a restart keeps each instance key, its status index and
any revocation, and hands no index out twice; the files above are read
as before. A status indices file (this one, and the issuer's
`status-indices.json`) keeps each list as the indices it reserves or,
once that's shorter, as a bitmap of a bit an index: a list of 2^20
indices takes tens of bytes while a few are reserved, and at most
about 175 KiB. Each change rewrites the whole file, flushed to disk
before it replaces the old one. A demo from an earlier release can't
read the file once this one has written it, and refuses to start: to
run one, give it a state directory of its own, or delete the status
indices file and the instances file with it. An instance key unused for about 90 days is dropped from the
instances file, and is recorded again, under a new instance, if a
wallet uses it after that; the status lists of weeks no longer served
are deleted from the status indices file at startup and hourly. An instances file from before instance keys is refused:
delete it and the status indices file, and restart. The library's own
versioned protocol (challenge, instance registration, per-issuance
instance keys, and requests signed with the registration key) is
served under `/v1/` too. With `-android-app package:sha256[,...]` (on
`cmd/wallet-provider` or `cmd/demo`, repeatable), it attests that
app's Android Key Attestation chains there (`walletprovider/androidkey`:
Google's roots and revocation list, locked and verified boot, every
signing certificate allowed). With `-ios-app TEAMID.bundle.id` (also
repeatable), it attests that iOS app with App Attest evidence
(`walletprovider/appattest`: Apple's App Attestation root, the App ID,
then assertions over the keys), development environment included, as a
development build makes: the iOS demo wallet uses it on a device
(`mobile/ios/DemoWallet/run-device.sh`). `-ios-app` also turns off the
demo protocol outside `/v1/` (`/attestation-challenge`,
`/wallet-attestation`, `/key-attestation`), which attests any caller:
each answers `403`, so App Attest over `/v1/` is the only way to an
attestation from outside. `cmd/demo`'s web wallet still gets its
attestations from the demo protocol, in process; the CLI wallet
(`cmd/wallet`), the Android demo app and the iOS demo app with
`PROVIDER_PROTOCOL=demo` need a provider started without `-ios-app`.
The Android demo app doesn't use `/v1/` yet.

It attests only the demo wallet's `client_id`, without checking who's
asking: a real Wallet Provider would check platform evidence (app
integrity, keys in secure hardware) for every request. The provider
files, the TLS certificates and the wallet store are all git-ignored;
the store keeps holder keys unencrypted.

Run separately, the servers each generate a self-signed certificate
for `127.0.0.1` and `localhost`, and the wallets trust all of them, so
any one server's TLS key could impersonate the others to the wallets.
That's a local-demo shortcut; a deployment's servers have certificates
for their own names.

The servers run over HTTPS even locally, as a real deployment would, so
the demo wallets reach them with `wallet.Config.Fetch.AllowLoopbackHosts`
(https to literal loopback hosts only). The library's wallet can
discover a loopback `http` issuer too, with `AllowLoopbackHTTP`; the
demo verifier's `response_uri`, though, must be `https`.

### The issuance flow

| Step | Endpoint | What happens |
|---|---|---|
| Upload | `POST /demo/passport` | gmrtd verification → a transaction T holding the `Evidence` (in memory, 10 minutes, at most 100 at once) → a credential offer with `issuer_state` = T, as a link and a QR code, and a six-digit confirmation code |
| PAR | `POST /par` | fapigo verifies the Wallet Attestation (its `x5c` chain to the Wallet Provider CA, and its status on the provider's Token Status List) + PoP and DPoP; the Wallet sends the offer's `issuer_state` (T) |
| Approve | `GET /authorize`, `POST /authorize/decision` | reads T back from the interaction request's `issuer_state`, seals the interaction (handle and request) into an encrypted cookie on this browser (fapigo's `interactioncookie`), then asks for the confirmation code (the page shows no passport data). The decision is read back from that cookie, so it can't name another offer, and only that browser can submit it; a cross-origin post is refused. Approval with the right code **claims T** — no other authorization can reach it — and authorizes **subject = T**, granting the scopes the wallet requested. Three wrong codes end the page, its interaction ending without a redirect (fapigo's `DenyLocally`), and ten, on any pages, void T. **Deny** sends the wallet `access_denied` whatever the code, and the offer page shows it only when it came with the right one |
| Token | `POST /token` | DPoP-bound access token with `sub` = T; for a passport kept for refresh whose wallet asked for `offline_access`, a refresh token too (grant ID T, lasting 24 hours), which the `refresh_token` grant redeems for another access token for T |
| Credential | `POST /nonce`, `POST /credential` | the request and response are both encrypted (OID4VCI 1.0 §10, required by the issuer's metadata: the credential carries passport data); the token's `sub` finds T's `Evidence`; the requested configuration (`passport_mdoc` or `passport_sdjwt`), if not already issued for T, is encoded, bound to the key the Key Attestation attests, given its own random index in the issuer's Token Status List, and signed; once both are issued, T and its passport data are dropped — or, kept for refresh, T is issued again on each request until 24 hours after its first credential, or until the wallet revokes its refresh token at `POST /revoke` or T is forgotten on `/demo/kept`. The wallet checks each credential before keeping it: issuer signature chaining to `issuer-ca.pem`, bound to its own holder key, and the offered vct or doctype |
| Notify | `POST /notification` | the wallet reports each credential it kept as `credential_accepted`, or one that failed its checks as `credential_failure` (OID4VCI 1.0 §11); the status page lists what the wallets reported |

Also served: `/.well-known/openid-credential-issuer` (signed metadata),
`/.well-known/oauth-authorization-server`, `/jwks`, the SD-JWT VC
type metadata at the `vct` URL (`/vct/passport/1`), and the Token
Status List every credential references (`/statuslists/1`, and for
mdocs `/statuslists/1/cwt`).

### The pre-authorized code flow

An offer issued at the counter skips the browser: the issuer has already
checked who it's for (here, whoever uploaded the passport), so the offer
carries a pre-authorized code bound to the transaction, and the holder
needs only the PIN, given separately.

| Step | Endpoint | What happens |
|---|---|---|
| Offer | `POST /demo/passport` | the transaction T is claimed at once; a pre-authorized code is stored with T as its subject and the six-digit PIN as its `tx_code` |
| Token | `POST /token` | fapigo/server reads the request once (`TokenEndpointRequestFromHTTP`), and `grant_type` routes it. fapigo/server authenticates the wallet by its Wallet Attestation (its chain and its status) and PoP (`AuthenticateAttestedClient`, HAIP 1.0 §4.4.1), refuses a `client_id` naming another client, and verifies the DPoP proof with the same replay record and nonce policy as its own grants (`VerifyTokenRequestBinding`). Only then does `issuer.ExchangePreAuthorizedCode` (`issuer.VerifiedPreAuthorizedCode`) redeem the code and PIN (ten wrong PINs void it, counted per code, whichever wallets send them). The token is signed with the Authorization Server's keys, names T as its subject and the wallet as its client, and is DPoP-bound |
| Credential | `POST /nonce`, `POST /credential` | as for the authorization code flow, the wallet presenting the token through fapigo/client's resource client (`ProtectedResource`) |

The Authorization Server's metadata lists the grant in
`grant_types_supported` (fapigo/server's `Config.AdditionalGrantTypes`).
The wallet's Wallet Attestation and PoP come from the same fapigo/client
it uses for the authorization code flow (`ClientAttestationHeaders`).

### Deferred issuance

A passport uploaded for review isn't issued at once. Each Credential
Request still has its proof and nonce checked, but the issuer answers
202 with a `transaction_id` and a polling `interval` instead of the
credential (OID4VCI 1.0 §9), keeping a copy of the passport's
`Evidence` for that request until an operator decides, for at most an
hour.

| Step | Endpoint | What happens |
|---|---|---|
| Defer | `POST /credential` | `issuer.CredentialRequest.Defer`: the transaction is bound to the access token's client and subject, so only that wallet's token can poll it |
| Decide | `GET /demo/review`, `POST /demo/review/decision` | the operator approves or denies; the page shows the issuing country, passport expiry and chip-authentication evidence, not names or the document number |
| Poll | `POST /deferred_credential` | the Deferred Credential Endpoint's `Resolve` hook carries out the decision on the wallet's next poll: an approved credential is issued (with its own status list index) and returned; a denied one is answered `credential_request_denied`; an undecided one is answered 202 again |

The wallet keeps its access token in memory while it polls, so a
deferred credential the web wallet is waiting for doesn't survive a
wallet restart.

### Revocation

Each credential carries a reference to the issuer's Token Status List
(draft-14): an SD-JWT VC in its `status` claim, an mdoc in its MSO's
`status`. Every credential gets its own random index, never handed out
before (HAIP 1.0 §6.1), from the library's `statuslist.Allocator`, the
recommended way to allocate them: it draws each index at random,
reserves it in a `statuslist.IndexStore` so it's never handed out
again, even for a credential that wasn't issued after all (draft-14
§13.3), and stops at half the list's 65,536 indices, so an index stays
unpredictable. The same store keeps each index's status, which both
URIs publish. With `-db` it's the database's
(`sqlstore`'s `StatusIndices`, as a deployment's would be); otherwise
`status-indices.json` in the state directory under `cmd/demo`, and
memory under `cmd/issuer`. The demo's own record of each credential,
for the status page, is `status-list.json` beside it; the first start
after an upgrade reserves every index recorded there, and sets the
revoked ones INVALID, so credentials issued before keep their status
and indices. SD-JWT VCs reference the list at `/statuslists/1`, mdocs the
same list at `/statuslists/1/cwt`. Each URI serves the form the
request's `Accept` asks for (`application/statuslist+jwt` or
`application/statuslist+cwt`), and, when it names neither, a JWT at the
first and a CWT at the second: an mdoc reader may send no `Accept`
(draft-14 §8.1). Both are signed by the document signer with its
certificate in `x5c` / `x5chain` (HAIP 1.0 §6.1).

The issuer's **Issued credentials** page (`/demo/status`, linked from its
home page) lists every issued credential by format and day of issue,
and revokes one with a button. The verifier checks every presented
credential against the list: the token's certificate must chain to the
issuer CA, and the credential's entry must be valid. A revoked,
suspended or uncheckable credential is rejected, and a valid one shows
"Revocation status: valid" on the result page. The list is cacheable
for 60 seconds.

### Certificate revocation

A status list revokes one credential; a Certificate Revocation List
(RFC 5280) revokes a certificate, and with it everything its key
signed. Each demo CA a relying party trusts keeps its key and
publishes a CRL at the distribution point its certificates name
(ISO/IEC 18013-5 Annex B.1 has an IACA's certificates, and its
document signers', name one):

| CA | CRL | Checked by |
|---|---|---|
| issuer CA (`issuer-ca.pem`) | `<issuer>/ca.crl` | the verifier (the credential's and the status list's signer), a wallet's `issuer` and `status` roles, the in-person reader |
| verifier CA (`verifier-ca.pem`) | `<verifier>/verifier-ca.crl` | a wallet's `verifier` role (request signers) |
| mdoc reader CA (`mdoc-reader-ca.pem`) | `<verifier>/reader-ca.crl` | a wallet's `mdoc_reader` role (org-iso-mdoc requests, the in-person reader) |
| registrar CA (`registrar-ca.pem`) | `<verifier>/registrar-ca.crl` | a wallet's `registrar` role |

The untrusted verifier CA, which no wallet trusts, publishes none. Each
CRL is complete and direct (no delta, no issuing distribution point),
DER, `application/pkix-crl`, valid for an hour: signed when first
fetched, served unchanged until half that has passed or a certificate
is revoked, then signed again under the next CRL number. The number is
saved before a list is served (`issuer/issuer-crl.json`,
`verifier/*-crl.json`), so it never goes backwards across restarts,
and a relying party holding a list refuses an older one. The phones
fetch them over https like everything else, trusting the demo's
self-signed TLS certificate (on Android, through the app's
`development_roots`).

The verifier fetches the issuer CA's CRL with a
`certrevocation.Refresher` (`verifierapp.App.RunIssuerCRLRefresh`, at
least hourly), and fetches it on a check when it holds no current one;
`cmd/demo`'s issuer also has it fetch the list as soon as the document
signer is revoked (`issuerapp.Config.OnSignerRevoked`), as it has it
drop its kept status lists (`issuerapp.Config.OnRevoke`) on a
credential's revocation, and on the signer's, which revokes its
credentials too. The phones
fetch every list with the mobile library's `RefreshCRLs`, at launch and
from the app's settings (see the iOS and Android demo apps' READMEs).

**Revoking the document signer** (the issuer's `/demo/status` page)
is what an issuer does when that key is compromised. It sets every
credential the signer signed to INVALID on the status list, saved
before the page answers; then it has the CA certify a new signer,
saved in the state directory, and lists the old one on the CA's CRL.
Credentials and status lists from then on are signed by the new
signer, whose certificate also names the issuer's URL: an SD-JWT VC's
`iss`, so a wallet or verifier takes a list the new signer signs as
the issuer's for credentials the old one signed. Each status list
entry records its signer's serial number (`IssuedStatus.Signer`); an
entry saved before entries did is taken to be the signer's in use when
the issuer starts. Every credential the revoked signer signed is then
refused by each relying party that checks its status, or has fetched
the CRL since, and a wallet that checks its status shows it revoked.
The phones' wallets also check a held credential's signer against the
CRLs they hold (walletflow's `CheckStatus`), so once they've fetched
the CRL they show it invalid, its issuer certificate revoked, even
before its status list says so.
`cmd/demo`'s issuer has its verifier drop its kept status lists, and
fetch the CRL, at once. Receive it again for a new one.

**State from before CRLs** is replaced once, logged: an issuer or
verifier identity whose CAs kept no key can't sign a CRL, so the demo
makes new CAs (`issuer-ca.pem`, `verifier-ca.pem`, `mdoc-reader-ca.pem`
and `registrar-ca.pem` change). So does one whose distribution points
name another URL, as after changing `-issuer-url` or `-verifier-url`.
Configure the phones again (`run-device.sh`, `run-passport-vdc.sh`)
and receive the credentials again: those signed under the old CA no
longer verify.

**Demo shortcuts:**

- **The holder isn't authenticated.** An offer is redeemed once, by one
  wallet: the first approval with the right confirmation code claims
  it, and its DPoP-bound access token can fetch each format once. The
  code (or the pre-authorized offer's PIN) stays hidden on the offer
  page until it's revealed, to show once the holder's wallet has
  scanned the offer: whoever sees both — over a shoulder, in a
  screenshot — can still redeem it first, with any wallet the Wallet
  Provider attests, and get the passport's data in a credential bound
  to *their* key. And since the stand-in Wallet Provider attests
  anyone who asks, "any wallet" is any HTTP client.
- **The offer link alone can void an offer, though not redeem it.**
  Wrong codes count against the approval page they're entered on,
  which three end, and against the offer, which ten void, on any pages:
  ten guesses at a six-digit code succeed once in 100,000. The offer's
  count is shared, though, and the QR code is on screen: whoever scans
  it can open page after page until the ten are spent, in moments with
  a script, as the stand-in Wallet Provider attests any caller. The
  holder then uploads the passport again, for a new link and code. A
  pre-authorized offer's PIN is counted per offer alone, by the
  library: ten wrong PINs, from any wallets, void it. A **Deny**
  without the code ends only its own page: the offer page shows the
  offer declined only when the deny came with the code.
- **Passports kept for refresh** answer at most 50 Credential Requests
  each, so that refreshing in a loop can't use up the shared status
  list. Expired passport data, whether offers never redeemed, kept
  passports past their deadline or reviews never decided, is swept
  every minute.
- The signing keys and certificates (one for credentials, one for the
  issuer metadata, under one demo CA) are unencrypted files in
  `.demo-state/` under `cmd/demo`, and generated per process under
  `cmd/issuer` (where a restart invalidates issued credentials). Offers,
  sessions and tokens are in memory either way.
- **Anyone who can reach the issuer can revoke.** The `/demo/status` page has
  no login of its own. Without `-cf-access-team-domain` and
  `-cf-access-aud`, the origin refuses only non-canonical paths and form
  posts without the issuer's own `Origin` or `Referer`, which a client
  other than a browser can send; with them, it also needs a Cloudflare
  Access token (see [Running the demo](#running-the-demo)). It records no
  passport data, and names credentials by a random handle rather than
  their status list index, so it can't be used to match a presented
  credential to when it was issued. Under `cmd/demo` it's kept across
  restarts; under `cmd/issuer` it's forgotten (as are the signing keys).
- **The approval page doesn't show the passport.** It's reached with the
  offer link, before the confirmation code is checked, so it only names
  the wallet and the formats; the uploader saw the passport on the offer
  page.
- **Key Attestations assert nothing about key storage.** They leave out
  `key_storage` and `user_authentication`, because the demo's holder keys
  are ordinary software keys. The issuer checks who attested a key, not
  how well it is protected.

A production issuer would authenticate the holder at the approval step
instead, for example by re-reading the passport over NFC with an
issuer-chosen Active Authentication challenge.

### The verification flow

The verifier sends **one** request accepting the credential in either
format (a DCQL credential set with one option per format); the wallet
answers with whichever it holds (`-format` picks when it holds both).
It checks:

| | Trust the issuer (age, sign-up) | Trust only the issuing country (bank, hotel) |
|---|---|---|
| Requested | only what the scenario needs: `age_over_18`, or names, `age_over_18` and the portrait when there is one (DCQL `claim_sets`) — shown on the result page | `gmrtd_verifiable_doc` — the whole passport file, photo included |
| Issuer signature | verified, chained to the demo issuer's CA (`issuer-ca.pem`), its signer not on the CA's CRL | verified, likewise |
| Revocation | the issuer's Token Status List says the credential is valid | likewise |
| Holder binding | key-binding / device signature over the verifier's nonce | likewise |
| Data trusted because… | the demo issuer signed it | gmrtd re-verifies the file (Passive Authentication against the CSCA master list, document checks): the country signed it. The result page shows the file's photo; its chip authenticity field reads "n/a" (see [Limitations](#limitations-to-be-aware-of)) |

The request is a signed Request Object (`x509_hash` client identifier:
each scenario's own certificate, issued by the demo verifier CA, or for
the unknown verifier by an untrusted one, kept in the state directory)
fetched from its `request_uri`; the response is an encrypted
`direct_post.jwt`, routed to its request by the JWE's key ID. Each
scenario has its own endpoints under `/s/<scenario>/`. Selective
disclosure is real: in every scenario the verifier receives only what it
asked for — though for the bank and the hotel that's the whole passport
file.

Creating a request page (`POST /demo/requests`) needs no login, so the
verifier keeps at most 100 of them open at once
(`verifierapp.Config.MaxRequests`), each with its requests, and its
result once answered, until it expires ten minutes after it was made
(`RequestLifetime`); past that, **Verify** answers 503 until one
expires. A page may ask in the browser (the Digital Credentials API
button) at most 20 times, since each ask's pair of requests is kept
until the page expires.

Each request also names the issuer CA in DCQL `trusted_authorities`
(its Authority Key Identifier, the `aki` type HAIP 1.0 §5 requires):
the wallet offers only credentials whose issuer certificate that CA
issued, and the verifier checks it again on the response.

Each request made on the verifier's page can be answered two ways:

- **On the same device** (**Open in web wallet**), the flow HAIP 1.0
  §5.1 requires: when the answer verifies, the verifier holds it and
  replies with a `redirect_uri` carrying a fresh `response_code`
  (OpenID4VP §8.2, §13.3). The wallet sends the browser there, and the
  verifier releases the result only if that browser presents the
  session cookie set when the request was made. A redirect back in any
  other browser session is rejected, and an answer whose redirect never
  comes back is never accepted.
- **From another device** (the QR code, or the CLI wallet), a separate
  request: there is no redirect back, and the verifier's page shows the
  result once the answer verifies.

The result page's address uses a random ID that never leaves the
verifier, separate from the `state` the wallet sees (OpenID4VP
§14.3.3), and for a request made in a browser it opens only in that
browser (the session cookie), so the request link (or its QR code)
doesn't reveal the result. Anyone can encrypt a response to the
request's public key, so a response that fails to verify leaves the
request open; the first one that verifies closes it.

The wallets accept a request only if its signing certificate chains to
a verifier CA they trust (`verifier-ca.pem`), as OpenID4VP §5.9.3
requires, and show that certificate's name when asking the holder. The
CLI wallet asks before sharing too (`-yes` skips it, for scripts).

## Running the tests

```sh
go test ./...
```

Tests needing a real passport are skipped unless you point
`PASSPORT_VDC_SAMPLE` at a gmrtd portable file **outside this
repository**:

```sh
PASSPORT_VDC_SAMPLE=/path/to/passport.gmrtd go test ./...
```

A real passport file is personal data. Never commit one — `*.gmrtd` is
in `.gitignore` as a backstop. CI runs everything else — including a full
end-to-end issuance of both formats (`issuerapp`'s
`TestEndToEnd_IssuesBothFormats`, and `verifierapp`'s end-to-end tests
presenting each format for each trust path — with synthetic passport
evidence, whose fake passport file must fail the ICAO check) — until gmrtd provides a
synthetic test passport (a test CSCA → DSC → SOD
generator, planned for gmrtd itself).

## Layout

| Package | Role |
|---|---|
| `passport` | gmrtd → verified `Evidence` (the issuer's upload check, and the verifier's ICAO check of a disclosed file); the birth-date rule; the portrait |
| `credential` | `Evidence` → `mdoc.Claims` / `sdjwtvc.Claims`; validity and age claims |
| `issuerapp` | the OID4VCI issuer: fapigo Authorization Server + oid4vcgo Issuer + upload page; its CA's CRL, and revoking the document signer |
| `internal/democrl` | a demo CA's Certificate Revocation List: the certificates it revoked, its CRL number, the signed list it serves |
| `walletprovider` | the stand-in Wallet Provider: its key and certificate, with which the library's `oid4vcgo/walletprovider` signs Wallet Attestations and Key Attestations, as an HTTPS service (`NewService`) the wallets call (`Client`); issues attestation challenges, checks Android Key Attestation chains, and vouches for what it checked with demo-only evidence |
| `internal/androidattest` | verifies an Android Key Attestation chain (signatures, the key description's security levels and challenge) and whether it ends at Google's hardware attestation roots |
| `walletapp` | the wallet, on oid4vcgo's `walletflow` sessions: receive (offer → discovery → HAIP Authorization Code flow or pre-authorized code → credentials) and present (OpenID4VP, selective disclosure); credential store |
| `verifierapp` | the OpenID4VP verifier: either-format requests, both trust paths, revocation checks |
| `webwallet` | the browser wallet: credential cards, receive via the issuer's approval page, consent before presenting |
| `internal/democert`, `internal/demotls` | the demo's X.509 certificates, and its servers' TLS certificates and shared `http.Server` (with its Host and framing guards) |
| `internal/demoqr`, `internal/demoui` | its QR codes, and what its pages share |
| `internal/statefile` | writes the servers' state files |
| `internal/demotest` | starts the issuer and verifier on loopback, for tests |
| `cmd/demo` | runs the issuer, verifier and web wallet together, with persistent state |
| `cmd/issuer`, `cmd/verifier`, `cmd/webwallet`, `cmd/wallet`, `cmd/wallet-provider` | runnable binaries |

## Roadmap

1. ~~**Issuer**~~ — done.
2. ~~**Wallet CLI**~~ — done.
3. ~~**Verifier**~~ — done.
4. ~~**Mobile wallets**~~ — done: the iOS and Android demo wallets in
   [`mobile/`](../../mobile).
5. **Live NFC capture** with an issuer-chosen Active Authentication
   challenge.
