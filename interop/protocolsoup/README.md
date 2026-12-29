# ProtocolSoup interop

Interop with [ProtocolSoup](https://github.com/ParleSec/ProtocolSoup)
(ParleSec, Go, Apache-2.0), a protocol playground whose federation
service holds an OpenID4VCI 1.0 Credential Issuer and an OpenID4VP 1.0
Verifier, with a separate wallet harness (`backend/cmd/walletharness`),
a holder driven over HTTP. [`run.sh`](run.sh) runs every case against
it, from [`.github/workflows/protocolsoup-interop.yml`](../../.github/workflows/protocolsoup-interop.yml),
in four directions: ProtocolSoup's Verifier, presented to by
OID4VCgo's wallet; ProtocolSoup's issuer, issuing to OID4VCgo's wallet
([`issuer.sh`](issuer.sh)); and ProtocolSoup's wallet harness,
receiving from OID4VCgo's issuer and presenting to OID4VCgo's verifier
([`holder.sh`](holder.sh)). Both are sourced by `run.sh`.

ProtocolSoup publishes no images for a commit, so the run builds two
from the pinned commit, as its `docker-compose.yml` builds them: the VC
service, `docker/Dockerfile.backend` with `SERVICE_CMD=./cmd/server-vc`
(the OpenID4VCI and OpenID4VP plugins, with the OAuth 2.0 and OIDC ones
its authorization code grant needs), and `docker/Dockerfile.wallet-harness`.
The workflow caches them by commit.

ProtocolSoup is an independent implementation: its JOSE, SD-JWT VC,
mdoc (CBOR, COSE) and protocol code is its own, on `go-jose`,
`golang-jwt`, `fxamacker/cbor` and `veraison/go-cose`, sharing nothing
with FAPIgo, OID4VCgo, the `@openid4vc`/`@sd-jwt`/`@owf/mdoc` libraries
Credo and EUDIPLO build on, or the EUDI reference libraries.

## Native wallet interoperability

The Swift and Kotlin SDK tests redeem a fresh pre-authorized offer for a
university degree, approve disclosure of the family name and present the
holder-bound SD-JWT VC to ProtocolSoup. The runner checks the peer's
recorded audience, nonce, expiry, holder binding and disclosed claim. A
second wallet configuration trusts a different verifier CA. The SDK must
report an untrusted verifier and that request must stay pending at the peer.

Run either command from the repository root with the platform's mobile
build prerequisites and Python 3. Set `IOS_SIMULATOR_UDID` to an available
iOS simulator or `ANDROID_SERIAL` to a booted, unlocked Android emulator.
The runner builds the same ProtocolSoup revision as `run.sh`. A clean
checkout at that revision can be reused through `PROTOCOLSOUP_SRC`.

```sh
python3 interop/protocolsoup/native.py ios
python3 interop/protocolsoup/native.py android
```

GitLab runs both jobs when a merge request changes the native wallets, their
shared Go code, the peer fixture or its pin. The `native-interop` and pinned
`interop` schedules run them too. Each Swift or Kotlin binary publication
requires both jobs to pass in its release pipeline. Documentation-only
changes and documentation-only publications skip these peer checks.

The `protocolsoup-native-ios` and `protocolsoup-native-android` job logs and
dotenv reports record the OID4VCgo commit, ProtocolSoup pin and job result.
The wallets use the iOS simulator and Android emulator with software transports.

## OpenID Certification

Checked on openid.net on 2026-11-26: ProtocolSoup is listed in
[OID4VCI 1.0 + HAIP 1.0](https://openid.net/certification/certified-oid4vci-haip-final/)
as Issuer ("ProtocolSoup v4.0.0", SD-JWT VC and mdoc, issuer- and
wallet-initiated, 10-Aug-2026) and Wallet ("ProtocolSoup v4.1.0",
SD-JWT VC and mdoc, wallet-initiated and issuer-initiated by value and
by reference, 12-Aug-2026); and in
[OID4VP 1.0 + HAIP 1.0](https://openid.net/certification/certified-oid4vp-haip-final/)
as Verifier ("ProtocolSoup v4.0.0", `sd_jwt_vc` and `iso_mdl`,
`direct_post.jwt`, 11-Aug-2026) and Wallet (v4.0.0, the same two,
10-Aug-2026). Its [trust page](https://protocolsoup.com/trust) says the
same, and that certification covers those named versions and profiles
only. The pin (`v4.1.1-87-ga0be79c`) is a later, uncertified commit of
master.

## Cases

Each case is the result `run.sh` prints; a `control` must be refused
for the reason given, and a `note` is a known gap (below), asserted as
the pinned commit behaves so that the run fails once it changes.

OID4VCgo's issuer → OID4VCgo's wallet → ProtocolSoup's Verifier:

| Case | What happens |
|---|---|
| `sdjwt` | The SD-JWT VC PID, to a signed `x509_hash` request in ProtocolSoup's HAIP mode (`profile: haip`: DCQL, `direct_post.jwt`, A128GCM and A256GCM offered); ProtocolSoup verifies it, its issuer by its chain to `OID4VP_SD_JWT_TRUST_ANCHOR_PEM`, and only `family_name` and `birth_date` are disclosed |
| `sdjwt-san-dns` | The same to its general profile's `x509_san_dns` client (`walletflow.Config.AcceptX509SANDNS`) |
| `mdoc` | The mdoc PID, in the HAIP mode, its Document Signer certificate with what finding 2 requires; ProtocolSoup verifies it, its issuer by its IACA (`MDOC_IACA_ROOT_PEM`), and only `family_name` is disclosed |
| `dcapi` | The SD-JWT VC PID over the Digital Credentials API (`openid4vp-v1-signed`, `dc_api.jwt`), the run standing in for the page |
| relay | The response relayed through the wallet's transport, re-encrypted, changed in nothing else: accepted |
| control | The Key Binding JWT's `nonce`, then its `aud`, changed: `nonce_mismatch`, `audience_mismatch` |
| control | A disclosure's value changed: `disclosure_invalid` (its digest not referenced) |
| control | The Issuer-signed JWT signed again under a self-signed certificate: `credential_signature_invalid`, its chain untrusted |
| control | The wallet trusting another Verifier CA refuses the request, for its chain |
| control | A DC API request handed to the wallet from an origin its `expected_origins` doesn't name: the wallet refuses it |
| note | An SD-JWT VC with a status list reference: finding 1 |

ProtocolSoup's issuer → OID4VCgo's wallet:

| Case | What happens |
|---|---|
| `issue-haip` | `UniversityDegreeCredentialSDJWTHAIP`, pre-authorized with a `tx_code`; a Wallet Attestation from OID4VCgo's Wallet Provider at the Token Endpoint, a DPoP-bound token with DPoP nonces, a `jwt` proof carrying the provider's Key Attestation (key named by `jwk`); a credential for each key it attests; the Credential Request and Response encrypted |
| `issue-sdjwt` | `UniversityDegreeCredentialSDJWT` under walletflow's default profile: a batch (5 copies), DPoP, encrypted |
| `deferred` | ProtocolSoup's deferred offer: 202, then issued from the Deferred Credential Endpoint |
| `status` | The wallet checks the HAIP credential's Token Status List entry on ProtocolSoup's list: VALID |
| control | A wrong `tx_code`: `invalid_grant: invalid tx_code` |
| control | A Wallet Attestation from OID4VCgo's other provider, under a CA ProtocolSoup doesn't trust: `invalid_client`, for its chain |
| control | The wallet trusting another issuer CA refuses the credential, for its chain |
| note | A key-attested proof naming its key by index: finding 3 |
| note | ProtocolSoup's mdocs, both configurations: finding 4 |

OID4VCgo's issuer → ProtocolSoup's wallet harness (`POST /api/import`):

| Case | What happens |
|---|---|
| `harness-sdjwt` | The SD-JWT VC PID, from the issuer's production setup: the harness's own Key Attestation and Wallet Attestation (its attester key under a CA of its own, which the issuer trusts, its certificate naming the client's attester), DPoP with the issuer's DPoP nonces; it checks the credential by its chain |
| `harness-tx-code` | The same with a `tx_code` |
| `harness-mdoc` | The mdoc PID, its Document Signer certificate with what finding 2 requires; the harness checks it by its IACA |
| control | A wrong `tx_code`: the issuer's `invalid_grant` (`tx_code does not match`), which the harness reports |
| control | The harness's Wallet Attestation under a CA the issuer doesn't trust: 401 `invalid_client` |
| control | A harness trusting another CA for credentials refuses the SD-JWT VC, for its chain |
| note | The mdoc PID from a Document Signer certificate without them: finding 2 |

ProtocolSoup's wallet harness → OID4VCgo's verifier (`POST /api/resolve`, `/api/present`):

| Case | What happens |
|---|---|
| `present-sdjwt` | `cmd/conformance-verifier`'s signed `x509_hash` request by reference (`request_uri_method` post), the response encrypted (`direct_post.jwt`); the verifier verifies the PID (issuer, holder binding, status) and only `family_name` and `given_name` are disclosed |
| control | `approve_external_trust` false: the harness presents nothing (`external verifier trust approval is required`) |
| control | The verifier's Access Certificate under a CA the harness doesn't trust: refused, though approved, for its chain |
| control | The verifier trusting another issuer CA refuses the credential, for its chain |
| control | A PID the issuer revoked once issued: the verifier refuses it, for its status |

## How it's set up

[`scripts/setup`](scripts/setup/main.go) writes the run's throwaway
CA (TLS, ProtocolSoup's request object signer, OID4VCgo's Access
Certificates), a CA nothing trusts, and the harness's attester and key
attester keys (private JWKs carrying their certificate, as
`WALLET_CLIENT_ATTESTATION_*_JWK_JSON` take them) under an attester CA
of its own. `interop/eudi/scripts/setup-issuer` writes OID4VCgo's
issuer's config and the PIDs' CAs.

ProtocolSoup's VC service runs with Redis for its replay stores (its
`demo` environment requires it), its base URL
`https://localhost:$PS_PORT` behind `interop/waltid/scripts/serve`'s
TLS proxy, and, by its own settings: its request object signer
(`OID4VP_X509_SANDNS_CERT_CHAIN_PEM`, `_PRIVATE_KEY_PEM`), the issuer's
SD-JWT VC CA (`OID4VP_SD_JWT_TRUST_ANCHOR_PEM`) and IACA
(`MDOC_IACA_ROOT_PEM`), the Wallet Provider's CA for Wallet and Key
Attestations (`OID4VCI_CLIENT_ATTESTATION_TRUST_ANCHOR_PEM`,
`OID4VCI_KEY_ATTESTATION_TRUST_ANCHOR_PEM`), and DPoP nonces at both
its authorization server and resource endpoints, as its hosted
deployment runs. It makes its IACA and signers at startup, into a
mounted directory, whose `iaca_root.pem` OID4VCgo's wallet then
trusts for both formats: its SD-JWT VC signer is certified under the
same IACA.

OID4VCgo's issuer runs its production setup (sealed SQLite stores,
Key Attestations required, DPoP nonces), as in the EUDIPLO run,
without status lists for ProtocolSoup's Verifier (finding 1). For the
harness, a second instance (`start_hissuer`, in profiles) is
`https://oid4vcgo.test:…` behind serve's tap, which the harness's
container maps to this host; its credentials carry status list
entries at `https://localhost:…`, where OID4VCgo's verifier fetches
them. It runs the production setup too, with the harness's own Key
Attestations.

The harness reaches only public addresses, besides its two trusted
hosts, `WALLET_ISSUER_BASE_URL` and `WALLET_TARGET_BASE_URL`: the run
names OID4VCgo's issuer and verifier there. Its TLS roots are the
run's CA (`SSL_CERT_FILE`); it checks request objects' chains against
`WALLET_VERIFIER_X509_TRUST_ANCHOR_PEM`, and credentials against
`WALLET_MDOC_IACA_ROOT_PEM`, which, despite its name, it checks an
SD-JWT VC's `x5c` against too (after the issuer's JWKS, which
OID4VCgo's issuer doesn't sign credentials with). Every call names one
`X-Wallet-Session`, and `/api/present` the `credential_configuration_id`
to present (without it the harness picks a ProtocolSoup configuration,
and asks its own issuer for it). `approve_external_trust` is the
holder's consent to a Verifier other than the harness's target's
`/oid4vp/response`: the request's signature and chain are checked
first, approved or not, as the untrusted Verifier control shows.

ProtocolSoup rate-limits every protocol endpoint to 100 requests a
minute per client (`core.RateLimiter`, no setting): `run.sh`'s `pace`
waits out a minute once 40 requests have gone through serve's proxy.

## What ProtocolSoup sends

- Its encrypted requests' `client_metadata.jwks` holds one ECDH-ES key
  with a `kid`; its general profile's unencrypted (`direct_post`)
  requests carry no `jwks`, which walletflow, answering only
  `direct_post.jwt`, refuses.
- Its issuer offers `credential_request_encryption` (not required) and
  answers every Credential Request walletflow encrypts with an
  encrypted response; `batch_credential_issuance.batch_size` 20.
- Its HAIP configurations require a Wallet Attestation and DPoP; its
  others take an anonymous pre-authorized code, yet bind the token to
  DPoP when the wallet sends a proof.
- The harness's Token Request carries a Client Attestation PoP with
  `iss` (the client_id) and a DPoP proof retried with the issuer's
  nonce; its Key Attestation carries `iat`, `exp`, `attested_keys` and
  the `c_nonce`.

## ProtocolSoup's deviations

Found by this run, at the pinned commit; not reported upstream, but for
finding 4.

1. **Its Verifier fetches status lists only from public addresses.**
   A referenced token's status list URI must be HTTPS and resolve to
   no loopback, private or link-local address
   (`validateExternalHTTPSURL`), with no setting to allow one, so
   an SD-JWT VC whose list a CI run serves is refused,
   `credential_status_invalid`: "status list URI must not target
   private or local addresses". Failing closed is right; the cost is
   that revocation isn't testable against it here. From its source,
   not exercised: it also requires a status list token signed by the
   credential's own issuer key, where the Token Status List lets a
   Status Issuer sign it; it treats a status list URI as its own when
   its host name matches its base URL's, whatever the port; and it
   checks no status for mdocs.
2. **It requires a Document Signer certificate to carry Basic
   Constraints and an organizationName.**
   `mdoc.validateDocumentSignerCertificate`, which its Verifier and its
   harness share, refuses one without the extension ("document-signer
   certificate must have Basic Constraints CA=false"), then one whose
   subject has no `organizationName`. ISO/IEC 18013-5 Annex B Table B.3
   doesn't list the extension, though it allows further ones that aren't
   critical, and has `organizationName` optional; RFC 5280 lets an
   end-entity certificate leave the extension out. The run's Document
   Signer has both (`setup-issuer -mdoc-signer-optional`), and a note
   shows one with neither refused.
3. **A key-attested `jwt` proof must name its key by `jwk`** (an
   observation, not a deviation). `walletflow` does by default. One
   naming it by its index in `attested_keys` (`kid` "0",
   `walletflow.Config.ProofKeyByIndex`), as the EUDI reference PID issuer
   requires, is refused, `proof kid "0" is not a DID URL of a method in
   cryptographic_binding_methods_supported`, as by Credo's and EUDIPLO's
   issuers: OpenID4VCI 1.0 gives such a `kid` no meaning.
4. **Its mdocs can be signed before their Document Signer certificate is valid.**
   Reported as [ParleSec/ProtocolSoup#245](https://github.com/ParleSec/ProtocolSoup/issues/245).
   ProtocolSoup rounds `validityInfo.signed` and `validFrom` down to UTC
   midnight (`roundCredentialIssuanceTime`). Its Document Signer certificate
   starts five minutes before service startup. The wallet refuses a
   credential signed before that boundary. If the certificate already
   covered midnight, the wallet accepts the mdoc. This can happen when
   issuance crosses midnight or the service starts just after midnight.
   The run reads the signer's validity from ProtocolSoup's signed issuer
   metadata. For each configuration it checks the signing time in the
   wallet's refusal or in every accepted copy, along with the DPoP token,
   encrypted response and copy count on success.

Fixed upstream since the previous pin (`477f404`): the harness's Key
Attestations carry the `exp` OpenID4VCI 1.0 Appendix D.1 requires with
the `jwt` proof type, and its issuer requires it too.

## What isn't covered

- **mdocs beyond issuance and a presentation to its Verifier**: no
  changed mdoc presentation, none over the Digital Credentials API, and
  none from the harness to OID4VCgo's verifier. The wallet's cases
  against ProtocolSoup's mdoc issuer end at receipt or the signing-time
  check (finding 4).
- **Revocation against ProtocolSoup**: its Verifier can't fetch the
  run's lists (finding 1); its own status lists are all VALID, with no
  API to revoke.
- **The authorization code flow (PAR, PKCE)**: its authorization
  endpoint authenticates the holder on its mock identity provider's
  login form, which the wallet driver doesn't fill.
- **The harness's own checks and changed presentations**: the harness
  checks no status, and can't be made to send a changed presentation,
  so OID4VCgo's verifier's refusals are shown for the issuer's chain and
  status only. Its `/submit` one-click path, which keys its store by request,
  not session, isn't used.
- `verifier_attestation`, `did:web` and `redirect_uri` clients, and
  JWT VC/JSON-LD formats, which OID4VCgo doesn't implement.

## Running it

    interop/protocolsoup/run.sh
    PROTOCOLSOUP_REF=master interop/protocolsoup/run.sh

Needs docker, go, jq, curl and openssl; `WORK` names the work
directory (default a fresh temporary one), `BASE_PORT` the first of
the 27 loopback ports it uses (default 21800).
`PROTOCOLSOUP_IMAGES="VC_IMAGE WALLET_IMAGE"` uses images already
built; `PROTOCOLSOUP_IMAGE_CACHE`, a directory, saves the images built
for a commit and loads them for it again. The work directory holds
the run's keys: the workflow uploads only its logs and the parties'
answers.

## Moving the pin

`run.sh` pins a master commit (`PROTOCOLSOUP_PIN`). To move it, read
ProtocolSoup's `CHANGELOG.md` and commits since the pin, especially
`backend/internal/protocols/oid4vci`, `oid4vp`, `internal/mdoc`,
`internal/vc` and `cmd/walletharness` (its environment settings and
API), and the Dockerfiles; run `PROTOCOLSOUP_REF=<commit> interop/protocolsoup/run.sh`;
then update `PROTOCOLSOUP_PIN`, its date comment, and this README
(the certification check too, when it names a certified release). The
weekly run tests master, to show a break before the pin moves; a
dispatch takes any commit, branch or tag.
