# Upgrading

What to change when upgrading OID4VCgo, release by release. Each entry
covers a change a caller has to act on; CHANGELOG.md lists everything
else. From v1.0.0 the library keeps what
[COMPATIBILITY.md](COMPATIBILITY.md) says, so the entries from there on
are the ones that policy promises; the releases before it changed what
they needed to. A release that pins a new FAPIgo release passes on what
that release changes: see FAPIgo's UPGRADING.md for it. Sections are
grouped by release, newest first, a subsection per change; changes
merged since the last release sit under "Unreleased" until release
preparation names their release. Entries start at v0.55.0; for earlier
releases see CHANGELOG.md's BREAKING CHANGES sections.

## v0.115.1 → v1.0.0

### The library is stable from v1.0.0

v1.0.0 changes no code. What builds against v0.115.1 builds against
v1.0.0, and what it sends and stores is the same. Coming from an
earlier release, follow the sections below first.

What changes is what later releases may do. From v1.0.0
[COMPATIBILITY.md](COMPATIBILITY.md) applies: every v1 release keeps the
Go API, what is sent and what is stored. This guide still gains a
section where that policy promises one:

- **A stricter production check.** A fix for a vulnerability, or for a
  violation of a specification, may refuse something a deployment
  relies on.
- **A change to something experimental.** That is `proximity`,
  `proximity/nfcapdu`, `mdocdcapi`, `identifierlist`, the declarations
  of `walletflow` and `verifier` whose documentation says so
  (`verifier.ResponseKeys` among them), and the packages for tests.

`sqlstore` and `svglogo` stay v0, with versions of their own, and so do
the Swift and Kotlin libraries. A release of one of them that changes
something a caller has to act on still gets its section here.

## v0.114.0 → v0.115.0

### FAPIgo v0.106.0 after v0.114.0

OID4VCgo now requires FAPIgo v0.106.0. FAPIgo SQL stays at v0.19.0,
OID4VCgo's own API is unchanged, and there is no migration. It matters
only to an Authorization Server that uses FAPIgo's grant listing
(`server.Dependencies.GrantRegistry`), which neither `haip` nor
`issuer` does:

- **`Server.RevokeListedGrant` acts only on the grant its ID names.** It
  no longer revokes the refresh tokens, or removes the registry entries,
  of the subject's other grants that were revoked another way.
  `RevokeSubjectGrants` still does. If a withdrawal fails, retry it with
  the same subject and ID.
- **A `storage.GrantRegistry` of your own must return the whole entry.**
  `ListGrants` with `GrantListing.Key` set returns the entry with its
  `Record`, `ClientID` and `ExpiresAt`, not the key alone, or every
  `RevokeListedGrant` fails. `storagetest.TestGrantRegistryContract`
  checks it. `memstore` and FAPIgo SQL need no change.

FAPIgo's UPGRADING.md has the details under v0.106.0.

## v0.113.0 → v0.114.0

This change adds an option for a Verifier, and changes three types that
only code keeping transactions or `mdocdcapi` requests itself has to
follow.

### A Verifier's response keys can be held in a key service after v0.113.0

`verifier.TransactionsConfig.ResponseKeys` is new and optional: an HSM or
key management service then creates and holds each request's response
decryption key, and nothing changes without it. See
[DEPLOYING.md](DEPLOYING.md#verifier-response-keys-in-a-key-service)
before setting it. `TransactionsConfig.ResponseKeyCalls` bounds the
provider calls one request can cost, and `verifier.Reason` has a new
value for an answer refused past that bound, `ReasonTooManyAnswers`:
code that handles every `Reason` won't see it unless `ResponseKeys` is
set. With it come three changes to existing declarations.

`verifier.Transaction` has four more fields, `ResponseKeyRef`,
`ResponseEncryptionKey`, `Secret` and `ResponseKeyCallsLeft`, set for a
request whose key the provider holds, whose `ResponseDecryptionKey` is
nil. A `TransactionStore` of your own that copies fields one by one
must keep them: `Begin` refuses a store that loses one, and
`verifiertest.TestTransactionStoreContract` checks. A store that keeps
transactions through `verifier.TransactionCodec`, as `sqlstore` does,
needs no change and no migration. A store that seals transactions by
its own means must seal `Secret`, as it does the response decryption
key, and bind what it seals to the other three fields, as the codec
does (`verifier.SealingStore`). A release from before this one
refuses such a record, so set `ResponseKeys` only once every instance
sharing the store runs this release or a later one.

`mdocdcapi.Pending.RecipientKey` and
`verifier.MdocDCAPIVerify.RecipientKey` are now an `ecdh.KeyExchanger`,
the standard library's interface for a key that may be held in hardware,
which `*ecdh.PrivateKey` implements. Code that assigns one compiles
unchanged. Code that reads the key back from a `Pending` to store it
asserts its type:

```go
// before
raw := pending.RecipientKey.Bytes()
// after
raw := pending.RecipientKey.(*ecdh.PrivateKey).Bytes()
```

`BuildRequest` still returns an `*ecdh.PrivateKey` there, unless the new
`RequestParams.RecipientKey` names a key held elsewhere. Both packages'
types are experimental (COMPATIBILITY.md).

## v0.112.1 → v0.113.0

One of these changes what a Wallet sends:
[A key-attested proof names its key in jwk after v0.112.1](#a-key-attested-proof-names-its-key-in-jwk-after-v01121).
One concerns a Verifier that asks an mDL or a Photo ID for an
`age_over_NN`, which must look the answer up through `AgeAnswers`:
[An mDL or a Photo ID can answer an age question with another threshold after v0.112.1](#an-mdl-or-a-photo-id-can-answer-an-age-question-with-another-threshold-after-v01121).
Two concern a Verifier that sets `MinimizeResult`, and change nothing
that is sent. Three concern a Credential Issuer, which now refuses a
request sent with the wrong `Content-Type`, accepts a key attestation
without a nonce in a `jwt` proof, and checks an EUDI Wallet's
`key_storage_status`. The last concerns its Authorization Server too,
which now checks an EUDI Wallet's `client_status`.

It also moves to FAPIgo v0.105.0, which matters if your Authorization
Server and Credential Issuer are upgraded separately:
[FAPIgo v0.105.0 after v0.112.1](#fapigo-v01050-after-v01121).

### MinimizeResult keeps only the claims asked for after v0.112.1

With `VerifyResponseRequest.MinimizeResult` (for `Transactions`,
`TransactionsConfig.Verify.MinimizeResult`), an SD-JWT VC's `Claims` now
hold only the claims its Credential Query asks for, with `vct`,
`aka_vcts` and `iss`. They used to hold every claim but `status` and
`cnf`, among them those an issuer sends in every presentation, such as
`sub`, `jti`, `iat` or `exp`. Inside an object or array, only what a
claims path selects stays: a query for `["address", "country"]` keeps no
other member of `address`. Stored results are read the same way, those
from before the upgrade included.

An mdoc's `Claims` keep the data elements the query names, and those that
answer an age question it asks (`AgeAnswers`). This changes only what a
Verifier that also sets `AllowUnrequestedClaims` gets, since other
elements are refused without it.

If you read a claim your query doesn't name, name it in the query, or
keep it in `Accept`, which still gets them all. An account found by `sub`
needs `sub` in the query, for example.

### An mDL or a Photo ID can answer an age question with another threshold after v0.112.1

An OpenID4VP query for `age_over_18` can now be answered by an mDL that
has no such element but has another `age_over_NN` that settles it:
`age_over_21` true, say, or `age_over_16` false. OpenID4VP 1.0's errata
draft has Wallets apply this rule of ISO/IEC 18013-5 §7.2.5, which in
person and Annex C presentations already do. Before, the Wallet offered
no such mDL, and the Verifier refused the answer.

The answer is in `VerifiedCredential.Claims` under its own name, not the
one asked for. **If your Verifier asks an mDL (`org.iso.18013.5.1.mDL`)
or a Photo ID (`org.iso.23220.photoid.1`) for an `age_over_NN`, look the
answer up through `AgeAnswers`**, which now covers OpenID4VP answers too:

```go
ages, _ := vc.Claims["org.iso.18013.5.1"].(map[string]any)
over18, _ := ages[vc.AgeAnswers["age_over_18"]].(bool)
```

A Photo ID's ages are in `vc.Claims["org.iso.23220.1"]`. ISO/IEC TS
23220-2:2024 §6.3.2.2 gives them the same rule, which now applies to a
Photo ID everywhere it does to an mDL: over OpenID4VP, in person and in
Annex C presentations. In the last two, read the answer through
`proximity.Verified.AgeAnswers`, `mdocdcapi.Verified.AgeAnswers`, or
`VerifiedCredential.AgeAnswers` with `Transactions`. Other readers may
apply the rule to mDLs only, and refuse such an answer from a Photo ID.

Code that reads `age_over_18` alone finds nothing when another threshold
answered. To take only the exact element, check
`AgeAnswers["age_over_18"] == "age_over_18"` in `Accept`. Other document
types, and a document that has the element asked for, are answered as
before.

A Wallet's consent screen needs no change: `PreviewedCredential.Claims`
and walletflow's `Disclosure.Claims` name the element that is sent. In
person and in Annex C presentations, a Photo ID's age answers are in
`MdocRequest.AgeAttestations`, as an mDL's are: pass `Respond` the
element that answers.

In Swift and Kotlin, `MdocPresentation.ageNamespace` is the namespace
whose ages `VerifiedMdoc.ageAnswers` and `Document.ageAttestations` are
about, for either document type.

### A query can name a claim more than once after v0.112.1

`dcql.Query.Validate` accepts two claims queries on the same path, as
OpenID4VP 1.0's errata draft does. With `claim_sets`, that lets a Verifier
ask for different claims depending on one claim's value. Without
`claim_sets` every one of them must be satisfied. A Wallet built to the
final 1.0 text may ignore the repeats, so check the Wallets you support
before you rely on this. Nothing changes for other queries.

### mdocdcapi's MinimizeResult clears the validity dates after v0.112.1

With `mdocdcapi.VerifyParams.MinimizeResult`, `VerifyResponse` and
`VerifyResponseDocuments` return each document with a zero
`Verified.ValidityInfo`, besides the nil `Status` they already did. An
mdoc's dates are the same in every presentation, often to the second, so
they can link one to its others. If you read them from the result, keep
what you need of them in `Accept`, which still gets
`VerifiedCredential.ValidFrom` and `ValidUntil`.

### Credential Issuer endpoints require application/json after v0.112.1

`CredentialHandler`, `DeferredCredentialHandler` and
`NotificationEndpointHandler` now refuse a request that isn't encrypted
unless its `Content-Type` is `application/json`, as OpenID4VCI 1.0
requires of the Wallet (§8.2, §9.1, §11.1). A missing `Content-Type` is
refused too. The answer is a 400 with `invalid_credential_request`, or
`invalid_notification_request` at the Notification Endpoint. They used to
read any other type as JSON. Parameters such as `charset=utf-8` are still
accepted, and so is an encrypted request, sent as `application/jwt`.
OID4VCgo's own wallet already sends the right type.

If a handler of your own calls `Issuer.ParseCredentialRequest` or
`Issuer.ParseDeferredCredentialRequest`, pass them the request's
`Content-Type` header: with an empty string they now refuse every request
that isn't encrypted. `ParseNotificationRequest` isn't given the header,
so check it yourself before calling it.

### A key attestation in a jwt proof may have no nonce after v0.112.1

An issuer with a Nonce Endpoint now accepts a `jwt` proof whose
`key_attestation` has no `nonce`, which it used to refuse with
`invalid_nonce`. OpenID4VCI 1.0 leaves that nonce to the Wallet, so that
key attestations can be obtained in advance; the proof itself still needs
the `c_nonce` and the signature of an attested key. A nonce the
attestation does have must still be the proof's, and the `attestation`
proof type still needs one.

What an attestation says of a key's storage may now be as old as its
`exp` allows. To keep refusing one without a nonce, set
`issuer.Config.RequireKeyAttestationNonce`.

### An EUDI Wallet's client_status and key_storage_status are checked after v0.112.1

An EUDI Wallet's attestations carry their revocation status in claims of
their own (TS3) rather than in `status`: a Wallet Attestation in
`client_status`, a key attestation in `key_storage_status`.
`haip.WalletAttestationStatusList` and `issuer.StatusListAttestationStatus`
used to ignore them: a revoked one was accepted, or with `RequireStatus`
every such attestation was refused. They now check them as they do
`status`, and both when an attestation has both, so if you serve EUDI
Wallets, for each of the two:

- `Checker.Roots` must hold the anchors of the Wallet Providers' status
  list signers. A provider that signs its lists with another certificate
  than its attestations needs `ListSignerUnderAttesterCA`. Until its
  lists verify, its Wallets get a server error.
- `RequireStatus` accepts either claim.
- A claim past its own `exp` is refused.

If you have your own `issuer.AttestationStatusChecker`, check
`VerifiedKeyAttestation.Claims.KeyStorageStatus` too. It is nil when the
attestation has no such claim. A malformed one is refused before your
checker runs. If you have your own `server.ClientAttestationStatusChecker`,
check `VerifiedClientAttestation.Claims["client_status"]`, which
unmarshals into an `attestation.WalletUnitStatus`.

### FAPIgo v0.105.0 after v0.112.1

OID4VCgo now requires FAPIgo v0.105.0. FAPIgo SQL stays at v0.19.0, no API
changes, and there is no migration. Two things are accepted that weren't:

- **`Ed25519` beside `EdDSA`.** The two name the same signature. The
  algorithms `haip.RecommendedAuthorizationServerConfig` accepts for client
  assertions, request objects and DPoP proofs now include both, and so do
  the DPoP proofs a `resource.Verifier` accepts when `DPoPProofAlgorithms`
  is empty. Wallet Attestations and their proofs of possession stay ES256.
  If the Credential Issuer runs apart from its Authorization Server, upgrade
  the Credential Issuer first. Otherwise a Wallet signing its DPoP proofs as
  `Ed25519` gets an access token that the Credential Issuer refuses.
- **An unknown scope beside `authorization_details`.** The HAIP
  Authorization Server refused a pushed request when it knew none of its
  scope values. It now ignores the scope if the request also has valid
  `authorization_details` (OpenID4VCI 1.0 §5.1.2). Your consent step then
  sees an empty `Interaction.Scope`, and the token response has no `scope`.
  Without `authorization_details` the request is still refused.

### A key-attested proof names its key in jwk after v0.112.1

`walletflow` now names the key of a jwt proof carrying a Key Attestation
in the proof's `jwk` header by default. It used to name it by its index
in the attestation's `attested_keys` (`kid` `"0"`), which OpenID4VCI 1.0
gives no meaning and most issuers refuse. Earlier entries here say ETSI
TS 119 472-3 requires the index. It doesn't: V1.1.1 has the proof signed
by the first attested key, as it still is.

`walletflow.Config.ProofKeyByJWK` is gone, and so is its counterpart in
`GroupedConfig`: drop the field. If your Wallet uses an issuer that
requires the index, such as the EUDI reference PID issuer, set the new
`ProofKeyByIndex`, or that issuer refuses the proof (`invalid_proof`). It
applies to every issuer the Wallet uses.

The mobile ABI is now 21 (`mobile.ABIVersion`): the configuration's
`proof_key_by_jwk` is refused as an unknown key (`invalid_input`), and
`proof_key_by_index` names the key by its index. Rebuild the Swift and
Kotlin wrappers for it. Their `proofKeyByJWK` is replaced by
`proofKeyByIndex`, also off by default. A `WalletConfiguration` your app
stored as JSON with an earlier release no longer decodes if it holds the
old key, which Swift always writes and Kotlin writes when it's set: build
the configuration again rather than decoding it.

## v0.111.0 → v0.112.0

These changes settle parts of the API before v1. None changes what is
stored, and one changes what is sent: a wallet ends an in-person
session whose request carries a reader signature that doesn't verify,
where it used to show the request:
[Reader signatures that fail to verify end an in-person session after v0.111.0](#reader-signatures-that-fail-to-verify-end-an-in-person-session-after-v01110).
One moves to FAPIgo v0.104.0, whose own API changes reach a Credential
Issuer, its Authorization Server and a wallet:
[FAPIgo v0.104.0 after v0.111.0](#fapigo-v01040-after-v01110).
One stops reading records from before v0.94.0:
[Credential offers stored before v0.94.0](#credential-offers-stored-before-v0940).
One takes a line of code to keep an issuer's SVG logos:
[SVG logos are drawn by a module of their own after v0.111.0](#svg-logos-are-drawn-by-a-module-of-their-own-after-v01110).

### The wallet package's token requests after v0.111.0

The token API of the `wallet` package, deprecated since v0.108.0, is
removed: `Wallet.RequestPreAuthorizedCodeToken` (with
`wallet.PreAuthorizedCodeTokenRequest`,
`wallet.PreAuthorizedCodeTokenResult`, `wallet.ClientAttestationSource`
and `wallet.AttestationChallengeObserver`), `Wallet.RequestRefreshToken`
(with `wallet.RefreshTokenRequest`), `Wallet.RevokeToken`,
`Wallet.DPoPResourceClient`, `Wallet.BearerResourceClient` and
`wallet.DPoPNonceUser`. Use `fapigo/client`, as
[Keyless grants through fapigo/client](#keyless-grants-through-fapigoclient)
shows. An application that uses `walletflow` or the Swift and Kotlin
libraries changes nothing.

`wallet.EndpointToken` goes too, since no `*wallet.Error` comes from a
token endpoint any more: an Authorization Server's refusal is a
`*client.Error`.

### Verifier trust takes a context after v0.111.0

`wallet.VerifierTrust.VerifyVerifierChain` takes the context and the time
to verify at, as `wallet.ContextVerifierTrust.VerifyVerifierChainContext`
did:

```go
// Before
VerifyVerifierChain(chain [][]byte) (*x509.Certificate, error)
// After
VerifyVerifierChain(ctx context.Context, chain [][]byte, now time.Time) (*x509.Certificate, error)
```

`wallet.ContextVerifierTrust` and the function
`wallet.VerifyVerifierChainContext` are removed. If your trust
implemented both methods, rename `VerifyVerifierChainContext` to
`VerifyVerifierChain` and delete the old one. A decorator calls its
delegate's `VerifyVerifierChain` with the context and time it was given.
A zero time means the current time.

### Status list cache stores take a context after v0.111.0

The methods of `statuslist.CacheStore` take a context first, as those of
`statuslist.CacheStoreContext` did, which is removed:

```go
// Before
Load(name string) ([]byte, error)
Save(name string, record []byte) error
Remove(name string) error
// After
Load(ctx context.Context, name string) ([]byte, error)
Save(ctx context.Context, name string, record []byte) error
Remove(ctx context.Context, name string) error
```

If your store implemented `LoadContext`, `SaveContext` and
`RemoveContext`, rename them. **Check an optional `Touch` too:** the
compiler doesn't, and one without a context is no longer called. It is now
`Touch(ctx context.Context, name string) error`, in place of `Touch` and
`TouchContext`. `statuslist.DirCacheStore`'s methods changed the same way,
and the records it keeps are unchanged.

When the last check waiting for a store read gives up, the read's context
ends, as before. A download that has begun is no longer stopped with it,
so a check soon after joins it instead of starting again, as with
`DirCacheStore`.

### Registrations are signed with a crypto.Signer after v0.111.0

`registration.Issue` takes the registrar's key as a `crypto.Signer`, so
the key can stay in an HSM or a key service:

```go
// Before
func Issue(r Registration, key *ecdsa.PrivateKey, chain []*x509.Certificate) (string, error)
// After
func Issue(r Registration, signer crypto.Signer, chain []*x509.Certificate) (string, error)
```

A call that passes an `*ecdsa.PrivateKey` compiles unchanged. The key
must still be on P-256, and the registration it signs is the same.

### Response encryption keys are crypto/ecdh keys after v0.111.0

The key an OpenID4VP response is encrypted to is a key agreement key, and
the API now holds it as a `crypto/ecdh` key, not as a `crypto/ecdsa`
signing key. What is sent and stored is unchanged: a transaction record
holds the key in the same encoding, and v0.111.0 and this release read
each other's records.

In `verifier`:

- `BuildAuthorizationRequestResult.ResponseDecryptionKey`,
  `BuildDCAPIAuthorizationRequestResult.ResponseDecryptionKey`,
  `Transaction.ResponseDecryptionKey` and the key that
  `Verifier.ParseDirectPostJWTResponse` takes are an `*ecdh.PrivateKey`,
  in place of an `*ecdsa.PrivateKey`.
- `VerifyResponseRequest.ResponseEncryptionKey` is the key's public half,
  an `*ecdh.PublicKey`, since verifying needs no private key:

```go
// Before
verifier.VerifyResponseRequest{ResponseEncryptionKey: built.ResponseDecryptionKey}
// After
verifier.VerifyResponseRequest{ResponseEncryptionKey: built.ResponseDecryptionKey.PublicKey()}
```

Code that uses `verifier.Transactions` changes nothing, and neither does
a `TransactionStore` that keeps its records with
`verifier.TransactionCodec`. If you keep the key yourself, store
`key.Bytes()` and restore it with `ecdh.P256().NewPrivateKey`. A key you
stored earlier with `x509.MarshalECPrivateKey` or
`x509.MarshalPKCS8PrivateKey` still parses as an `*ecdsa.PrivateKey`:
call its `ECDH` method.

In `wallet`, the Verifier's key is an `*ecdh.PublicKey`, in place of an
`*ecdsa.PublicKey`: `AuthorizationRequest.ResponseEncryptionKey`,
`RequestRejectedError.ResponseEncryptionKey`,
`PresentationRequest.ResponseEncryptionKey`,
`PresentMdocParams.ResponseEncryptionKey`,
`BuildDirectPostResponseParams.EncryptionKey` and
`BuildDirectPostErrorResponseParams.EncryptionKey`. Code that passes the
parsed request's key on compiles unchanged. An application that uses
`walletflow` or the Swift and Kotlin libraries changes nothing.

### Request decryption keys are crypto/ecdh keys after v0.111.0

`issuer.RequestDecryptionKey.PrivateKey`, the software key a Credential
Request is encrypted to, is an `*ecdh.PrivateKey`, in place of an
`*ecdsa.PrivateKey`, as the Verifier's response decryption key now is:

```go
// Before: key is an *ecdsa.PrivateKey
issuer.RequestDecryptionKey{KeyID: "req-1", PrivateKey: key}
// After
agreement, err := key.ECDH()
issuer.RequestDecryptionKey{KeyID: "req-1", PrivateKey: agreement}
```

A key generated for this is `ecdh.P256().GenerateKey(rand.Reader)`. The
key must still be on P-256, and the metadata the issuer publishes for it
is the same. A key held elsewhere, through
`issuer.NewRequestDecryptionKey`, changes nothing.

`oid4vci.NewEncryptionJWK` takes an `*ecdh.PublicKey` on P-256 as well as
the `*ecdsa.PublicKey` it took.

### Algorithm and status list token types after v0.111.0

Nothing to change. `oid4vci.JOSEAlg`, `COSEAlg`, `JWEAlg`, `JWEEnc` and
`JWEZip`, and `statuslist.StoredToken` and `TokenHead`, were names for
types defined in internal packages. The packages that export them now
define them, with the same names, values and fields, so their
documentation shows what they are and the compatibility promise covers
them. Only `%T` and reflection print the public name where they printed
the internal one, and a tool that compares the API of two releases
reports each as changed.

### SVG logos are drawn by a module of their own after v0.111.0

The library no longer draws SVG, and no longer requires
`github.com/srwiley/oksvg`, `github.com/srwiley/rasterx` or
`golang.org/x/image`. The renderer is in a module of its own,
`go.idfoundry.dev/oid4vcgo/svglogo`, which a wallet that shows an
issuer's SVG logos gives to `walletflow`:

- `walletflow.LogoImage` takes the renderer as its second argument:
  `walletflow.LogoImage(data, render)`. With `nil` it passes raster
  images through, as before, and returns an error for an SVG.
- `walletflow.Dependencies` has an `SVGRenderer` field. Without one, the
  SVG `data:` logos in an issuer's metadata are left out of `Offer` and
  `Display`, as a logo in an unsupported format is. The issuer's name
  and the credential's are shown as before. The field is a function, so
  two `walletflow.Dependencies` values no longer compare with `==`.

```go
import "go.idfoundry.dev/oid4vcgo/svglogo" // go get go.idfoundry.dev/oid4vcgo/svglogo

w, err := walletflow.New(cfg, walletflow.Dependencies{
	// …
	SVGRenderer: svglogo.Render,
})

image, err := walletflow.LogoImage(downloaded, svglogo.Render)
```

`svglogo.Render` is the code that drew them in v0.111.0, with the same
bounds on what it accepts. Raster logos and `https` logo URIs are
unaffected, and so is an app on the Swift or Kotlin library, which is
built with the renderer.

A program that only issues, verifies or stores no longer builds an SVG
parser and a rasterizer: `sqlstore` imports `walletflow`, so every
program using it did.

### Reader signatures that fail to verify end an in-person session after v0.111.0

A reader can sign its request (ISO/IEC 18013-5 reader authentication,
§9.1.4). A signature that doesn't verify for the session proves
nothing: the request may have been changed since it was signed, to say
an element isn't kept for one, or replayed from another session. A
working reader never sends one.

- `walletflow` no longer shows such a request. The in-person session
  ends: `ProximityPresentation.HandleMessage` returns a `ProximityEvent`
  whose `Err` wraps `ErrUntrustedVerifier` and whose `Send` is a
  termination for the reader, as for a reader
  `Config.RequireTrustedMdocReader` refuses, but whatever the `Config`.
  `Reader().Status` is then `proximity.ReaderInvalid`, with the reason
  in its `Err`. Before, the request was shown with that status. An
  unsigned request, and one an unrecognized reader signed, are shown as
  before.
- `proximity.VerifyReaderAuthContext` returns no `Chain` with
  `ReaderInvalid`, as `VerifyDeviceRequest` already did for a request
  signed as a whole: the certificates on a signature that doesn't
  verify are whatever its sender attached. `Chain` is set for
  `ReaderTrusted` and `ReaderUntrusted` only, so check the status before
  reading `Chain[0]`.
- A wallet built on `proximity` directly decides for itself: end the
  session on `ReaderInvalid` without showing the request
  (`proximity/README.md`).

An app on the Swift or Kotlin library gets the session's end with
`untrustedVerifier`, where it got a request from an `invalid` reader.
The gomobile calls and their JSON are unchanged (ABI 20). Requests over
the Digital Credentials API (`org-iso-mdoc`) are unchanged too: there
the page's origin, which the platform reports, says who asks.

A request's retention flags (`proximity.DocRequest.IntentToRetain`,
`walletflow.MdocElement.Retain`) are the reader's word, which its
signature covers. Show a true flag whoever asks, and never a false one
as a promise: an unsigned or untrusted reader's is as unproven as its
name.

### FAPIgo v0.104.0 after v0.111.0

OID4VCgo now requires FAPIgo v0.104.0, and FAPIgo SQL v0.19.0 in
`sqlstore`. Upgrade them together: OID4VCgo v0.111.0 and earlier doesn't
compile with FAPIgo v0.103.0 or later, and FAPIgo SQL v0.18.0 and
earlier doesn't compile with FAPIgo v0.104.0. Nothing stored changes,
and there is no migration. FAPIgo v0.103.0 and v0.104.0 settle its API
before its own v1. Of their breaking changes, these reach a Credential
Issuer, its Authorization Server or a wallet:

- **`wallet.Config.Fetch` is a `fapihttp.FetcherConfig`.** It is the
  type it was, under FAPIgo's new name for it. FAPIgo renamed its
  fetcher and its HTTP client, and removed the earlier names:

  | Before | After |
  |---|---|
  | `fapihttp.Config` | `fapihttp.FetcherConfig` |
  | `fapihttp.Client` | `fapihttp.Fetcher` |
  | `fapihttp.New` | `fapihttp.NewFetcher` |
  | `fapihttp.RecommendedConfig` | `fapihttp.RecommendedFetcherConfig` |
  | `fapihttp.NewClient` | `fapihttp.NewHTTPClient` |

- **A refresh token is issued with its access token.** A pre-authorized
  code grant you serve yourself called `Server.IssueRefreshToken` after
  `Server.IssueAccessToken`. Both `IssueRefreshToken` and
  `IssueRefreshTokenRequest` are removed: set
  `IssueAccessTokenRequest.IssueRefreshToken`, and the result carries
  both tokens, ready for `WriteJSON`.

  ```go
  // Before
  result, err := srv.IssueAccessToken(ctx, grant)
  // ...
  refresh, err := srv.IssueRefreshToken(ctx, server.IssueRefreshTokenRequest(grant))
  // ...
  result.RefreshToken, result.HasRefreshToken = refresh, true
  // After
  grant.IssueRefreshToken = true
  result, err := srv.IssueAccessToken(ctx, grant)
  ```

  A refresh token that can't be issued now fails the call, and the
  pre-authorized code is already redeemed. To answer without one, as
  before, call `IssueAccessToken` again with the field unset.

  A Token Endpoint that added a refresh token from `IssueRefreshToken`
  to `ExchangePreAuthorizedCode`'s result can't any more: FAPIgo issues
  a refresh token only with an access token of its own. Redeem the code
  with `RedeemPreAuthorizedCode` and take both tokens from
  `IssueAccessToken`, which also lets revoking the grant end the access
  token (see "Refreshing credentials" in the `issuer` package).
- **`server.AttestedClient` is `server.AuthenticatedClient`.** Rename it
  where a pre-authorized Token Endpoint names the type.
  `AuthenticateAttestedClient` keeps its name.
- **`extension.NewRARRegistry` takes its limits as a struct.** An
  Authorization Server that registers
  `issuer.AuthorizationDetailRARDefinition` passes
  `extension.RARLimits{MaxTotalBytes: 8 << 10, MaxDepth: 6}` where it
  passed `8<<10, 6`.
- **Attesters trusted by registered key are built with a constructor.**
  `keys.StaticAttesterKeys` is no longer a map: pass the same map to
  `keys.NewStaticAttesterKeys`, which checks it and returns an error.
- **A key source of your own declares itself with
  `KeySourceCapabilities()`.** The method was `Capabilities()`. This
  includes the trust anchors of `server.X5CAttesterChain`. Nothing fails
  to build: under production assurance `server.New` refuses the source
  at startup, and says to rename the method.
- **`server.RedirectResponse` is removed.** Delete its case from the
  authorization endpoint's switch on `BeginAuthorization`'s result, and
  keep a default that answers an error.
- **`sqlstore`: wire `asDB.Grants()`.** FAPIgo SQL removed
  `DB.BatchingGrants`, and `Grants` is what it returned.
  `BatchingRevocation` is unchanged.
- **A wallet's `*client.Error` codes tell more outcomes apart.** This
  matters to code that takes a `*client.Error` from an issuance error
  with `errors.As` and branches on `Code()`. The Authorization Server's
  own error response is `client.ErrorServerResponse` (it was
  `ErrorInvalidResponse`), and a request that got no answer is
  `client.ErrorTransport` (it was `ErrorInternal`). `ServerResponse()`
  is set exactly for `ErrorServerResponse`. Nothing fails to build.
  The code is the first word of the error's text after `client:`, so a
  log search or a test that matches `client: invalid_response:` for a
  server's refusal now finds `client: server_response:`.
  `walletflow`'s own errors are unchanged.
- **A wallet that builds its own FAPIgo clients nests three fields.**
  `client.PublicClientConfig` has `Endpoints.Token`,
  `Endpoints.Revocation` and `Algorithms.DPoP` where it had
  `TokenEndpoint`, `RevocationEndpoint` and `DPoPAlgorithm`, and
  `client.ResourceClientConfig` has `Algorithms.DPoP`.
  `Client.ClientAttestationHeaders` returns an `http.Header` to copy
  onto the request.
- **FAPIgo's enums are written by name.** An audit sink that writes a
  whole `server.AuditEvent` as JSON or through `log/slog` writes
  `"Algorithm":"ES256"`, not a number. Change the queries and alerts
  that look for the numbers.

FAPIgo's [UPGRADING.md](https://gitlab.com/idfoundry/fapigo/-/blob/v0.104.0/UPGRADING.md)
(v0.103.0, v0.104.0, and `sqlstore` v0.18.0 and v0.19.0) covers these in
full. It also has the changes to stores, access token resolvers,
authorization details policies and identity claims sources of your own,
and to CIBA, OpenID Federation and UserInfo, for an Authorization Server
that uses them.

### Credential offers stored before v0.94.0

`issuer.LegacyOfferStorage` and `issuer.Dependencies.LegacyOfferStorage`
are removed, with the reading and writing of the offers and pre-authorized
codes that v0.93.0 and earlier stored. If you set it to nil already, or
started on v0.94.0 or later, delete the field from your code if it names
it, and nothing else changes.

From v0.93.0 or earlier, upgrade to v0.111.0 first and follow
[Credential Issuer after v0.93.0](#credential-issuer-after-v0930) to its
last step. An offer still stored in the old format is otherwise answered
as unknown.

`issuertest.TestOfferStoreMigration` is removed with them. The store
contract tests in the same package cover a store of your own.

## v0.110.0 → v0.111.0

### FAPIgo v0.102.0 after v0.110.0

OID4VCgo now requires FAPIgo v0.102.0, and FAPIgo SQL v0.17.1 in
`sqlstore`. OID4VCgo's own API is unchanged. Upgrade the two together:
`issuer` in v0.110.0 and earlier doesn't compile with FAPIgo v0.101.0 or
later. Of the breaking changes since FAPIgo v0.99.1, these reach a
Credential Issuer, its Authorization Server or a wallet:

- **A pre-authorized code grant you serve yourself no longer compiles.**
  This is a Token Endpoint that calls `AuthenticateAttestedClient` and
  `VerifyTokenRequestBinding`, as `ExchangePreAuthorizedCode`'s
  documentation shows. The fields of what they return are now methods:

  | Before | After |
  |---|---|
  | `attested.Client` | `attested.Client()` |
  | `attested.AttestationExpiresAt` | `attested.AttestationExpiresAt()` |
  | `binding.Thumbprint` | `binding.Thumbprint()` |
  | `binding.SenderConstrain` | `binding.SenderConstrain()` |
  | `binding.NextDPoPNonce` | `binding.NextDPoPNonce()` |

  `Issuer.AuthorizationServerHandlers` already does this.
- **`server.FAPIRWTLSCipherSuites` is a function.** Where your TLS
  listener uses the list, call it: `server.FAPIRWTLSCipherSuites()`.
- **Access tokens that can't be revoked last at most 15 minutes in
  production.** `server.New` refuses a longer
  `Limits.AccessTokenLifetime` when `Dependencies.Revocation` is
  `server.NoRevocation{}`. Shorten it (`server.RecommendedLimits` sets
  10), or use a revocation store that your Credential Issuers share.
- **A revocation store of your own must be readable.** It needs an
  `IsRevoked` method, and mustn't take it from an embedded
  `server.NoRevocation`. FAPIgo's `memstore` and `sqlstore` have it.
- **Upgrade every Credential Issuer to v0.91.0 or later before its
  Authorization Server.** Access tokens are now revoked under one key,
  which older releases don't look for: they would go on accepting a
  revoked token until it expires. In the same way, a token that an
  Authorization Server before v0.91.0 revoked is accepted again until it
  expires. From such a version, upgrade to v0.110.0 first and wait for
  your longest access token lifetime.
- **An access token resolver of your own must name the issuer.** With
  `issuer/fapiresource` over a `resource.AccessTokenResolver` that
  leaves `ResolvedAccessToken.Issuer` empty, every Credential Request
  now fails with a 500 `server_error`. FAPIgo's resolvers set it.
- **A Credential Issuer Identifier must hold only the characters a URI
  allows.** One such as `https://issuer.example.com/café` was accepted.
  A wallet now refuses it (`client.ErrorInvalidRequest`) when it asks
  for a token, as it names the issuer in the `resource` parameter. The
  Authorization Server and `serverresource.NewVerifier` refuse to start
  with it as a resource. Percent-encode it
  (`https://issuer.example.com/caf%C3%A9`) in the metadata, offers and
  configuration alike. A wallet's stored refresh token for the old
  spelling can't be used, so its credential must be issued again.
- **The Authorization Server's audit events name the user.**
  `server.AuditEvent` now has `Subject`, `GrantID`, `CodeGrantID` and
  `Cause`. If your sink writes whole events, check that your audit log
  may hold a user's identifier, or clear `Subject` first.
- **Those events' types and outcomes are written by name.** As JSON, with
  `%v` or through `log/slog`, a sink that writes `Type` or `Outcome`
  writes `exchange_authorization_code` and `success`, not `4` and `1`.
  Nothing fails to build: change the queries and alerts that look for the
  numbers.
- **An issuer with a query is refused at startup.** A Credential Issuer
  that builds its own `resource.Verifier` names its Authorization Server's
  issuer in `resource.JWTAccessTokens` or `resource.OpaqueAccessTokens`.
  `resource.NewVerifier` and `keys.NewJWKSIssuerKeySource` now refuse one
  with a `?` in it, as `server.New` already did. Parse it with
  `fapi.ParseIssuerURL`.

FAPIgo's [UPGRADING.md](https://gitlab.com/idfoundry/fapigo/-/blob/v0.102.0/UPGRADING.md)
(v0.100.0 to v0.102.0) covers these in full. It also has the changes to
clients that authenticate with a TLS certificate, CIBA, OpenID
Federation, JWKS key sources and signed UserInfo responses, for an
Authorization Server that uses them.

## v0.109.1 → v0.110.0

### Durable storage for wallets receiving credentials

`walletflow.New` now rejects a production wallet configured to receive
credentials unless both `Dependencies.Credentials` and `Dependencies.Deferred`
declare that their records survive a restart. This includes pre-authorized
issuance without a redirect or refresh token. Leaving `Deferred` nil selects
an in-memory store and fails this check.

- **SQL stores** — Upgrade `go.idfoundry.dev/oid4vcgo/sqlstore` to v0.33.2
  or later along with the root module, and supply `db.Credentials()` and
  `db.Deferred()`. Upgrading the root module alone still builds, but `New`
  refuses the older stores, which don't declare they're durable. Existing
  databases need no schema change.
- **Custom stores** — Implement `walletflow.DurableStore` on each concrete
  store. Return true from `Durable() bool` only when successful writes
  survive a restart. Forward the method through any wrappers. The
  `CredentialStore` and `DeferredStore` interfaces retain their method sets.
- **One value for several stores** — `AuthorizationStore` and `GrantStore`
  have the same `Durable() bool`, so a value you pass for several roles
  answers for all of them: return true only when every role's records
  survive. A struct embedding two of `walletflow`'s memory stores or
  `sqlstore`'s stores may stop compiling (`ambiguous selector`), or no
  longer implement `DurableStore`, as each embedded store now has a
  `Durable` of its own. Declare one on the struct.
- **Mobile** — The existing `CredentialStore.Durable()` (`isDurable` in
  Swift and Kotlin) covers both kinds of record. The supplied file stores
  already report true. A store of your own reports false unless it
  overrides `isDurable`: return true once its records survive the app
  quitting. Outside development, a wallet that receives credentials now
  refuses one that reports false, `InMemoryCredentialStore` included,
  even when it takes only pre-authorized offers.

Before stopping a wallet that stores records in memory, migrate its issued
credentials and finish or transfer pending transactions. Lost records
cannot be recovered by upgrading. `Config.UnsealedStores` affects sealing
only. Development and presentation-only wallets can still use memory stores.

### Refresh tokens a wallet didn't ask for

Without `Config.RequestRefresh` (`requestRefresh` in Swift and Kotlin), a
wallet now discards a refresh token the Authorization Server issues in the
authorization code grant, as the field's documentation says and as the
pre-authorized code grant already did. It used to keep the token, so
`RefreshCredential` worked for that credential. If you rely on that, set
`RequestRefresh`: the wallet then asks for the `offline_access` scope, which
the server must allow it. Credentials already stored with a refresh token
can still be refreshed.

## v0.108.0 → v0.109.0

### FAPIgo v0.99.0 after v0.108.0

OID4VCgo now requires FAPIgo v0.99.0, and FAPIgo SQL v0.16.1 in
`sqlstore`. OID4VCgo's own API is unchanged. Of the breaking changes
since FAPIgo v0.97.0, one reaches an OID4VCgo deployment:

- **A production wallet refuses a credential endpoint on a loopback
  host before it sends anything.** Outside `Config.Development`, a
  request from `walletflow` to a Credential Issuer's Credential,
  Deferred Credential or Notification Endpoint on `localhost`, a name
  under `.localhost` or a loopback address fails with a `*client.Error`
  whose code is `client.ErrorInvalidRequest`, over https too. A request
  to a loopback address already failed, when the wallet tried to
  connect; what's new is a `localhost` name that your resolver maps to
  another address. Give that issuer another name, and run a loopback
  test issuer with `Config.Development`.

FAPIgo v0.98.0's other breaking changes are to JWKS key sources
(`keys.NewJWKSIssuerKeySource`) and OpenID Federation Trust Anchors,
neither of which OID4VCgo uses. Code that uses them directly follows
FAPIgo's UPGRADING.md (v0.98.0 and v0.99.0), which also covers the
change above in full.

### Stored access tokens after v0.108.0

`walletflow` polls a deferred credential after a restart through FAPIgo
v0.99.0's `client.NewResourceClient`, which presents a stored access
token without a client for the authorization server that issued it, and
needs no DPoP key for a Bearer one. A `PendingDeferred` for a Bearer
access token therefore no longer keeps the DPoP key of its token request
(`DPoPKeyID` is empty, as before v0.108.0), and polling one no longer
makes a key. Nothing needs changing: a record v0.108.0 stored is polled
without its key, which is deleted when the credential settles unless a
refresh grant uses it too.

Code that presents a stored access token of its own through the `wallet`
package's deprecated `DPoPResourceClient` or `BearerResourceClient`, and
no longer has the client that obtained it, moves to
`client.NewResourceClient`, whose documentation has an example polling a
deferred credential.

## v0.107.1 → v0.108.0

### Keyless grants through fapigo/client

`walletflow` now runs every grant, and every request to a Credential
Issuer's protected endpoints, through `fapigo/client`, where v0.105.0
moved only the attested and DPoP-bound ones: a grant whose access
tokens are Bearer, a refresh grant stored without its DPoP key, and a
deferred credential polled after a restart go through
`client.PublicClient` too (`RefreshTokens`, `RevokeToken`,
`ProtectedResource`), and the `wallet` package's own token stack is no
longer used. walletflow's exported surface is unchanged, and nothing it
exports ever named that stack's types, so an adopter changes no code.
What changes: a `PendingDeferred` for a Bearer access token now keeps
the DPoP key of the token request that obtained it (`DPoPKeyID`, empty
for a Bearer record before), and one stored without it is given a fresh
key at its first poll after a restart, recorded with it, which goes when
the deferred credential settles; a `RefreshGrant` with `GrantAuthNone`
stored without its `DPoPKeyID` (walletflow always kept one, so only a
record other code wrote) is given a fresh key at its next refresh, which
presents a proof from it, and keeps the key, and a DPoP-bound access
token such a refresh returns is taken, where it was refused with
`ErrReissueRequired`; a refresh or revocation never returns a
`*wallet.Error` any more, the Authorization Server's refusal being a
`*client.Error` as for every other token request since v0.105.0; and the
DPoP nonces a Credential Issuer's endpoints hand out are kept per
resource origin across issuances, in the wallet's own `fapigo/client`
cache, rather than per resource client.

The `wallet` package's own token stack is deprecated, and stays for
direct callers until a later release removes it:
`Wallet.RequestPreAuthorizedCodeToken` (with
`PreAuthorizedCodeTokenRequest`, `PreAuthorizedCodeTokenResult`,
`ClientAttestationSource` and `AttestationChallengeObserver`),
`RequestRefreshToken` (with `RefreshTokenRequest`), `RevokeToken`,
`DPoPResourceClient`, `BearerResourceClient` and `DPoPNonceUser`. Use
`client.Client.ExchangePreAuthorizedCode` for a wallet authenticating
with a Wallet Attestation and `client.PublicClient` for one that doesn't
(`ExchangePreAuthorizedCode`, `RefreshTokens`, `RevokeToken`), either's
`ProtectedResource` for the requests presenting the token (a Bearer one
only under `client.BearerTokensAccepted`), and
`(*client.ResourceClient).UseDPoPNonce` for a Nonce Response's DPoP
nonce. `ProtectedResourceClient`, the parameter type of
`RequestCredential`, `RequestDeferredCredential` and
`RequestNotification`, stays: a `*client.ResourceClient` satisfies it.
`TokenTypeDPoP`, `TokenTypeBearer`, `CanonicalTokenType`,
`GenerateDPoPProof` and `DPoPAccessTokenHash` stay too.

```go
// Before
token, err := w.RequestPreAuthorizedCodeToken(ctx, tokenEndpoint, wallet.PreAuthorizedCodeTokenRequest{
	PreAuthorizedCode: plan.PreAuthorizedCode, DPoPKey: dpopKey,
})
resource := w.DPoPResourceClient(token.AccessToken, dpopKey)

// After
issuer, endpoints, err := asMeta.TokenClientEndpoints()
public, err := client.NewPublicClient(client.PublicClientConfig{
	Issuer: issuer, TokenEndpoint: endpoints.Token, RevocationEndpoint: endpoints.Revocation,
	DPoPAlgorithm: fapi.ES256, BearerTokens: client.BearerTokensRefused,
	Limits: client.RecommendedLimits(), Assurance: client.AssuranceProduction,
}, client.PublicClientDependencies{Keys: km, HTTP: httpClient, Clock: client.SystemClock{}, Random: rand.Reader})
tokens, err := public.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{
	PreAuthorizedCode: fapi.NewSecret(plan.PreAuthorizedCode),
})
resource := public.ProtectedResource(tokens)
```

### Clocks

Every clock the library takes is now an `oid4vci.Clock` (`Now()
time.Time`), with `oid4vci.ClockFunc` adapting a function, in place of
the four shapes before: the `Clock` interfaces `issuer` and `wallet`
each declared, `Clock func() time.Time` dependencies, `Now func()
time.Time` options and `Now time.Time` instants whose zero meant the
current time. `issuer.Clock`, `issuer.ClockFunc`, `wallet.Clock` and
`wallet.ClockFunc` are aliases of the root types, so code naming them
(`issuer.ClockFunc(time.Now)`) is unchanged. Everywhere else a `Clock`
left nil means the system clock for a dependency and, for a per-call or
per-check option, the clock of the role running it — the Verifier's new
`Dependencies.Clock` now stands behind `VerifyResponseRequest.Clock`,
`TransactionsConfig.Verify.Clock`, `MdocDCAPIBuild.Clock`,
`MdocDCAPIVerify.Clock` and a `StatusPolicy`'s `Checker.Options.Clock`,
and `verifier.New` checks a supplied clock as `wallet.New` does under
`AssuranceProduction` (within a minute of the host unless
`Config.AllowClockOffset`), and refuses one holding a nil function. A
`statuslist.Cache`'s `CacheOptions.Clock` stays its own, since one cache
may serve several roles. Wrap a function only when it is non-nil:
`oid4vci.ClockFunc(f)` with a nil `f` is a Clock that panics when read,
which `wallet.New`, `verifier.New` and `walletflow.New` refuse.

Retyped from `func() time.Time` (wrap with `oid4vci.ClockFunc`, or pass
any value with a `Now() time.Time` method):
`walletflow.Dependencies.Clock`, `walletprovider.Dependencies.Clock`,
`walletprovider.ClientOptions.Clock`; `certrevocation.RefresherConfig.Clock`
is declared as `interface{ Now() time.Time }`, the same method set,
because the root package depends on `certrevocation`.

```go
// before
walletflow.Dependencies{Clock: func() time.Time { return fixed }}
// after
walletflow.Dependencies{Clock: oid4vci.ClockFunc(func() time.Time { return fixed })}
```

Renamed and retyped from `Now func() time.Time` to `Clock oid4vci.Clock`:
`verifier.VerifyResponseRequest.Now` (so `TransactionsConfig.Verify.Now`),
`verifier.MdocDCAPIBuild.Now`, `verifier.MdocDCAPIVerify.Now`;
`statuslist.VerifyOptions.Now`, `statuslist.CacheOptions.Now`,
`statuslist.Publisher.Now`; `identifierlist.VerifyOptions.Now`,
`identifierlist.Publisher.Now`; `sdjwtvc.VerifyOptions.Now`,
`sdjwtvc.KeyBindingClaims.Now`, `sdjwtvc.KeyBindingCheck.Now`;
`mdoc.VerifyOptions.Now`; `mdocdcapi.VerifyParams.Now`,
`mdocdcapi.RequestParams.Now`; `wallet.PresentationRequest.Now`,
`wallet.ParseAuthorizationRequestParams.Now`,
`wallet.ParseDCAPIRequestParams.Now`, `wallet.ParseDCAPIRequestDataParams.Now`;
`androidkey.Verifier.Now`, `androidkey.StatusSource.Now`,
`appattest.Verifier.Now`.

```go
// before
verifier.VerifyResponseRequest{Now: func() time.Time { return at }}
statuslist.VerifyOptions{Now: time.Now}
// after
verifier.VerifyResponseRequest{Clock: oid4vci.ClockFunc(func() time.Time { return at })}
statuslist.VerifyOptions{} // nil: the Verifier's Dependencies.Clock, or the system clock
```

Renamed and retyped from `Now time.Time` (zero meant the current time)
to `Clock oid4vci.Clock`: `wallet.VerifyIssuedCredentialParams.Now`,
`mdocdcapi.ReaderTrust.Now`, `proximity.ReaderTrust.Now`.

```go
// before
proximity.ReaderTrust{Roots: roots, Now: at}
// after
proximity.ReaderTrust{Roots: roots, Clock: oid4vci.ClockFunc(func() time.Time { return at })}
```

Unchanged, as instants their caller read once and passes on rather
than clocks: `certrevocation.Check.Now`, `attestation.VerifyOptions.Now`
and `issuer.AccessTokenParams.Now`. The internal
`assurancecheck.Clock` takes a `Clock` too; the production error for a
status checker's clock now names `Status.Checker.Options.Clock`. The
mobile ABI is unchanged (no key or accepted value changed).

### One audit recorder

`audittrail.Recorder` is now an interface, `Record(ctx context.Context,
e Event) error`, that the Credential Issuer (`issuer.Dependencies.Audit`),
the Verifier (`verifier.TransactionsConfig.Audit`) and the Wallet
Provider (`walletprovider.Dependencies.Audit`) all take, so one sink
serves every role; it was a struct of functions (`Record`, `Reference`,
`OnError`) that the verifier and the Wallet Provider alone took. That
struct is now `audittrail.RecorderFuncs`, with the fields `RecordFunc`,
`ReferenceFunc` and `OnErrorFunc`, and it implements the interface. A
recorder derives the pseudonym `Event.Resource` carries by implementing
`audittrail.Referencer` (`Reference`), and hears of its own delivery
failures by implementing `audittrail.ErrorHandler` (`OnError`, now given
the `audittrail.Event` as well as the error); without them `Resource`
stays empty and a failure is logged once ("audit event delivery failed",
with the operation). The struct's `audittrail.Recorder.Emit` method is
the package function `audittrail.Emit(ctx, recorder, event)`.
`audittrail.Event` gains `ClientID` and `Detail` (the issuer's client_id
and error code) beside `Operation`, `Resource`, `Success`, `Count` and
`Metadata`, and logs as one `slog` group (`LogValue`): `operation`,
`time`, `outcome`, then `count`, `resource`, `client_id`, `detail`,
`correlation` and `actor` when set.

Before:

```go
cfg.Audit = audittrail.Recorder{
	Record:    func(ctx context.Context, e audittrail.Event) error { return sink.Write(ctx, e) },
	Reference: func(ctx context.Context, id string) [16]byte { return pseudonym(id) },
	OnError:   func(ctx context.Context, err error) { failures.Add(1) },
}
```

After:

```go
cfg.Audit = audittrail.RecorderFuncs{
	RecordFunc:    func(ctx context.Context, e audittrail.Event) error { return sink.Write(ctx, e) },
	ReferenceFunc: func(ctx context.Context, id string) [16]byte { return pseudonym(id) },
	OnErrorFunc:   func(ctx context.Context, e audittrail.Event, err error) { failures.Add(1) },
}
```

### Issuer audit events

`issuer.Dependencies.Audit` is an `audittrail.Recorder`, the one the
Verifier and the Wallet Provider take; `issuer.AuditSink`,
`issuer.AuditEvent`, `issuer.AuditOutcome` (with `AuditOutcomeSuccess`
and `AuditOutcomeFailure`) and `issuer.Dependencies.OnAuditError` are
gone. The issuer records an `audittrail.Event` per operation: its
`Operation` is the `issuer.AuditEventType`'s new `Operation()`,
`"issuer."` and the type's name (`issuer.request_credential`), its
`Success` the outcome, its `Detail` the `ErrorCode` on failure (the old
`Description`), and its `ClientID` and `Metadata` as before.
`AuditEventType`, its constants and `String()` stay. A delivery failure
reaches the recorder's `audittrail.ErrorHandler`, or is logged as "audit
event delivery failed" with the operation (it was "issuer audit delivery
failed" with the event type). A sink written for the issuer alone adapts
its `Record`; one written for the verifier or the Wallet Provider now
serves the issuer too, and `AssuranceProduction` still requires one.

Before:

```go
type sink struct{}

func (sink) Record(ctx context.Context, e issuer.AuditEvent) error {
	return write(ctx, e.Type.String(), e.Outcome == issuer.AuditOutcomeSuccess, e.ClientID, e.Description)
}

deps.Audit = sink{}
deps.OnAuditError = func(ctx context.Context, e issuer.AuditEvent, err error) { failures.Add(1) }
```

After:

```go
type sink struct{}

func (sink) Record(ctx context.Context, e audittrail.Event) error {
	return write(ctx, e.Operation, e.Success, e.ClientID, e.Detail)
}

func (sink) OnError(ctx context.Context, e audittrail.Event, err error) { failures.Add(1) }

deps.Audit = sink{}
```

### Verifier audit under production

Under `verifier.AssuranceProduction`, `verifier.NewTransactions` now
refuses a `TransactionsConfig` without `Audit`, as `issuer.New` refuses
`Dependencies` without one: the refusal names `audittrail.Recorder` and
is reported with the other production refusals in one error. A
production deployment that recorded no audit trail sets
`TransactionsConfig.Audit` to the recorder its Credential Issuer or
Wallet Provider uses, or to one writing to its security log; the
conformance verifier's production mode logs each event. Development is
unchanged.

```go
txs, err := verifier.NewTransactions(v, store, verifier.TransactionsConfig{
	RequestURIBase: base, Verify: verify, Status: status,
	Audit: recorder, // required under AssuranceProduction
})
```

### Wallet Provider audit under production

Under `walletprovider.AssuranceProduction`, `walletprovider.New` now
refuses `Dependencies` without `Audit`, after its random-source,
evidence-verifier and sealed-store checks; the refusal names
`audittrail.Recorder`. A production deployment that recorded no audit
trail sets `Dependencies.Audit` to the recorder its Credential Issuer or
Verifier uses, or to one writing to its security log. Development is
unchanged.

```go
p, err := walletprovider.New(cfg, walletprovider.Dependencies{
	Signer: signer, Chain: chain, Instances: instances, // …
	Audit: recorder, // required under AssuranceProduction
})
```

## v0.107.0 → v0.107.1

### Transaction codecs under production

Under `AssuranceProduction`, `verifier.NewTransactions` now checks the
`TransactionCodec` a store keeps transactions with, not only the store's
`SealsTransactions()` declaration: a store implementing the new
`verifier.CodecStore` (`TransactionCodec() TransactionCodec`), as
`sqlstore`'s now does, is refused when that codec has no `Sealer` —
such a codec writes each transaction's response decryption key and the
holder's claims in clear — unless the store seals its records whole
(`sealing.Store`'s `SealsRecords`) or `TransactionsConfig.UnsealedStore`
is set. Development is unchanged. A `sqlstore` store built with
`db.Transactions(verifier.TransactionCodec{})` on a DB without
`Options.Sealer` was already refused under production; the check now
also catches a custom store that declares sealing around a zero codec.
Give the codec a `Sealer` (`sealing.AESGCMSealer`), or set
`UnsealedStore` where the store is as protected as the Verifier's keys.

### Refresh grants and unknown instance keys

A refresh whose Wallet Provider answers `unknown_instance_key` (HTTP
400) for the grant's instance key — at the Wallet Attestation or at the
Key Attestation of the new holder keys — now retires the grant:
`walletflow` forgets the grant and its instance key and returns
`ErrReissueRequired` wrapping the refusal, where it returned the
refusal alone and retried at every later refresh until the
Authorization Server refused the refresh token. The provider has no
record of such a key (deleted after `Config.InstanceKeyRetention`, or
recorded for a registration the wallet no longer has), so no refresh
will be attested with it again. `walletprovider.CodeError` maps the new
`CodeUnknownInstanceKey` to `ErrUnknownInstanceKey`, `CodeStatus` gives
it 400, and a `walletprovider.Client` refusal with that code matches the
sentinel with `errors.Is` at that status alone; the Swift and Kotlin
`HttpWalletProvider` adapters carry the code only at that status too,
and the mobile wallet reports such a refresh as `reissue_required` (ABI
20, no key change). An app that distinguished this refusal from other
`platform` errors to keep retrying should instead receive the credential
again, as for `instance_key_expired`.

### Status list caches

A zero `statuslist.Cache{}` is refused instead of panicking on first
use: a `statuslist.Checker` or `identifierlist.Checker` given one fails
every check with an error naming `statuslist.NewCache`, `Purge` does
nothing, and the status-policy validation of `verifier.StatusPolicy`,
`issuer.StatusListAttestationStatus` and `haip.WalletAttestationStatusList`
refuses it at every assurance level, where production alone refused it
before. Construct every Cache with `statuslist.NewCache` or
`statuslist.NewCacheChecked`. Separately, Checkers sharing a Cache now
share a fetch, and a failed one kept for `MaxFailureAge`, when their
Fetchers are configured alike by content — the same `MaxBytes`, address
policy, `AllowedPrivateHosts` names and HTTP `Timeout` — rather than
when they hold the same `*http.Client`: Checkers that differ in a named
private host no longer fail on each other's refusals, and ones with
separately allocated but identical clients now share.

### Deferred Credential Endpoint polls and Resolve

`issuer.DeferredCredentialHandler` now runs its
`DeferredCredentialHandlerConfig.Resolve` at most once per
`Limits.DeferredIssuancePollInterval` per transaction, the `interval`
it tells the Wallet to wait between requests (OpenID4VCI 1.0 §8.3): a
poll arriving sooner than that after the poll that last ran `Resolve`
is answered as still pending from the store, HTTP 202 with
`transaction_id` and `interval`, without calling it. The handler records
the poll that runs `Resolve` in the new
`DeferredTransactionRecord.LastPolledAt`, through the store's `Update`,
so handlers and instances sharing a store share the limit. A
`DeferredTransactionStore` of your own must persist the field like any
other; a record saved without it, or created by your own code, has it
zero, and its next poll runs `Resolve`. A `Resolve` that counted on
running at every poll, to time something out, say, should use its own
clock instead. A Wallet that keeps to the `interval` sees no difference.

### Key Binding JWT `iat`

The Key Binding JWTs `(*wallet.Wallet).Respond` and `RespondSelection`
sign, and every SD-JWT VC presentation `walletflow` sends (redirect
flow and Digital Credentials API alike), now carry the Wallet's
`Dependencies.Clock` as their `iat`, where they carried the process
clock's time; a Wallet with a deliberately corrected clock
(`AllowClockOffset`) now signs at the time it tells everywhere else,
which a Verifier's `MaxClockSkew` measures against one time rather
than two. A Wallet whose `Clock` is the system's sees no change.
`wallet.PresentationRequest` gains `Now func() time.Time` for a
caller driving `wallet.PresentCredentials` itself (nil is still
`time.Now`), and `sdjwtvc.KeyBindingClaims` gains the same `Now`.

### Digital Credentials API origins

The origin a Wallet is given with a Digital Credentials API request —
`wallet.ParseDCAPIRequestDataParams.Origin`,
`walletflow.StartDCAPIPresentation`'s and
`walletflow.StartMdocPresentation`'s `origin`, `mdocdcapi.ParseRequest`'s
`origin`, and the mobile façade's — must now be an https origin, or an
http one on a loopback host (`http://localhost:8080`,
`http://127.0.0.1`), the secure contexts browsers offer the API to; a
plain-http origin elsewhere (`http://verifier.example`) is refused the
way an origin with a path or `"null"` already was (a plain error from
`wallet`, `walletflow.ErrMalformedRequest`, the mobile `invalid_input`
code). Android app origins (`android:apk-key-hash:…`) are unchanged.
No platform reports such an origin, so an app passing the one its
platform gives it has nothing to do; a test harness that drove a
Wallet with a plain-http origin moves it to https or a loopback host.

### Constructor refusals

`verifier.NewTransactions` and `walletflow.New` now report every
problem they find in one error (`errors.Join`), as `issuer.New` does,
instead of the first alone, so a configuration with several production
refusals is fixed in one iteration. Which configurations are refused is
unchanged. The messages changed where they name the fix: a refusal of a
store that must implement `issuer.StoreAssurance` or
`verifier.StoreAssurance`, be `Durable`, or declare durable custody now
names `go.idfoundry.dev/oid4vcgo/sqlstore` as providing such stores, and
`fapiresource.Verifier.CheckConfiguration`'s refusal says the resource
verifier's level comes from the Authorization Server's
`server.Config.Assurance`. Code that matched these messages' exact text,
or expected one line, matches with `strings.Contains` or walks the
joined error's `Unwrap() []error`.

### Mobile calls without an error after a Go panic

Every exported call of the `mobile` façade now contains a recoverable
Go panic, where before only the error-returning operations did: a
getter, NFC accessor, constructor or setter that panicked used to end
the app through gomobile's proxies, and now returns its documented
failure value and fails its handle, whose operations then report
`internal`. A JSON-returning getter returns `{"abi", "error"}` in place
of its usual members, which the Swift and Kotlin wrappers' decoders
report as an `internal` error; the other failure values are listed
under "Error codes" in `mobile/ABI.md`. Nothing changes for a call that
doesn't panic, and the ABI version is unchanged; an app that starts a
new session on an operation's `internal` error should do the same on a
getter's `{"abi", "error"}` result.

### Verifier `redirect_uri` with user info

A `redirect_uri` a Verifier returns from its `response_uri`
(OpenID4VP 1.0 §8.2) whose authority carries user info
(`https://verifier.example@evil.example/done`) is now refused by
`wallet.SubmitDirectPostResponse`, `(*wallet.Wallet).Respond` and
`RespondSelection`, and so by `walletflow`, whatever
`VerifierRedirectSchemes` allows, as a `redirect_uri` with a scheme
the Wallet never follows already was: the presentation is delivered
(`wallet.ErrResponseDelivered`) and the holder isn't sent anywhere.
Such a URI reads as one host and opens another, and no Verifier's
return page needs it (`fapi.ParseEndpointURL` has refused it in a
`response_uri` all along), so a conforming Verifier sees no change; one
that embeds credentials in its `redirect_uri` drops them.

## v0.106.0 → v0.107.0

### Age limits after v0.106.0

How long ago a signed status list, mdoc identifier list or Credential
Issuer Metadata document may have been signed is now one typed value,
`oid4vci.AgeLimit`, built with `oid4vci.MaxAge(d)` or
`oid4vci.AnyAge()`, in place of each role's pair of a duration and an
"any age" boolean; its zero value is an unset limit, which production
still refuses wherever it refused the old pair left unset, and a
negative bound is refused at every assurance level. The pairs are
removed: `walletflow.Config.StatusMaxAge` and
`walletflow.Config.StatusAnyAge` become `walletflow.Config.StatusAge`,
`walletflow.Config.MaxIssuerMetadataAge` and
`walletflow.Config.IssuerMetadataAnyAge` become
`walletflow.Config.IssuerMetadataAge`, `wallet.Config.MaxIssuerMetadataAge`
and `wallet.Config.IssuerMetadataAnyAge` become
`wallet.Config.IssuerMetadataAge`, and `verifier.StatusPolicy.AnyListAge`,
`issuer.StatusListAttestationStatus.AnyListAge` and
`haip.WalletAttestationStatusList.AnyListAge` are gone: each policy
reads the limit from its `Checker.Options.Age`, the renamed and retyped
`statuslist.VerifyOptions.MaxAge` and `identifierlist.VerifyOptions.MaxAge`
(now `Age`, an `oid4vci.AgeLimit` rather than a `time.Duration`, so
that `Age: oid4vci.AnyAge()` reads as what it is). There is no "set
one, not both" error any more; the type can't say both.
`statuslist.CacheOptions.MaxAge`, a cache lifetime, keeps its name and
type.
`walletflow.AgeLimit`, `walletflow.MaxAge` and `walletflow.AnyAge`
are now aliases of the `oid4vci` ones, so a `GroupedConfig` is
unchanged. The mobile keys (`status_max_age_seconds`, `status_any_age`,
`max_issuer_metadata_age_seconds`, `issuer_metadata_any_age`) and the
Swift and Kotlin wrappers are unchanged; the mobile façade now refuses
`max_issuer_metadata_age_seconds` set with `issuer_metadata_any_age`
itself (`invalid_input`), where `wallet.New` used to.

Verifier, Credential Issuer and Authorization Server (one `Checker`
shape for `verifier.StatusPolicy`, `issuer.StatusListAttestationStatus`
and `haip.WalletAttestationStatusList`):

```go
// Before
Checker: statuslist.Checker{Roots: roots, Options: statuslist.VerifyOptions{Revocation: crls, MaxAge: 24 * time.Hour}, Cache: cache}
// or, declining the bound:
verifier.StatusPolicy{Checker: statuslist.Checker{Roots: roots, Options: statuslist.VerifyOptions{Revocation: crls}, Cache: cache}, AnyListAge: true}

// After
Checker: statuslist.Checker{Roots: roots, Options: statuslist.VerifyOptions{Revocation: crls, Age: oid4vci.MaxAge(24 * time.Hour)}, Cache: cache}
// or, declining the bound:
verifier.StatusPolicy{Checker: statuslist.Checker{Roots: roots, Options: statuslist.VerifyOptions{Revocation: crls, Age: oid4vci.AnyAge()}, Cache: cache}}
```

Wallet (`wallet.Config`):

```go
// Before
cfg.MaxIssuerMetadataAge = time.Hour   // or cfg.IssuerMetadataAnyAge = true
// After
cfg.IssuerMetadataAge = oid4vci.MaxAge(time.Hour)   // or oid4vci.AnyAge()
```

Go wallet (`walletflow.Config`; `GroupedConfig` users change nothing):

```go
// Before
walletflow.Config{StatusMaxAge: 24 * time.Hour, MaxIssuerMetadataAge: time.Hour}
walletflow.Config{StatusAnyAge: true, IssuerMetadataAnyAge: true}
// After
walletflow.Config{StatusAge: walletflow.MaxAge(24 * time.Hour), IssuerMetadataAge: walletflow.MaxAge(time.Hour)}
walletflow.Config{StatusAge: walletflow.AnyAge(), IssuerMetadataAge: walletflow.AnyAge()}
```

A direct `statuslist.VerifyToken`, `statuslist.Checker` or
`identifierlist` caller renames its `MaxAge:` to `Age:` and wraps the
duration the same way; there, unset and `AnyAge()` verify alike
(freshness is the token's `exp`'s, and
`statuslist.DefaultMaxAgeWithoutExp` bounds a token without one).

### Deprecated API removed after v0.106.0

Every exported identifier deprecated through v0.106.0 is gone, in one
release, each in favour of the replacement its deprecation notice
named. The replacements have been in place for several releases, so a
caller that followed the notices has nothing to change; one that did
not changes each use as follows, by package.

- `oid4vci`: `oid4vci.JWK.PublicOnly` → `JWK.PublicKey`, the same
  result. `oid4vci.ResourceExtension` is gone: set fapigo/client's
  `BeginAuthorizationRequest.Resource`, as `wallet.BuildAuthorizationRequest`
  does; an extension reached only the pushed request, and fapigo/client
  refused a request that set both.
- `credential/sdjwtvc`: `sdjwtvc.VerifyOptions.HashAlg` is gone. It had
  no effect: `Verify` takes the digest from the signed `_sd_alg`, or
  SHA-256 when absent (RFC 9901 §4.1.1), so drop the field.
  `PayloadHashAlg` keeps its second argument, still ignored.
- `registration`: `registration.Verify` and
  `registration.VerifyWithPolicy` → `Registrars.Verify`, which takes a
  context and a revocation decision:
  ```go
  // before
  reg, err := registration.VerifyWithPolicy(token, roots, clientID, now, policy)
  // after
  reg, err := registration.Registrars{Roots: roots, LeafPolicy: policy, Revocation: certrevocation.NoCheck{}}.
      Verify(ctx, token, clientID, now)
  ```
- `statuslist`: `statuslist.CheckX5C` → `CheckX5CContext(ctx, …)` and
  `statuslist.CheckCWTX5Chain` → `CheckCWTX5ChainContext(ctx, …)`, the
  same arguments after `ctx`.
- `proximity`: `proximity.DeviceSession.VerifyReaderAuth` →
  `DeviceSession.VerifyReaderAuthContext(ctx, …)` and
  `proximity.VerifyReaderAuth` → `VerifyReaderAuthContext(ctx, …)`.
  `proximity.RequireMDLDocumentSignerEKU` is gone: it was
  `DefaultDocumentSignerPolicy`, the check a reader makes without
  `WithDocumentSignerPolicy`, so drop the option, or pass
  `DefaultDocumentSignerPolicy`, which now counts as separating roles
  as the removed function did.
  `proximity/nfcapdu.CommandSelectDataNoFCI`, which `Classify` stopped
  reporting, is gone; its value is retired, not reused, so
  `CommandSelectOther` keeps its value.
- `mdocdcapi`: `mdocdcapi.Incoming.VerifyReaderTrust` →
  `Incoming.VerifyReaderTrustContext(ctx, …)`.
- `wallet`: the context-less parsers go; each `…Context` form takes
  `ctx` first and the same arguments after it. `wallet.ParseAuthorizationRequest`
  → `ParseAuthorizationRequestContext`, `wallet.ParseDCAPIRequest` →
  `ParseDCAPIRequestContext`, `wallet.ParseDCAPIRequestData` →
  `ParseDCAPIRequestDataContext`, and the `*Wallet` methods
  `wallet.Wallet.ParseAuthorizationRequest`,
  `wallet.Wallet.ParseDCAPIRequest` and `wallet.Wallet.ParseDCAPIRequestData`
  → their `…Context` methods:
  ```go
  // before
  req, err := w.ParseDCAPIRequestData(protocol, data, origin)
  // after
  req, err := w.ParseDCAPIRequestDataContext(ctx, protocol, data, origin)
  ```
- `verifier`: `verifier.TransactionSealer` → `sealing.Sealer` (the same
  interface) and `verifier.AESGCMSealer` → `sealing.AESGCMSealer`; values
  sealed before open as they did.
- `walletflow`: `walletflow.Config.ProofKeyByIndex` is gone. Naming a
  key-attested jwt proof's key by its index is the default, so drop the
  field; `ProofKeyByJWK` still names it in `jwk` instead, and `New` no
  longer has a second field to refuse beside it.
- `issuer`: the function `issuer.MetadataHandler` → `NewMetadataHandler`
  or the `(*Issuer).MetadataHandler` method, both of which refuse a
  misconfigured signer up front instead of serving unsigned metadata:
  ```go
  // before
  mux.Handle(path, issuer.MetadataHandler(iss, signer, alg, cert, intermediates...))
  // after
  h, err := iss.MetadataHandler(&issuer.MetadataSigner{Signer: signer, Alg: alg, Certificate: cert, Intermediates: intermediates})
  ```

The mobile ABI is now 20 (`mobile.ABIVersion`): the configuration keys
that did nothing go with the Go API, a ProximityReader's
`require_mdl_signer_eku` and a Wallet's `proof_key_by_index`, which
`NewProximityReader` and `NewWallet` now refuse as unknown keys
(`invalid_input`), and `mobile.NFCCommandSelectDataNoFCI`, whose value
is retired, not reused, so the other kinds keep theirs. Rebuild the
Swift and Kotlin wrappers for ABI 20 and take OID4VCWallet 0.52.0,
whose `IssuanceOptions` lose `proofKeyByIndex`; a configuration
setting neither key is unchanged.

### SD-JWT VC signing certificates after v0.106.0

HAIP 1.0 §6.1.1 has an SD-JWT VC carry its issuer's signing certificate
and the chain below the trust anchor in `x5c`. `issuer.New` required
`Dependencies.SDJWTSigner.IssuerCertificate` only under
`AssuranceProduction`, HAIP profile or not, so a HAIP-profiled issuer
under development signed without one and HAIP Wallets refused its
credentials. Now `haip.IssuerProfile{}` (`haip.ValidateIssuerConfig`)
requires the certificate, and refuses a self-signed one, under either
assurance level whenever a Credential Configuration has format
`dc+sd-jwt`; such an issuer fails at `New` with `issuer: profile: haip:
sdjwt_signer.issuer_certificate is required …` and supplies a CA-issued
certificate (`IssuerCertificate`, with `IssuerIntermediates` below the
anchor), as it would have to for production. A plain OpenID4VCI issuer
(`Profile` nil) under `AssuranceProduction` still needs the certificate
by default, but the refusal no longer cites HAIP and the new
`Config.AllowUnanchoredSDJWTVC` lifts it for an issuer whose Verifiers
trust its key by JWKS or DID rather than a certificate chain (the
counterpart of `verifier.Config.AllowUnanchoredSDJWTVCIssuers`); a
profile that requires the certificate doesn't read it. Development
issuers without a profile are unaffected.

```go
// Before: refused under AssuranceProduction, with no way around it
issuer.New(issuer.Config{Assurance: issuer.AssuranceProduction, /* … */},
	issuer.Dependencies{SDJWTSigner: &issuer.SDJWTSigner{Signer: key, Alg: oid4vci.ES256}, /* … */})
// After: taken, where every Verifier trusts the key by JWKS or DID
issuer.New(issuer.Config{Assurance: issuer.AssuranceProduction, AllowUnanchoredSDJWTVC: true, /* … */},
	issuer.Dependencies{SDJWTSigner: &issuer.SDJWTSigner{Signer: key, Alg: oid4vci.ES256}, /* … */})
```

### Credential Configuration proof types after v0.106.0

`issuer.New` now refuses a `CredentialConfiguration` whose
`ProofTypesSupported` names a proof type other than `oid4vci.ProofTypeJWT`
(`jwt`) and `oid4vci.ProofTypeAttestation` (`attestation`), the two the
Credential Endpoint verifies. It used to take any identifier, publish it
in the Credential Issuer Metadata's `proof_types_supported` (OpenID4VCI
1.0 §12.2.4) and then refuse every Credential Request that used it with
`invalid_proof`. Appendix F lets further proof types be defined, `di_vp`
(Appendix F.2, W3C Data Integrity proofs) among them, but this issuer
implements none, so a Wallet choosing one could never obtain the
Credential. An adopter whose configuration carries such an entry removes
it; the error names the offending identifier and the two served ones.

```go
// Before: accepted, advertised, and refused at the Credential Endpoint
ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
	oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
	"di_vp":              {ProofSigningAlgValuesSupported: []string{"eddsa-2022"}},
},
// After: only the proof types the endpoint serves
ProofTypesSupported: map[string]oid4vci.ProofTypeConfiguration{
	oid4vci.ProofTypeJWT: {ProofSigningAlgValuesSupported: []string{"ES256"}},
},
```

Nothing changes for a configuration listing only `jwt` and `attestation`.

## v0.105.0 → v0.106.0

### Holder-key batches with a Wallet Provider after v0.105.0

A wallet built on `walletflow` (and the Swift and Kotlin packages through
it) asked its Wallet Provider for one Key Attestation over every holder
key of a batch, which `walletprovider` with its built-in Android Key
Attestation and App Attest verifiers refuses — their evidence shows no
shared storage component — so a key-attested issuance failed unless
`Config.BatchSize` (`batch_size` on mobile) was 1. The wallet now has
such a provider attest one holder key and requests one copy per
issuance, so the issuance works without that setting. A batch of copies
needs a Wallet Provider that attests several keys together and a
`WalletProvider` that says so by implementing
`walletflow.BatchKeyAttester` (as `walletprovider/flowclient` does when
its `EvidenceSource` reports it): a Credential Request carries one Key
Attestation, alone or in one jwt proof (OpenID4VCI 1.0 Appendix F.1),
and the EUDI reference PID issuer accepts one proof with key
attestations, so the wallet doesn't send one proof per key. The
provider's refusal of a request over several keys keeps the
`invalid_request` code and now carries a description naming the cause.

### Credential logo rendering after v0.105.0

`walletflow.LogoImage`, and the rendering of a `data:image/svg+xml`
logo from an issuer's metadata into an Offer's or a credential's
`Display`, now bound a static SVG's geometry relative to its viewBox:
no coordinate or length may exceed four times the viewBox's reach
(how far it extends from the origin, `max(|x|+w, |y|+h)`), nothing may
be drawn, after transforms, more than four logo sides outside the
logo, and each `stroke-dasharray` entry must be zero or at least 1/256
of that reach. Drawing has a budget of one second and about two
million edges; the rasterizer's work grows with the drawn length, not
the file's size, and a 141-byte SVG could keep it busy for hours. A
logo outside these bounds is refused by `LogoImage` (and
`mobile.LogoImage` returns nil) and dropped from `Display`, as an
unsupported image is; logos as design tools write them, dashed and
dotted strokes included, are unaffected. An adopter whose own test
logos place geometry far outside the viewBox moves it within four
sides of it.

### Unsupported Credential Formats after v0.105.0

A Credential Query whose `format` is neither `dc+sd-jwt` nor `mso_mdoc`
(`wallet.SupportsCredentialFormat`) now fails `wallet.MatchDCQLQuery`,
`DefaultSelection`, `PreviewPresentation` and `PresentCredentials` with
an error wrapping the new `wallet.ErrUnsupportedCredentialFormat`,
where it was an untyped error. When no query of a request is of a
format the wallet presents, `walletflow.Presentation.Decline` — and
the mobile libraries' `Decline` — answers the Verifier with OpenID4VP
1.0 §8.5's `vp_formats_not_supported` instead of `access_denied`, in
the direct_post.jwt error response or the DC API's `{"error": ...}`
object. An app that reads the DC API response's `error` for the
holder's decline handles the new code; nothing else changes.

### Unpresentable mdocs after v0.105.0

An org-iso-mdoc request over the Digital Credentials API
(`walletflow.Wallet.StartMdocPresentation`) and an in-person one
(`StartProximityPresentation` and the NFC variants) now list under
`MdocRequest.Credentials` only the held mdocs a reader could accept:
one every copy of which has expired, or that `CheckStatus` found
revoked, suspended or signed under a refused issuer certificate
(`StoredCredential.Presentable` false), isn't offered, and `Respond`
with its ID fails with `ErrInvalidSelection`, as the OpenID4VP path's
`DefaultSelection` never picked one. The mobile libraries' `Request()`
documents list the same. An app that filtered them itself has nothing
left to filter; one that showed them greyed out lists the wallet's
credentials with `Presentable` instead.

### Resuming an issuance after v0.105.0

`walletflow.Wallet.ResumeIssuance` that fails before the redirect is
used — the Authorization Server's metadata or the Wallet Attestation
couldn't be fetched — now keeps the pending authorization and its
instance and DPoP keys, where it deleted them and a retry got
`ErrNoAuthorization`. An app that holds the redirect can call
`ResumeIssuance` again with it once the network or Wallet Provider is
back, instead of starting the issuance over. An authorization is still
forgotten when it expires, when the issuer's metadata no longer offers
what the holder agreed to, and once the redirect has been consumed.

### Status list fetch timeout after v0.105.0

A `statuslist.Fetcher` whose `HTTP` client is nil or sets no `Timeout`
now gives up on a fetch after `statuslist.DefaultFetchTimeout`, 10
seconds, instead of 30: a Referenced Token names the URI its status
check fetches, so a stalled or unreachable list costs a relying party
at most that per distinct URI. A token of up to the default 1 MiB
needs far less; to keep 30 seconds, pass an `http.Client` with
`Timeout: 30 * time.Second` as `Fetcher.HTTP` (one built with
`fapihttp.NewClient` sets none). `walletflow` and the mobile libraries
already bounded status fetches at 10 seconds. In the same release a
`statuslist.Cache` bounds its failures apart from its verified tokens,
so a run of unfetchable or refused lists no longer evicts the lists
other checks depend on: `CacheOptions.MaxEntries` now bounds the
tokens and the failures each, and the Cache may hold up to twice that
many items; `MaxBytes` still bounds both together, refused tokens
dropped first.

### Ed25519 algorithm identifiers after v0.105.0

Ed25519 goes by two JOSE identifiers, `EdDSA` (RFC 8037) and the fully
specified `Ed25519` (RFC 9864). The Credential Issuer now treats them
as one algorithm on every proof path: a
`proof_signing_alg_values_supported` listing either accepts a jwt
proof, an attested key or a key attestation signer of an Ed25519 key
whichever of the two the JWT's header spells, where before a jwt
proof's own key matched by exact name and an attested key or
attestation signer matched `EdDSA` alone. The Verifier likewise
accepts a Key Binding JWT whose header says `Ed25519`, as it already
did an Issuer-signed JWT's. Nothing to change: a configuration listing
either identifier accepts what it advertises, and one listing neither
still refuses Ed25519.

### Verifier transactions after v0.105.0

Two `verifier.Transactions` behaviours changed; neither needs a code
change. A same-device request's error redirect now carries one
`response_code` per error: the same error response repeated returns
the same redirect and costs no store write, and only a different
error, or a verified answer, supersedes the code the holder's browser
is following; an identical error response arriving after that code was
redeemed arms the same code again. A Digital Credentials API request
begun before a request-signing certificate renewal is now completed by
the active Verifier while `TransactionsConfig.PreviousRequestSigners`
names the signer that began it, under the derived scope too, as the
redirect flow's already were. Configure that entry on every replica
that serves Digital Credentials API responses, not only on those
serving redirect-flow requests.

## v0.104.0 → v0.105.0

### FAPIgo v0.97.0 after v0.104.0

OID4VCgo now requires FAPIgo v0.97.0. OID4VCgo's own API is unchanged;
FAPIgo SQL stays at v0.16.0. FAPIgo v0.97.0's breaking changes that
reach an OID4VCgo deployment:

- **Authorizations in progress at deploy fail once.** The Credential
  Issuer's authorization server stores pushed requests and interactions
  under digests that now cover its issuer, and a cookie sealed by an
  earlier version of `fapigo/server/interactioncookie`, which `issuer`'s
  documentation uses for the consent step, no longer opens. A
  `request_uri` pushed, or a sign-in begun, before the upgrade is
  unknown afterwards: the end user sees the local error page and starts
  again from the wallet. No store migration is needed; deploy when few
  issuances are in progress.
- **Withdrawing `offline_access` stops refreshes.** A wallet whose
  registration no longer allows `offline_access` can't refresh a grant
  that included it, whatever scope it asks for. Keep `offline_access`
  in `AllowedScopes` for wallets that must go on refreshing, and revoke
  grants to end their refresh tokens for good.
- **Client certificates are checked for validity.** A client
  authenticating with an expired or not-yet-valid TLS client
  certificate is refused with `invalid_client`, a self-signed one whose
  thumbprint is registered included.
- **Grants follow the client as it authenticated.** Code serving its own
  grant (as `issuer`'s pre-authorized code endpoint documentation
  shows) passes the `server.AttestedClient` exactly as
  `AuthenticateAttestedClient` returned it; replacing its `Client` with
  another registration of the same client no longer changes what the
  grant may contain. To grant less, narrow the request's scope,
  authorization details and resources.
- **A production wallet refuses a loopback authorization server when it
  starts.** Under `AssuranceProduction`, `walletflow` (through
  `client.New` and `client.NewPublicClient`) refuses an issuer, token or
  revocation endpoint on `localhost` or a loopback address, over https
  too, when it builds the client, where every request to it already
  failed. Run a loopback test issuer with `Config.Development`.
- **Stricter input.** A JWK or JWK Set repeating a member name, and a
  DPoP proof without `iat`, are refused.

FAPIgo v0.97.0's other breaking changes are to OpenID Federation, CIBA
ping notification tokens, pairwise subject prefixes and `dpop_jkt` at
mTLS-bound clients, none of which OID4VCgo uses. Code that uses them
directly follows FAPIgo's UPGRADING.md (v0.97.0), which also covers
each change above in full.

### Token requests through fapigo/client after v0.104.0

`walletflow`'s pre-authorized code redemption, and an anonymous grant's
refresh and revocation, now go through FAPIgo v0.96.0's
`client.Client.ExchangePreAuthorizedCode` and `client.PublicClient` instead
of `wallet.Wallet.RequestPreAuthorizedCodeToken`, `RequestRefreshToken` and
`RevokeToken`. The wallet package keeps those for direct callers. What a
caller sees changes in two ways:

- The token endpoint's refusal of a redemption or refresh is a
  `*client.Error`, whose `ServerResponse` carries the OAuth error code and
  HTTP status, in place of a `*wallet.Error`. A refused PIN still wraps
  `walletflow.ErrTxCodeRefused`.
- A wallet authenticating with a Wallet Attestation takes only DPoP-bound
  access tokens, whatever `AllowBearerAccessTokens` says, as in the
  authorization code flow: fapigo/client refuses a Bearer one as
  `client.ErrorInvalidResponse`, which under `ProfileHAIP` replaces
  `ErrProfileViolation` for that case. The code is spent, and the issuance
  ends.

### Bearer access tokens after v0.104.0

A wallet under the default issuance profile, `walletflow.ProfileOpenID4VCI`,
no longer takes an access token the Authorization Server issues as a Bearer
token in place of a DPoP-bound one. `RedeemPreAuthorizedCode` with no client
authentication, and `RefreshCredential` for a grant that authenticates no
client, fail with `walletflow.ErrBearerAccessToken`, and the token isn't sent
to the Credential Issuer. A refresh grant or pending deferred credential kept with
a Bearer token is refused the same way and stays kept: allow Bearer tokens
to use it, or abandon it and receive the credential again.

To keep receiving from an issuer whose Authorization Server doesn't support
DPoP, set `walletflow.Config.AllowBearerAccessTokens`
(`IssuanceConfig.AllowBearerAccessTokens` in a `GroupedConfig`). Mobile
wallets set `"allow_bearer_access_tokens": true`, or
`issuance.allowBearerAccessTokens` in Swift and Kotlin, and report the
refusal as `bearer_access_token`. The setting can't be combined with
`ProfileHAIP`, which already refuses Bearer tokens.

### Credential Issuer encryption keys after v0.104.0

`oid4vci.JWK` declares its public key fields directly. Replace literals using
the embedded `oid4vci.JWK.JWK` field with `oid4vci.NewEncryptionJWK(pub, kid, alg)`
or set `Kty`, `Crv`, `X` and `Y` directly. Move any private scalar previously
held in `oid4vci.JWK.D` to the issuer's decryption signer. Decoding metadata
rejects private key members.
Valid public encryption metadata retains its JSON representation.
`PublicKey` and `Thumbprint` remain available.

### Wallet Provider assurance after v0.104.0

Set `walletprovider.Config.Assurance` before calling `New` or `NewContext`.
Choose `walletprovider.AssuranceProduction` for a deployed provider and
`walletprovider.AssuranceDevelopment` for tests and local demonstrations.
Earlier versions warned and selected development when the field was omitted.

### Certificates issued for generic mdoc signing

The default reader, registrar and key-attestation certificate checks now
recognize the generic document signer purpose (1.0.23220.4.1.2). Use a
certificate issued for each of those roles when moving from an installation
that reused a generic document signer certificate. To verify credentials
issued with this purpose, configure `mdoc.GenericDocumentSignerPolicy` on
the wallet, verifier or proximity reader. The default document signer
policy continues to require the mDL signer purpose.

### Android wallet and reader TLS after mobile ABI 18

Rebuild the native wrappers and bindings together for ABI 19. Kotlin wallets
and readers now apply the application's Android Network Security Configuration
to Go HTTPS requests as well as normal certificate and pin checks.
Direct gomobile production callers on Android must supply a PlatformTrust to
NewWalletWithPlatformTrust or NewProximityReaderWithPlatformTrust. A host
the app distrusts now fails its TLS handshake.

### Audience-restricted credentials and tokens after v0.104.0

Direct SD-JWT verifiers should set `VerifyOptions.CredentialAudience` to their
recipient identifier. The high-level verifier supplies its presentation audience.
Wallets validating a freshly issued credential can use `sdjwtvc.VerifyForHolder`;
`wallet.VerifyIssuedCredential` already does this. A holder can keep a credential
intended for a future verifier.

Set `statuslist.VerifyOptions.Audience` for restricted lists and
`wallet.Config.IssuerMetadataAudience` for restricted issuer metadata.
Walletflow and mobile wallets use their registered client ID for metadata
and, by default, lists. Mobile wallets and proximity readers can set
`status_audience` for restricted lists. Public
lists and metadata that omit `aud` work with the defaults. A key attestation
with an audience must name the credential issuer. The issuer accepts a JWT proof on or after
`nbf` and strictly before `exp` when those claims are present.

### Wallet verifier trust after v0.104.0

For a custom production `wallet.VerifierTrust`, implement
`wallet.VerifierTrustPolicy` with the anchors, leaf policy and revocation
checker used during verification. A decorator can instead expose its
delegate through `Unwrap() wallet.VerifierTrust`. Forward the caller's
context and time with `wallet.VerifyVerifierChainContext` in its
`VerifyVerifierChainContext` method. Keep the delegate and policy stable
after construction.

When trust anchors serve several certificate roles, set the matching
`walletflow.Config.RoleSeparation` fields for custom policies that enforce
each role's EKU or certificate policy. Dedicated anchors work as before.
The built-in strict mdoc document-signer and reader EKU checks already
declare their roles. Mobile configurations using role-specific EKUs supply
the declaration automatically.

### Published status-list freshness after v0.104.0

A zero `statuslist.Publisher.TTL` now advertises a signed cache lifetime of
five minutes, capped by the token lifetime. Set a positive TTL that fits your
revocation policy. A relying party can keep a previously valid result until
its cached list expires, even after the issuer invalidates its signing cache.
Set a negative TTL to preserve the earlier behavior of omitting the signed
`ttl` and HTTP `max-age`. Check relying parties' own cache policies as well.

### Attestation status after v0.104.0

The production issuer's `StatusListAttestationStatus` and the authorization
server's `WalletAttestationStatusList` now require an explicit freshness
policy. Set `Checker.Options.MaxAge` above the provider's normal re-signing
interval. To continue relying on signed expiry alone, set `AnyListAge: true`.

For internal status services, pass exact DNS names to
`statuslist.NewPrivateStatusHosts` and assign its result to
`Fetcher.AllowedPrivateHosts`. Link-local destinations are now refused
with every address policy, including the development `AllowPrivate` setting.

### Issuer status references and token handlers after v0.104.0

Issue SD-JWT credentials with an absolute HTTPS `status_list.uri` that has a
hostname and contains no user information or fragment. Update claim builders
before rollout. Issuance validates this before signing.

For a Credential Issuer listing several authorization servers, drain or
reissue outstanding pre-authorized offers before upgrading. New lookup
keys isolate each server's codes and Transaction Code retry counts. During
rollout, route creation and redemption of new offers to upgraded replicas. A single-AS deployment can
redeem existing records. Custom stores should preserve the
`PreAuthorizedCodeRecord.AuthorizationServer` field. Custom token
endpoints serving a multi-AS issuer must supply the trusted serving AS in
`VerifiedTokenRequest.AuthorizationServer`. Drain outstanding offers before
switching between a single-AS and a multi-AS configuration.

### Wallet consent after v0.104.0

Implicit presentations and their previews choose one credential per query.
Use an explicit selection when the holder approves several. Route platform
requests through the DC API flow. Rebuild the Swift and Kotlin wrappers for
ABI 19 and cancel the platform request when a refusal or decline has no
response data. Inspect an offer link before asking to contact its host.

### HAIP issuer key attestation after v0.104.0

A custom `AttestationVerifier` used with `haip.IssuerProfile` must
verify the Appendix D certificate path and omit the trust anchor. Use
`issuer.X5CAttestationVerifier` or implement `haip.X5CKeyAttestationVerifier`
after enforcing the same chain rules. The profile checks that the leaf
holds the actual signing key at issuance and during deferred revalidation.

### Moving issuer decryption and nonce keys to a key service

Use `issuer.NewRequestDecryptionKey(ctx, provider)` for each P-256 recipient.
Publish old and new key IDs together through the request-decryption window.
HTTP handlers pass their request contexts through to the provider. Custom
handlers can use the context-taking request parsing and decryption methods.

`Dependencies.NonceMACs` holds HMAC-SHA256 handles in rotation order.
Keep the previous handle after switching the issuing key until outstanding
nonces expire. Software and opaque keys use the same nonce format. Before
moving an issuer that derives pre-authorized offer keys from `NonceKeys`,
set `OfferStorageKeys` on every replica to the previous derived keys, in the
same order. Each key is the 32-byte HMAC-SHA256 of the ASCII string
`oid4vcgo/issuer/offer-storage-key/v1`, keyed by the corresponding original
nonce key. Confirm that outstanding offers can still be redeemed before
removing the software keys.

### Wallet Provider attestations after v0.104.0

Request one holder key per attestation and use a fresh challenge for each
request when platform evidence cannot identify their common storage component.
This includes Android Key Attestation and Apple's app assertions. A custom
evidence verifier can supply `AttestedKey.StorageComponent` when it proves
that identity. A matching security level alone cannot identify a component.

Android evidence exposes hardware-enforced authentication methods and their
time window for optional `KeyStorageRule` matching. Key attestations with
an explicitly null status must omit the optional member or supply its object.

### Certificate revocation after v0.104.0

Supply CRLs parsed from their signed DER. A hand-built CRL without its
original encoding cannot establish revocation status. To adopt the stronger
algorithm policy, check configured anchors with `certrevocation.CheckCAKeyStrength`
and set `RequireStrongAlgorithms` on the CRL refresher or static checker.
Replace legacy CA keys and CRL signatures before enabling that setting.
Persist a current, strongly signed list for each rollback floor before
restarting the refresher in this mode.
When a role has a custom certificate or revocation policy, apply
`CheckCAKeyStrength` to each verified path considered for authorization,
including its anchor, alongside the existing role and revocation checks.

## v0.103.0 → v0.104.0

### Wallet trust after v0.103.0

When a production wallet configures signed issuer metadata roots, set a positive
`MaxIssuerMetadataAge` that covers the issuer's re-signing interval. To rely
on the document's own expiry alone, set `IssuerMetadataAnyAge`. A document
can omit expiry. Swift and Kotlin use `issuerMetadata.maxAgeSeconds` and
`issuerMetadata.anyAge`. Rebuild the native libraries and wrappers together
for mobile ABI 17.

The default certificate policies for signed issuer metadata and authenticated
mdoc readers check the certificate's signing purpose. Deployments with a
dedicated certificate profile can continue to supply their own leaf policy.

### SD-JWT VC type metadata after v0.103.0

For multiple SVG templates, provide display properties on each template.
Ensure claim paths traverse objects and arrays of the declared shape.
Resolve inherited claim requirements before supplying type metadata to the
issuer or `sdjwtvc.Issue`. Merge those claims into a local copy and clear
`Extends` and `ExtendsIntegrity` on that copy. The published metadata can
continue to reference its base.

### SD-JWT VC transaction verification after v0.103.0

When a verifier advertises `dc+sd-jwt` and configures `Verify.IssuerKeys`,
set `TransactionsConfig.Verify.MaxKeyBindingAge` to a positive duration.
`NewTransactions` now checks this at startup. Choose the maximum age of a
holder's key-binding proof that your deployment accepts. An mdoc-only
verifier can keep the zero value.

## v0.102.0 → v0.103.0

### FAPIgo v0.93.0 and FAPIgo SQL v0.16.0 after v0.102.0

OID4VCgo now requires FAPIgo v0.93.0, and its SQL module requires
FAPIgo SQL v0.16.0. OID4VCgo's own API is unchanged.

FAPIgo v0.93.0's breaking change is to OpenID Federation automatic
registration, which now chooses each Relying Party's signing
algorithms from its metadata. OID4VCgo doesn't use it. Code that
builds a `federation.AutomaticClientRepository` itself follows
FAPIgo's UPGRADING.md (v0.93.0). The release's ES384, ES512 and
ML-DSA-65 support is opt-in and changes nothing until you enable it.

FAPIgo SQL v0.16.0 stores each client's ID token, JARM and UserInfo
signing algorithm, which FAPIgo v0.92.0 introduced, with the rest of
its configuration. It adds no migration: clients stored by v0.15 read
as before.

## v0.100.0 → v0.101.0

### Go 1.27.5 and FAPIgo v0.92.0 after v0.100.0

OID4VCgo and its SQL module now require FAPIgo v0.92.0, which requires
Go 1.27.5, so both modules' `go` directive is 1.27.5. With an older
toolchain, `go` downloads 1.27.5 (`GOTOOLCHAIN=auto`, the default) or
refuses to build (`GOTOOLCHAIN=local`): raise your build images' Go.
`go get` raises your own module's `go` directive to 1.27.5, which
changes two `GODEBUG` defaults in your binaries; FAPIgo's UPGRADING.md
(v0.92.0) says which and how to keep the old behaviour.

OID4VCgo's own API is unchanged. Code that configures a FAPIgo
`server` itself (beside `haip.RecommendedAuthorizationServerConfig`,
which sets `OAuthOnly` and so signs no ID tokens, JARM or UserInfo
responses) follows FAPIgo's v0.92.0 notes: `AlgorithmPolicy.IDToken`,
`JARM` and `UserInfo` are now `server.AlgorithmSet`s, so
`IDToken: fapi.ES256` becomes `IDToken: server.AlgorithmSet{fapi.ES256}`.

## v0.99.0 → v0.100.0

### sqlstore sealing key budgets after v0.99.0

Apply sqlstore migration 0018 before starting replicas on sqlstore
v0.25.0 or later (released with v0.100.0). It adds the
`oid4vc_seal_budgets` table, through which every instance, tenant and
module sharing a sealing key draws from one durable usage budget
(`ReserveSealBudget`, `ReservedSeals`); `CheckSchema` fails until it's
applied, as for any pending migration. Run `Migrate` on the ledger
before reserving a key's first block. The
[sqlstore README](sqlstore/README.md#versions) lists the migrations
each sqlstore release expects.

### Wallets with retained deferred credentials

Deferred records now count toward both storage limits until collected or
explicitly abandoned. After upgrading, a wallet at either limit can poll
existing records or abandon unwanted ones to make room. Concurrent credential
requests reserve capacity before contacting the issuer.

### Credential offers after v0.99.0

`issuer.CreateCredentialOffer` now checks the size of `issuer_state` for
both inline and referenced authorization-code offers. Its JSON encoding,
including quotes and escapes, must fit in `oid4vci.MaxIssuerStateBytes`
(2,048 bytes). If your issuer embedded a larger application record, store
the record at the issuer and send a short opaque reference as the state.

## v0.98.0 → v0.99.0

### New module paths: OID4VCgo and FAPIgo

OID4VCgo's module path is now `go.idfoundry.dev/oid4vcgo` (it was
`github.com/idfoundry/oid4vcgo`), and its SQL module's
`go.idfoundry.dev/oid4vcgo/sqlstore`. The repository moved from GitHub to
GitLab, and the custom path points at it, so a future move won't change
import paths again. Releases up to v0.98.0 (and sqlstore up to v0.23.0)
stay available at the old path from the Go module proxy, but no new
release is published there.

OID4VCgo also now requires FAPIgo v0.91.0 and FAPIgo SQL v0.15.1, the
first releases at FAPIgo's new path, `go.idfoundry.dev/fapigo`.
OID4VCgo's API takes and returns FAPIgo types, and the old and new paths
are different modules to Go, so their types don't mix: move both
together.

Rewrite your imports and `go.mod` requirements, then require the new
releases:

```sh
grep -rlE --include='*.go' --include=go.mod 'github\.com/idfoundry/(oid4vcgo|fapigo)' . |
  xargs perl -pi -e 's#github\.com/idfoundry/(oid4vcgo|fapigo)#go.idfoundry.dev/$1#g'
go get go.idfoundry.dev/oid4vcgo@latest go.idfoundry.dev/fapigo@latest
# and go.idfoundry.dev/oid4vcgo/sqlstore@latest, go.idfoundry.dev/fapigo/sqlstore@latest if you use them
go mod tidy
gofmt -w .   # the new paths sort differently among your imports
```

[FAPIgo's own upgrade notes](https://gitlab.com/idfoundry/fapigo/-/blob/main/UPGRADING.md#v0910)
cover its side of the move.

## v0.97.0 → v0.98.0

### Production credential endpoints and FAPIgo signers

OID4VCgo now requires FAPIgo v0.90.0.

Build the FAPIgo resource verifier with `resource.AssuranceProduction`.
The credential, deferred credential and notification handler constructors
check the verifier's configured assurance. A custom token verifier must implement
`issuer.ConfigurationCheck` and validate its production configuration.

When building a FAPIgo `keys.SignerSpec`, pass the software or hardware
signer through `keys.HoldSigner`, for example `Signer: keys.HoldSigner(key)`.

## v0.96.0 → v0.96.1

### SD-JWT VC verification after v0.96.0

Issuers using SHA-384 or SHA-512 must declare the digest in the signed
`_sd_alg` claim. Verification uses SHA-256 when that claim is absent,
including for applications that previously set `VerifyOptions.HashAlg`.
An SD-JWT without a holder proof ends with a tilde. Verifiers that need
proof of possession must continue to require and verify the Key Binding JWT.

## v0.95.0 → v0.96.0

### Authorization Servers and Wallets after v0.95.0

OID4VCgo now requires FAPIgo v0.89.0. Its SQL module and the passport
example also require FAPIgo/sqlstore v0.14.0.

- **Wallet Attestations.** The HAIP Authorization Server requires `iss`
  on both JWTs. Set it to the registered Wallet Provider on the
  attestation and to the client ID on the proof of possession. Replace
  issuerless attestations and update PoP signers before rollout. An AS
  that builds its own HAIP configuration should set
  `RequireClientAttestationIssuers` and `IgnoreUnregisteredPARScopes`.
  At PAR, a wallet can request an additional, unregistered scope alongside
  a registered one. Only permitted scopes reach consent. An explicit
  scope request with no permitted values still fails.
- **SQL-backed client registrations.** On a fresh registry, set
  `fapisqlstore.Options.ClientIssuer` to the Authorization Server's
  exact issuer on every handle that provisions clients or reads their
  registrations or keys. For an existing registry, apply FAPIgo migration
  0006 to each FAPIgo table prefix. It leaves existing client rows
  unassigned. Pause serving and provisioning, drain older binaries,
  verify each row against the issuer's independent provisioning inventory,
  then assign its verified issuer. Restrict writes to the issuer column
  to provisioning. Start all registry handles with the matching
  `ClientIssuer` before resuming traffic. Unassigned rows are unavailable
  to a bound handle. This also applies to existing production databases
  for `cmd/conformance-issuer`. [FAPIgo SQL deployment guide](https://github.com/IDFoundry/FAPIgo/blob/sqlstore/v0.14.0/sqlstore/README.md#running-it)
- **Wallet presentation requests.** Request Object fetches and
  `direct_post.jwt` submissions omit Go's default `User-Agent`.
  Verifiers that use this header to recognize a wallet must accept its
  absence.

### Wallet Provider retirement after v0.95.0

Apply SQL migration 0017 before rolling out the new Wallet Provider.
Keep automatic retirement disabled and wait to start administrative
retirement until all registration, issuance and maintenance processes
use the new root and SQL code. Older writers use the original uniqueness
indexes and do not consult retained registration digests. Once a revoked
registration has been retired, every enrollment writer must use a version
that checks those digests. Include both new tables and the configured
record-sealing keys in the same backup and restore.

Custom stores can support retirement by implementing `InstanceRetirer`
and `ExpiredInstanceKeyPruner`. Preserve `AttestationExpiryBound` and
`KeyRetentionBound` on instance reads and updates. Older records use a
conservative attestation lifetime until issuance records an expiry.

### Credential Issuer after v0.95.0

When creating a pre-authorized offer under `issuer.AssuranceProduction`,
choose how to deliver it to the intended holder. This applies to
`VerifiedPreAuthorizedCode` and `AnonymousPreAuthorizedCode`.

- Set `CreatePreAuthorizedOfferRequest.TxCode` to a code generated by
  `iss.GenerateTxCode(6)` and deliver it on a separate authenticated channel.
- To waive the Transaction Code deliberately, set `NoTxCode: true`,
  authenticate the offer's delivery and use a short lifetime.

Callers can make this change before upgrading. A new production offer
with both fields empty fails at creation. Previously issued offers
continue to redeem according to their original terms.

### Credential Issuer grant identity after v0.95.0

Key holder lookups in `Prepare` by `grant.Authorized.AuthorizationServer`
and `grant.Subject`. The FAPIgo adapter supplies the verified token issuer.
It also supplies `GrantID` and `CodeGrantID` when the authorization server
includes them. Scope either grant identifier to that server.

If you implement `AccessTokenVerifier`, set
`AuthorizedRequest.AuthorizationServer` from the verified token or its
trusted resolver. Use the same field for direct Credential Issuer calls.
With one authorization server, an omitted value resolves to that server.
With several, each request needs its verified server identifier.

Custom deferred and notification stores must preserve the new
`AuthorizationServer` field. The built-in SQL stores persist it in the
existing record. If the same single server owned all outstanding records,
they remain usable during the upgrade.

For a multi-server deployment, stop creating new deferred transactions
and notification IDs, then drain or expire outstanding records on the old
deployment. Upgrade every reader, writer and custom store before resuming
traffic. Follow the same drain if changing the authorization-server set
would make the origin of older records uncertain.

### HAIP certificate senders after v0.95.0

When constructing a JOSE `x5c` header, send the signing certificate and
the intermediates needed to reach the receiver's trust anchor. Omit a CA
certificate with the anchor's subject and public key, including a
cross-signed copy, when that CA is the receiver's only anchor. During a
rollover, a cross-signed CA can serve as an intermediate on a verified
path to a different configured anchor. Check the chains configured for
signed requests, signed issuer metadata, credentials and status lists.

### SQL store after v0.21.1

Set `Options.ReadWithoutSealContext` on the administrator's handle during a
verified tenant migration before calling `BindRecords`. The method now returns
an error on a handle with the fallback disabled, even when every row is already
bound. Use `CheckRecords` for a read-only integrity check after the migration.
Use `CheckRecordIDs` to compare affected IDs against the tenant's restricted
inventory. Existing sealed data and the tenant marker use the same format.

### Production assurance after v0.95.0

Wallet Provider applications should set `Config.Assurance` explicitly.
At the time, an omitted level still selected development and emitted a
startup warning; since v0.105.0, `New` and `NewContext` refuse an
omitted level, as [Wallet Provider assurance after v0.104.0](#wallet-provider-assurance-after-v01040)
says.
Production Wallets and Verifiers using an external clock should check
it against the host before upgrading. When an intentionally corrected
clock differs by more than a minute, set the role's `AllowClockOffset`.
Check the effective status HTTP transport and the Android or Apple app
allowlist before deployment. The production assurance table in
[DEPLOYING.md](DEPLOYING.md#production-assurance-by-role) lists the
settings for each role.

## v0.93.0 → v0.94.0

### Credential Issuer after v0.93.0

By-reference offers now use a digest as their store key. For pre-authorized
grants, production deployments and deployments using `LegacyOfferStorage`
need stable `Dependencies.OfferStorageKeys` or `Dependencies.NonceKeys`
shared by all replicas. The former uses its own keyring. The latter derives
separate offer keys from the nonce keys. Keep the keys outside the database
and its backups. Fresh installations can leave `LegacyOfferStorage` nil.

1. For a rolling upgrade, install the same keys on every new replica. Set
   `LegacyOfferStorage{Write: true, ReadUntil: deadline}` on those replicas
   while v0.93.0 processes are still serving requests. Choose an absolute
   deadline that covers the rollout and the longest outstanding offer and
   pre-authorized code lifetimes after the final legacy write. Extend the
   deadline on all replicas before it expires if the rollout takes longer.
   A legacy writer refuses to issue an offer or code that would outlive it.
2. Once all readers are upgraded, clear `Write` everywhere and keep the
   same deadline. New records use the protected format. During this phase
   roll back only to a reader that understands that format. An outstanding
   legacy offer can still be fetched, redeemed or cancelled.
3. After the deadline, remove `LegacyOfferStorage`. Expire old backups
   according to the deployment's retention policy. An unsealed offer
   record contains the full grant and needs equivalent access controls.

For subsequent key rotation, first deploy the new key as a secondary on
every replica, then make it primary. Retain the previous key until the
last code it protected has expired. When deriving keys from nonce keys,
use the longer of the offer/code and nonce retention windows. Custom
stores persist opaque lookup keys as supplied. A protected offer key uses
49 ASCII characters, including the `offer:` prefix. Widen any column or
validator limited to a 43-character bearer reference. Tools addressing records
directly can use `issuer.CredentialOfferStoreKey(reference)`.

### Wallet Provider after v0.93.0

Apply sqlstore migration 0016. Check the current status-list base URI and
period against every existing replica and sweep job before startup. The
first updated provider records the period. Subsequent providers check it
at startup. Use `walletprovider.NewContext` to set a startup deadline.

Production deployments must share durable stores for registered instances,
instance keys, and status indices. The provider refuses known in-memory
stores even with `UnsealedStores`. Existing custom stores can keep their
current interfaces. Implement `walletprovider.StatusListPeriodStore` on
the status index store, or provide `Dependencies.StatusListPeriods` backed by
shared storage. sqlstore supplies the binding. Roll out the updated provider
to all endpoints before relying on its shared revocation rules.

## v0.91.2 → v0.92.0

### sqlstore after v0.19.1

The sqlstore module and passport-vdc example now use FAPIgo sqlstore v0.13.1.
Set the FAPIgo store’s `Options.Schema` on every PostgreSQL Authorization
Server and resource server handle for the tenant. The empty value uses the backend
login’s default schema. Carry the tenant setting into migration, sealing and
sweep jobs as well. [FAPIgo v0.13.1 release](https://github.com/IDFoundry/FAPIgo/releases/tag/sqlstore/v0.13.1)

Deploy migration 0015 before using the updated stores. On PostgreSQL,
set `Options.Schema` to the tenant’s existing schema and retain the
database or backend-role isolation described in the deployment guide.

If you use `BindRecords`, enroll the tenant marker first. Verify the database,
schema and record ownership against the tenant inventory, then run `Migrate`
with that tenant’s `Sealer` and `SealContext` on a direct connection.
`BindRecords` authenticates the marker in every batch. Run `CheckRecords`
after binding and reconcile unreadable rows before disabling
`ReadWithoutSealContext`. When rotating keys, run `Migrate` with the new
primary and previous keys to refresh the marker before retiring the old key.

## OID4VCWallet 0.46.0 → 0.47.0

Built from OID4VCgo v0.95.0 (see the v0.91.0 entry below, whose
FAPIgo client changes reach the mobile libraries); the gomobile ABI is
still 16.

### Readers can declare which elements they retain (Swift, Kotlin)

A proximity reader request used to declare `IntentToRetain` false for
every element, with no way to say otherwise. A reader that keeps data
can now declare it per element, and the holder sees each flag before
consent.

- **What to change:** nothing, for a reader that keeps nothing: a
  request built from element names still declares every flag false. A
  reader that retains data must now say so: on iOS, build the
  `DocumentRequest` with `init(docType:intentToRetain:)`, mapping each
  namespace to its identifiers and their flags; on Android, pass a
  `DocumentRequestWithRetention` (namespace to identifier to flag).
- **Kotlin:** `ProximityReader.start` and `startFromNfc` now take
  `List<RequestedDocument>`, which both `DocumentRequest` and
  `DocumentRequestWithRetention` implement. Source passing a
  `List<DocumentRequest>` still compiles, but code compiled against
  0.46.0 must be rebuilt.
- **ABI:** `Request`'s `elementsJSON` takes, per namespace, either the
  list of identifiers or a map of identifiers to flags (additive within
  ABI 16).

### Oversized credential identifier grants end the issuance

A token response may grant at most 16 distinct credential identifiers
per credential configuration and 32 in total, in both grant flows. A
larger grant now ends the issuance before any credential request.

- **What to change:** nothing, unless an issuer you use grants more;
  then start a new issuance with a smaller grant.

### In-person engagements advertise extended request support (Swift, Kotlin)

The DeviceEngagement a proximity presentation shows (QR code, NFC) is
now version `"1.1"`, with an empty OriginInfos and the
ExtendedRequestSupport capability (ISO/IEC 18013-5 second edition,
draft §9.1). A reader that reads it may send second-edition request
information: use cases and purpose hints for the request, and, per
document, alternative data elements and accepted issuers.
`MdocPresentation.Document.requestInfo` now carries the latter, as
`ProximityPresentation.DocumentRequestInfo`, or nil when the reader
sent none.

- **What to change:** nothing to keep working. To show a reader's
  alternatives or accepted issuers on the consent screen, read
  `requestInfo`. The holder still answers only the elements the
  request names; it can't answer with an alternative.
- **Kotlin:** `MdocPresentation.Document` has a new constructor
  parameter, `requestInfo`, defaulted to null, so source that builds
  one (in tests, say) still compiles, but code compiled against 0.46.0
  must be rebuilt.
- **Readers:** a reader that implements only the first edition, and
  refuses an engagement whose version isn't `"1.0"`, would refuse
  these. Test against the readers your users meet.

## v0.90.0 → v0.91.0

### FAPIgo v0.88.0 and fapigo/sqlstore v0.13.0

OID4VCgo now requires FAPIgo v0.88.0 and fapigo/sqlstore v0.13.0; see
FAPIgo's UPGRADING.md, sections v0.82.4 to v0.88.0, and sqlstore
v0.11.1 to v0.13.0. OID4VCgo's own API is unchanged. What a deployment
must plan for or can now see refused:

- **Every refresh token an Authorization Server issued before the
  upgrade stops working** (FAPIgo v0.85.0: codes, refresh tokens and
  `auth_req_id`s are now stored under digests that cover the issuer,
  and there is no migration). A Wallet's next refresh of a Credential
  gets `invalid_grant`: walletflow forgets the refresh grant and
  returns `ErrReissueRequired`, so the holder needs a new Credential
  Offer. Plan the deploy for it: tell your Wallets' users, or be ready
  to offer the Credentials again. Authorization codes in flight at the
  moment of deploy fail once; access tokens already issued run out
  their lifetime as usual. OID4VCgo's own pre-authorized code and
  deferred transaction records are unaffected.
- **A DPoP proof is accepted only for the URL that received it**
  (v0.88.0). An Authorization Server with `Config.MTLSEndpoints` whose
  Wallets send DPoP proofs to the alias URLs must wrap the alias
  listener in `server.WithEndpointRoute(server.MTLSEndpointAlias, …)`;
  without it those requests get 400 `invalid_dpop_proof`. A Credential
  Issuer whose resource verifier lists the same paths under several
  origins must mark each listener's origin
  (`resource.WithResourceOrigin`). A single origin, as OID4VCgo's own
  setups use, needs nothing.
- **Repeated or case-varied member names** are now refused in request
  objects, client assertions, DPoP proofs and attestation PoPs, and in
  JWT access tokens at the Credential Endpoint (v0.87.0), as v0.82.3
  already did for JOSE headers.
- **Production assurance** caps a client assertion's lifetime at five
  minutes (v0.82.4); fapigo/sqlstore refuses a `ClientCacheTTL` over a
  minute (v0.11.1).
- **Go code:** a client with `Algorithms.UserInfo` accepts only signed
  UserInfo (`Config.RequireSignedUserInfo` is removed, v0.83.0), and
  an issuer key source bound to another issuer is refused at
  construction (v0.86.0).

## v0.88.0 → v0.89.0

### FAPIgo v0.82.3 and fapigo/sqlstore v0.11.0: stricter peers

OID4VCgo now requires FAPIgo v0.82.3 and fapigo/sqlstore v0.11.0; see
FAPIgo's UPGRADING.md, sections v0.79.0 to v0.82.3. OID4VCgo's own API
is unchanged. What can now be refused:

- **A Wallet's DPoP proofs and Client Attestations**, at an
  Authorization Server and Credential Issuer built on FAPIgo, when its
  EC keys' `x` or `y` aren't the curve's full size (a leading zero
  octet dropped), or a JOSE header or attestation repeats a member
  name or spells two names differing only in case. A Wallet dropping
  leading zeros fails for about one key in 128, one repeating members
  every time: the Wallet must be fixed.
- **An Authorization Server's ambiguous responses**, at a Wallet built
  on `wallet` or `walletflow`: a token or pushed authorization response
  that repeats a member, spells one the client reads in another case,
  or has anything after its JSON object fails with
  `client.ErrorInvalidResponse`.
- **A Credential Endpoint request whose path isn't in normal form**
  (a dot segment, or a percent-encoded unreserved character) is
  refused with 400 `invalid_request` by `issuer`'s resource checks.
- **Claims a custom `AccessTokenIssuer`, or an extension with
  `ReturnInTokenClaims`, names as a case variant of a reserved claim**
  (`Sub`, `Nonce`) are refused; rename them.
- **A client assertion whose `aud` is an endpoint URL** rather than the
  issuer identifier is refused at revocation and refresh.
- **`server.InteractionNeeded`** now answers only a `prompt=none`
  request; end a consent page the user abandoned with `DenyLocally`.
- **A `storage.GrantStore` of your own** must keep a refresh token
  revoked before it's stored revoked; fapigo/sqlstore v0.10.0 and later
  do.
- **Go code** comparing `fapi.Secret` values with `==` no longer
  compiles; an `extension.Definition` both `Sensitive` and
  `ReturnInTokenClaims` is refused by `extension.NewRegistry`.

The CIBA changes apply only to a deployment serving CIBA itself.

### Limit each Wallet Provider instance's requests (`walletprovider`)

The new `walletprovider.Config.InstanceLimit` limits each instance's
signed requests (Wallet and Key Attestations), keyed on the instance
whose registration key signed them. A limit in front of `Handler` can
key only on the client's address, or on the signed request's `sub`,
which nothing has verified there, so anyone can name another instance.
Each signed request consumes a challenge and writes the instance's
record, and `Suspend`, `Resume` and `Revoke` retry for up to 10
seconds against its traffic.

**What to change:** set it, alongside the per-client limit in front of
the service. `VerifyRequest` calls it once the signature has verified
and before anything is written; return
`walletprovider.RateLimited(retryAfter)` to refuse:

```go
cfg.InstanceLimit = func(ctx context.Context, req walletprovider.InstanceRequest) error {
	if !limiter.Allow(req.InstanceID) {
		return walletprovider.RateLimited(time.Second)
	}
	return nil
}
```

`Handler` answers the refusal HTTP 429 `rate_limited`
(`walletprovider.CodeRateLimited`), with `Retry-After` when the delay
is positive, and nothing is written, the request's challenge included.
A `walletprovider.Client`'s refusal matches `ErrRateLimited`;
`walletflow` keeps the refresh grant and instance key, and the Swift
and Kotlin libraries' `HttpWalletProvider` reports a 429 as
unavailable, as before. Unset, nothing is limited.

## v0.87.0 → v0.88.0

### Run the Wallet Provider's `FinishTransitions` hourly

`walletprovider.Provider.FinishTransitions(ctx)` finishes every
pending suspension and revocation. It sets the keys' statuses of each
suspended or revoked instance whose `KeyStatusesFor` isn't its
`State`, and reads back those of each one last seen within
`MaxAttestationTTL` and an hour, setting them again where any reads
otherwise. A `Resume` racing a `Suspend`, its `VALID` writes landing
after the suspension's and its process dying before it set them
`SUSPENDED` again, leaves the instance suspended with
`KeyStatusesFor` `suspended` and statuses `VALID`: neither its
requests nor `RevokeWhere` finish it, and its attestations from before
the suspension read `VALID` until they expire. Run it from a periodic
job, hourly or more often, alongside or in place of a `RevokeWhere`
run for revoked instances. Its error is a
`*walletprovider.FinishTransitionsError` naming each instance it
failed to finish; the next run tries them again.

### Issue only the claims a token authorizes (`issuer`)

The new `Issuer.NarrowToAuthorizedClaims` keeps, of the claims
`Prepare` built, those `CredentialRequest.AuthorizedClaims` asks for
(the `claims` of the token's `openid_credential` authorization detail,
OpenID4VCI 1.0 §5.1.1), an SD-JWT VC's `iat`, and those the
configuration's `credential_metadata` or `TypeMetadata` marks
mandatory. The Issuer issues whatever `Prepare` sets, so a `Prepare`
that fills the claims from the whole dataset, as the passport-vdc
issuer's and `cmd/conformance-issuer`'s did, issues every claim
whatever the token authorizes.

**What to change:** end `Prepare` with it:

```go
req.SDJWTClaims, req.MdocClaims, err = iss.NarrowToAuthorizedClaims(
	req.ResolvedConfigurationID, req.AuthorizedClaims, req.SDJWTClaims, req.MdocClaims)
```

A `DeferredTransactionRecord` doesn't keep the authorized claims: keep
`req.AuthorizedClaims` with the business process `Deferral.Reference`
names, and narrow the `DeferredIssuance`'s claims the same way in
`Resolve`. It keeps an SD-JWT VC's top-level members whole: where a
path names a claim within one (`["address", "locality"]`), build that
member's value yourself. An mdoc it leaves with no data element is
refused with `credential_request_denied`. A token naming no claims
leaves the claims as they were.

## OID4VCWallet 0.43.0 → 0.44.0

Built from OID4VCgo v0.87.0 (see its entry below, whose wallet
changes reach the mobile libraries); the gomobile ABI is still 16.

### Bound a status list's age outside development (Swift, Kotlin)

Outside `development`, a `Wallet` with issuer roots (`issuers.roots`,
`issuers.rootsByVCT` or the mdoc ones) and a `ProximityReader` with
`statusCheck` `.check` (`StatusCheck.CHECK`) need the new
`status.maxAgeSeconds` (`status_max_age_seconds`): how long ago a status
or identifier list `checkStatus` accepts may have been signed. Without
it, the constructor throws `invalidInput`. Set it above the longest
interval your issuers sign their lists at, `86_400` (a day) for issuers
that sign them at least daily: a list from before a revocation, served
again by whoever can serve bytes at its URI, is then refused once it's
that old, rather than accepted until its `exp`, which an issuer may put
months ahead. A list older fails the check: `checkStatus` throws, and a
reader session fails. Where your issuers' lists expire soon after
they're signed, set `status.anyAge` (`status_any_age`) instead, which
accepts a list of any age; setting both, or a bound over a year, is
`invalidInput`. `status.cacheMaxAgeSeconds`, how long a list fetched is
used before it's asked for again, is a separate setting and unchanged.

### `refreshCRLs` reads at most 1 MiB of a list (Swift, Kotlin)

`Wallet.refreshCRLs()` and `ProximityReader.refreshCRLs()` now refuse
a distribution point's answer larger than 1 MiB, rather than 8 MiB:
that point's outcome is failed, and the list held for its CA, if any,
is kept until its nextUpdate. An IACA's list is a few kilobytes. Where
a CA's lists are larger, fetch them yourself and hand them over with
`setCRLs`, or as `revocation.crls` at launch, which have no such
bound.

## v0.86.0 → v0.87.0

### A wallet's stores must seal their records outside Development (walletflow, sqlstore)

Outside `Development`, `walletflow.New` refuses a `Credentials`,
`Deferred`, `Grants` or `Authorizations` store that doesn't implement
`sealing.Store` with `SealsRecords` true, as the issuer and the Wallet
Provider refuse theirs under production, whether the wallet receives
credentials or only presents them. They hold the holder's credentials,
the access tokens of pending deferred credentials, refresh tokens, and
the Credential Offers and PKCE verifiers of authorizations in
progress: a copy of an unsealed database reveals the credentials, and
any token not bound to a key outside it, a Bearer access token say.
The error names the store and `Config.UnsealedStores`. walletflow's
memory stores, the defaults, keep nothing at rest and are still taken.

With `sqlstore`, give the DB a Sealer (`sqlstore.Options{Sealer:
sealer}`, `sealer` from `sealing.AESGCMSealer` with a 32-byte key kept
outside the database) and upgrade to sqlstore v0.17.0, whose wallet
stores declare it: an earlier release's are refused, Sealer or not. A
DB with a Sealer can't read records written without one, and a
wallet's never expire: to seal them, list each store's records from
the DB without the Sealer and put them into one with it, over empty
tables in another schema or file. A store of your own implements
`SealsRecords`.

The new `Config.UnsealedStores` accepts the stores unsealed: set it
only where something else protects the records at rest as sealing
would, as a phone's data protection does. The mobile package sets it
for the app's `CredentialStore`, so the Swift and Kotlin libraries
need no change.

### Production bounds three more lifetimes (`issuer`)

Under `AssuranceProduction`, `issuer.New` now refuses:
- with `Dependencies.AccessTokens` set, a `Limits.AccessTokenLifetime`
  over `issuer.MaxProductionAccessTokenLifetime`, 10 minutes. An access
  token `ExchangePreAuthorizedCode` mints through it names no grant,
  so revoking the grant (fapigo's `server.Server.RevokeGrant`, or the
  Wallet revoking its refresh token) left it usable for as long as it
  was set to live. There's no opt-out: for longer-lived tokens, redeem
  codes with `RedeemPreAuthorizedCode` (under
  `VerifiedPreAuthorizedCode`) and issue each token with
  `server.Server.IssueAccessToken` under the grant's `GrantID`, so
  that revoking the grant ends it. Under `AnonymousPreAuthorizedCode`
  the Wallet gets no refresh token, so it also has to collect a
  deferred credential within that time;
- with `CredentialOfferEndpoint` set, a
  `Limits.CredentialOfferLifetime` over
  `issuer.MaxProductionCredentialOfferLifetime`, a week: the longest a
  pre-authorized code lives (`MaxProductionPreAuthorizedLifetime`).
  Send an offer for the authorization code grant that must stay usable
  longer by value;
- with `Endpoints.DeferredCredential` set, a
  `Limits.DeferredTransactionLifetime` over
  `issuer.MaxProductionDeferredTransactionLifetime`, 30 days. Where a
  review takes longer, deny the transaction and issue with a new
  Credential Offer once it's done.

**What to change:** lower each to its bound.

### Key attestation signers and proof keys under one anchor are refused (`issuer`)

`issuer.New` now refuses, at every assurance level, an
`X5CAttestationVerifier` whose `Roots`, or under
`AttestationIssuerBoundToAnchor` whose `Anchors`, may anchor the
certificates of an `X5CProofBindingKeyResolver` set as
`Dependencies.ProofBindingKeys`: the two pools both hold a certificate
with one subject, or either is a system pool, which lists none of its
roots. Wallets hold the keys of the certificates that resolver takes,
so under a shared anchor a Wallet's own proof-key certificate could
sign key attestations, claiming any `key_storage` for any key.

**What to change:** give the two roots with no certificate subject in
common, or set `X5CAttestationVerifier.LeafPolicy` to one requiring
what only a Wallet Provider's signing certificates carry (an extended
key usage or a certificate policy), calling
`DefaultAttestationLeafPolicy` first. `DefaultAttestationLeafPolicy`
and `AnyAttestationLeaf` can't tell the two apart, and count as unset.

### `AuditEventLegacyDeferredAuthorization` is removed (`issuer`)

Never recorded since v0.84.0, which deprecated it: drop any reference
to it, such as a case in an `AuditSink`'s switch.

### A DCQL `values` integer beyond ±(2^53 − 1) is refused (`dcql`, `verifier`, `wallet`, `walletflow`, mobile)

A DCQL query read from JSON holds its numbers as float64s, and no
float64 holds every integer beyond ±(2^53 − 1) exactly: a `values`
filter on 9007199254740993 read back as 9007199254740992. A Wallet
reading the Request Object, and `verifier.Transactions` reading the
query back from its store to check the answer, then matched an
integer the Verifier hadn't asked for, and refused the one it had.
`dcql.Query.Validate` now refuses a `values` integer beyond
±(2^53 − 1) (I-JSON, RFC 7493 §2.2), and a float32 one beyond ±2^24,
which encoding/json can write as another integer. So the Verifier's
request builders, `Transactions.Begin` and `VerifyResponse` refuse a
query with one, and a wallet or walletflow refuses a request carrying
one as `invalid_request`.

To filter on such an identifier, have it issued as a string. An mdoc
element holding one can't be filtered on: request it without `values`
and compare the value `VerifyResponse` returns. A request begun before
the upgrade with such a filter fails when it's answered.

### See which of a query's types fall back to `Roots` (`verifier`)

The new `X5CIssuerKeyResolver.FallbackTypes` reports, by credential
query ID, each type a query's `vct_values` name that `RootsByVCT`
doesn't, while `Roots` is set too: a credential of that type is
trusted under `Roots`, so every anchor there may sign one. Where you
set both, run it on your queries at startup or in a test, and name
what it reports in `RootsByVCT` (each of a PID type's `vct` values,
say), or check those types' issuers in `IssuerAuthorized`. It's a
warning only: nothing calls it, and nothing is refused.

### `certrevocation.DefaultCRLMaxBytes` is 1 MiB (`certrevocation`, mobile)

A `Refresher` refuses a CRL larger than its `RefresherConfig.MaxBytes`,
`DefaultCRLMaxBytes` when that's zero: now 1 MiB, rather than 8 MiB.
The bound is also what anyone answering a plain `http` distribution
point can make the process read and parse before the list's signature
is checked, which allocates several dozen times its size: about
360 MiB a fetch at 8 MiB, 45 MiB at 1 MiB. At about 50 bytes a
revocation, 1 MiB holds some 20,000, hundreds of times what an IACA's,
an issuer CA's, a Wallet Provider's CA's or a status list signer's
CA's list holds. A list beyond it is refused (`the response exceeds
1048576 bytes`): a `Refresher` holding no list for its CA, as after a
restart, has that CA's certificates refused with `ErrNoCurrentCRL`,
and one holding an older list does once its nextUpdate passes. For a
CA whose lists are larger, set `MaxBytes` on its `Refresher`. The
mobile libraries' `refreshCRLs` reads at most 1 MiB a list too (see
OID4VCWallet 0.43.0 → 0.44.0 above).

### Bound a status list's age under production (verifier)

Under `AssuranceProduction`, a `verifier.StatusPolicy`
(`TransactionsConfig.Status`, `VerifyResponseRequest.Status`,
`mdocdcapi.VerifyParams.Status`, `proximity.WithStatus`) is refused
unless its `Checker.Options.MaxAge` is set: how long ago a status or
identifier list may have been signed (its iat). A list signed before a
revocation otherwise stays acceptable until its exp, however far ahead
the issuer put it, and anyone who can serve bytes at the list's URI (a
CDN, a mirror, a former owner of the domain) can replay it until then.
Set `MaxAge` above the longest interval your issuers sign their lists
at: 24 hours for issuers that sign them at least daily, as
`statuslist.Publisher` does by default. A list older is refused, so a
bound shorter than that fails the status check of every credential the
issuer's list covers. Where your issuers' lists expire soon after
they're signed, or whoever serves them is trusted not to serve an old
one, set the new `StatusPolicy.AnyListAge` instead, which declines the
bound explicitly. A policy setting both is refused, at every assurance
level; under `AssuranceDevelopment` nothing else changes.

### Bound a status list's age outside Development (walletflow)

The new `walletflow.Config.StatusMaxAge` bounds how long ago a status
list or identifier list `CheckStatus` accepts may have been signed: a
list older, fetched or kept, fails the check with an error. Outside
`Development`, `New` refuses a `Config` that receives credentials
(`IssuerRoots`, `IssuerRootsByVCT`, `MdocIssuerRoots` or
`MdocIssuerRootsByDocType`) without it, unless the new `StatusAnyAge`
declines the bound, for the same reason as the verifier's above. Set it
above the longest interval your issuers sign their lists at: 24 hours
for issuers that sign them at least daily. A `Config` setting both, or
a negative `StatusMaxAge`, is refused in `Development` too. It isn't
`Dependencies.StatusCache`'s `CacheOptions.MaxAge`, which bounds how
long a list fetched is kept before it's fetched again.

## OID4VCWallet 0.42.0 → 0.43.0

Built from OID4VCgo v0.86.0 (see its entry below, whose wallet
changes reach the mobile libraries); the gomobile ABI is still 16.

### Ask before opening a refused request's redirect that isn't https (Swift, Kotlin)

A refused request's `refusalRedirect`, and `takeRefusalRedirect()`,
arrive before the holder has done anything but open the link: the
wallet sends the Verifier its error itself. Ask the holder before
opening one that isn't `https`, which opens another app and can look
like the wallet's next step. The library now refuses the specific system-handler schemes
listed in [the mobile ABI](mobile/ABI.md), along with `http`:
`refusalRedirect` is then nil (null), and `respond` and `decline` fail
with `protocolError` (Kotlin's `protocol`), the presentation answered.

### Name your Verifiers' app schemes (Swift, Kotlin)

The new `presentation.verifierRedirectSchemes` (`verifier_redirect_schemes`)
names the only schemes besides `https` a Verifier's redirect may have:
set it to the schemes of your Verifiers' apps where you know them, or
to `["https"]` (`listOf("https")`). A redirect with another scheme is
then refused as above. Empty, the default, follows any scheme the
library doesn't refuse. A scheme that isn't one, or one never
followed, is `invalidInput`.

### Hold each SD-JWT VC type to its own issuers (Swift, Kotlin)

The new `issuers.rootsByVCT` (`issuer_roots_by_vct`) is walletflow's
`IssuerRootsByVCT` (see v0.86.0 below): each SD-JWT VC type's own
issuers' CAs, by `vct`, in place of `issuers.roots`. Set it where
`issuers.roots` hold several providers' CAs. Outside `development`,
its roots need the `issuer` and `status` revocation choice, and are
kept apart from the other roles' with `issuers.requireEKU`, as
`issuers.roots` are.

### Key stores sweep only the keys they make (Swift, Kotlin)

`KeychainKeyStore` and `AndroidKeystoreKeyStore` list (`keyIDs()`)
and sweep (`deleteKeys(except:)`, which `Wallet.sweepOrphanedKeys`
calls) only the keys whose tag or alias is the store's prefix and a
UUID, as `createKey` makes them. A store whose prefix extends another's
no longer loses its keys to the other's sweep, which on Android failed
instead, with `malformed key ID`, when the longer prefix added a `.`.

Two stores under the same prefix still sweep each other's keys, and on
iOS a store lists its prefix's keys in every Keychain access group the
app can read, with `holderAccessGroup` or without. Give each key
store — each wallet's, each Wallet Provider's registration keys', and
those of apps that share an access group — a prefix where neither
extends another's. A document provider extension's store is its app's
wallet's, and keeps the app's prefix.

### The wallet's and the registration key sweeps refuse each other's stores (Swift, Kotlin)

`HttpWalletProvider.sweepOrphanedRegistrationKeys()` throws, deleting
nothing (`IllegalArgumentException` in Kotlin, `StoreError` in Swift),
when its registration key store's prefix is, covers or falls under the
prefix of the key store of a `Wallet` made with a provider over the
same registry: it would delete that wallet's keys. The other way round,
`Wallet.sweepOrphanedKeys` throws, deleting nothing, for a store whose
prefix is, covers or falls under the prefix of the registration key
store of any `HttpWalletProvider` made over the same registry as the
wallet's own provider, as it did for the default registration prefix:
it would delete the registration key. Keep registration keys under a
prefix of their own, as `registrationKeyStore()` does.

### The Android Wallet Provider's timeout bounds the whole request (Kotlin)

`HttpWalletProvider`'s `timeoutMillis` now bounds each request from
connecting to the last byte of its answer, as the Swift library's
`timeout` does: a request still unanswered then is ended, and fails as
`network`, as a timeout did. It bounded only the connect and each
read, so an answer trickled a byte at a time held the call, and every
Wallet Attestation waiting for a registration under way, as long as
its sender liked.

## v0.85.0 → v0.86.0

### A Verifier's redirect to a system app is refused (wallet, walletflow)

A Verifier's `redirect_uri` (OpenID4VP 1.0 §8.2) that opens a system
handler rather than the Verifier's page or app is now refused, as
`http:` and `javascript:` were: an app's install prompt or store page
(`itms-services`, `itms-apps`, `itms-appss`, `market`,
`ms-appinstaller`, `ms-windows-store`), a call (`tel`, `facetime`,
`facetime-audio`), a message (`sms`, `smsto`, `mms`, `mmsto`,
`mailto`), the settings (`ms-settings`), a Shortcut (`shortcuts`) or a
map (`geo`, `maps`). `wallet.SubmitDirectPostResponse`, `Respond` and
`RespondSelection` return an error wrapping `ErrResponseDelivered`
instead of the redirect. walletflow's `Respond` and `Decline` return
that error, the presentation answered, and a refused request's
`RequestRefusedError.RedirectURI` is empty. A trusted Verifier could
otherwise send the holder from the wallet straight to one of them,
looking like the wallet's next step, on a refusal before the holder
had done anything but open the link. An honest Verifier redirects to
its page or its own app's scheme, which are still followed.

### Follow only the redirect schemes your Verifiers' apps use (wallet, walletflow)

The new `wallet.Config.VerifierRedirectSchemes` and
`walletflow.Config.VerifierRedirectSchemes` name the URI schemes,
besides https, a Verifier's `redirect_uri` may have: the schemes of
the Verifier apps the wallet returns holders to, or `"https"` alone.
A redirect with any other is then refused as one with a scheme the
wallet never follows is (above). Unset, as before, a trusted Verifier
can send the holder to whichever app handles the scheme it names: set
it where you know your Verifiers' apps. `New` refuses a scheme that
isn't one (RFC 3986 §3.1), one the wallet never follows, and, in
walletflow, `Config.RedirectURI`'s. In `wallet`, the `*Wallet` methods
apply it; the package-level `SubmitDirectPostResponse`, `Respond` and
`RespondSelection`, which take no `Config`, don't.

### Hold each SD-JWT VC type to its own issuers (walletflow)

The new `walletflow.Config.IssuerRootsByVCT` gives each SD-JWT VC type
its own trust anchors, as `MdocIssuerRootsByDocType` does for mdocs and
the verifier's `X5CIssuerKeyResolver.RootsByVCT` for presentations: a
received credential whose `vct` it names must chain to that type's
anchors, not to `IssuerRoots`, and with it set, to each of its
`aka_vcts` types' too; `CheckStatus` checks a held one again so, and
its status list's signer under its type's. Where `IssuerRoots` hold
several providers' CAs (a PID provider's and an attestation provider's,
say), any of them can otherwise issue a credential of another's type,
which the wallet stores, shows and offers as that type. Outside
`Development` its pools need `IssuerRevocation` and `StatusRevocation`,
and are kept apart from the other roles', as `IssuerRoots` are. Unset,
nothing changes.

## v0.84.0 → v0.85.0

### FAPIgo v0.78.0: `server.New` checks the attestation status checker's configuration

OID4VCgo now requires FAPIgo v0.78.0; see FAPIgo's UPGRADING.md,
section v0.78.0. With attestation-based client authentication,
`server.New` calls the status checker's `CheckConfiguration`
(`server.ClientAttestationStatusAssurance`) with `Config.Assurance`,
at every level, and doesn't start on its error.

- **`haip.WalletAttestationStatusList`:** under `AssuranceProduction`,
  a server whose checker has a `Fetcher` that may reach loopback or
  private addresses, no `Options.Revocation` or no `Cache` no longer
  starts. A deployment that called `CheckConfiguration` before
  `server.New`, as DEPLOYING.md asked, sees no change, and can drop
  the call.
- **A checker of your own:** under `AssuranceProduction` it must
  implement `CheckConfiguration`, refusing what your production rules
  don't allow. `server.NoClientAttestationStatusCheck{}` needs nothing.
  A wrapper embedding `WalletAttestationStatusList` inherits its check:
  override it if the wrapper fetches some other way.
- **`extension.RARRegistry.ValidateNarrowing`** takes the access
  token's scope as a third argument: code calling it itself passes the
  scope, or nil. A token request whose `authorization_details` is `[]`
  now has the grant's stored details checked, so a grant holding a
  type `Config.RAR` no longer registers is refused with
  `invalid_authorization_details`.

### Refuse a token request leaving out an object its scope still grants (issuer)

The new `issuer.AuthorizationDetailRARDefinition` is
`oid4vci.AuthorizationDetailRARDefinition` with FAPIgo v0.78.0's
`ValidateOmission` hook. A token request (a code exchange, CIBA or a
refresh) that leaves out a granted `openid_credential` object for this
Credential Issuer, with `authorization_details=[]` or by naming only
the grant's other objects, is refused with
`invalid_authorization_details` while the access token keeps the scope
of the object's configuration. The object governs then (OpenID4VCI 1.0
§5.1.2). Without it, the scope alone authorized the configuration by
`credential_configuration_id`, for every claim, whatever claims consent
kept or `credential_identifiers` it minted.

**What to change:** register it in the Authorization Server's
`Config.RAR` in place of `oid4vci.AuthorizationDetailRARDefinition`,
built from the `issuer.Config` you give `issuer.New`. It reads only
`Issuer`, `AuthorizationServers` and the configurations' scopes, so it
can be built before the Authorization Server:

```go
registry, err := extension.NewRARRegistry(8<<10, 6,
	issuer.AuthorizationDetailRARDefinition(issuerConfig, 2, 4<<10))
```

A consent step using `issuer.Issuer.UndetailedScopes` grants no
configuration's scope beside its object, so nothing it grants is
refused. One that does grant both now has a token request leaving the
object out refused, where before the token kept the scope.

## v0.83.0 → v0.84.0

### FAPIgo v0.77.0: a claim may be requested with at most 64 values

OID4VCgo now requires FAPIgo v0.77.1 and fapigo/sqlstore v0.9.1; see
FAPIgo's UPGRADING.md, section v0.77.0. An Authorization Server
(`fapigo/server`) refuses, with `invalid_request` naming the claim, a
PAR or backchannel authentication request whose OIDC `claims`
parameter (OIDC Core §5.5.1) gives one claim, in `id_token` or
`userinfo`, more than 64 `values`. Give a claim at most 64 acceptable
values; real requests give a handful. Before, a large `value` with many
`values` cost the Authorization Server about 3 s of CPU for each
completed authorization. DCQL `values` in a presentation request are
unaffected.

A `storage.GrantRegistry` of your own may now honour the new
`storage.GrantListing.Key`, listing only the subject's unexpired entry
with that key, so a refresh-token issuance no longer reads all of the
subject's grants. A store that ignores it stays correct, only slower;
fapigo/sqlstore v0.9.1 honours it.

### `VerifyResponse` refuses a response after four failed presentations

`VerifyResponse`, and so `Transactions.HandleResponse` and
`HandleDCAPIResponse`, now counts every presentation it discards
because a check of its credential failed: its issuer signature,
validity or digests (`ReasonInvalidCredential`), an issuer chain the
built-in `X5CIssuerKeyResolver` or `X5ChainIssuerKeyResolver` doesn't
verify, or its holder binding (`ReasonHolderBinding`). Once
`MaxFailedPresentationsPerResponse` (4) of a response's presentations
have failed, across its Credential Queries, the response is refused as
`ReasonMalformed` ("4 presentations in one response failed to verify")
at the next presentation, before it is verified. Before, each was
discarded and the rest verified, so a response with more than four
such presentations beside valid ones is now refused instead of
answered by the valid ones. Presentations that verify aren't counted,
nor are ones discarded for not answering their query, for unrequested
claims, or because a trusted issuer is refused (revocation, leaf
policy, `IssuerAuthorized`, `trusted_authorities`). A Wallet's own
credentials don't fail their signatures or holder binding, so an
honest response isn't affected. `MaxFailedIssuerChainsPerResponse` is
unchanged, and still applies alone through `ResponseIssuerChains`
(`mdocdcapi`).

### A credential presented twice is refused before either copy is verified

A response presenting one credential twice for one Credential Query
(or, under `DistinctCredentials`, for two) is now refused at the
second copy, before it is verified, whether or not the first verified.
Before, the response was refused only when a copy of a credential that
verified did; copies that failed were each verified and discarded. The
refusal is the same `ReasonMalformed` error as before.

### A production Verifier requires an SD-JWT VC issuer key resolver that verifies chains

Under `AssuranceProduction`, `VerifyResponse` and `NewTransactions`
(so every Transactions flow, the Digital Credentials API's included)
now refuse a `VerifyResponseRequest.IssuerKeys`
(`TransactionsConfig.Verify.IssuerKeys`) that doesn't verify issuer
certificate chains: one that is neither an
`SDJWTVCIssuerChainResolver` nor a wrapper that `Unwrap`s to one, as
`MdocIssuerKeys` already had to be for mdocs. Such a resolver gives no
`IssuerAnchor`, and an `IssuerChain` that is the credential's
unverified `x5c` header, so neither `IssuerAuthorized` nor
`trusted_authorities` can tell which trusted CA vouched for an issuer.
`AssuranceDevelopment` is unchanged.

Migrate by one of:

- `verifier.X5CIssuerKeyResolver` as `IssuerKeys`, with `RootsByVCT`
  where each type has its own issuers' anchors.
- A resolver of your own that wraps one (caching, logging) implementing
  the new `verifier.SDJWTVCIssuerKeyResolverWrapper`:
  `Unwrap() verifier.SDJWTVCIssuerKeyResolver` returning the wrapped
  `X5CIssuerKeyResolver` or other chain resolver. `VerifyResponse` then
  takes the verified chain and `IssuerAnchor` from it (an
  `X5CIssuerKeyResolver`'s with the credential, so its `RootsByVCT`
  applies), and the system root pool check reaches it too.
- Where issuers' keys are trusted without certificates (from issuer
  metadata's JWKS, or DIDs), set the new
  `VerifyResponseRequest.AllowUnanchoredSDJWTVCIssuers`. `IssuerAnchor`
  is then nil for every SD-JWT VC, so `IssuerAuthorized` must identify
  issuers by other means it trusts: `IssuerAuthorization.Issuer` from a
  resolver that resolves each issuer's keys by its `iss` and says so
  (`IssuerNameBinding`), never `ClaimedIssuer` or `IssuerChain`.

### A state's IACA must name its state on its document signers (`mdoc`, `verifier`, `proximity`, `mdocdcapi`, `wallet`)

An mdoc's document signer certificate was compared with its IACA's
`stateOrProvinceName` only when both carried one. So an IACA scoped to
a state (`C=US, ST=US-CA`) could issue a document signer without a
state, and sign mDLs claiming another state's `issuing_jurisdiction`
(`US-NY`), which was then checked against nothing.

`mdoc.CheckDocumentSigner`, and so every mdoc verification (OpenID4VP,
Annex C, the proximity reader and the wallet's receipt check), now
refuses a path whose IACA names a state or province its document
signer doesn't name alike, as ISO/IEC 18013-5 Annex B has it.
`issuing_jurisdiction` is then held to that state. An IACA without a
state is unaffected.

### Authorize issuers by the anchor that verified them, not by names

No API is removed, but an issuer authorization hook that decides as
the earlier docs said is forgeable where the issuer roots are several
providers'. Any trusted CA can certify a leaf naming another provider's
issuer, so `IssuerAuthorization.Issuer` under
`X5CIssuerKeyResolver.RequireIssuerName` holds only where no other
trusted CA can issue a certificate with that name. And any trusted root
can share another's subject name and copy its key identifier into the
certificates it signs, so the issuer name and authority key identifier
of `IssuerChain`'s last certificate don't tell which root verified it.
This applies to `VerifyResponseRequest.IssuerAuthorized`
(`TransactionsConfig.Verify.IssuerAuthorized`, the org-iso-mdoc path
included), `mdocdcapi.VerifyParams.IssuerAuthorized` and
`proximity.WithIssuerAuthorization`.

A hook that decides by `Issuer`, or by names or key identifiers in
`IssuerChain`, should move to one of:

- `IssuerAuthorization.IssuerAnchor` (new; also
  `VerifiedCredential.IssuerAnchor`, `mdocdcapi.Verified.IssuerAnchor`),
  the DER of the configured root that verified the chain, compared by
  key with the anchors you assign to each type:
  `verifier.AnchorIs(a.IssuerAnchor, pidRoots...)`, or
  `verifier.AnchorHasKeyIdentifier(a.IssuerAnchor, akiValues...)` with
  the values a `trusted_authorities` "aki" query would name. Refuse a
  nil `IssuerAnchor`: the issuer key resolver verified no chain.
- Per-type roots, with no hook: the new `X5CIssuerKeyResolver.RootsByVCT`,
  keyed on the credential's signed `vct`, as `X5ChainIssuerKeyResolver.RootsByDocType`
  (and `proximity.WithIssuerRootsByDocType`) are for mdocs. Under
  `RootsByVCT`, a credential's `aka_vcts` are held to their types'
  anchors too, and `ResolveIssuerChains` refuses, since it isn't given
  the `vct`.

`MdocIssuer.CheckAnchored` is `Check` with the anchor, for a verifier
of its own mdocs. A `Transaction` record now carries the anchor of each
verified credential (`issuer_anchor`); a record from an earlier release
reads with none.

### `StatusIssuers` no longer decides a chained mdoc's status list (`verifier`, `proximity`, `mdocdcapi`)

`StatusPolicy.StatusIssuers` (or `RequireValidStatusFrom`'s, or
`AnyStatusListSigner`) used to accept a Status Issuer's signature on an
mdoc's `status_list` even when the mdoc's issuer chain was known.
ISO/IEC 18013-5 §12.3.6.2 has such a list signed under the CA that
signed the document signer, or by the certificate the MSO names. So a
Status Issuer trusted for SD-JWT VC issuers decided the status of
every trusted IACA's mDLs, a revoked one included.

It now decides an mdoc's `status_list` only where it already decided
its `identifier_list`: for an mdoc verified with no issuer chain whose
MSO names no status `Certificate`. Every other mdoc's lists must be
signed as §12.3.6.2 says.

A deployment whose mdoc issuers delegate their status lists to
another signer has them name it in the MSO's status `Certificate`, or
verifies those mdocs without an issuer chain.

### A `StatusPolicy` refuses a Checker that names the list signer

`verifier.StatusPolicy` now refuses a `Checker` whose `Options` set
`Issuer`, `IssuerKey` or `UnboundSigner`: `CheckStatusDecision`, so
`NewTransactions`, `VerifyResponse`, `mdocdcapi.VerifyParams.Status`
and a proximity reader's `WithStatus`, refuse the configuration at
every assurance level, and `StatusPolicy.Check`, `RequireValidStatus` and
`RequireValidStatusFrom` refuse every check. Before, `Issuer` or
`IssuerKey` set there replaced the binding each check makes between a
status list's signer and the credential's own issuer: an mdoc's list
was no longer held to the CA that signed its document signer (ISO/IEC
18013-5 §12.3.6.2), nor, with `StatusIssuers`, an SD-JWT VC's list to
its issuer or an accepted Status Issuer, so a list signed with the
pinned key decided every credential's status. Drop the fields: the
binding is per credential. A separate Status Issuer is
`StatusPolicy.StatusIssuers`'s to accept.

### Fetch errors no longer quote `credential_offer_uri` or `request_uri`

A failed fetch of a by-reference Credential Offer's
`credential_offer_uri`, or of an OpenID4VP request's `request_uri`,
returned an error quoting it whole, though each serves what it refers
to (a by-reference offer its pre-authorized code) to anyone who reads
the logs. The error now names a placeholder instead, `"(the
credential_offer_uri)"` or `"(the request_uri)"`, in its text and in the
`*url.Error` that `errors.As` finds, whose `Op` and cause are kept:
`errors.Is` and `errors.As` still find a timeout, a refused connection
or `fapihttp.ErrSSRFBlocked`. This applies to
`wallet.Wallet.ResolveCredentialOffer`, `FetchAuthorizationRequest` and
`FetchAuthorizationRequestPost`, and so to `walletflow`'s
`StartIssuance` and `StartPresentation`. A malformed
`openid4vp://` link's parse error likewise names `"(the request
link)"`, and a relative `request_uri` is no longer quoted. Code that
read the URL back out of the error has it from its own input. Errors
from the other endpoints (metadata, nonce, token, credential,
notification, status lists) still quote their URLs, which carry no
secret.

### Under `claim_sets`, a presentation may disclose only its satisfied options' claims (`verifier`, `dcql`)

`VerifyResponse` (and `Transactions`) without `AllowUnrequestedClaims`
took any claim a Credential Query's `claims` named, whichever
`claim_sets` option the presentation satisfied. So a presentation
satisfying "or failing that, a name" could also carry an address
whose `country` failed the other option's `values` filter (`DE`
asked, `FR` sent), and the result kept it.

It now takes only selectively disclosed claims of the options the presentation
satisfies, values filters included, as OpenID4VP 1.0 §6.4.1 has the
Wallet send. Non-selectively disclosable SD-JWT VC claims remain in the
result even when their values fail another option. Check any value used for
a decision. A disclosure outside the satisfied options is refused as
`ReasonUnrequestedClaims`. A presentation that satisfies several
options may carry each one's claims. This library's wallet sends one
option's claims, and is unaffected. With `AllowUnrequestedClaims`,
nothing changes.

`dcql.CredentialQuery` gains `SatisfiedSDJWTVCPresentationPaths` and
`SatisfiedMdocClaimPaths`, which return those claims' paths.

### A DCQL credential query's `meta` is limited to 4 KiB (`dcql`, `wallet`, `walletflow`, mobile)

`dcql.Query.Validate` now refuses a credential query whose `meta` is
over `dcql.MaxMetaBytes` (4096 bytes, as sent). A Wallet refuses such
a presentation request as malformed (`invalid_request`), a Verifier
refuses to build one, and `dcql.NewSDJWTVCMeta` and `NewMdocMeta`
refuse to make one. A real `meta` is far smaller: 64 `vct_values` of 60
bytes each fit. Before, only the request's size bounded it, and a
wallet read it again for every credential it held.

A Wallet's parsed `AuthorizationRequest.Query` now carries each
`dc+sd-jwt` or `mso_mdoc` credential query's `meta` with only
`vct_values` or `doctype_value`; the members a Wallet ignores are
dropped. `walletflow` matches a request's queries together with the
new `wallet.MatchEachCredentialQuery`, and `StartPresentation` and
`StartDCAPIPresentation` now return the context's error when it ends
during matching, rather than a request with no credentials listed.

### A Wallet Provider revocation whose status writes fail is finished later

`walletprovider`'s `Suspend`, `Resume` and `Revoke` store the
instance's state, set its keys' statuses, then record the new
`Instance.KeyStatusesFor`, the state they're all set for. While it
isn't the instance's `State`, the transition is pending, and:
- `RevokeWhere` selects a revoked instance again, finishing its
  revocation with its first reason, and counts it. It no longer stops
  at the first instance it fails to revoke: it goes on, and returns a
  `*walletprovider.RevokeWhereError` naming each failed instance
  (`Failed`, with each one's error), stopping when its context ends,
  listing fails, or after 100 failures. Code that compared its error
  with `==`, or relied on its stopping, uses `errors.As`.
- A request from a suspended or revoked instance (`VerifyRequest`, and
  `WalletAttestation`/`KeyAttestation` called directly) sets its keys'
  statuses before it's refused for its state, as before. A failure is
  logged at error level with the instance's ID.
- `Config.OnRecheckRefused` is now called for an automatic revocation
  or suspension whose transition failed too, before the request fails
  as the provider's own failure: with the instance as stored, its
  `KeyStatusesFor` not its `State`. `Revoke` or `Suspend` it then.

An instance stored before this release has no `KeyStatusesFor`, so a
suspended or revoked one is pending: its next request, or a
`RevokeWhere` run matching it, sets its statuses once more.
`RevokeWhere` counts such revoked instances too.

A custom `walletprovider.InstanceStore` keeps the new
`KeyStatusesFor` field; `walletprovidertest.TestInstanceStoreContract`
checks it. sqlstore's store keeps it in its record with no migration.
A store that dropped it would leave every suspended or revoked
instance pending, its statuses set again at each of its requests and
each `RevokeWhere` run matching it.

### JSON is refused at 131,072 tokens, and answers at their first member out of bounds

Every JSON document OID4VCgo parses from another party (Request
Objects, metadata, credentials, a Verifier's answers, a Wallet
Provider's requests and the rest) is now checked in one pass and
refused at its first token over 131,072, counting values and member
names, with an error wrapping "json: too many tokens". The largest
honest documents measured hold under 11,000 (an issuer's metadata of
100 KB, Google's Android attestation status list of 180 KB, whose
parser is bounded by its entry cap instead); nothing else refused or
accepted changes. A Verifier's own transaction records aren't bounded.

The Verifier refuses an answer where it first goes out of bounds,
before decoding the rest, with the `Reason` its later refusal had:

- `Transactions` refuses a `vp_token` at its first member that isn't
  one of the request's Credential Queries (`ReasonNotAnswered`, "vp_token
  answers a credential query the request doesn't make"), where
  `VerifyResponse` refused it after decoding all of it.
- `ParseDirectPostJWTResponse`, and so `Transactions`, refuses a
  `vp_token` of more than 64 members, or of more than
  `MaxPresentationsPerQuery` presentations for one (`ReasonMalformed`),
  which `VerifyResponse` refused anyway. An error response's
  `vp_token`, if it has one, is held to the same bounds before the
  error is returned.
- `HandleDCAPIResponse` and `HandleMdocDCAPIResponse` refuse data of
  more than 1,024 tokens; an honest one is a `response` string, or an
  `error` and its description.

A Wallet Provider refuses a request body of more than 128 + 64 ×
`Policy.MaxKeys` tokens (768 by default), and a key in it
(`registration_key`, `instance_key`, `keys`) with a member other than
its key type's (`kty`, `crv`, `x`, `y`; `d` is refused as before),
those RFC 7517 §4 registers (`use`, `key_ops`, `alg`, `kid`, `x5u`,
`x5c`, `x5t`, `x5t#S256`) and Web Crypto's `ext`, or with one of those
of another JSON type, as `invalid_request`, as it already refused an
unknown member elsewhere in a body. `walletprovider.Client` and the
Swift and Kotlin `HttpWalletProvider`s send `kty`, `crv`, `x` and `y`
only, unchanged.

### A name bound by URI needs URI name constraints, not DNS ones

Nothing changes in what's accepted, but a deployment that relies on
`dNSName` name constraints to keep the members of a shared trust list
apart is not covered where a check binds a signer by a URI subject
alternative name: `issuer.AttestationIssuerInCertificate`,
`X5CIssuerKeyResolver.RequireIssuerName` (and
`walletflow.Config.RequireIssuerName`) for an https `iss`, the status
list signer named by `statuslist.VerifyOptions.Issuer`,
`wallet.Config.RequireIssuerMetadataName`, and a `registration` JWT's
`iss`. RFC 5280 §4.2.1.10 applies `dNSName` constraints to DNS names
only, and crypto/x509 follows it: a member CA confined to its own
domain can still certify another member's https URI. The earlier docs
named only "an intermediate without name constraints" as the risk.

Where such a trust list is shared, move to one of:

- an anchor-bound mode: `issuer.AttestationIssuerBoundToAnchor` (and
  fapigo's `AttesterIssuerBoundToAnchor`), or, at a Verifier,
  `IssuerAuthorization.IssuerAnchor` or `X5CIssuerKeyResolver.RootsByVCT`;
- `uniformResourceIdentifier` name constraints on each member's CA,
  which confine a URI's host, though not its path;
- `dns:` identifiers, under the `dNSName` constraints, where the check
  takes them (a Key Attestation's or SD-JWT VC's `iss`).

### A signed DC API request is checked for its origin first (`wallet`, `walletflow`)

`wallet.ParseDCAPIRequest` and `ParseDCAPIRequestData`, and so
`walletflow.StartDCAPIPresentation`, now refuse a signed or
multi-signed request whose `expected_origins` doesn't name the calling
origin, or that has none, before checking its signature, chain,
`response_type`, `response_mode` or anything else, and with the same
plain error whatever else is wrong with it. Such a request used to get a
`*RequestRejectedError` (`invalid_request`), and so a
`walletflow.RequestRefusedError` with a `DCAPIResponse` for the page,
when it was signed by a Verifier the wallet trusts but asked for another
response mode, as a redirect-flow Request Object does; and
`ErrUntrustedVerifier` when the wallet didn't trust it. Any page could
tell those apart, and so learn which Verifiers the wallet trusts. A
request from an origin it names is checked as before.

Nothing needs to change, as long as the app fails the platform's call
the same way for every error that isn't a `RequestRefusedError`, as
`StartDCAPIPresentation`'s documentation now asks: the mobile libraries
already do.

### An `openid_credential` object carries at most 256 claims, and is registered 6 deep

`oid4vci.AuthorizationDetailRARDefinition`'s `Validate` now refuses an
object with more than `oid4vci.MaxAuthorizationDetailClaims` (256)
claims descriptions, whatever size the registry allows it, as
`invalid_authorization_details`: at the pushed authorization request,
at the token endpoint, and at the issuer's pre-authorized Token
Endpoint (`RedeemPreAuthorizedCode`, `ExchangePreAuthorizedCode`),
before the code is spent. A credential has far fewer claims, and 256 is the
most a Verifier may ask of one (`dcql.MaxClaimsPerCredential`). A
grant made before this release with more claims in one object no
longer refreshes: FAPIgo refuses it as `invalid_grant`, and the Wallet
starts a new issuance. Its `ValidateGrant` and `ValidateNarrowing` now
compare claims, locations and identifiers in time linear in the
objects' size, deciding as before.

Register the type in a registry 6 deep: an object's `claims` are 5
deep and a claims description's `display` 6, and a shallower registry
refuses them. At the token endpoint of a pre-authorized code, that
refusal comes after `RedeemPreAuthorizedCode` has spent the code, so
the Wallet's offer is lost: check `extension.NewRARRegistry`'s
`maxDepth`. `cmd/conformance-issuer` and the passport-vdc demo now
register it 6 deep, where they registered it 4 deep.

### The preview lists an object or array the Verifier receives empty

`wallet.PreviewedCredential.AlwaysDisclosed` (and walletflow's
`Disclosure.AlwaysDisclosed`) now lists an SD-JWT VC object or array
that reaches the Verifier empty because it holds only decoy digests or
only claims the presentation doesn't send, as it already listed a
literal `{}` or `[]`. The Verifier learns that the claim exists. A
consent screen showing `AlwaysDisclosed` may show more entries; one
inside a Disclosure a selected claim sends is in `DisclosedAlong`, and
a registration's coverage check counts it.

### A nil `*X5CVerifierRoots` or `*NoVerifierTrust` is refused

`wallet.New`, and so `walletflow.New`, now refuses a
`Config.VerifierTrust` that is a nil `*wallet.X5CVerifierRoots` or
`*wallet.NoVerifierTrust`, and `ParseAuthorizationRequest` and
`ParseDCAPIRequest` refuse one as their `VerifierTrust`. Before, it
was accepted and the first signed request panicked. Pass the value, a
non-nil pointer, or no `VerifierTrust` (a nil interface) for a Wallet
that only receives credentials.

### A deferred record with neither marker is refused (`issuer`)

A deferred transaction record with neither `CredentialIdentifier` nor
`RequestedByConfigurationID`, saved by OID4VCgo v0.81.0 and before or
written by a deployment without them, was checked against the access
token granting its credential configuration alone. That let a token
for another dataset of the configuration collect it. v0.83.0 audited
each such poll (`AuditEventLegacyDeferredAuthorization`) and
deprecated the fallback. It's now gone:
- a poll for such a record is refused with `invalid_transaction_id`,
  as for an unknown transaction;
- `DeferredCredentialHandler` calls `Resolve` for none;
- the event is never recorded. The constant stays, deprecated, and
  will be removed.

Before upgrading, check on v0.83.0 that
`AuditEventLegacyDeferredAuthorization` has been silent for a full
`Limits.DeferredTransactionLifetime`. No such record is then left
pending. One still pending when you upgrade can't be collected: its
Wallet asks for the credential again.

A deployment that writes `DeferredTransactionRecord`s itself sets
`CredentialIdentifier` for a request by `credential_identifier`, or
`RequestedByConfigurationID` for one by `credential_configuration_id`,
as `RequestCredential` does.

### A production Digital Credentials API `Transactions` needs a `Scope` (`verifier`)

Under `AssuranceProduction`, `verifier.NewTransactions` refuses a
`TransactionsConfig` without `RequestURIBase` (one that serves the
Digital Credentials API alone, OpenID4VP or org-iso-mdoc) unless it
sets `Scope`.

Every such `Transactions` of one Verifier derived the same scope. So a
lax policy's `HandleDCAPIResponse` could complete a strict policy's
request: the answer was verified under the lax policy's `Verify`,
`Status` and `Accept`, and the strict policy's `Lookup` reported it
done.

Give each policy a `Scope` of its own, the same on every replica. A
transaction begun before the upgrade under the derived scope is
`ErrTransactionUnknown` to the new one, so let those expire first, or
upgrade between requests.

### An org-iso-mdoc `IssuerAuthorized` hook gets a `CredentialQueryID`

On the org-iso-mdoc path (`Transactions.HandleMdocDCAPIResponse`, and
`mdocdcapi.VerifyResponse` and `VerifyResponseDocuments`),
`IssuerAuthorization.CredentialQueryID` was empty. It is now the
`CredentialQueryID` the verified document carries, which `Accept` and
`Status` see: the request's `MdocDCAPIRequest.CredentialQueryID`
(`verifier.MdocDCAPICredentialQueryID` when unset) through
`Transactions`, the document's type through `mdocdcapi` alone. A hook
that told the org-iso-mdoc path apart by an empty ID should test
`Format` and the request instead.

### An mdoc's status is its MSO's alone (`verifier.VerifiedCredential.Format`)

`VerifiedCredential` has a new `Format` field, `"dc+sd-jwt"` or
`"mso_mdoc"`, which `VerifyResponse`, `Transactions`,
`mdocdcapi.Verified.Credential` and `proximity.Verified.Credential`
set. For an `"mso_mdoc"` credential, `StatusListRef` reads the MSO's
status (`MdocStatus`) alone: an mdoc with a namespace named `status`
and no MSO status now has no status, where before every status check
refused it, reading the namespace as an SD-JWT VC `status` claim. A
`VerifiedCredential` built elsewhere, with `Format` empty, is read as
before.

`verifiertest.TestTransactionStoreContract` now checks a store keeps
`Format`. One that stores transactions through `TransactionCodec`, as
sqlstore's does, needs no change: the codec sets it from the
transaction's query.

### An SD-JWT VC holding a number beyond 2^53 − 1 is refused (`sdjwtvc`, `verifier`, `wallet`, `walletflow`)

An SD-JWT VC's claims decode into float64s, and no float64 holds
every integer beyond ±(2^53 − 1) exactly: 9007199254740993 decoded as
9007199254740992. So two values an issuer signed apart, account
numbers say, verified as one, and a DCQL `values` filter for one
matched the other.
- `sdjwtvc.Verify`, and so every verifier, wallet and walletflow check
  of an SD-JWT VC, now refuses an issuer JWT payload or Disclosure
  holding a number beyond ±`sdjwtvc.MaxSafeInteger`, in whatever form:
  an integer, a fraction or an exponent.
- `sdjwtvc.Issue` refuses to sign one.

An issuer whose claims hold such numbers issues them as strings. A
credential issued with one before can't be verified or presented any
more: reissue it.

### A Key Binding JWT's `iat` may be in the future by the clock skew alone

`sdjwtvc.VerifyKeyBindingJWT`, and so `VerifyResponse`, accepted a Key
Binding JWT whose `iat` was up to `MaxKeyBindingAge` in the future (five
minutes, say). The future side is now bounded by `MaxClockSkew`
(`VerifyResponseRequest.MaxClockSkew`, `sdjwtvc.VerifyOptions.MaxClockSkew`,
`KeyBindingCheck.MaxClockSkew`), and never by more than
`MaxKeyBindingAge`, as status and identifier lists already bound a
future `iat`. A Verifier that leaves `MaxClockSkew` zero now refuses a
presentation from a wallet whose clock runs even a second ahead of its
own (`holder_binding`, "key binding JWT iat is too far in the
future"): set it, a minute is typical, as it also widens a
credential's validity window.

### A proximity reader tries each answer in mdoc peripheral server mode (`proximity`, mobile)

In mdoc peripheral server mode a reader connects to whichever device
advertises the holder's service UUID, which is in the clear, and
`ReaderSession.Verify` ended the session on that device's first
answer: junk, or a bare status 20 reported as `ErrDeclined`. A reader
driving its own BLE in that mode should pass answers to the new
`ReaderSession.TryVerify` (or `TryVerifyDocuments`; the mobile
`ProximityReaderSession.TryHandleMessage`, additive within ABI 16): an
answer that doesn't decrypt, or a bare status, is
`ErrResponseRejected` (the `rejected` event) and leaves the session
open. Disconnect from that device, pass over it, and send the same
SessionEstablishment to the next one, within your connect timeout; a
rejected status 20 also wraps `ErrDeclined`, to report if no other
device answers. A holder that hasn't connected goes on advertising, so
once no other device advertises the UUID for a few seconds, the
decline can be reported without waiting out that timeout. `Verify` is
unchanged.

The Swift and Kotlin readers do this themselves, and their holders in
mdoc central client mode now leave a device whose first message Go
rejects and connect to the next, instead of staying with it. A
reader's `declined` state is then reported once no other device
advertises the holder's service for 5 seconds, or, while others do,
once `connectSeconds` (`connect`) ends: up to 60 seconds after the QR
code is scanned, by default.

A holder now refuses a SessionEstablishment whose EReaderKeyBytes is
over `proximity.MaxEReaderKeyBytes` (1,024 bytes) or carries a
COSE_Key parameter other than kty, kid, alg, crv, x and y, and a
negotiated NFC Handover Request over `MaxHandoverRequestBytes` (1,024
bytes) or 16 records: its device key signs both as sent. ISO/IEC
18013-5's Annex D, Multipaz and this package's own readers send far
less.

### Wallet Provider refusals count only at their status, and `evidence_required` retires a refresh grant (`walletprovider`, `walletflow`, mobile)

A `walletprovider.RefusedError` now matches `ErrRegistrationExpired`,
`ErrInstanceKeyExpired` or `ErrInstanceKeyRegistered` only at the
status `Provider.Handler` answers its code with (403, or 409 for
`instance_key_registered`; the new `walletprovider.CodeStatus`):
`walletflow` forgets a refresh grant on these, and the same code in a
redirect or in a proxy's answer in front of the provider isn't the
provider's refusal. The Swift and Kotlin `HttpWalletProvider` drop
such a code, and `instance_revoked`, at any other status, so they no
longer forget their registration on it. A native provider of your own
that marks refusals `[refused:code]` should do the same: the mark
carries no status.

`walletprovider.CodeError` now also names `ErrEvidenceRequired` for
`evidence_required` (`CodeEvidenceRequired`, at 400), and a refresh
whose Wallet Attestation is refused so is `ErrReissueRequired`
(`reissue_required` on mobile), with its grant and instance key
forgotten: the provider deleted its record of the key after
`Config.InstanceKeyRetention`, and a client that can't make fresh
evidence for an existing key, as on Android, can't recover it. Before,
each later refresh failed again as `platform`.
A refresh's Key Attestation refused with `evidence_required` is
returned as is (`platform` on mobile) and keeps the grant: the
provider answers it there for a request that carried no evidence
for the new holder keys, before it looks at the instance key the
refresh's Wallet Attestation has just used.

On Android, `HttpWalletProvider` now refuses, without a request,
holder keys made over no holder challenge it remembers unexpired,
rather than send them with the current challenge, which the provider
used up while refusing them; and it fetches a challenge for a new key
outside the lock its attestations take. Neither platform's
`HttpWalletProvider` is covered by `network.tlsPins`: pin your
provider with `NSPinnedDomains` (iOS) or a network security
configuration's `<pin-set>` (Android), as the "Going to production"
guides now say.

### A credential refreshed or deleted as `Respond` runs is reported as changed (`walletflow`, mobile)

A refresh or a deletion that lands after a presentation's `Respond`
has reserved a credential's copy, and before it loads the copy's
holder key, deletes that key: one in another goroutine, process or
`Wallet` sharing the stores. `Respond` (OpenID4VP, org-iso-mdoc and in
person) now reports it as it does a credential changed before it
reserved the copy: `ErrCredentialChanged` for one refreshed, and
`ErrInvalidSelection` for one deleted (`invalid_selection` on mobile),
where it was the KeyStore's `ErrNotFound` (`not_found`). Nothing is
sent either way: start the presentation again. A holder key missing
from a credential that's still as reserved is still `ErrNotFound`.

### A mobile configuration naming a member twice is refused (mobile)

`NewWallet` and `NewProximityReader` now refuse, as `invalid_input`, a
configuration in which an object, at any depth, names a member twice,
and `RespondDocuments` an answer in `answersJSON` that does. Only the
last of the two counted, so a check of the configuration's text that
reads the first `"development": false` passed one that went on to set
`"development": true`. Like the library's other JSON parsing, they
also refuse text that isn't UTF-8 or escapes a lone surrogate. The
Swift and Kotlin libraries encode their configurations from typed
values, which can't name a member twice: only JSON written or
assembled as text is affected.

### A wallet bounds the deferred credentials pending from an issuer (`walletflow`, mobile)

`StartIssuance` now refuses an offer, and `RefreshCredential` a
refresh, while the issuer has `DefaultMaxPendingDeferredPerIssuer`
(64) deferred credentials pending in the `DeferredStore`, or the
wallet `DefaultMaxPendingDeferred` (256) in all, with an error
wrapping the new `walletflow.ErrTooManyDeferred` (`unavailable` with
the detail `too_many_deferred` on mobile), before anything is sent to
the issuer. Each pending one keeps its holder keys and an access token
until it's polled to an end or abandoned, and an issuer that deferred
every request had the wallet make up to 32 more, with their holder
keys and Key Attestations, for each offer the holder accepted. Nothing
pending or held is lost: poll the pending ones (`Wallet.Deferred`), or
`Abandon` those the issuer won't issue, and its offers are taken
again. In that release a pending one whose access token had expired
(`PendingDeferred.AccessTokenExpiresAt`) did not count: the issuer
won't be polled with it, so it will never be issued. It still stays,
with its keys, until it's abandoned, as before. The new
`Config.MaxPendingDeferredPerIssuer` and
`Config.MaxPendingDeferred` change the bounds; zero keeps the
defaults. The mobile configuration keeps the defaults.

### A Wallet Provider has a production assurance level (`walletprovider`, `androidkey`, `appattest`)

`walletprovider.Config` has a new `Assurance` field, an
`AssuranceLevel` as the issuer and the verifier have. Zero keeps
today's behaviour (`AssuranceDevelopment`). Under the new
`walletprovider.AssuranceProduction`, `New` refuses:

- `walletprovidertest.FakeVerifier`, or a type embedding it, among
  `Dependencies.Evidence`: its evidence is a JSON document anyone can
  write, so a provider built with it registers anyone and attests any
  key, at whatever security level it was set to report.
- `Instances`, `InstanceKeys` and `Challenges` stores that don't seal
  their records (`sealing.Store`), as `RequireSealedStore` does, unless
  the new `Config.UnsealedStores` accepts them, as the issuer's
  `Config.UnsealedStores` does: only where they're as protected as the
  provider's signing key. `RequireSealedStore` refuses them at any
  level, `UnsealedStores` or not.
- An evidence verifier whose `CheckConfiguration`, of the new optional
  `walletprovider.ConfigurationCheck`, refuses the level.
  `appattest.EvidenceVerifier` refuses a `Verifier` with
  `AllowDevelopment`, and `androidkey.EvidenceVerifier` one whose
  `Revocation` is a `StatusSource` with `AllowLoopback`, each wrapping
  its package's `ErrConfig`. `androidkey`'s
  `AllowUncheckedLegacyEvidence` is taken, for an upgrade window. A
  verifier of your own that wraps one of them in a named field hides
  the method: forward it, or embed the wrapped verifier.

Set it in production, with your stores sealed (sqlstore's `DB` with an
`Options.Sealer`). `New` calls `CheckConfiguration` at every level,
with the provider's level; the two verifiers refuse only under
production, so other levels are unchanged.

### A holder takes a reader's kid and alg only as RFC 9052 types them, and short (`proximity`, `walletflow`, mobile)

A holder now refuses a SessionEstablishment whose EReaderKey carries a
kid that isn't a byte string of at most 64 bytes, or an alg that isn't
an integer or a text string of at most 64 bytes: its device key signs
the EReaderKeyBytes as sent, and a reader could put close to 1 KiB of
its own choosing there as a kid, or anything at all as an alg. An
ephemeral key needs neither, and ISO/IEC 18013-5's Annex D, Multipaz
and this package's own readers send neither. Such a message is
refused as one that doesn't decode: `TrySessionEstablishment`
rejects it, and `HandleSessionEstablishment` ends the session.

### Text shown to the holder loses its variation selectors (`walletflow`, `proximity`, mobile)

Text from another party that the holder is shown (an issuer's display
metadata, a reader's names, an error's text) now has every variation
selector dropped, U+FE0F, which asks for an emoji's colour
presentation, among them. Each shows as nothing, so a run of them can
carry text no one sees, or set apart a name that looks the same as
another. An emoji in an issuer's name then shows in its default
presentation. A proximity request whose second-edition information
names a controller ID with a variation selector now stands without
that information (`RequestInfoError`), as one with a format character
already did.

### A logo whose host isn't ASCII in its last label is dropped (`walletflow`, mobile)

`walletflow` now drops a logo URI whose host isn't ASCII in its last
label (or, under `arpa`, in the label before it), as it drops one
naming an IP address or a local name. An image loader maps such a host
(IDNA, UTS #46) before resolving it, and full-width or other
compatibility forms of digits, letters and full stops can spell an IP
address or a local name there: `https://１２７.０.０.１/l.png` loads
from 127.0.0.1. An internationalized name in its A-labels (`xn--…`), as
RFC 3986 §3.2.2 asks a URI to carry it, is judged as before, and so is
one whose last label is ASCII, such as `bücher.example`; an issuer
whose logo URI names a host under an internationalized top-level
domain in its U-labels loses its logo until it writes the A-labels.

The filter judges names only. If your app loads logos with a client
that connects to any address, have it refuse loopback, private and
link-local addresses, as the demo apps' `LogoStore` does: a public name
can resolve to one.

### A status list address that embeds a non-public IPv4 address is refused, however written (`statuslist`)

`statuslist.Fetcher`, which every status and identifier list check
uses, now decodes two more IPv6 forms that embed an IPv4 address, as
FAPIgo's fapihttp does: SIIT's IPv4-translated `::ffff:0:a.b.c.d` and
an ISATAP interface identifier (`…:0:5efe:a.b.c.d` or
`…:200:5efe:a.b.c.d`, under any prefix). A translator or router on the
path delivers such an address to the IPv4 one, so it's refused when
that IPv4 address is: loopback unless `AllowLoopback`, private or
link-local unless `AllowPrivate`. A zone in an IPv6 literal
(`[…%25eth0]`) no longer hides an address from the policy's ranges and
embeddings. A status list served at such an address needs the same
setting as one served at its IPv4 address.

### A Wallet's error code is kept only when a specification defines it (`verifier`)

`Transactions` records a Wallet's error response as the request's
`LastError`, and sends a same-device request's browser back to
`RedirectURI` with its code as `error`. Anyone holding the request's
QR code or link can send one, so the code is now kept as sent only when
RFC 6749 §4.1.2.1, RFC 9101 §7 or OpenID4VP 1.0 §8.5 defines it, and
any other code is recorded and redirected as `unrecognized_error`.
Before, any code that was a plain token of up to 64 characters was
kept, and another was recorded without a code and redirected as
`invalid_request`. A page that reads `error` at its `RedirectURI`, or
`LastError`, sees `unrecognized_error` for those codes. `OnRefused`
still gets an encrypted error response's own code.

### Transactions' Request Objects carry `iat` and `exp` (`verifier`)

The Request Objects `Transactions` serves — `BeginWith`'s, each
`RequestObjectPost`'s and `BeginDCAPI`'s — now carry `iat`, when they
were signed, and `exp`, the request's `ExpiresAt` (RFC 7519). A Wallet
that checks `exp`, as this package's does, refuses a copy served after
the request stopped being answerable. One whose clock runs ahead of
the Verifier's by more than the time the request has left refuses it
too, so keep the Verifier's clock synchronized.
`BuildAuthorizationRequest` and `BuildDCAPIAuthorizationRequest`, which
know no lifetime, are unchanged.

### A Digital Credentials API origin must be one a platform reports (`wallet`, `walletflow`, `mobile`)

`wallet.ParseDCAPIRequest` and `ParseDCAPIRequestData`, and so
`walletflow`'s and the mobile libraries' `StartDCAPIPresentation`, now
refuse a calling origin unless it is a serialized web origin, spelled
as a browser gives a page's (`https://verifier.example`, with no path,
trailing slash, user info, default port or uppercase), or an Android
app's (`android:apk-key-hash:` and the unpadded base64url SHA-256 of
its signing certificate). Anything else, an opaque origin's `null`
included, is refused with a plain error before the request is read:
`walletflow.ErrMalformedRequest`, and `invalid_input` across the
mobile boundary. Before, any non-empty origin was accepted and the
presentations were bound to it as given. Pass the origin exactly as the
platform reports it: Chrome's through Credential Manager, and the
Android library's own for an app, already have this form.

### Claims paths into arrays: the wallet and the verifier agree (`wallet`, `verifier`, `dcql`, `sdjwtvc`)

`sdjwtvc.SelectDisclosuresAt`, which the wallet's `Preview` and
`Respond` use, no longer depends on the order of the paths: a path
selecting a value whole, such as `["degrees"]`, now discloses all of
it even when another path, such as `["degrees", 0, "type"]`, walked
through one of its elements first. Before, that element's other
members were left out, so a wallet showing the holder a consent screen
may now show, and send, those members too: what the query asked for.

`VerifyResponse` now accepts what such a wallet presents in two cases
it refused: that order of paths, as `ReasonUnrequestedClaims`, and an
index into an array whose other elements the rest of the path can't
walk, such as `["c", 1, "p"]` where `c` is `["y", {"p": …}]`, as
`ReasonNotAnswered`. A presentation's index is evaluated over every
disclosed element, and an element of another type is now passed over;
a Wildcard in the query itself still refuses such an array, as
OpenID4VP 1.0 §7.1.1 says.

### A key attestation's keys must be for an algorithm the configuration lists (`issuer`)

`RequestCredential` bound every key a key attestation attests, whatever
its algorithm, though a jwt proof's own key must be for an algorithm
its proof type's `proof_signing_alg_values_supported` lists. It now
refuses, with `invalid_proof`, a key attestation attesting a key for
an algorithm the credential configuration doesn't list for it: in a
jwt proof's `key_attestation` header, one the `jwt` proof type lists,
as for the proof's own key; in an `attestation` proof, one either the
`jwt` or the `attestation` proof type lists, since OpenID4VCI 1.0
lists no algorithms for those keys (the `attestation` proof type's
list is for the attestation's own signature). A key is for the one
algorithm its type takes: ES256 for P-256, ES384 for P-384, ES512 for
P-521 and EdDSA for Ed25519.

A Wallet whose keys are for an algorithm the issuer's metadata lists
is unaffected, as are HAIP Wallets, whose keys are P-256. Where Wallets
attest keys for another algorithm, add it to the proof type's
`ProofSigningAlgValuesSupported` (for keys an `attestation` proof
attests, either proof type's).

### A deferred transaction is held to the configuration as it is when issued (`issuer`)

`IssueDeferredCredential` verified a pending transaction's key
attestations and kid- or x5c-conveyed proof keys again, but not that
its keys still met the credential configuration. A transaction
deferred before the configuration required key attestations, or
raised the levels it accepts, was still issued to keys it now refuses.
It now holds the transaction's keys to the configuration as it is
when it's called, as `RequestCredential` would: each must be for an
algorithm the proof type it arrived under takes, and, where that proof
type now has `key_attestations_required`, be attested by one of the
transaction's key attestations, each asserting a level it accepts for
whichever of `key_storage` and `user_authentication` it constrains.
Keys that arrived by jwt proofs without a key attestation are held to
the `jwt` proof type, which the configuration must still take. A
transaction that doesn't meet them is denied: `IssueDeferredCredential`
returns the new `ErrDeferredProofPolicy`, and the Wallet's next poll
receives `credential_request_denied`.

A configuration that hasn't changed since a transaction was deferred
is unaffected, except for a transaction v0.83.0 or earlier deferred
with a key attestation attesting a key for an algorithm the
configuration doesn't list, which the entry above refuses at the
Credential Endpoint: it is denied too. Tightening a proof type now
reaches the transactions already pending: issue those that should
still be issued under the old configuration before deploying the new
one.

### A production issuer refuses a nonce key that isn't random (`issuer`)

Under `AssuranceProduction`, `issuer.New` now refuses a
`Dependencies.NonceKeys` key with fewer than four distinct byte
values, or that repeats a pattern shorter than half its length: a key
left as zero bytes, a repeated character, or a word or phrase repeated
to `MinNonceKeyBytes`. Whoever guesses the key makes c_nonces the
issuer accepts. Random bytes, and hex or base64 text of random bytes,
pass (a random key is refused with a probability below 2^-67).
`AssuranceDevelopment` is unchanged.

Replace a refused key with a random one, from `openssl rand 32` say.
The two-phase rotation DEPLOYING.md describes keeps the old key beside
the new one, which `New` now refuses: deploy the new key alone. The
c_nonces issued under the old key are then refused with
`invalid_nonce`, and Wallets fetch new ones.

## v0.82.0 → v0.83.0

### A production issuer treats a deferred transaction without `ExpiresAt` as lapsed

Under `AssuranceProduction`, `RequestDeferredCredential`,
`IssueDeferredCredential` and `DenyDeferredCredential` now answer a
`DeferredTransactionRecord` with a zero `ExpiresAt` as lapsed
(`invalid_transaction_id` to the Wallet, `ErrDeferredTransactionResolved`
to the caller). `RequestCredential` has always set it, so only a
record a deployment wrote itself, or one migrated from a store that
didn't keep it, is affected. Set `ExpiresAt` on such records. Under
`AssuranceDevelopment` a zero `ExpiresAt` still never lapses.

### The legacy deferred-transaction check is audited, and deprecated

A deferred record with neither `CredentialIdentifier` nor
`RequestedByConfigurationID` (saved by v0.81.0 and before, or written
by a deployment without them) is still released to any token granting
its credential configuration. Each such poll now records an
`AuditEventLegacyDeferredAuthorization`: a success when the token
grants the configuration, a failure when it doesn't. An `AuditSink`
that switches over `AuditEventType` should handle the new value. Once
none has been recorded for a full `Limits.DeferredTransactionLifetime`,
none of those records is pending. This fallback will be removed in a
later release, after which such records are refused; a deployment
creating records itself should set one of the two fields.

### `androidkey.EvidenceVerifier` logs what `AllowUncheckedLegacyEvidence` lets through

Each instance or instance key `AllowUncheckedLegacyEvidence` accepts
without judging it in full (no Facts kept, or Facts without validity
periods) is now logged at `slog.LevelWarn` to the new
`EvidenceVerifier.Logger` (nil means `slog.Default()`), naming the
instance and, for an instance key, its thumbprint. Turn the option
off once none is logged.

## v0.81.0 → v0.82.0

### FAPIgo v0.76.0: an attester's `x5c` must be one path, in order

OID4VCgo now requires FAPIgo v0.76.0; see its UPGRADING.md, section
v0.76.0. A Wallet Attestation whose `x5c` lists its certificates out
of order, repeats a subject or a public key, or ends with more than two
copies of one CA is refused with `invalid_client` at PAR, the Token
Endpoint and the attested pre-authorized code exchange
(`server.X5CAttesterChain`). Wallets must send `x5c` leaf first, each
certificate followed by the one that certifies it, as RFC 7515 §4.1.6
and HAIP 1.0 require; a CA cross-certified to two anchors may be sent as
the last two. Before, an unauthenticated caller could send CA
certificates that certify each other and cost the Authorization Server
about 60 ms of CPU per request. FAPIgo still checks an ordered chain
from the leaf up before its anchor, with keys on any curve, so one of
10 P-521 certificates still costs about 20 ms per request: keep PAR and
the Token Endpoint behind a rate limit.

### A Credential Issuer refuses an access token issued for another

An `issuer.Issuer` now refuses an access token whose audience doesn't
name its `Config.Issuer`, as 401 `invalid_token`.
`issuer/fapiresource` reports every token's audience
(`AuthorizedRequest.Audience`). An `AuthorizedRequest` built by your
own verifier must report it too: under `AssuranceProduction`, one with
`Audience` nil is refused with a plain error (a 500) by
`RequestCredential`, `RequestDeferredCredential`, `RequestNotification`
and `IssueNotificationID`. Outside production a nil `Audience` still
isn't checked, and that verifier must accept only tokens issued for
this Credential Issuer itself.

Nothing changes where the Credential Issuer shares its Authorization
Server's identifier and is that Authorization Server's only Credential
Issuer (`cmd/conformance-issuer` and the passport-vdc demo). One that
shares the identifier of an Authorization Server serving others still
takes every token that Authorization Server issues without a resource,
from any of their grants: see below. Otherwise the Authorization
Server's tokens are addressed to itself unless restricted to a
resource, and are now refused. Either:

- restrict them to the Credential Issuer: list `Config.Issuer` in the
  Authorization Server's `server.Config.Resources`, and pass
  `RedeemedPreAuthorizedCode`'s new `Resource` as
  `server.IssueAccessTokenRequest.Resources` (and the
  `IssueRefreshTokenRequest`'s) when you issue a pre-authorized
  code's token; wallets ask for the authorization code flow's tokens
  with it as their `resource`. Set `serverresource.Options.Resource`
  to `Config.Issuer` too, one resource verifier per Credential Issuer;
  or
- when the Authorization Server issues tokens for this Credential
  Issuer alone, list its identifier in the new
  `issuer.Config.AcceptedAccessTokenAudiences`, and in
  `Config.AuthorizationServers`: `New` refuses an accepted audience
  that isn't one of them. Never do so for one serving several
  Credential Issuers: each would then take another's token for its
  own, and issue its own holder's Credential for that token's subject.

With several Credential Issuers on one Authorization Server, the
Wallet's `resource` chooses which of them a token is for, so also:

- have each Credential Issuer's consent step grant only that issuer:
  set `GrantedAuthorization.Resources` from the new
  `Issuer.AuthorizationResources(InteractionRequest.Resources)`, and
  `server.Deny` the request when it returns an error
  (`issuer.ErrResourceNotThisIssuer`). Left nil, a request for one
  Credential Issuer's offer that names another as its `resource` gets a
  token for the other, under the subject this one's consent step signed
  in. See the recipe in `issuer/authorization_server.go`;
- at the pre-authorized Token Endpoint, pass the request's `resource`
  parameters (`server.TokenEndpointRequest.Resources()`) as the new
  `ExchangePreAuthorizedCodeRequest.Resources`, which refuses any but
  `Config.Issuer` with 400 `invalid_target` (RFC 8707 §2) before the
  code is consumed, and issue the token with
  `RedeemedPreAuthorizedCode.Resource` alone, and its refresh token
  too (`IssueRefreshTokenRequest.Resources`). Never pass the request's
  own resources as `IssueAccessTokenRequest.Resources`: the token would
  then be good at the Credential Issuers they name too;
- give the Authorization Server an identifier none of them has,
  listed in each one's `Config.AuthorizationServers`. A Credential
  Issuer sharing it takes every token the Authorization Server issues
  without a resource for its own: one refreshed from a refresh token
  issued without `Resources`, say, from another Credential Issuer's
  grant. If one must keep sharing it, confine every wallet client to
  the Credential Issuers with FAPIgo's `AllowedResources`
  (`storage.RegisteredClientConfig`, and
  `server.Config.AutomaticRegistration`), listing each: the
  Authorization Server then issues no token addressed to itself, and
  refuses with `invalid_target` a request naming no resource, so that
  Credential Issuer's Wallets must name it too. `issuer.New` can't
  tell an Authorization Server serving others, so it refuses neither
  setup.

`cmd/conformance-issuer`, the passport-vdc demo and `walletflowtest` now
list their Credential Issuer in `server.Config.Resources`, which turns
on resource indicators at their Authorization Server: a Wallet naming
any other `resource`, at PAR or the Token Endpoint, gets
`invalid_target` where the parameter used to be ignored. A deployment
that copies their wiring does the same. Wallets built on `walletflow`
name the offer's Credential Issuer, which is accepted.

What Wallets and existing grants see:

- a Wallet that names no `resource` in its authorization request (the
  Multipaz 0.102.0 client, for one) is denied, with `access_denied`,
  by the consent step of a Credential Issuer whose Authorization
  Server has an identifier of its own and isn't listed in its
  `AcceptedAccessTokenAudiences`. OpenID4VCI 1.0 §5.1.2 has it name
  the Credential Issuer;
- a pre-authorized Token Request naming the Credential Issuer's
  identifier spelled another way (a trailing slash, an upper-case host,
  an explicit default port) is refused with `invalid_target`:
  resources are compared exactly;
- grants made before the upgrade carry no resource, so their refresh
  tokens refresh into tokens addressed to the Authorization Server.
  Where it has an identifier of its own, a Credential Issuer not
  listing it in `AcceptedAccessTokenAudiences` now refuses those with
  `invalid_token`, and the Wallet must authorize again; revoke such grants to have it learn so at the Token Endpoint.
  Where a Credential Issuer shares the identifier of an Authorization
  Server serving others, end them before the upgrade serves anyone:
  `AllowedResources` refuses their refresh with `invalid_target`, or
  revoke them. See `issuer/authorization_server.go`'s "Refreshing
  credentials".

### `issuer.NewError` answers token errors with 401 and 403

`issuer.NewError(issuer.ErrorInvalidToken, …)` now answers 401, and
`NewError(issuer.ErrorInsufficientScope, …)` 403, as RFC 6750 §3.1 has
them, each with its `WWW-Authenticate` challenges; both answered 400
before. Every other code still answers 400.

### A custom DeferredTransactionStore persists RequestedByConfigurationID

`DeferredTransactionRecord` has a new field,
`RequestedByConfigurationID`, which marks a transaction deferred from
a request by `credential_configuration_id`. `RequestDeferredCredential`
then releases it only to a token the Credential Endpoint would accept
that request from. A store that saves the whole record (the in-memory
store, `sqlstore`) needs nothing. A store that maps fields one by one
must persist it too, in `Update` as well as `Create`: a record read
back without it is checked as one saved before it existed, against the
configuration alone. `issuertest.TestDeferredTransactionStoreContract`
now checks that `Update` keeps it, and `CredentialIdentifier`.

During a rolling upgrade, the old check still applies to transactions
deferred before the upgrade, until they expire, and to any transaction
a v0.81.0 replica updates (its `Update` writes the record back without
the marker). Finish the rollout before relying on it, or drain
pending deferred transactions first.

### Role separation of mdocs under `IssuerRoots` (`walletflow`, `credential/mdoc`)

With `MdocIssuerRoots` unset, mdocs are received under `IssuerRoots`
and checked with `MdocIssuerLeafPolicy`. Outside development,
`walletflow.New` now holds that pair to role separation too, beside
`IssuerRoots` with `IssuerLeafPolicy`, and
`mdoc.LenientDocumentSignerPolicy` no longer counts as a policy that
tells roles apart. A `Config` whose `IssuerRoots` (for mdocs) or
`MdocIssuerRoots` may share a trust anchor with another role's pool,
with an opt-out or `mdoc.LenientDocumentSignerPolicy` as its mdoc
policy, is refused with the existing "may share a trust anchor"
error: separate the pools, set `MdocIssuerRoots`, or require the
document signer's extended key usage
(`mdoc.DefaultDocumentSignerPolicy`).

### Held SD-JWT VCs re-checked with the default issuer check (`walletflow`, mobile)

`CheckStatus` now re-checks a held SD-JWT VC's issuer chain with the
policy receipt applies (`wallet.IssuerLeafPolicyFor`): with no
`IssuerLeafPolicy` (`issuer_require_eku` in the mobile configuration),
v0.81.0's default issuer check. A credential received before v0.81.0,
or under `verifier.AnyIssuerLeaf`, whose issuer certificate that check
refuses becomes `invalid` with reason `issuer_untrusted`. Set
`IssuerLeafPolicy: verifier.AnyIssuerLeaf` to keep such credentials,
for `IssuerRoots` that anchor issuers' certificates alone.

For an SD-JWT VC without a policy, `wallet.IssuerLeafPolicyFor` returns
`verifier.DefaultSDJWTIssuerLeafPolicy` itself, so `walletflow.New`
counts it as the default it is: a production `Config` that sets it as
`IssuerLeafPolicy`, on `IssuerRoots` that may share a trust anchor with
another role's pool, is refused with "may share a trust anchor", as
one with no policy is.

### An mdoc needs a `HolderKey` (`wallet`)

`wallet.VerifyIssuedCredential` now refuses an mdoc when neither
`VerifyIssuedCredentialParams.HolderKey` nor `HolderKeys` is set, even
if its `Configuration` declares no cryptographic binding: an mdoc's MSO
always names a device key, and without one of them it would be one the
wallet never proved it holds. Pass the key, or keys, proved in the
Credential Request. walletflow always did.

### DPoP requests to non-normal endpoint paths (`wallet`, `walletflow`, mobile)

`Wallet.DPoPResourceClient`'s `Do` and the DPoP-bound token requests
(`RequestPreAuthorizedCodeToken`, and `RequestRefreshToken` with a
`DPoPKey`)
now refuse, before sending anything, an endpoint whose path has a `.`
or `..` segment or a percent-encoded unreserved character (`%2e`,
`%7E`, …), as fapigo/client's protected resource client already does:
a front end routing by the raw path and a server comparing the
normalized `htu` would read it as different resources. This reaches
pre-authorized code tokens, deferred credential polls and refreshes
without client authentication. An issuer whose metadata names such an
endpoint must name it in normal form. `Wallet.GenerateDPoPProof` applies
the same rule to its `htu`, and refuses one that isn't a URL, for a
caller building DPoP requests of its own.

### Presented certificate chains are checked in order

Every verifier of a chain another party presents — an SD-JWT VC's or
proof's `x5c`, an mdoc's `x5chain`, a reader's chain, a status list's,
a Request Object's — now refuses one whose certificates aren't listed
in order, leaf first, each the issuer of the one before; one in which
two certificates share a subject name or public key; and one with an
intermediate's P-521 key, or RSA key over 3072 bits, unless a
configured trust anchor the chain reaches has a key of that type. The
chain must also be anchored at one of its top two certificates: its
last certificate is a trust anchor or is issued by one, and signed the
one before it; failing that, the one before it is itself an anchor, or
is issued by an anchor whose subject and key the last one carries (a
re-issue or cross-certificate of that anchor). A chain carrying two
or more certificates past its anchor is refused, such as a
cross-certificate followed by the CA that issued it when only the
cross-certified anchor is trusted. No API changes. A
partner whose chains are now refused has to send them in order,
leaving out certificates that aren't on the path; the SPECIFICATIONS.md
"Known strictness" entry has the details.

These rules differ from FAPIgo's for a Wallet Attestation's `x5c`
(see above): FAPIgo accepts both certificates of a CA cross-certified
to two anchors as the last two, which these refuse as a repeated
subject, and chains of up to 10 certificates, where these allow 8.

### A signer's chain repeating a subject or key (`walletprovider`, `statuslist`, `identifierlist`, `issuer`, `verifier`, `credential/sdjwtvc`, `attestation`)

`walletprovider.New`, `statuslist.IssueTokenX5C`,
`statuslist.IssueTokenCWTX5Chain`, `identifierlist.IssueToken`,
`issuer.New` (the `SDJWTSigner` and `MdocSigner` chains),
`issuer.NewMetadataHandler`, `issuer.SignMetadataJWS`, `verifier.New`
(`ClientCertificateChain`), `sdjwtvc.Issue` (`IssuerIntermediates`),
and `attestation.Issue` and `attestation.IssueWalletAttestation` (a
`Header.X5C`) refuse a signer chain in which two certificates share a
subject name or a public key, such as a CA key rollover's new-with-old
certificate followed by the old CA's. Every verifier here, and FAPIgo
v0.76.0's Wallet Attestation check, already refuses such a chain, so
an issuer, verifier or Wallet Provider configured with one now fails
at startup rather than at every party that checks what it signs.
Configure the chain without the rollover certificate.

### A Status List Token's `x5c` without its trust anchor (`statuslist`, `wallet`, `walletflow`, `verifier`)

`statuslist.CheckX5C`, and every status check of a JWT Status List
Token, refuses a token whose `x5c` includes the trust anchor (a
self-issued certificate after the leaf), as HAIP 1.0 §6.1 has the
sender leave it out and every other JOSE `x5c` check here already did.
A Status List Provider whose tokens include their root has to issue
them without it; a chain passed to `statuslist.IssueTokenX5C` never
could include it. A CWT token's `x5chain`
may still include the anchor.

### A Request Object with a bad signature (`wallet`, `walletflow`, mobile)

A signed Request Object's signature is now checked, with its `x5c`
leaf's key, before its chain. One whose signature doesn't verify, or
whose leaf doesn't parse or has an oversized RSA key, is refused as
such even when its chain is untrusted: its error no longer wraps
`wallet.ErrUntrustedVerifier`. Over the Digital Credentials API,
`walletflow` reports it as `ErrMalformedRequest`, and the mobile
libraries as `invalid_input` rather than `untrusted_verifier`.

### `sdjwtvc.KeyBindingCheck.ExpectedSDHash` is required

`sdjwtvc.VerifyKeyBindingJWT` refuses an empty `ExpectedSDHash`, as it
does an empty `ExpectedAudience` or `ExpectedNonce`, and refuses a Key
Binding JWT without `sd_hash` (RFC 9901 §4.3). A caller of it directly
passes the presentation's hash: `Presentation.SDHash(alg)`.
`sdjwtvc.Verify` and the verifier already did.

### SD-JWT VC disclosures are refused after the issuer (`verifier`, `credential/sdjwtvc`)

`VerifyResponse` now reads only an SD-JWT VC presentation's
Issuer-signed JWT before resolving the issuer's key and verifying its
signature (RFC 9901 §7.1), and decodes only the Disclosures its
digests reference. A presentation with an undecodable, repeated or
unreferenced Disclosure, or with more parts than its digests could
reference, used to be refused as `malformed`; it is now refused as
`untrusted_issuer` when its issuer isn't trusted, and otherwise as
`invalid_credential`. Code that matches on `Error.Reason`,
`DiscardedPresentation.Code` or a transaction's `LastError` sees the
new reasons. `sdjwtvc.VerifyPresentation` refuses such a presentation
after verifying the Issuer-signed JWT, with that error instead of a
parse error.

### Issuer chains per response (`verifier`)

`VerifyResponse` verifies each distinct issuer certificate chain once
per response when `IssuerKeys` is an `X5CIssuerKeyResolver` or
`MdocIssuerKeys` an `X5ChainIssuerKeyResolver` itself. A resolver of
your own, one dispatching to several built-in resolvers for instance,
has each of its calls verified in full, under that call's resolver's
`LeafPolicy` and `Revocation`. Through a built-in resolver, once
`MaxFailedIssuerChainsPerResponse` (4) of a response's distinct issuer
chains haven't verified (no configured root anchors them, a signature
in them doesn't verify, or a certificate doesn't parse or is outside
its validity), the response is refused as a whole, `malformed`, when
it reaches another distinct chain, which is left unverified. Chains
that verify aren't counted, even when the leaf policy or revocation
then refuses them, so a response presenting credentials from many
issuers, revoked ones among them, isn't refused by it. A response
holding more than four credentials from issuers no root anchors is,
even beside a valid one (an optional credential set of foreign loyalty
cards before a required PID, say), when they come first.

Through a built-in resolver, an SD-JWT VC's Issuer-signed JWT, or an
mdoc's `IssuerAuth`, is now checked with the key of the `x5c` or
`x5chain` leaf it presents before its chain is verified, so a genuine
chain replayed under a signature its key didn't make costs no chain
check. Such a presentation is refused `invalid_credential` even when
its chain is untrusted, where it was `untrusted_issuer`; one whose
leaf doesn't parse is still refused `untrusted_issuer`. A resolver of
your own sees no change.

The Digital Credentials API's org-iso-mdoc answers (ISO/IEC TS 18013-7
Annex C) get the same, with an `X5ChainIssuerKeyResolver`:
`mdocdcapi.VerifyResponse` and `VerifyResponseDocuments`, and so
`Transactions.HandleMdocDCAPIResponse`, check each document's
`IssuerAuth` with its `x5chain` leaf's key before its chain, verify a
chain the answer's documents share once, and apply
`MaxFailedIssuerChainsPerResponse`. No API changes. A verifier of mdocs
of its own can do the same through the new
`verifier.ResponseIssuerChains`, one per response, whose
`ResolveMdocIssuer` takes the document's `IssuerAuth`;
`verifier.ResolveMdocIssuer` is unchanged.

### The Request Object at a request_uri is sealed with its record (`verifier`)

`verifier.TransactionCodec` writes version 3 records
(`TransactionCodecVersion`), whose sealed fields are also bound to the
hash of the signed Request Object `Begin` stores: a store writer
without the sealing key could put another request's Request Object
there, and have the holder answer that one. Such a record no longer
opens. `Transactions.RequestObject`, and `RequestObjectHandler`'s GET,
still serve the stored Request Object, signing nothing per fetch.

- Version 1 and 2 records still open, without their Request Object,
  which they don't bind: a request begun before the upgrade has its
  Request Object signed from its sealed fields for each GET (a billed
  call with a KMS-backed signer) until it expires. Written back, a
  record is version 3.
- An earlier release doesn't read version 3: during a rolling deploy,
  a request begun or updated on an upgraded replica fails on one not
  yet upgraded, so finish the rollout quickly (a request lives
  `TransactionsConfig.Lifetime`), and a rollback fails the requests the
  new release wrote.
- A codec without a `Sealer`, and any other unsealed store, binds
  nothing and serves the Request Object as stored, as before: whoever
  can write such a store can change every field a Request Object is
  signed from. A store that seals transactions its own way must bind
  `RequestObject` as `TransactionCodec` does, or not return it, which
  has it signed for each fetch.
- A request_uri POST is signed for each fetch, as before. Rate limit
  the request_uri endpoint with the response endpoints (DEPLOYING.md).

The request_uri now answers 500 `server_error`, where it answered 404,
when the store fails, when it answers with another transaction's
record, and when a record doesn't open or is stripped of its sealed
fields: a store that fails isn't a request that's unknown. Alert on
those as on any other server error.

### App Attest chains (`walletprovider/appattest`)

`VerifyAttestation` takes only Apple's chain shape: an `x5c` of exactly
two certificates (`MaxChainLength` is now 2), each with an ECDSA P-256
or P-384 key, checked before any signature is. Apple's attestations
already have this shape; a test chain of your own with RSA keys, or
with more certificates, is now refused `ErrMalformed`.

### Android Key Attestation chains (`walletprovider/androidkey`)

`Verifier.Verify` refuses a chain of one certificate (`ErrMalformed`)
and a leaf whose key is a root's (`ErrUntrustedRoot`). A chain's last
certificate anchors it when it is one of `Verifier.Roots` byte for
byte or is signed by one (a self-signed re-issue of a root is);
carrying a root's public key no longer suffices. The chain's top is
checked against the roots, and each certificate's validity, before
any signature below the top, and those signatures are then checked
from the top down, so a chain of any keys no root anchors costs no
check with them. A chain that is both unanchored and has a broken
link is now refused `ErrUntrustedRoot` (was `ErrChainSignature`), and
a certificate outside its validity is reported before a broken link.
Android's chains are unaffected.

### Android status list outages (`walletprovider`, `walletprovider/androidkey`)

`androidkey.StatusSource` now refreshes Google's list in the
background ahead of `MaxAge`, and, while fetching fails, keeps using
the last list for the new `Grace` past `MaxAge` (12 hours by
default). Set `Grace` negative for the old behaviour, a list never
used past `MaxAge`. During `Grace`, a certificate Google has listed
REVOKED or SUSPENDED since the last successful fetch is still
accepted, until a fetch succeeds: the list judged by can be up to
`MaxAge` plus `Grace` old (36 hours by default). Keep `Grace` short of
a day, or set it negative where that's too long. A fetch is no
longer cut short by the request that started it, and a caller waiting
for one stops when its own context ends.

When no list can be had, Android requests are now answered HTTP 503
`server_error` with a `Retry-After` (the time until `StatusSource`
fetches again: up to its `RetryAfter`, a minute by default; 30 seconds
for an error that doesn't say). A registration was answered 403
`evidence_rejected`, and a recheck before a Wallet or Key Attestation
HTTP 500 `server_error`. A Key Attestation whose holder key evidence
can't be judged now fails with 503 too, where the key was left out of
the attestation, or the request refused `no_key_attested` if that left
none. `androidkey.EvidenceVerifier` wraps
`ErrStatusUnavailable` in the new `walletprovider.ErrUnavailable`,
which `Provider.Register`, `WalletAttestation` and `KeyAttestation`
return without `ErrEvidenceRejected`. A custom `EvidenceVerifier` or
rechecker that can't decide for now can wrap `ErrUnavailable` too.
The Swift and Kotlin `HttpWalletProvider` already treat a 5xx as
retryable; with the Go `Client`, a `RefusedError` with `Status` 503 is
one to retry.

### Revocation outranks policy in rechecks (`walletprovider`, `walletprovider/androidkey`)

An Android recheck consults Google's status list first, so a REVOKED
or SUSPENDED certificate revokes or suspends the instance even when a
root removed from `Roots` or a tightened `Verifier` would refuse it
too; a list that can't be fetched no longer stops a root or policy
refusal. The provider runs an instance's rechecker even when its own
`Policy` refuses the instance or instance key, and, when the instance
is refused for another reason, still rechecks the instance key a Wallet
or Key Attestation request names: a REVOKED or SUSPENDED certificate
of that key's own chain revokes or suspends the instance, answered
`evidence_rejected` where it was `policy_refused`. Fresh evidence a
registered instance sends, a new instance key's chain or a holder
key's, that Google's list names REVOKED or SUSPENDED now revokes or
suspends the instance too, where it only refused the request (a holder
key's is answered `evidence_rejected`, not `no_key_attested`):
`androidkey.EvidenceVerifier.Verify` wraps
`walletprovider.ErrEvidenceRevoked` or `ErrEvidenceSuspended`, as
`Recheck` does, and a custom `EvidenceVerifier` can too. That holds
only for evidence the provider gets to verify: a request refused
first, the instance not active, its registration evidence or (for a Key
Attestation) its instance key refused, as on `registration_expired`
or `policy_refused`, or its challenge not valid, revokes nothing on
the evidence it carries. And
`Config.OnRecheckRefused` is now called for a `Policy` refusal too
(`ErrPolicy`, the instance left active): an alert keyed on that
callback sees refusals it didn't before.

### Instances of an unconfigured evidence Kind (`walletprovider`, `walletprovider/androidkey`)

An instance whose evidence `Kind` has no verifier in
`Dependencies.Evidence` is now refused, `policy_refused`, and reported
to `OnRecheckRefused`, where it used to be attested without rechecks.
Keep a verifier for every Kind your instances registered with.
`androidkey.EvidenceVerifier`'s `Recheck` and `RecheckInstanceKey`
return `ErrConfig` (the provider's HTTP 500) for an instance of
another Kind than `androidkey.EvidenceKind`, where they accepted it,
and its `Verify` refuses evidence of another Kind with `ErrConfig`, so
such an adapter registers no instance (`evidence_rejected`): don't
serve the adapter under a Kind of your own.

### A wallet decides which issuers' offers it takes (`walletflow`)

A pre-authorized offer's transaction code goes to the issuer the offer
names before `IssuerRoots` judge that issuer, so a phishing offer
naming an attacker's issuer, beside a genuine service's PIN, hands the
attacker the PIN (SECURITY.md, "Transaction code phishing").
`walletflow.New` now refuses, at every assurance level, development
included, a `Config` that receives credentials (`IssuerRoots`,
`MdocIssuerRoots` or `MdocIssuerRootsByDocType` set) without deciding
which issuers' offers it takes, in one of three ways:

- `CredentialIssuers`, the Credential Issuer Identifiers it takes
  offers from: `StartIssuance` refuses any other's offer with
  `ErrUntrustedIssuer` before fetching its metadata;
- `IssuerMetadataRoots` (holding a certificate) with
  `RequireSignedIssuerMetadata` and `RequireIssuerMetadataName`, all
  three: only issuers whose metadata a certificate under those roots
  signs and names them in, also checked in `StartIssuance`. It may be
  combined with `CredentialIssuers`, and both then apply;
- the new `AllowAnyCredentialIssuer`, which takes any issuer's offer
  and leaves the phishing to the application. It can't be set with
  either of the others.

An empty identifier in `CredentialIssuers` is refused too. A wallet
that receives no credentials needs none of them.

`CredentialIssuers` now applies on every path that talks to an issuer,
not only to offers. Under a `Config` that no longer lists an issuer, as
after an app update drops it, `ResumeIssuance`, `RefreshCredential` and
a resumed `Deferred`'s `Poll` refuse with `ErrUntrustedIssuer` before
sending it anything, where they used to complete the authorization,
redeem the refresh token or poll there. Deleting a credential then
forgets its refresh grant without revoking it at that issuer. Nothing
held is forgotten: a pending authorization stays until it expires, a
credential and its refresh grant stay until deleted, and a `Deferred`
stays pending until `Abandon`. Listing the issuer again resumes them.
Code that dropped an issuer on purpose deletes or abandons what it
holds from it.

Issuer metadata refused under `RequireSignedIssuerMetadata` or
`RequireIssuerMetadataName`, because it isn't signed or its
certificate or `sub` names another issuer, now wraps
`ErrUntrustedIssuer`, in `StartIssuance` and on each of those paths,
where it used to be a plain error. `ErrUntrustedIssuer` is now the new
`wallet.ErrUntrustedIssuer`, which `wallet.FetchCredentialIssuerMetadata`
wraps for the same refusals, and its message changed. A signer whose
chain doesn't reach `IssuerMetadataRoots` is reported as before.

```go
// Before
w, err := walletflow.New(walletflow.Config{
	IssuerRoots: issuerRoots, // ...
}, deps)
// After: the issuers you take offers from
w, err := walletflow.New(walletflow.Config{
	IssuerRoots:       issuerRoots,
	CredentialIssuers: []string{"https://issuer.example.com"}, // ...
}, deps)
// Or, where issuers can't be listed: signed metadata naming its issuer
w, err := walletflow.New(walletflow.Config{
	IssuerRoots: issuerRoots, IssuerMetadataRoots: metadataRoots,
	IssuerMetadataRevocation: metadataCRLs.Checker(),
	RequireSignedIssuerMetadata: true, RequireIssuerMetadataName: true, // ...
}, deps)
```

### DCQL queries over the limits are refused before duplicates are dropped (`wallet`, `walletflow`, mobile)

A presentation request whose DCQL query has more than 64 credential
queries (`dcql.MaxCredentialQueries`), or a credential query with more
than 256 claims queries (`dcql.MaxClaimsPerCredential`), is now
refused as malformed, duplicates counted. v0.81.0 dropped duplicate
claims queries first, so a credential query repeating the same claims
over the limit used to be answered. Also, a claims query value of `-0`
is no longer a duplicate of one of `0`. A Verifier keeps its query
within the limits, without repeats.

### Mobile: a wallet decides which issuers' offers it takes (gomobile ABI 16, Swift, Kotlin)

The mobile configuration takes the same three ways: `credential_issuers`
(Swift and Kotlin `issuers.credentialIssuers`);
`issuer_metadata_roots` with `require_signed_issuer_metadata` and
`require_issuer_metadata_name` (`issuerMetadata.roots`,
`requireSigned`, `requireName`); or `allow_any_credential_issuer`
(`issuers.allowAnyCredentialIssuer`). `NewWallet`, Swift's
`Wallet(configuration:)` and Kotlin's `Wallet` constructor refuse a
configuration with issuer roots and none of them, or with
`allow_any_credential_issuer` beside either of the others, as
`invalid_input`. `startIssuance` refuses an unlisted issuer's offer
with the new `untrusted_issuer` code (`WalletError.Code.untrustedIssuer`,
`WalletException.Code.untrustedIssuer`), before asking for its PIN.
The same code refuses resuming an authorization, refreshing a
credential or polling a deferred one from an issuer the configuration
no longer lists, keeping what the wallet holds from it, and an issuer
whose metadata isn't signed, or is signed naming another issuer, under
`require_signed_issuer_metadata` and `require_issuer_metadata_name`
(`protocol` before). `ABIVersion` is 16: the Swift and Kotlin libraries need a framework
built from this release.

```swift
// Before
WalletConfiguration(clientID: id, redirectURI: uri, issuers: .init(roots: issuerRoots), ...)
// After
WalletConfiguration(clientID: id, redirectURI: uri,
                    issuers: .init(roots: issuerRoots, credentialIssuers: ["https://issuer.example.com"]), ...)
```

```kotlin
// Before
WalletConfiguration(clientID = id, redirectURI = uri, issuers = WalletConfiguration.IssuerTrust(roots = issuerRoots), ...)
// After
WalletConfiguration(
    clientID = id, redirectURI = uri,
    issuers = WalletConfiguration.IssuerTrust(roots = issuerRoots, credentialIssuers = listOf("https://issuer.example.com")), ...
)
```

A JSON configuration adds `"credential_issuers": ["https://issuer.example.com"]`.

### Full status lists (`walletprovider`)

Once the current period's status lists are full, a recorded instance
key last used in the previous period now keeps its index there, and
its Wallet or Key Attestation names it, where the request used to fail
with HTTP 500. Such a renewal takes none of the instance's
`MaxInstanceKeysPerPeriod`, and is attested even once the instance has
used that up (it isn't answered 429 `too_many_instance_keys`). A key
whose index is older, and every new instance key, are still refused
until a period's lists have room. When
a key moves to a later period's lists, its old index is kept as
`InstanceKey.PreviousStatus` whenever that list is still served, not
only when it's the previous period's, so `Suspend`, `Resume` and
`Revoke` set an index two periods back too.

### Status list capacity (`walletprovider`)

`DefaultStatusListSize` is now 2^20, up from 2^16: a period's lists
hold about 33.5M instance keys, not 2.1M. A provider that leaves
`Config.StatusListSize` zero takes the new size as soon as it starts,
for the lists of the current period too, which grow: their indices
handed out stay where they are, and the lists are published at the
new size. While a rolling upgrade runs, a replica still on the old
size can't publish a list in which a new one handed out an index past
2^16 (HTTP 500 for that list), nor set that index's status, so roll
out quickly, or set
`StatusListSize: 1 << 16` for the upgrade and raise it in a later
rollout. Never lower it below an index a served list holds. The same
goes for rolling back: v0.81.0 with `StatusListSize` left zero
silently takes 2^16 again, and can't publish a list holding an index
past it (HTTP 500 for that list), nor set that index's status, until
the list retires. Set `StatusListSize: 1 << 20` before rolling back. A
list of
2^20 two-bit statuses packs to 256 KiB, within a Relying Party's
default 1 MiB token limit whatever its statuses; an issuer's
`statuslist.Cache` keeps 256 KiB for each of the provider's lists it
reads, so 128 of them take half its default 64 MiB `MaxBytes`.

### Recently registered instances take a share of the status lists (`walletprovider`)

The keys of an instance registered in the current or previous status
list period (`Instance.CreatedAt`) now take indices from the period's
first `Config.RecentInstanceStatusLists` lists alone: 16 of the 64 by
default (`DefaultRecentInstanceStatusLists`). Other instances' keys
take indices from any list: from those 16 with a chance in proportion
to their share while they're no fuller than the other lists,
otherwise from list 16 onwards, the 16 only once the rest are full.
So the 16 hold established wallets' keys about as densely as the rest
do, and established wallets' keys don't take the room recent
instances' need while the rest have it. Many instances
registered at once can then fill no more than that share of a period,
where they used to be able to fill every list and have every other
wallet's attestations refused until the period ended.

- Once the share is full, a recent instance's new instance key is
  refused until the next period as on full lists (HTTP 500
  `server_error`, wrapping `statuslist.ErrListsFull`), logged at warn
  as "the status lists of the current period that recently registered
  instances take indices from are full". Its recorded key on the
  previous period's lists keeps its index, as on full lists. Nothing
  is revoked or forgotten. A burst that fills the share refuses new
  wallets' first keys for two periods, not one: its instances are
  still recent in the next period, and their recorded keys move there
  without evidence, filling the share again.
- Size `StatusListSize` for the share too. Where r of a period's keys
  are recent instances', they all fit while the period uses no more
  than 1/(1+3r) of its capacity, at worst (established keys used early
  in the period). An Android wallet that registers again when its
  Remote Key Provisioning certificates expire is a new, recent
  instance each time (DEPLOYING.md).
- `StatusListFill` has a new `RecentInstanceLists` field and a
  `RecentInstanceFree` method; `Lists` are in list order. Alert on
  `RecentInstanceFree` falling fast early in a period (DEPLOYING.md).
- Attestations now name lists across the period, so an issuer fetches
  more than one of the provider's lists. A key on list 16 or later
  tells it its instance was registered before the previous period.
  One on lists 0 to 15 is a recent or an established instance's:
  about four times as likely a recent one's as a key across all lists
  is, and certainly one once recent instances' keys alone fill the
  share.
- `SweepStatusLists` now counts every list of a period, not up to the
  first empty one.
- Raise `RecentInstanceStatusLists` for a launch that registers most
  of your fleet within a period or two; `MaxStatusListsPerPeriod` turns
  the share off.

### The passport-vdc demo's status indices files

The demo's Wallet Provider and issuer keep their status list indices
(`wallet-provider-status-indices.json`, `status-indices.json`) in a
new format, each list its reserved indices or a bitmap, whichever is
shorter, and rewrite a file of the earlier format in it on the first
change. A demo from v0.81.0 or before refuses to start on a file
written in the new format: to roll back, give the older demo a state
directory of its own, or delete the status indices file and the Wallet
Provider's instances file with it. The files, and the demo's other
state files, are now flushed to disk before and after they're
replaced.

### A first message that doesn't decrypt no longer ends a BLE session (`proximity`, `walletflow`, mobile)

Any device in BLE range can write to a holder's GATT server before its
reader does. A first message that doesn't decode or decrypt for this
engagement is now rejected, the session left waiting for its reader,
where it used to end the session with status 10 or 11:

- `walletflow.ProximityPresentation.HandleMessage` returns an event
  with the new `Rejected` set, `Ended` unset, no `Send`, and `Err`
  wrapping the new `proximity.ErrEstablishmentRejected`. A custom
  transport must send nothing, drop the device that sent it, if it can
  tell, and keep listening, handing the next first message, from any
  device, to `HandleMessage`. However many arrive, none ends the
  session: your transport's timeout for the reader's request must.
  NFC data retrieval is unchanged.
- `proximity.DeviceSession.TrySessionEstablishment` is new: it is
  `HandleSessionEstablishment` for a message whose sender isn't yet
  known to be the reader, returning `ErrEstablishmentRejected` for such
  a message, which `StatusFor` gives no status reply.
  `HandleSessionEstablishment` still closes the session on any error.
- The gomobile façade reports it as the `rejected` event of
  `ProximityPresentation.HandleMessage` (within ABI 15). OID4VCWallet
  handles it; an app calling the façade itself must too.
- The certificate names `Request()` gives, `subject`, `issuer` and
  `subject_alt_names`, are now cleaned as the reader's `name` is, up to
  1,024 characters each: an app that matched them against raw
  certificate text may see them differ.
- OID4VCWallet's GATT server lists every device that writes State
  0x01, up to 64, displacing the one heard from least recently, and
  hands each one's first message to Go: devices that never saw the QR
  code can't keep the reader out by holding places. The request
  timeout starts at the first device's State 0x01, which may not be
  the reader's. A holder in central client mode passes over a device
  whose Ident was read and differs, or that has none, for 10 seconds,
  not the session; an Ident read that fails, a dropped link or a stall
  costs a connection attempt instead (3 on iOS, 10 on Android), and no
  longer passes the device over. Nothing changes in the API.

### NFC: a bounded Transact, and HandoverRead for the Handover Select only (`proximity/nfcapdu`)

- `nfcapdu.Transact` now gives up once the new `nfcapdu.TransactTimeout`
  (3 minutes) has passed since the exchange started, with an error,
  however much of the answer has arrived: an mdoc answering a byte at a
  time could otherwise hold the reader for hours. A MaxMessage answer in
  full-size responses takes under two minutes at a usual NFC round trip.
- Under TNEP negotiated handover, `Holder.Process` reports `Step.HandoverRead`
  only when the reader has read the Handover Select the negotiation
  returned in full. Reading a staged write's NLEN 0, or a status, service
  select or deselect answer served after the Handover Request, no longer
  reports it, so the native app no longer commits the NFC engagement on
  those. Static handover is unchanged.

## OID4VCWallet 0.39.0 → 0.40.0

Built from OID4VCgo v0.81.0 (see its entry below, whose wallet
changes reach the mobile libraries); the gomobile ABI is still 15.

### A Wallet Provider's request for fresh evidence (Swift, Kotlin)

`HttpWalletProvider` now forgets its registration on
`registration_expired`, as on `instance_revoked`, registers again and
sends the Wallet Attestation request once more. A refresh whose grant's
instance key the provider no longer attests (`instance_key_expired`,
`registration_expired`, or `instance_key_registered` after registering
again) deletes the grant and its key and fails with `reissue_required`:
issue the credential again. An app with its own Wallet Provider
callbacks reports such a refusal as `[refused:code]`, as before, and
forgets its registration on `registration_expired` itself.

Update Android wallets to this release before their Wallet Provider
refuses legacy or expired evidence (v0.81.0 below): an older wallet
refused so fails every attestation until its app data is cleared.

### Configurations are grouped (Swift, Kotlin)

`WalletConfiguration` and `ProximityReaderConfiguration` take their
options in groups instead of one flat list. The same names are used in
Swift and Kotlin. A configuration decoded from JSON is unaffected: the
JSON keeps its flat keys, and encodes as before.

```swift
// Before
ProximityReaderConfiguration(issuerRoots: iacas, readerKeyID: id, readerChain: chain,
                             revocation: [.issuer, .status], crls: crls, statusCheck: .check)
// After
ProximityReaderConfiguration(
    issuers: .init(roots: iacas),
    readerAuthentication: .init(keyID: id, chain: chain),
    revocation: .init(roles: [.issuer, .status], crls: crls),
    statusCheck: .check)
```

In both configurations:

| Before | After |
|---|---|
| `revocation` | `revocation.roles` |
| `noRevocationCheck` | `revocation.declined` |
| `crls`, `crlIssuers` | `revocation.crls`, `revocation.crlIssuers` |
| `crlDistributionPoints` | `revocation.distributionPoints` |
| `crlDistributionPointsFromRoots` | `revocation.distributionPointsFromRoots` |
| `crlRequireHTTPS` | `revocation.requireHTTPS` |
| `statusMaxBytes` | `status.maxBytes` (`StatusLists`) |
| `identifierListMaxBytes` | `status.identifierListMaxBytes` |
| `statusCacheMaxAgeSeconds` | `status.cacheMaxAgeSeconds` |
| `statusCacheDir` | `status.cacheDir` |
| `development = true`, `developmentRoots` | `development = Development(roots:)`; nil is production |

`ProximityReaderConfiguration` only:

| Before | After |
|---|---|
| `issuerRoots` | `issuers.roots` |
| `issuerRootsByDocType` | `issuers.rootsByDocType` |
| `anyIssuerForAnyType` | `issuers.anyIssuerForAnyType` |
| `acceptMDLSignerWithoutEKU` | `issuers.acceptMDLSignerWithoutEKU` |
| `readerKeyID`, `readerChain` | `readerAuthentication = ReaderAuthentication(keyID:chain:)`; nil sends unsigned requests |
| `requireMDLSignerEKU` (deprecated) | removed: the default check already requires the extended key usage |

`maxClockSkewSeconds` and `statusCheck` stay where they were.

`WalletConfiguration` only (`clientID` and `redirectURI` stay where
they were):

| Before | After |
|---|---|
| `issuerRoots`, `issuerRequireEKU` | `issuers.roots`, `issuers.requireEKU` |
| `mdocIssuerRoots`, `mdocIssuerRootsByDocType`, `mdocIssuerRequireEKU` | `issuers.mdocRoots`, `issuers.mdocRootsByDocType`, `issuers.mdocRequireEKU` |
| `acceptMDLSignerWithoutEKU`, `requireIssuerName`, `allowForeignIss`, `statusIssuers` | the same names under `issuers` |
| `issuerMetadataRoots`, `issuerMetadataRequireEKU` | `issuerMetadata.roots`, `issuerMetadata.requireEKU` |
| `requireSignedIssuerMetadata`, `requireIssuerMetadataName` | `issuerMetadata.requireSigned`, `issuerMetadata.requireName` |
| `maxIssuerMetadataAgeSeconds` | `issuerMetadata.maxAgeSeconds` |
| `verifierRoots`, `verifierRequireEKU` | `verifiers.roots`, `verifiers.requireEKU` |
| `acceptX509SANDNS`, `registrarRoots`, `registrarRequireEKU`, `mdocReaderRoots`, `mdocReaderRequireEKU`, `requireTrustedMdocReader` | the same names under `verifiers` |
| `requireSignedDCAPIRequests` (Kotlin) | `verifiers.requireSignedDCAPIRequests` |
| `tlsPins`, `allowedPrivateHosts` | `network.tlsPins`, `network.allowedPrivateHosts` |
| `locales`, `batchSize`, `requestRefresh`, `proofKeyByJWK`, `proofKeyByIndex` | the same names under `issuance` |
| `issuanceProfile` | `issuance.profile` |
| `copyPolicy`, `proximityDeviceAuth` | `presentation.copyPolicy`, `presentation.proximityDeviceAuth` |

Two JSON configurations Go refused are now refused when they're
decoded, before any call reaches Go: `development_roots` without
`development`, and `require_mdl_signer_eku` set together with
`accept_mdl_signer_without_eku`.

## v0.80.0 → v0.81.0

### Android Wallet Provider evidence past its validity (`walletprovider/androidkey`)

`androidkey.EvidenceVerifier` now refuses, at every recheck, an
instance or instance key whose kept attestation chain has a
certificate outside its validity period. Remote Key Provisioning's
certificates are short-lived, so this reaches wallets in the field
within weeks. It also refuses records it can't judge in full: an
instance registered with v0.75.3 or before, an instance key recorded
with v0.80.0 or before, and facts saved by v0.80.0 or before.

- **Wallet's answer:** `403 registration_expired` (the registration's
  chain) or `403 instance_key_expired` (an instance key's), new codes.
  The instance stays active: the wallet registers again or attests a
  new instance key. `walletprovider.Client` returns
  `ErrRegistrationExpired` and `ErrInstanceKeyExpired` for them
  (`errors.Is`), and walletflow and OID4VCWallet 0.40.0 recover on
  their own; older mobile wallets don't (see above).
- **Upgrade window:** set `EvidenceVerifier.AllowUncheckedLegacyEvidence`
  to keep accepting the legacy records, their expiry unchecked, while
  wallets update. DEPLOYING.md shows how to find the instances still
  affected before ending it. Leave it unset in a new deployment.
- **Recheck refusals of your own:** an `EvidenceRechecker` or
  `InstanceKeyRechecker` that wraps the new
  `walletprovider.ErrEvidenceExpired` gets the same two codes instead
  of `evidence_rejected`.

### Instance keys rechecked (`walletprovider`)

The provider now keeps the verifier's facts about each instance key's
evidence (`InstanceKey.EvidenceFacts`) and rechecks them, through the
new `InstanceKeyRechecker`, each time it relies on the key: a revoked
certificate revokes the instance, a suspended one suspends it.
`androidkey.EvidenceVerifier` implements it. A custom
`InstanceKeyStore` must keep `EvidenceFacts`; `sqlstore`'s stores the
whole record and needs no change.

`appattest.EvidenceVerifier` is now an `EvidenceRechecker`: an instance
whose App Attest key is a development key once `AllowDevelopment` is
off, or whose app is no longer in `Apps`, is refused (`policy_refused`)
but left active.

### Deferred credentials keep their `credential_identifier` (`issuer`)

`DeferredTransactionRecord.CredentialIdentifier` is new: a transaction
requested by `credential_identifier` is answered only to a token that
still authorizes that identifier. A custom `DeferredTransactionStore`
must keep the field; `sqlstore`'s stores the whole record. A record
saved before the upgrade keeps the configuration check.

### A wallet's default SD-JWT VC issuer check (`wallet`, `walletflow`, mobile)

With no `IssuerLeafPolicy` (`issuer_require_eku` in the mobile
configuration), a wallet now refuses an SD-JWT VC whose issuer
certificate a Verifier refuses by default
(`verifier.DefaultSDJWTIssuerLeafPolicy`): one whose key usage doesn't
allow digital signatures, that is an OCSP signer, whose extended key
usage lists only other roles' purposes (TLS, code signing, email, time
stamping, IPsec) or includes mdoc reader authentication, or whose
every path has an intermediate restricted so. Set `IssuerLeafPolicy:
verifier.AnyIssuerLeaf` to accept any chain-verified leaf again, for
`IssuerRoots` that anchor issuers' certificates alone.

### Role separation ignores opt-outs and defaults (`walletflow`)

Outside development, `walletflow.New` refuses two roles' pools that may
share a trust anchor unless each has a leaf policy telling its
certificates apart. Setting an opt-out (`verifier.AnyIssuerLeaf`,
`registration.AnyRegistrarLeaf`, `proximity.AnyDocumentSigner`,
`issuer.AnyAttestationLeaf`, `statuslist.AnyListSigner`,
`identifierlist.AnyListSigner`) or a role's default
(`verifier.DefaultSDJWTIssuerLeafPolicy`,
`registration.DefaultRegistrarLeafPolicy`,
`issuer.DefaultAttestationLeafPolicy`) no longer passes that check. A
`Config` that relied on one is refused with the existing "may share a
trust anchor" error: separate the pools, or set a policy that requires
the role's extended key usage.

## v0.79.0 → v0.80.0

### FAPIgo v0.75.0

OID4VCgo now requires FAPIgo v0.75.0, which also carries v0.74.0's
changes; see FAPIgo's UPGRADING.md, sections v0.75.0 and v0.74.0. Both
are breaking for redirect URIs only: a redirect URI must be written
exactly as it is sent.

- **Refused now:** an uppercase scheme or host
  (`https://RP.example/cb`), an uppercase private-use authority
  (`com.example.app://Wallet/cb`), a character RFC 3986 doesn't allow
  left unencoded in the path or query, a malformed `%` escape, a `.`
  or `..` path segment (written or as `%2e`), and an empty or
  impossible port (`https://rp.example:/cb`, `:0`).
- **Wallet (`walletflow`, `mobile`):** `walletflow.New` refuses a
  `Config.RedirectURI` written that way (the mobile configuration's
  `redirect_uri`). Write it in the form the error gives, and register
  the same string with the issuer. `com.example.app:/cb`,
  `eu.europa.ec.euidi://authorization` and loopback `http` redirects
  are unaffected.
- **Issuer (`haip`, `issuer`):** `storage.NewRegisteredClient` refuses
  a wallet client registered with such a URI, and a client stored
  before the upgrade that a repository rebuilds with it fails to
  resolve. Re-register it in the normalized form, and update the
  wallet's configuration to match. `fapi.CheckRedirectURIForm` runs
  the same check ahead of registration.
- **Also in these releases:** FAPIgo no longer issues a refresh token
  whose grant was revoked while it was being issued.

## v0.78.0 → v0.79.0

### Wallet (`walletflow`, `mobile`)

- **New, opt-in: `walletflow.Config.AllowedPrivateHosts`** (the mobile
  configuration's `allowed_private_hosts`, `allowedPrivateHosts` in the
  Swift and Kotlin libraries). Nothing changes unless you set it.
  Outside `Development`, walletflow reaches public addresses only;
  this names hosts it may also reach at a private address (issuers,
  Verifiers, status lists, and for `mobile` CRL distribution points
  inside your own network), as `wallet.Config.Fetch.AllowedPrivateHosts`
  does for `wallet`. Each entry is a host name, matched exactly: `New`
  refuses an IP address, a wildcard, a port or a loopback name. A
  listed host is still refused at a loopback, link-local or other
  non-public address, and TLS is still required. If you worked around
  the public-addresses-only client by passing your own
  `Dependencies.HTTP`, that client's private hosts didn't reach
  walletflow's metadata, request_uri and status list fetches; set
  `AllowedPrivateHosts` instead, and if you keep your own client, build
  it with `fapihttp.NewClient` and the same
  `TransportConfig.AllowedPrivateHosts`: outside `Development`, `New`
  refuses one whose list differs.

### In-person presentation (`proximity`, `walletflow`, `mobile`)

- **Second-edition requests are read whole.**
  `walletflow.ProximityPresentation` now decodes and verifies the whole
  DeviceRequest (`proximity.DecodeDeviceRequest`,
  `VerifyDeviceRequest`), not only its document requests. What changes
  for a request that carries the second edition's fields:
  - A reader that signs only through `readerAuthAll` is now recognised:
    it was `unauthenticated` before, so `RequireTrustedMdocReader`
    ended the session.
  - Every signature the request carries must verify. A `readerAuthAll`
    that doesn't, or is malformed, makes the reader `invalid`; it used
    to be ignored.
  - With a `readerAuthAll`, only its signers can be the reader. A
    trusted per-document `readerAuth` no longer makes the reader trusted
    when the whole-request signer isn't.
  - A request whose `readerAuthAll` isn't an array of 1 to 8
    signatures, or whose `deviceRequestInfo` isn't
    `#6.24(bstr .cbor map)` (null, untagged, over 64 KiB, malformed,
    duplicate keys), is refused with the status 11/12 error response.
    Both used to be ignored.

  First-edition requests, with per-document `readerAuth` only, are
  handled as before.
- **New: the request's information.** `ProximityPresentation.RequestInfo()`
  (the mobile `Request()` JSON's `request_info`, `requestInfo` in the
  Kotlin and Swift libraries) is the request's use cases, document sets
  and purpose hints, with `Signed` saying whether a verified
  whole-request signature covers them. `Signed` isn't reader trust, and
  neither shows that a purpose is true. Information whose known fields
  this library can't read leaves it nil without refusing the request
  (`DeviceRequest.RequestInfoError` says why).
- `proximity.ParseDeviceRequest` and `VerifyReaderAuth` are unchanged.
  If you call them directly, move to `DecodeDeviceRequest` and
  `VerifyDeviceRequest` to take `readerAuthAll` and the information
  into account.

## v0.77.1 → v0.78.0

### Verifier (`verifier`)

- **New, opt-in: `request_uri_method=post` for `verifier.Transactions`**
  (OpenID4VP 1.0 §5.10). Nothing changes unless you set
  `TransactionsConfig.RequestURIMethodPost`. With it, `Begin`'s links
  carry `request_uri_method=post`, and `RequestObjectHandler` answers
  a Wallet's POST (`application/x-www-form-urlencoded`, at most
  32 KiB) with the Request Object signed for that fetch: its
  `wallet_nonce`, and a `client_metadata` narrowed to the formats,
  algorithms and `enc` values its `wallet_metadata` shares with the
  Verifier. From v0.99.0 a production Verifier advertises its full response
  encryption list when the Wallet supports any configured value (HAIP §5).
  A `wallet_metadata` that isn't a JSON object, or shares
  nothing the request can be made with, is refused with a 400
  `invalid_request`. A Wallet that doesn't support POST fetches with
  `GET` (§5.1), which is still served. Mount the handler for both
  methods (`mux.Handle("/request-objects/{id}", …)`, not
  `"GET /request-objects/{id}"`), and set the option on every instance
  serving the `request_uri` before any of them begins a request with
  it: one without it answers a POST with 405, and a Wallet stops at an
  HTTP error (§5.10.2). `RequestObjectPost` does the same for a
  handler of your own. Nothing new is stored: each POST re-signs with
  the transaction's own nonce, `state` and response key, so
  `TransactionCodec` and `sqlstore` are unchanged, and a record from
  either version is read by the other.

## v0.76.0 → v0.77.0

### Wallet (`wallet`, `walletflow`, `mobile`)

- **A jwt proof carrying a Key Attestation names its key by index by
  default.** `walletflow` now names it by its index in the
  attestation's `attested_keys` (`kid` `"0"`, no `jwk`,
  `wallet.Wallet.GenerateProofWithAttestedKeyIndex`), which OpenID4VCI
  1.0 Appendix F.1 permits and ETSI TS 119 472-3 issuers, such as the
  EUDI reference PID issuer, require. An issuer that takes the key only
  in `jwk` now refuses the proof: set the new
  `walletflow.Config.ProofKeyByJWK` (the mobile configuration's
  `proof_key_by_jwk`, `proofKeyByJWK` in the Swift and Kotlin
  libraries) for it. `Config.ProofKeyByIndex` is deprecated and has no
  effect; remove it. `walletflow.New` refuses it set with
  `ProofKeyByJWK`. Only a key-attested jwt proof changes: `walletflow`
  sends one under `ProfileHAIP` where the issuer takes a key
  attestation, or where it requires one (`key_attestations_required`).
- **A pre-authorized code Token Request authenticated by a Wallet
  Attestation carries `client_id`**, the attestation's `sub`
  (`wallet.Wallet.RequestPreAuthorizedCodeToken` with a
  `ClientAttestation`), as an Authorization Server that doesn't redeem
  pre-authorized codes anonymously needs (OpenID4VCI 1.0 §6.1, §12.3)
  and checks against the attestation
  (draft-ietf-oauth-attestation-based-client-auth-07 §6.3). Nothing to
  change, unless your `ClientAttestationSource` returns an attestation
  without a `sub`, which is now refused before the request is sent.
- **The `wallet_metadata` walletflow posts with a `request_uri_method=post`
  fetch now carries `response_types_supported` (`["vp_token"]`),
  `response_modes_supported` (`["direct_post.jwt"]`) and `issuer`
  (`"https://self-issued.me/v2"`).** OpenID4VP 1.0 §10 takes wallet
  metadata from RFC 8414, which requires `issuer` and
  `response_types_supported`, and a Verifier that parses it so, such as
  the EUDI reference verifier, refused the fetch without them. The
  `issuer` is the one Request Object `aud` the wallet accepts (§5.8),
  so nothing else changes. A wallet built on `wallet` that posts its
  own metadata to `FetchAuthorizationRequestPost` may want the same
  members.
- **New, opt-in: the `x509_san_dns` Client Identifier Prefix**
  (OpenID4VP 1.0 §5.9.3), for Verifiers that use it instead of
  HAIP's `x509_hash`. Nothing changes unless you set
  `wallet.Config.AcceptX509SANDNS`, `walletflow.Config.AcceptX509SANDNS`
  (the mobile configuration's `accept_x509_san_dns`, `acceptX509SANDNS`
  in the Swift and Kotlin libraries), or the `AcceptX509SANDNS` of
  `wallet.ParseAuthorizationRequestParams`, `ParseDCAPIRequestParams`
  or `ParseDCAPIRequestDataParams`. It needs a `VerifierTrust` that
  verifies chains to anchors: `New` refuses it with none,
  `NoVerifierTrust`, or an `X5CVerifierRoots` without `Roots`, and the
  mobile configuration without `verifier_roots`. Every dNSName in a
  certificate under those anchors then names a Verifier the wallet
  answers, so set it only where they certify Verifiers alone, or with a
  `LeafPolicy` (`verifier_require_eku`) telling Verifiers'
  certificates apart. `walletflow` then lists `x509_san_dns` in the
  `wallet_metadata` it posts.
- **A native app's redirect URI may be a private-use URI with an
  authority**, `reverse.domain://name[/path]` (such as
  `eu.europa.ec.euidi://authorization`, the EUDI wallet app's), as well
  as RFC 8252 §7.1's `reverse.domain:/path`, through FAPIgo v0.73.0:
  `walletflow.New` and the mobile `NewWallet` take one where they
  refused it. The name is letters, digits, `-`, `.`, `_` and `~`, with
  no port, userinfo or IP address, and the URI is matched exactly.
  Nothing to change.

### Issuer (`issuer`, `haip`)

- **A native client (`storage.ApplicationTypeNative`) may register a
  private-use redirect URI with an authority**, through FAPIgo
  v0.73.0, as some deployed wallets do. Nothing to change. The
  authority is any text the client registered, not a destination: a
  consent page that shows where the browser goes next shows a
  private-use URI's scheme, which names the app, not its authority as
  a host.

## v0.75.3 → v0.76.0

### Issuer (`issuer`)

- **Under `AssuranceProduction`, the stores holding holders' data must
  seal it.** `issuer.New` refuses a `PreAuthorizedCodes`,
  `CredentialOffers`, `Notifications` or `DeferredTransactions` store
  that doesn't implement `sealing.Store` with `SealsRecords` true, as
  `verifier.NewTransactions` refuses an unsealed `TransactionStore`.
  With `sqlstore`, give the DB a Sealer:
  `sqlstore.New(sqlDB, dialect, sqlstore.Options{Sealer: sealer})`,
  with `sealer` from `sealing.AESGCMSealer` and a 32-byte key kept
  outside the database (see DEPLOYING.md's "Seal records at rest");
  its issuer stores then declare it. A store of your own implements
  `SealsRecords`. `Nonces` needn't. Set `Config.UnsealedStores` only
  where the stores are as protected as the issuer's own keys.

### Status lists (`statuslist`, `identifierlist`)

- **`identifierlist.Checker.Check` with a `Cache` returns identifiers
  of the caller's own**: their bytes are copied, not the Cache's, so a
  caller may change them. Nothing to change, unless you relied on
  them being shared.

### Verifier (`verifier`, `mdocdcapi`)

- **Under `AssuranceProduction`, a `StatusPolicy` needs
  `Checker.Cache`.** `CheckStatusDecision`, and so `NewTransactions`,
  `VerifyResponse`, `mdocdcapi` and `proximity`, refuse one without:
  it would fetch every issuer's status list again for each answer,
  whatever its ttl. Create one `statuslist.NewCache` per process and
  set it as every `statuslist.Checker`'s `Cache`, as
  `issuer.StatusListAttestationStatus` already required.
- **Under `AssuranceProduction`, `NewTransactions` refuses `MdocDCAPI`
  without `Origins`**, even with a `RequestURIBase`: `BeginMdocDCAPI`
  refused every request there. Set `Origins` to the pages that make
  org-iso-mdoc requests, or leave `MdocDCAPI` unset. A redirect-flow
  `Transactions` (`RequestURIBase`, no `MdocDCAPI`) still needs no
  `Origins`; its `BeginDCAPI` refuses each request, as before.

- **An org-iso-mdoc answer through `verifier.Transactions` must
  disclose every requested element.** `HandleMdocDCAPIResponse` used to
  complete a `BeginMdocDCAPI` request with whatever the document
  disclosed, though the request's `Query` has a claim for each element
  and an OpenID4VP answer must satisfy its query: an `Accept` shared
  between the two read a withheld element as absent without being
  told. It now refuses such an answer with `ReasonNotAnswered`, as an
  OpenID4VP answer not satisfying its query, and the request stays
  open. To accept a partial answer, as before, set
  `MdocDCAPIRequest.AllowWithheld`; `VerifiedCredential.Withheld` then
  names what was withheld, which `Accept` checks.
  `mdocdcapi.Verified.Credential()` carries `Missing` as `Withheld`
  too.
- **A `TransactionStore` keeps the new `Transaction.MdocAllowWithheld`**
  and a stored result's `VerifiedCredential.Withheld`.
  `TransactionCodec` (and so `sqlstore`) does, and binds
  `MdocAllowWithheld` into a sealed record;
  `verifiertest.TestTransactionStoreContract` checks a store of your
  own keeps both.

### New, and deprecated (`sealing`, `verifier`)

- **`sealing` holds the sealer every store uses:** `sealing.Sealer`,
  `sealing.AESGCMSealer` and `sealing.Store`. `verifier.AESGCMSealer`
  and `verifier.TransactionSealer` still work, as deprecated forwards
  to them: replace `verifier.AESGCMSealer(key)` with
  `sealing.AESGCMSealer(key)`. The sealed values are the same, so
  records sealed before open as they did.
- **`Transactions.BeginWith(ctx, verifier.BeginOptions{Query,
  BrowserBinding, SameDevice})`** begins a redirect-flow request from
  named fields; `Begin` stays, as a wrapper over it. Prefer
  `BeginWith`.
- **A `TransactionStore` may declare it seals as a `sealing.Store`**
  (`SealsRecords`), beside `verifier.SealingStore`.

### sqlstore

- **The issuer stores implement `sealing.Store`**: `SealsRecords` is
  true when the DB has a Sealer, as the issuer now requires under
  `AssuranceProduction`.

### Mobile libraries (OID4VCWallet, ABI 15)

- **Android's `DigitalCredentials.register` registers claim names
  only.** `RegistrationOptions.claimValues` now defaults to false, so
  no claim value reaches Credential Manager before the holder agrees;
  pass `claimValues = true` to register them as before.
- **A holder who dismisses a holder key's prompt is `cancelled`**, not
  `platform`: Swift's user, system and app cancels and
  `errSecUserCanceled`, and Kotlin's `HolderCancelledException`
  (`BiometricPromptAuthenticator` throws it, for a system cancel too).
  A `KeyStore` of your own marks its error `[cancelled]` (mobile/ABI.md).
- **A Wallet Provider's refusal keeps its error code**: still
  `platform`, with the provider's code (`instance_not_active`,
  `instance_revoked`, `invalid_signed_request`, …) as the detail, from
  `WalletProviderRefusedError` / `WalletProviderRefusedException`, or a
  provider of your own marking its error `[refused:code]`.
- **An `*_require_eku` must be a canonical dotted OID** (no sign, no
  leading zero), and two roles that may share a trust anchor are
  compared by OID: `1.2.3.04` is refused as the same usage as
  `1.2.3.4`.
- **The gomobile `MdocPresentation.Respond` and `RespondDocuments`
  parse their JSON strictly**:
  each element is exactly two strings, and nothing may follow the
  array.
- **Android trusts only `android` and `com.android.credentialmanager`
  as platform Credential Manager callers**, installed with the system
  image and signed with the platform key; Google Play services is
  pinned as before.
- **Android API 26–29:** `AndroidKeystoreKeyStore()` still refuses per-use
  holder authentication there; `AndroidKeystoreKeyStore.Options.forDevice()`
  gives options that work on every API level.
- **`require_mdl_signer_eku` is deprecated** (Swift and Kotlin
  `ProximityReaderConfiguration.requireMDLSignerEKU`, Go
  `proximity.RequireMDLDocumentSignerEKU`): the default document signer
  check already requires the mDL document signer extended key usage, so
  setting it changes nothing. Drop it; the key is still accepted within
  ABI 15 and goes at the next ABI version.
- **`Wallet.sweepOrphanedKeys` refuses a key store under the Wallet
  Provider registration key's prefix**, or one covering it
  (`org.idfoundry.oid4vcgo.`, say), deleting nothing: a `StoreError` in
  Swift, `IllegalArgumentException` in Kotlin. Give the wallet's key
  store a prefix of its own, as the default one is. A sweep also no
  longer deletes keys the store didn't make: in Swift, only keys a
  `KeychainKeyStore` labelled (and it throws for an empty `tagPrefix`);
  in Kotlin, only key pairs, never a secret key such as the credential
  store's under a custom `keyAlias`.

### Behaviour that changes without a code change

- **`verifier.TransactionCodec` writes version 2 records**
  (`TransactionCodecVersion`), whose sealed fields are also bound to
  the transaction's status, expiry, nonce, state and kid: someone who
  can write the store but hasn't the Sealer's key can no longer reopen
  a completed request or extend one's expiry. Version 1 records still
  open, and are written back as version 2. An earlier release doesn't
  read version 2: during a rolling deploy, a request begun or updated
  on an upgraded replica fails on one not yet upgraded, so finish the
  rollout quickly (a request lives `TransactionsConfig.Lifetime`), and
  a rollback fails the requests the new release wrote.
- **`walletprovider` bounds the status list indices one instance's
  instance keys take in a period** (`Config.MaxInstanceKeysPerPeriod`,
  default `DefaultMaxInstanceKeysPerPeriod`, 128): each recorded key
  takes one, and each recorded key first used in a period takes
  another. Past it, a Wallet Attestation that would take one more is
  refused with `ErrTooManyInstanceKeys`, which `Handler` answers
  `429 too_many_instance_keys`, until the next period. Before, one
  registered instance could fill a period's lists and leave every
  other instance `ErrListsFull`. Raise it if your wallets use more
  instance keys a period, or if `StatusListPeriod` is much longer
  than a week.
- **`walletprovider` rechecks Android instances before each
  attestation.** `androidkey.EvidenceVerifier` now reports the facts
  of the registration chain (`VerifiedEvidence.Facts`), which the
  provider keeps as `Instance.EvidenceFacts`, and is an
  `EvidenceRechecker`: before each Wallet and Key Attestation, it
  judges them by its `Verifier` as it is then. An instance whose chain
  has a certificate Google's status list now names, whose root is no
  longer configured, or that a tightened `Verifier` policy (apps,
  patch level, boot, security level) now refuses, is refused even
  for an instance key it recorded before — `evidence_rejected` or
  `policy_refused`. A status list the `Verifier` can't get fails the
  request as the provider's own (`500`) rather than refusing it.
  Instances registered before this release have no facts, and aren't
  rechecked; `androidkey.InstanceFacts` decodes them for a
  `RevokeWhere` match, which also makes a refused instance's live
  attestations `INVALID`.
- **`walletprovider` revokes an Android instance whose chain Google's
  status list names `REVOKED`, and suspends one it names
  `SUSPENDED`**, before refusing the request: its live attestations
  then read `INVALID` (or `SUSPENDED`) at an issuer's next status
  check, without a `RevokeWhere`, and its later requests are refused
  `instance_revoked` (or `instance_not_active`). The instance's
  `Reason` says so. A suspended one stays suspended once Google lifts
  the suspension, until `Resume`. A root removed from
  `androidkey.Verifier.Roots`, a tightened `Verifier` policy, or a list
  entry with another status still only refuses the request. An
  `EvidenceRechecker` of your own triggers this by wrapping the new
  `walletprovider.ErrEvidenceRevoked` or `ErrEvidenceSuspended` in its
  refusal.
- **`walletprovider` Suspend or Resume racing Revoke leaves the
  instance's keys `INVALID`.** Each transition reads the instance
  again after setting its keys' statuses, and sets them again for the
  state it then has, so the last state stored wins.
- **`walletflow` refuses a batch whose copies' claim structure
  differs**, as invalid ("claims differ"): the Issuer JWT and every
  disclosed value, at any depth and in arrays, must leave each claim
  plaintext in every copy or selectively disclosable in every copy.
  Only the Issuer JWT's top-level plaintext claims were compared, so
  copies disclosing a claim's members separately in one and within
  the claim's Disclosure in another were accepted.
- **`walletflow.Presentation.Respond` returns
  `ErrCredentialChanged` when the copy it would present discloses
  other claims than `Preview` showed** — selected, always disclosed
  or disclosed along with them — as one stored before the check above
  could, once the copy previewed is presented or found revoked.
  Nothing is sent; start the presentation again.
- **`wallet.SubmitDirectPostResponse` refuses a `redirect_uri` with
  the `intent`, `content` or `android-app` scheme**, which on Android
  launch an app component of the Verifier's choosing or read a content
  provider's data, as it refuses `javascript` and `file`.
- **A pre-authorized Token Request's `authorization_details` `claims`
  now narrow the token.** `issuer.Issuer.ExchangePreAuthorizedCode`
  and `RedeemPreAuthorizedCode` mint each requested object with its
  `claims`, so `CredentialRequest.AuthorizedClaims` is those claims
  rather than nil (every claim): a `Prepare` that honours it issues
  only them, as for an authorization code. A requested object with
  malformed `claims` (empty, a path that isn't a claims path pointer,
  a path described twice) is refused with
  `invalid_authorization_details`, and one naming `locations` is
  minted with this Credential Issuer's, even without
  `authorization_servers`.
- **`credential/mdoc.Issue` refuses an MSO signed outside the Document
  Signer certificate's validity** (`Claims.Signed` before its
  `NotBefore` or after its `NotAfter`, ISO/IEC 18013-5 §9.3.1), which
  every reader refuses. With `mdoc.RoundedValidity`, `Signed` is the
  start of the UTC day: a Document Signer certificate needs a
  `NotBefore` more than a day back, or issuance fails until the next
  day.
- **`credential/mdoc.Issue` refuses a `Claims.Status.URI` that isn't
  an https URL**, as decoding already did.
- **`credential/sdjwtvc.Issue` refuses a `Claims.Additional` name that
  is a reserved claim in another case** (`"Exp"`, `"CNF"`), which the
  verifier refused, **or isn't valid UTF-8**.
- **A deferred transaction's key attestations are verified again under
  the proof type they arrived under**:
  `issuer.DeferredTransactionRecord.KeyAttestationProofType` records
  it, and a store must persist it like any other field (an
  `issuertest` contract checks it). A record without it, saved
  earlier, is checked against every proof type's algorithms as
  before.
- **`mdocdcapi.Incoming.RespondDocuments` (and `Respond`) refuse an
  mdoc of another type than its document request asks for**, read
  from its MSO's `docType` before any key signs, as `proximity`
  already did. It used to sign and send it under the requested type,
  for the reader to refuse.
- **`proximity.ParseDeviceRequest` and `mdocdcapi.ParseRequest`
  refuse a DeviceRequest asking for one document type twice**
  (`proximity.ErrCBORValidation` for the former), as readers here
  already refuse a DeviceResponse with two documents of one type.
- **An NFC reader waits `nfcapdu.MaxTNEPWait` (5 seconds) at most for
  a tag's answer to a TNEP message**, however long the tag's service
  parameters ask for: up to TNEP's maximum, several minutes, before.
- **`oid4vpmdoc.UnmarshalDeviceResponse` refuses a DeviceResponse
  whose `version` isn't 1.x**, as `proximity` and `mdocdcapi` already
  did; it used to ignore the member. A verifier receiving an OpenID4VP
  `mso_mdoc` presentation refuses one too.

### Wallet Provider (`walletprovider`)

- **`Config.OnRecheckRefused`**, if set, is called with every refusal
  an `EvidenceRechecker` makes and the instance as stored afterwards
  (revoked or suspended for Google's verdict, active otherwise), on the
  request's path: alert on it, or revoke from your own logic.
- **`Config.RequireSealedStore`** makes `New` refuse `Instances`,
  `InstanceKeys` and `Challenges` stores that don't seal their records
  (`sealing.Store`). sqlstore's stores report
  whether their `DB` has an `Options.Sealer` (sqlstore needs the
  release with this change). It's off by default; set it in
  production (DEPLOYING.md).

### Wallet Provider stores

- **A custom `walletprovider.InstanceStore` keeps three more
  `Instance` fields** — `EvidenceFacts`, `IndexPeriodStart` and
  `IndicesInPeriod` — and copies `EvidenceFacts` as it copies `Key`
  and `Credential`. `walletprovidertest.TestInstanceStoreContract`
  now checks both. sqlstore's store keeps them in its record with no
  migration.

## v0.74.0 → v0.75.3

No API changes a caller has to act on; v0.75.0 adds one opt-in.

### Go 1.26.11

v0.75.3 (and sqlstore v0.11.1) raise the `go` directive to 1.26.11,
for the standard library's fix for GO-2026-6859. A module requiring
them builds with Go 1.26.11 or later: with an older toolchain, `go`
downloads 1.26.11 (`GOTOOLCHAIN=auto`, the default) or refuses to
build (`GOTOOLCHAIN=local`). `go get` raises your module's `go`
directive to match; raise your build images' Go too.

### Behaviour that changes without a code change

- **`mdocdcapi` refuses an `EncryptionInfo` recipient key that isn't
  P-256** (v0.74.1). A key on another curve used to be accepted and
  the response sealed with DHKEM(P-384) or DHKEM(P-521) instead of
  Annex C's DHKEM(P-256) suite.
- **`mdocdcapi` refuses an `EncryptedResponse` with members or tags
  Annex C doesn't define** (v0.74.1), rather than ignoring an unknown
  member or dropping a tag on the protocol.
- **`credential/mdoc` refuses a received `status_list` without `idx`
  or `uri`, or with a `uri` that isn't https, when decoding**
  (v0.74.1). A missing `idx` used to decode as 0, so a status check
  read another credential's entry; an http `uri` was refused only by a
  status check, when it fetched the list.
- **`proximity.RequireMDLDocumentSignerEKU` is now
  `DefaultDocumentSignerPolicy`** (v0.75.1): a reader using it refuses
  everything the default refuses, such as an OCSP signer's certificate
  carrying the mDL document signer extended key usage, which it used
  to accept. The mobile reader's `require_mdl_signer_eku` uses it.
- **`walletflow` refuses a copy with no holder key left** (v0.75.2),
  as invalid, instead of panicking, as when a `KeyStore` gives two
  keys one ID. Such a `KeyStore` needs fixing: each key needs its own
  ID.

### Wallet (`wallet`, `walletflow`)

- **Opt-in: `walletflow.Config.ProofKeyByIndex`** (v0.75.0) names a
  jwt proof's key by its index in the Key Attestation's
  `attested_keys` (`kid` `"0"`, no `jwk`), through
  `wallet.Wallet.GenerateProofWithAttestedKeyIndex`, for an issuer that
  requires that form (ETSI TS 119 472-3; the EUDI reference PID
  issuer). It's off by default, since an issuer taking only `jwk`
  refuses the index.

## v0.73.0 → v0.74.0

### FAPIgo v0.72.0 and fapigo/sqlstore v0.8.0

OID4VCgo now requires FAPIgo v0.72.0, and its `sqlstore` tests and
passport-vdc fapigo/sqlstore v0.8.0; see FAPIgo's UPGRADING.md.

- **fapigo/sqlstore's `Batching()` methods are gone:** take
  `Grants: asDB.BatchingGrants()` and
  `Revocation: asDB.BatchingRevocation()` in `server.Dependencies`,
  and `BatchingRevocation` from `fapisqlstore.ResourceServer` for a
  separate Credential Endpoint.
- **Only a wrapper that embeds `server.JWTAccessTokens`,
  `server.NoBackchannelNotifications` or
  `resource.NoRevocationUntilExpiry` changes:** see FAPIgo's
  UPGRADING.md for what each must now declare.
- **Rotate a Sealer's key in two deploys:** `RotatingSealer(old, new)`
  on every instance, then `RotatingSealer(new, old)`. The earlier docs
  made the new key current in one deploy, which leaves the instances
  not yet redeployed unable to open what the others seal. Keep the old
  key while records it sealed exist.

### sqlstore (v0.11.0)

- **Requires FAPIgo v0.72.0, and fapigo/sqlstore v0.8.0 in its
  tests:** wire FAPIgo's stores with the batching accessors and rotate
  a Sealer in two deploys, as above.
- **Migrate locks per schema on Postgres:** nothing to change. A
  rolling upgrade from an earlier release still migrates once: the
  earlier release's Migrate and this one's wait for each other.

## v0.72.1 → v0.73.0

### FAPIgo v0.71.0 and fapigo/sqlstore v0.7.0

OID4VCgo now requires FAPIgo v0.71.0, and its `sqlstore` tests and
passport-vdc fapigo/sqlstore v0.7.0; see FAPIgo's UPGRADING.md.

- **Wire FAPIgo's sqlstore through `Batching()`** to keep the batched
  revocation checks and token records fapigo/sqlstore v0.6.0 gave
  without it: `Grants: asDB.Grants().Batching()` and
  `Revocation: asDB.Revocation().Batching()` in
  `server.Dependencies`, and `Revocation.Batching()` from
  `fapisqlstore.ResourceServer` for a separate Credential Endpoint.
  `serverresource` takes its revocations from the server's
  `Dependencies`, so it batches with them. Without the adapters every
  answer is the same, from a query per key.
- **memstore's `RevocationStore` and `GrantStore` lose `IsAnyRevoked`
  and `RecordIssuedTokens`:** call `IsRevoked` per key, or
  `RecordIssuedAccessToken` then `RecordIssuedRefreshToken`.

### Wallet Provider (`walletprovider`)

- **An App Attest key registers one instance.** `Register` refuses
  evidence whose credential another instance registered with
  (`VerifiedEvidence.CredentialID`, which `appattest.EvidenceVerifier`
  sets to the App Attest key ID) with `ErrInstanceKeyRegistered`
  (`409 instance_key_registered`), as Apple asks a server to refuse a
  key ID it has seen. `InstanceStore.Create` enforces it, atomically,
  through the new `Instance.CredentialID`: a custom store keeps the
  field and returns `ErrExists` for a non-empty one another instance
  has (a `UNIQUE` column, `NULL` when empty), as
  `walletprovidertest.TestInstanceStoreContract` now checks; sqlstore's
  and the in-memory store do. A store that doesn't still works, without
  the check. Instances registered before have no `CredentialID`: a
  new registration with one of their App Attest keys isn't refused.

### sqlstore (v0.10.0)

- **Migration 0014 adds `oid4vc_walletprovider_instances.credential_id`**
  with a `UNIQUE` index. Run `Migrate` before deploying: `CheckSchema`
  fails without it. A replica from before, running beside, inserts
  `NULL` and so skips the check for the instances it registers.
  On PostgreSQL, adding the column takes an `ACCESS EXCLUSIVE` lock on
  `oid4vc_walletprovider_instances`. Reads and writes to that table wait
  until the unique index has been built and migration 0014 commits.
  On idle local tables with 100,000 rows and 256-byte records, the DDL
  took 76 ms on PostgreSQL 17.12 and 71 ms on 18.7, before commit.
  Rehearse with your own table size and allow for the wait to acquire the lock.

## v0.72.0 → v0.72.1

### Wallet Provider (`walletprovider`)

- **Evidence after registration must be of the Kind the instance
  registered with**, as well as from its platform and app: an
  instance registered with `apple-app-attest` evidence is refused
  evidence another iOS verifier reads, which would skip App Attest's
  assertion and counter checks. A provider whose instances send a
  different Kind later than at registration has them register again.
- **Mount `StatusLists` with `http.StripPrefix`** of
  `StatusListBaseURI`'s path, as the example and DEPLOYING.md now do:
  it serves `GET /{start}/{n}`, so mounted under a path without
  stripping it every list answered `404`.

## v0.71.0 → v0.72.0

### sqlstore (v0.9.1)

- **Migration 0013 drops the `oid4vc_status_list_counts` view**, which
  0010 left so that a replica from before v0.69.0 still counted a
  list's reserved indices. Finish upgrading every replica to v0.69.0
  or later before running `Migrate`: once the view is gone, an older
  one can no longer count a list's reserved indices, so its Allocator
  fails. A query of your own that read the
  view reads `SUM(reserved)` from `oid4vc_status_list_count_shards`
  grouped by `uri` instead, or calls `StatusIndices().Reserved`.

## v0.69.0 → v0.70.0

### Issuer (`issuer`)

- **A stateless c_nonce is spent under an Owner of its own**
  (`"c_nonce spent by " + Config.Issuer`), and an issuer without
  `NonceKeys` refuses a stateless nonce with `invalid_nonce` rather
  than consuming it from the store. In v0.69.0 a spent nonce's record
  looked like an issued nonce's, so a replica without `NonceKeys`
  sharing the store accepted it again. A custom `NonceSpender` must
  refuse a `Spend` of a nonce recorded under any Owner, as
  `issuertest.TestNonceSpenderContract` now checks; sqlstore's and the
  in-memory store do. Until the last v0.69.0 replica is replaced,
  keep `NonceKeys` the same on every replica.
- **Rotate `NonceKeys` in two steps** under a rolling deploy: deploy
  the new key after the old one everywhere, then first, then drop the
  old one after `NonceLifetime` (`Dependencies.NonceKeys`). Putting the
  new key first in one step makes a replica that hasn't taken it yet
  refuse nonces another issued with it.

### Status lists (`statuslist`)

- **A `Cache` with a `Store` should have a `StoreKey`** (at least 32
  random bytes, kept elsewhere than the store's records and the same
  across processes). A 304 confirms the validators a kept record names,
  not the token kept with them, so without a key anyone able to write
  the store could bring back a token from before a revocation. Without
  a key, a kept token is now used on a 304 only within the Cache's
  `MaxAge` of its iat (and its iat plus ttl, if sooner); an older one is
  downloaded, which costs a download per list on a launch more than
  `MaxAge` after its token was issued. Records written before this
  release carry no MAC: with a key, they're dropped and downloaded once.
- `NewDirCacheStore` refuses a directory anyone can write to.
- While another replica holds the lease on signing a shared token
  (`Publisher.Tokens`), a replica now waits on it only for a bounded
  time, then signs its own: a holder that can't sign no longer keeps the
  others serving a token from before a revocation. A custom
  `TokenStore` needs no change.
- `AllocateN` counts a list's reserved indices again every 64 indices
  it reserves there, so a batch larger than 64 makes a count per 64.

### Mobile (`status_cache_key`)

- The Swift and Kotlin libraries authenticate the lists
  `statusCacheDir` keeps with a key they make and keep (the Keychain;
  an Android Keystore key wrapping it), and pass it as
  `status_cache_key`. An app calling the framework directly with
  `status_cache_dir` should pass one too (ABI.md).

### SD-JWT VC (`credential/sdjwtvc`)

- **`Issue` refuses a self-signed `IssueOptions.IssuerCertificate`**
  given alone, as it did one given with intermediates (HAIP 1.0
  §6.1.1). Issue from a certificate a CA signed.
- **`Claims.VCTIntegrity` and Type Metadata's `extends#integrity` and
  `uri#integrity` must be integrity metadata strings** (draft-13 §7):
  `sha256-`, `sha384-` or `sha512-` and the base64 of a digest of that
  length. `Issue` and `TypeMetadata.Validate` refuse anything else.
- `Verify` accepts the transitional `vc+sd-jwt` typ (draft-13 §3.2.1)
  when a direct caller sets `VerifyOptions.AcceptLegacyTyp`. The wallet and
  verifier roles always require `dc+sd-jwt`.

### Verifier (`verifier`, `mdocdcapi`)

- **`BuildAuthorizationRequest` requires a `State`** when a credential
  query sets `require_cryptographic_holder_binding` to false (OID4VP 1.0
  §5.3), and refuses one with characters other than ASCII letters,
  digits, `-`, `.`, `_` and `~`. `Transactions` already sent one.
- **An Annex C credential's `CredentialQueryID` is its document type**
  (`mdocdcapi.Verified.Credential`), where it was empty, and
  `VerifyResponseDocuments` returns the documents, and runs `Accept`, in
  the order of `Pending.Documents`. An `Accept` that relied on the
  holder's order, or on an empty `CredentialQueryID`, must change.

### Wallet (`wallet`, `walletflow`)

- **A Verifier's `redirect_uri` with the `mdoc-openid4vp` or
  `eudi-openid4vp` scheme is refused**, as the other Wallet invocation
  schemes already were (`SubmitDirectPostResponse`, `Respond`), and so,
  in `walletflow`, is one with the scheme of the Wallet's own
  `Config.RedirectURI`: `Respond`, `Decline` and a refusal's redirect
  fail with `wallet.ErrResponseDelivered`, the response having reached
  the Verifier. Follow a redirect only from `Presented.RedirectURI`.
- **A DC API request for another `response_type` or `response_mode`**
  is a `wallet.RequestRejectedError` with `invalid_request`, which
  `StartDCAPIPresentation` returns as a `RequestRefusedError` carrying
  `{"error":"invalid_request"}` for the page, where it was an
  `ErrMalformedRequest`.

## v0.68.0 → v0.69.0

Upgrade sqlstore with it, to v0.9.0: they release together.

### Before rolling out: one `Migrate` (sqlstore v0.9.0)

Run `Migrate` once, from one process, before the first replica on
v0.69.0 starts: it applies migrations 0009 to 0012 in order, and an
older replica keeps working beside the migrated schema while the rest
roll out. What each does, and what it locks on Postgres:

- **0009** indexes `oid4vc_walletprovider_instance_keys`' `sweep_after`
  (a plain `CREATE INDEX`: writes to that table wait while it builds,
  a time that grows with its rows; a database without a Wallet
  Provider has none).
- **0010** keeps each status list's count of reserved indices in 32
  rows (`oid4vc_status_list_count_shards`), so concurrent reservations
  in one list no longer wait for each other. It holds
  `oid4vc_status_indices` against reservations only while it copies
  one count per list, so for as long as copying a row per list takes,
  not one per index. `oid4vc_status_list_counts` becomes a view
  summing the shards, so an older replica still counts correctly.
- **0011** adds `oid4vc_status_list_versions` and
  `oid4vc_status_list_tokens` (new tables), with a trigger that raises
  a list's version whenever one of its statuses changes, whichever
  release changes it.
- **0012** adds `oid4vc_status_list_tokens.signer`.

### Behaviour that changes without a code change

- **`CredentialRequest.PerCredential` runs for every Credential of a
  batch before the first is signed**, not between signings. A hook
  that relied on the earlier Credentials being signed already must
  change. The new `PerBatch` (also on `DeferredIssuance`) is called
  once with the whole batch: with `statuslist.Allocator.AllocateN` it
  reserves a batch's status indices in one round trip.
- **Keep one `statuslist.Allocator` per process** (per `Store`). It
  now validates its settings once and remembers which lists it found
  full, so one built per call starts afresh each time. Don't copy one
  once used; a change to `Lists`, `Bits` or `FillLimit` is still
  picked up.
- **`statuslist.Cache` keeps failures for `CacheOptions.MaxFailureAge`**,
  30 seconds by default. While a failed fetch is kept, checks of the
  same uri fail with its error and don't fetch again; while a token a
  check refused is kept, checks verify that token again and don't
  fetch it. So once a status list server recovers, or reissues a list
  checks refused, checks can take up to `MaxFailureAge` to see it. Set
  it shorter for a quicker retry, or call `Purge`.
- **`DB.Sweep` deletes Wallet Provider instance keys past their
  `RetainUntil`** (below).

### Status lists (`statuslist`, `identifierlist`)

- **A custom `IndexStore` must implement `Delete(ctx, uri)`**, which
  forgets every reservation of a list its caller no longer allocates
  from. `statuslisttest.TestIndexStoreContract` checks one;
  `MemoryIndexStore` and sqlstore's `StatusIndices` implement it
  (sqlstore's deletes in batches, and an interrupted one finishes when
  called again).
- **New: replicas can share signed tokens.** Set
  `statuslist.Publisher.Tokens` (and `identifierlist.Publisher.Tokens`)
  to sqlstore's `db.StatusListTokens()` when more than one replica
  serves a list: one replica then signs each list's token after a
  status changes, and the others serve it within `TokensCheck` (5
  seconds by default). Without it each replica signs its own, as
  before. A stored token is served only by a Publisher with the same
  signing certificate, so after a key or certificate rotation replicas
  sign afresh. A `TokenStore` of your own must keep each token as put,
  `Signer` included; `statuslisttest.TestTokenStoreContract` checks
  one.

### Issuer (`issuer`)

- `PerCredential`'s new order and `PerBatch`: see above.

### Wallet Provider (`walletprovider`)

- **Run `SweepStatusLists` periodically** (daily, say, from one
  process; running it concurrently or again is safe). It deletes the
  reserved indices of the periods' lists no longer served, which
  nothing else deletes, and gives instance keys recorded before this
  release a `RetainUntil` when the store implements the new
  `UnretainedInstanceKeyLister` (sqlstore's and the memory store do):
  a key on a period's list counts from that period's start, and one on
  the single list from v0.67.0 and before from the current period's.
- **Instance keys are kept for `Config.InstanceKeyRetention`** after
  the start of the last period they were used in: zero means 90 days,
  or three `StatusListPeriod`s when longer. A store may then delete
  one (`InstanceKey.RetainUntil`; sqlstore's `DB.Sweep` does, and a
  custom `InstanceKeyStore` that never does is still correct). Size it
  for the longest an issuance may go unused and still be refreshed:
  after deletion a Wallet Attestation for the key needs fresh
  evidence, which Android Key Attestation can't give for an existing
  key, and a Key Attestation naming it is refused with
  `unknown_instance_key`; the credential must be issued again.
- **Delete the single status list from v0.67.0 and before** (your old
  `Config.StatusListURI`) once, with `IndexStore.Delete`: it hasn't
  been served or changed since v0.68.0, and nothing else deletes it.
- **Set `Dependencies.StatusListTokens`** (sqlstore's
  `db.StatusListTokens()`) when more than one replica serves the
  provider's status lists, as for `Publisher.Tokens` above.

### Mobile (the Swift library)

- **The Swift library runs on iOS 15.** Its package and XCFramework
  now require iOS 15 or later, where they required iOS 16. Nothing
  changes for an app on iOS 16 or later. Neither the ABI nor the
  Kotlin library changes.
- **`ProximityTimeouts` is in seconds on iOS 15.**
  `ProximityTimeouts(connectSeconds:requestSeconds:idleSeconds:)` and
  the `connectSeconds`, `requestSeconds` and `idleSeconds` properties
  (`TimeInterval`) work on every version. The `Duration` initializer
  and the `connect`, `request` and `idle` properties are still there,
  and code using them still compiles unchanged, but they're now
  `@available(iOS 16.0, macOS 13.0, *)`. An app lowering its own
  deployment target to iOS 15 uses the seconds forms, or puts its
  `Duration` code behind `if #available(iOS 16.0, *)`.

## v0.67.0 → v0.68.0

### Wallet Provider (`walletprovider`)

Status lists now rotate by period, so a provider's capacity is the
instance keys used in a period, not every one ever recorded.

- **`Config.StatusListURI` is `Config.StatusListBaseURI`**: the lists
  are under it, at `{base}/{start}/{n}`, so it has no query and doesn't
  end in `/`. With `Handler` at the provider's URL it's that URL
  followed by `StatusPath`, as `StatusListURI` was.
- **`Config.StatusListPeriod`** is new: how long one period's lists
  hand out indices, by default `DefaultStatusListPeriod` (7 days); a
  whole number of seconds, at least `WalletAttestationTTL` and
  `KeyAttestationTTL`, and at most a year. Changing it can make a live list unavailable or reuse an
  existing URI. Keep every replica and administrative job on the same
  period and follow the sweep precautions in DEPLOYING.md.
- **`Config.StatusListSize` is per list**, and a period has up to
  `MaxStatusListsPerPeriod` (64) lists, of which half of each is
  handed out: size it for the instance keys used in a period. When
  they're all used, an attestation for a new key, or for one moving
  to the period, fails until the next period.
- **`Provider.StatusList()` is `Provider.StatusLists()`**, an
  `http.Handler` serving `GET /{start}/{n}` relative to
  `StatusListBaseURI`. `Handler` serves it under `StatusPath`;
  `GET StatusPath` itself is now `404`.
- **Custom `InstanceKeyStore`s implement `Update`**, a compare-and-swap
  on the new `InstanceKey.Revision`, like `InstanceStore.Update`, and
  `Create` stores Revision 1. `InstanceKey` also gains `PreviousStatus`;
  store it. `walletprovidertest.TestInstanceKeyStoreContract` checks
  both. sqlstore's needs its migration 0008 (below).
- **Attestations issued before the upgrade fail status checks** until
  they expire (within their TTL, a day at most): they name the old
  single list, which is no longer served. Each recorded instance key
  moves to the current period's lists at its next attestation, and a
  suspended or revoked instance still gets none.

### sqlstore (v0.7.1 and v0.8.0)

- **Run `Migrate`.** Migration 0007 keeps a count of each status
  list's reserved indices and adds a partial index over the indices
  with a status, so `StatusIndices().Reserved` and `Statuses` no longer
  read every row of a list. `CheckSchema` fails until it has run. A
  release before it still runs against the migrated schema, so migrate
  first, then roll out. On PostgreSQL the index build blocks writes to
  `oid4vc_status_indices` while it runs: about two seconds for a list
  of eight million indices.
- **Run `Migrate` again for migration 0008**, from the release after
  v0.7.1. It adds a `revision` column to
  `oid4vc_walletprovider_instance_keys`, which
  `WalletProviderInstanceKeys().Update` compares and increments; a row
  from before is at revision 1. `CheckSchema` fails until it has run.
  A release before it still runs against the migrated schema, so
  migrate first, then roll out.
  PostgreSQL takes an `ACCESS EXCLUSIVE` lock on
  `oid4vc_walletprovider_instance_keys` and scans the existing rows to
  validate the new `CHECK` constraint. Reads and writes to that table
  wait until migration 0008 commits. With 100,000 rows and 256-byte records
  on an idle local database, the DDL took 28 ms on PostgreSQL 17.12 and
  62 ms on 18.7, before commit.

## v0.66.0 → v0.67.0

### Wallet (`walletflow`)

- **`WalletProvider.KeyAttestation` takes the issuance's instance
  key:** `KeyAttestation(ctx, instanceKey crypto.PublicKey, keys
  []*ecdsa.PublicKey, nonce string)`. `instanceKey` is the key
  `WalletAttestation` was asked to attest first for the same issuance.
  Pass it to your provider (`walletprovider.KeyAttestationRequest.InstanceKey`,
  `instance_key` on `POST /v1/key-attestation`), so the Key Attestation
  carries that key's status.
- An issuance that redeems a pre-authorized code without client
  authentication (or refreshes a grant that has none) has no instance
  key of its own. For a Key Attestation it now makes one, has
  `WalletAttestation` attest it, and deletes it when the issuance ends.
  This needs `Config.ClientID`. Without one, the credential request
  fails with `ErrProofUnsupported`.
- `walletflowtest.Provider` gives a Key Attestation only for an
  instance key it gave a Wallet Attestation for.

### Mobile (ABI 15; the Swift and Kotlin libraries)

- **`ABIVersion` is 15.** The Swift and Kotlin libraries refuse a
  framework built for another version: upgrade them together.
- **A `WalletProvider` of your own receives the instance key.**
  Swift: `keyAttestation(instanceKey:keys:nonce:)`. Kotlin:
  `KeyAttestationRequest.instanceKey` (a `KeyEvidence`), or
  `keyAttestation(instanceKey, keys, nonce)` for a provider that takes
  JWKs alone. Gomobile: `KeyAttestation(instanceKeyJWK, keysJWK,
  nonce)`. Send it to your backend as the Key Attestation's
  `instance_key`.

## v0.65.1 → v0.66.0

### Wallet Provider (`walletprovider`)

An instance is now one installation with a stable *registration key*,
and a Wallet Attestation's `cnf` is a per-issuance *instance key*
with its own status list index, so issuers can't link one issuance to
another (HAIP 1.0 §4.4.1).

- **`RegisterRequest.InstanceKey` is `RegistrationKey`**, with
  evidence over a challenge for the new `PurposeRegistration`
  (`"registration"`). `PurposeInstance` (`"instance"`) now binds an
  instance key's evidence. The registration key signs every request
  (`SignRequest`, `Client`'s `registrationKey` argument) and is never
  an instance key.
- **`Instance.Status` is gone**, and registering reserves no status
  index. Each instance key (`InstanceKey`) gets one when it's recorded.
- **`Dependencies.InstanceKeys` is required**: an `InstanceKeyStore`
  (`MemoryInstanceKeyStore` for tests;
  `walletprovidertest.TestInstanceKeyStoreContract` checks your own;
  sqlstore's is `DB.WalletProviderInstanceKeys`, from its migration
  0006, so run `Migrate`).
- **`WalletAttestationRequest` takes `InstanceKey`**, and, the first
  time an instance asks for that key, `Challenge` (`PurposeInstance`)
  and `Evidence` for it. A key already recorded for the instance needs
  neither. A key recorded for another instance, or the instance's
  registration key, is refused with `ErrInstanceKeyRegistered`.
- **`KeyAttestationRequest` takes `InstanceKey`**, the issuance's
  recorded instance key, whose status the Key Attestation carries; an
  unrecorded key is refused with the new `ErrUnknownInstanceKey`.
- **`Suspend`, `Resume` and `Revoke` set the status of every one of
  the instance's instance keys.**
- **Size `Config.StatusListSize` for issuances**, not instances: each
  new instance key uses an index for good.
- **The `/v1/` protocol changed** (mobile/WALLET_PROVIDER.md):
  `POST /v1/instances` takes `registration_key` over a `registration`
  challenge; `POST /v1/wallet-attestation` takes `instance_key`, and
  `challenge` and `evidence` for a new one; `POST /v1/key-attestation`
  takes `instance_key`; and a Key Attestation for an unrecorded
  instance key is `400 unknown_instance_key`. No released client spoke
  the old protocol.
- **Instances stored before** were registered with what is now an
  instance key, and carry a status index nothing will set any more:
  register them again.

## v0.64.0 → v0.65.0

### Credential status (`walletflow`)

- **`CheckStatus` checks a held credential's issuer certificate
  again.** Besides its status and identifier lists, it now verifies
  each live copy's signing chain (an SD-JWT VC's `x5c`, an mdoc's
  IssuerAuth `x5chain`) under the issuer roots and leaf policy
  configured now and against `Config.IssuerRevocation`, with the CRLs
  held then. A copy whose signer, or a CA above it, has been revoked
  since, or whose chain no longer verifies under the roots, is marked
  with the new `CredentialCopy.IssuerUntrusted` and isn't chosen for a
  presentation ahead of one without it; once no copy is left that
  isn't, the credential is `StatusInvalid`. This isn't final, unlike a
  list's revocation: the next check decides it again, so a CRL that no
  longer lists the certificate makes the credential valid again.
- **A credential with no status or identifier list is checked too**
  when it carries a chain and the Wallet has roots for it: `CheckStatus`
  used to return it unchanged, with an empty `Status`, and now records
  one (`StatusValid` when its chain passes). Only a credential with
  nothing to check — no list and no chain, or no roots configured for
  it — is returned as it is.
- **No current CRL is `StatusUnknown`, not an error.** A chain whose
  revocation `certrevocation.CRLs` can't decide for want of a current
  CRL (`certrevocation.ErrNoCurrentCRL`) — the issuer's under
  `IssuerRevocation`, or a status list signer's under
  `StatusRevocation`, which used to fail `CheckStatus` — now records
  `StatusUnknown`. Refresh the lists and check again. A Checker's other
  failures to decide are still errors.
- **`CredentialStatus.Reason`** says why a status is what it is:
  `ReasonStatusList`, `ReasonIdentifierList`,
  `ReasonIssuerCertificateRevoked`, `ReasonIssuerUntrusted`,
  `ReasonNoCurrentCRL` or `ReasonUnrecognizedStatus`; `""` for
  `StatusValid` and for a status recorded before. A `CredentialStore`
  of your own must keep it and `CredentialCopy.IssuerUntrusted`, as
  `storetest.TestCredentialStoreContract` now checks; one that stores
  the record as JSON, sqlstore's among them, already does.

## v0.63.0 → v0.64.0

### Status lists (`statuslist`, `identifierlist`, `walletflow`)

- **A wallet keeps the status lists it fetched.** `walletflow`'s
  `CheckStatus` now checks through a `statuslist.Cache`
  (`Dependencies.StatusCache`, or one of the Wallet's own), so a status
  changed at its issuer is seen once the kept list expires: at the
  earliest of its exp, its iat plus ttl, and 5 minutes
  (`statuslist.DefaultCacheMaxAge`) after it was fetched. Each check
  still verifies the kept list for its own credential. To see a change
  sooner, pass a Cache with a shorter `MaxAge`, or call its `Purge`.
  The mobile Wallet and proximity reader share one Cache per process.
  `statuslist.Checker` and `identifierlist.Checker` cache nothing
  unless given a `Cache`.
- **A Fetcher reuses its transport.** A `statuslist.Fetcher` copies
  its `HTTP.Transport` (or `http.DefaultTransport`) once per address
  policy and reuses the copy, keeping connections alive between
  fetches, where it copied it on every fetch. Changes made to that
  Transport after its first fetch are no longer seen: configure it
  before use, as `http.Transport` asks.

### Verifier (`verifier`)

- **A `TransactionStore` keeps `Transaction.MdocEncryptionInfo`**, set
  for the new org-iso-mdoc requests (`Transactions.BeginMdocDCAPI`). A
  store built on `TransactionCodec`, sqlstore's among them, already
  does; a store of your own must persist the field too.
  `verifiertest.TestTransactionStoreContract` checks it, and
  `BeginMdocDCAPI` refuses a store that drops it. `TransactionCodec`'s
  records keep their version and seal: those written before still
  open. An earlier release can't read an org-iso-mdoc request's record
  (an unknown field), so finish upgrading every instance sharing a
  store before beginning one.
- **`verifier.Reason` has a new value**, `ReasonMdocDCAPIResponse`, for
  an org-iso-mdoc response that didn't decrypt or verify: a `switch`
  over the reasons handles it.

### mdoc curves (`credential/mdoc`, `proximity`, `mdocdcapi`, `verifier`, `wallet`, `issuer`, `statuslist`, `identifierlist`)

ISO/IEC 18013-5 has an mdoc reader support every curve it lists. Of
those, P-384 and P-521 are now supported alongside P-256 and Ed25519,
with ES384 (`oid4vci.COSEES384`, COSE -35) and ES512
(`oid4vci.COSEES512`, -36). Material that was refused with an error
naming its curve is now accepted:

- **Verifiers and readers** verify an IssuerAuth, device signature or
  reader authentication signed on P-384 or P-521, with the algorithm of
  the verified key's curve; a COSE_Key with crv 2 (P-384) or 3 (P-521)
  is a device key. A header marked with RFC 9864's ESP384 (-51) or
  ESP512 (-52) verifies as ES384 or ES512, as ESP256 (-9) does as
  ES256. Device MAC works on any of the three curves, with the device
  key and the reader's ephemeral key on the same one.
- **A proximity reader** accepts an EDeviceKey on P-384 or P-521 and
  generates its EReaderKey on the same curve; ephemeral keys on two
  curves are refused. A holder still generates its own on P-256.
- **Status and identifier lists:** a CWT token signed by a P-384 or
  P-521 key verifies, and `statuslist.Publisher` and
  `identifierlist.Publisher` sign with one. JWT tokens stay ES256 or
  EdDSA: a `statuslist.Publisher` whose signer is on P-384 or P-521
  must set `DefaultForm` to `FormCWT`, or it signs nothing, and answers
  a request for the JWT form alone 406 Not Acceptable.
- **An issuer** may set `MdocSigner.Alg` to ES384 or ES512 with a
  P-384 or P-521 signer. `New` now refuses an `MdocSigner` whose `Alg`
  isn't its signer's key's, which before failed each issuance instead.
- **A wallet**'s `VPFormats` matches an mdoc signed on P-384 or P-521
  against `issuerauth_alg_values` listing -35 or -51, or -36 or -52.

The brainpool curves and Ed448, which Go's standard library doesn't
implement, are still refused.

## v0.62.0 → v0.63.0

### Issuer (`issuer`)

- **A wrapped X5C verifier keeps its production checks.** New ran
  `X5CAttestationVerifier`'s and `X5CProofBindingKeyResolver`'s checks
  only when the dependency was one of those types itself. They're now
  each type's `CheckConfiguration` method (`ConfigurationCheck`), which
  New calls on any `AttestationVerifier` or `ProofBindingKeys`
  implementing it, so a type of your own embedding one is held to
  them: under `AssuranceProduction`, a `Revocation` choice
  (`certrevocation.NoCheck{}` to decline) and an explicit
  `IssuerBinding`. A wrapper holding one in a named field should
  implement `CheckConfiguration` by calling the field's.
- **`locations` is required with `authorization_servers`.** With
  `Config.AuthorizationServers` set, an access token's
  `openid_credential` authorization detail grants a configuration only
  when its `locations` lists `Config.Issuer` (OpenID4VCI 1.0 §5.1.1,
  §6.2), and `RedeemPreAuthorizedCode` refuses a Token Request's
  detail without `locations`, with `invalid_authorization_details`.
  Without it, a token from an Authorization Server several issuers
  share granted one issuer's configuration at every issuer with a
  configuration of that ID. Tokens this package mints already carry
  `locations` there; have your Authorization Server keep the ones the
  Wallet asked for.
- **Anonymous pre-authorized offers need a Transaction Code in
  production.** Under `AssuranceProduction` with
  `AnonymousPreAuthorizedCode`, `CreatePreAuthorizedOffer` refuses an
  offer with neither `TxCode` nor the new `NoTxCode`: without client
  authentication, whoever sees such an offer redeems it (OpenID4VCI
  §3.5). Set `NoTxCode` to offer without one deliberately, with a
  short `Lifetime`. For both authenticated and anonymous clients, deliver a
  Transaction Code separately. Wallet Attestation leaves the offer transferable
  to another eligible installation.
- **A Notification Endpoint needs a lifetime in production.** Under
  `AssuranceProduction`, New refuses `Endpoints.Notification` without
  a positive `Limits.NotificationLifetime`: each record names the
  client and subject, and one that never expired was never swept.
- **The deprecated `MetadataHandler` doesn't fall back to unsigned
  metadata in production.** Given a signer `NewMetadataHandler`
  refuses, it now answers every request with a server error under
  `AssuranceProduction`. Use `NewMetadataHandler`, which refuses the
  signer up front.

Not breaking, but worth knowing: `New` now keeps its own copy of the
`Config`, and `Metadata` returns a copy, so changing either afterwards
no longer changes what the Issuer enforces. `Prepare` gets the claims
the token's authorization detail asks for
(`CredentialRequest.AuthorizedClaims`, or `ResolveAuthorizedClaims`
for a direct caller). And jwt proofs naming their key by `kid` beside
a `key_attestation`, carrying an optional `key_attestation` an issuer
doesn't verify, or, without a Nonce Endpoint, a key attestation issued
earlier, are now accepted, as OpenID4VCI 1.0 Appendix F.1 allows.

### Verifier (`verifier`, `mdocdcapi`)

- **Production needs a store that seals transactions.** Under
  `AssuranceProduction`, `NewTransactions` refuses a store that doesn't
  implement the new `verifier.SealingStore` returning true: one that
  keeps each transaction's response decryption key and disclosed claims
  in plaintext. `sqlstore`'s `TransactionStore` seals when its
  `TransactionCodec` has a `Sealer`, or now, when it has none, when its
  DB has one. A store of your own implements `SealsTransactions`. Where
  the store is as protected as the Verifier's keys, set
  `TransactionsConfig.UnsealedStore`.
- **`sqlstore` seals transactions with the DB's Sealer.** On a DB with
  `Options.Sealer`, `DB.Transactions(verifier.TransactionCodec{})` now
  seals, and no longer reads the unsealed transactions it wrote before:
  a request in flight when you upgrade fails. Upgrade when none is.
- **Production bounds `TransactionsConfig.Lifetime`** by
  `MaxProductionTransactionLifetime`, an hour.
- **A request for a format the Verifier can't verify is refused.**
  `BuildAuthorizationRequest` and `BuildDCAPIAuthorizationRequest`, and
  so `Begin` and `BeginDCAPI`, refuse a credential query whose format
  isn't `dc+sd-jwt` or `mso_mdoc`, or isn't in
  `Config.VPFormatsSupported`. List each format you ask for
  (`SDJWTVCFormatSupport`, `MdocFormatSupport`).
- **`DiscardedPresentation.Reason` is fixed text.** It describes the new
  `Code` field rather than repeating the verification error, some of
  which the presentation's sender wrote; `Err` keeps the error, for logs
  only, and isn't stored.
- **An SD-JWT VC's array index matches any disclosed element.** A
  presentation leaves out the array elements it doesn't disclose, so the
  verifier can't check an index's position: `["nationalities", 1]` is
  answered by any disclosed nationality, and its `values` by any
  disclosed one's. This library's Wallet's answer to an index past 0,
  refused before, now verifies. Don't rely on an element's position in
  a presented SD-JWT VC.
- **`mdocdcapi` requests expire.** `BuildRequest` sets
  `Pending.ExpiresAt` (`RequestParams.Lifetime`, five minutes by
  default, at most an hour), and `VerifyResponse` refuses a response
  after it (`ErrRequestExpired`), or a `Pending` without one. Keep the
  `Pending` whole, and server-side.

### Status lists (`statuslist`)

- **A status check must bind the list's signer.** `Checker`,
  `CheckX5C` and `CheckCWTX5Chain` used to accept any Status List
  Token signer under their roots when `VerifyOptions` set neither
  `Issuer` nor `IssuerKey`: under roots several issuers share, any of
  them could sign a list deciding another's credential's status.
  They now refuse such a check unless the new
  `VerifyOptions.UnboundSigner` decides the signer, as
  `identifierlist`'s already did. Set `Issuer` or `IssuerKey` from
  the credential, or `UnboundSigner` to a policy of your own, or to
  `statuslist.AnyListSigner` where every signer under the roots may
  decide every credential's status (roots of one issuer alone). A
  `verifier.StatusPolicy`, `walletflow` and the mobile reader already
  bind the signer and need no change.
- **Token size follows `MaxTokenBytes`.** Tokens were capped at 1 MiB
  whatever `Fetcher.MaxBytes` said. `VerifyOptions.MaxTokenBytes`
  (default `DefaultMaxTokenBytes`, 1 MiB, at most
  `MaxTokenBytesLimit`) now sets the cap, and a `Checker` takes its
  `Fetcher.MaxBytes` when it's unset. `Publisher.Token` refuses a
  token over its own `MaxTokenBytes` (same default) instead of serving
  one Relying Parties refuse: a one-bit list of 16 million entries,
  say, needs both raised.
- **`Publisher` checks its times.** A `TTL` or `Lifetime` under a
  second, or a `TTL` longer than the `Lifetime`, now fails `Token`
  (and `ServeHTTP` with a 500) at once; it made every request fail
  before. `ServeHTTP` now serves the form an `Accept` header prefers
  by q, and never one it excludes with `q=0`.

### JOSE and COSE (all roles)

- **Small-order Ed25519 keys are refused when verifying.** A key of
  small order verifies a forged signature over any message. Parsing a
  JWK or COSE_Key, and a certificate's leaf, refused one; a key your
  own resolver returns (a `ProofBindingKeyResolver`,
  `SDJWTVCIssuerKeyResolver`, `AttestationVerifier`,
  `statuslist.VerifyOptions.IssuerKey`) now is too.
- **`typ` is compared as a media type everywhere.** `application/`
  forms and other cases (`application/kb+jwt`, `DC+SD-JWT`) are
  accepted for the SD-JWT VC, Key Binding JWT, jwt proof, Key and
  Wallet Attestation, Request Object, signed metadata and
  registration checks (RFC 7515 §4.1.9), as for status lists.
- **Out-of-range times are refused.** A Request Object's `exp` or
  `nbf`, or signed metadata's `iat`, `exp` or `nbf`, before 1970 or
  past year 9999 is refused rather than wrapped. A Key Attestation's
  `iat` and `exp` may be fractional.
- **`_sd_alg` only at the top level.** An SD-JWT with `_sd_alg` in a
  nested object, or a Disclosure named `_sd_alg`, is refused (RFC 9901
  §4.1.1).

### Wallet (`walletflow`, `wallet`)

- **`PendingDeferred` keeps the type requested.** It has `Format`,
  `VCT` and `DocType`: a `DeferredStore` of your own must keep them
  (`walletflow/storetest` checks every field; sqlstore's and the mobile
  stores do). A deferred credential polled after a restart, whose
  configuration now issues another type, is refused with
  `ErrReissueRequired` and settled, not stored. Records stored before
  aren't checked.
- **A refresh keeps the type too.** `RefreshCredential` returns
  `ErrReissueRequired` when the configuration's format, vct or doctype
  differs from the stored credential's: receive it again from a new
  offer.
- **Revoked and expired credentials aren't picked.** A copy
  `CheckStatus` found revoked ranks with an expired one, so a valid copy
  is presented first; `StoredCredential.Presentable` reports whether a
  Verifier could accept a credential now, a presentation lists those it
  couldn't last, and `DefaultSelection` never picks them (it returns
  `ErrNoMatchingCredential` when only those would answer).
- **Wallet invocation schemes in `redirect_uri`.** A Verifier's
  `redirect_uri` to `openid4vp`, `haip-vp`, `openid-credential-offer` or
  `haip-vci` is refused, as `http` and `javascript` were.
- **A signed presentation is sent even when its context is cancelled.**
  `Respond` posts on a context detached from the caller's, for up to 30
  seconds, once the presentation is signed.

## v0.61.0 → v0.62.0

### Authorization details (`oid4vci`)

- **Dropping every `credential_identifiers` entry is refused.**
  `AuthorizationDetailRARDefinition`'s `ValidateNarrowing` used to
  accept a token request (exchanging a code or a CIBA `auth_req_id`,
  or refreshing) whose `openid_credential` object left out all the
  identifiers its grant held. The access token then carried none, so
  the Wallet could ask for the configuration by
  `credential_configuration_id`, for whatever dataset the Credential
  Endpoint's `Prepare` picks rather than the one consented to, and the
  Token Response broke OpenID4VCI 1.0 §6.2, which requires them. Such
  a token request is now refused with `invalid_authorization_details`:
  keep a non-empty subset of the grant's identifiers, or send no
  `authorization_details` to keep the grant as it is.
- **Malformed objects are refused.** Every `openid_credential` object
  (`Validate`) is refused, with `invalid_authorization_details`, when
  `credential_identifiers`, `locations` or `claims` is an empty array,
  a location is empty, a claims `path` isn't a non-empty array of
  strings, nulls and non-negative integers (Appendix B.1), or two
  claims share a path (Appendix B.3). Leave a member out rather than
  sending it empty.
- **`ClaimsDescription.Validate` accepts decoded indices.** A path
  index decoded from JSON (a `float64`) is accepted when it's a
  non-negative integer; `CredentialMetadata.Validate` refused every
  one before.

### Verifier (`verifier`)

- **Sealed fields are bound to who may read the result.**
  `TransactionCodec` with a `Sealer` now binds the response decryption
  key and the result to the transaction's owner, browser binding hash,
  `same_device`, origin and query, not just its ID: someone who could
  write to the store but hadn't the key could rewrite the browser
  binding hash or owner and have `Lookup` hand them the result. A
  sealed record written by v0.61.0 or earlier no longer opens
  (`sqlstore.ErrRecordFormat` from `sqlstore`'s store): a request in
  flight when you upgrade fails, and a completed one's result is lost —
  at most `TransactionsConfig.Lifetime`'s worth, twice over. Upgrade
  when no request is in flight, or accept those failing. Records
  written without a `Sealer` are unaffected.
- **`RequestURIBase` and `RedirectURI` are checked as endpoint URLs.**
  `NewTransactions` checks both with `fapi.ParseEndpointURL`, as
  `Config.ResponseURI` already was: one with userinfo
  (`https://user:pw@…`, even a bare `@`) or a host that isn't ASCII is
  refused. Give an internationalized domain name as its `xn--` A-label.

## v0.60.0 → v0.61.0

### FAPIgo v0.69.0 (`issuer`)

OID4VCgo pins FAPIgo v0.69.0. See FAPIgo's UPGRADING.md, `## v0.69.0`,
for its own changes; these are the ones that reach an issuer running
`fapigo/server` beside `issuer`.

- **Attester certificates with large RSA keys are refused.** A Wallet
  Attestation whose `x5c` carries an RSA key over 4096 bits, or with an
  exponent other than 65537, is refused with `invalid_client`. Use
  2048–4096-bit RSA with e = 65537, or EC.
- **Token bindings must be passed unchanged.** `IssueAccessToken` and
  `IssueRefreshToken` refuse, with a `server_error`, a `TokenBinding`
  or `AttestedClient` changed after `VerifyTokenRequestBinding` or
  `AuthenticateAttestedClient` returned it. Pass both as returned, for
  the current request, as the passport-vdc demo's pre-authorized code
  Token Endpoint does
  ([`issuerapp/preauth.go`](examples/passport-vdc/issuerapp/preauth.go)).
- **Pushed request parameters are bounded.** `state`, `nonce`, `scope`,
  `login_hint` and `acr_values` over 4 KiB, `id_token_hint` over 16
  KiB, and `code_challenge` or `dpop_jkt` over 128 bytes are refused
  with `invalid_request`.
- **At most eight `BeginAuthorization` calls per `request_uri`.** The
  ninth returns a `LocalErrorResponse` with `invalid_request_uri`. Call
  it once per visit and keep the `InteractionHandle`.
- **No query or bare `#` in URLs.** `Config.Issuer` with a query, and an
  issuer, endpoint or redirect URI ending in a bare `#`, are refused.

### fapigo/sqlstore v0.4.0

passport-vdc and `sqlstore`'s tests pin fapigo/sqlstore v0.4.0. Its
`Migrate` and `CheckSchema` refuse a SQLite file not in WAL mode: open
it with `?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)`, as
`sqlstore`'s docs already say. Its own `AESGCMSealer` refuses a weak
key, as `verifier.AESGCMSealer`, which passport-vdc and `sqlstore`'s
docs use, now does too (see Verifier below). A Credential Endpoint running in the
Authorization Server's process keeps using `serverresource.NewVerifier`
with the server's `Dependencies`; one running apart takes its stores
from fapigo/sqlstore's new `ResourceServer`.

### Certificate chains (all roles)

- **Large RSA keys are refused.** Every certificate chain OID4VCgo
  verifies — `x5c` and `x5chain` from issuers, wallets, verifiers,
  attesters and mdoc readers — now refuses a certificate whose RSA key
  is over 4096 bits or has an exponent other than 65537, before any
  signature is checked with it. Checking a signature with an unbounded
  key cost milliseconds each, and path building tries many. Use
  2048–4096-bit RSA with e = 65537, or EC. Trust anchors you configure
  aren't checked, unless a chain sent to you carries one too.
- **Your own signing chains are checked too.** The chains you
  configure to sign with are checked when they're set up or used, so
  one carrying such a key now fails there: `verifier.Config`'s
  `ClientCertificate` and `ClientCertificateChain` (`verifier.New`),
  an issuer's signers' certificates and intermediates (`issuer.New`),
  `issuer.SignMetadataJWS`'s, `sdjwtvc.IssueOptions`'
  `IssuerCertificate` and `IssuerIntermediates`, a Key Attestation's
  `x5c` (`attestation`), and a status list's or identifier list's
  signer chain (`statuslist`, `identifierlist`).

### Verifier (`verifier`)

- **`AESGCMSealer` refuses weak keys.** A key that's one byte repeated
  (all zeros, say), or all printable text — a passphrase, or a hex or
  base64 key not yet decoded — is refused, as fapigo/sqlstore's
  `AESGCMSealer` now refuses one. Generate 32 bytes with `crypto/rand`
  and decode an encoded key before passing it. Records sealed under
  such a key open only with a `TransactionSealer` of your own over it,
  beside the new one (fapigo/sqlstore's `RotatingSealer` takes both),
  until they expire: `AESGCMSealer`'s doc gives the layout it must
  read.

### sqlstore

- **SQLite must be in WAL mode.** `Migrate` and `CheckSchema` refuse a
  SQLite database whose `journal_mode` isn't `wal`: without it, most
  reads made under concurrent requests failed. Open it with
  `?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)`, as the
  package documentation already said.

### URLs (`verifier`, `mdocdcapi`)

- **No query or fragment where a URL is extended or compared.**
  `TransactionsConfig.RequestURIBase` with a query or a fragment, even
  a bare `?` or `#`, is refused: each request's `request_uri` is it
  with `/` and the request's ID appended, which landed in the query or
  fragment instead of the path. `RedirectURI` with a fragment is
  refused: the Wallet sends the browser there with the
  `response_code` in the query; a query is still allowed. An origin
  (`Origins`, and the origin a wallet's platform reports to
  `mdocdcapi`) ending in a bare `?` or `#` is refused, as one with a
  query or fragment already was: no browser serializes an origin so.

## v0.57.1 → v0.60.0

### Authorization details (`oid4vci`)

- **Dropping locations or claims is refused.**
  `AuthorizationDetailRARDefinition`'s `ValidateNarrowing` (a token
  request exchanging a code or a CIBA `auth_req_id`, or refreshing)
  and `ValidateGrant` (consent) used to accept an `openid_credential`
  object with no `locations` or no `claims` where the wider one had
  them. Without `locations` the access token was good at any Credential
  Issuer sharing the Authorization Server, and without `claims` the
  claims limit was gone. Such a token request is now refused with
  `invalid_authorization_details`, and such a grant fails consent:
  keep a non-empty subset of the granted (or requested) `locations`
  and `claims`. Dropping every `credential_identifiers` entry is still
  accepted.

### FAPIgo v0.68.0 (`issuer`)

OID4VCgo pins FAPIgo v0.68.0. See FAPIgo's UPGRADING.md, `## v0.68.0`,
for its own changes; these are the ones that reach you.

- **More attester certificates are refused.** An issuer whose
  Authorization Server verifies Wallet Attestations with
  `server.X5CAttesterChain` and the default leaf policy now refuses,
  with `invalid_client`, an attestation signed by a certificate that
  lists, or chains only through a CA restricted to, the ISO/IEC
  18013-5 mDL JWS or VICAL signer, the ISO/IEC TS 23220-4 mdoc document
  signer or reader, RFC 9336 document signing, or an RFC 6187 SSH
  extended key usage. Issue attesters a dedicated certificate; a
  Wallet Provider purpose of your own is still accepted.
- **No copy of a trust anchor in `x5c`.** An attestation whose `x5c`
  carries a certificate with the same subject and public key as a
  trust anchor, such as a re-issued or cross-signed copy, is refused.
  Send the signing certificate and its intermediates only.

### Credential Issuer (`issuer`)

- **A proof key's trust can be undecided.** A custom
  `ProofBindingKeyResolver` that can't decide a key's trust now (a DID
  Document's host answering 503, say) can wrap
  `issuer.ErrProofKeyTrustUndecided` in its error. The Credential
  Request is then answered with a server error rather than
  `invalid_proof`, and a deferred transaction stays pending
  (`ErrDeferredProofKeyTrustUnknown`) instead of being denied. Any
  other error still refuses the key.

### sqlstore

- **`Sweep` no longer deletes wallet authorizations.** An expired
  authorization in progress names the instance and DPoP keys it was
  started with, which only walletflow deletes, with the authorization,
  when it next lists them: deleted by `Sweep`, the authorization left
  its keys in the `KeyStore` for good. walletflow still forgets expired
  authorizations itself, so there's nothing to change unless you
  counted on `Sweep` emptying `oid4vc_wallet_authorizations`; its count
  no longer includes them.
- **A pre-authorized code whose Transaction Code column was changed is
  refused.** `PreAuthorizedCodeStore.Consume` now checks the readable
  `tx_code_hash` column against the code's sealed record before
  accepting it, and refuses one where they differ with an error
  wrapping `ErrRecordFormat` — a server error, not a wrong Transaction
  Code. Codes the store wrote itself always match.

### fapigo/sqlstore v0.3.0

passport-vdc and `sqlstore`'s tests pin fapigo/sqlstore v0.3.0. If you
run v0.2.0 with a `Sealer`, upgrade every instance sharing the database
at once, since a v0.2.0 instance can't open records v0.3.0 seals, then
run `SealRecords` once to re-seal the older records.

### Verifier (`verifier`)

- **A sealed record's result must stay sealed.** With a `Sealer`,
  `TransactionCodec.Unmarshal` now refuses a record carrying a
  plaintext `result`, and without one a record carrying a
  `sealed_result`. A custom store that rewrites records must keep the
  sealed fields as `Marshal` wrote them.

## v0.56.0 → v0.57.0

### Certificate revocation (`certrevocation`)

- **A trust anchor that isn't self-signed is checked.**
  `certrevocation.CRLs` now checks the last certificate of a verified
  path against its CA's CRL whenever it isn't self-signed, not only
  when it's a pinned leaf alone. An intermediate CA among the roots, as
  when a CA's whole chain is loaded as the trust anchors, was never
  checked: beside its root it gave a path ending at itself, which
  passed after the root had revoked it. Such a path now needs the
  intermediate's own CA certificate in `CRLs.Issuers`
  (`Refresher.Checker()` sets the Refresher's `Issuers`) and a current
  CRL from that CA, or it's refused with `ErrNoCurrentCRL`. Load only
  self-signed roots as trust anchors where revocation is checked; where
  an intermediate must stay among them, add its CA's certificate to
  `Issuers` and that CA's CRL distribution point to the Refresher. On
  mobile, that CA's certificate goes in `crl_issuers`.
- **Two Refresher issuers by one name.** `certrevocation.NewRefresher`
  refuses `Issuers` holding two certificates with the same subject name
  but different keys, unless `RefresherConfig.AllowSameNameIssuers` is
  set. The rollback floor is now kept per issuer name and key, so one
  such CA's lists no longer raise, or are refused by, the other's; a
  CA that re-keyed under its name may restart its CRL numbering. Set
  the option for a CA that re-keyed and still publishes CRLs under its
  old key too, and bind each of their URLs with `URLIssuers`; otherwise
  remove the certificate that doesn't belong. Floors persisted from
  `OnAccept` need no change: each is matched to the issuer whose key
  verifies it.

### Parsing

- **base64url is the RFC 7515 §2 alphabet only.** Every JWS, JWE and
  JWK segment and member, and every SD-JWT Disclosure, is refused if it
  holds a byte outside `A–Z a–z 0–9 - _`. A token that a producer broke
  across lines (`\r`, `\n`) or padded with `=` used to be read as the
  unbroken one; it is now refused. Producers that follow the RFCs never
  emit either.
- **JSON must be UTF-8.** Every JSON object this module parses (JOSE
  headers and claims, metadata, requests and responses) is refused if
  it holds bytes that aren't UTF-8 or a `\u` escape of an unpaired
  surrogate (RFC 8259 §8.1–§8.2, RFC 7493 §2.1), instead of reading
  either as U+FFFD.
- **A COSE header label may be in only one bucket.** A COSE_Sign1 or
  COSE_Mac0 (an mdoc's IssuerAuth, DeviceAuth, a CWT Status List
  Token) naming one header label in both its protected and unprotected
  headers is refused (RFC 9052 §3).

### mdoc (`credential/mdoc`)

- **`mdoc.Verify` refuses an MSO without `signed`, `validFrom` or
  `validUntil`**, or whose `validUntil` isn't later than its
  `validFrom` (ISO/IEC 18013-5 §9.1.2.4, §12.3.4). A missing timestamp
  used to read as the zero time, which `validFrom` passed.
- **`mdoc.Issue` refuses an IssuerAuth over 64 KiB**, the most
  `mdoc.Verify` accepts, instead of issuing an mdoc no reader built on
  this module would take. Each `Claims.Decoys` digest adds about 40
  (SHA-256) to 72 (SHA-512) bytes, so a configuration near `MaxDecoys`
  in more than one namespace, or with SHA-512, now fails at issuance:
  lower the counts.

### Wallet (`proximity`, `mdocdcapi`, `walletflow`, mobile)

- **A requested identifier may not hold a line or paragraph separator
  or a format character.** A proximity or Digital Credentials API mdoc
  request naming a docType, namespace or data element with U+2028,
  U+2029 or any Unicode format character (Cf: zero-width space, word
  joiner, byte order mark, soft hyphen, tag characters, as well as the
  bidirectional ones already refused) is refused as invalid, as one
  with a control character already was.
- **Error text is cleaned like display text.** Text from an issuer,
  Authorization Server or Verifier that `walletflow` puts in an error
  (`AuthorizationDeniedError`), and every mobile `Error.Message`, now
  has line and paragraph separators made spaces and invisible format
  characters dropped, and is trimmed of surrounding space. A walletflow
  control character becomes a space instead of being dropped.

### Credential Issuer (`issuer`)

- **Key attestation signing certificates.** With `LeafPolicy` unset,
  `X5CAttestationVerifier` and `X5CProofBindingKeyResolver` now apply
  `issuer.DefaultAttestationLeafPolicy`. It refuses a signing certificate
  whose key usage doesn't allow digital signatures, that is an OCSP
  signer, or whose extended key usage lists any other role's purpose:
  TLS server or client, code signing, email, time stamping, IPsec, the
  mDL document signer's, or mdoc reader authentication. It also refuses
  one reached only through an intermediate restricted to such purposes.
  Give Wallet Providers their own certificates, or set `LeafPolicy`:
  call `issuer.DefaultAttestationLeafPolicy` from yours to keep these
  refusals, or set `issuer.AnyAttestationLeaf` to accept every
  chain-verified leaf.
- **Attestation issuer binding.** Under production, an
  `X5CAttestationVerifier` left at `AttestationIssuerUnbound` is
  refused. Set `IssuerBinding` to `AttestationIssuerBoundToAnchor` (with
  `Anchors`) where the roots certify more than one Wallet Provider, or
  to `AttestationIssuerInCertificate`. Where the roots certify a single
  Wallet Provider, set `SingleWalletProvider: true`. `New` refuses
  `SingleWalletProvider` together with any other binding.
- **Attestation status lists.** Bind an `AttestationStatusChecker`'s
  Status List Token signer by the attestation's key
  (`Options.IssuerKey = a.SignerKey`), not by `a.Claims.Issuer`, as the
  interface's doc comment now says.

### mdoc document signers (`credential/mdoc`, `verifier`, `mdocdcapi`, `proximity`, `wallet`, `walletflow`, the mobile libraries)

- **The mDL document signer extended key usage is required.**
  `mdoc.DefaultDocumentSignerPolicy`, the default of
  `X5ChainIssuerKeyResolver.LeafPolicy`, of a wallet receiving an mdoc
  with no issuer leaf policy, and of the proximity reader, now refuses
  a document signer certificate whose extended key usage doesn't list
  `mdoc.MDLDocumentSignerEKU` (1.0.18013.5.1.2, ISO/IEC 18013-5 Annex
  B.1.4), including one with no extended key usage at all. Before, such
  a certificate was accepted, so a revocation list signer's certificate,
  whose extended key usage is optional in ISO/IEC 18013-5 2nd-ed CD
  Annex B.1.7, could sign mdocs.
  It also refuses one reached only through an intermediate whose
  extended key usage excludes it. Ask your issuers for document signer
  certificates with the extended key usage. To keep accepting document
  signers without one, set the policy to
  `mdoc.LenientDocumentSignerPolicy`: `X5ChainIssuerKeyResolver.LeafPolicy`,
  `proximity.WithDocumentSignerPolicy`, or the wallet's issuer leaf
  policy (`VerifyIssuedCredentialParams.IssuerLeafPolicy`,
  `walletflow.Config.MdocIssuerLeafPolicy`). The mobile libraries have
  no lenient option.

### Registrations (`registration`, `walletflow`)

- **`Registrars.Revocation` is required.** `Registrars.Verify` refuses
  a nil `Revocation`: pass `certrevocation.CRLs{...}`, your own
  `certrevocation.Checker`, or `certrevocation.NoCheck{}` to decline.
  `walletflow` passes `NoCheck{}` itself in development when
  `Config.RegistrarRevocation` is unset; outside development it was
  already required.
- **Registrar certificates.** With `LeafPolicy` unset,
  `Registrars.Verify` now applies `registration.DefaultRegistrarLeafPolicy`,
  which refuses the same certificates as
  `issuer.DefaultAttestationLeafPolicy` above. Set `LeafPolicy` to your
  ecosystem's own check, calling `DefaultRegistrarLeafPolicy` first, or
  to `registration.AnyRegistrarLeaf` to accept every chain-verified
  leaf. `walletflow.Config.RegistrarLeafPolicy` defaults the same way.
- **`Verify` and `VerifyWithPolicy` are deprecated.** Use
  `Registrars.Verify`, which takes a context and a revocation choice.
  The deprecated functions check no revocation and apply
  `DefaultRegistrarLeafPolicy` when no policy is given.

### Credential Issuer (`issuer`) stores

- **Records name the Credential Issuer that created them.**
  `PreAuthorizedCodeRecord`, `DeferredTransactionRecord`,
  `NotificationRecord`, `NonceIssuance`, `NonceConsumption` and
  `NonceRecord` gain `Owner`, set to `Config.Issuer`, and an `Issuer`
  honours only its own records: Credential Issuers sharing a store, such
  as the tenants of one deployment, no longer redeem each other's
  pre-authorized codes, c_nonces, transaction_ids or notification_ids.
  A custom store must persist `Owner` like any other field. Under
  production a record without one is refused, and the issuer reads its
  first pre-authorized code, deferred transaction and notification_id
  back and refuses a store that dropped it. `NonceStore.Consume`
  retires only a nonce issued with `NonceConsumption.Owner`, leaving
  another Owner's in place (`issuer.ErrNonceUnknown`), and returns its
  `Owner` in the record. A deferred transaction your own business
  process creates in the store sets `Owner` to the `Config.Issuer` of
  the issuer that will serve it. Records saved before the upgrade have
  no `Owner`: under production, let pending c_nonces, deferred
  transactions and notification_ids expire, or set their `Owner`,
  before upgrading. Pre-authorized codes are also keyed by the `Owner`
  (below).
- **Store errors: unknown versus unavailable.** Each issuer store now
  has a sentinel for a record it doesn't hold:
  `issuer.ErrNonceUnknown` (`NonceStore.Consume`),
  `issuer.ErrPreAuthorizedCodeUnknown` (`PreAuthorizedCodeStore.Consume`),
  `issuer.ErrDeferredTransactionUnknown` (`DeferredTransactionStore`'s
  `Get`, `Invalidate` and `Update`) and `issuer.ErrNotificationIDUnknown`
  (`NotificationStore.Get`). A custom store returns an error wrapping it
  for a record it never had, or one already consumed or invalidated
  (`sql.ErrNoRows`, say). Any other error, including the context's,
  now fails the request with a 500 instead of `invalid_nonce`,
  `invalid_grant`, `invalid_transaction_id` or
  `invalid_notification_id`, so an outage no longer tells a holder their
  PIN is wrong. Run the `issuertest` contracts against your stores.
- **Pre-authorized codes and Transaction Codes are stored as hashes.**
  `PreAuthorizedCodeStore` is keyed by a SHA-256 hash of the code and
  the issuing Credential Issuer, and
  `PreAuthorizedCodeRecord.TxCode` is now `TxCodeHash`, an HMAC of the
  Transaction Code keyed by the code; `Consume` compares the hash it's
  given with it (in constant time). A store keeps both as opaque
  strings. Codes outstanding at the upgrade, stored under the code
  itself, stop working: let them expire, or issue new offers. A caller
  that called `PreAuthorizedCodeStore.Issue` itself calls
  `Issuer.IssuePreAuthorizedCode(ctx, code, txCode, record)` instead,
  which is refused under production, as `CreateCredentialOffer` with a
  pre-authorized grant is: use `CreatePreAuthorizedOffer` there. An
  offer made `ByReference` still holds its code in the
  `CredentialOfferStore` until it expires.

### Verifier (`verifier`, `mdocdcapi`)

- **Revocation is its own decision, `Status`, not `Accept`.** Under
  `AssuranceProduction`, any `Accept` used to satisfy the status gate, so
  an `Accept` checking business rules alone accepted revoked
  credentials. `TransactionsConfig`, `VerifyResponseRequest` and
  `mdocdcapi.VerifyParams` now take `Status`, a `verifier.StatusPolicy`
  the library runs before `Accept`, and production requires `Status` or
  `NoStatusCheck`; an `Accept` no longer counts. Under production,
  `Status.Checker.Fetcher` must be `HardenedForProduction` and
  `Status.Checker.Options.Revocation` set (`certrevocation.NoCheck{}` to
  decline checking status list signers' certificates). Setting both
  `Status` and `NoStatusCheck` is refused at every level. Move the
  status check out of `Accept`:

  ```go
  // Before
  Accept: func(ctx context.Context, id string, r verifier.VerifyResponseResult) error {
  	if err := verifier.RequireValidStatus(checker)(ctx, id, r); err != nil {
  		return err
  	}
  	return myChecks(ctx, id, r)
  },

  // After
  Status: &verifier.StatusPolicy{Checker: checker},
  Accept: myChecks, // verifier.Chain(a, b, …) composes several
  ```

  `RequireValidStatusFrom(checker, issuers)` becomes
  `StatusPolicy{Checker: checker, StatusIssuers: issuers}`, and
  `RequireStatusReference(…)` becomes `RequireReference: true`. The
  old functions still work as `Accept`s, but don't satisfy the
  production gate. A `Status` refusal is recorded as `LastError`, as an
  `Accept` refusal is. A `statuslist.NotValidError` for INVALID now
  says "(revoked)" in its text.
- **A status naming no known mechanism is refused.** A credential whose
  status names neither a Token Status List nor, for an mdoc, an
  identifier list — another mechanism, or a misspelt key — was read as
  having no status, so `RequireValidStatus` passed an mdoc revoked
  through it. `VerifiedCredential.StatusListRef` now returns an error
  for one, and `RequireValidStatus` and `RequireStatusReference` refuse
  it, in both formats. A decoded `mdoc.Status` with neither member is
  such a status, not "none". Nothing to change unless your issuers use
  a status mechanism this library doesn't know: accept those
  credentials only with `NoStatusCheck` and a check of your own.

### Credential Issuer (`issuer`) production bounds

- **Proof ages are capped under production.** Without a Nonce Endpoint,
  `Limits.MaxProofAge` may be at most `issuer.MaxProductionProofAge` (5
  minutes): a jwt proof's `iat` is then its only freshness, and one
  proof is good for any number of Credentials. Set `Endpoints.Nonce`
  (HAIP 1.0 §4.1 requires it) to make each proof single-use instead.
- **The system clock.** `Dependencies.Clock` is optional: nil is the
  system clock. Under production `issuer.New` refuses any other `Clock`
  unless it declares `issuer.ClockAssurance` (`ReadsSystemTime() bool`,
  the same method as `fapigo/server.ClockAssurance`, so
  `server.SystemClock` declares it): a fixed or offset test clock would
  stop every lifetime the issuer enforces. Replace
  `Clock: issuer.ClockFunc(time.Now)` with nothing.
- **HAIP as a profile (`haip`).** `haip.ValidateIssuerConfig` takes the
  `Dependencies` too: `haip.ValidateIssuerConfig(cfg, deps)`. It now
  also refuses a proof type whose `ProofSigningAlgValuesSupported`
  lacks ES256 (HAIP 1.0 §7), and a nil
  `PreAuthorizedCodeClientAuthentication` when `deps.PreAuthorizedCodes`
  is set (anonymous redemption under development assurance), and it
  reports every problem it finds rather than the first. Rather than
  calling it after `issuer.New`, set `Config.Profile:
  haip.IssuerProfile{}`, and `issuer.New` runs it with its own checks.
- **Deferred transactions keep x5c- and kid-conveyed proof keys'
  headers.** `DeferredTransactionRecord` gains `ProofKeyHeaders`: for a
  binding key a jwt proof conveyed by `kid` or `x5c`, the proof's JOSE
  header, which `IssueDeferredCredential` resolves again with
  `Dependencies.ProofBindingKeys`. A certificate revoked or no longer
  trusted while the transaction was pending now denies it
  (`issuer.ErrDeferredProofKey`), and one whose revocation can't be
  decided leaves it pending (`issuer.ErrDeferredProofKeyTrustUnknown`),
  as for key attestations. A custom `DeferredTransactionStore` must
  persist `ProofKeyHeaders` like any other field (the `issuertest`
  contract checks it), and an issuer issuing such a transaction needs
  the `ProofBindingKeys` that resolved it.

### FAPIgo v0.66.0 (`issuer`, `storage`, `haip`, `oid4vci`)

OID4VCgo pins FAPIgo v0.66.0. See FAPIgo's UPGRADING.md, `## v0.66.0`,
for its own changes; these are the ones that reach you.

- **The Authorization Server verifies every pre-authorized code
  redemption's DPoP proof.** Under `AnonymousPreAuthorizedCode` the
  issuer verified the Token Request's DPoP proof itself, with its own
  replay record and nonces, so a proof used at the authorization code
  grant could be used again at the pre-authorized code grant.
  `ExchangePreAuthorizedCodeRequest` loses `DPoPProof` and
  `TokenEndpoint`. In the Token Endpoint handler, refuse a request that
  authenticates a client (a Client Attestation, a `client_assertion`
  or `client_secret`, a TLS client certificate), call
  `srv.VerifyTokenRequestDPoP(ctx, tr)` on your `fapigo/server.Server`,
  and pass what it verified, with no `ClientID`:

  ```go
  b, err := srv.VerifyTokenRequestDPoP(ctx, tr)
  if err != nil {
  	server.WriteError(w, err) // use_dpop_nonce carries its DPoP-Nonce header
  	return
  }
  res, err := iss.ExchangePreAuthorizedCode(ctx, issuer.ExchangePreAuthorizedCodeRequest{
  	PreAuthorizedCode: params["pre-authorized_code"], TxCode: params["tx_code"],
  	Verified: &issuer.VerifiedTokenRequest{DPoPThumbprint: b.Thumbprint, NextDPoPNonce: b.NextDPoPNonce},
  })
  ```

  `AnonymousPreAuthorizedCode`'s doc comment has the whole handler.
  `ExchangePreAuthorizedCode` refuses a `Verified` naming a client under
  `AnonymousPreAuthorizedCode`, and a request without `Verified` under
  either choice.
- **Removed with it.** `issuer.Dependencies.DPoPReplay` and
  `DPoPNonces`; `issuer.Limits.MaxDPoPProofAge`, `MaxDPoPClockSkew` and
  `DPoPNonceLifetime`; `issuer.MaxProductionDPoPProofAge`;
  `issuer.DPoPReplayChecker`, `DPoPNonceStore`, `DPoPNonceIssuance`,
  `DPoPNonceLookup`, `DPoPNonceRecord`, `NoDPoPNonces` and
  `ErrDPoPNonceUnknown`; `issuer.ErrorUseDPoPNonce`,
  `ErrorInvalidDPoPProof` and `(*issuer.Error).Nonce`, which no issuer
  call returns any more; `storage.DPoPReplayChecker` and
  `storage.DPoPNonceStore`; `issuertest.TestDPoPNonceStoreContract` and
  `TestDPoPReplayCheckerContract`. Delete them from your configuration:
  the proof's age, clock skew, replay record and nonces are
  `fapigo/server`'s (`Limits.MaxDPoPProofAge`, `MaxClockSkew`,
  `Dependencies.Replay`, `Dependencies.Nonces`), under its own
  production bounds. A DPoP nonce store of your own for the issuer has
  no use any more.
- **Wallet Attestation signing certificates.** `server.X5CAttesterChain`
  now applies `server.DefaultAttesterLeafPolicy{}` when `LeafPolicy` is
  nil: an attestation signed by a certificate whose extended key usage
  names another role (TLS server or client, OCSP or code signing, the
  ISO/IEC 18013-5 mdoc reader or document signer), or reached only
  through a CA restricted to such roles, is refused with
  `invalid_client`. Give Wallet Providers dedicated attestation signing
  certificates, or set `LeafPolicy` (`server.AnyAttesterLeaf{}` to opt
  out, a `server.AttesterLeafPolicyFunc` to add your own requirement).
- **No trust anchor in a Wallet Attestation's `x5c`.**
  `server.X5CAttesterChain` refuses an attestation whose `x5c` carries
  the trust anchor, or another self-signed certificate, below the
  signing certificate (HAIP 1.0). A Wallet Provider sends the signing
  certificate and its intermediates only.
- **Client Attestation PoP age under production.** With
  attestation-based client authentication, `server.New` under
  `server.AssuranceProduction` refuses a
  `Limits.MaxClientAttestationPoPAge` above 5 minutes.
  `haip.RecommendedAuthorizationServerConfig` sets 60 seconds.
- **`openid_credential` authorization_details.** Register
  `oid4vci.AuthorizationDetailRARDefinition(maxObjects, maxBytesPerObject)`
  in `server.Config.RAR` in place of a hand-built
  `extension.RARDefinition[oid4vci.AuthorizationDetail]`. It refuses a
  Wallet's own `credential_identifiers` at the pushed authorization
  request (`invalid_authorization_details`), lets the consent add the
  ones it mints, lets a token request (code exchange, CIBA, refresh)
  only keep or drop the identifiers its grant holds — never add one,
  even to a grant that holds none (FAPIgo v0.67.0's
  `RARDefinition.ValidateNarrowing`) — and requires
  `credential_configuration_id`, which a
  definition without `Validate` didn't. A Credential Endpoint's
  `Prepare` that maps a `credential_identifier` to a dataset looks it up
  among those minted for `grant.Subject`, never by the identifier
  alone.

### Wallet stores (`walletflow`)

Several Wallets — in separate processes, such as an app and its
extension or a server's replicas — may now share one set of stores.
Every read-modify-write of a stored record is one atomic store
operation, where it used to be a read then a write under a lock inside
one Wallet. A store of your own implements the new methods:

- **`AuthorizationStore.ConsumeAuthorization(ctx, state)`** returns
  the authorization and deletes it in one step. Of concurrent calls for
  one state, exactly one gets it, and the others get an error wrapping
  `ErrNotFound`. In SQL, use `DELETE … RETURNING`, or a `SELECT … FOR
  UPDATE` and a `DELETE` in one transaction.
- **`CredentialStore.Update(ctx, id, fn)`** and
  **`GrantStore.UpdateGrant(ctx, id, fn)`** load the record, call `fn`
  on it and store the result atomically, as the issuer's
  `DeferredTransactionStore.Update` and the verifier's
  `TransactionStore.Update` already do. An unknown record is
  `ErrNotFound`. An error from `fn` stores nothing and is returned. A
  store may call `fn` again on the current record after a conflicting
  write, as an optimistic compare-and-swap does. In SQL, use a
  transaction with `SELECT … FOR UPDATE`, or a conditional `UPDATE` on a
  version column, retried.
- **New fields to persist.** `CredentialCopy.Reservation` marks the
  latest presentation that reserved the copy. A presentation that isn't
  sent undoes only its own reservation, whichever Wallet made a later
  one. `RefreshGrant.Redemption` and `RedemptionExpiresAt` claim a
  grant while a refresh redeems its token. A store that drops them
  loses that protection between Wallets.
- **`ErrRefreshInProgress`.** `Wallet.RefreshCredential` returns an
  error wrapping it when another Wallet sharing the `GrantStore` is
  redeeming the same refresh grant. Before, both would have redeemed
  the token, and an Authorization Server that rotates refresh tokens
  takes that for a replay. Try again later. A claim lapses after two
  minutes if its Wallet stopped mid-refresh. Refreshes within one
  Wallet still wait for each other.
- `walletflow/storetest` checks the new operations, including under
  concurrency. Run `TestSharedCredentialStoreContract`,
  `TestSharedAuthorizationStoreContract` and
  `TestSharedGrantStoreContract` with a separate handle per goroutine
  on one storage.
- `KeysInUse` still knows only the issuances open in its own Wallet:
  sweep keys only while no Wallet sharing the stores has an issuance or
  refresh under way.

### Mobile (ABI 13; the Swift and Kotlin libraries)

- **`ABIVersion` is 13.** The Swift and Kotlin libraries refuse a
  framework built for another version: upgrade them together.
- **A `CredentialStore` of your own implements `compareAndSwap`.**
  Swift: `compareAndSwap(id:expected:record:) throws -> Data?`. Kotlin:
  `compareAndSwap(id, expected, record): ByteArray?`. Gomobile:
  `CompareAndSwap(id, expected, record) → []byte`. Replace `id`'s
  record with `record`, or delete it when `record` is nil or empty,
  only if the stored record is byte for byte `expected`. Return what
  was stored before. This must be atomic across every process that
  shares the store. Take the same lock in `put` and `delete`, and
  compare the plaintext if the store encrypts. `FileCredentialStore`
  on both platforms now does this with a file lock in its directory,
  so an iOS app and its extension can share one through
  `FileCredentialStore.inAppGroup`.
- `RefreshCredential` can now fail with `unavailable` and the detail
  `refresh_in_progress` while another process sharing the store is
  refreshing with the same grant. It is retryable.
- Records gain `reservation` on each copy, and `redemption` and
  `redemption_expires_at` on refresh grants. The Go side writes them; a
  store keeps them as it keeps the rest of a record.
- **Mobile readers are production by default (ABI 13).** A
  `ProximityReader`'s configuration takes `no_revocation_check`,
  `any_issuer_for_any_type` and `development`, as a Wallet's.
  `NewProximityReader` refuses (`invalid_input`) a configuration that
  leaves a role's revocation (`issuer`, `status`) out of both
  `revocation` and `no_revocation_check`, or sets `issuer_roots`
  without `any_issuer_for_any_type` (otherwise name each document
  type's IACAs in `issuer_roots_by_doctype`), unless it sets
  `"development": true`, which never ships. Make those decisions in a
  reader configuration that didn't; a development or test reader can
  set `development` instead. In Swift and Kotlin,
  `ProximityReaderConfiguration` has `noRevocationCheck`,
  `anyIssuerForAnyType` and `development` (default `false`).

### Proximity reader (`proximity`, `walletflow`, mobile)

- **A reader makes a Verifier's decisions.** `NewReaderSession` and the
  NFC reader constructors now require `WithAssurance` (as
  `verifier.Config.Assurance`) and `WithIssuerRevocation`, at every
  level: pass `certrevocation.CRLs{...}`, your own
  `certrevocation.Checker`, or `certrevocation.NoCheck{}` to decline.
  A nil checker, which used to mean no check, is refused. Under
  `verifier.AssuranceProduction` they also require which issuers may
  issue which document types (`WithIssuerAuthorization`, or
  `WithAnyIssuerForAnyType`) and the documents' status
  (`WithStatus(&verifier.StatusPolicy{…})`, or `WithNoStatusCheck`,
  checked with `verifier.CheckStatusDecision`), and refuse the system
  root pool, in `WithIssuerRootsByDocType` or as `Verify`'s roots.

  ```go
  // Before
  r, err := proximity.NewReaderSession(qr, proximity.WithReaderAuth(key, chain))
  v, err := r.Verify(msg, iacas, time.Time{})
  // then check v.Status yourself

  // After
  r, err := proximity.NewReaderSession(qr,
  	proximity.WithAssurance(verifier.AssuranceProduction),
  	proximity.WithIssuerRevocation(crls), // certrevocation.NoCheck{} to decline
  	proximity.WithIssuerRootsByDocType(iacasByDocType),
  	proximity.WithAnyIssuerForAnyType(),
  	proximity.WithStatus(&verifier.StatusPolicy{Checker: statusChecker}),
  	proximity.WithReaderAuth(key, chain))
  v, err := r.Verify(ctx, msg, iacas, time.Time{})
  ```

- **`ReaderSession.Verify` takes a context**, its first argument. It
  bounds the document signer's revocation check (which used
  `context.Background()`) and the status check. `WithStatus` and
  `WithIssuerAuthorization` run in `Verify`, after the document
  verifies; their refusals are `Verify`'s errors.
- **`Verified.Credential()`** gives the document as a
  `verifier.VerifiedCredential`, for `verifier.StatusPolicy.Check` or
  `verifier.RequireValidStatus` after `Verify`. Its `IssuerChain` leaves
  out the trust anchor, as a Verifier's mdoc's does.
- **Respond after Terminate.** `walletflow.ProximityPresentation.Respond`
  fails with the new `walletflow.ErrTerminated`, sending nothing, when
  `Terminate` is called while it runs (the holder key's prompt is up,
  say); it used to return a response the app could still send. The
  mobile code is `cancelled`. The Swift and Kotlin libraries also check
  that the app hasn't cancelled before they send a response.

### Verifier (`verifier`)

- **Transaction stores keep every field.** `Begin` and `BeginDCAPI`
  read back the first transaction of each kind they create —
  cross-device, same-device, Digital Credentials API — and refuse a
  store that changed its `ID`, `KeyID`, `State`, `Nonce`,
  `ResponseDecryptionKey`, `RequestObject`, `Origin`, `Owner`,
  `BrowserBindingHash`, `SameDevice` or `Status`, or moved `ExpiresAt`
  or `RetainUntil` by a second or more. Until now only `Owner` was
  checked, and a store that dropped `SameDevice` answered a same-device
  request as a cross-device one. `verifiertest.TestTransactionStoreContract`
  now checks that `Create` and `Update` keep every field, including a
  result's claims in the types their format decodes to (an mdoc's
  integers and byte strings, not JSON's); a store that hand-encodes
  `Transaction` may fail it. Encode transactions with
  `verifier.TransactionCodec`, which keeps every field.
- **Unrequested claims are refused.** `VerifyResponse`, and so
  `Transactions`, discards a presentation that discloses a selectively
  disclosable SD-JWT VC claim, or an mdoc data element, its Credential
  Query doesn't name — every claims path of the query counts, whichever
  `claim_sets` option was chosen, and none when the query lists no
  claims — as `ReasonUnrequestedClaims`, as `mdocdcapi` already refused
  an mdoc. A Wallet that minimises its disclosures, as OpenID4VP §6.4.1
  requires (`wallet.PresentCredentials`, the OpenID Foundation
  conformance suite), is unaffected; one that presents every claim
  (`wallet.PresentSDJWTVC`, `wallet.PresentMdoc`) is refused. Set
  `VerifyResponseRequest.AllowUnrequestedClaims` (in
  `TransactionsConfig.Verify` for `Transactions`) to accept it as
  before.

## v0.55.0 → v0.56.0

This release pins FAPIgo v0.65.1, which carries the breaking changes of
FAPIgo v0.63.0, v0.64.0 and v0.65.0: see FAPIgo's UPGRADING.md for
each. Those that reach OID4VCgo's callers:

### Credential Issuer (`issuer`, `haip`) and its Authorization Server

- **Resource verifier URLs.** `serverresource.NewVerifier` and
  `resource.NewVerifier` require `ResourceURLs`: the URLs the Credential,
  Nonce, Deferred Credential and Notification Endpoints are reached
  under, such as the Credential Issuer's own. `issuer/fapiresource`
  checks a DPoP proof against the endpoint URL the handler is given, so
  it must be under one of them. A handler of your own calls
  `resource.VerifyRequestFromHTTP(r)` and sets the request's `URL` to
  the endpoint's absolute URL (the recipe in `issuer/resource_verifier.go`).
- **Authorization Server DPoP nonces.** Under production, the server's
  `Dependencies.Nonces` is required (or `server.NoDPoPNonces{}`), and
  so is the resource verifier's: `serverresource.Options.Nonces`, a
  store of its own, or `resource.NoDPoPNonces{}`. A custom
  `storage.NonceStore` renames `Consume` to `Lookup` and keeps a nonce
  until it expires.
- **Server limits.** `Limits.MaxAccessTokenClaimsBytes` is required;
  `server.RecommendedLimits()`, which `haip` builds on, sets it.
  Production bounds the DPoP, JARM and interaction lifetimes, and
  requires a `Clock` that reads the system time.
- **Pre-authorized code refresh tokens** issued before this release
  record no grant type and are refused with `invalid_grant`: a wallet
  holding one receives a new pre-authorized code, as when it expires.
- **RSA keys.** Every RSA key must use the exponent 65537, and one a
  wallet or Wallet Provider supplies is at most 4096 bits.
- **The issuer's own DPoP nonces are valid for a time window, and
  `DPoPNonceStore.Consume` is now `Lookup`.** RFC 9449 §8 has a server
  keep a window of recent nonces and a client use one until given a new
  one; a single-use nonce challenged every concurrent Token Request from
  a Wallet but the first. `ExchangePreAuthorizedCode` now hands out one
  current nonce per `Issuer`, valid for `Limits.DPoPNonceLifetime` for
  any number of proofs, and issues the next once half that lifetime has
  passed; the previous one keeps working until it expires. A proof's
  `jti` (`Dependencies.DPoPReplay`) still refuses a replay. For your own
  store: rename `Consume` to `Lookup` (`issuer.DPoPNonceConsumption` is
  now `issuer.DPoPNonceLookup`), stop deleting the record on lookup
  (drop it only after its `ExpiresAt`), and return an error wrapping
  `issuer.ErrDPoPNonceUnknown` for a nonce you hold no record of. Any
  other `Lookup` error now fails the request as a server error (500)
  instead of a `use_dpop_nonce` challenge. Run
  `issuertest.TestDPoPNonceStoreContract` against it. Under production
  the store must declare `StoreCapabilities{Durable: true}`;
  `AtomicConsume` is no longer required of it.
- **The issuer's own DPoP nonces are required under production.** Under
  `issuer.AssuranceProduction`, where the issuer verifies the Token
  Request's DPoP proof itself (`Dependencies.PreAuthorizedCodes` set,
  `Config.PreAuthorizedCodeClientAuthentication` not
  `issuer.VerifiedPreAuthorizedCode{}`), `issuer.New` refuses a nil
  `Dependencies.DPoPNonces`. Pass a durable `issuer.DPoPNonceStore` with
  `Limits.DPoPNonceLifetime` (at most 15 minutes under production; five
  minutes suits most deployments), or `issuer.NoDPoPNonces{}` to keep
  accepting proofs without a nonce, as nil did before.

### Wallet (`walletflow`)

- **Clock.** Outside `Development`, `walletflow.New` refuses a
  `Dependencies.Clock` when the wallet receives credentials: leave it
  nil, the system clock. FAPIgo's client requires it under production;
  before, the wallet would have failed at its first issuance instead.

## v0.54.0 → v0.55.0

This release pins FAPIgo v0.62.0.

### Credential Issuer (`issuer`, `haip`)

- **Revocation choices under production.** Under
  `issuer.AssuranceProduction`, every `issuer.X5CAttestationVerifier`
  and `issuer.X5CProofBindingKeyResolver` in Dependencies must set
  `Revocation`: `certrevocation.CRLs` (a `certrevocation.Refresher`'s
  `Checker()`, say), your own `certrevocation.Checker`, or
  `certrevocation.NoCheck{}` to keep accepting certificates without a
  revocation check.
- **Attestation proof type.** Under production, `issuer.New` refuses a
  Credential Configuration that takes the `attestation` proof type
  unless `Config.AllowAttestationProofType` is set: a key attestation
  sent that way can be relayed to another issuer. Take jwt proofs
  carrying it in their `key_attestation` header instead
  (`haip.RecommendedJWTKeyAttestationProofType`).
  `haip.RecommendedIssuerConfig` no longer includes the attestation
  proof type, or a jwt proof type without a key attestation.
- **iss.** An SD-JWT VC whose `Prepare` sets no `Iss` now carries `iss`
  set to `Config.Issuer`.
- **Key attestation status.** An `AttestationStatusChecker` that should
  deny a revoked or suspended key attestation must wrap
  `issuer.ErrKeyAttestationRevoked`. Any other error now leaves a
  pending deferred transaction pending
  (`ErrDeferredAttestationStatusUnknown`) until it's decided or expires,
  and is answered `server_error` (500) at a Credential Request instead
  of `invalid_proof`. The same holds for a key attestation's or an x5c
  proof key's certificate whose revocation can't be decided: no current
  CRL, or a cancelled request.
- **Nonce lifetime.** Under production, `issuer.New` refuses a
  `Limits.NonceLifetime` over an hour.
- **HAIP scopes.** `haip.ValidateIssuerConfig` refuses a scope shared by
  Credential Configurations that require different key attestations.
- **The Authorization Server** (fapigo/server, FAPIgo v0.62.0): an
  `X5CAttesterChain` must set `Revocation` at every assurance level, to
  `server.ClientCertificateCRLs` or
  `server.NoClientCertificateRevocationCheck{}`. Under production with
  attestation-based client authentication,
  `Dependencies.ClientAttestationStatus` is required: a checker of the
  Wallet Attestation's status claim, or
  `server.NoClientAttestationStatusCheck{}`. A custom
  `ClientCertificateRevocation` must wrap `server.ErrCertificateRevoked`
  for a revoked certificate; any other error now answers `server_error`.
  See `haip.RecommendedAuthorizationServerConfig`.

### Verifier (`verifier`, `mdocdcapi`)

- **Transaction stores.** A `TransactionStore` must persist the new
  `Transaction.Owner`: `Begin` and `BeginDCAPI` read the first
  transaction back and fail if it was dropped (`verifiertest`'s contract
  checks it). Under production, transactions saved before the upgrade
  can't be read: let pending ones expire first.
- **Shared stores.** `Transactions` instances sharing a store each read
  only their own transactions. Instances meant to handle each other's
  requests must have the same client_id, response_uri and
  `RequestURIBase`, or set the same `TransactionsConfig.Scope`.
  Instances with all three in common but different policies, such as
  several DC-API-only `Transactions` on one Verifier, set a distinct
  `Scope` each.
- **DC API origins.** Under production, `TransactionsConfig.Origins`
  must list the origins of the pages that call
  `navigator.credentials.get`. `BeginDCAPI` refuses any other, and
  `NewTransactions` refuses a DC-API-only configuration (no
  `RequestURIBase`) without them. `mdocdcapi.VerifyParams.Origins` is
  required under production; `BuildRequest` refuses an origin that isn't
  https or loopback http, and `VerifyResponse` refuses a non-loopback
  http origin, in development too. List origins as
  `scheme://host[:port]`.
- **SD-JWT VC issuer certificates.** With `X5CIssuerKeyResolver.LeafPolicy`
  unset, an issuer certificate is refused when its extended key usage
  lists only other roles' purposes (TLS server or client, code signing,
  email, time stamping, IPsec), lists OCSP signing or the mdoc reader
  authentication purpose at all, or when every path to it goes through
  an intermediate restricted to other roles. Issue SD-JWT VC issuers
  their own certificates, or set `LeafPolicy`: call
  `verifier.DefaultSDJWTIssuerLeafPolicy` from yours to keep these
  refusals, or set `verifier.AnyIssuerLeaf` to accept every
  chain-verified leaf.
- **System roots.** Under production, issuer roots must be the issuers'
  own CAs. `x509.SystemCertPool()` is refused, and on Linux and other
  Unix systems so is a pool built by adding certificates to it.
- **Status checks.** `RequireValidStatus` refuses a credential whose
  status list signer it can't bind to the credential's issuer: one
  verified by a custom key resolver that reports no issuer chain, with
  no iss (SD-JWT VC) or no MSO status Certificate (mdoc). Report the
  chain (`SDJWTVCIssuerChainResolver`, `MdocIssuerChainResolver`), or
  use `RequireValidStatusFrom` with a `StatusIssuerPolicy`
  (`verifier.AnyStatusListSigner` where every signer under the roots may
  decide every credential's status). A non-object SD-JWT VC `status`
  claim is an error.

### Wallet (`walletflow`, the mobile libraries)

- **Redirect URIs.** `walletflow.New`, and the mobile `NewWallet` as
  `invalid_input`, refuse a `RedirectURI` that isn't a private-use
  scheme in `reverse.domain:/path` form (`com.example.wallet:/callback`)
  or loopback http (or, in development, https), or that carries a
  fragment or credentials. Outside development, loopback must be
  `127.0.0.1` or `[::1]`. A wallet with any other redirect URI could never complete an
  authenticated issuance.
- **Identifier lists.** `Wallet.CheckStatus` records
  `walletflow.StatusUnknown` for an mdoc naming an ISO/IEC 18013-5
  identifier list, which the wallet doesn't check yet, and the mobile
  `ProximityReader` reports `unknown` for one; treat it as not checked.
  The Swift and Kotlin `CredentialStatus.Value` gain an `unknown` case:
  add it to exhaustive `switch` and `when` expressions.
- **Missing configuration.** The mobile libraries report a missing
  `issuer_roots`, `redirect_uri`, `verifier_roots` or HAIP provider as
  `invalid_input` with the detail `not_configured`, not as `protocol`.
- **Status lists.** An mdoc's status list without `exp`, or with its
  `x5chain` outside the protected header, is refused (ISO/IEC 18013-5
  §12.3.6.3).
- **Pinned certificates and CRLs.** A certificate pinned in a roots PEM
  (a Verifier's leaf in `verifier_roots`, say) whose role is listed in
  `revocation` is checked against its CA's CRL: give that CA's
  certificate in the new `crl_issuers`, or it's refused.
- **Revocation is an explicit choice.** Outside `Development`,
  `walletflow.New` refuses a trust role in use without a revocation
  Checker: `IssuerRevocation` and `StatusRevocation` when
  `IssuerRoots`, `MdocIssuerRoots` or `MdocIssuerRootsByDocType` is
  set, `IssuerMetadataRevocation` with `IssuerMetadataRoots`,
  `RegistrarRevocation` with `RegistrarRoots`, `MdocReaderRevocation`
  with `MdocReaderRoots`, and `Revocation` on a
  `wallet.X5CVerifierRoots` `VerifierTrust`. Set each to a
  `certrevocation.Refresher`'s `Checker()` (or your own Checker), or to
  `certrevocation.NoCheck{}` to keep the old behaviour of checking
  nothing. `wallet.New` under `wallet.AssuranceProduction` requires the
  same of `IssuerMetadataRevocation` and an `X5CVerifierRoots`. In the
  mobile libraries, outside `development`, each role whose roots are set
  must be named in `revocation` (checked against `crls`) or in the new
  `no_revocation_check` (`noRevocationCheck` in Swift and Kotlin) to
  decline, or `NewWallet` is `invalid_input`; a role can't be in both.
  The roles are `issuer` and `status` (for `issuer_roots` and the mdoc
  roots), `issuer_metadata`, `registrar`, `mdoc_reader` and `verifier`.

### Revocation lists (`statuslist`, `identifierlist`, `certrevocation`, `mdoc`)

- **Status List Tokens.** A token whose `ttl` is 0 or negative, or whose
  `exp` isn't after its `iat`, is refused, and a negative
  `VerifyOptions.MaxAge` is an error instead of turning freshness checks
  off.
- **CWT Status List Tokens.** `statuslist.Checker.Check` and
  `RequireValid` with cwt true refuse a token without `exp` or with an
  unprotected `x5chain`. To check a CWT token outside ISO/IEC 18013-5,
  fetch it with `Fetcher` and call `statuslist.CheckCWTX5Chain` with the
  options it needs. Elsewhere, `statuslist.VerifyOptions.RequireExp` and
  `X5ChainProtectedOnly` apply the same rules.
- **Identifier lists.** `identifierlist.Check` and `Checker.Check`
  refuse a reference with no Certificate when no document signer path is
  given: pass the MSO's verified IssuerAuth x5chain, or set
  `VerifyOptions.UnboundSigner` (`identifierlist.AnyListSigner` where
  every CA under the roots may decide every MSO's revocation).
- **Issuing mdocs.** `mdoc.Issue` refuses an `IdentifierList` reference
  with no ID or URI, or whose Certificate isn't an X.509 certificate.
- **Pinned leaves.** `certrevocation.CRLs` checks a pinned leaf
  certificate against its CA's CRL: add the CA's certificate to
  `CRLs.Issuers`, or to a `Refresher`'s `Issuers`, or the leaf is
  refused with `ErrNoCurrentCRL`.
