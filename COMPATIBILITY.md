# Compatibility

This is what every v1 release of OID4VCgo keeps stable. The releases
before v1.0.0 changed what they needed to, and
[UPGRADING.md](UPGRADING.md) says what to do about each of those
changes.

It covers the root module, `go.idfoundry.dev/oid4vcgo`. The modules with
versions of their own are [below](#other-modules).

## What a v1 release keeps

- **The Go API.** Code that compiles against v1.x compiles against every
  later v1 release. A change that would break it needs v2, which has an
  import path of its own.
- **What is sent.** Issuers, wallets and verifiers on different v1
  releases work together, for the specification versions in
  [SPECIFICATIONS.md](SPECIFICATIONS.md).
- **What is stored.** A v1 release reads the records earlier v1 releases
  stored. Replicas on two successive minor releases can share a store
  while you upgrade, without stopping or draining it. If a record needs a
  new format, one minor release reads it before a later one writes it.
- **Errors.** Exported error values and types, and the codes they carry,
  keep their meaning.

A v1 minor release may add to the API: packages, functions, methods,
struct fields and optional interfaces. Name the fields in struct literals
(`issuer.Config{Issuer: …}`) so that a new one doesn't break them. No
method is added to an interface you may implement.

## Stricter production checks

`AssuranceProduction` refuses configurations, credentials and requests
that aren't safe to accept. A change that refuses something an earlier
v1 release accepted follows this rule:

- **It ships in a minor or patch release only if it fixes a vulnerability
  or a violation of a specification.** UPGRADING.md has an entry saying
  what is now refused and what to do.
- **Any other new check is opt-in,** as a configuration field, say. It can
  become the default in the next major version.

FAPIgo follows the same rule from its v1.0.0, so adopting one of its
releases won't get around this.

## Security fixes

Security fixes go into the latest release only
([SECURITY.md](SECURITY.md)). Earlier releases aren't patched. Within v1
the latest release is a compatible upgrade from any other, so taking a
fix means updating the version you require. Once a v2 is out, v1 gets no
more fixes.

## What isn't covered

- **Experimental packages.** They may change in any minor release, with an
  entry in UPGRADING.md:
  - `proximity`, `proximity/nfcapdu`, `mdocdcapi` and `identifierlist`.
    They follow ISO documents that aren't final, or need more testing on
    devices.
  - The declarations of `walletflow` and `verifier` that present an mdoc
    in person or through the `org-iso-mdoc` protocol. Each one's
    documentation says that it is experimental, and covers its fields and
    methods too.
  - `verifier.ResponseKeys`, the interface a key service implements to
    hold a Verifier's response decryption keys. It is new, and its
    methods may change once more providers have been written against
    it. What uses it, such as `TransactionsConfig.ResponseKeys`, is
    covered.
  - The packages for tests: `issuer/issuertest`, `sealing/sealingtest`,
    `statuslist/statuslisttest`, `verifier/verifiertest`,
    `walletflow/storetest`, `walletflow/walletflowtest` and
    `walletprovider/walletprovidertest`. A new check in a contract test
    can fail a store that passed before.
- **What follows a draft.** HAIP 1.0 requires specifications that are
  still drafts: Attestation-Based Client Authentication, SD-JWT VC and
  Token Status List. OID4VCgo follows the drafts that SPECIFICATIONS.md
  names. The Go API for them is covered. Behaviour may follow a newer
  draft or the final text once the OpenID specifications refer to it.
- **Text for people.** The wording of errors and log lines can change.
  Compare errors with `errors.Is` and `errors.As`, or by their code.
- **`internal`, `cmd`, `conformance`, `interop` and `examples`.**
- **The Go version.** A minor release may require a newer Go release, to
  take its security fixes, for example.

## How it is checked

Each merge request is compared with the latest release. One
that changes the Go API incompatibly fails, unless the change is to a
package or declaration that release documented as experimental. A release
that would need a new major version can't be prepared or tagged from
this module path.

For what is stored, the latest release and each merge request write one
record of every kind the SQL store keeps and read each other's, and the
records kept from earlier releases are read on every test run.

For what is sent, the latest release and each merge request run
issuances and presentations against each other: one as the issuer and
the Verifier, the other as the wallet, and the reverse.

## FAPIgo

OID4VCgo's API uses some of [FAPIgo](https://gitlab.com/idfoundry/fapigo)'s
types, such as `fapi.URL`, `server.Config` and `resource.Verifier`. A
breaking change to one of them would break OID4VCgo's API too, so
OID4VCgo requires a FAPIgo v1 release: FAPIgo's own
[compatibility policy](https://gitlab.com/idfoundry/fapigo/-/blob/main/COMPATIBILITY.md)
keeps its Go API from v1.0.0 on.

## Other modules

- **`go.idfoundry.dev/oid4vcgo/sqlstore`** has versions of its own, and
  stays at v0 while the root module is v1: a release may change its API
  or its tables, and UPGRADING.md says what to do about it. Its
  [README](sqlstore/README.md) says which root release each one needs and
  how to upgrade its tables.
- **`go.idfoundry.dev/oid4vcgo/svglogo`** has versions of its own, and
  is v0 too. It
  draws SVG logos for `walletflow`, with two libraries that haven't
  reached v1 themselves. Which SVGs it draws, and how the result looks,
  may change in any of its releases.
- **The Swift and Kotlin libraries** have versions of their own, and
  [mobile/ABI.md](mobile/ABI.md) describes the interface under them.
