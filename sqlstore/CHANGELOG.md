# Changelog

## [0.37.2](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.37.1...sqlstore/v0.37.2) (2026-12-31)


### Bug Fixes

* **sqlstore:** require the released root v0.115.1 ([465f844](https://gitlab.com/idfoundry/oid4vcgo/-/commit/465f84497654e3f992b801f0c0bfb67a69798e69))

## [0.37.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.37.0...sqlstore/v0.37.1) (2026-12-31)


### Bug Fixes

* **sqlstore:** require the released root v0.115.0 ([8639a21](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8639a21fd4bb7286cc58b08fa9551d51366f7554))
* **deps:** pin FAPIgo v1.0.0 ([c2fe9e0](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c2fe9e04387d273147ca010fc81d132a58f1efec))

## [0.37.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.36.1...sqlstore/v0.37.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo v0.106.0 is required. Its Server.RevokeListedGrant no longer cleans up the subject's other revoked grants, which RevokeSubjectGrants still does, and a storage.GrantRegistry of your own must answer a ListGrants with Key set with the whole entry, its Record included. UPGRADING.md has the steps.


### Bug Fixes

* **sqlstore:** require the released root v0.114.0 ([fd9d481](https://gitlab.com/idfoundry/oid4vcgo/-/commit/fd9d481339917c3f4235e2575a7275c9be9f3b94))
* **deps:** pin FAPIgo v0.106.0 ([5ec4c4d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/5ec4c4d4833c3387ad79dc92c231db2a5fccbbea))

## [0.36.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.36.0...sqlstore/v0.36.1) (2026-12-30)


### Bug Fixes

* **sqlstore:** require the released root v0.113.0 ([699cc19](https://gitlab.com/idfoundry/oid4vcgo/-/commit/699cc19c60880d8cce4465b5b8631de64025952c))

## [0.36.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.35.1...sqlstore/v0.36.0) (2026-12-30)


### Features

* **sqlstore:** with root v0.113.0, stored verification results keep each credential's ValidFrom and ValidUntil, which VerifyResponseRequest.MinimizeResult leaves out ([c9e0af1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c9e0af1501ca34717c317d264efb618b9a2daa7a))


### Bug Fixes

* **deps:** pin FAPIgo v0.105.0 ([00c668b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/00c668beebd138ff6a321f465a3a9b65015b1433))

## [0.35.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.35.0...sqlstore/v0.35.1) (2026-12-28)


### Bug Fixes

* **sqlstore:** require the released root v0.112.0 ([45b2893](https://gitlab.com/idfoundry/oid4vcgo/-/commit/45b2893a456acf6406c7a7b175eeece3cc09aae5))
* **deps:** pin FAPIgo v0.104.1 ([50cd94b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/50cd94bef38470a48007e41e01c4ee81821ccb0a))

## [0.35.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.34.0...sqlstore/v0.35.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.104.0, and sqlstore requires FAPIgo SQL v0.19.0, whose API changes reach code that uses FAPIgo beside OID4VCgo, so wallet.Config.Fetch is a fapihttp.FetcherConfig and a pre-authorized Token Endpoint issues its refresh token with IssueAccessTokenRequest.IssueRefreshToken (UPGRADING.md lists the rest).


### Bug Fixes

* **sqlstore:** require the released root v0.111.0 ([8389d39](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8389d39f36f469505f0f0454afb19559a98695ef))
* **deps:** pin FAPIgo v0.104.0 and FAPIgo SQL v0.19.0 ([e26352b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e26352b85a5a5ef0c3490d664d1114361ec3f800))
* **sqlstore:** require the root that builds with FAPIgo v0.104.0 ([1f97b3a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1f97b3a8a4e2196f4fab220413d2ef63ddf01183))

## [0.34.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.33.2...sqlstore/v0.34.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.102.0. A Token Endpoint that serves the pre-authorized code grant itself calls methods where it read fields of server.AttestedClient and server.TokenBinding. Upgrade every Credential Issuer to v0.91.0 or later before its Authorization Server, or it accepts revoked access tokens until they expire. A Credential Issuer Identifier with characters a URI doesn't allow is refused. See UPGRADING.md for these and the other changes.
* **deps:** the Authorization Server's audit events have names, not numbers, for their type and outcome, and a resource verifier or JWKS key source refuses an issuer with a query


### Bug Fixes

* **sqlstore:** require the released root v0.110.0 ([4f18271](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4f182719d740458636ca01c1f06dc27c3ad4fca1))
* **deps:** pin FAPIgo v0.101.0 and FAPIgo SQL v0.17.1 ([483b6f3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/483b6f38753172ca997686c58c69a10cb2c11476))
* **sqlstore:** require the root that builds with FAPIgo v0.101.0 ([6af33a7](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6af33a7f30a60a946f0091a0726e1523348d6371))
* **deps:** pin FAPIgo v0.102.0 ([af71643](https://gitlab.com/idfoundry/oid4vcgo/-/commit/af716439400f9136ca5580893fd35dfc4a45e65c))

## [0.33.2](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.33.1...sqlstore/v0.33.2) (2026-12-26)


### Bug Fixes

* **sqlstore:** require the released root v0.109.1 ([9d05139](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9d051396a50f6ec343f783d52dc9c7632f7f161d))
* **sqlstore:** declare durable wallet credentials and deferred records ([0886965](https://gitlab.com/idfoundry/oid4vcgo/-/commit/08869650208cf2f069b3946164fd4252d0ea2f5a))

## [0.33.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.33.0...sqlstore/v0.33.1) (2026-12-25)


### Bug Fixes

* **sqlstore:** require the released root v0.109.0 ([755d39d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/755d39d58c97f7a798da3ea8c48b5499969c0d55))
* **deps:** pin FAPIgo v0.99.1 and FAPIgo SQL v0.17.0 ([e5384f5](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e5384f5386554dc18c045294221c8b68bd939e36))

## [0.33.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.32.0...sqlstore/v0.33.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.99.0. A production wallet refuses a request to a Credential Issuer endpoint on a loopback host before it sends anything, a localhost name mapped to another address included. See UPGRADING.md.


### Bug Fixes

* **sqlstore:** require the released root v0.108.0 ([7893ce1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7893ce1557e5b9aafc3c4b402d593d31c88cc316))
* **deps:** pin FAPIgo v0.99.0 and FAPIgo SQL v0.16.1 ([176ce52](https://gitlab.com/idfoundry/oid4vcgo/-/commit/176ce52c155fee0e5b9da3d34832094232c2bb2e))

## [0.32.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.31.0...sqlstore/v0.32.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* **sqlstore:** sqlstore now requires go.idfoundry.dev/oid4vcgo v0.107.2-0.20261221181002-b7b048711644, whose audit API is audittrail.Recorder for every role (see UPGRADING.md's "One audit recorder"). A consumer upgrading sqlstore takes that root with it.
* **sqlstore:** sqlstore now requires go.idfoundry.dev/oid4vcgo v0.107.2-0.20261221233539-94d052e69976, whose clocks are oid4vci.Clock values everywhere (see UPGRADING.md's "Clocks"). A consumer upgrading sqlstore takes that root with it.


### Bug Fixes

* **sqlstore:** require the released root v0.107.1 ([bdf4a8a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bdf4a8afb721c584e93f467579bd371d0f927aee))
* **sqlstore:** require the root with the one audit recorder ([bf0081a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bf0081a38b5a72744ab6930b7118d3686e851f72))
* **sqlstore:** require the root with one clock type ([ed06325](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ed063255885e5ff71d7c1b93487d39bd8dd319c1))

## [0.31.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.30.0...sqlstore/v0.31.0) (2026-12-21)


### Features

* **sqlstore:** report the transaction store's codec ([9b3156d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9b3156de59445eae7bae3b7812a8a9e524a685ae))

## [0.30.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.29.1...sqlstore/v0.30.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* **sqlstore:** sqlstore now requires go.idfoundry.dev/oid4vcgo v0.106.1-0.20261221083750-d9a2c17407b3, which carries the age-limit API change (oid4vci.AgeLimit replaces the max-age/any-age field pairs; see UPGRADING.md's "Age limits after v0.106.0"). A consumer upgrading sqlstore takes that root with it. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.107.0/UPGRADING.md)
* the deprecated identifiers are removed; UPGRADING.md's "Deprecated API removed after v0.106.0" lists each one and its replacement, by package.


### Bug Fixes

* **sqlstore:** require the root with the typed age limit ([8ef7026](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8ef70261dc84785c6dfb69acd49fca7393754dd8))
* remove the API deprecated through v0.106.0 ([be1469b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/be1469be590236f0d34bfb63311262af1b4d79cb))

## [0.29.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.29.0...sqlstore/v0.29.1) (2026-12-21)


### Bug Fixes

* **sqlstore:** keep the SQLite instance update within the documented 3.35 floor ([1b488b0](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1b488b0ffa460e386a6a9ef17a69fd82f285b601))

## [0.29.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.28.0...sqlstore/v0.29.0) (2026-12-20)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.97.0. An authorization in progress at the Credential Issuer when it is upgraded fails once and the holder starts again; a wallet whose registration loses offline_access can no longer refresh; a client certificate outside its validity period no longer authenticates; a production wallet refuses a loopback authorization server when it starts. See UPGRADING.md. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)


### Bug Fixes

* **walletprovider:** separate key roles and validate production random sources ([6d20ca6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6d20ca6cfaf7fc38942259151a6e02ddec4b3bf5))
* **sqlstore:** scope provider key-role locks to the tenant table ([a290d4a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a290d4aeea3594eb6f4a5bdcccf7a9d674f8020a))
* **deps:** pin FAPIgo v0.97.0 ([8f12205](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8f12205266af3bdf58eff133d27421fc0e836690))

## [0.28.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.27.0...sqlstore/v0.28.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.93.0 and its SQL module FAPIgo SQL v0.16.0. FAPIgo v0.93.0 changes how OpenID Federation automatic registration chooses each Relying Party's signing algorithms, which OID4VCgo doesn't use; code that builds a `federation.AutomaticClientRepository` itself follows FAPIgo's UPGRADING.md. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.103.0/UPGRADING.md)


### Bug Fixes

* **sqlstore:** require OID4VCgo v0.102.0 for standalone installs ([8433a0a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8433a0a3ffbc55d3d27d8836a7f9ee225ef6c1f6))
* **deps:** pin FAPIgo v0.93.0 and FAPIgo SQL v0.16.0 ([a088af2](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a088af2a1fbb9c0d894b51d0a95812021f3198aa))

## [0.27.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.26.0...sqlstore/v0.27.0) (2026-12-10)


### Features

* check SQL commit durability and record sealer binding ([d979d9c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d979d9c5371dd0ea59cde0120e03f81e7d98bcfc))

## [0.26.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.25.0...sqlstore/v0.26.0) (2026-12-10)


### ⚠ BREAKING CHANGES

The SQL module now depends on FAPIgo v0.92.0 and requires Go 1.27.5. If you use `GOTOOLCHAIN=local`, update your build image before upgrading. Raising your application's `go` directive also changes two `GODEBUG` defaults. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.101.0/UPGRADING.md)


### Bug Fixes

* Installing sqlstore alone selects OID4VCgo `v0.100.1-0.20261209232802-1408a90d8ad0` or later, which includes issuer grant read-back and bounded signed-list refresh. The companion root release is v0.101.0. PostgreSQL and SQLite use migrations through 0018. [SQL dependency change](https://gitlab.com/idfoundry/oid4vcgo/-/commit/58bb621d379f2916e1610f4e6c176b9a3de1c8c0)

## [0.25.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.24.0...sqlstore/v0.25.0) (2026-12-09)

Apply migration 0018 when upgrading PostgreSQL or SQLite. It creates the table that shares each sealing key's usage budget across instances.

### Features

* **sqlstore:** rekey retained records and meter sealing key usage ([65e7d37](https://gitlab.com/idfoundry/oid4vcgo/-/commit/65e7d3784dbbb49dacdd99c8ce26fe7c3d0a441b))
* **sealing:** add a two-key rotation contract for store adapters ([aab13d7](https://gitlab.com/idfoundry/oid4vcgo/-/commit/aab13d782868592e8cf77a5f852d8f95aaee0656))


### Bug Fixes

* **sqlstore:** require the root sealer rotation contract ([0868c39](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0868c39321f7f570a46aed7e02547e3de17d043d))

## [0.24.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/sqlstore/v0.23.0...sqlstore/v0.24.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* **deps:** Upgrade every SQL client-registration reader and writer before enabling signed Request Objects at PAR. Reapply the signing requirement from the provisioning inventory for existing clients that require it.
* **deps:** OID4VCgo's API uses FAPIgo types, and the old and new FAPIgo paths are different modules to Go, so code passing FAPIgo values to OID4VCgo must import FAPIgo from go.idfoundry.dev/fapigo too, at v0.91.0 or later. UPGRADING.md links FAPIgo's rewrite steps.
* the module path is now go.idfoundry.dev/oid4vcgo, and sqlstore's is go.idfoundry.dev/oid4vcgo/sqlstore. Importers rewrite their import paths and go.mod requirements as UPGRADING.md describes.


### Features

* move the module path to go.idfoundry.dev/oid4vcgo ([3ce7fe9](https://gitlab.com/idfoundry/oid4vcgo/-/commit/3ce7fe9839b56dd447ebb691cb1b9ef3d3caf787))


### Bug Fixes

* **deps:** require FAPIgo SQL v0.14.1 for client registrations ([2dbfcf6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2dbfcf69068225ea878a85733b324e6e50edfc5e))
* **sqlstore:** propagate cancellation to record sealers ([75c0933](https://gitlab.com/idfoundry/oid4vcgo/-/commit/75c0933cace0564346a1c351e33ba026c1f509d0))
* **deps:** require FAPIgo v0.91.0 at go.idfoundry.dev/fapigo ([c380f34](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c380f34f301416542b5c6609d2368ce665e9229f))
* **deps:** require OID4VCgo v0.99.0 in sqlstore ([2a8be47](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2a8be4706125b99eda631baf82e8b2c8bffd0a84))

## [0.23.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.22.0...sqlstore/v0.23.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* **deps:** Wrap software and hardware signers with keys.HoldSigner when supplying keys.SignerSpec.Signer. Production credential endpoints require a verifier configured with resource.AssuranceProduction.

### Bug Fixes

* **deps:** require FAPIgo v0.90.0 across modules ([2649fc6](https://github.com/IDFoundry/OID4VCgo/commit/2649fc61c4b1f5ba75ee586dc85d07c2085b0923))
* **sqlstore:** select a compatible root for standalone consumers ([1d3e00e](https://github.com/IDFoundry/OID4VCgo/commit/1d3e00e556ac7231c44f2a85636afad5ecb75e74))

## [0.22.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.21.1...sqlstore/v0.22.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* **deps:** HAIP Authorization Servers require the registered Wallet Provider's iss on each attestation and the client ID on its PoP. Before enabling ClientIssuer on an existing registry, apply FAPIgo SQL migration 0006, drain older processes and assign verified owners to the client rows. Verifiers must accept a missing User-Agent on wallet requests.
* **sqlstore:** BindRecords requires ReadWithoutSealContext on the migration handle. Use CheckRecords after closing the migration window.

### Features

* **walletprovider:** retire idle registrations and retain revoked credential identifiers ([e14de4a](https://github.com/IDFoundry/OID4VCgo/commit/e14de4a4484e30bf8dfa6bc15701681fe6824a6a))


### Bug Fixes

* **deps:** adopt FAPIgo v0.89.0 and sqlstore v0.14.0 ([9f95f3d](https://github.com/IDFoundry/OID4VCgo/commit/9f95f3d15190db6c9215a969660c952a97970435))
* **sqlstore:** require an explicit tenant binding window ([4179f20](https://github.com/IDFoundry/OID4VCgo/commit/4179f207b45a7b4384dfe0d398024853fa3d7480))
* **sqlstore:** require the root module that supports instance retirement ([967475e](https://github.com/IDFoundry/OID4VCgo/commit/967475eea16d2fb23c0e554922f2f987159c56a6))
* **sqlstore:** select the upgraded root for standalone installs ([f8e61b7](https://github.com/IDFoundry/OID4VCgo/commit/f8e61b71c0a67ee5aaa5acad49bf90918c78704f))
* **walletprovider:** preserve registration refusals across retirement and restore ([7881b27](https://github.com/IDFoundry/OID4VCgo/commit/7881b27c1676176d365db2d8008fc544189f22ff))

## [0.21.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.21.0...sqlstore/v0.21.1) (2026-12-01)


### Bug Fixes

* **sqlstore:** require OID4VCgo v0.95.0 to preserve Wallet Provider revocations across status-list retirement ([beb0c6e](https://github.com/IDFoundry/OID4VCgo/commit/beb0c6eec9937d73c641cc12aec49671dc834ed0))

## [0.21.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.20.0...sqlstore/v0.21.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* **walletprovider:** Production wallet providers must share durable stores for instances, instance keys and status indices, and persist one status-list period per base URI. Custom stores may omit `Durable()`. With sqlstore, apply migration 0016 before starting updated replicas. With custom storage, supply a shared `walletprovider.StatusListPeriodStore`.
* **issuer:** Production pre-authorized grants need shared offer storage keys or nonce keys. Roll out dual readers before switching writers and retain legacy reads through the expiry of outstanding codes and offers.

### Bug Fixes

* **issuer:** protect stored offer references and transaction codes ([1612848](https://github.com/IDFoundry/OID4VCgo/commit/1612848619d46f2b8ee6cca5e519328cd4f683c9))
* **sqlstore:** require OID4VCgo `v0.93.1-0.20261130172842-5b5f3819e7fe` or later for the wallet-provider revocation interfaces
* **walletprovider:** enforce revocation rules across state transitions ([5642db7](https://github.com/IDFoundry/OID4VCgo/commit/5642db72673fb1e406c13c8d19490f07e470406b))
* **walletprovider:** persist revocation rules and status-list periods ([a0eabac](https://github.com/IDFoundry/OID4VCgo/commit/a0eabac2dd8413471667e4e69482588c5ea05603))

## [0.20.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.19.1...sqlstore/v0.20.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* **deps:** PostgreSQL deployments using shared infrastructure should configure the tenant schema on every FAPIgo Authorization Server, resource server, and maintenance store handle. Retain role or database isolation and reconcile any records affected before upgrading.
* **sqlstore:** Before BindRecords, verify the tenant database and run Migrate with its Sealer and SealContext to enroll its marker. CheckRecords reports any remaining unreadable records before legacy reads are disabled.

### Bug Fixes

* **deps:** pin FAPIgo sqlstore v0.13.1 for tenant isolation ([ace8d3f](https://github.com/IDFoundry/OID4VCgo/commit/ace8d3fc383a54f7934b4ad15c352a6ffaa98ffa))
* **sqlstore:** bind PostgreSQL operations and record migration to the tenant ([c6b28a1](https://github.com/IDFoundry/OID4VCgo/commit/c6b28a115b2229c522eaf6ea28a535404abba56f))
* **sqlstore:** include empty record keys in tenant binding ([c94e1fb](https://github.com/IDFoundry/OID4VCgo/commit/c94e1fbb136f42ad42d19d38754f68e4504c7417))

## [0.19.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.19.0...sqlstore/v0.19.1) (2026-11-27)


### Bug Fixes

* **deps:** pin FAPIgo v0.88.1 ([843bf90](https://github.com/IDFoundry/OID4VCgo/commit/843bf90e1e2ef8c4b4bbb520e53c049de3c9da22))

## [0.19.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.18.0...sqlstore/v0.19.0) (2026-11-27)


### ⚠ BREAKING CHANGES

* **deps:** every refresh token an Authorization Server on FAPIgo issued before the upgrade stops working, so a Wallet's next refresh gets invalid_grant and walletflow returns ErrReissueRequired: holders need a new Credential Offer. An Authorization Server with mTLS alias endpoints must mark the alias listener (server.WithEndpointRoute) for DPoP requests there, and a resource verifier listing paths under several origins must mark each listener's origin (resource.WithResourceOrigin). Repeated or case-varied claims are refused in request objects, client assertions, DPoP proofs, attestation PoPs and JWT access tokens; under production a client assertion lives at most five minutes. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.82.4 to v0.88.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.88.0 and fapigo/sqlstore v0.13.0 ([18c117b](https://github.com/IDFoundry/OID4VCgo/commit/18c117b1a635c6368e41d8a730afa2521b3357e8))

## [0.18.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.17.0...sqlstore/v0.18.0) (2026-11-24)


### ⚠ BREAKING CHANGES

* **deps:** an Authorization Server or Credential Issuer built on FAPIgo refuses a Wallet's DPoP proofs and Client Attestations whose EC coordinates aren't full size, or whose JOSE headers repeat a member name or spell two names differing only in case. A Wallet refuses an Authorization Server's token or pushed authorization response that repeats or case-varies a member it reads, or has data after its JSON object. A Credential Endpoint request whose path isn't in normal form is refused. Custom access-token claims named as a case variant of a reserved claim, client assertions whose aud is an endpoint URL at revocation and refresh, InteractionNeeded for a request without prompt=none, comparing fapi.Secret with ==, and a Sensitive extension returned in token claims are refused too. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.79.0 to v0.82.3.

### Bug Fixes

* **deps:** pin FAPIgo v0.82.3 and fapigo/sqlstore v0.11.0 ([dbf85dc](https://github.com/IDFoundry/OID4VCgo/commit/dbf85dc6f12c20c8e44f5ee188fde3a7a9361013))

## [0.17.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.16.0...sqlstore/v0.17.0) (2026-11-22)


### Features

* **sqlstore:** say whether the wallet stores seal their records ([89db3ca](https://github.com/IDFoundry/OID4VCgo/commit/89db3ca5b67daed7d34799b5783b8abb287701b8))

## [0.16.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.15.0...sqlstore/v0.16.0) (2026-11-21)


### ⚠ BREAKING CHANGES

* **deps:** with attestation-based client authentication under AssuranceProduction, fapigo's server.New now runs the status checker's own CheckConfiguration and doesn't start on its error: a haip.WalletAttestationStatusList whose Fetcher may reach loopback or private addresses, or that has no Options.Revocation or no Cache, is refused, as is a checker of your own without a CheckConfiguration method. RARRegistry.ValidateNarrowing takes the access token's scope as a third argument. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.78.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.78.0 ([452c73e](https://github.com/IDFoundry/OID4VCgo/commit/452c73ebe649e99aa956d54005a511032a3e6bfc))

## [0.15.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.14.0...sqlstore/v0.15.0) (2026-11-20)


### ⚠ BREAKING CHANGES

* **deps:** an Authorization Server using fapigo/server now refuses, with invalid_request naming the claim, a PAR or backchannel authentication request whose OIDC claims parameter gives one claim more than 64 values. Give a claim at most 64 acceptable values. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.77.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.77.0 and fapigo/sqlstore v0.9.1 ([246a1f1](https://github.com/IDFoundry/OID4VCgo/commit/246a1f11a91a36405886c8e077fd77df25e4e531))
* **deps:** pin FAPIgo v0.77.1 ([f9c78f5](https://github.com/IDFoundry/OID4VCgo/commit/f9c78f51ed62ba8a91794b8651ac59339aad870e))
* **sqlstore:** bind sealed records to a SealContext, so another tenant's don't open ([68f2ff6](https://github.com/IDFoundry/OID4VCgo/commit/68f2ff6d7e500a5fce5d1dcd9ca323ac1f8fff06))
* **sqlstore:** give single-statement Postgres writes READ COMMITTED's outcome ([91921ff](https://github.com/IDFoundry/OID4VCgo/commit/91921ffe166702e2747687f02be0ee64ad24c5e1))

## [0.14.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.13.1...sqlstore/v0.14.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* **verifier:** TransactionCodecVersion is 3. OID4VCgo v0.81.0 and earlier don't read version 3 records: during a rolling deploy, a request begun or updated on an upgraded replica fails on one not yet upgraded, and a rollback fails the requests the new release wrote.
* **deps:** an Authorization Server using server.X5CAttesterChain now refuses, with invalid_client, a Wallet Attestation whose x5c is out of order, repeats a subject or public key, or ends with more than two copies of one CA. Wallets must send x5c leaf first, each certificate followed by its issuer's. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.76.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.76.0 ([48d5532](https://github.com/IDFoundry/OID4VCgo/commit/48d5532758330200b6a4edbc36c01ebee453f631))
* **sqlstore:** require OID4VCgo v0.82.0 ([4bcb08f](https://github.com/IDFoundry/OID4VCgo/commit/4bcb08f60c1071588851b167fcb3aa075e321802))
* **verifier:** bind the stored Request Object into the sealed record ([acfcbdf](https://github.com/IDFoundry/OID4VCgo/commit/acfcbdf454705c6a5bbf07059390fac9bb8dccc1))
* **verifier:** refuse records stripped of their sealed fields ([17f98d9](https://github.com/IDFoundry/OID4VCgo/commit/17f98d981b3855176910ec6c1593e911902fb575))
* **verifier:** sign the request_uri Request Object from sealed fields ([96dbb08](https://github.com/IDFoundry/OID4VCgo/commit/96dbb08bf984b4f833d34adb0ef1356e245ed8eb))

## [0.13.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.13.0...sqlstore/v0.13.1) (2026-11-16)


### Bug Fixes

* **issuer:** keep a deferred credential to the identifier its token authorized ([f564601](https://github.com/IDFoundry/OID4VCgo/commit/f564601aa91073ebdd81060407dc8d21459d009f))

## [0.13.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.12.2...sqlstore/v0.13.0) (2026-11-15)


### ⚠ BREAKING CHANGES

* **deps:** walletflow.New refuses a Config.RedirectURI (mobile redirect_uri) with an uppercase scheme, host or private-use authority, an unencoded or malformed path or query character, a dot segment, or an empty or impossible port, and storage.NewRegisteredClient refuses a wallet client registered that way. Write and register the URI in its normalized form; see UPGRADING.md and FAPIgo's UPGRADING.md (v0.74.0, v0.75.0).

### Bug Fixes

* **deps:** pin FAPIgo v0.75.0 ([0598b12](https://github.com/IDFoundry/OID4VCgo/commit/0598b1272731cef611473c99b6152ec51cd9ae9e))

## [0.12.2](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.12.1...sqlstore/v0.12.2) (2026-11-15)


### Bug Fixes

* **deps:** pin FAPIgo v0.73.1 ([5a26bc2](https://github.com/IDFoundry/OID4VCgo/commit/5a26bc257ead3a6175a45180ebda55988863d620))
* **sqlstore:** keep mdoc credentials whose claims hold maps ([3aa55fc](https://github.com/IDFoundry/OID4VCgo/commit/3aa55fc3955833a0da621841fcb12e150e1a4b57))

## [0.12.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.12.0...sqlstore/v0.12.1) (2026-11-12)


### Bug Fixes

* **deps:** pin FAPIgo v0.73.0 ([1d4e737](https://github.com/IDFoundry/OID4VCgo/commit/1d4e737b3c7fd034230d17462aa5d7f83402b40c))

## [0.12.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.11.1...sqlstore/v0.12.0) (2026-11-11)


### Features

* **sqlstore:** declare whether the issuer stores seal their records ([31456e9](https://github.com/IDFoundry/OID4VCgo/commit/31456e915f640a05a0cee2695b7b3971bfb00d64))
* **sqlstore:** say whether the Wallet Provider stores seal their records ([2025c13](https://github.com/IDFoundry/OID4VCgo/commit/2025c130d3a9e87eb55e0ebba957f76aeb876744))


### Bug Fixes

* **deps:** pin FAPIgo v0.72.4 and fapigo/sqlstore v0.8.1 ([97e0d80](https://github.com/IDFoundry/OID4VCgo/commit/97e0d80b736bc185683ceb65515b994524c927ab))
* **sqlstore:** require OID4VCgo v0.76.0 ([85e19e1](https://github.com/IDFoundry/OID4VCgo/commit/85e19e15a0f45ef9286471012dcb3ca1cf2347f0))

## [0.11.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.11.0...sqlstore/v0.11.1) (2026-11-11)


### Bug Fixes

* build with Go 1.26.11 for GO-2026-6859 ([a5f71bd](https://github.com/IDFoundry/OID4VCgo/commit/a5f71bd87a4fa8e570ba446f0a9e5ac9e75066f1))

## [0.11.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.10.0...sqlstore/v0.11.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.72.0, and the sqlstore tests and passport-vdc fapigo/sqlstore v0.8.0. Replace asDB.Grants().Batching() with asDB.BatchingGrants(), asDB.Revocation().Batching() with asDB.BatchingRevocation(), and a ResourceServer's Revocation.Batching() with its BatchingRevocation field. A wrapper embedding server.JWTAccessTokens, server.NoBackchannelNotifications or resource.NoRevocationUntilExpiry must follow FAPIgo's UPGRADING.md.

### Features

* **sqlstore:** lock Migrate per schema on Postgres ([73c29ee](https://github.com/IDFoundry/OID4VCgo/commit/73c29ee891b07f0a5a0145c2435c3d6c1cb0ca2b))


### Bug Fixes

* **deps:** pin FAPIgo v0.72.0 and fapigo/sqlstore v0.8.0 ([86deaa9](https://github.com/IDFoundry/OID4VCgo/commit/86deaa9208e0aea4e0b32e2d214cd4b5c4ab2b40))

## [0.10.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.9.1...sqlstore/v0.10.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo now requires FAPIgo v0.71.0. Code calling IsAnyRevoked or RecordIssuedTokens on a memstore store calls IsRevoked per key, or RecordIssuedAccessToken then RecordIssuedRefreshToken, instead. A deployment wiring fapigo/sqlstore's Grants() and Revocation() into server.Dependencies wires Grants().Batching() and Revocation().Batching() to keep the batched queries; without them every answer is the same, from a query per key.

### Features

* **sqlstore:** let Sweep run from every instance ([0e53ccb](https://github.com/IDFoundry/OID4VCgo/commit/0e53ccb0062ab6b8fd37730560103a6c43f0f0aa))


### Bug Fixes

* **deps:** pin FAPIgo v0.71.0 and FAPIgo sqlstore v0.7.0 ([6ccddf9](https://github.com/IDFoundry/OID4VCgo/commit/6ccddf97c3ab9a18ea8b0f9e34ba59039b420034))
* **sqlstore:** register one wallet instance per App Attest key ([351b106](https://github.com/IDFoundry/OID4VCgo/commit/351b10635d90317688da662ef41a9a85ee1df961))

## [0.9.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.9.0...sqlstore/v0.9.1) (2026-11-07)


### Bug Fixes

* **deps:** pin FAPIgo v0.70.0 and FAPIgo sqlstore v0.6.0 ([a8796a5](https://github.com/IDFoundry/OID4VCgo/commit/a8796a536a8227cf3e9bff570f74dce86caeb518))

## [0.9.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.8.0...sqlstore/v0.9.0) (2026-11-06)


### Features

* **sqlstore:** delete retired status lists and expired instance keys ([5faa9d4](https://github.com/IDFoundry/OID4VCgo/commit/5faa9d4f9f09251f6637697a72051fe447894700))
* **sqlstore:** list Wallet Provider instance keys with no RetainUntil ([c82fe68](https://github.com/IDFoundry/OID4VCgo/commit/c82fe684472bea4c40512431984a13ac2773da66))
* **sqlstore:** reserve a batch's status indices in one INSERT ([5e71a63](https://github.com/IDFoundry/OID4VCgo/commit/5e71a63e42a91b81ffdb357b8833f4a68784a0c4))
* **sqlstore:** spend stateless c_nonces ([968ba98](https://github.com/IDFoundry/OID4VCgo/commit/968ba98ade7eea7768dadd6ebf2d4b9f194d05e3))
* **sqlstore:** store shared Status List tokens and list versions ([53471b2](https://github.com/IDFoundry/OID4VCgo/commit/53471b26164809dd128999db1f92e704c7bbab3f))


### Bug Fixes

* **sqlstore:** keep each shared status list token's signer ([a946301](https://github.com/IDFoundry/OID4VCgo/commit/a946301b9c6b9ddaa1435ae5a0d499918df6ee46))


### Performance Improvements

* **sqlstore:** don't rewrite a record an update leaves unchanged ([fa40237](https://github.com/IDFoundry/OID4VCgo/commit/fa4023722f2a7f74c52cee880caa6e0b48316a85))
* **sqlstore:** shard each status list's reserved count ([470bc90](https://github.com/IDFoundry/OID4VCgo/commit/470bc90ae71abfd4587c9a67b1ae0adebf7d6b82))
* **sqlstore:** sweep in batches, and use the lookups' partial indexes ([89cfe84](https://github.com/IDFoundry/OID4VCgo/commit/89cfe84414828369f4ecb866f71c4111658152c6))

## [0.8.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.7.1...sqlstore/v0.8.0) (2026-11-05)


### Features

* **sqlstore:** update Wallet Provider instance keys with a compare-and-swap ([73c2db4](https://github.com/IDFoundry/OID4VCgo/commit/73c2db41b4eeb382267e260fab0a2bc7727d84c5))

## [0.7.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.7.0...sqlstore/v0.7.1) (2026-11-05)


### Performance Improvements

* **sqlstore:** count reserved status indices and index the set ones ([dd718c4](https://github.com/IDFoundry/OID4VCgo/commit/dd718c42bbae8b4d1e195480e9d167c2885532b4))

## [0.7.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.6.0...sqlstore/v0.7.0) (2026-11-05)


### Features

* **sqlstore:** add a durable Wallet Provider instance key store ([b4d648e](https://github.com/IDFoundry/OID4VCgo/commit/b4d648eaf5c094e91b9a7b4a95f4cfe963d438b3))

## [0.6.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.5.0...sqlstore/v0.6.0) (2026-11-05)


### Features

* **sqlstore:** add durable Wallet Provider instance and challenge stores ([361cc86](https://github.com/IDFoundry/OID4VCgo/commit/361cc867f15f18bfd54a63b79aff6d655cf65976))

## [0.5.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.4.0...sqlstore/v0.5.0) (2026-11-04)


### Features

* **sqlstore:** add a durable statuslist.IndexStore ([a7f9ff7](https://github.com/IDFoundry/OID4VCgo/commit/a7f9ff7c00cf9928e84230347749c3b321317a58))

## [0.4.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.3.0...sqlstore/v0.4.0) (2026-11-03)


### ⚠ BREAKING CHANGES

* **sqlstore:** on a DB with a Sealer, DB.Transactions(TransactionCodec{}) now seals transactions, and no longer reads the unsealed ones it wrote

### Bug Fixes

* **sqlstore:** seal verifier transactions with the DB's Sealer by default ([0dd269f](https://github.com/IDFoundry/OID4VCgo/commit/0dd269f5a7476dc9e34952203d390a00000d22b1))

## [0.3.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.2.1...sqlstore/v0.3.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* **sqlstore:** Migrate and CheckSchema refuse a SQLite database not in WAL mode. Open it with ?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL).
* **deps:** an issuer running fapigo/server beside issuer gets FAPIgo v0.69.0's behavioural changes: Wallet Attestation x5c RSA keys over 4096 bits or with e != 65537 are refused; IssueAccessToken and IssueRefreshToken refuse a TokenBinding or AttestedClient changed after the server returned it; pushed request parameters are bounded; a request_uri allows at most eight BeginAuthorization calls; a query or bare '#' in the issuer, endpoint or redirect URIs is refused; and fapigo/sqlstore refuses a SQLite file not in WAL mode. See UPGRADING.md.

### Bug Fixes

* **deps:** pin FAPIgo v0.69.0 and fapigo/sqlstore v0.4.0 ([ce226cf](https://github.com/IDFoundry/OID4VCgo/commit/ce226cfe67fefe23904e14e822349208de618a1e))
* **sqlstore:** refuse a SQLite database not in WAL mode ([220a6ac](https://github.com/IDFoundry/OID4VCgo/commit/220a6ac09065264bcb7794355170578a4200e550))

## [0.2.1](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.2.0...sqlstore/v0.2.1) (2026-11-01)


### Bug Fixes

* **sqlstore:** answer an ID Postgres can't hold as not found ([9207ea4](https://github.com/IDFoundry/OID4VCgo/commit/9207ea46a29ba1814bf50332d5a9a5cc09172e80))
* **sqlstore:** check a pre-authorized code's tx_code_hash column against its sealed record ([65e68e0](https://github.com/IDFoundry/OID4VCgo/commit/65e68e07ed410ffbdbc3dc7df17ca296eb60c4f6))
* **sqlstore:** document RotatingSealer as the way to change the sealing key ([738bdde](https://github.com/IDFoundry/OID4VCgo/commit/738bddeaa33fa7f2b6a2ba60c92917fa39e20cd1))
* **sqlstore:** leave expired wallet authorizations to walletflow in Sweep ([f4afca7](https://github.com/IDFoundry/OID4VCgo/commit/f4afca70f94cd664eabc5cfeab18055fb3d93cbd))
* **sqlstore:** pin Postgres writes to READ COMMITTED; honour ctx waiting for SQLite writes ([e4184a3](https://github.com/IDFoundry/OID4VCgo/commit/e4184a326ccb4772d4891a1e4dd7c71f3cd354fc))

## [0.2.0](https://github.com/IDFoundry/OID4VCgo/compare/sqlstore/v0.1.0...sqlstore/v0.2.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **deps:** an issuer whose Authorization Server verifies Wallet Attestations with server.X5CAttesterChain now refuses, with invalid_client, an attestation signed by a certificate listing (or chaining only through a CA restricted to) the ISO/IEC 18013-5 mDL JWS or VICAL signer, ISO/IEC TS 23220-4 mdoc document signer or reader, RFC 9336 document signing, or RFC 6187 SSH extended key usage; issue attesters a dedicated certificate. It also refuses an x5c carrying a re-issued or cross-signed copy of a trust anchor (same subject and public key): send the signing certificate and its intermediates only. A deployment running fapigo/sqlstore v0.2.0 with a Sealer upgrades every instance at once, since v0.2.0 can't open records v0.3.0 seals, then runs SealRecords once.

### Bug Fixes

* **deps:** pin FAPIgo v0.68.0 and fapigo/sqlstore v0.3.0 ([de45f51](https://github.com/IDFoundry/OID4VCgo/commit/de45f51555d997be0d9980772b101588d358cf50))

## 0.1.0 (2026-10-31)


### Features

* **sqlstore:** add a database/sql module with durable issuer stores ([6be2576](https://github.com/IDFoundry/OID4VCgo/commit/6be25761ca7dd6654d6706e1e8ec75aecbbecc26))
* **sqlstore:** add a durable verifier TransactionStore ([776b070](https://github.com/IDFoundry/OID4VCgo/commit/776b0708b2b5f71548805d86e212ea4d5069873d))
* **sqlstore:** add durable walletflow stores ([35d3210](https://github.com/IDFoundry/OID4VCgo/commit/35d3210c25287f81059d9801e1123aed212d02d4))


### Bug Fixes

* **deps:** pin FAPIgo v0.67.0 ([537ab6f](https://github.com/IDFoundry/OID4VCgo/commit/537ab6fef91755a61ba5b06cc405fb3add0c475a))
* **deps:** pin FAPIgo v0.67.2 ([ab6edc0](https://github.com/IDFoundry/OID4VCgo/commit/ab6edc09a9b7278d35d44d3ec679373c24b2e704))
