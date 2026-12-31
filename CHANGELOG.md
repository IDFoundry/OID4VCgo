# Changelog

## [1.0.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.115.1...v1.0.0) (2026-12-31)

No changes to the library's code since v0.115.1: it is released as 1.0.0. `verifier.ResponseKeys` is now documented as experimental.

OID4VCgo is stable from this release. [COMPATIBILITY.md](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v1.0.0/COMPATIBILITY.md) says what every v1 release keeps: the Go API, what is sent and what is stored. It also names what is still experimental. `sqlstore` and `svglogo` have versions of their own and are still v0.


### Bug Fixes

* **sqlstore:** require the released root v0.115.1 ([465f844](https://gitlab.com/idfoundry/oid4vcgo/-/commit/465f84497654e3f992b801f0c0bfb67a69798e69))

## [0.115.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.115.0...v0.115.1) (2026-12-31)


### Bug Fixes

* **sqlstore:** require the released root v0.115.0 ([8639a21](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8639a21fd4bb7286cc58b08fa9551d51366f7554))
* **deps:** pin FAPIgo v1.0.0 ([c2fe9e0](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c2fe9e04387d273147ca010fc81d132a58f1efec))

## [0.115.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.114.0...v0.115.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo v0.106.0 is required. Its Server.RevokeListedGrant no longer cleans up the subject's other revoked grants, which RevokeSubjectGrants still does, and a storage.GrantRegistry of your own must answer a ListGrants with Key set with the whole entry, its Record included. UPGRADING.md has the steps.


### Features

* **mobile:** expose each credential's credential_identifier ([c503b0c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c503b0c877561c1b8fb360a1ad34ffd39b0c5fa5))


### Bug Fixes

* **sqlstore:** require the released root v0.114.0 ([fd9d481](https://gitlab.com/idfoundry/oid4vcgo/-/commit/fd9d481339917c3f4235e2575a7275c9be9f3b94))
* **deps:** pin FAPIgo v0.106.0 ([5ec4c4d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/5ec4c4d4833c3387ad79dc92c231db2a5fccbbea))

## [0.114.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.113.0...v0.114.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **verifier:** mdocdcapi.Pending.RecipientKey and verifier.MdocDCAPIVerify.RecipientKey are now an ecdh.KeyExchanger, which *ecdh.PrivateKey implements, so code that reads the key back from a Pending asserts its type, and a TransactionStore that copies verifier.Transaction fields one by one must keep the new ResponseKeyRef, ResponseEncryptionKey, Secret and ResponseKeyCallsLeft, which are set only with TransactionsConfig.ResponseKeys. See UPGRADING.md, A Verifier's response keys can be held in a key service after v0.113.0.


### Features

* **verifier:** hold response decryption keys in an HSM or key service ([9f393ba](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9f393ba7e1b0ce24ba34c052d583f3dd505c6b8b))


### Bug Fixes

* **sqlstore:** require the released root v0.113.0 ([699cc19](https://gitlab.com/idfoundry/oid4vcgo/-/commit/699cc19c60880d8cce4465b5b8631de64025952c))

## [0.113.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.112.1...v0.113.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **mdocdcapi:** with mdocdcapi.VerifyParams.MinimizeResult, Verified.ValidityInfo is zero in what VerifyResponse and VerifyResponseDocuments return; an application that needs the dates keeps them in Accept.
* **verifier:** with verifier.VerifyResponseRequest.MinimizeResult, an SD-JWT VC's Claims no longer hold claims its Credential Query doesn't ask for, apart from vct, aka_vcts and iss; an application that reads another names it in the query or keeps it in Accept.
* **verifier:** with both verifier.VerifyResponseRequest.MinimizeResult and AllowUnrequestedClaims, an mdoc's Claims no longer hold data elements its Credential Query doesn't name; an application that reads one names it in the query or keeps it in Accept.
* **issuer:** a wallet that sends a plain request without Content-Type application/json is refused with invalid_credential_request or invalid_notification_request. A handler that calls ParseCredentialRequest or ParseDeferredCredentialRequest itself must pass the Content-Type header, since an empty string is refused too.
* **walletflow:** walletflow names a key-attested jwt proof's key in its jwk header by default, not by index. For an issuer that requires the index, such as the EUDI reference PID issuer, set walletflow.Config.ProofKeyByIndex, which replaces ProofKeyByJWK. The mobile ABI is 21, with proof_key_by_index in place of proof_key_by_jwk. See UPGRADING.md.
* **dcql:** a Verifier that asks an mDL for an age_over_NN over OpenID4VP can now get the answer under another age_over_NN. Look it up through VerifiedCredential.AgeAnswers rather than by the name asked for. See UPGRADING.md.
* **mdoc:** a Photo ID can answer age_over_18 with another element, such as age_over_21 true or age_over_16 false. A verifier that asks a Photo ID for an age_over_NN must look the answer up through AgeAnswers, as for an mDL. See UPGRADING.md.
* **issuer:** issuer.StatusListAttestationStatus checks a key attestation's key_storage_status, which it used to ignore. An issuer serving EUDI Wallets needs the anchors of the Wallet Providers' status list signers in Checker.Roots, and ListSignerUnderAttesterCA where a provider signs its lists with another certificate than its attestations. A malformed key_storage_status makes the attestation malformed. See UPGRADING.md.
* **haip:** haip.WalletAttestationStatusList checks a Wallet Attestation's client_status, which it used to ignore. An Authorization Server serving EUDI Wallets needs the anchors of the Wallet Providers' status list signers in Checker.Roots, and ListSignerUnderAttesterCA where a provider signs its lists with another certificate than its attestations. An attestation with a malformed client_status is refused. See UPGRADING.md.


### Features

* **verifier:** exempt short-lived credentials from RequireReference ([c9e0af1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c9e0af1501ca34717c317d264efb618b9a2daa7a))


### Bug Fixes

* **mdocdcapi:** clear the validity dates under MinimizeResult ([efacbed](https://gitlab.com/idfoundry/oid4vcgo/-/commit/efacbed66b3fa90568d61f0aceb6f053596175eb))
* **verifier:** keep only requested SD-JWT VC claims in minimized results ([d1c1bf5](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d1c1bf558df282abcd891448843a8ada1a339677))
* **verifier:** keep only requested mdoc elements in minimized results ([dc61070](https://gitlab.com/idfoundry/oid4vcgo/-/commit/dc61070f210064c88cbca33773500fafb7846006))
* **issuer:** refuse plain requests not sent as application/json ([7cbe0b3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7cbe0b37a077860ee2d4a2fdfc030f8cd8eea3c7))
* **issuer:** accept a key attestation without a nonce in a jwt proof ([112b749](https://gitlab.com/idfoundry/oid4vcgo/-/commit/112b749443eb691aaf4b42f78b084c1489257336))
* **walletflow:** name a key-attested proof's key in jwk by default ([46530ad](https://gitlab.com/idfoundry/oid4vcgo/-/commit/46530adff0fea02ef478fb0ff7c98d76df001793))
* **dcql:** accept a query that names the same claim more than once ([7209fdb](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7209fdbd68f686e0a2896ee9026f6aafb14f398d))
* **dcql:** answer an mDL age question with another threshold ([d3fe547](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d3fe547c93a82937e42818e2121356feead7a92b))
* **mdoc:** answer a Photo ID age question with another threshold ([196dad8](https://gitlab.com/idfoundry/oid4vcgo/-/commit/196dad87e5cb8a49057d5e9c87c04a32ad73751c))
* **issuer:** check an EUDI Wallet's key_storage_status ([244df36](https://gitlab.com/idfoundry/oid4vcgo/-/commit/244df3644714c2bb136815ca348a81e844cd93b2))
* **haip:** check an EUDI Wallet's client_status ([e8aa927](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e8aa927887d115eab61c0b2543c34116efa3da34))
* **deps:** pin FAPIgo v0.105.0 ([00c668b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/00c668beebd138ff6a321f465a3a9b65015b1433))

## [0.112.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.112.0...v0.112.1) (2026-12-28)


### Bug Fixes

* **sqlstore:** require the released root v0.112.0 ([45b2893](https://gitlab.com/idfoundry/oid4vcgo/-/commit/45b2893a456acf6406c7a7b175eeece3cc09aae5))
* **deps:** pin FAPIgo v0.104.1 ([50cd94b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/50cd94bef38470a48007e41e01c4ee81821ccb0a))

## [0.112.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.111.0...v0.112.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **wallet:** the wallet package's token API is removed (RequestPreAuthorizedCodeToken, RequestRefreshToken, RevokeToken, DPoPResourceClient, BearerResourceClient, DPoPNonceUser, their request and result types and EndpointToken). Use fapigo/client's Client, PublicClient and ResourceClient, as walletflow does. See UPGRADING.md.
* **wallet:** wallet.VerifierTrust.VerifyVerifierChain takes a context and a time. ContextVerifierTrust and VerifyVerifierChainContext are removed. Rename a VerifyVerifierChainContext method to VerifyVerifierChain.
* **statuslist:** the methods of statuslist.CacheStore and DirCacheStore take a context first, and CacheStoreContext is removed. Give an optional Touch method a context too, since one without it is no longer called.
* **issuer:** issuer.LegacyOfferStorage and Dependencies.LegacyOfferStorage are removed, and offers stored by v0.93.0 or earlier are no longer read. From such a version, upgrade to v0.111.0 first and complete the steps in UPGRADING.md. issuertest.TestOfferStoreMigration is removed.
* **registration:** registration.Issue takes a crypto.Signer in place of an *ecdsa.PrivateKey. A call that passes an *ecdsa.PrivateKey compiles unchanged, and code that names the function's type needs the new signature.
* **verifier:** the key an OpenID4VP response is encrypted to is a crypto/ecdh key. In verifier, ResponseDecryptionKey of BuildAuthorizationRequestResult, BuildDCAPIAuthorizationRequestResult and Transaction, and the key ParseDirectPostJWTResponse takes, are an *ecdh.PrivateKey, and VerifyResponseRequest.ResponseEncryptionKey is the public half, an *ecdh.PublicKey (pass ResponseDecryptionKey.PublicKey()). In wallet, the ResponseEncryptionKey and EncryptionKey fields are an *ecdh.PublicKey. Stored transaction records are unchanged. UPGRADING.md has the steps.
* **issuer:** issuer.RequestDecryptionKey.PrivateKey is an *ecdh.PrivateKey in place of an *ecdsa.PrivateKey. Convert a key you hold with its ECDH method, or generate one with ecdh.P256().GenerateKey.
* **walletflow:** walletflow.LogoImage takes an SVGRenderer as its second argument, and a Wallet draws an issuer's SVG logos only with Dependencies.SVGRenderer set, leaving them out otherwise. Pass svglogo.Render to both, from the new module go.idfoundry.dev/oid4vcgo/svglogo. The root module no longer requires github.com/srwiley/oksvg, github.com/srwiley/rasterx or golang.org/x/image.
* **proximity:** proximity.VerifyReaderAuthContext and DeviceSession.VerifyReaderAuthContext return a nil Chain with ReaderInvalid, so check the status before reading Chain[0], which is set for ReaderTrusted and ReaderUntrusted only.
* **walletflow:** walletflow.ProximityPresentation.HandleMessage ends the session, with an event whose Err wraps ErrUntrustedVerifier, for a request carrying a reader signature that doesn't verify, where it returned a request event with Reader().Status proximity.ReaderInvalid.
* **deps:** OID4VCgo requires FAPIgo v0.104.0, and sqlstore requires FAPIgo SQL v0.19.0, whose API changes reach code that uses FAPIgo beside OID4VCgo, so wallet.Config.Fetch is a fapihttp.FetcherConfig and a pre-authorized Token Endpoint issues its refresh token with IssueAccessTokenRequest.IssueRefreshToken (UPGRADING.md lists the rest).


### Features

* **walletflow:** draw SVG logos with a renderer the wallet supplies ([1d29dfd](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1d29dfdef414eda1807e5efb96e021b6fa8fa42f))


### Bug Fixes

* **sqlstore:** require the released root v0.111.0 ([8389d39](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8389d39f36f469505f0f0454afb19559a98695ef))
* **wallet:** remove the deprecated token requests ([a9c884a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a9c884a35ffd599ae964eb9c6924e1a51580633d))
* **wallet:** pass VerifierTrust its context and time ([4a6388c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4a6388c734fdc69cc945b0bc21161a79b21959a5))
* **statuslist:** pass cache stores a context ([0dbd4d6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0dbd4d6ec4c01e3e38fac5f7a2061d6c3ce4209f))
* **issuer:** remove the v0.93.0 offer storage format ([21e150b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/21e150bcb9bda36eb261b890bc4f41069dc8d7cf))
* **registration:** sign registrations with a crypto.Signer ([9ad7cba](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9ad7cbac15404d7bcc76612c1ba9c24f93d4441f))
* **verifier:** hold response encryption keys as crypto/ecdh keys ([bb66b9b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bb66b9be1fc264dcd60b8c0bff09fb931f72ff55))
* **issuer:** hold the request decryption key as a crypto/ecdh key ([9a57c7e](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9a57c7ea3b783d7f78857b9057dc6a15d96db635))
* **proximity:** return no chain for an invalid reader signature ([c945ec4](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c945ec441eac39610d28b1a1aed0af0ddf33773a))
* **walletflow:** end an in-person session on an invalid reader signature ([be78d93](https://gitlab.com/idfoundry/oid4vcgo/-/commit/be78d933a4acacd1f6729d48362f36656531e755))
* **deps:** pin FAPIgo v0.104.0 and FAPIgo SQL v0.19.0 ([e26352b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e26352b85a5a5ef0c3490d664d1114361ec3f800))
* **sqlstore:** require the root that builds with FAPIgo v0.104.0 ([1f97b3a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1f97b3a8a4e2196f4fab220413d2ef63ddf01183))

## [0.111.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.110.0...v0.111.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.102.0. A Token Endpoint that serves the pre-authorized code grant itself calls methods where it read fields of server.AttestedClient and server.TokenBinding. Upgrade every Credential Issuer to v0.91.0 or later before its Authorization Server, or it accepts revoked access tokens until they expire. A Credential Issuer Identifier with characters a URI doesn't allow is refused. See UPGRADING.md for these and the other changes.
* **deps:** the Authorization Server's audit events have names, not numbers, for their type and outcome, and a resource verifier or JWKS key source refuses an issuer with a query


### Bug Fixes

* **sqlstore:** require the released root v0.110.0 ([4f18271](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4f182719d740458636ca01c1f06dc27c3ad4fca1))
* **deps:** pin FAPIgo v0.101.0 and FAPIgo SQL v0.17.1 ([483b6f3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/483b6f38753172ca997686c58c69a10cb2c11476))
* **sqlstore:** require the root that builds with FAPIgo v0.101.0 ([6af33a7](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6af33a7f30a60a946f0091a0726e1523348d6371))
* **deps:** pin FAPIgo v0.102.0 ([af71643](https://gitlab.com/idfoundry/oid4vcgo/-/commit/af716439400f9136ca5580893fd35dfc4a45e65c))

## [0.110.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.109.1...v0.110.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* **walletflow:** Production wallets receiving credentials must supply both Dependencies.Credentials and Dependencies.Deferred with Durable() returning true. Upgrade sqlstore alongside the root module and use DB.Credentials and DB.Deferred, or implement walletflow.DurableStore on both persistent stores. An omitted Deferred uses memory and fails production initialization.


### Bug Fixes

* **sqlstore:** require the released root v0.109.1 ([9d05139](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9d051396a50f6ec343f783d52dc9c7632f7f161d))
* **statuslist:** accept protected CWT Content-Format 279 ([d9a21fb](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d9a21fbc4fe32b1e57fba1858e267447393a8232))
* **jwk:** reject private members consistently in public keys ([4dd4078](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4dd4078cf48419c7bb5e37dc3494347a702cd97b))
* **issuer:** reject overlapping plain and attested keys in either order ([a25f182](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a25f18209e2ab78fb7fb6c327a6fa3dfa3d2d1dd))
* **nfcapdu:** close data sessions on field loss after NDEF reselection ([7624ab3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7624ab39af5cc7b65ba06f21786e1f26fb9fbff8))
* **walletprovider:** refuse a "d" member in a request's key, whatever it holds ([0d22f92](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0d22f923558f19196f5ecc326cbcab0a11523a80))
* **oid4vci:** refuse a "priv" member in an encryption metadata key ([03b7b99](https://gitlab.com/idfoundry/oid4vcgo/-/commit/03b7b9968ff456a74312c89e22687699174a7dda))
* **walletflow:** require durable stores for issued and deferred credentials ([54f1870](https://gitlab.com/idfoundry/oid4vcgo/-/commit/54f1870c8673965facbd0c604472dfe1cc602c4a))
* **walletflow:** discard a refresh token RequestRefresh didn't ask for ([dc85d3e](https://gitlab.com/idfoundry/oid4vcgo/-/commit/dc85d3e17e28c13c60e949e5d8f93335d2ddf6f5))
* **walletflow:** name every store production issuance needs before the remedy ([2be7372](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2be7372ac4891dee451d25f19c36cbe02d0e88c8))

## [0.109.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.109.0...v0.109.1) (2026-12-25)


### Bug Fixes

* **oid4vci:** skip an unreadable key in an issuer's request encryption set ([4209d59](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4209d5914566d8e21568e8fe70da6cd2611b44b2))
* **sqlstore:** require the released root v0.109.0 ([755d39d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/755d39d58c97f7a798da3ea8c48b5499969c0d55))
* **deps:** pin FAPIgo v0.99.1 and FAPIgo SQL v0.17.0 ([e5384f5](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e5384f5386554dc18c045294221c8b68bd939e36))

## [0.109.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.108.0...v0.109.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.99.0. A production wallet refuses a request to a Credential Issuer endpoint on a loopback host before it sends anything, a localhost name mapped to another address included. See UPGRADING.md.


### Bug Fixes

* **sqlstore:** require the released root v0.108.0 ([7893ce1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7893ce1557e5b9aafc3c4b402d593d31c88cc316))
* **deps:** pin FAPIgo v0.99.0 and FAPIgo SQL v0.16.1 ([176ce52](https://gitlab.com/idfoundry/oid4vcgo/-/commit/176ce52c155fee0e5b9da3d34832094232c2bb2e))
* **walletflow:** poll a stored deferred credential without a stand-in client ([55a271f](https://gitlab.com/idfoundry/oid4vcgo/-/commit/55a271f5a2ff139b0fc94ebeb930d3c05835da08))

## [0.108.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.107.1...v0.108.0) (2026-12-22)


### ⚠ BREAKING CHANGES

* **audittrail:** audittrail.Recorder is an interface. A struct literal audittrail.Recorder{Record: …, Reference: …, OnError: …} becomes audittrail.RecorderFuncs{RecordFunc: …, ReferenceFunc: …, OnErrorFunc: …}, OnErrorFunc taking (ctx, audittrail.Event, error), and Recorder.Emit is audittrail.Emit(ctx, recorder, event).
* **issuer:** issuer.Dependencies.Audit is an audittrail.Recorder; issuer.AuditSink, issuer.AuditEvent, issuer.AuditOutcome and issuer.Dependencies.OnAuditError are removed. A sink's Record takes an audittrail.Event (Operation, Success and Detail in place of Type, Outcome and Description) and implements audittrail.ErrorHandler in place of OnAuditError.
* **verifier:** a production verifier.Transactions needs TransactionsConfig.Audit, an audittrail.Recorder; NewTransactions refuses one without it under verifier.AssuranceProduction.
* **walletprovider:** a production Wallet Provider needs Dependencies.Audit, an audittrail.Recorder; New refuses one without it under walletprovider.AssuranceProduction.
* **sqlstore:** sqlstore now requires go.idfoundry.dev/oid4vcgo v0.107.2-0.20261221181002-b7b048711644, whose audit API is audittrail.Recorder for every role (see UPGRADING.md's "One audit recorder"). A consumer upgrading sqlstore takes that root with it.
* Clock func() time.Time fields (walletflow.Dependencies, walletprovider.Dependencies, walletprovider.ClientOptions, certrevocation.RefresherConfig) take an oid4vci.Clock — wrap a function with oid4vci.ClockFunc; Now func() time.Time options are renamed Clock oid4vci.Clock in verifier, statuslist, identifierlist, credential/sdjwtvc, credential/mdoc, mdocdcapi, wallet, walletprovider/androidkey and walletprovider/appattest, as are the Now time.Time instants of wallet.VerifyIssuedCredentialParams, mdocdcapi.ReaderTrust and proximity.ReaderTrust. UPGRADING.md's "Clocks" lists each field.
* **sqlstore:** sqlstore now requires go.idfoundry.dev/oid4vcgo v0.107.2-0.20261221233539-94d052e69976, whose clocks are oid4vci.Clock values everywhere (see UPGRADING.md's "Clocks"). A consumer upgrading sqlstore takes that root with it.


### Features

* **audittrail:** one audit recorder and event for every role ([9f2efd5](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9f2efd50b062fd68fa1d9896144e0a88d603c80a))
* **oid4vci:** add Clock ([003e8d2](https://gitlab.com/idfoundry/oid4vcgo/-/commit/003e8d298dc425fb708ca3a14f0b5e4e6cd7d2f8))


### Bug Fixes

* **sqlstore:** require the released root v0.107.1 ([bdf4a8a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bdf4a8afb721c584e93f467579bd371d0f927aee))
* **issuer:** record audit events through audittrail.Recorder ([b26daaa](https://gitlab.com/idfoundry/oid4vcgo/-/commit/b26daaaa9a18b7f2aa07530cde8133b8fa30d9c1))
* **verifier:** require an audit recorder under production ([428c650](https://gitlab.com/idfoundry/oid4vcgo/-/commit/428c6508c782dd1aaee1f529384f14b0dcfbeb6d))
* **walletprovider:** require an audit recorder under production ([4660241](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4660241c56976ba5480cfc77514545e6fdb9ac81))
* **sqlstore:** require the root with the one audit recorder ([bf0081a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bf0081a38b5a72744ab6930b7118d3686e851f72))
* take every clock as an oid4vci.Clock ([94d052e](https://gitlab.com/idfoundry/oid4vcgo/-/commit/94d052e699765936106153385bfcfacb4c4ab729))
* **sqlstore:** require the root with one clock type ([ed06325](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ed063255885e5ff71d7c1b93487d39bd8dd319c1))
* **walletflow:** run keyless grants and resource access through fapigo/client ([0e0b856](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0e0b85668a2c0ae50d5c333f455662b7ecdba819))
* **eudi:** present the access token through fapigo/client's resource client ([7dae326](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7dae3263e6dc77cb4963c28093a71df64182d507))

## [0.107.1](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.107.0...v0.107.1) (2026-12-21)


### Bug Fixes

* **proximity:** put EReaderKeyBytes in the session transcript as received ([0a2cc88](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0a2cc885957ff2c48204c40216546bf247e1cbb2))
* **mobile:** contain panics in every exported façade call ([160cc1b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/160cc1b1821e4035707b67997ca6ad8d953e2e41))
* **verifier:** report every NewTransactions refusal in one error ([1f1bd6b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1f1bd6bd61496fe6f074a382d41a6f7df50597f5))
* **walletflow:** report every New refusal in one error ([acb77eb](https://gitlab.com/idfoundry/oid4vcgo/-/commit/acb77eb2fdecbd29cae8064e1646974f385119a6))
* **issuer:** name the fix in the store assurance and resource verifier refusals ([24451b1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/24451b1d7c530a66aaf367d18896014ceafd0c35))
* **wallet:** refuse a plain-http Digital Credentials API origin off a loopback host ([24f553e](https://gitlab.com/idfoundry/oid4vcgo/-/commit/24f553ecb8272abb953fbe3654352355a6849fe7))
* **wallet:** issue Key Binding JWTs at the Wallet's clock ([793f187](https://gitlab.com/idfoundry/oid4vcgo/-/commit/793f1879c49f2cff253a264259150d63b22ecafc))
* **wallet:** refuse a Verifier redirect_uri with user info in its authority ([0e1f16d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0e1f16d578294e6df8f5c4c1fa733d9fcd47bc90))
* **issuer:** run a deferred transaction's Resolve at most once per poll interval ([69c6e22](https://gitlab.com/idfoundry/oid4vcgo/-/commit/69c6e22b27b2d6a3602cb191c82c086efc1fd788))
* **jwk:** refuse a thumbprint for a JWK that isn't a valid key ([efc1c77](https://gitlab.com/idfoundry/oid4vcgo/-/commit/efc1c77ff56f42aaebdbfea9dfeab2297c360d16))
* **sdjwtvc:** refuse an object property named "..." ([6728fb1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6728fb13a957fa8045c4958213c2f0a746442c89))
* **attestation:** refuse an empty key_storage or user_authentication array ([37e3133](https://gitlab.com/idfoundry/oid4vcgo/-/commit/37e3133ccf8b76136a1f979784f6fc14a67a44d3))
* **statuslist:** key shared fetches and failures by fetch policy content ([6ea6b18](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6ea6b1889cdbaba5aba97c904c5d28faf1725e89))
* **statuslist:** refuse a zero Cache instead of panicking on first use ([1d00732](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1d00732c91774cad2e0a346b06ea49b281cfb650))
* **walletflow:** retire a refresh grant whose instance key the provider doesn't know ([b6cdb0b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/b6cdb0ba9c9b79c5946fc0e66f0e4bf88e541235))
* **verifier:** check the transaction codec's Sealer under production ([48dedae](https://gitlab.com/idfoundry/oid4vcgo/-/commit/48dedae1e575809b25f1ebaa522307502fdc5af8))

## [0.107.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.106.0...v0.107.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* **issuer:** issuer.New refuses a CredentialConfiguration whose ProofTypesSupported lists a proof type other than oid4vci.ProofTypeJWT and oid4vci.ProofTypeAttestation; remove the entry, which the Credential Endpoint never served. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.107.0/UPGRADING.md)
* **issuer:** issuer.New with Config.Profile set to haip.IssuerProfile{} refuses an SD-JWT VC signer without a CA-issued IssuerCertificate under AssuranceDevelopment too; supply one, as production already required. Set Config.AllowUnanchoredSDJWTVC for a plain (profile-less) production issuer whose Verifiers trust its key by JWKS or DID. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.107.0/UPGRADING.md)
* **mobile:** the gomobile ABI is 20: a ProximityReader's `require_mdl_signer_eku` and a Wallet's `proof_key_by_index` are refused as unknown keys, and `NFCCommandSelectDataNoFCI` is gone (its value retired). Rebuild the Swift and Kotlin wrappers for ABI 20 (OID4VCWallet 0.52.0). [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.107.0/UPGRADING.md)
* the deprecated identifiers are removed; UPGRADING.md's "Deprecated API removed after v0.106.0" lists each one and its replacement, by package.
* walletflow.Config.StatusMaxAge/StatusAnyAge become StatusAge, walletflow.Config.MaxIssuerMetadataAge/IssuerMetadataAnyAge and wallet.Config.MaxIssuerMetadataAge/IssuerMetadataAnyAge become IssuerMetadataAge, statuslist.VerifyOptions.MaxAge and identifierlist.VerifyOptions.MaxAge are renamed Age and typed oid4vci.AgeLimit rather than time.Duration, and verifier.StatusPolicy.AnyListAge, issuer.StatusListAttestationStatus.AnyListAge and haip.WalletAttestationStatusList.AnyListAge are removed; set the Checker's Options.Age to oid4vci.MaxAge(d) or oid4vci.AnyAge() instead. See UPGRADING.md's "Age limits after v0.106.0".


### Features

* **oid4vci:** add AgeLimit ([10d0538](https://gitlab.com/idfoundry/oid4vcgo/-/commit/10d0538611c9ef9335f83a3542ad2094707c9c07))
* take one AgeLimit for every signed-age decision ([d9a2c17](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d9a2c17407b3a66e03ca018316f0bee3bf3515c7))


### Bug Fixes

* **issuer:** refuse proof types the Credential Endpoint doesn't serve ([598fc29](https://gitlab.com/idfoundry/oid4vcgo/-/commit/598fc29b8bab596b14ccfe8b71311ad7759a6680))
* **issuer:** require the SD-JWT VC signing certificate under the HAIP profile ([864a543](https://gitlab.com/idfoundry/oid4vcgo/-/commit/864a5430ef1f7fa3aca4acfd9e10062ebd1fda5d))
* remove the API deprecated through v0.106.0 ([be1469b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/be1469be590236f0d34bfb63311262af1b4d79cb))

## [0.106.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.105.0...v0.106.0) (2026-12-21)


### Features

* **issuer:** name audit events and deferred statuses in logs ([859938c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/859938c43cb015025111afae10a1e10f954477f6))
* **verifier:** name TransactionStatus in logs ([1e30e95](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1e30e95351ca0d6a097724b9a4161407992679d3))


### Bug Fixes

* **verifier:** reuse the recorded response code for repeated wallet errors ([bf781e2](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bf781e20580ba2247efabb9199743decca7fce04))
* **verifier:** keep Digital Credentials API transactions across request-signer rotation ([1f1a766](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1f1a7665d5b556cad41b2d9da333169672903061))
* **walletflow:** let Development reach loopback services over plain http ([0f8b57d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0f8b57de01ba7f722d695529b49f21ea4c90c87c))
* **issuer:** accept both Ed25519 algorithm identifiers on every proof path ([1361f33](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1361f33cf29237dcab79c7b89c994c8cda7612a3))
* **verifier:** accept the fully specified Ed25519 identifier in key binding JWTs ([eef2033](https://gitlab.com/idfoundry/oid4vcgo/-/commit/eef20331716b9e2efc0f6093f9c103b50cfbd6f3))
* **statuslist:** refuse status list tokens older than the one already cached ([74457e8](https://gitlab.com/idfoundry/oid4vcgo/-/commit/74457e8810c288fafdde4195249a63e53527ce54))
* **statuslist:** drop cookie jars from status list and CRL fetches ([9b39f96](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9b39f96dff2642c94c0d03e08960a723e384c771))
* **statuslist:** bound failed fetches separately and shorten the fetch timeout ([deb00c6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/deb00c65e783a34205b28b6b7c270a9eac5862fa))
* **walletflow:** keep the pending authorization when resuming fails before the redirect is used ([81da7e4](https://gitlab.com/idfoundry/oid4vcgo/-/commit/81da7e48b392d7bb4ef8954fe85979c77c1121df))
* **walletflow:** skip known-revoked mdocs on the org-iso-mdoc path ([e09c1dc](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e09c1dc366ef8de9706e4aad1d08f676bc63e314))
* **wallet:** answer unsupported credential formats with vp_formats_not_supported ([22ad75a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/22ad75ad5fd077387e37b1be3eafa36eabc6db5a))
* **walletflow:** bound SVG logo geometry and give rendering a budget ([0748bcf](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0748bcf56abead4904fc7347f35776743692b2b7))
* **walletprovider:** name the cause when a key batch lacks a shared storage component ([ce7527a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ce7527aa536baa5e28f518470276535f63e53efd))
* **walletflow:** request one copy from a Wallet Provider that attests one key at a time ([acbed01](https://gitlab.com/idfoundry/oid4vcgo/-/commit/acbed0112e6592ad133677dc4cd9f16e92d58106))
* **issuer:** mount the example's metadata route for an origin-only identifier ([ecf9540](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ecf9540f1a67ff95cceab98af0c0bfe8a0e5f2bf))

## [0.105.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.104.0...v0.105.0) (2026-12-20)


### ⚠ BREAKING CHANGES

* **wallet:** Implicit presentations select one credential per query. Rebuild the mobile bindings for ABI 19 and cancel constrained DC API requests when no response data is returned. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **walletprovider:** Multi-key attestation requires evidence of a common storage component. Request one key per fresh challenge when the verifier cannot establish the component. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **trust:** Supply CRLs parsed from their original signed DER. The stronger CA and CRL algorithm policy can be enabled after reviewing existing PKI. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **statuslist:** Set a positive attestation status MaxAge or explicitly select AnyListAge in production. Migrate internal services to named private hosts. Link-local destinations are refused. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **statuslist:** A zero Publisher.TTL now advertises up to five minutes of relying-party cache freshness. Set a shorter positive value to meet revocation deadlines or a negative TTL to preserve omission of the signed ttl and HTTP max-age. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **haip:** HAIP issuers using custom key attestation resolvers must implement the x5c verification contract and verify the certificate path to their configured trust anchors. The built-in X5CAttestationVerifier already implements it. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **wallet:** Production trust decorators must forward verification context and expose their delegate. Custom trust must declare its roots and revocation policy. Applications that share anchors must declare each custom leaf policy that separates certificate roles. See UPGRADING.md for migration. The Wallet Provider rejects development-only verification results in production. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **issuer:** Issue HTTPS status-list references. Issuers listing multiple authorization servers must drain or reissue outstanding pre-authorized offers, preserve the selected server on stored records, and pass its trusted identifier from custom token endpoints. See UPGRADING.md for the rollout. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* Configure recipient identifiers when processing audience-restricted credentials, status lists, issuer metadata and key attestations. Direct holders validate issued SD-JWT VCs with VerifyForHolder. Issuers enforce optional exp and nbf on JWT proofs. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **mobile:** Android production wallets and standalone readers require the native platform trust callback. Use the matching ABI 19 Kotlin or Swift wrapper and Go core. Raw Android bindings must pass a PlatformTrust to the new constructor. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **mdoc:** Reader, registrar and attestation defaults refuse certificates carrying the generic mdoc document signer purpose. Issue separate certificates for these roles. Set mdoc.GenericDocumentSignerPolicy to verify documents issued with that purpose. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **walletprovider:** Set walletprovider.Config.Assurance to AssuranceProduction for deployments or AssuranceDevelopment for tests and demos before calling New or NewContext. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* oid4vci.JWK no longer embeds an internal key or exposes a private scalar. Use NewEncryptionJWK or the public coordinate fields. Metadata containing private key material is rejected. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **walletflow:** under ProfileOpenID4VCI a wallet no longer takes a Bearer access token unless Config.AllowBearerAccessTokens is set. See UPGRADING.md. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **walletflow:** the token endpoint's refusal of a redemption or refresh is a *client.Error, not a *wallet.Error, and a wallet authenticating with a Wallet Attestation refuses a Bearer access token as client.ErrorInvalidResponse whatever AllowBearerAccessTokens says. See UPGRADING.md. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)
* **deps:** OID4VCgo requires FAPIgo v0.97.0. An authorization in progress at the Credential Issuer when it is upgraded fails once and the holder starts again; a wallet whose registration loses offline_access can no longer refresh; a client certificate outside its validity period no longer authenticates; a production wallet refuses a loopback authorization server when it starts. See UPGRADING.md. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.105.0/UPGRADING.md)


### Features

* **issuer:** bind consented credential datasets to the issuer and subject ([8666625](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8666625e5dd5970e787df9b649f8df387bf08711))
* **ops:** record issuer, provider and verifier outcomes ([0219cac](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0219cac7ead3d1c42a3f9f840d546d9ef4033544))
* **statuslist:** publish freshness and bound bulk revocation signing ([0f3998a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0f3998aa2de363041d43a2839fc510bc11b08ce0))
* **verifier:** minimize retained presentation results ([2bf9685](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2bf96854696ecea45b85c0f892ae7f3f1e3d2761))
* **issuer:** support opaque decryption and nonce keys ([2388a33](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2388a3312538d185c74ab01bc595e96ae71aa9fb))
* **wallet:** render static SVG credential logos as PNG ([7234a20](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7234a2097f0cd8bb16725ccb6e2b87d402caf779))
* **issuer:** serve paired token, nonce and credential offer endpoints ([47fe6af](https://gitlab.com/idfoundry/oid4vcgo/-/commit/47fe6afdbe44a844fb892a98cb170b51f5d8184e))
* **statuslist:** report fetch failures and support public browser reads ([e816d15](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e816d15f5fd330c11a69e77c2394867734454090))
* **issuer:** expose verified key attestation to issuance hooks ([945188a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/945188a1ce556bb759d6bd13af0127acf9f9f7ab))
* **wallet:** authorize verifier endpoints before presentation replies ([8fbcba6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8fbcba63cc72fc2e8841a4fd9dcfa9befad56fe0))
* **certrevocation:** support scoped RFC 9608 leaf exceptions ([97e0989](https://gitlab.com/idfoundry/oid4vcgo/-/commit/97e09898d0bed2da6ea497f70efd4341eee1a593))
* **sdjwt:** support fully specified Ed25519 issuer signatures ([9f7cc96](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9f7cc96ec70afdfb3a1b645e4527248103a72cc4))
* **proximity:** support X25519 reader key agreement ([22d0e78](https://gitlab.com/idfoundry/oid4vcgo/-/commit/22d0e787031d7394fa2cb3815f20182319e91983))
* **androidkey:** require bounded revocation freshness when configured ([58c747c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/58c747c6537d88d77d8adc24462184048ee00d86))
* **walletprovider:** adapt the HTTP client to walletflow with durable registration ([4730eef](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4730eef9016904b660d60d399ac17e2c3ec5e695))
* **walletprovider:** diagnose clock skew on authenticated requests ([e2f41a0](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e2f41a0a2e161c1af22fc929818a298fe7783d19))
* share issuer discovery URLs with HTTP route setup ([4b6ea0c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4b6ea0c853dab879042969d8a45d94fb3de0d4e0))
* **walletflow:** group wallet configuration by role ([1af0602](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1af06026b8ef300ac95b08603858afa5326a73a1))
* **proximity:** support X448 reader key agreement ([fccc1d2](https://gitlab.com/idfoundry/oid4vcgo/-/commit/fccc1d229a1cd0a0c5a420893e8c9c8a7c2b1be1))
* **walletflow:** refuse Bearer access tokens unless the wallet allows them ([c673c09](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c673c091b1f03ad91633be701d6d74dd0aff467e))


### Bug Fixes

* **wallet:** require explicit consent for additional disclosures ([91de4aa](https://gitlab.com/idfoundry/oid4vcgo/-/commit/91de4aae1204aa77e55b93a66f018323df4b3a7e))
* **conformance:** retain request validation diagnostics before holder matching ([41c9dd1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/41c9dd1e8972154a1351faf88bf77a69d2c3983f))
* **walletprovider:** verify shared storage before attesting multiple keys ([9934607](https://gitlab.com/idfoundry/oid4vcgo/-/commit/9934607fa2dab3adcb09070fdf1c70291b8fc863))
* **trust:** confine issuer roots by type and use signed CRL entries ([24c12ca](https://gitlab.com/idfoundry/oid4vcgo/-/commit/24c12ca1a033e93d9193b76d52a4015efbf7422d))
* **certrevocation:** retain only signed fields in the CRL index ([b9a2ec7](https://gitlab.com/idfoundry/oid4vcgo/-/commit/b9a2ec7f07cf64037a71358da15f0a5fd758efe1))
* **certrevocation:** require migration of legacy rollback floors ([f1ff29e](https://gitlab.com/idfoundry/oid4vcgo/-/commit/f1ff29e231080fda3fee70ac507f5fc25b2ed239))
* **issuer:** check consent resources before selecting datasets ([053b484](https://gitlab.com/idfoundry/oid4vcgo/-/commit/053b484897a35804fb2821d26496791c07ed525e))
* **statuslist:** require explicit production freshness and scope internal fetches ([e70f61a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e70f61adf28658da5b6331840bbc7897e4261d1a))
* **statuslist:** account for relying-party caching in revocation checks ([08ae58b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/08ae58bdbab6ab590258d91a98fc5eeaca61ead5))
* **walletprovider:** report cancellation during bulk revocation selection ([a862adb](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a862adbee9a12f14d4e165efb2ce1aa1ec293677))
* **haip:** validate the Appendix D signer with custom resolvers ([bb5935a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bb5935aea370226fbff78796cd6d6347179de0fe))
* **wallet:** validate wrapped verifier trust and declared role policies ([c6c2e0f](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c6c2e0f856a23a8d085e336145fd879d4d883cac))
* **interop:** declare the walt.id wallet certificate roles ([e60bdf3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e60bdf372d02947ba376d695fd6802d23779e48d))
* preserve token schemes in issuer authentication challenges ([c183d88](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c183d883e266c4dd0dd2387add64eb8788dbdbe3))
* **issuer:** retain verified challenges for invalid access tokens ([f2a2b4c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/f2a2b4cfd400e04181f3c9dadc0d9c2199a0e6ab))
* **verifier:** bind error redirects and verify request state ([49dacc1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/49dacc12149f0a055a8aa62a9b3c4658749dbc41))
* **conformance:** check state before recording verifier session outcomes ([6f735a9](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6f735a9eafb1da73c50d62ae88ee7d8f28639ab2))
* **verifier:** distinguish application policy errors from wallet replies ([225ea8d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/225ea8d367f4ed2dbeba451036c06ca1810e7945))
* **verifier:** preserve status reasons from acceptance hooks ([42a12cc](https://gitlab.com/idfoundry/oid4vcgo/-/commit/42a12cc65ba2f846588a5a941e8b71fc30bdaa4a))
* enforce recipient and validity claims on signed tokens ([6a80eb0](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6a80eb0044f16d7cc896f5d4c8ad7498a029a658))
* **proximity:** finish verified BLE reader sessions ([7d4d472](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7d4d4720e704c27817a42a321dd6cbca933fef48))
* **mobile:** enforce Android platform trust for wallet TLS ([b10f312](https://gitlab.com/idfoundry/oid4vcgo/-/commit/b10f31200dc14db4e6f41e5384c5fcea5b0da2de))
* **walletflow:** bound refresh redemption by the stored claim deadline ([80ce97b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/80ce97b9e8da4ff611ed279525f66d6204b5bfe3))
* **mobile:** return stable errors from native and worker boundaries ([ffc910b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ffc910ba8ab9e5af3dbbf6c903a849bb460ef876))
* **mobile:** retire sessions after an internal callback failure ([cf582ae](https://gitlab.com/idfoundry/oid4vcgo/-/commit/cf582ae1c2c1cb664f7c9173c05deebe3ae0fab7))
* **walletprovider:** separate key roles and validate production random sources ([6d20ca6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6d20ca6cfaf7fc38942259151a6e02ddec4b3bf5))
* **mdoc:** order encoded maps and accept empty COSE header buckets ([8dc41de](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8dc41de74aa7aa41e8eb1618838ef215450ea40a))
* **mdoc:** support constrained IACA roots across key rollover ([83d427b](https://gitlab.com/idfoundry/oid4vcgo/-/commit/83d427b8e5da6984773a4eb8c3f206491350b09a))
* **mdoc:** recognize the generic document signer purpose ([25c36f9](https://gitlab.com/idfoundry/oid4vcgo/-/commit/25c36f9e0efbf13e7ba62e9d006219aadd79a212))
* **mobile:** identify unfamiliar mdoc fields on holder consent screens ([ace9d1d](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ace9d1d2c99a885e24643974367e34e35bbcdfd3))
* **walletprovider:** require an explicit assurance level ([ede9b3f](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ede9b3f5c14deba342e7eafff9f4d6a3f5c5297e))
* **walletprovider:** trust Google’s PQC hardware attestation root on supported builds ([2b2d861](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2b2d86144c6131a0c9bd7ab83da3cbff2e3139a9))
* use public-only keys in credential encryption metadata ([d128adc](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d128adc3145b8d04bfa3daf34cb96b9daaa6abf4))
* **examples:** align passport validation and deployment guidance ([7ee0b91](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7ee0b91ce982408080671563cbd1741a94c55590))
* **mdoc:** support fully specified COSE Ed25519 ([3a80310](https://gitlab.com/idfoundry/oid4vcgo/-/commit/3a80310ed45a5d7806d58659fb97b0684f859faa))
* **proximity:** verify issuer signatures before certificate trust checks ([8e356c6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8e356c69031a2a970fdd75f4f4dc1d1638665062))
* **mdoc:** name unsupported COSE curves in reader errors ([fb10490](https://gitlab.com/idfoundry/oid4vcgo/-/commit/fb10490b88f66f5234e27a8ec57b294c25a8480e))
* **wallet:** scope pre-authorized DPoP nonces to each resource origin ([24a70f3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/24a70f3f2d1b977c3785fa2b61f40d0b1f28d85e))
* **deps:** pin FAPIgo v0.97.0 ([8f12205](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8f12205266af3bdf58eff133d27421fc0e836690))

## [0.104.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.103.0...v0.104.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **wallet:** Production wallets with signed issuer metadata roots must configure MaxIssuerMetadataAge or IssuerMetadataAnyAge. Rebuild both native wrappers for ABI 17. Default metadata and reader certificate policies now check the signing purpose. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.104.0/UPGRADING.md)
* **verifier:** Set a positive TransactionsConfig.Verify.MaxKeyBindingAge when advertising SD-JWT VC and configuring issuer keys. Opt into EnforceVPFormatAlgorithms to accept signatures using the algorithms in verifier metadata. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.104.0/UPGRADING.md)
* **sdjwtvc:** Provide display properties for multiple SVG templates and resolve inherited claim requirements before issuing credentials. A claim path that traverses the wrong JSON type is refused. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.104.0/UPGRADING.md)


### Features

* expose production assurance and check proof-type policy ([a0815bc](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a0815bc94296e8338e525fcfc5f4fdba916dedaa))
* **mdoc:** expose the signed answers to requested age thresholds ([f1ec17a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/f1ec17a09db2601d2e232b468aac57e22b577eb1))


### Bug Fixes

* **wallet:** require a metadata freshness decision and check certificate roles ([6508fbe](https://gitlab.com/idfoundry/oid4vcgo/-/commit/6508fbe1a2b459ba2fac62a9de45392fc70d0d04))
* **verifier:** align advertised algorithms and transaction policy ([f826bf3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/f826bf370700b3df86a6b2184b5930757733745b))
* **wallet:** refuse browser and system handler returns ([4583516](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4583516cc5d837972d8138ff121265520fa79243))
* **sdjwtvc:** validate display templates and resolved claim paths ([b56e321](https://gitlab.com/idfoundry/oid4vcgo/-/commit/b56e321482c9fb04e35eaa7ad257f5f29f6ab93c))

## [0.103.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.102.0...v0.103.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.93.0 and its SQL module FAPIgo SQL v0.16.0. FAPIgo v0.93.0 changes how OpenID Federation automatic registration chooses each Relying Party's signing algorithms, which OID4VCgo doesn't use; code that builds a `federation.AutomaticClientRepository` itself follows FAPIgo's UPGRADING.md. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.103.0/UPGRADING.md)


### Features

* **issuer:** constrain pre-authorized offer grants and lifetimes ([cc9f99c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/cc9f99cd5a6401c8001d9f33c4e22778bc87e254))


### Bug Fixes

* preserve credential offer text and deferred polling delays ([37fda36](https://gitlab.com/idfoundry/oid4vcgo/-/commit/37fda367eef7695d3bca24495594a422befb16ab))
* **walletflow:** handle invalid saved polling delays per credential ([8ee1922](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8ee1922c111d440aeab9762da0619d7eb302055c))
* **wallet:** select compatible grant servers and retain token endpoint nonces ([2beed40](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2beed40985566d0a49deae2da8d3741cc5311958))
* **sqlstore:** require OID4VCgo v0.102.0 for standalone installs ([8433a0a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8433a0a3ffbc55d3d27d8836a7f9ee225ef6c1f6))
* **mdoc:** validate response structure and preserve claim origins ([e092ade](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e092aded7d71356445050196e79994630dc43324))
* **verifier:** validate DCQL requests and match encoded mdoc values ([663c9d7](https://gitlab.com/idfoundry/oid4vcgo/-/commit/663c9d794fe834e781e9266d3b83bc9a0daabf08))
* **proximity:** advertise supported reader authentication and identify trusted requests ([2571515](https://gitlab.com/idfoundry/oid4vcgo/-/commit/25715152c6db54d44222984cab22caf6a16fdf4f))
* **deps:** pin FAPIgo v0.93.0 and FAPIgo SQL v0.16.0 ([a088af2](https://gitlab.com/idfoundry/oid4vcgo/-/commit/a088af2a1fbb9c0d894b51d0a95812021f3198aa))

## [0.102.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.101.0...v0.102.0) (2026-12-10)


### Features

* check SQL commit durability and record sealer binding ([d979d9c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d979d9c5371dd0ea59cde0120e03f81e7d98bcfc))


### Bug Fixes

* **walletprovider:** retry page reads during batch revocation ([e4a92d3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/e4a92d388bbae46270a6780f96a87a52cf0983c2))
* **walletprovider:** recover unfinished revocations during bulk operations ([c14390a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c14390a9f53cd0000854a9c09069442fdc563b05))
* report wallet endpoint status when no protocol code is available ([2c11d7a](https://gitlab.com/idfoundry/oid4vcgo/-/commit/2c11d7abde4544f19a8c66b85c011ce183014e52))
* validate issuer claim paths and resolve nested mdoc claims ([7472eb9](https://gitlab.com/idfoundry/oid4vcgo/-/commit/7472eb99f736b1698d771f0aafd1d0f5871e8c5d))
* check claim paths when decoding issuer metadata ([79ea2b1](https://gitlab.com/idfoundry/oid4vcgo/-/commit/79ea2b144229abe422719096d0aeac68e52363cc))

## [0.101.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.100.0...v0.101.0) (2026-12-10)


### ⚠ BREAKING CHANGES

OID4VCgo now depends on FAPIgo v0.92.0 and requires Go 1.27.5. If you use `GOTOOLCHAIN=local`, update your build image before upgrading. Raising your application's `go` directive also changes two `GODEBUG` defaults. The upgrade guide covers these defaults and the algorithm settings for applications that configure a FAPIgo Authorization Server. [Upgrade guide](https://gitlab.com/idfoundry/oid4vcgo/-/blob/v0.101.0/UPGRADING.md)


### Features

* Status-list and identifier-list publishers can use `MaxStale` to serve a still-valid signed list for a bounded time during refresh. [Publisher change](https://gitlab.com/idfoundry/oid4vcgo/-/commit/bae1c2d00b6e2668e5e56ee96a17dfd21090be5a)


### Bug Fixes

* Production issuers verify that their deferred and notification stores preserve grant bindings and expiry when those fields are first written. [Issuer change](https://gitlab.com/idfoundry/oid4vcgo/-/commit/29193a74908ae903f65913183d94cb992cb91dfc)
* The companion sqlstore v0.26.0 selects a root that includes both the issuer checks and bounded list refresh when installed on its own. [SQL dependency change](https://gitlab.com/idfoundry/oid4vcgo/-/commit/58bb621d379f2916e1610f4e6c176b9a3de1c8c0)

## [0.100.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.99.0...v0.100.0) (2026-12-09)


### ⚠ BREAKING CHANGES

* **issuer:** CreateCredentialOffer rejects issuer_state values whose JSON encoding exceeds 2,048 bytes. Store larger records at the issuer and send a short opaque reference.


### Features

* expose strict public JWK parsing and encryption key construction ([38e2258](https://gitlab.com/idfoundry/oid4vcgo/-/commit/38e22583c7526d79b34eaa7792dbf8e7b70694b6))
* **sealing:** add a two-key rotation contract for store adapters ([aab13d7](https://gitlab.com/idfoundry/oid4vcgo/-/commit/aab13d782868592e8cf77a5f852d8f95aaee0656))
* **verifier:** retain request-signing identities during certificate renewal ([ad868db](https://gitlab.com/idfoundry/oid4vcgo/-/commit/ad868dbf9b2cf71b25f111ec6ecd426c0ce74aa5))
* **issuer:** check signer readiness and certificate-bound credential expiry ([26fa179](https://gitlab.com/idfoundry/oid4vcgo/-/commit/26fa1794ea46c0a11d4efbe26060dc70448b31a1))


### Bug Fixes

* **walletflow:** bound retained deferred credentials across requests ([73b27be](https://gitlab.com/idfoundry/oid4vcgo/-/commit/73b27bedf34936ab220cc5b1388a95e2c6a092ce))
* **walletflow:** publish one handle per retained deferred credential ([3f13be3](https://gitlab.com/idfoundry/oid4vcgo/-/commit/3f13be3353f2d622e577e5ef62245af52bda54b5))
* **mobile:** bound and authenticate imported revocation lists ([5f0ec34](https://gitlab.com/idfoundry/oid4vcgo/-/commit/5f0ec348b913019958074f6bba81f04d41855014))
* **walletflow:** snapshot trust configuration at construction ([4707cc2](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4707cc2abd9368a93d14859a2e74d7a77156198c))
* isolate protocol identifiers from exported variables ([d912667](https://gitlab.com/idfoundry/oid4vcgo/-/commit/d912667b1a44c538a681f1acf9e1356b14f84ce2))
* **walletflow:** provide consent labels for wallet URLs ([4328c42](https://gitlab.com/idfoundry/oid4vcgo/-/commit/4328c42c5508a28e69849478ddb3d00c9e07d038))
* **issuer:** enforce the issuer state limit when creating offers ([02cd708](https://gitlab.com/idfoundry/oid4vcgo/-/commit/02cd708f72330c5593377e2ce3c7a48744d4ddd3))
* **sqlstore:** require the root sealer rotation contract ([0868c39](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0868c39321f7f570a46aed7e02547e3de17d043d))
* **release:** require HTTPS when downloading git-cliff ([00a7a12](https://gitlab.com/idfoundry/oid4vcgo/-/commit/00a7a12370f143d066623330d4a082b1fc10777a))
* recheck signing certificate validity during issuance ([156a9fc](https://gitlab.com/idfoundry/oid4vcgo/-/commit/156a9fc1bf33157f49d183d117ca694f120476e3))
* **walletflow:** flag mdoc copies that share item randomness ([8aadc53](https://gitlab.com/idfoundry/oid4vcgo/-/commit/8aadc53215988d293272b71736f7330785513ca5))
* **statuslist:** let requests cancel their wait for a shared signature ([32821cc](https://gitlab.com/idfoundry/oid4vcgo/-/commit/32821cc76def3ac3b2750bf8ff71d8c7a3a5e12d))
* validate SD-JWT signer keys and mdoc identifier list URLs ([209e69c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/209e69c0f87eb8879f7d52b5b4ef1b1dabbd0185))
* enforce signing certificate validity for metadata and status lists ([1c010eb](https://gitlab.com/idfoundry/oid4vcgo/-/commit/1c010ebe7b0b96f35e9b1702fab09398cac7272e))
* **walletprovider:** bound attestation and status-list lifetimes to the signing chain ([beb6ff6](https://gitlab.com/idfoundry/oid4vcgo/-/commit/beb6ff6f54c6a90fa162b7150d43e5c6d76fd9fb))
* **release:** calculate component versions from unreleased commits ([04e5a61](https://gitlab.com/idfoundry/oid4vcgo/-/commit/04e5a61e1c91b1ebb764f0239c574841cda0628c))
* **issuer:** Set `MetadataSigner.MaxStale` to serve a still-valid signature during a short signer outage. The default requires a fresh signature at `Refresh`. Set `MetadataSigner.OnError` to receive the cause of each failed refresh. ([0397a03](https://gitlab.com/idfoundry/oid4vcgo/-/commit/0397a03be6c7cf4c7625c02685d814f26487e417))

## [0.99.0](https://gitlab.com/idfoundry/oid4vcgo/-/compare/v0.98.0...v0.99.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo's API uses FAPIgo types, and the old and new FAPIgo paths are different modules to Go, so code passing FAPIgo values to OID4VCgo must import FAPIgo from go.idfoundry.dev/fapigo too, at v0.91.0 or later. UPGRADING.md links FAPIgo's rewrite steps.
* the module path is now go.idfoundry.dev/oid4vcgo, and sqlstore's is go.idfoundry.dev/oid4vcgo/sqlstore. Importers rewrite their import paths and go.mod requirements as UPGRADING.md describes.


### Features

* **wallet:** report verified mdoc identifier-list references ([681828c](https://gitlab.com/idfoundry/oid4vcgo/-/commit/681828c01c82ead2597628be3ceac384b680fa20))
* **sealing:** provide a contract test for record sealers ([90126ee](https://gitlab.com/idfoundry/oid4vcgo/-/commit/90126ee0be1c6be5bbe82c875df4cfa5eca4d852))
* move the module path to go.idfoundry.dev/oid4vcgo ([3ce7fe9](https://gitlab.com/idfoundry/oid4vcgo/-/commit/3ce7fe9839b56dd447ebb691cb1b9ef3d3caf787))


### Bug Fixes

* **verifier:** advertise both HAIP response encryption algorithms ([f6ad45e](https://gitlab.com/idfoundry/oid4vcgo/-/commit/f6ad45ef4d4e58f278020ced761314bf44b54204))
* **wallet:** advertise request signing and response encryption on POST ([80286fa](https://gitlab.com/idfoundry/oid4vcgo/-/commit/80286fa51484eee1c0a24e031a09aabd8883c525))
* **deps:** require FAPIgo v0.91.0 at go.idfoundry.dev/fapigo ([c380f34](https://gitlab.com/idfoundry/oid4vcgo/-/commit/c380f34f301416542b5c6609d2368ce665e9229f))

## [0.98.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.97.0...v0.98.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* **deps:** Wrap software and hardware signers with keys.HoldSigner when supplying keys.SignerSpec.Signer. Production credential endpoints require a verifier configured with resource.AssuranceProduction.
* **issuer:** require production token verifier assurance at protected endpoints

### Features

* **issuer:** correlate wallet notifications with issuance ([bee2d70](https://github.com/IDFoundry/OID4VCgo/commit/bee2d70e6ba8d3aa5001ee861e9fae254b38b551))
* propagate cancellation and verification time through trust and storage ([6f29c7f](https://github.com/IDFoundry/OID4VCgo/commit/6f29c7f6479be071ea3fa66f1bc513c73f112bec))
* **verifier:** expose reasons for credential status refusals ([82ae1c4](https://github.com/IDFoundry/OID4VCgo/commit/82ae1c4e789ff32b9304f5e9eb00d08460d4bbda))


### Bug Fixes

* **deps:** require FAPIgo v0.90.0 across modules ([2649fc6](https://github.com/IDFoundry/OID4VCgo/commit/2649fc61c4b1f5ba75ee586dc85d07c2085b0923))
* **issuer:** require production token verifier assurance at protected endpoints ([cf2de3a](https://github.com/IDFoundry/OID4VCgo/commit/cf2de3a25c1aeb422c04ed1abb768599c8960aa4))
* **mdoc:** encode floats at their shortest exact CBOR width ([9688ff5](https://github.com/IDFoundry/OID4VCgo/commit/9688ff5299deee0b54b15fc98999349d1a824e8c))
* **mdoc:** validate status-list certificates before issuance ([88a69ad](https://github.com/IDFoundry/OID4VCgo/commit/88a69ad017f60abb1e6ee99211ca62a085867509))
* **sqlstore:** select a compatible root for standalone consumers ([1d3e00e](https://github.com/IDFoundry/OID4VCgo/commit/1d3e00e556ac7231c44f2a85636afad5ecb75e74))
* use Go FIPS module services for GCM and HKDF ([d07cad5](https://github.com/IDFoundry/OID4VCgo/commit/d07cad563bf9971825ed806ef592c7a324b63552))
* **walletflow:** record issuer distrust when a list cannot be checked ([31b472d](https://github.com/IDFoundry/OID4VCgo/commit/31b472d0fa788d14cb609f05b3e6791f9b33b77f))
* **wallet:** match mdoc presentation algorithms to the signing keys ([0f60ef8](https://github.com/IDFoundry/OID4VCgo/commit/0f60ef8ed0c75da627447de71846dc37191d3320))

## [0.97.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.96.1...v0.97.0) (2026-12-04)


### Features

* **issuer:** report deferred and notification endpoint errors ([c2d3c25](https://github.com/IDFoundry/OID4VCgo/commit/c2d3c25572744dc40769fb70273483a0d4273d70))
* **verifier:** report transaction endpoint server errors ([39d8321](https://github.com/IDFoundry/OID4VCgo/commit/39d8321e025dd1857b612be7fb06a50e11e01612))

## [0.96.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.96.0...v0.96.1) (2026-12-03)


### Bug Fixes

* **proximity:** reject duplicate NFC data-field limits ([67cc3f1](https://github.com/IDFoundry/OID4VCgo/commit/67cc3f10a0b339ba293fcd6e4d509da3bf289da7))
* **sdjwtvc:** enforce digest and compact form during verification ([375210c](https://github.com/IDFoundry/OID4VCgo/commit/375210c75f8408be8b0557f1e8e510483d62136c))
* **statuslist:** honor signed freshness and verify attester rotation ([efab8a2](https://github.com/IDFoundry/OID4VCgo/commit/efab8a240368d5a49e5798001adf64af4040a17d))
* **wallet:** align SD-JWT disclosures with holder consent ([0df9caa](https://github.com/IDFoundry/OID4VCgo/commit/0df9caa7f7266509af0fec0e686f667224657fd0))

## [0.96.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.95.0...v0.96.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* **deps:** HAIP Authorization Servers require the registered Wallet Provider's iss on each attestation and the client ID on its PoP. Before enabling ClientIssuer on an existing registry, apply FAPIgo SQL migration 0006, drain older processes and assign verified owners to the client rows. Verifiers must accept a missing User-Agent on wallet requests.
* **assurance:** configure production clocks, status transports, browser origins and native evidence according to the role checks in UPGRADING.md. Explicitly allow an intentionally offset clock.
* **verifier:** omit a supplied CA with the sole trust anchor’s subject and public key from HAIP JOSE chains. A cross-signed CA may serve as an intermediate on a verified path to a different anchor.
* **issuer:** multi-server deployments must drain unscoped legacy records and upgrade custom verifiers and stores. Unambiguous single-server records continue to work.
* **sqlstore:** BindRecords requires ReadWithoutSealContext on the migration handle. Use CheckRecords after closing the migration window.
* **issuer:** Production callers of CreatePreAuthorizedOffer must set TxCode for separate delivery or set NoTxCode to waive it deliberately. Callers can make either choice on v0.95.0 before upgrading.

### Features

* **issuer:** report the credential handler's errors through OnError ([f55e4b5](https://github.com/IDFoundry/OID4VCgo/commit/f55e4b514163df9db8858919519f80e0804d6cb5))
* **mdoc:** select signed age attestations for device retrieval ([589fa89](https://github.com/IDFoundry/OID4VCgo/commit/589fa898fccfd135a433b34ff0b9eba2c74763cf))
* **verifier:** bind issuer names to verified CA keys and enforce HAIP anchor omission ([d7b28de](https://github.com/IDFoundry/OID4VCgo/commit/d7b28defd5e6ef2cefb3dbb9c48935d14e749bbc))
* **walletprovider:** retire idle registrations and retain revoked credential identifiers ([e14de4a](https://github.com/IDFoundry/OID4VCgo/commit/e14de4a4484e30bf8dfa6bc15701681fe6824a6a))


### Bug Fixes

* **assurance:** validate production clocks, transports, origins and device evidence ([1d2c796](https://github.com/IDFoundry/OID4VCgo/commit/1d2c79608070273722a33d5da6e824a9fa03496e))
* **deps:** adopt FAPIgo v0.89.0 and sqlstore v0.14.0 ([9f95f3d](https://github.com/IDFoundry/OID4VCgo/commit/9f95f3d15190db6c9215a969660c952a97970435))
* **issuer:** bind deferred transactions and notifications to their authorization server ([0c0ebe4](https://github.com/IDFoundry/OID4VCgo/commit/0c0ebe474f62c00639d9b091146766bc548f6128))
* **issuer:** preserve typed credential details through authorization ([91af023](https://github.com/IDFoundry/OID4VCgo/commit/91af02398266d2ec41b2b1c8fa4ca097a3f1a98c))
* **issuer:** release credential reservations when issuance panics ([07a3585](https://github.com/IDFoundry/OID4VCgo/commit/07a3585da4a534c0888c071c0b3ebcb3550feb42))
* **issuer:** release the reservation before OnError, and document recovering Prepare's refusal ([7d93f17](https://github.com/IDFoundry/OID4VCgo/commit/7d93f174339e72acf4211a0a8e4ab7f0067c00dc))
* **issuer:** report the error the credential handler's response carries ([167a58b](https://github.com/IDFoundry/OID4VCgo/commit/167a58b2977838e6ff53693addd1f6c0ee6f3279))
* **issuer:** require an explicit transaction-code choice for production offers ([f9d0652](https://github.com/IDFoundry/OID4VCgo/commit/f9d0652b418f60aad856336a787c26ee4d75a5b9))
* **pki:** check certificate algorithms before signature verification in FIPS mode ([5c07ad5](https://github.com/IDFoundry/OID4VCgo/commit/5c07ad5a868af7f528600b4b653a8b49cac931a0))
* **sqlstore:** require an explicit tenant binding window ([4179f20](https://github.com/IDFoundry/OID4VCgo/commit/4179f207b45a7b4384dfe0d398024853fa3d7480))
* **walletprovider:** preserve registration refusals across retirement and restore ([7881b27](https://github.com/IDFoundry/OID4VCgo/commit/7881b27c1676176d365db2d8008fc544189f22ff))

## [0.95.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.94.0...v0.95.0) (2026-12-01)


### Features

* **proximity:** declare per-element retention in reader requests ([f40cf1c](https://github.com/IDFoundry/OID4VCgo/commit/f40cf1c04c33ca791206888ef4d2e452c332a0b3))
* **walletprovider:** resume interrupted transition cleanup ([1c8d313](https://github.com/IDFoundry/OID4VCgo/commit/1c8d3138accc895d1d25e219afbb255757deea58))


### Bug Fixes

* **conformance-issuer:** use the SQL pushed request lookup ([6b21dd5](https://github.com/IDFoundry/OID4VCgo/commit/6b21dd5948876d57d50b0eca0d27bc82ab6a0ab0))
* **statuslist:** accept positive JSON numbers for JWT TTLs ([40a5e36](https://github.com/IDFoundry/OID4VCgo/commit/40a5e36a46f2c4a0e0f72362a064cf4fb22d9739))
* **walletflow:** refuse oversized credential identifier grants ([8aac2ee](https://github.com/IDFoundry/OID4VCgo/commit/8aac2ee9d22d61365e23707b03b86ce5ab15fd2f))
* **walletprovider:** preserve revocation across status-list retirement ([b081fd9](https://github.com/IDFoundry/OID4VCgo/commit/b081fd92da1d9f08fabcb892643918536f78a437))

## [0.94.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.93.0...v0.94.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* **walletprovider:** Production wallet providers must share durable stores for instances, instance keys and status indices, and persist one status-list period per base URI. Custom stores may omit `Durable()`. With sqlstore, apply migration 0016 before starting updated replicas. With custom storage, supply a shared `walletprovider.StatusListPeriodStore`.
* **issuer:** Production pre-authorized grants need shared offer storage keys or nonce keys. Roll out dual readers before switching writers and retain legacy reads through the expiry of outstanding codes and offers.

### Bug Fixes

* **issuer:** protect stored offer references and transaction codes ([1612848](https://github.com/IDFoundry/OID4VCgo/commit/1612848619d46f2b8ee6cca5e519328cd4f683c9))
* **issuer:** retire grants after interrupted offer publication ([8fd28dd](https://github.com/IDFoundry/OID4VCgo/commit/8fd28dd01f677191b14ca919f441343bc1eafd61))
* **walletprovider:** enforce revocation rules across state transitions ([5642db7](https://github.com/IDFoundry/OID4VCgo/commit/5642db72673fb1e406c13c8d19490f07e470406b))
* **walletprovider:** persist revocation rules and status-list periods ([a0eabac](https://github.com/IDFoundry/OID4VCgo/commit/a0eabac2dd8413471667e4e69482588c5ea05603))

## [0.93.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.92.0...v0.93.0) (2026-11-30)


### Features

* **issuer:** generate transaction codes and redact credential offer logs ([b54089f](https://github.com/IDFoundry/OID4VCgo/commit/b54089f12c925cb5707435f82adf3e352d69dbf1))
* **issuer:** revoke pre-authorized offers and correlate fetch requests ([6be0689](https://github.com/IDFoundry/OID4VCgo/commit/6be068936d59a58577e4b6f0855331d1796ee490))

## [0.92.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.91.2...v0.92.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* **deps:** PostgreSQL deployments using shared infrastructure should configure the tenant schema on every FAPIgo Authorization Server, resource server, and maintenance store handle. Retain role or database isolation and reconcile any records affected before upgrading.
* **sqlstore:** Before BindRecords, verify the tenant database and run Migrate with its Sealer and SealContext to enroll its marker. CheckRecords reports any remaining unreadable records before legacy reads are disabled.

### Bug Fixes

* **deps:** pin FAPIgo sqlstore v0.13.1 for tenant isolation ([ace8d3f](https://github.com/IDFoundry/OID4VCgo/commit/ace8d3fc383a54f7934b4ad15c352a6ffaa98ffa))
* **sqlstore:** bind PostgreSQL operations and record migration to the tenant ([c6b28a1](https://github.com/IDFoundry/OID4VCgo/commit/c6b28a115b2229c522eaf6ea28a535404abba56f))

## [0.91.2](https://github.com/IDFoundry/OID4VCgo/compare/v0.91.1...v0.91.2) (2026-11-29)


### Bug Fixes

* keep weborigin.Normalize from mapping non-ASCII hosts onto ASCII ones ([fe3bdef](https://github.com/IDFoundry/OID4VCgo/commit/fe3bdef5a01c72ec7da50b9fd706eb71b651df9a))

## [0.91.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.91.0...v0.91.1) (2026-11-27)


### Bug Fixes

* **deps:** pin FAPIgo v0.88.1 ([843bf90](https://github.com/IDFoundry/OID4VCgo/commit/843bf90e1e2ef8c4b4bbb520e53c049de3c9da22))

## [0.91.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.90.0...v0.91.0) (2026-11-27)


### ⚠ BREAKING CHANGES

* **deps:** every refresh token an Authorization Server on FAPIgo issued before the upgrade stops working, so a Wallet's next refresh gets invalid_grant and walletflow returns ErrReissueRequired: holders need a new Credential Offer. An Authorization Server with mTLS alias endpoints must mark the alias listener (server.WithEndpointRoute) for DPoP requests there, and a resource verifier listing paths under several origins must mark each listener's origin (resource.WithResourceOrigin). Repeated or case-varied claims are refused in request objects, client assertions, DPoP proofs, attestation PoPs and JWT access tokens; under production a client assertion lives at most five minutes. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.82.4 to v0.88.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.88.0 and fapigo/sqlstore v0.13.0 ([18c117b](https://github.com/IDFoundry/OID4VCgo/commit/18c117b1a635c6368e41d8a730afa2521b3357e8))

## [0.90.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.89.0...v0.90.0) (2026-11-26)


### Features

* **proximity:** advertise extended request support in DeviceEngagement ([0b81164](https://github.com/IDFoundry/OID4VCgo/commit/0b811641e8ba67250ec41dc6c95182577a4843fa)), closes [#1183](https://github.com/IDFoundry/OID4VCgo/issues/1183)
* **proximity:** parse a document request's alternative data elements and issuer identifiers ([b19ca13](https://github.com/IDFoundry/OID4VCgo/commit/b19ca1362242343fd80e70775ce4a113c13ff109))

## [0.89.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.88.0...v0.89.0) (2026-11-24)


### ⚠ BREAKING CHANGES

* **deps:** an Authorization Server or Credential Issuer built on FAPIgo refuses a Wallet's DPoP proofs and Client Attestations whose EC coordinates aren't full size, or whose JOSE headers repeat a member name or spell two names differing only in case. A Wallet refuses an Authorization Server's token or pushed authorization response that repeats or case-varies a member it reads, or has data after its JSON object. A Credential Endpoint request whose path isn't in normal form is refused. Custom access-token claims named as a case variant of a reserved claim, client assertions whose aud is an endpoint URL at revocation and refresh, InteractionNeeded for a request without prompt=none, comparing fapi.Secret with ==, and a Sensitive extension returned in token claims are refused too. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.79.0 to v0.82.3.

### Features

* **walletprovider:** limit each instance's signed requests with Config.InstanceLimit ([d14b76d](https://github.com/IDFoundry/OID4VCgo/commit/d14b76d7071720e79b8fee6a11577460c4745cb6))


### Bug Fixes

* **deps:** pin FAPIgo v0.82.3 and fapigo/sqlstore v0.11.0 ([dbf85dc](https://github.com/IDFoundry/OID4VCgo/commit/dbf85dc6f12c20c8e44f5ee188fde3a7a9361013))

## [0.88.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.87.0...v0.88.0) (2026-11-23)


### Features

* **issuer:** add NarrowToAuthorizedClaims to issue only the claims a token authorizes ([7f4ceeb](https://github.com/IDFoundry/OID4VCgo/commit/7f4ceeb56fbc60739f3484264dfc28370c5617ad))
* **walletprovider:** finish suspensions a dead transition left unset ([cda83e7](https://github.com/IDFoundry/OID4VCgo/commit/cda83e7cbefa566880c18185b48520e6f798d159))


### Bug Fixes

* **certrevocation:** check a fetched CRL's signature before parsing it ([a4de8ea](https://github.com/IDFoundry/OID4VCgo/commit/a4de8eafec58a8a528987b2cab66e9460ddefdf4))
* **conformance-issuer:** issue only the claims the token authorizes ([6c75b4b](https://github.com/IDFoundry/OID4VCgo/commit/6c75b4b8e526a560cdf6e6e1ed5ffcd34a3cf0d5))

## [0.87.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.86.0...v0.87.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **mobile:** outside development, a Wallet configuration with issuer roots, and a ProximityReader configuration with "status": "check", must set status_max_age_seconds (status.maxAgeSeconds; 86400 where issuers sign their lists daily), or status_any_age (status.anyAge) to accept a list of any age.
* **walletflow:** outside Development, a walletflow.Config that receives credentials must set StatusMaxAge (24 hours where your issuers sign their lists daily), or StatusAnyAge to accept a list of any age.
* **verifier:** under AssuranceProduction, set a StatusPolicy's Checker.Options.MaxAge to how long ago a status or identifier list may have been signed (24 hours where your issuers sign their lists daily), or set StatusPolicy.AnyListAge to accept a list of any age.
* **certrevocation:** a certrevocation.Refresher without MaxBytes refuses a CRL larger than 1 MiB, where it took up to 8 MiB, and the mobile libraries' RefreshCRLs does too. Set RefresherConfig.MaxBytes for a CA whose lists are larger; in the mobile libraries, fetch such lists yourself and pass them to SetCRLs. See UPGRADING.md.
* **dcql:** dcql.Query.Validate, and so the verifier's request builders, Transactions.Begin, VerifyResponse and the wallet and walletflow request parsers, refuse a DCQL values integer beyond ±(2^53 − 1), or a float32 one beyond ±2^24. To filter on such an identifier, have it issued as a string; request an mdoc element holding one without values and compare the value VerifyResponse returns. See UPGRADING.md.
* **issuer:** issuer.New refuses an X5CAttestationVerifier whose Roots or Anchors may anchor the certificates of an X5CProofBindingKeyResolver set as Dependencies.ProofBindingKeys, unless X5CAttestationVerifier.LeafPolicy is a policy telling a Wallet Provider's signing certificates apart, such as one requiring their extended key usage after DefaultAttestationLeafPolicy. Give the two roots with no certificate subject in common, or set such a LeafPolicy. See UPGRADING.md.
* **issuer:** under AssuranceProduction, issuer.New refuses a Limits.AccessTokenLifetime over issuer.MaxProductionAccessTokenLifetime (10 minutes) when Dependencies.AccessTokens is set, a Limits.CredentialOfferLifetime over issuer.MaxProductionCredentialOfferLifetime (a week) when CredentialOfferEndpoint is set, and a Limits.DeferredTransactionLifetime over issuer.MaxProductionDeferredTransactionLifetime (30 days) when Endpoints.DeferredCredential is set. Lower each to its bound; issue longer-lived access tokens with the Authorization Server. See UPGRADING.md.
* **issuer:** issuer.AuditEventLegacyDeferredAuthorization is removed. Drop any reference to it, such as a case in an AuditSink's switch over AuditEventType.
* **walletflow:** outside Development, walletflow.New refuses a Credentials, Deferred, Grants or Authorizations store that doesn't implement sealing.Store with SealsRecords true. With sqlstore, give the DB a Sealer (sqlstore.Options{Sealer: sealer}, the sealer from sealing.AESGCMSealer with a 32-byte key kept outside the database) and use sqlstore v0.17.0, whose wallet stores declare it; a store of your own implements SealsRecords. Set Config.UnsealedStores only where something else protects the records at rest, as a phone's data protection does. See UPGRADING.md.

### Features

* **mobile:** bound how old a status list a wallet or reader accepts may be ([92c8421](https://github.com/IDFoundry/OID4VCgo/commit/92c842188de2ed8a3b993577afc7e1f4d94b1a8e))
* **verifier:** report a query's types that fall back to X5CIssuerKeyResolver.Roots ([3217775](https://github.com/IDFoundry/OID4VCgo/commit/3217775c8fa71db226c9f7abeed507f45216d632))
* **verifier:** require a bound on a status list's age under production assurance ([1aecd88](https://github.com/IDFoundry/OID4VCgo/commit/1aecd88868398fd6995ef7331a0052ab9c5d0c5e))
* **walletflow:** bound how old a status list CheckStatus accepts may be ([951cef9](https://github.com/IDFoundry/OID4VCgo/commit/951cef9af5f79c1a22ef309c4cfadd7263b8d64c))


### Bug Fixes

* **certchain:** compare a dns: issuer name with a certificate's in ASCII case only ([a397855](https://github.com/IDFoundry/OID4VCgo/commit/a397855f48e448acc23b366b916abc1835159ded))
* **certrevocation:** lower DefaultCRLMaxBytes to 1 MiB ([853a12a](https://github.com/IDFoundry/OID4VCgo/commit/853a12a38affca3f109fc3e4893e254033010bbd))
* **dcql:** refuse a values integer beyond 2^53 - 1, which JSON reads back as another ([f2b3f26](https://github.com/IDFoundry/OID4VCgo/commit/f2b3f26016bfefcc9dee3bd6dbcd5e4aaebd518b))
* **issuer:** bound the issuer's own access tokens, offers and deferrals under production ([9390563](https://github.com/IDFoundry/OID4VCgo/commit/9390563ee163f125873886fc9ef08eca8160ec57))
* **issuer:** refuse key attestation signers anchored with the proof keys Wallets hold ([1aff093](https://github.com/IDFoundry/OID4VCgo/commit/1aff0937d7a9aec2920a175331ddd644151d8023))
* **issuer:** remove AuditEventLegacyDeferredAuthorization ([4fdb6e6](https://github.com/IDFoundry/OID4VCgo/commit/4fdb6e6555ff98a6700f9426a3951044da36a7c9))
* **sdjwtvc:** refuse an SD-JWT VC whose vct is empty ([f7471b5](https://github.com/IDFoundry/OID4VCgo/commit/f7471b571d1b797e0befec9f4dee31f492965974))
* **verifier:** report an iss as checked only when the verified certificate names it ([8041abb](https://github.com/IDFoundry/OID4VCgo/commit/8041abb67532f40562b16fd0cbbe472ae5621e83))
* **walletflow:** refuse unsealed wallet stores outside Development ([e8a8891](https://github.com/IDFoundry/OID4VCgo/commit/e8a88919ec68bd385f06729a9d68a0f3fde37035))

## [0.86.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.85.0...v0.86.0) (2026-11-21)


### Features

* **mobile:** add issuer_roots_by_vct ([19dcc02](https://github.com/IDFoundry/OID4VCgo/commit/19dcc02f7d94e0a5bfd345c5cdfec32776df663c))
* **mobile:** add verifier_redirect_schemes, and ask before a non-https refusal redirect ([be81480](https://github.com/IDFoundry/OID4VCgo/commit/be81480ce9616e4a3e9d99ca804ec42979aa931b))
* **walletflow:** add Config.VerifierRedirectSchemes ([d57f6e4](https://github.com/IDFoundry/OID4VCgo/commit/d57f6e4cca585149af6f1330d555db532477fbb8))
* **walletflow:** scope SD-JWT VC issuer trust per vct with IssuerRootsByVCT ([770abfd](https://github.com/IDFoundry/OID4VCgo/commit/770abfdc3bde10832cae8985134cf3374761fca3))
* **wallet:** let a Wallet follow only the redirect schemes it names ([b6cd318](https://github.com/IDFoundry/OID4VCgo/commit/b6cd3186ea5f3fb85c0293ba197bbfb81d556d75))


### Bug Fixes

* **mobile:** end an Android Wallet Provider request at its timeout ([6614b6b](https://github.com/IDFoundry/OID4VCgo/commit/6614b6b3b2a4246c3113e6cba7e5ba58bbd61cbf))
* **mobile:** refuse a wallet key sweep over a Wallet Provider's registration keys ([fdd562a](https://github.com/IDFoundry/OID4VCgo/commit/fdd562a04fa30c1d5d81a76e51bf82b08e16dbe6))
* **mobile:** sweep only the keys a key store makes ([0237619](https://github.com/IDFoundry/OID4VCgo/commit/02376198c084a10815e3b8c41d9190193e414ff7))
* **wallet:** refuse a Verifier's redirect to a system app ([9ea677b](https://github.com/IDFoundry/OID4VCgo/commit/9ea677b607a31d3cd0a6185a2233e90b6cc94b7b))

## [0.85.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.84.0...v0.85.0) (2026-11-21)


### ⚠ BREAKING CHANGES

* **deps:** with attestation-based client authentication under AssuranceProduction, fapigo's server.New now runs the status checker's own CheckConfiguration and doesn't start on its error: a haip.WalletAttestationStatusList whose Fetcher may reach loopback or private addresses, or that has no Options.Revocation or no Cache, is refused, as is a checker of your own without a CheckConfiguration method. RARRegistry.ValidateNarrowing takes the access token's scope as a third argument. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.78.0.

### Features

* **issuer:** refuse a token request leaving out an object its scope still grants ([bd4cee1](https://github.com/IDFoundry/OID4VCgo/commit/bd4cee1eec1640c26aee00f61f6154ae1fa43484))


### Bug Fixes

* **deps:** pin FAPIgo v0.78.0 ([452c73e](https://github.com/IDFoundry/OID4VCgo/commit/452c73ebe649e99aa956d54005a511032a3e6bfc))

## [0.84.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.83.0...v0.84.0) (2026-11-20)


### ⚠ BREAKING CHANGES

* **verifier:** without AllowUnrequestedClaims, VerifyResponse and Transactions refuse, as ReasonUnrequestedClaims, a presentation that discloses a claim of a claim_sets option it doesn't satisfy, where it was accepted when any claims path of the query named the claim. See UPGRADING.md.
* **mdoc:** mdoc.CheckDocumentSigner, and so every mdoc verification, refuses a document signer path whose IACA names a stateOrProvinceName that the document signer doesn't name alike. See UPGRADING.md.
* **verifier:** StatusPolicy.StatusIssuers (RequireValidStatusFrom, AnyStatusListSigner) no longer accepts a Status Issuer's signature on the status_list of an mdoc whose issuer chain is known, or whose MSO names a status Certificate. ISO/IEC 18013-5 §12.3.6.2's binding applies, as it did to identifier_list. See UPGRADING.md.
* **verifier:** under AssuranceProduction, verifier.NewTransactions refuses a TransactionsConfig without RequestURIBase unless it sets Scope. Give each Digital Credentials API policy a Scope of its own, the same on every replica. See UPGRADING.md.
* **sdjwtvc:** an SD-JWT VC whose issuer JWT payload or a Disclosure holds a number beyond ±(2^53 − 1) is refused by sdjwtvc.Verify, and so by the verifier, wallet and walletflow, and sdjwtvc.Issue refuses to sign one. Issue such values as strings; reissue a credential issued with one. See UPGRADING.md.
* **issuer:** a deferred transaction record with neither CredentialIdentifier nor RequestedByConfigurationID is refused with invalid_transaction_id, where it was checked against the token granting its credential configuration. Before upgrading, check on v0.83.0 that AuditEventLegacyDeferredAuthorization has been silent for a full Limits.DeferredTransactionLifetime. A deployment writing DeferredTransactionRecords itself sets one of the two fields. See UPGRADING.md.
* **deps:** an Authorization Server using fapigo/server now refuses, with invalid_request naming the claim, a PAR or backchannel authentication request whose OIDC claims parameter gives one claim more than 64 values. Give a claim at most 64 acceptable values. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.77.0.
* **verifier:** a verifier.StatusPolicy, RequireValidStatus or RequireValidStatusFrom whose statuslist.Checker sets Options.Issuer, Options.IssuerKey or Options.UnboundSigner is now refused. Drop the fields: the binding is per credential, and a separate Status Issuer is StatusPolicy.StatusIssuers's to accept. See UPGRADING.md.
* **verifier:** under AssuranceProduction, VerifyResponseRequest.IssuerKeys must be an SDJWTVCIssuerChainResolver (such as X5CIssuerKeyResolver) or Unwrap to one (SDJWTVCIssuerKeyResolverWrapper). A deployment whose SD-JWT VC issuers are trusted without certificates sets AllowUnanchoredSDJWTVCIssuers and authorizes issuers without IssuerAnchor.

### Features

* **issuer:** hold a deferred transaction to its credential configuration as it is when issued ([f65fc0a](https://github.com/IDFoundry/OID4VCgo/commit/f65fc0a3b2bd669bede9457534e0f6e666b1d44c))
* **verifier:** add X5CIssuerKeyResolver.RootsByVCT ([c8f1729](https://github.com/IDFoundry/OID4VCgo/commit/c8f1729ae74d2c6111c8f092ff929e04e6a4f67b))
* **verifier:** expose the verified issuer anchor to IssuerAuthorized ([06515a6](https://github.com/IDFoundry/OID4VCgo/commit/06515a62cad09ede32a28c1c3381804ec784b2f3))
* **verifier:** require an SD-JWT VC issuer chain resolver under production ([593c2f3](https://github.com/IDFoundry/OID4VCgo/commit/593c2f31ca736c0a2658e0a41ba3864c30e2d533))
* **walletflow:** bound the deferred credentials pending from an issuer and in all ([04704a7](https://github.com/IDFoundry/OID4VCgo/commit/04704a73f694748fd7ecaf669eec8d800786bdaa))
* **walletprovider:** have evidence verifiers refuse their development settings under production ([1c68d27](https://github.com/IDFoundry/OID4VCgo/commit/1c68d27b646218d83795b5815c7a738b595b8a54))
* **walletprovider:** refuse walletprovidertest.FakeVerifier under a production assurance level ([5f9b329](https://github.com/IDFoundry/OID4VCgo/commit/5f9b329e24f5c091c72b3dfbce65d874939410b1))
* **walletprovider:** require sealed stores under production assurance, unless UnsealedStores ([3f6b37c](https://github.com/IDFoundry/OID4VCgo/commit/3f6b37cf2c0d7b86f89e4c08d8a98e2c2cdda3d2))


### Bug Fixes

* **android:** bound the demo's claim images, and take an Auth Tab's redirect only from its result ([e91b64d](https://github.com/IDFoundry/OID4VCgo/commit/e91b64d2bda3143b5380b2908c72f9d067d8c168))
* **certrevocation:** fetch CRLs without content coding, so MaxBytes bounds what's sent ([4357226](https://github.com/IDFoundry/OID4VCgo/commit/4357226cb5b02b34d9a49aa4d069eccb82c6bbac))
* **certrevocation:** refuse an unnumbered CRL after a numbered one ([dd12f1b](https://github.com/IDFoundry/OID4VCgo/commit/dd12f1be47b89c34b8b888b907f7d254fe875530))
* check strict JSON in one bounded pass, and refuse answers at their first member out of bounds ([#1116](https://github.com/IDFoundry/OID4VCgo/issues/1116)) ([206acb1](https://github.com/IDFoundry/OID4VCgo/commit/206acb10cfa66e821ed62ca560d7d2bc6d83a1a9))
* compare openid_credential authorization details in linear time, and cap their claims at 256 ([68a615f](https://github.com/IDFoundry/OID4VCgo/commit/68a615f60e504c83b6155da53559a81b6fe34d6e))
* **conformance-issuer:** answer a Nonce Endpoint failure with server_error alone ([1c30a23](https://github.com/IDFoundry/OID4VCgo/commit/1c30a238ee1cda14d2ebd47725855e2721f000d7))
* **conformance-issuer:** check the Authorization Server's Wallet Attestation status checker as production requires ([e0a9118](https://github.com/IDFoundry/OID4VCgo/commit/e0a91184ef917b9c580f4f4e26cb7a91e5631482))
* **conformance-issuer:** register openid_credential 6 deep, so a Token Request naming claims keeps its code ([a362779](https://github.com/IDFoundry/OID4VCgo/commit/a36277911b7f3cbdab5eb630b0122ce13c099707))
* **conformance-verifier:** show a session's result only to its browser, and route responses by kid ([95fb925](https://github.com/IDFoundry/OID4VCgo/commit/95fb925e70518a08e8672e98270a8f40fa944d21))
* **conformance:** bound how long a client may take to send a request ([ee34749](https://github.com/IDFoundry/OID4VCgo/commit/ee347499b4ff636003153670bb038d7d3eb80ea6))
* **dcql:** pass over array elements a presented claims path can't walk ([19441bb](https://github.com/IDFoundry/OID4VCgo/commit/19441bb4ee824c0e2bc48e7d9668eeb19a7b9969))
* **deps:** pin FAPIgo v0.77.0 and fapigo/sqlstore v0.9.1 ([246a1f1](https://github.com/IDFoundry/OID4VCgo/commit/246a1f11a91a36405886c8e077fd77df25e4e531))
* **deps:** pin FAPIgo v0.77.1 ([f9c78f5](https://github.com/IDFoundry/OID4VCgo/commit/f9c78f51ed62ba8a91794b8651ac59339aad870e))
* **issuer:** keep a credential_configuration_id request to its grant's narrowing, whatever the details' order ([9cdcc2d](https://github.com/IDFoundry/OID4VCgo/commit/9cdcc2d8e576a5eb8ae85002d991de99e32d8d65))
* **issuer:** refuse a deferred record with neither marker, removing the legacy fallback ([bff8d97](https://github.com/IDFoundry/OID4VCgo/commit/bff8d97625563001219ae4eddfa051ffbf6b0c8a))
* **issuer:** refuse a nonce key that isn't random under AssuranceProduction ([8f4ae13](https://github.com/IDFoundry/OID4VCgo/commit/8f4ae13a40012bfe98d9749c2844bea95b048679))
* **issuer:** refuse an attested key for an algorithm the configuration doesn't list ([430fb8b](https://github.com/IDFoundry/OID4VCgo/commit/430fb8b236ebef9f359808ef30a43c3d7879ce1c))
* **mdoc:** refuse a document signer that leaves off its IACA's state ([85ee6bd](https://github.com/IDFoundry/OID4VCgo/commit/85ee6bd4f79c0837179fd7602d660191d13ff028))
* **mobile:** refuse a configuration or answer naming a JSON member twice ([af44e4b](https://github.com/IDFoundry/OID4VCgo/commit/af44e4ba0bf594d197caa92f6d93db3e755f97b9))
* **mobile:** report a reader's decline once no other device advertises the holder's service ([b8a9a8c](https://github.com/IDFoundry/OID4VCgo/commit/b8a9a8c5e3d1a52658dcec18c16cecb3eee3dc2a))
* **proximity:** let a reader reject replies not from the holder, and bound what the holder signs ([8484001](https://github.com/IDFoundry/OID4VCgo/commit/8484001dfc6e399ae0ea134b3316c811ef75cd8d))
* **proximity:** take a reader's kid and alg only as RFC 9052 types them, and short ([7d10f75](https://github.com/IDFoundry/OID4VCgo/commit/7d10f75cff5d39e9306a6fcc66fed6a434ca3495))
* **sdjwtvc:** bound a Key Binding JWT's future iat by the clock skew ([3335b33](https://github.com/IDFoundry/OID4VCgo/commit/3335b33b8678bfdb4b359492530de4709e6d47fc))
* **sdjwtvc:** refuse numbers beyond 2^53 - 1, which verify as their float64 neighbours ([625afeb](https://github.com/IDFoundry/OID4VCgo/commit/625afeb9d60fd665cd7566fe152b147822596c2c))
* **sdjwtvc:** select the same disclosures whatever the order of the claims paths ([e0517c6](https://github.com/IDFoundry/OID4VCgo/commit/e0517c696f260662976096177c5edc777a9cefee))
* **sqlstore:** bind sealed records to a SealContext, so another tenant's don't open ([68f2ff6](https://github.com/IDFoundry/OID4VCgo/commit/68f2ff6d7e500a5fce5d1dcd9ca323ac1f8fff06))
* **statuslist:** compare a CWT typ case-insensitively in ASCII alone ([bb6e840](https://github.com/IDFoundry/OID4VCgo/commit/bb6e84053eee1a73b642fc32257e41b72861ffb0))
* **statuslist:** don't panic when http.DefaultTransport is wrapped, nor end the process on a fetch's panic ([ac1825f](https://github.com/IDFoundry/OID4VCgo/commit/ac1825f31b163b5ea0a689b26f1e04d2d9296279))
* **statuslist:** refuse SIIT and ISATAP addresses that embed a non-public IPv4 address ([e055db7](https://github.com/IDFoundry/OID4VCgo/commit/e055db73cdffea0982ffd17b325a23d0a0e8b464))
* **verifier:** count every failed presentation toward a per-response cap ([8d9b79b](https://github.com/IDFoundry/OID4VCgo/commit/8d9b79b9b2463b2b9ba5d21e281745f448b86ba4))
* **verifier:** decode an mdoc vp_token and Annex C response as strict base64url ([635af9c](https://github.com/IDFoundry/OID4VCgo/commit/635af9c5a916c101a2cf330a8c1b6cb532d54550))
* **verifier:** give an org-iso-mdoc IssuerAuthorized hook the document's CredentialQueryID ([7a25f71](https://github.com/IDFoundry/OID4VCgo/commit/7a25f7126a88e22d143f6f7237649fcb0095d61a))
* **verifier:** give Transactions' Request Objects iat and exp ([2609867](https://github.com/IDFoundry/OID4VCgo/commit/2609867294572288a88aa955be9d8607110acbf4))
* **verifier:** keep a Wallet's error code only when a specification defines it ([3a36837](https://github.com/IDFoundry/OID4VCgo/commit/3a3683713286742310b929f0c08e430a6d59831f))
* **verifier:** keep ISO/IEC 18013-5 §12.3.6.2's binding for a chained mdoc's status list under StatusIssuers ([e4ac6a7](https://github.com/IDFoundry/OID4VCgo/commit/e4ac6a7b4b1eedb7a3ae0fedfed7a038d9ef2fd7))
* **verifier:** read an mdoc's status from its MSO alone ([39c0062](https://github.com/IDFoundry/OID4VCgo/commit/39c006261fadb167c8672a2c0676b357d5cf50f4))
* **verifier:** refuse a status Checker that names the list signer ([4db8b99](https://github.com/IDFoundry/OID4VCgo/commit/4db8b99a88beaa328f90679b25222ba9afaef0b9))
* **verifier:** refuse an x5c with its trust anchor in ResolveIssuerChains too ([ecc0ffd](https://github.com/IDFoundry/OID4VCgo/commit/ecc0ffd45549108eafa0741278c56e85f77b0ba8))
* **verifier:** require a Scope for a production Digital Credentials API Transactions ([ffd15eb](https://github.com/IDFoundry/OID4VCgo/commit/ffd15eb414f6c1d5c513ce5e1376e31c1438b92b))
* **verifier:** under claim_sets, take only the claims of the options a presentation satisfies ([8b3e345](https://github.com/IDFoundry/OID4VCgo/commit/8b3e3458e32a54270088888a62b3c1a1c53d9f1b))
* **wallet:** bound each DCQL meta and match a request's queries together ([3131340](https://github.com/IDFoundry/OID4VCgo/commit/3131340d1690e6d9f83719df7de31d816c65930f))
* **wallet:** check a signed DC API request's origin before anything else ([66d33a4](https://github.com/IDFoundry/OID4VCgo/commit/66d33a4d2b72f1e85f6869a27fb8f00fb0e85ce2))
* **walletflow:** drop a logo whose host isn't ASCII in its last label ([8222f6e](https://github.com/IDFoundry/OID4VCgo/commit/8222f6e4b43a34f456aa937660ea9cffbf64a7b3))
* **walletflow:** drop invisible fillers from text shown to the holder ([7eb368c](https://github.com/IDFoundry/OID4VCgo/commit/7eb368cd7e1956c5e49602b334db22166b1e5b24))
* **walletflow:** drop variation selectors from text shown to the holder ([f43d394](https://github.com/IDFoundry/OID4VCgo/commit/f43d394c51b5e73cce78ca2033fe21f5f263a42f))
* **walletflow:** hold a resumed authorization to the credential types the holder was shown ([64da420](https://github.com/IDFoundry/OID4VCgo/commit/64da42029e59c3cb87dfa554d78b3ae0298f4365))
* **walletflow:** keep a refresh grant whose Key Attestation is refused as evidence_required ([0b73f42](https://github.com/IDFoundry/OID4VCgo/commit/0b73f4277a3d2ca6cf060ec2d9b0544fadf16baa))
* **walletflow:** report a credential refreshed as Respond loads its key as changed ([e6f1987](https://github.com/IDFoundry/OID4VCgo/commit/e6f19879681de8c9cb5b41972d3279c5902fd9ba))
* **wallet:** keep credential_offer_uri and request_uri out of fetch errors ([73285c1](https://github.com/IDFoundry/OID4VCgo/commit/73285c18693ca45a8ed8c59849b7513e900a4230))
* **wallet:** list in the preview an object or array the Verifier receives empty ([b223677](https://github.com/IDFoundry/OID4VCgo/commit/b2236776a8c1623c6e1342f2366f3f2d796e8838))
* **walletprovider:** act on refusal codes only at their status, and retire a grant on evidence_required ([8c8484d](https://github.com/IDFoundry/OID4VCgo/commit/8c8484dad754ec1759cdb5391440d9e5f8c43630))
* **walletprovider:** finish a revocation or suspension whose status writes failed ([c02399e](https://github.com/IDFoundry/OID4VCgo/commit/c02399e335e4046dbf8ae6df77f1dcca204e9fc9))
* **walletprovider:** finish revocations a racing transition overwrote, and outlast instance traffic ([7af74b8](https://github.com/IDFoundry/OID4VCgo/commit/7af74b8df0215fe42d61a15c36965e6a0d17fb64))
* **wallet:** refuse a c_nonce longer than 1024 bytes ([36e508c](https://github.com/IDFoundry/OID4VCgo/commit/36e508c07c161da12c9da7506efa6b01c1a6b902))
* **wallet:** refuse a Digital Credentials API origin no platform reports ([6a77d42](https://github.com/IDFoundry/OID4VCgo/commit/6a77d42fa6bd5cae66545320b653b48f89b8632b))
* **wallet:** refuse a nil *X5CVerifierRoots or *NoVerifierTrust as VerifierTrust ([571edcc](https://github.com/IDFoundry/OID4VCgo/commit/571edccf3aafbe57bf814258ec3024585d27e2db))

## [0.83.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.82.0...v0.83.0) (2026-11-18)


### Features

* **issuer:** audit each deferred poll checked by the legacy configuration-only fallback ([9023251](https://github.com/IDFoundry/OID4VCgo/commit/902325140079d1d4850bf01c3c3fa18e58dac616))
* **walletprovider:** log each record androidkey's AllowUncheckedLegacyEvidence lets through ([c3ed47d](https://github.com/IDFoundry/OID4VCgo/commit/c3ed47d465802cbf9e8075995d42735790a8749e))


### Bug Fixes

* **issuer:** treat a deferred transaction without ExpiresAt as lapsed under production ([a58bb8d](https://github.com/IDFoundry/OID4VCgo/commit/a58bb8dfcaf5b568bb5cc2dfa1ea4162fbaaa564))

## [0.82.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.81.0...v0.82.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* **verifier:** TransactionCodecVersion is 3. OID4VCgo v0.81.0 and earlier don't read version 3 records: during a rolling deploy, a request begun or updated on an upgraded replica fails on one not yet upgraded, and a rollback fails the requests the new release wrote.
* **certchain:** issuer.New, issuer.NewMetadataHandler, issuer.SignMetadataJWS, verifier.New, sdjwtvc.Issue, attestation.Issue and attestation.IssueWalletAttestation refuse a signer chain in which two certificates share a subject name or a public key. Configure the chain without the CA key rollover certificate.
* **walletprovider:** a provider that leaves StatusListSize zero now uses 2^20-index lists, the current period's lists included; during a rolling upgrade, a replica on the old size can't publish a list holding an index past 2^16. Instances registered in the current or previous period are refused new instance keys once their share of the period's lists is full; set RecentInstanceStatusLists to MaxStatusListsPerPeriod to turn the share off. Established instances' keys now take list 16 onwards. See UPGRADING.md.
* **mobile:** ABIVersion is 16. A wallet configuration with issuer_roots, mdoc_issuer_roots or mdoc_issuer_roots_by_doctype must set credential_issuers, or issuer_metadata_roots with require_signed_issuer_metadata and require_issuer_metadata_name, or allow_any_credential_issuer (Swift and Kotlin: issuers.credentialIssuers, issuerMetadata, issuers.allowAnyCredentialIssuer). See UPGRADING.md.
* **walletflow:** walletflow.New refuses a Config with IssuerRoots, MdocIssuerRoots or MdocIssuerRootsByDocType unless it sets CredentialIssuers, or IssuerMetadataRoots with RequireSignedIssuerMetadata and RequireIssuerMetadataName, or AllowAnyCredentialIssuer (alone). See UPGRADING.md.
* **issuer:** under AssuranceProduction, RequestCredential, RequestDeferredCredential, RequestNotification and IssueNotificationID refuse an AuthorizedRequest whose Audience is nil (a 500); report the token's audience, as issuer/fapiresource does. New refuses an AcceptedAccessTokenAudiences entry not listed in AuthorizationServers.
* **verifier:** through an X5CIssuerKeyResolver or X5ChainIssuerKeyResolver, VerifyResponse refuses a response, as malformed, once MaxFailedIssuerChainsPerResponse distinct issuer chains in it have failed to verify.
* **certchain:** a presented chain carrying two or more certificates past its trust anchor (such as a cross-certificate followed by the CA that issued it, when only the cross-certified anchor is trusted) is now refused, and some refusals report another reason: an untrusted chain is refused for its top certificate, and a chain whose link fails below a trusted top names that link. UPGRADING.md has the details.
* **deps:** an Authorization Server using server.X5CAttesterChain now refuses, with invalid_client, a Wallet Attestation whose x5c is out of order, repeats a subject or public key, or ends with more than two copies of one CA. Wallets must send x5c leaf first, each certificate followed by its issuer's. See UPGRADING.md and FAPIgo's UPGRADING.md, v0.76.0.
* **walletprovider:** androidkey.StatusSource uses the last list for Grace (12 hours by default) past MaxAge while Google's list can't be fetched; set Grace negative to keep the old behaviour. With no list, Android registrations and rechecks fail with walletprovider.ErrUnavailable, answered 503 server_error, instead of ErrEvidenceRejected (403 evidence_rejected).
* **walletprovider:** Config.OnRecheckRefused is now also called for the provider's own Policy refusals and for instances whose evidence Kind has no configured verifier (both ErrPolicy, the instance left active). Such instances are refused policy_refused instead of attested: keep a verifier for every Kind registered instances use. androidkey's Recheck and RecheckInstanceKey return ErrConfig for an instance of another Kind than androidkey.EvidenceKind instead of accepting it.
* **sdjwtvc:** sdjwtvc.VerifyKeyBindingJWT requires KeyBindingCheck.ExpectedSDHash; a direct caller passes Presentation.SDHash(alg) for the presentation the Key Binding JWT came with.
* **wallet:** Wallet.DPoPResourceClient's Do, RequestPreAuthorizedCodeToken and RequestRefreshToken with a DPoPKey refuse an endpoint whose path has a "." or ".." segment or a percent-encoded unreserved character. An issuer whose metadata names such an endpoint must name it in normal form.
* **wallet:** wallet.VerifyIssuedCredential refuses an mdoc when VerifyIssuedCredentialParams.HolderKey is nil. Pass the key proved in the Credential Request; walletflow already does.
* **walletflow:** outside development, walletflow.New refuses a Config whose IssuerRoots (for mdocs, MdocIssuerRoots unset) or MdocIssuerRoots may share a trust anchor with another role's pool while MdocIssuerLeafPolicy is an opt-out or mdoc.LenientDocumentSignerPolicy. Separate the pools, set MdocIssuerRoots, or require the document signer's extended key usage.
* **issuer:** an issuer.Issuer verifying tokens through issuer/fapiresource now refuses one whose audience doesn't name its Config.Issuer. Where the Authorization Server's identifier differs from the Credential Issuer's, restrict its tokens to the Credential Issuer (server.Config.Resources, and RedeemedPreAuthorizedCode.Resource as IssueAccessTokenRequest.Resources), or, when the Authorization Server serves this Credential Issuer alone, list it in Config.AcceptedAccessTokenAudiences. See UPGRADING.md.

### Features

* **walletflow:** take offers only from listed credential issuers ([b0709fd](https://github.com/IDFoundry/OID4VCgo/commit/b0709fd5bbd13146751a902dbd25993d6f1285e3))


### Bug Fixes

* **androidkey:** refuse evidence of another Kind in Verify ([c45ca0d](https://github.com/IDFoundry/OID4VCgo/commit/c45ca0daa598eeb4fd56d479e3bb6d99de8f589c))
* **certchain:** anchor a chain below a top that didn't sign it ([e364174](https://github.com/IDFoundry/OID4VCgo/commit/e364174acccbba9b3a25f1ac5e7360784a5ae9aa))
* **certchain:** anchor a presented chain at its top and verify it top down ([3d7529f](https://github.com/IDFoundry/OID4VCgo/commit/3d7529fb1edd26764e2a3f115214c56e29c1e349))
* **certchain:** refuse a signer chain repeating a subject or key ([047ddd7](https://github.com/IDFoundry/OID4VCgo/commit/047ddd7f99db109bb23072286daa39cda6f0cc3f))
* **certchain:** refuse every configured signer chain repeating a subject or key ([9ea2430](https://github.com/IDFoundry/OID4VCgo/commit/9ea2430cff819d62c011ad65d7d9e13846b2f194))
* **certchain:** verify presented chains in order with bounded keys ([5e816e7](https://github.com/IDFoundry/OID4VCgo/commit/5e816e764d40d30816d4e707c59012f0445a5c61))
* check request and reader signatures before their chains ([8af8c13](https://github.com/IDFoundry/OID4VCgo/commit/8af8c1336d424c040b652e6049aecfe6d67f05dd))
* **dcql:** convert a held mdoc value to JSON once per values filter ([e90b2c7](https://github.com/IDFoundry/OID4VCgo/commit/e90b2c757b0d024525812576608d92615060d878))
* **deps:** pin FAPIgo v0.76.0 ([48d5532](https://github.com/IDFoundry/OID4VCgo/commit/48d5532758330200b6a4edbc36c01ebee453f631))
* **issuer:** answer NewError's token errors with 401 and 403 ([c1a23e0](https://github.com/IDFoundry/OID4VCgo/commit/c1a23e08eb0a26730348104050a2214fab130abb))
* **issuer:** authorize a deferred configuration-ID poll as the Credential Endpoint does ([4066f21](https://github.com/IDFoundry/OID4VCgo/commit/4066f21a23ae48588c7a4f8821a3823ac698c157))
* **issuer:** issue a deferred credential's notification_id under production assurance ([91b17c9](https://github.com/IDFoundry/OID4VCgo/commit/91b17c92a5c8350975f9b65b151cacf22de94c79))
* **issuer:** keep a Wallet's resource from addressing a token to another Credential Issuer ([c22caaa](https://github.com/IDFoundry/OID4VCgo/commit/c22caaacad862ad0583645acb47d9dfea83c1fb4))
* **issuer:** refuse an access token issued for another Credential Issuer ([6b1dca9](https://github.com/IDFoundry/OID4VCgo/commit/6b1dca9e693451f37504b48d2a1ac846b3a593d1))
* **issuer:** refuse line-break variants of a stateless c_nonce ([9e20d09](https://github.com/IDFoundry/OID4VCgo/commit/9e20d098bce0ff9e07a67086bf67e6c0861b665a))
* **issuer:** require the access token's audience under production assurance ([be969f7](https://github.com/IDFoundry/OID4VCgo/commit/be969f7a59d01beff4cb4ffdef5ae924eab82cda))
* **issuer:** write WWW-Authenticate challenges from constant strings ([83df627](https://github.com/IDFoundry/OID4VCgo/commit/83df627b244a1b240fbb49c7a05ecf7c596f0671))
* **mdocdcapi:** check IssuerAuth before the issuer chain and verify shared chains once ([52bac3a](https://github.com/IDFoundry/OID4VCgo/commit/52bac3ac979577f8fe2584470d5a7d8d8b8b46c0))
* **mobile:** take the issuers whose offers a wallet takes in its configuration ([1a64ab5](https://github.com/IDFoundry/OID4VCgo/commit/1a64ab539e517e4ace120900fbc9878a86218666))
* **nfcapdu:** bound a Transact exchange's time with TransactTimeout ([f218fbd](https://github.com/IDFoundry/OID4VCgo/commit/f218fbdab5c9e7d94ee9bb12b6bc6fcb694f0ae6))
* **nfcapdu:** report HandoverRead only for the negotiated Handover Select ([ddb69cc](https://github.com/IDFoundry/OID4VCgo/commit/ddb69cc8b742c3a70ce0ec798f61c6a2df0efc2d))
* **passport-vdc:** save sparse status index lists as their indices ([a7c5208](https://github.com/IDFoundry/OID4VCgo/commit/a7c5208456d489917889819180b2120b941ad0ac))
* **proximity:** count only a committed NDEF message as the Handover Select read ([db12f3f](https://github.com/IDFoundry/OID4VCgo/commit/db12f3f0b05905eaf2747b1d053ef3954a6479ca))
* **proximity:** keep rejecting undecryptable first messages without a limit ([b2dd701](https://github.com/IDFoundry/OID4VCgo/commit/b2dd7010adf649c57ebd62ef9c1a7e4a9e77c35b))
* **proximity:** leave the session waiting when a first message doesn't decrypt ([861ac85](https://github.com/IDFoundry/OID4VCgo/commit/861ac85691c406b387d268a9e09694475e307437))
* **sdjwtvc:** bound a presentation's parts by its digests before hashing ([4e50dc4](https://github.com/IDFoundry/OID4VCgo/commit/4e50dc421b859d205d80dd2dba271f78bf3379c7))
* **sdjwtvc:** require sd_hash in VerifyKeyBindingJWT ([35a00c6](https://github.com/IDFoundry/OID4VCgo/commit/35a00c6fdc34972a395b7ae72911157b37ce3f84))
* **sdjwtvc:** verify the Issuer-signed JWT before decoding disclosures ([6154dd6](https://github.com/IDFoundry/OID4VCgo/commit/6154dd66bd8015109c0737d2a666a4b95e22699f))
* **statuslist:** refuse a trust anchor in a JWT token's x5c ([a65a966](https://github.com/IDFoundry/OID4VCgo/commit/a65a966ca9b7c4f097cc47f48fdc249ef5103754))
* **verifier:** bind the stored Request Object into the sealed record ([acfcbdf](https://github.com/IDFoundry/OID4VCgo/commit/acfcbdf454705c6a5bbf07059390fac9bb8dccc1))
* **verifier:** check an issuer signature with the presented leaf before its chain ([f2fcd2b](https://github.com/IDFoundry/OID4VCgo/commit/f2fcd2b8b4f355a6ee1749e051c29b3ede09864c))
* **verifier:** count only unverified issuer chains toward the failed-chain cap ([cf91b10](https://github.com/IDFoundry/OID4VCgo/commit/cf91b105ed7fc706e8ed039e2ab1e51282e08733))
* **verifier:** keep the chain memo to the request's own resolver and cap its failures ([5286aee](https://github.com/IDFoundry/OID4VCgo/commit/5286aee2cfe2ba065a83cc199f4e0ed402df5c4d))
* **verifier:** parse an SD-JWT presentation once, after its signature ([49333f8](https://github.com/IDFoundry/OID4VCgo/commit/49333f83f423c839475fd47b52a845f38742e6f0))
* **verifier:** refuse records stripped of their sealed fields ([17f98d9](https://github.com/IDFoundry/OID4VCgo/commit/17f98d981b3855176910ec6c1593e911902fb575))
* **verifier:** sign a request's Request Object once per Transactions ([8790fb0](https://github.com/IDFoundry/OID4VCgo/commit/8790fb014665a58df77f33fa2e9e0fb8af38b6ec))
* **verifier:** sign the request_uri Request Object from sealed fields ([96dbb08](https://github.com/IDFoundry/OID4VCgo/commit/96dbb08bf984b4f833d34adb0ef1356e245ed8eb))
* **verifier:** verify each distinct issuer chain once per response ([5bcab63](https://github.com/IDFoundry/OID4VCgo/commit/5bcab633396dea534c6e214651069c37152ad211))
* **wallet:** bound a DCQL query's claims before de-duplicating them ([1b6155b](https://github.com/IDFoundry/OID4VCgo/commit/1b6155b1aec7561c953cbebf1b86b4e787998e4a))
* **walletflow:** apply CredentialIssuers on resume, refresh and deferred polls ([d5ffdbf](https://github.com/IDFoundry/OID4VCgo/commit/d5ffdbfbd5d1d64af1642fdb9f1c54dc0b54ce25))
* **walletflow:** hold mdocs under IssuerRoots to role separation ([b71bde1](https://github.com/IDFoundry/OID4VCgo/commit/b71bde101e2c9a849dde81c5eff244cce70b7710))
* **walletflow:** re-check held SD-JWT VCs with the receipt's issuer policy ([599a307](https://github.com/IDFoundry/OID4VCgo/commit/599a307f7570f6d2e940b50355e7b1b3e70791af))
* **walletflow:** require a receiving wallet to decide which issuers' offers it takes ([9a59778](https://github.com/IDFoundry/OID4VCgo/commit/9a597780e9130be4e5f687f848defd905d947606))
* **walletprovider:** answer a 503 with the status source's own Retry-After ([e189e80](https://github.com/IDFoundry/OID4VCgo/commit/e189e80bb10bfa2e6ec6c0f06ced184683a1f5df))
* **walletprovider:** attest a kept-index renewal past the instance's quota ([6adc4fc](https://github.com/IDFoundry/OID4VCgo/commit/6adc4fcfcc96d1e2e9bdb5aa3365be7142986a9a))
* **walletprovider:** bound App Attest chain keys before path building ([dcfd513](https://github.com/IDFoundry/OID4VCgo/commit/dcfd513dc741fad107d469342a51687621117e4e))
* **walletprovider:** check an Android chain's anchor before its links ([de88417](https://github.com/IDFoundry/OID4VCgo/commit/de88417faffd45fbc7d1ce803d072aa14b907b37))
* **walletprovider:** consume a verified request's challenge whatever the instance's state ([7b8679b](https://github.com/IDFoundry/OID4VCgo/commit/7b8679ba163e85b4c604938e59b74c9830a297b7))
* **walletprovider:** don't count a renewal the full lists gave no index ([402bbc2](https://github.com/IDFoundry/OID4VCgo/commit/402bbc236f4b8554066c9b07325a772554bb679e))
* **walletprovider:** keep a moved key's old index while its list is served ([ccd1f0b](https://github.com/IDFoundry/OID4VCgo/commit/ccd1f0b20105b36617ea4b408884c30b4f98a1fe))
* **walletprovider:** keep a recorded key's previous index when the period's lists are full ([cdf1475](https://github.com/IDFoundry/OID4VCgo/commit/cdf14758b2067a7492d68293358545935ed90ed9))
* **walletprovider:** keep Android revocation available when a caller hangs up ([8bc39bf](https://github.com/IDFoundry/OID4VCgo/commit/8bc39bff4b59a6d4a7bcbb993b210867bb7c3951))
* **walletprovider:** keep established keys off a fuller recent-instance share ([d8510e3](https://github.com/IDFoundry/OID4VCgo/commit/d8510e381b58d8b7727b0183aabd0d143318650b))
* **walletprovider:** keep recently registered instances to a share of the status lists ([e384e2c](https://github.com/IDFoundry/OID4VCgo/commit/e384e2cee0088094f48e997f31c448e21156c202))
* **walletprovider:** let an instance key's revocation win over the instance's refusal ([4097717](https://github.com/IDFoundry/OID4VCgo/commit/4097717bdc8f276f82c11f96bd00ac1df996aa29))
* **walletprovider:** let revocation outrank policy and fail closed on unknown Kinds ([77866b8](https://github.com/IDFoundry/OID4VCgo/commit/77866b85392dc53fdc55dd228a778c57b6529ed3))
* **walletprovider:** refuse Android chains anchored by a root's key alone ([df9c0dc](https://github.com/IDFoundry/OID4VCgo/commit/df9c0dcf8c311c536bcc4c0e3999b0a8d7fede95))
* **walletprovider:** remember status lists found full ([7eb3bb3](https://github.com/IDFoundry/OID4VCgo/commit/7eb3bb3dac7d446eb7815cfa220a4806e684650a))
* **walletprovider:** revoke an instance whose fresh evidence its issuer revoked ([53844bf](https://github.com/IDFoundry/OID4VCgo/commit/53844bfe2feb8e3afe023a9b91428961a1e1b62a))
* **walletprovider:** spread established instances' keys over every status list ([459556e](https://github.com/IDFoundry/OID4VCgo/commit/459556e2b05cb8f308d4551839e7d8d166af7bf9))
* **wallet:** refuse a non-normal htu in GenerateDPoPProof ([eb71837](https://github.com/IDFoundry/OID4VCgo/commit/eb718374a63e71b6cc5db4a5eb2dd4683773f881))
* **wallet:** refuse an mdoc received without a HolderKey ([8e89329](https://github.com/IDFoundry/OID4VCgo/commit/8e89329b76735d004b39c6e5ac593d6c74ec0cef))
* **wallet:** refuse DPoP requests to non-normal endpoint paths ([d7a5d66](https://github.com/IDFoundry/OID4VCgo/commit/d7a5d66114648b4e76ab162748af2681001bf206))
* **wallet:** report refused signed issuer metadata as an untrusted issuer ([0122658](https://github.com/IDFoundry/OID4VCgo/commit/012265897cf2fc78f26d27e96b4901b19322caf7))
* **wallet:** return the registered SD-JWT VC default from IssuerLeafPolicyFor ([1081e71](https://github.com/IDFoundry/OID4VCgo/commit/1081e71a11e4dc00bf05e2e3eb55f03c235dede7))
* **wallet:** verify an issued credential's issuer before its disclosures ([3a4adee](https://github.com/IDFoundry/OID4VCgo/commit/3a4adeeb9339930800971f63c315be42d6b027ba))

## [0.81.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.80.0...v0.81.0) (2026-11-16)


### ⚠ BREAKING CHANGES

* **walletprovider:** androidkey.EvidenceVerifier now refuses (403 registration_expired or instance_key_expired) Android instances and instance keys whose kept attestation chain has a certificate past its validity period, and, unless the new AllowUncheckedLegacyEvidence is set, instances registered with v0.75.3 or before, instance keys recorded with v0.80.0 or before, and instances whose facts were saved by v0.80.0 or before. Such wallets must register again or attest a new instance key; set AllowUncheckedLegacyEvidence for an upgrade window to keep accepting the legacy records meanwhile (see DEPLOYING.md). Verifier.Recheck refuses Facts without validity periods with ErrLegacyFacts.
* **wallet:** with no IssuerLeafPolicy, a wallet (wallet.VerifyIssuedCredential, walletflow.Config, the mobile libraries without issuer_require_eku) now refuses an SD-JWT VC whose issuer certificate's key usage doesn't allow digital signatures, that is an OCSP signer, whose extended key usage lists only other roles' purposes (TLS server or client, code signing, email, time stamping, IPsec) or includes mdoc reader authentication, or whose every verified path has an intermediate CA restricted to such purposes. Set IssuerLeafPolicy: verifier.AnyIssuerLeaf to accept every chain-verified leaf again, for IssuerRoots that anchor only issuers' certificates.

### Features

* **walletprovider:** say when fresh evidence would recover a refused instance or key ([6e737a2](https://github.com/IDFoundry/OID4VCgo/commit/6e737a25e1ba334c074b9fd23a4ed8afa1cb44fb))


### Bug Fixes

* **issuer:** keep a deferred credential to the identifier its token authorized ([f564601](https://github.com/IDFoundry/OID4VCgo/commit/f564601aa91073ebdd81060407dc8d21459d009f))
* register again or reissue when the Wallet Provider asks for fresh evidence ([a797e54](https://github.com/IDFoundry/OID4VCgo/commit/a797e54a63a9b7ee4f2933a83dd0b98b3d7e9f3d))
* **walletflow:** don't count opt-outs or role defaults as separating trust roles ([0fe1639](https://github.com/IDFoundry/OID4VCgo/commit/0fe16395ddb2a45a20eec24b75e00086d0fe255f))
* **walletflow:** drop a refresh's grant when its Key Attestation finds the instance key retired ([7f12ac0](https://github.com/IDFoundry/OID4VCgo/commit/7f12ac01663014106eeb9c493c4e033cff328589))
* **walletprovider:** recheck a recorded instance key's own attestation evidence ([2a5f23e](https://github.com/IDFoundry/OID4VCgo/commit/2a5f23eafd0827d3883a33e90e4c2552e19c627d))
* **walletprovider:** recheck App Attest instances against the current environment and app policy ([c5fac07](https://github.com/IDFoundry/OID4VCgo/commit/c5fac07e3a621592bbde9911131ffc019224f663))
* **walletprovider:** refuse Android evidence past its certificates' validity, and unchecked records in production ([1b5c235](https://github.com/IDFoundry/OID4VCgo/commit/1b5c23595116625fa2d09c716631f3459b9e251e))
* **wallet:** refuse a role-restricted SD-JWT VC issuer certificate by default ([3e93e2b](https://github.com/IDFoundry/OID4VCgo/commit/3e93e2b7096f7ba24e4d3e1690870124bd8fdca8))

## [0.80.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.79.0...v0.80.0) (2026-11-15)


### ⚠ BREAKING CHANGES

* **deps:** walletflow.New refuses a Config.RedirectURI (mobile redirect_uri) with an uppercase scheme, host or private-use authority, an unencoded or malformed path or query character, a dot segment, or an empty or impossible port, and storage.NewRegisteredClient refuses a wallet client registered that way. Write and register the URI in its normalized form; see UPGRADING.md and FAPIgo's UPGRADING.md (v0.74.0, v0.75.0).

### Bug Fixes

* **deps:** pin FAPIgo v0.75.0 ([0598b12](https://github.com/IDFoundry/OID4VCgo/commit/0598b1272731cef611473c99b6152ec51cd9ae9e))

## [0.79.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.78.0...v0.79.0) (2026-11-15)


### Features

* **proximity:** decode and verify whole second-edition DeviceRequests ([4a36d6b](https://github.com/IDFoundry/OID4VCgo/commit/4a36d6b7016e7ae79f20c655aba240e723a7ef06)), closes [#1017](https://github.com/IDFoundry/OID4VCgo/issues/1017)
* **walletflow:** add Config.AllowedPrivateHosts for services on a private network ([0b89316](https://github.com/IDFoundry/OID4VCgo/commit/0b89316649ed73ae5caa7c1f5e3df542a2704b0b))
* **walletflow:** verify whole proximity requests and expose RequestInfo ([6f01c01](https://github.com/IDFoundry/OID4VCgo/commit/6f01c014a0889f4da28b899892c2129f67cf5cb7)), closes [#1017](https://github.com/IDFoundry/OID4VCgo/issues/1017)


### Bug Fixes

* **deps:** pin FAPIgo v0.73.1 ([5a26bc2](https://github.com/IDFoundry/OID4VCgo/commit/5a26bc257ead3a6175a45180ebda55988863d620))
* **proximity:** bound conversions and a nil check that lint flags ([914cb06](https://github.com/IDFoundry/OID4VCgo/commit/914cb06639d81591884391c86aabd37dbb507bc7)), closes [#1017](https://github.com/IDFoundry/OID4VCgo/issues/1017)
* **proximity:** keep a request whose deviceRequestInfo can't be read ([09ea1d0](https://github.com/IDFoundry/OID4VCgo/commit/09ea1d007eec0f58310da37fe141fc9c9c13c201))
* **proximity:** read no controller ID that display text would clean ([06c79cc](https://github.com/IDFoundry/OID4VCgo/commit/06c79ccd8ac57fcab10fa72269164c82a4377340))

## [0.78.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.77.1...v0.78.0) (2026-11-13)


### Features

* **verifier:** serve request_uri_method=post through Transactions ([08ade6a](https://github.com/IDFoundry/OID4VCgo/commit/08ade6a5685e6733861004180984d03bfc9f34ce))

## [0.77.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.77.0...v0.77.1) (2026-11-12)


### Bug Fixes

* **wallet:** list ES384 and ES512 among wallet_metadata's mdoc IssuerAuth algorithms ([2828f81](https://github.com/IDFoundry/OID4VCgo/commit/2828f8194a9e84be5550980d272e4b2087bbb7ff))

## [0.77.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.76.0...v0.77.0) (2026-11-12)


### ⚠ BREAKING CHANGES

* **wallet:** walletflow names a key-attested jwt proof's key by index by default, so an issuer that takes the key only in jwk now refuses the proof. Set walletflow.Config.ProofKeyByJWK (mobile proof_key_by_jwk) for such an issuer, and drop Config.ProofKeyByIndex, which has no effect. See UPGRADING.md.

### Features

* **jose:** verify ES384 and ES512 signatures ([8c9e856](https://github.com/IDFoundry/OID4VCgo/commit/8c9e85682e9c352dfd5a474e30932aedd645590d))
* **wallet:** accept the x509_san_dns Client Identifier Prefix, opt-in ([25e93f1](https://github.com/IDFoundry/OID4VCgo/commit/25e93f1d40b86b8ceb09daa85996f2acbd2ffdbe))


### Bug Fixes

* **deps:** pin FAPIgo v0.73.0 ([1d4e737](https://github.com/IDFoundry/OID4VCgo/commit/1d4e737b3c7fd034230d17462aa5d7f83402b40c))
* **wallet:** name a key-attested jwt proof's key by index by default ([f0558bc](https://github.com/IDFoundry/OID4VCgo/commit/f0558bc02cbf4daf0e59f68c04f8ed2a8567e9ae))
* **wallet:** name an issuer in wallet_metadata ([915b0a7](https://github.com/IDFoundry/OID4VCgo/commit/915b0a739fd7d258ea85e8f7b83eea3f6e62bb20))
* **wallet:** send client_id with an attested pre-authorized Token Request ([608d31f](https://github.com/IDFoundry/OID4VCgo/commit/608d31f8e3fabac460c9d0fd290707504c31f51b))
* **wallet:** send response types and modes in wallet_metadata ([9cdbc80](https://github.com/IDFoundry/OID4VCgo/commit/9cdbc8080297ca1ae9ad420c0188a0554b8f0791))

## [0.76.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.75.3...v0.76.0) (2026-11-11)


### ⚠ BREAKING CHANGES

* **issuer:** under issuer.AssuranceProduction, issuer.New refuses a PreAuthorizedCodes, CredentialOffers, Notifications or DeferredTransactions store that doesn't implement sealing.Store with SealsRecords true. With sqlstore, give the DB a Sealer (sqlstore.Options{Sealer: sealer}, the sealer from sealing.AESGCMSealer with a 32-byte key kept outside the database); a store of your own implements SealsRecords. Set Config.UnsealedStores only where the stores are as protected as the issuer's keys.
* **verifier:** under verifier.AssuranceProduction, NewTransactions refuses a TransactionsConfig with MdocDCAPI and no Origins. Set Origins to the origins of the pages that make org-iso-mdoc requests, or leave MdocDCAPI unset if the Transactions makes none.
* **verifier:** under verifier.AssuranceProduction, a StatusPolicy needs Checker.Cache. Create one statuslist.Cache per process (statuslist.NewCache) and set it as the Cache of every statuslist.Checker the process uses.
* **verifier:** an org-iso-mdoc answer through verifier.Transactions that withholds a requested element is refused. Set MdocDCAPIRequest.AllowWithheld to accept it, and check VerifiedCredential.Withheld in Accept. A TransactionStore of your own must keep Transaction.MdocAllowWithheld and VerifiedCredential.Withheld (verifiertest.TestTransactionStoreContract checks).

### Features

* **sealing:** move AESGCMSealer to a neutral sealing package ([438efbf](https://github.com/IDFoundry/OID4VCgo/commit/438efbf464171c2c736455f954b75f2201b0a9c6))
* **verifier:** add Transactions.BeginWith, taking BeginOptions ([658c986](https://github.com/IDFoundry/OID4VCgo/commit/658c9863d730978eeac99c020638eab89d9f8e4f))
* **walletprovider:** add Config.RequireSealedStore ([29f6c1a](https://github.com/IDFoundry/OID4VCgo/commit/29f6c1aac433997e08830764c5ba93f07be1f4b4))
* **walletprovider:** report recheck refusals to Config.OnRecheckRefused ([039614b](https://github.com/IDFoundry/OID4VCgo/commit/039614b5c2b84e6d21bb39acd65d2bbbfee68f07))


### Bug Fixes

* **credential/mdoc:** refuse to issue an mdoc signed outside its certificate, or with a non-https status uri ([0be1af6](https://github.com/IDFoundry/OID4VCgo/commit/0be1af68bbb26e74c37de935a57af71b94d33308))
* **deps:** pin FAPIgo v0.72.4 and fapigo/sqlstore v0.8.1 ([97e0d80](https://github.com/IDFoundry/OID4VCgo/commit/97e0d80b736bc185683ceb65515b994524c927ab))
* **identifierlist:** copy a cached list's identifiers for each Check ([165baae](https://github.com/IDFoundry/OID4VCgo/commit/165baaef7b0da276fa19b4798ddefc0b66106b18))
* **issuer:** carry a pre-authorized Token Request's claims into the token ([d054a94](https://github.com/IDFoundry/OID4VCgo/commit/d054a941f02df20126fbf442e2bead49d2e0eb2a))
* **issuer:** recheck a deferred key attestation under the proof type it arrived under ([c23c023](https://github.com/IDFoundry/OID4VCgo/commit/c23c0237655a2916dd75f167a22163938a8fa0b2))
* **issuer:** require sealed stores for holders' data under production ([a79d045](https://github.com/IDFoundry/OID4VCgo/commit/a79d04514a9df8bdc3de42b154c92a71413cbb8b))
* **mdocdcapi:** refuse an mdoc of another type than its request ([a5fc2bf](https://github.com/IDFoundry/OID4VCgo/commit/a5fc2bf186c3e763526d150206e3a9d3ae35a72b))
* **oid4vpmdoc:** refuse a DeviceResponse whose version isn't 1.x ([d0eb5ba](https://github.com/IDFoundry/OID4VCgo/commit/d0eb5ba05544f010c38249b33d30c5064a563ef1))
* **proximity:** bound an NFC reader's TNEP wait ([a072327](https://github.com/IDFoundry/OID4VCgo/commit/a072327853989ee5a8f283c4b1af0a263af20ada))
* **proximity:** refuse a DeviceRequest asking for a document type twice ([d93a75d](https://github.com/IDFoundry/OID4VCgo/commit/d93a75d02345b2939aeab1abe8468a821fa38b8e))
* **sdjwtvc:** refuse Additional names that are invalid UTF-8 or a reserved claim in another case ([ea3e1d1](https://github.com/IDFoundry/OID4VCgo/commit/ea3e1d1b665d6607c43f54f5b1e24d8ede0be072))
* **statuslist:** don't inflate a cached undecodable list on every check ([62cc122](https://github.com/IDFoundry/OID4VCgo/commit/62cc1225a1d4a9ef3302802bdd832b1f43844dcf))
* **verifier:** bind a sealed transaction's status, expiry, nonce, state and kid ([2d7b206](https://github.com/IDFoundry/OID4VCgo/commit/2d7b206f9b8e37b79df87c25792f49222387901a))
* **verifier:** refuse org-iso-mdoc Transactions without origins under production ([2fd2d47](https://github.com/IDFoundry/OID4VCgo/commit/2fd2d47fbe9a24053daf1e5aefdfb78afdef8bd6))
* **verifier:** require a status list cache under production assurance ([85c4897](https://github.com/IDFoundry/OID4VCgo/commit/85c48977b3679c036850932a034942ce0b138c53))
* **verifier:** require every element of an org-iso-mdoc answer ([2edfa14](https://github.com/IDFoundry/OID4VCgo/commit/2edfa14bd3343c360ad4ffbc85553e2f5dc686fd))
* **verifier:** write a repeated refusal to the store once ([00f65f7](https://github.com/IDFoundry/OID4VCgo/commit/00f65f7b47375577e0e7572fecb6d1a59fee98c5))
* **walletflow:** compare batch copies' full claim structure, check the copy sent ([1afbd39](https://github.com/IDFoundry/OID4VCgo/commit/1afbd39e179a510b585047f97c0d47029d84005b))
* **walletprovider:** bound the status list indices one instance's keys take a period ([c973cec](https://github.com/IDFoundry/OID4VCgo/commit/c973cecfd341a20138134dcef38d0cb6e0810480))
* **walletprovider:** cache a status list found empty for a second ([ce40b81](https://github.com/IDFoundry/OID4VCgo/commit/ce40b81531a2877434ee59696b99de1c3b155a2e))
* **walletprovider:** keep a revoked instance's keys INVALID when Suspend or Resume races Revoke ([1029ed8](https://github.com/IDFoundry/OID4VCgo/commit/1029ed8122b557f10b68c7f103dc4fbbcf0ae087))
* **walletprovider:** recheck an Android instance's registration evidence before each attestation ([d3590a1](https://github.com/IDFoundry/OID4VCgo/commit/d3590a196a19620f42a072e6b597bcf88456b3a6))
* **walletprovider:** revoke or suspend an instance Google's status list names ([ec591df](https://github.com/IDFoundry/OID4VCgo/commit/ec591df80d8c3cf4c975e2d58ba3c7d37c366246))
* **wallet:** refuse intent, content and android-app redirect_uri schemes ([9a827e8](https://github.com/IDFoundry/OID4VCgo/commit/9a827e80234e508e04d52016c1cb9c062ae57d5b))

## [0.75.3](https://github.com/IDFoundry/OID4VCgo/compare/v0.75.2...v0.75.3) (2026-11-11)


### Bug Fixes

* build with Go 1.26.11 for GO-2026-6859 ([a5f71bd](https://github.com/IDFoundry/OID4VCgo/commit/a5f71bd87a4fa8e570ba446f0a9e5ac9e75066f1))

## [0.75.2](https://github.com/IDFoundry/OID4VCgo/compare/v0.75.1...v0.75.2) (2026-11-10)


### Bug Fixes

* **walletflow:** refuse a copy with no holder key left instead of panicking ([1f8b6df](https://github.com/IDFoundry/OID4VCgo/commit/1f8b6dfacc2729d5cd5f6adaf3179a85ca3758f5))

## [0.75.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.75.0...v0.75.1) (2026-11-09)


### Bug Fixes

* **proximity:** make RequireMDLDocumentSignerEKU no looser than the default ([1acbcfa](https://github.com/IDFoundry/OID4VCgo/commit/1acbcfa0b5e120fbc6f1219776044fa1061ec19a))

## [0.75.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.74.2...v0.75.0) (2026-11-09)


### Features

* name a jwt proof's key by its index in the Key Attestation ([4205d63](https://github.com/IDFoundry/OID4VCgo/commit/4205d63e894b8304faf45642b58d18c698b361a0))

## [0.74.2](https://github.com/IDFoundry/OID4VCgo/compare/v0.74.1...v0.74.2) (2026-11-08)


### Bug Fixes

* **issuer:** publish use "enc" on the Credential Request encryption keys ([fc487ab](https://github.com/IDFoundry/OID4VCgo/commit/fc487abae9583b5db46dc60a133a9653edbae90c))

## [0.74.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.74.0...v0.74.1) (2026-11-08)


### Bug Fixes

* **credential/mdoc:** refuse a received status_list uri that isn't https ([ff3c037](https://github.com/IDFoundry/OID4VCgo/commit/ff3c037f66c3133887ca72b9d59dda64b913f0bf))
* **credential/mdoc:** refuse a received status_list without idx or uri ([f472e4c](https://github.com/IDFoundry/OID4VCgo/commit/f472e4c73e60502a185eb2984a403c43c43013d9))
* **mdocdcapi:** refuse an EncryptedResponse with members or tags Annex C doesn't define ([1f5f79f](https://github.com/IDFoundry/OID4VCgo/commit/1f5f79fd6e42c6822d20965ecd6c52347863b7a3))
* **mdocdcapi:** report why a ReaderAuthAll failed when the per-document fallback fails too ([bbea70d](https://github.com/IDFoundry/OID4VCgo/commit/bbea70d0c9102da9a2a9b1ae18a87c4f76696c73))
* **mdocdcapi:** require a P-256 recipient key ([1e868aa](https://github.com/IDFoundry/OID4VCgo/commit/1e868aa516f80c32d5761611127e467de1208888))

## [0.74.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.73.0...v0.74.0) (2026-11-08)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo requires FAPIgo v0.72.0, and the sqlstore tests and passport-vdc fapigo/sqlstore v0.8.0. Replace asDB.Grants().Batching() with asDB.BatchingGrants(), asDB.Revocation().Batching() with asDB.BatchingRevocation(), and a ResourceServer's Revocation.Batching() with its BatchingRevocation field. A wrapper embedding server.JWTAccessTokens, server.NoBackchannelNotifications or resource.NoRevocationUntilExpiry must follow FAPIgo's UPGRADING.md.

### Bug Fixes

* **deps:** pin FAPIgo v0.72.0 and fapigo/sqlstore v0.8.0 ([86deaa9](https://github.com/IDFoundry/OID4VCgo/commit/86deaa9208e0aea4e0b32e2d214cd4b5c4ab2b40))

## [0.73.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.72.1...v0.73.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo now requires FAPIgo v0.71.0. Code calling IsAnyRevoked or RecordIssuedTokens on a memstore store calls IsRevoked per key, or RecordIssuedAccessToken then RecordIssuedRefreshToken, instead. A deployment wiring fapigo/sqlstore's Grants() and Revocation() into server.Dependencies wires Grants().Batching() and Revocation().Batching() to keep the batched queries; without them every answer is the same, from a query per key.

### Features

* **walletprovider:** register one instance per App Attest key ([a0ab7d4](https://github.com/IDFoundry/OID4VCgo/commit/a0ab7d450f1eec2f9848f381af0190e00dfdd304))


### Bug Fixes

* **deps:** pin FAPIgo v0.71.0 and FAPIgo sqlstore v0.7.0 ([6ccddf9](https://github.com/IDFoundry/OID4VCgo/commit/6ccddf97c3ab9a18ea8b0f9e34ba59039b420034))

## [0.72.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.72.0...v0.72.1) (2026-11-07)


### Bug Fixes

* **walletprovider:** mount StatusLists with http.StripPrefix in the docs ([e6e1266](https://github.com/IDFoundry/OID4VCgo/commit/e6e12664b9bece42b327d92ff2368885744c6aae))
* **walletprovider:** store an assertion's counter before recording its instance key, and match evidence Kind ([8cc99d0](https://github.com/IDFoundry/OID4VCgo/commit/8cc99d08d2e18658336ffab5e6113ec2eaebbde8))

## [0.72.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.71.0...v0.72.0) (2026-11-07)


### Features

* **walletprovider:** verify Apple App Attest evidence ([63220b2](https://github.com/IDFoundry/OID4VCgo/commit/63220b20d8139010aec3d374e712028f533a8cfe))


### Bug Fixes

* **deps:** pin FAPIgo v0.70.0 and FAPIgo sqlstore v0.6.0 ([a8796a5](https://github.com/IDFoundry/OID4VCgo/commit/a8796a536a8227cf3e9bff570f74dce86caeb518))

## [0.71.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.70.0...v0.71.0) (2026-11-07)


### Features

* **statuslist:** report how full an Allocator's lists are ([4ec0def](https://github.com/IDFoundry/OID4VCgo/commit/4ec0def781b389e854cc8a12abaa25d0ccc2cc21))
* **walletprovider:** report how full the current period's status lists are ([b28477e](https://github.com/IDFoundry/OID4VCgo/commit/b28477ebd10d7bd496a173f6a37cecc122775435))

## [0.70.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.69.0...v0.70.0) (2026-11-07)


### Features

* **mdocdcapi:** name and order the documents Accept gets ([d62c6f1](https://github.com/IDFoundry/OID4VCgo/commit/d62c6f1cb0cd8616312a4f41fa41551ebd812039))
* **sdjwtvc:** accept vc+sd-jwt when VerifyOptions.AcceptLegacyTyp is set ([7bcc84d](https://github.com/IDFoundry/OID4VCgo/commit/7bcc84defcc0933b3f48ef34a139808ca3dc0d74))


### Bug Fixes

* compare JOSE typ values case-insensitively in ASCII only ([bb64509](https://github.com/IDFoundry/OID4VCgo/commit/bb64509796b4a36882c7a12ae439da5211c6b8bc))
* **issuer:** never consume a spent stateless c_nonce as an issued one ([67d3f38](https://github.com/IDFoundry/OID4VCgo/commit/67d3f38dd7bfd16f65ad79024532c39cbe677270))
* **sdjwtvc:** check vct#integrity, extends#integrity and uri#integrity ([7eed334](https://github.com/IDFoundry/OID4VCgo/commit/7eed3346ef58a1f3ff448fec09491cef8b78dd72))
* **sdjwtvc:** refuse a self-signed issuer certificate given alone ([13195ad](https://github.com/IDFoundry/OID4VCgo/commit/13195adf8e4a79c2035f1a63ce1dcb6555d3a7d5))
* **statuslist:** count a list again every 64 indices AllocateN reserves ([f57e2de](https://github.com/IDFoundry/OID4VCgo/commit/f57e2de02bac43acfbe8460fb9896e892ba6f97a))
* **statuslist:** don't trust a kept token a 304 can't vouch for ([8aaa388](https://github.com/IDFoundry/OID4VCgo/commit/8aaa38802a5986c8c622c7e4700361598a7b4cc9))
* **statuslist:** stop waiting on a lease holder that can't sign ([96323f1](https://github.com/IDFoundry/OID4VCgo/commit/96323f1dfff8f22fb65a48b08bcf5fbe6a277899))
* **verifier:** require a URL-safe state when a query lacks holder binding ([ed6537f](https://github.com/IDFoundry/OID4VCgo/commit/ed6537f030e5aacbbf662f947e742392d36c36a1))
* **wallet:** refuse a DC API request for another response mode with invalid_request ([f3efeea](https://github.com/IDFoundry/OID4VCgo/commit/f3efeeaeb702700ff731c9a6ffea41cf27fc008c))
* **wallet:** refuse more Wallet invocation schemes as a Verifier's redirect_uri ([c9dd047](https://github.com/IDFoundry/OID4VCgo/commit/c9dd04756c3b18ae4844ca372c61b252bf4938d4))
* **wallet:** use the Authorization Server's attestation challenge at the token endpoint ([c066d0b](https://github.com/IDFoundry/OID4VCgo/commit/c066d0b6476f9ee8658eb61dbfd300655bfb7b41))

## [0.69.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.68.0...v0.69.0) (2026-11-06)


### ⚠ BREAKING CHANGES

* **statuslist:** statuslist.IndexStore has a new method, Delete. An IndexStore of your own must implement it: forget every reservation of the list and its statuses, doing nothing for a list never seen.

### Features

* answer several mdoc documents in one response ([f14567c](https://github.com/IDFoundry/OID4VCgo/commit/f14567ce165398402310361e3dab95f020907cf6))
* **identifierlist:** make the token size limit configurable ([41a75cf](https://github.com/IDFoundry/OID4VCgo/commit/41a75cfb65c21bbf4f2089810feeadebb9893e09))
* **issuer:** issue c_nonces statelessly, writing only when one is spent ([f32665f](https://github.com/IDFoundry/OID4VCgo/commit/f32665faf32ef89026a8184bd8070300415c7299))
* **issuer:** set a batch's per-Credential claims in one PerBatch call ([d49f188](https://github.com/IDFoundry/OID4VCgo/commit/d49f18870c2e61d0fb34282c17f6fc75b6035d15))
* **mobile:** support iOS 15 ([77a4dc9](https://github.com/IDFoundry/OID4VCgo/commit/77a4dc9855a653fa6a28338060f31ba225cb030e))
* **statuslist:** allocate a batch's status indices at once ([9378e2b](https://github.com/IDFoundry/OID4VCgo/commit/9378e2b73fa35b1889d9133c72f1b697332e90b2))
* **statuslist:** answer If-None-Match with 304 by a strong ETag ([1d0518e](https://github.com/IDFoundry/OID4VCgo/commit/1d0518ea7b927201f5cb5b974a78f27865063735))
* **statuslist:** evict a DirCacheStore's least recently used lists first ([e5a9853](https://github.com/IDFoundry/OID4VCgo/commit/e5a9853f9f779e65c2e19658cbb32840646fec64))
* **statuslist:** keep a Cache's verified tokens across processes ([539c436](https://github.com/IDFoundry/OID4VCgo/commit/539c43689b0b7a87697e154ddf3641316486ce30))
* **statuslist:** keep a failed fetch or refused token for MaxFailureAge ([20bb5a8](https://github.com/IDFoundry/OID4VCgo/commit/20bb5a8c773b1c83f2e26fee853143b3e41bf710))
* **statuslist:** let an IndexStore forget a retired list ([d8f73fb](https://github.com/IDFoundry/OID4VCgo/commit/d8f73fb4965a448b44bdb2a5c5a7e0996c295155))
* **statuslist:** share signed list tokens between replicas through a TokenStore ([f59be2c](https://github.com/IDFoundry/OID4VCgo/commit/f59be2c3485cd3329ff521b66bffad7082d9179c))
* **verifier:** verify an mdoc issuer's x5chain once per document ([0098410](https://github.com/IDFoundry/OID4VCgo/commit/0098410fb728607db296902fce40bb661c4e7e36))
* **walletflow:** configure the largest status and identifier lists ([f0b5bf6](https://github.com/IDFoundry/OID4VCgo/commit/f0b5bf686516e8d6a6df358ca4279342be522e36))
* **walletprovider:** give instance keys recorded before retention a RetainUntil ([63be7c9](https://github.com/IDFoundry/OID4VCgo/commit/63be7c9c3c34801d0c56b664d8fd7e3bbcd2b287))
* **walletprovider:** retain instance keys and status lists for a bounded time ([352c32d](https://github.com/IDFoundry/OID4VCgo/commit/352c32da9f20661ebe979f7a7b8ee9a44c94e7b5))
* **walletprovider:** share the status lists' tokens between replicas ([ffa427a](https://github.com/IDFoundry/OID4VCgo/commit/ffa427a2cf44e50343dfbb06afcc9d4401307db5))


### Bug Fixes

* **statuslist:** serve a shared token only to a replica with its signer ([b896ac6](https://github.com/IDFoundry/OID4VCgo/commit/b896ac65e9e4bf7f6c14b3f1152487a99f4f7fa4))
* **walletflow:** drop settled deferred marks and idle grant locks ([bfc8273](https://github.com/IDFoundry/OID4VCgo/commit/bfc82732bfcdae194f28c97f98f50faeb4907d59))
* **walletflow:** make new credential IDs without "-" ([2c20af9](https://github.com/IDFoundry/OID4VCgo/commit/2c20af9eca9dde5afd0cd840378d314237476722))
* **walletprovider:** refuse a key swept while it moves as an unknown one ([585c1bc](https://github.com/IDFoundry/OID4VCgo/commit/585c1bcc745a762aa6833ca020017bde1c646c91))


### Performance Improvements

* **certrevocation:** check a chain against a CRL by lookup, not a walk ([ad9af5a](https://github.com/IDFoundry/OID4VCgo/commit/ad9af5abdcfbc4f9ab53bbfdc8c9bac7ae16650e))
* **certrevocation:** fetch CRLs conditionally and jitter Run's schedule ([63326e4](https://github.com/IDFoundry/OID4VCgo/commit/63326e4bc21936ea164c7b2cf8acf9107837201a))
* **dcql:** build an AKI checker's anchor pool once ([5cae779](https://github.com/IDFoundry/OID4VCgo/commit/5cae779a352c31fdeaa07a9385f60febf7381e77))
* **statuslist:** check a cached token from what verifying it found ([68d44cd](https://github.com/IDFoundry/OID4VCgo/commit/68d44cded8f90c8bd633c979b2cfc29b006d1fb7))
* **statuslist:** compress a Status List at the default level or Huffman-only ([77f0a5c](https://github.com/IDFoundry/OID4VCgo/commit/77f0a5c2d53a47502a1eae8730386edd33f95b95))
* **statuslist:** remember an Allocator's settings and full lists ([63d4980](https://github.com/IDFoundry/OID4VCgo/commit/63d49805513b0c10db4c1c958cfa117aef39c8fd))
* **statuslist:** revalidate cached lists with ETags and honour max-age ([19e3285](https://github.com/IDFoundry/OID4VCgo/commit/19e328567c63ac1b8abec3d3a6fb3faeec160b20))
* **statuslist:** sign a Publisher's tokens once, off the request ([1140a6b](https://github.com/IDFoundry/OID4VCgo/commit/1140a6b4a2f74a1d1aa23518cf32bf423803c082))
* **verifier:** verify an SD-JWT VC's x5c once, not twice ([684083b](https://github.com/IDFoundry/OID4VCgo/commit/684083b7ab2dd7cc1984d9d54edfc16732a4f2fe))
* **walletflow:** fetch the Authorization Server's metadata once per issuance ([15f0b2d](https://github.com/IDFoundry/OID4VCgo/commit/15f0b2d0ecfa4c965eac27f0adfc90c1af4f2b5b))
* **walletflow:** verify a batch's shared issuer chain once per CheckStatus ([b14cb88](https://github.com/IDFoundry/OID4VCgo/commit/b14cb8865ec7e15d75a22206148876d2c2d6d3e8))

## [0.68.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.67.0...v0.68.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **walletprovider:** Config.StatusListURI is now Config.StatusListBaseURI, under which the lists are served at {start}/{n}, and Config.StatusListSize counts the indices of each list. Provider.StatusList is replaced by Provider.StatusLists, an http.Handler, and Handler serves the lists under StatusPath instead of one list at it. InstanceKeyStore gains Update, a compare-and-swap on the new InstanceKey.Revision, and Create stores Revision 1. Attestations issued before upgrading name the old list, which is no longer served, so they fail status checks until they expire.

### Features

* **walletprovider:** rotate status lists by period ([385414f](https://github.com/IDFoundry/OID4VCgo/commit/385414fb35ac9d78440fc202b0cc882db74d8ece))

## [0.67.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.66.0...v0.67.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **walletflow:** walletflow.WalletProvider.KeyAttestation is now KeyAttestation(ctx, instanceKey crypto.PublicKey, keys []*ecdsa.PublicKey, nonce string). Implementations take the issuance's instance key and pass it to the Wallet Provider (walletprovider.KeyAttestationRequest.InstanceKey, instance_key on POST /v1/key-attestation). An issuance redeemed anonymously that needs a Key Attestation now needs Config.ClientID.

### Features

* **walletflow:** pass the issuance's instance key with every Key Attestation request ([ec4d6d1](https://github.com/IDFoundry/OID4VCgo/commit/ec4d6d1e7145f05aa3a8d8cb2e0e96950fa7244f))

## [0.66.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.65.1...v0.66.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **walletprovider:** walletprovider's RegisterRequest.InstanceKey is RegistrationKey, with evidence over a challenge for the new PurposeRegistration ("registration"); PurposeInstance ("instance") now binds an instance key's evidence. Instance.Status is removed and registering reserves no status index. Dependencies.InstanceKeys (an InstanceKeyStore; MemoryInstanceKeyStore, and walletprovidertest.TestInstanceKeyStoreContract for your own) is required. WalletAttestationRequest takes InstanceKey, plus Challenge and Evidence the first time an instance asks for that key; a key recorded for another instance, or the instance's registration key, is refused with ErrInstanceKeyRegistered. KeyAttestationRequest takes InstanceKey, the issuance's recorded instance key; an unrecorded one is refused with the new ErrUnknownInstanceKey. Client's WalletAttestation and KeyAttestation are signed with the registration key. On the wire, POST /v1/instances takes registration_key over a registration challenge; POST /v1/wallet-attestation takes instance_key, and challenge and evidence for a new one; POST /v1/key-attestation takes instance_key; and an unrecorded instance key is 400 unknown_instance_key. Each new instance key uses a status index for good, so size Config.StatusListSize for issuances. Stored instances were registered with what is now an instance key: register them again. The passport-vdc demo refuses an instances file from before this change: delete it and its status indices file.

### Features

* **walletprovider:** attest per-issuance instance keys of an installation ([90b7d49](https://github.com/IDFoundry/OID4VCgo/commit/90b7d490084ab47255e446b85c8954518d508c85))

## [0.65.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.65.0...v0.65.1) (2026-11-05)


### Bug Fixes

* **walletprovider:** claim user authentication only for keys with a short androidkey authTimeout ([2ae2bdc](https://github.com/IDFoundry/OID4VCgo/commit/2ae2bdca39bf11f3ab75ec29cd972c20285e8f53))

## [0.65.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.64.0...v0.65.0) (2026-11-05)


### ⚠ BREAKING CHANGES

* **walletflow:** CheckStatus now checks a held credential's issuer chain, so a credential may be invalid or unknown where it was valid, and one without a status list now gets a status; a CredentialStore must keep CredentialStatus.Reason and CredentialCopy.IssuerUntrusted (storetest.TestCredentialStoreContract checks them; JSON-based stores, sqlstore's included, already do).

### Features

* **walletflow:** re-check a held credential's issuer certificate in CheckStatus ([ec02ab0](https://github.com/IDFoundry/OID4VCgo/commit/ec02ab0c35f850ad93ebbea2b4e9850b624f7b32))
* **walletprovider:** add the Wallet Provider core package ([2c17875](https://github.com/IDFoundry/OID4VCgo/commit/2c17875ef6abd849be35e283f6cfffc8ee1fbe0e))
* **walletprovider:** fetch and cache Google's attestation status list ([453d2b3](https://github.com/IDFoundry/OID4VCgo/commit/453d2b3b530b62b604b0fc54ffb06dae35fc24b6))
* **walletprovider:** make androidkey a provider EvidenceVerifier ([8a6dd4a](https://github.com/IDFoundry/OID4VCgo/commit/8a6dd4afb2757adb6c644b2dc704e34ece5c8769))
* **walletprovider:** register an instance key once, verify signatures first ([8ad602c](https://github.com/IDFoundry/OID4VCgo/commit/8ad602cfbbbbc0ab3778463c633f3d5d98f04fd3))
* **walletprovider:** serve the provider over HTTP and add a Go client ([4a11c20](https://github.com/IDFoundry/OID4VCgo/commit/4a11c2086ad93aa3b36b0fb043d404ae49d88d69))
* **walletprovider:** sign and verify requests with the instance key ([723776c](https://github.com/IDFoundry/OID4VCgo/commit/723776c164f286afd4e52bff88929ffe90aa869b))
* **walletprovider:** take attestation version 500 in androidkey ([8ad4519](https://github.com/IDFoundry/OID4VCgo/commit/8ad45190af79958821d90db3244eb452db749178))
* **walletprovider:** verify Android Key Attestation chains ([8eefef0](https://github.com/IDFoundry/OID4VCgo/commit/8eefef0ad8fee0f7bcca4d30f507e17f503d2e7f))


### Bug Fixes

* **walletprovider:** wrap androidkey's error for a key the request doesn't name ([04f193b](https://github.com/IDFoundry/OID4VCgo/commit/04f193baf095d76cefb8c8f959b95bdb821988fe))

## [0.64.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.63.0...v0.64.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* **verifier:** Transaction has a MdocEncryptionInfo field a TransactionStore must persist (verifiertest.TestTransactionStoreContract checks it; TransactionCodec-based stores, sqlstore's included, already do), and verifier.Reason has a new value, ReasonMdocDCAPIResponse.

### Features

* **cose:** sign and verify ES384 and ES512 ([ae5878f](https://github.com/IDFoundry/OID4VCgo/commit/ae5878f3f4355a80fe79441a36925a11d3ede14a))
* **haip:** check Wallet Attestations' Token Status List status ([79d259a](https://github.com/IDFoundry/OID4VCgo/commit/79d259ae0c97e24aac1de8c2b18466af3c1ddfd1))
* **issuer:** check key attestations' Token Status List status ([6bc166d](https://github.com/IDFoundry/OID4VCgo/commit/6bc166de481f9304ed2bc2d900132708c0c41c36))
* **mdoc:** accept P-384 and P-521 document signer and device keys ([a69b3d4](https://github.com/IDFoundry/OID4VCgo/commit/a69b3d4b383232bfc5dc836d8b4b043b851fb669))
* **proximity:** accept P-384 and P-521 ephemeral keys and signers ([98e383e](https://github.com/IDFoundry/OID4VCgo/commit/98e383e21b320eb21ed7ae659f6be596eeb69147))
* **statuslist:** allocate random, never-reused status list indices ([9725b06](https://github.com/IDFoundry/OID4VCgo/commit/9725b063dce9f47dd45d6538c1e064ec35d92ff1))
* **statuslist:** cache verified status list tokens and reuse the fetch transport ([be9910c](https://github.com/IDFoundry/OID4VCgo/commit/be9910c45d084684c1fc6fb62f2c8aa9e73823d5))
* **statuslist:** parse a status claim still in JSON ([255dbd5](https://github.com/IDFoundry/OID4VCgo/commit/255dbd5242ec3507071d923e6d5cc7452410dea9))
* **statuslist:** sign CWT status and identifier lists on P-384 and P-521 ([b6813d6](https://github.com/IDFoundry/OID4VCgo/commit/b6813d6f8a29e04db74e74187929b4a7b261912e))
* **verifier:** manage org-iso-mdoc Digital Credentials API requests in Transactions ([61a5574](https://github.com/IDFoundry/OID4VCgo/commit/61a5574ca4dcbe248c565b3110aa8967f426df1c))
* **verifier:** verify mdocs signed on P-384 and P-521 ([30cf80e](https://github.com/IDFoundry/OID4VCgo/commit/30cf80ebdde1f0996a95fc556a0c4f718915510c))
* **walletflow:** keep fetched status lists in a statuslist.Cache ([936d98a](https://github.com/IDFoundry/OID4VCgo/commit/936d98a48d49126cbdebfc2b2e10ab0d0742fc71))

## [0.63.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.62.0...v0.63.0) (2026-11-03)


### ⚠ BREAKING CHANGES

* **walletflow:** PendingDeferred has Format, VCT and DocType fields. A DeferredStore of your own must keep them (walletflow/storetest's contract checks every field); sqlstore's and the mobile stores do. RefreshCredential and Deferred.Poll return ErrReissueRequired when the issuer's configuration now issues another type of credential.
* **statuslist:** statuslist.Checker, CheckX5C and CheckCWTX5Chain refuse a check whose VerifyOptions sets neither Issuer, IssuerKey nor UnboundSigner; set UnboundSigner to statuslist.AnyListSigner where every signer under the roots may decide every credential's status. A Publisher with a sub-second TTL or Lifetime, or a TTL over its Lifetime, now fails to sign.
* **mdocdcapi:** VerifyResponse refuses a Pending whose ExpiresAt is zero; keep the Pending BuildRequest returns whole, ExpiresAt with it.
* **verifier:** a query asking for a format other than dc+sd-jwt or mso_mdoc, or for one Config.VPFormatsSupported doesn't list, is refused; list every format the Verifier asks for (MdocFormatSupport, SDJWTVCFormatSupport).
* **verifier:** under AssuranceProduction, NewTransactions refuses a store that doesn't implement verifier.SealingStore returning true (sqlstore's TransactionStore does when its codec, or its DB, has a Sealer), unless TransactionsConfig.UnsealedStore is set, and a Lifetime over an hour.
* **issuer:** under AssuranceProduction, New refuses a Notification Endpoint without a positive Limits.NotificationLifetime, and the deprecated MetadataHandler answers 500 rather than unsigned metadata when its signer is refused.
* **issuer:** under AssuranceProduction with AnonymousPreAuthorizedCode, CreatePreAuthorizedOffer refuses an offer with neither CreatePreAuthorizedOfferRequest.TxCode nor NoTxCode.
* **issuer:** with Config.AuthorizationServers set, an access token's authorization detail must list Config.Issuer in its locations to grant a configuration, and a pre-authorized Token Request's authorization_details must carry locations.
* **issuer:** under AssuranceProduction, New refuses an AttestationVerifier or ProofBindingKeys of your own that embeds an X5CAttestationVerifier or X5CProofBindingKeyResolver whose Revocation is nil, or an X5CAttestationVerifier with no explicit IssuerBinding, as it already refused them unwrapped.

### Features

* **issuer:** give Prepare the claims an authorization detail asks for ([71f8042](https://github.com/IDFoundry/OID4VCgo/commit/71f8042c6dece6396ae8b86f75d78a85a0009972))


### Bug Fixes

* compare every JOSE typ as a media type ([b01f66f](https://github.com/IDFoundry/OID4VCgo/commit/b01f66f08adf523574c18eb9af1573387d639353))
* **issuer:** accept jwt proofs that carry a key attestation as OpenID4VCI allows ([bcfbabb](https://github.com/IDFoundry/OID4VCgo/commit/bcfbabb5006290eeaac5c0a78376cabc73fffd1c))
* **issuer:** keep an X5C verifier's checks when it's wrapped ([9737c88](https://github.com/IDFoundry/OID4VCgo/commit/9737c8806c6092db800988f1f4ff82a70fe376f3))
* **issuer:** keep New's own copy of the Config, and hand out copies from Metadata ([b20a02f](https://github.com/IDFoundry/OID4VCgo/commit/b20a02fd3da6be13c0e36dd316729c703e9a3165))
* **issuer:** refuse a PerCredential that drops a Credential's claims ([088099d](https://github.com/IDFoundry/OID4VCgo/commit/088099ddd0f2202d101fad0ef2c35e86a888e1cc))
* **issuer:** require a notification lifetime, and signed metadata, under production ([cc93ded](https://github.com/IDFoundry/OID4VCgo/commit/cc93deda9cd0445969f2146341da5520d6d4c75a))
* **issuer:** require a Transaction Code for anonymous pre-authorized offers in production ([46918b9](https://github.com/IDFoundry/OID4VCgo/commit/46918b9ac216599d6b9189aba19ce3c6bbb295a6))
* **issuer:** require locations in authorization details when authorization_servers is set ([024cfd2](https://github.com/IDFoundry/OID4VCgo/commit/024cfd2b44b372232c9ee0b039bdb03f214ad92d))
* **issuer:** state the granted scope in the pre-authorized Token Response ([d695107](https://github.com/IDFoundry/OID4VCgo/commit/d6951071b42a2cbb3dd2cb405c53ab1ed4c34fbb))
* **mdocdcapi:** give a request an expiry its response is checked against ([27777cf](https://github.com/IDFoundry/OID4VCgo/commit/27777cf96aadf3b2f9d6976573ed3eec3e270b91))
* **proximity:** accept a compressed EDeviceKey ([475715c](https://github.com/IDFoundry/OID4VCgo/commit/475715ca7eeb46e48989c2466bd56bd2a099d8c8))
* **proximity:** generate the NFC-only engagement key from crypto/rand ([3cb662d](https://github.com/IDFoundry/OID4VCgo/commit/3cb662d1cda1bf0f8ca9e25bcc5515a55da3a886))
* **proximity:** leave the NFC data-field limits out of the reader's Handover Request ([753c6f3](https://github.com/IDFoundry/OID4VCgo/commit/753c6f31a06339412d8ab7e32f82f9e7d0e973cb))
* **proximity:** select the NFC data application as ISO/IEC 18013-5 Table 8 has it ([905b016](https://github.com/IDFoundry/OID4VCgo/commit/905b016211c022dbaf8431270d7d19e0e388d073))
* **proximity:** take mdoc central client mode when a static handover offers both ([3e4315e](https://github.com/IDFoundry/OID4VCgo/commit/3e4315e80fb7b68304b165c0b6bcba05fe7f2a27))
* read Request Object, signed metadata and Key Attestation times as range-checked NumericDates ([adc1966](https://github.com/IDFoundry/OID4VCgo/commit/adc196613956ee1cf7cb8761dfec62278fabd280))
* refuse a small-order Ed25519 key when verifying JWS and COSE signatures ([9226ce0](https://github.com/IDFoundry/OID4VCgo/commit/9226ce04aa87e8c67248e70b2317d719bddc8113))
* **sdjwtvc:** refuse _sd_alg anywhere but the payload's top level ([b9f7e04](https://github.com/IDFoundry/OID4VCgo/commit/b9f7e04d8071b83ae2cdb18d352d771d024afd65))
* **statuslist:** bind a Status List Token's signer by default, and size tokens to match ([778cae4](https://github.com/IDFoundry/OID4VCgo/commit/778cae44eeff390b673ff8160d959ef5afa4bacb))
* **verifier:** describe a discarded presentation with fixed text ([22c7b9d](https://github.com/IDFoundry/OID4VCgo/commit/22c7b9df42adedc1ddd4f53e98e27d51bbba968e))
* **verifier:** discard the rest of a credential set option a failed presentation leaves incomplete ([d18eb94](https://github.com/IDFoundry/OID4VCgo/commit/d18eb94c18855ad95cb001dcb29e4346eaa30e94))
* **verifier:** find an SD-JWT VC's array index among the disclosed elements ([1bf2b70](https://github.com/IDFoundry/OID4VCgo/commit/1bf2b70d11cd7b6be32d447b71c8fd647ef42855))
* **verifier:** refuse a request for a format the Verifier doesn't verify or advertise ([c9b687a](https://github.com/IDFoundry/OID4VCgo/commit/c9b687a912bf2e288c5191f216febf1c9abca27d))
* **verifier:** require a sealing transaction store and a bounded lifetime in production ([caf2329](https://github.com/IDFoundry/OID4VCgo/commit/caf2329c17945133551de5fa94b361366cb4f136))
* **wallet:** finish sending a signed presentation when its context is cancelled ([ccbe7f5](https://github.com/IDFoundry/OID4VCgo/commit/ccbe7f5e59a6f29678155833a17b2beadb9fd62e))
* **walletflow:** clean a tx_code's description before it reaches the PIN prompt ([d3ae36b](https://github.com/IDFoundry/OID4VCgo/commit/d3ae36b2dcbaed7da740e163ea30018142cfffb1))
* **walletflow:** keep a refreshed or deferred credential the type the holder agreed to ([bf739ec](https://github.com/IDFoundry/OID4VCgo/commit/bf739ec238f0fc3a4bc2479d9a8fec6ebff7b37b))
* **walletflow:** never present a revoked copy while a valid one is left ([06544d6](https://github.com/IDFoundry/OID4VCgo/commit/06544d66b1bac1ae8d644fc1a7dbebca04de76e2))
* **wallet:** refuse a Verifier's redirect_uri to a Wallet invocation scheme ([22e760d](https://github.com/IDFoundry/OID4VCgo/commit/22e760d495b6d807bb30eee230274e9aa17643c6))

## [0.62.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.61.0...v0.62.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* **verifier:** TransactionsConfig.RequestURIBase or RedirectURI with userinfo (even a bare "@") or a non-ASCII host is refused by NewTransactions. Give an internationalized domain name as its xn-- A-label.
* **verifier:** a sealed verifier transaction record written by v0.61.0 or earlier no longer opens (sqlstore.ErrRecordFormat): a request in flight at the upgrade fails, and a completed one's result is lost. Upgrade with no request in flight, or accept those failing. Unsealed records are unaffected.
* **oid4vci:** a token request (code exchange, CIBA or refresh) whose authorization_details drop all of the grant's credential_identifiers is refused with invalid_authorization_details; keep some, or send no authorization_details. An openid_credential object with an empty credential_identifiers, locations or claims array, an empty location, a malformed claims path or a repeated claims path is refused.

### Bug Fixes

* name what an origin carries beyond its scheme, host and port ([80fd636](https://github.com/IDFoundry/OID4VCgo/commit/80fd63632708645f807b7a7290f36b0463ccaa9b))
* **oid4vci:** refuse narrowing that drops credential_identifiers, and malformed objects ([1790fe1](https://github.com/IDFoundry/OID4VCgo/commit/1790fe1cedd29a39727cfa2e35bc1bb67994a767))
* **verifier:** bind sealed transaction fields to who may read the result ([53c9dd2](https://github.com/IDFoundry/OID4VCgo/commit/53c9dd289bc392976fbfd1acb173d9270704e764))
* **verifier:** check request_uri_base and redirect_uri as endpoint URLs ([585c081](https://github.com/IDFoundry/OID4VCgo/commit/585c081833b307732bc84bf568ce8c56918b9a71))
* **walletflow:** make a revocation CheckStatus finds final ([97bd6e4](https://github.com/IDFoundry/OID4VCgo/commit/97bd6e4c0b887281f229aeba18f71ef306660049))

## [0.61.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.60.0...v0.61.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* TransactionsConfig.RequestURIBase with a query or a fragment, RedirectURI with a fragment, and an origin ending in a bare '?' or '#' are refused.
* **verifier:** verifier.AESGCMSealer refuses a key that's one byte repeated or all printable text. Generate 32 bytes with crypto/rand and decode an encoded key before passing it.
* **certchain:** a presented certificate chain (x5c or x5chain, from an issuer, wallet, verifier, attester or mdoc reader) with an RSA key over 4096 bits, or with an exponent other than 65537, is refused. Configured trust anchors aren't checked.
* **deps:** an issuer running fapigo/server beside issuer gets FAPIgo v0.69.0's behavioural changes: Wallet Attestation x5c RSA keys over 4096 bits or with e != 65537 are refused; IssueAccessToken and IssueRefreshToken refuse a TokenBinding or AttestedClient changed after the server returned it; pushed request parameters are bounded; a request_uri allows at most eight BeginAuthorization calls; a query or bare '#' in the issuer, endpoint or redirect URIs is refused; and fapigo/sqlstore refuses a SQLite file not in WAL mode. See UPGRADING.md.

### Bug Fixes

* **certchain:** refuse RSA keys over 4096 bits or with e != 65537 ([61fdd1e](https://github.com/IDFoundry/OID4VCgo/commit/61fdd1e68b8ecc0db2066b0c8838f874b2abea9a))
* **deps:** pin FAPIgo v0.69.0 and fapigo/sqlstore v0.4.0 ([ce226cf](https://github.com/IDFoundry/OID4VCgo/commit/ce226cfe67fefe23904e14e822349208de618a1e))
* refuse a bare '?' or '#' in origins and the verifier's URLs ([d20c9dc](https://github.com/IDFoundry/OID4VCgo/commit/d20c9dc6e9ca0843becec899f622b1f8617ee44b))
* **verifier:** refuse a weak AESGCMSealer key ([8ece9cd](https://github.com/IDFoundry/OID4VCgo/commit/8ece9cd5e048e531bb2d8bbcd9d22ddd191412b5))

## [0.60.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.59.0...v0.60.0) (2026-11-02)


### Features

* **walletflow:** check an mdoc's identifier list in CheckStatus ([24f61ff](https://github.com/IDFoundry/OID4VCgo/commit/24f61ff687643c3dacb5e307b42152836194545d))

## [0.59.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.58.0...v0.59.0) (2026-11-01)


### Features

* **issuer:** let a ProofBindingKeyResolver say a key's trust is undecided ([068f51c](https://github.com/IDFoundry/OID4VCgo/commit/068f51ca5b41e81e8594f5f2640ce1767a70114a))


### Bug Fixes

* **issuer:** name VerifiedPreAuthorizedCode in the production pre-authorized code error ([2ca4819](https://github.com/IDFoundry/OID4VCgo/commit/2ca4819b9b094c599ab7adddcd4101157a48ac42))
* **oid4vci:** refuse narrowing that drops locations or claims ([835fb89](https://github.com/IDFoundry/OID4VCgo/commit/835fb893fc1907abd9c235f898001508a89cfe61))
* **sqlstore:** check a pre-authorized code's tx_code_hash column against its sealed record ([65e68e0](https://github.com/IDFoundry/OID4VCgo/commit/65e68e07ed410ffbdbc3dc7df17ca296eb60c4f6))
* **sqlstore:** leave expired wallet authorizations to walletflow in Sweep ([f4afca7](https://github.com/IDFoundry/OID4VCgo/commit/f4afca70f94cd664eabc5cfeab18055fb3d93cbd))
* **storage:** copy a pre-authorized code's configuration IDs on Issue ([4424cf5](https://github.com/IDFoundry/OID4VCgo/commit/4424cf5173b3362bab85959f39a3b09cdb12fb5f))
* **verifier:** refuse a plaintext result in a sealed transaction record ([a5506c4](https://github.com/IDFoundry/OID4VCgo/commit/a5506c42e64e516e0c0f0ad29ab8123da0b8450e))

## [0.58.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.57.1...v0.58.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **deps:** an issuer whose Authorization Server verifies Wallet Attestations with server.X5CAttesterChain now refuses, with invalid_client, an attestation signed by a certificate listing (or chaining only through a CA restricted to) the ISO/IEC 18013-5 mDL JWS or VICAL signer, ISO/IEC TS 23220-4 mdoc document signer or reader, RFC 9336 document signing, or RFC 6187 SSH extended key usage; issue attesters a dedicated certificate. It also refuses an x5c carrying a re-issued or cross-signed copy of a trust anchor (same subject and public key): send the signing certificate and its intermediates only. A deployment running fapigo/sqlstore v0.2.0 with a Sealer upgrades every instance at once, since v0.2.0 can't open records v0.3.0 seals, then runs SealRecords once.

### Bug Fixes

* **deps:** pin FAPIgo v0.68.0 and fapigo/sqlstore v0.3.0 ([de45f51](https://github.com/IDFoundry/OID4VCgo/commit/de45f51555d997be0d9980772b101588d358cf50))

## [0.57.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.57.0...v0.57.1) (2026-10-31)


### Bug Fixes

* **deps:** pin FAPIgo v0.67.2 ([ab6edc0](https://github.com/IDFoundry/OID4VCgo/commit/ab6edc09a9b7278d35d44d3ec679373c24b2e704))

## [0.57.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.56.0...v0.57.0) (2026-10-30)


### ⚠ BREAKING CHANGES

* **issuer:** issuer.ExchangePreAuthorizedCodeRequest loses DPoPProof and TokenEndpoint: under AnonymousPreAuthorizedCode, set its Verified field to the DPoPThumbprint and NextDPoPNonce that fapigo/server's VerifyTokenRequestDPoP returns, and refuse a request that authenticates a client first. Removed: issuer.Dependencies.DPoPReplay and DPoPNonces, issuer.Limits.MaxDPoPProofAge, MaxDPoPClockSkew and DPoPNonceLifetime, issuer.MaxProductionDPoPProofAge, issuer.DPoPReplayChecker, DPoPNonceStore, DPoPNonceIssuance, DPoPNonceLookup, DPoPNonceRecord, NoDPoPNonces, ErrDPoPNonceUnknown, ErrorUseDPoPNonce, ErrorInvalidDPoPProof and Error.Nonce, storage.DPoPReplayChecker and DPoPNonceStore, and issuertest.TestDPoPNonceStoreContract and TestDPoPReplayCheckerContract. Configure DPoP proof age, clock skew, replay and nonces on fapigo/server instead. See UPGRADING.md.
* **deps:** X5CAttesterChain refuses, with invalid_client, a Wallet Attestation whose signing certificate (or a CA on its only path to the anchor) lists another role's extended key usage, such as TLS server or client, OCSP or code signing, or the ISO/IEC 18013-5 mdoc reader or document signer roles; set LeafPolicy to opt out or to add a Wallet Provider requirement. It also refuses an attestation whose x5c carries the trust anchor or another self-signed certificate below the leaf: wallets send the signing certificate and intermediates only. Under AssuranceProduction with attestation-based client authentication, server.New refuses Limits.MaxClientAttestationPoPAge above 5 minutes (haip's 60 s is within it). See FAPIgo's UPGRADING.md, v0.66.0.
* **mobile:** NewProximityReader is invalid_input for a configuration that leaves the issuer or status role out of both revocation and no_revocation_check, or sets issuer_roots without any_issuer_for_any_type, unless it sets "development": true. Drop "production": true from reader configurations; make the decisions, or set development in a development or test reader.
* **verifier:** VerifyResponse, and Transactions through it, refuse a presentation disclosing a selectively disclosable SD-JWT VC claim or an mdoc data element its Credential Query doesn't name, as ReasonUnrequestedClaims. Wallets that minimise their disclosures, as OpenID4VP requires, are unaffected; set VerifyResponseRequest.AllowUnrequestedClaims to accept one that doesn't.
* **verifier:** Begin and BeginDCAPI refuse a TransactionStore that doesn't give back a created transaction's ID, KeyID, State, Nonce, ResponseDecryptionKey, RequestObject, Origin, Owner, BrowserBindingHash, SameDevice or Status as saved, or moves ExpiresAt or RetainUntil by a second or more; verifiertest.TestTransactionStoreContract fails a store that changes any field, a result's claim types included. Encode transactions with verifier.TransactionCodec.
* **proximity:** NewReaderSession, NewNFCReaderSession, NewNFCDataReaderSession, NewNFCNegotiatedReaderSession and NewNFCNegotiatedDataReaderSession refuse options without WithAssurance and a non-nil WithIssuerRevocation; under AssuranceProduction they also require an issuer authorization and a status decision. ReaderSession.Verify takes a context.Context as its first argument. See UPGRADING.md.
* **mobile:** ABIVersion is 13. A CredentialStore passed to NewWallet must implement CompareAndSwap, atomically across processes, with Put and Delete holding the same exclusion. The Swift and Kotlin wrappers refuse a framework of another ABI version.
* **walletflow:** AuthorizationStore gains ConsumeAuthorization, CredentialStore gains Update and GrantStore gains UpdateGrant, each of which must be atomic across every Wallet sharing the store. Stores must persist the new CredentialCopy.Reservation and RefreshGrant.Redemption and RedemptionExpiresAt fields. RefreshCredential can return ErrRefreshInProgress. See UPGRADING.md.
* **issuer:** a custom issuer.DeferredTransactionStore must persist DeferredTransactionRecord.ProofKeyHeaders, and an issuer issuing a deferred transaction whose proof keys came through ProofBindingKeys needs ProofBindingKeys configured, or the transaction is denied.
* **haip:** haip.ValidateIssuerConfig takes the issuer's Dependencies as a second argument, and refuses proof types without ES256 and a nil PreAuthorizedCodeClientAuthentication when deps.PreAuthorizedCodes is set. Prefer setting issuer.Config.Profile to haip.IssuerProfile{} over calling it.
* **issuer:** under AssuranceProduction, issuer.New refuses a Dependencies.Clock other than nil or one declaring issuer.ClockAssurance; issuer.ClockFunc(time.Now) is refused there, so leave the Clock nil.
* **issuer:** under AssuranceProduction, issuer.New refuses a Limits.MaxProofAge over 5 minutes when Endpoints.Nonce is unset.
* **verifier:** under AssuranceProduction, NewTransactions, VerifyResponse and mdocdcapi.VerifyResponse refuse a configuration whose status decision is only an Accept: set Status (a verifier.StatusPolicy) or NoStatusCheck. Status needs a HardenedForProduction Fetcher and Options.Revocation set there (certrevocation.NoCheck{} to decline), and Status with NoStatusCheck is refused at every level. Move RequireValidStatus(checker) out of Accept into Status: &verifier.StatusPolicy{Checker: checker}; see UPGRADING.md.
* **verifier:** VerifiedCredential.StatusListRef returns an error for an mdoc status naming no known mechanism, so RequireValidStatus refuses such an mdoc, and RequireStatusReference refuses a credential in either format whose status names no known mechanism or is malformed. Accept credentials using a status mechanism this library doesn't know only with NoStatusCheck and a check of your own.
* **issuer:** PreAuthorizedCodeRecord, DeferredTransactionRecord, NotificationRecord, NonceIssuance, NonceConsumption and NonceRecord gain Owner, which a custom store must persist; NonceStore.Consume retires only a nonce whose Owner matches the consumption's, returning issuer.ErrNonceUnknown for another's. Under production, records without an Owner, including those saved before the upgrade, are refused, and a store that drops Owner is refused when the record is saved. A deferred transaction a deployment creates in the store itself sets Owner to the serving issuer's Config.Issuer.
* **issuer:** PreAuthorizedCodeRecord.TxCode is now TxCodeHash, and a PreAuthorizedCodeStore receives hashes of the code and Transaction Code instead of the values; a custom store keeps and compares them as opaque strings. Codes issued before the upgrade stop working: let them expire, or issue new offers. Call Issuer.IssuePreAuthorizedCode instead of PreAuthorizedCodeStore.Issue to store a code yourself; under production, use CreatePreAuthorizedOffer.
* **issuer:** a custom NonceStore, PreAuthorizedCodeStore, DeferredTransactionStore or NotificationStore must return an error wrapping issuer.ErrNonceUnknown, issuer.ErrPreAuthorizedCodeUnknown, issuer.ErrDeferredTransactionUnknown or issuer.ErrNotificationIDUnknown for a record it never had or that is already consumed or invalidated. Any other error now fails the request with a 500 instead of a 400. Run the issuertest contracts against the store.
* **registration:** registration.Registrars.Verify refuses a nil Revocation, and with LeafPolicy unset refuses registrar certificates whose key usage denotes another role (registration.AnyRegistrarLeaf accepts every chain-verified leaf). registration.Verify and VerifyWithPolicy are deprecated. See UPGRADING.md.
* **mdoc:** mdoc.DefaultDocumentSignerPolicy, the default document signer check of verifier.X5ChainIssuerKeyResolver, the proximity reader and a wallet receiving mdocs, refuses a document signer certificate without the mDL document signer extended key usage. Set the policy to mdoc.LenientDocumentSignerPolicy to keep accepting one without an extended key usage. See UPGRADING.md.
* **issuer:** X5CAttestationVerifier and X5CProofBindingKeyResolver refuse signing certificates whose key usage denotes another role unless LeafPolicy says otherwise (issuer.AnyAttestationLeaf accepts every chain-verified leaf). Under AssuranceProduction, issuer.New refuses an X5CAttestationVerifier left at AttestationIssuerUnbound without SingleWalletProvider. See UPGRADING.md.
* **proximity:** a proximity or Digital Credentials API mdoc request naming an identifier with a line or paragraph separator or a format character is refused as invalid. Error text from a remote party has separators made spaces and format characters dropped.
* **mdoc:** mdoc.Verify refuses an MSO whose validityInfo lacks signed, validFrom or validUntil, or whose validUntil isn't later than validFrom. mdoc.Issue refuses to produce an IssuerAuth over 64 KiB: lower Claims.Decoys if it does. A COSE_Sign1 or COSE_Mac0 naming one header label in both buckets is refused.
* **jose:** a JWS, JWE, JWK or SD-JWT Disclosure holding a line break, padding or any other byte outside the base64url alphabet is refused, and so is JSON that isn't UTF-8 or escapes an unpaired surrogate. Producers that follow RFC 7515 and RFC 8259 emit neither.
* **certrevocation:** NewRefresher refuses RefresherConfig.Issuers holding two certificates with the same subject name but different public keys. Set AllowSameNameIssuers for a CA that re-keyed and still publishes CRLs under its old key, binding each URL with URLIssuers, or remove the certificate that doesn't belong. See UPGRADING.md.
* **certrevocation:** a verified path ending at an intermediate CA among the trust anchors is now checked against its own CA's CRL, which needs that CA's certificate in CRLs.Issuers (Refresher.Checker() sets the Refresher's Issuers; crl_issuers on mobile) and a current CRL from it, or the path is refused with ErrNoCurrentCRL. Load only self-signed roots as trust anchors where revocation is checked. See UPGRADING.md.

### Features

* **haip:** run HAIP's issuer checks in issuer.New through Config.Profile ([4ce3a5f](https://github.com/IDFoundry/OID4VCgo/commit/4ce3a5f841bf11f7b4b8fb9d5766edd12ba2a0c7))
* **issuer:** store pre-authorized codes and Transaction Codes as hashes ([41cfc56](https://github.com/IDFoundry/OID4VCgo/commit/41cfc56810385ce37088f51985782d0442db548f))
* **mobile:** add CredentialStore.CompareAndSwap for cross-process atomicity (ABI 13) ([dce6f0d](https://github.com/IDFoundry/OID4VCgo/commit/dce6f0d0ea4794bcdaf414217adbc0177dd9b84c))
* **mobile:** make the proximity reader production by default ([7d5671e](https://github.com/IDFoundry/OID4VCgo/commit/7d5671ead0d008810d55c4770c83246ed797c8e8))
* **oid4vci:** an openid_credential RAR definition refusing client-chosen credential_identifiers ([0d59c60](https://github.com/IDFoundry/OID4VCgo/commit/0d59c60c1f8054466b6920ddb48d8b6eba86a512))
* **proximity:** give the reader a Verifier's production decisions ([1c3d65b](https://github.com/IDFoundry/OID4VCgo/commit/1c3d65b076ed4357899318f417217279a7472ec4))
* **verifier:** a dedicated Status decision, run before Accept ([38d304b](https://github.com/IDFoundry/OID4VCgo/commit/38d304b8217c81b4b08363926441005029272fdc))
* **verifier:** add a Transaction codec and ForgetResultOnRead ([2a5e84e](https://github.com/IDFoundry/OID4VCgo/commit/2a5e84e31bf909e112b37c534cb2cd9ca49256a5))
* **walletflow:** make store read-modify-writes atomic across wallets ([3923e78](https://github.com/IDFoundry/OID4VCgo/commit/3923e786e37c234e5491ffd72e4f7dceb20e67e0))


### Bug Fixes

* **certrevocation:** check a trust anchor that isn't self-signed ([c378827](https://github.com/IDFoundry/OID4VCgo/commit/c378827107dc6e69cb0159e32d9bb2f8a5a11516))
* **certrevocation:** key Refresher rollback floors by issuer name and key ([268a707](https://github.com/IDFoundry/OID4VCgo/commit/268a70757aa73814de7dde52d07820dd7f35500e))
* **deps:** pin FAPIgo v0.66.0 ([f7073ef](https://github.com/IDFoundry/OID4VCgo/commit/f7073efacc29fb844ba5ea29e8b91216286dd488))
* **deps:** pin FAPIgo v0.67.0 ([537ab6f](https://github.com/IDFoundry/OID4VCgo/commit/537ab6fef91755a61ba5b06cc405fb3add0c475a))
* **issuer:** answer issuer store outages as server errors ([52b9ef5](https://github.com/IDFoundry/OID4VCgo/commit/52b9ef56fad608d1fd54554d1a9f8bb815997832))
* **issuer:** bound key proof ages under production ([e8708c3](https://github.com/IDFoundry/OID4VCgo/commit/e8708c31b08fc5bea8ddcecded7c70e3dfe7a5a1))
* **issuer:** keep the records of issuers sharing a store apart ([2dcdbe3](https://github.com/IDFoundry/OID4VCgo/commit/2dcdbe320455ef33269f57be82b64256506092ab))
* **issuer:** make the Clock optional and refuse a custom one under production ([bf681b8](https://github.com/IDFoundry/OID4VCgo/commit/bf681b8d0c098cdbd6d82c3bb22776f42ea7a11a))
* **issuer:** re-check x5c- and kid-conveyed proof keys at deferred issuance ([7991971](https://github.com/IDFoundry/OID4VCgo/commit/7991971b1612c48c6719fced268198e00afe1a5b))
* **issuer:** refuse other roles' certificates as key attestation signers ([b8e060a](https://github.com/IDFoundry/OID4VCgo/commit/b8e060ac4b242c8c5fd13cc34d6666241c4fb389))
* **issuer:** report every configuration problem from issuer.New ([befe7a2](https://github.com/IDFoundry/OID4VCgo/commit/befe7a23bd4ed1bd7c1578f93746e323663ce781))
* **issuer:** verify anonymous pre-authorized DPoP proofs with fapigo/server ([0e2dc68](https://github.com/IDFoundry/OID4VCgo/commit/0e2dc68700ffa8f96e66a0ec69e12943b45852ca))
* **jose:** refuse non-alphabet base64url bytes and non-UTF-8 JSON ([dc0994c](https://github.com/IDFoundry/OID4VCgo/commit/dc0994cc57f8d6daceb94e9b21cd8a883ddc5646))
* **mdoc:** refuse incomplete validityInfo, oversized IssuerAuth and split COSE headers ([9f06d8d](https://github.com/IDFoundry/OID4VCgo/commit/9f06d8d00f810b72ae048063e6a1dd3d49fb2f2a))
* **mdoc:** require the mDL document signer extended key usage ([f5a4087](https://github.com/IDFoundry/OID4VCgo/commit/f5a4087554e982fd43d4de6545a36f65ae4f63a5))
* **oid4vci:** refuse credential_identifiers a token request adds to its grant ([b9eac42](https://github.com/IDFoundry/OID4VCgo/commit/b9eac4284d323ad5f1d4647e816ce12adf54cd51))
* **proximity:** refuse separators and format characters in requested identifiers ([0cb09ee](https://github.com/IDFoundry/OID4VCgo/commit/0cb09ee2e62f35d07d821127281c48a2645816d0))
* **registration:** require a revocation choice and a default registrar leaf policy ([b8bab05](https://github.com/IDFoundry/OID4VCgo/commit/b8bab05a70bba1d07520c2a72ac4c6560a0d4120))
* **statuslist:** say an INVALID status means revoked ([84c3b05](https://github.com/IDFoundry/OID4VCgo/commit/84c3b050307b774fdf159f3b6619bf1a75ad231b))
* **verifier:** refuse a credential status naming no known mechanism ([3ce141e](https://github.com/IDFoundry/OID4VCgo/commit/3ce141efee3611676632e9cc0ea6ac960978743d))
* **verifier:** refuse a transaction store that loses any field ([7826cdf](https://github.com/IDFoundry/OID4VCgo/commit/7826cdfdf97659962433607298427e15ec6a301e))
* **verifier:** refuse presentations disclosing unrequested claims ([6219a3b](https://github.com/IDFoundry/OID4VCgo/commit/6219a3b6e3e92d2dd7acdf23e691b552085ceea6))
* **walletflow:** show a status naming no known mechanism as unknown ([d8c29d5](https://github.com/IDFoundry/OID4VCgo/commit/d8c29d56ad67ceaed7d0581ba78ac899c8411ef2))
* **walletflow:** stop a proximity response once Terminate is called ([e751e1e](https://github.com/IDFoundry/OID4VCgo/commit/e751e1e011e8fdf7dba5c666a4c516fae09f39c2))

## [0.56.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.55.0...v0.56.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* **issuer:** issuer.DPoPNonceStore's Consume method is now Lookup, and issuer.DPoPNonceConsumption is now issuer.DPoPNonceLookup. Lookup must leave the record in place, so every lookup of an issued nonce succeeds until it expires; drop records only after their ExpiresAt. Return an error wrapping issuer.ErrDPoPNonceUnknown for an unknown nonce: any other error now fails the request with a 500 rather than a use_dpop_nonce challenge. Run issuertest.TestDPoPNonceStoreContract against your store. Under issuer.AssuranceProduction, an issuer that sets Dependencies.PreAuthorizedCodes without issuer.VerifiedPreAuthorizedCode must set Dependencies.DPoPNonces to a durable store (declaring StoreCapabilities{Durable: true}) with a Limits.DPoPNonceLifetime of at most 15 minutes, or to issuer.NoDPoPNonces{} to keep accepting proofs without a nonce.
* **deps:** resource.NewVerifier and serverresource.NewVerifier require ResourceURLs, and VerifyRequestFromHTTP takes only the request. Under production, the server and the resource verifier each need a DPoP nonce store (or NoDPoPNonces{}), a Clock reading the system time, and lifetimes within FAPIgo's production bounds; server Limits need MaxAccessTokenClaimsBytes. Pre-authorized code refresh tokens issued before this release are refused with invalid_grant, and the wallet receives a new code. RSA keys must use the exponent 65537, and one a wallet or Wallet Provider supplies is at most 4096 bits. Outside Development, walletflow.New refuses a Dependencies.Clock when the wallet receives credentials. See UPGRADING.md and FAPIgo's UPGRADING.md.

### Features

* **statuslist:** let a Publisher choose its form when Accept names neither ([b7c71ae](https://github.com/IDFoundry/OID4VCgo/commit/b7c71aedc7f53ef3206f463a224db009d0f691d8))


### Bug Fixes

* **deps:** pin FAPIgo v0.65.1 ([63d55f7](https://github.com/IDFoundry/OID4VCgo/commit/63d55f7a14255a1e7a381365b1c9dcf052e130d2))
* **issuer:** keep DPoP nonces valid for a time window ([b80049c](https://github.com/IDFoundry/OID4VCgo/commit/b80049c86e1dbe6c4db34ddce1b578b11bc8a4c0))
* **statuslist:** read every Accept line, and refuse an unknown DefaultForm ([de839a4](https://github.com/IDFoundry/OID4VCgo/commit/de839a43220260993921e80e1ce0340e6c96e302))

## [0.55.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.54.0...v0.55.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **walletflow:** outside Development, set a revocation Checker for each trust role a walletflow.Config uses: IssuerRevocation and StatusRevocation with IssuerRoots or the mdoc roots, IssuerMetadataRevocation with IssuerMetadataRoots, RegistrarRevocation with RegistrarRoots, MdocReaderRevocation with MdocReaderRoots, and Revocation on a wallet.X5CVerifierRoots VerifierTrust. Use a certrevocation.Refresher's Checker(), your own Checker, or certrevocation.NoCheck{} to keep checking nothing. wallet.New under AssuranceProduction requires the same of IssuerMetadataRevocation and X5CVerifierRoots.Revocation. In the mobile libraries, outside development, name each role whose roots are set in "revocation" or in the new "no_revocation_check" (noRevocationCheck in Swift and Kotlin).
* **walletflow:** walletflow.Wallet.CheckStatus records StatusUnknown ("unknown") for an mdoc naming an identifier list, where it used to return the credential with no status: treat it as not known, like a status never checked. The Swift and Kotlin CredentialStatus.Value gain an unknown case: add it to exhaustive switch and when expressions.
* **walletflow:** walletflow.New, and mobile NewWallet (as invalid_input), refuse a Config.RedirectURI / redirect_uri that isn't a private-use scheme in reverse.domain:/path form (com.example.wallet:/callback), loopback http, or in Development https, or that carries a fragment or credentials, even in Development and for a wallet that doesn't receive credentials. Such a wallet could never complete an authenticated issuance; register and configure a redirect URI of that form instead.
* **statuslist:** statuslist.Checker.Check and RequireValid with cwt true refuse a Status List Token without exp or with an unprotected x5chain. A list issued for mdocs must carry both; to check a CWT Status List Token outside ISO/IEC 18013-5, fetch it with Fetcher and call statuslist.CheckCWTX5Chain with the options it needs.
* **identifierlist:** identifierlist.Check and Checker.Check refuse a reference with no Certificate when documentSignerPath is empty. Pass the MSO's IssuerAuth x5chain as verified (VerifiedCredential's IssuerChain, parsed), or, where every CA under the roots may decide every MSO's revocation, set VerifyOptions.UnboundSigner to identifierlist.AnyListSigner or to a policy of your own.
* **issuer:** under issuer.AssuranceProduction, set Revocation on every issuer.X5CAttestationVerifier and issuer.X5CProofBindingKeyResolver in Dependencies: certrevocation.CRLs, such as the one a certrevocation.Refresher's Checker method returns, your own certrevocation.Checker, or certrevocation.NoCheck{} to keep accepting certificates without a revocation check.
* **verifier:** under AssuranceProduction on Linux and other Unix systems, issuer roots built by adding certificates to x509.SystemCertPool() are refused. Build the pool from the credential issuers' own CAs (x509.NewCertPool plus AddCert), not from the system pool.
* **verifier:** X5CIssuerKeyResolver without a LeafPolicy refuses an issuer certificate carrying the mdoc reader authentication extended key usage, or chaining only through intermediates restricted to other roles' purposes. Issue SD-JWT VC issuers their own certificates, or set LeafPolicy (verifier.AnyIssuerLeaf accepts every chain-verified leaf).
* **verifier:** a TransactionStore must persist Transaction.Owner, or Begin and BeginDCAPI fail. Under AssuranceProduction, transactions saved before Owner was recorded can no longer be read: let pending ones expire (TransactionsConfig.Lifetime) before upgrading.
* **mdocdcapi:** BuildRequest refuses an Origin that isn't https or loopback http once normalized, and VerifyResponse refuses a non-loopback http Pending.Origin even under AssuranceDevelopment, or a VerifyParams.Origins entry that isn't an origin. Serve development pages over https or from localhost, and list origins as
* **verifier:** under AssuranceProduction, a TransactionsConfig used for the Digital Credentials API alone (no RequestURIBase) must set Origins, or NewTransactions fails; set them to the origins of the pages that call navigator.credentials.get.
* **deps:** an Authorization Server built on fapigo/server with X5CAttesterChain must set its Revocation at every assurance level, to server.ClientCertificateCRLs for the Wallet Provider CAs' CRLs or to server.NoClientCertificateRevocationCheck{}. Under AssuranceProduction with attestation-based client authentication, Dependencies.ClientAttestationStatus is required: a checker of the attestation's status claim, or server.NoClientAttestationStatusCheck{}. A custom ClientCertificateRevocation must wrap server.ErrCertificateRevoked for a revoked certificate; any other error now answers server_error (500) instead of invalid_client. See FAPIgo's UPGRADING.md, v0.62.0.
* **verifier:** RequireValidStatus refuses a credential with a status reference whose issuer it can't identify: one verified by a custom issuer key resolver that reports no issuer chain, with no iss (SD-JWT VC) or no MSO status Certificate (mdoc). Report the chain (SDJWTVCIssuerChainResolver, MdocIssuerChainResolver), or use RequireValidStatusFrom with a StatusIssuerPolicy, AnyStatusListSigner where every signer under the checker's roots may decide every credential's status. A non-object SD-JWT VC status claim is now an error.
* **verifier:** an SD-JWT VC whose issuer certificate lists only serverAuth, clientAuth, codeSigning, emailProtection, timeStamping or IPsec extended key usages, or lists OCSPSigning at all, is now refused when X5CIssuerKeyResolver.LeafPolicy is unset. Issue issuer certificates without those, or set LeafPolicy to accept the ones yours carry. Under AssuranceProduction, issuer roots must be the issuers' own CAs, not x509.SystemCertPool.
* **verifier:** under AssuranceProduction, set TransactionsConfig.Origins to use BeginDCAPI, and mdocdcapi.VerifyParams.Origins to verify an org-iso-mdoc response, each to the serialized origins of the pages that make Digital Credentials API requests. mdocdcapi.VerifyResponse refuses an http origin outside AssuranceDevelopment.
* **verifier:** a TransactionStore must persist the new Transaction.Owner field; verifiertest's contract now checks it. Transactions instances that share a store and were meant to handle each other's requests must now have the same client_id, response_uri and RequestURIBase, or set the same TransactionsConfig.Scope. Instances sharing all three but applying different policies set a distinct Scope each.
* **certrevocation:** a deployment that pins a leaf certificate, rather than a CA, as a trust anchor and checks it with certrevocation.CRLs now has it refused with ErrNoCurrentCRL unless the issuing CA's certificate is in CRLs.Issuers and a current CRL from that CA is held. Add the CA certificate to CRLs.Issuers, or to the Refresher's Issuers when using Refresher.Checker.
* **issuer:** an AttestationStatusChecker that should deny a pending deferred transaction for a revoked or suspended key attestation must wrap issuer.ErrKeyAttestationRevoked in its error; any other error now leaves the transaction pending (ErrDeferredAttestationStatusUnknown) instead of denying it. Under AssuranceProduction, issuer.New refuses a Limits.NonceLifetime over an hour. haip.ValidateIssuerConfig refuses a scope shared by configurations requiring different key attestations.
* **walletflow:** outside Development, walletflow.New and the mobile NewWallet refuse a RedirectURI that is https, or http to anything but 127.0.0.1 or [::1]. Register and use a private-use URI scheme redirect, such as com.example.wallet:/callback. The mobile libraries report a missing issuer_roots, redirect_uri, verifier_roots or HAIP provider as invalid_input rather than protocol.
* **issuer:** under AssuranceProduction, issuer.New refuses a Credential Configuration whose ProofTypesSupported includes the attestation proof type unless Config.AllowAttestationProofType is set. Take jwt proofs with a key attestation in their key_attestation header instead (haip.RecommendedJWTKeyAttestationProofType), or set the field to keep the attestation proof type. haip.RecommendedIssuerConfig no longer includes the attestation proof type or a jwt proof type without a key attestation. SD-JWT VCs whose Prepare sets no Iss now carry iss set to Config.Issuer.
* **statuslist:** a Status List Token whose ttl is 0 or negative, or whose exp isn't after its iat, is now refused, and a negative VerifyOptions.MaxAge is an error instead of silently turning off freshness checks. verifier.RequireValidStatus, walletflow.Wallet.CheckStatus and the mobile ProximityReader refuse an mdoc's status list that has no exp or carries its x5chain outside the protected header (ISO/IEC 18013-5 §12.3.6.3); set statuslist.VerifyOptions.RequireExp and X5ChainProtectedOnly to apply the same rules elsewhere. mdoc.Issue refuses an IdentifierList reference with no ID or URI, or whose Certificate isn't an X.509 certificate.

### Features

* **identifierlist:** issue and check ISO/IEC 18013-5 identifier lists ([4e48799](https://github.com/IDFoundry/OID4VCgo/commit/4e48799a2d2783a0969ff18b0d6847e7cc30763b))


### Bug Fixes

* **certrevocation:** bind Refresher URLs to issuers and keep a rollback floor ([84fd8d1](https://github.com/IDFoundry/OID4VCgo/commit/84fd8d1a0aaf5ca1c1d95dc5e61fc2e7fdaad91b))
* **certrevocation:** check a pinned leaf against its CA's CRL ([1a5821c](https://github.com/IDFoundry/OID4VCgo/commit/1a5821c9cb33f269b4d220696aca6cec41f995a8))
* **certrevocation:** hand OnAccept lists in the order they were accepted ([7d9e022](https://github.com/IDFoundry/OID4VCgo/commit/7d9e0227b7607ab0b0a291ebc92f71ea9e860304))
* **certrevocation:** refuse unknown critical CRL extensions, allow clock skew ([af1717b](https://github.com/IDFoundry/OID4VCgo/commit/af1717bb97d1c1f1cdaf2913b4f8dd715c842dc0))
* **dcql:** match values of every Go numeric kind ([8ad8ee3](https://github.com/IDFoundry/OID4VCgo/commit/8ad8ee316d52dd3790859689cf15c4339f77da7e))
* **deps:** pin FAPIgo v0.62.0 ([76ae9c3](https://github.com/IDFoundry/OID4VCgo/commit/76ae9c3596317fbc6147026993592a7aafe6d0b0))
* **haip:** compare key attestation requirements as sets ([4acb090](https://github.com/IDFoundry/OID4VCgo/commit/4acb09047189cfa9037ac0d83c74fb518259d885))
* **identifierlist:** read a large identifier list without decoding it twice ([91f86d0](https://github.com/IDFoundry/OID4VCgo/commit/91f86d0deb5fa9c467ed1e5364ef3c6d04d658ad))
* **identifierlist:** refuse a list signer nothing binds to the mdoc's issuer ([8f1308a](https://github.com/IDFoundry/OID4VCgo/commit/8f1308a299261f36b90bcc346b80809553c5d99b))
* **issuer:** keep a deferral pending when its attestation status is unknown ([cbbc6a3](https://github.com/IDFoundry/OID4VCgo/commit/cbbc6a34149b47619d6e09c8f28636525800b5eb))
* **issuer:** refuse relayable key attestations and name the issuer in iss ([4376fa0](https://github.com/IDFoundry/OID4VCgo/commit/4376fa09e05b1bd6f083c1a8e13e29dfb561e3cb))
* **issuer:** require a revocation choice for x5c trust under AssuranceProduction ([976f69c](https://github.com/IDFoundry/OID4VCgo/commit/976f69c52fba1f693cfc8f4157e2ea7bcc6939e0))
* **issuer:** tell an undecided key attestation check from an invalid one ([654e3c4](https://github.com/IDFoundry/OID4VCgo/commit/654e3c4e705f7faa58ab663b14ef2b91bb865be9))
* **mdocdcapi:** normalize and validate the Verifier's origins ([5464a71](https://github.com/IDFoundry/OID4VCgo/commit/5464a716aacaf818d769608a843141f2a802128f))
* refuse a status or identifier list token whose exp isn't after its iat ([312f5b4](https://github.com/IDFoundry/OID4VCgo/commit/312f5b4d6ec3909b34821a207f72a3ef94cb3167))
* say so when a list signer's ECDSA key isn't on P-256 ([2d8edfb](https://github.com/IDFoundry/OID4VCgo/commit/2d8edfb1fa86e70156eca2cc9835d4cd90a43322))
* **sdjwtvc:** refuse reserved names inside opaque claim values ([2deff38](https://github.com/IDFoundry/OID4VCgo/commit/2deff38ba87a74ab003a9b491abbca3ee09ceb7b))
* **statuslist,identifierlist:** align revocation list verification with the specs ([1a8cf30](https://github.com/IDFoundry/OID4VCgo/commit/1a8cf306b51fe42f95215dde1404ec910ca93d7d))
* **statuslist:** check a Checker's CWT Status List Token as an mdoc's ([9542915](https://github.com/IDFoundry/OID4VCgo/commit/9542915350da125c1fa13677060336ceaba4f722))
* **verifier:** detect issuer roots built from the system root pool ([30a9c11](https://github.com/IDFoundry/OID4VCgo/commit/30a9c11af0e2e27c2c56403e00da73d65e2bfc13))
* **verifier:** hold Digital Credentials API origins to an allow-list ([474587b](https://github.com/IDFoundry/OID4VCgo/commit/474587bba78c5875748d76ef6e8bad5ec654dd88))
* **verifier:** normalize BeginDCAPI's origin and require Origins up front ([91740c2](https://github.com/IDFoundry/OID4VCgo/commit/91740c2c397f702c5ead1e194daadd6774728c6e))
* **verifier:** refuse a status check whose list signer can't be bound ([e79839a](https://github.com/IDFoundry/OID4VCgo/commit/e79839ac1a7e5049daf36885fe4d43b6c68c4f80))
* **verifier:** refuse a transaction store that drops Owner ([8f34374](https://github.com/IDFoundry/OID4VCgo/commit/8f3437400a33e46ff3f450239f90ee2e2c729971))
* **verifier:** refuse mdoc reader certificates as SD-JWT VC issuers ([4ac3376](https://github.com/IDFoundry/OID4VCgo/commit/4ac337694a538b3840ad6454d2c8e0c38b2c7359))
* **verifier:** refuse other roles' certificates as SD-JWT VC issuers by default ([5ee7441](https://github.com/IDFoundry/OID4VCgo/commit/5ee744104a620e5bac9b2068303567c66119e79d))
* **verifier:** scope each transaction to the Transactions that created it ([a98a39b](https://github.com/IDFoundry/OID4VCgo/commit/a98a39bd322a13cbd5be99fa6f59ebfd0333c907))
* **walletflow,mobile:** check an mdoc's status list as ISO/IEC 18013-5 §12.3.6.3 says ([7ef6916](https://github.com/IDFoundry/OID4VCgo/commit/7ef6916ca9d1dbc5a0146faf95981b595fb75881))
* **walletflow:** count a shared mdoc identifier list entry as correlating copies ([7b2e8b9](https://github.com/IDFoundry/OID4VCgo/commit/7b2e8b9703b0a94f930d1d20d749ef7f8fa72d79))
* **walletflow:** refuse a malformed redirect URI at New ([43325e5](https://github.com/IDFoundry/OID4VCgo/commit/43325e56d829e54e4ad1225711cc87eede1cee52))
* **walletflow:** refuse redirect URIs a resumed issuance can't complete ([c866f58](https://github.com/IDFoundry/OID4VCgo/commit/c866f58c21346ad447cd9692d363ed530ab96102))
* **walletflow:** report an mdoc naming an identifier list as status unknown ([e559043](https://github.com/IDFoundry/OID4VCgo/commit/e559043287823c7d80d33f6fd262278ecbce23f2))
* **walletflow:** require an explicit revocation choice for each trust role in use ([8933dab](https://github.com/IDFoundry/OID4VCgo/commit/8933dab0ff5fc9634ad4138f27dc3f69e9d33ccf))

## [0.54.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.53.0...v0.54.0) (2026-10-26)


### ⚠ BREAKING CHANGES

* **deps:** outside Config.Development, walletflow's ResumeIssuance (resumeIssuance in the Swift and Kotlin libraries) fails when Config.RedirectURI is an https Universal Link or App Link: FAPIgo now takes the callback binding a resumed issuance uses only for a native app's redirect URI, a private-use URI scheme or loopback http to 127.0.0.1 or [::1]. A wallet that resumes issuances registers and uses such a redirect URI. On the issuer side, FAPIgo now refuses opaque access tokens issued before this release and refresh-token records written before FAPIgo v0.58.0, so wallets holding them must authorize again; see FAPIgo's UPGRADING.md for v0.61.0's other changes.

### Bug Fixes

* build with Go 1.26.10 for GO-2026-6809 ([6b7ae21](https://github.com/IDFoundry/OID4VCgo/commit/6b7ae2186a96b0c1cefcce9ee0c302af452276b7))
* **deps:** pin FAPIgo v0.61.0 ([8a4351c](https://github.com/IDFoundry/OID4VCgo/commit/8a4351c16b417c3b156e74abafe57c5315a14990))
* **walletflow:** send one jwt proof per key attestation, not one per copy ([f67214b](https://github.com/IDFoundry/OID4VCgo/commit/f67214b25e5583e9ef2733c139655dda99653246))

## [0.53.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.52.0...v0.53.0) (2026-10-25)


### ⚠ BREAKING CHANGES

* **verifier:** set Revocation on every X5CIssuerKeyResolver and X5ChainIssuerKeyResolver. Pass certrevocation.CRLs{Lists: ...} with your issuer CAs' current CRLs, your own certrevocation.Checker (OCSP, for example), or certrevocation.NoCheck{} to keep the previous behaviour of not checking revocation. A resolver left without one is refused by VerifyResponse, NewTransactions and mdocdcapi.VerifyResponse.
* **dcql:** with AKITrustedAuthoritiesChecker.Roots, a trust anchor whose Subject Key Identifier isn't derived from its key (SHA-1, or SHA-256 truncated to 160 bits, of its subjectPublicKey) no longer matches an "aki" value naming that identifier. Set Anchors to the anchor certificates in place of Roots, e.g. dcql.AKITrustedAuthoritiesChecker{Anchors: issuerCAs}, and call Validate at startup to catch anchors claiming the same identifier.
* **wallet:** wallet.VerifyIssuedCredential, and so walletflow, now refuse an issued mdoc that fails mdoc.CheckDocumentSigner, as verifiers already do: among others one whose IACA or document signer certificate has no countryName, or whose issuing_country doesn't match its signer. Issue mdocs from an IACA and document signer that name their country.
* **issuer:** PreAuthorizedCodeStore.Consume gains a final parameter, accept func(PreAuthorizedCodeRecord) error. A custom store must, after its tx_code check succeeds and before it invalidates the code, call accept (when non-nil) with a copy of the record inside the same transaction or lock; if accept returns an error, return that error unchanged (or wrapped so errors.Is finds it), leave the code in place, and count no wrong attempt. Accept is never called for an unknown code or a missing, unexpected or wrong tx_code. Callers of Consume that check nothing pass nil. Run issuertest's TestPreAuthorizedCodeStoreContract against the store to confirm.
* **issuer:** AttestationStatusChecker.CheckAttestationStatus takes an issuer.VerifiedKeyAttestation instead of an attestation.VerifiedClaims. Read the claims from its Claims field, and bind the status list's signer to SignerKey (and Claims.Issuer, when set).
* **issuer:** an AccessTokenVerifier must set Grant.Authorized.Subject to Grant.Subject. A verifier that set only Grant.Subject now gets a 500 for every request; set both to the access token's subject.
* **walletflow:** outside Development, walletflow.New refuses a Config whose IssuerRoots, IssuerMetadataRoots, RegistrarRoots, MdocReaderRoots and VerifierTrust roots share a certificate subject between any two roles, or use a platform system pool beside another role, unless both roles have a leaf policy. Give each such role a leaf policy (an extended key usage) that tells its certificates apart, or build each role's pool from anchors no other role uses.
* **walletflow:** a copy presented over a signed DC API request is no longer recorded as shown to "origin:" + origin, so asking StoredCredential.ShownTo for "origin:" + origin is false for it. Ask the presentation instead: Presentation.ShownTo with the credential's ID reports whether its Verifier has seen it.
* **mdoc:** an mdoc whose document signer certificate has an extended key usage extension without 1.0.18013.5.1.2 (one listing only another purpose, such as clientAuth or a private OID) is now refused by the default policy. Issue document signers with the mDL document signer EKU, or set LeafPolicy, IssuerLeafPolicy or WithDocumentSignerPolicy to a policy accepting the EKU your document signers carry.
* **mdoc:** an mdoc whose status list is signed under a CA other than the one that issued its document signer (directly under the root above that CA, say) now fails its status check. The issuer signs its status lists under the CA that issued its document signer, or names the status list's trust point in the MSO's status Certificate.

### Features

* **certrevocation:** add a background CRL refresher ([bf6b684](https://github.com/IDFoundry/OID4VCgo/commit/bf6b684cc0f4d484c4c5e6fcd457614461237fdb))
* **certrevocation:** add CRL-based certificate revocation checking ([10fcd91](https://github.com/IDFoundry/OID4VCgo/commit/10fcd91d8595a3016d09e03482e48c4014d9afb9))
* **issuer:** bind key attestation signers to the attestation's iss ([9adc860](https://github.com/IDFoundry/OID4VCgo/commit/9adc86036f0f6f8afab31295e6aa3c9fa3d48659))
* **issuer:** check key attestation and proof certificate revocation ([2f0966d](https://github.com/IDFoundry/OID4VCgo/commit/2f0966dc791a1dc84f482d33dbc323d6f23eeea1))
* **issuer:** give AttestationStatusChecker the key attestation's signer ([f48396f](https://github.com/IDFoundry/OID4VCgo/commit/f48396f7d062fa07d19841fad4e97603e604bcb2))
* **mdoc:** add decoy digests to the MSO's valueDigests ([2f533b1](https://github.com/IDFoundry/OID4VCgo/commit/2f533b153856f692462f4e4a22e661244ab0a301))
* **proximity:** check document signer and mdoc reader certificate revocation ([5fdca7d](https://github.com/IDFoundry/OID4VCgo/commit/5fdca7de695e31b4ffee189a9fa850c287ce1f90))
* **registration:** check registrar certificate revocation ([6e192a2](https://github.com/IDFoundry/OID4VCgo/commit/6e192a2e446b1cf8130de3efd7f57f80e5b1da8a))
* **sdjwtvc:** add decoy digests to nested _sd arrays ([a265df5](https://github.com/IDFoundry/OID4VCgo/commit/a265df55e8d223b59b414fe68b98691eba950643))
* **statuslist:** check status list signer certificate revocation ([8bda7d3](https://github.com/IDFoundry/OID4VCgo/commit/8bda7d3515e4c8dde9b62db8f41efa1db468bc95))
* **verifier:** add RequireStatusReference to refuse credentials without a status ([32cca0b](https://github.com/IDFoundry/OID4VCgo/commit/32cca0b6ae7923ca67e51ac5a839d284de968931))
* **verifier:** refuse one credential for two queries under DistinctCredentials ([5e557f1](https://github.com/IDFoundry/OID4VCgo/commit/5e557f1b234eb825bcdf2c5106549bc79d2e7101))
* **verifier:** require a revocation check on X.509 issuer trust ([baff02f](https://github.com/IDFoundry/OID4VCgo/commit/baff02fa9502870416b8fb1e14e9394fef9f5d07))
* **wallet:** check certificate revocation on issuer, verifier and metadata trust ([7cd1047](https://github.com/IDFoundry/OID4VCgo/commit/7cd1047626a1056de30078ce42d03df838a5cdc6))
* **walletflow:** check certificate revocation per trust role ([d344c30](https://github.com/IDFoundry/OID4VCgo/commit/d344c30cbaaa22cc76106445d206e12d1f734fab))
* **walletflow:** fetch request_uri by POST when the link asks for it ([921b81c](https://github.com/IDFoundry/OID4VCgo/commit/921b81c6d5e98c51e6f483a22d43d6ea0695ebb6))
* **walletflow:** give mdocs their own issuer roots and leaf policy ([7ed704f](https://github.com/IDFoundry/OID4VCgo/commit/7ed704f014ceb8f341a7f371e3a6242b392f50dd))


### Bug Fixes

* compare DPoP htm exactly, refuse non-canonical origins, keep results as long as Lookup reports them ([3811bf6](https://github.com/IDFoundry/OID4VCgo/commit/3811bf678121d5a23c612e5c39f1625d78badcd1))
* **dcql:** match trust anchors by key-derived identifiers ([f60ef52](https://github.com/IDFoundry/OID4VCgo/commit/f60ef5227499a901b0c6a47d1645f3503fd402c4))
* **issuer:** call Prepare only once the Credential Request is authorized and its proofs verified ([f618425](https://github.com/IDFoundry/OID4VCgo/commit/f6184259753aae5c6f7dfa7942a9dc318c24d694))
* **issuer:** cap the keys jwt proofs resolve at batch_size in every case ([3cde3ad](https://github.com/IDFoundry/OID4VCgo/commit/3cde3ad68a5ed1cd43c08b51808cad35590727a1))
* **issuer:** check a pre-authorized code's record before consuming it ([1ea1c1a](https://github.com/IDFoundry/OID4VCgo/commit/1ea1c1ae2ff0c366b1b5559ef63d89b5c03c198c))
* **issuer:** refuse a Grant whose two subjects disagree ([df3ed23](https://github.com/IDFoundry/OID4VCgo/commit/df3ed234f2fb031b3c40c5fda6d8eba83b864e7f))
* **issuer:** verify a deferred transaction's key attestations again before issuing ([c89ea8a](https://github.com/IDFoundry/OID4VCgo/commit/c89ea8a3f2277d8fee5958739b880c254b6d3312))
* **mdoc:** bind an mdoc status list's signer to the CA that signed the document signer ([0187d28](https://github.com/IDFoundry/OID4VCgo/commit/0187d285e57a289dcc5c4816e47902c860bcefc5))
* **mdoc:** refuse a document signer whose EKU leaves out the mDL DS purpose ([3f5307a](https://github.com/IDFoundry/OID4VCgo/commit/3f5307a277e1a3ec08d7a48bb4e4251ec03fd95e))
* **verifier:** report only issuer chains the leaf policy approves ([dd83fe7](https://github.com/IDFoundry/OID4VCgo/commit/dd83fe7a90260cf48bb3eee1aa9eda847e4af46f))
* **wallet:** decode issuer, server and verifier responses strictly ([15cc1af](https://github.com/IDFoundry/OID4VCgo/commit/15cc1af4fb1892b2749cf2b86aaf285bfb7f89c8))
* **walletflow:** drop issuer logos on local host names ([2d91744](https://github.com/IDFoundry/OID4VCgo/commit/2d9174401c3c1dbf5d461d894229b87c2c9fcf3b))
* **walletflow:** give a caller's HTTP client a timeout ([cc2da90](https://github.com/IDFoundry/OID4VCgo/commit/cc2da9030f0fc27797b342b61b3afed986433acf))
* **walletflow:** refuse trust pools that may share an anchor ([2600784](https://github.com/IDFoundry/OID4VCgo/commit/2600784da25f13999bbb0ab083129ae9ba6df26a))
* **walletflow:** report copies correlated by shared digests or timestamps ([b154373](https://github.com/IDFoundry/OID4VCgo/commit/b1543739b04af7f85bf5b531886048c40366e5ee))
* **walletflow:** tell apart signed DC API Verifiers sharing an origin ([2d2bc52](https://github.com/IDFoundry/OID4VCgo/commit/2d2bc5291755a0752dfd9760e06ead5700340412))
* **wallet:** preview every claim a presentation reveals inside arrays ([e0fffaf](https://github.com/IDFoundry/OID4VCgo/commit/e0fffaf8a6f040a7d2dde466c37478f789630ea4))
* **wallet:** refuse an issued SD-JWT VC that doesn't end with '~' ([40eb450](https://github.com/IDFoundry/OID4VCgo/commit/40eb450d278bb10938abc96be46f6a393d0265f8))
* **wallet:** run the mdoc document signer checks on receipt ([297d0a1](https://github.com/IDFoundry/OID4VCgo/commit/297d0a1482da4ae762b3a0cb84757e16c663c177))

### Upgrade notes

* **issuer:** since v0.52.0 ([6043a8d](https://github.com/IDFoundry/OID4VCgo/commit/6043a8d930c39e82e59b5b2986bb6a60ffdc2417)), ExchangePreAuthorizedCode hands its DPoPReplayChecker the base64url SHA-256 digest of each DPoP proof's jti, not the jti itself. If you upgrade from v0.51.x or earlier and your replay checker keeps its records across the restart, a proof recorded under its raw jti just before the upgrade no longer matches its record, so it can be used once more while its iat is within Limits.MaxDPoPProofAge. The in-memory storage.DPoPReplayChecker starts empty after every restart, so this changes nothing for it. To close the window, keep the issuer's token endpoint down for Limits.MaxDPoPProofAge plus Limits.MaxDPoPClockSkew across the upgrade.

## [0.52.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.51.0...v0.52.0) (2026-10-23)


### ⚠ BREAKING CHANGES

* **verifier:** X5CIssuerKeyResolver with RequireIssuerName set now refuses an SD-JWT VC without an iss claim.
* **proximity:** RequireReaderAuthenticationEKU (proximity, mdocdcapi), proximity.RequireMDLDocumentSignerEKU and the mobile wallet's *_require_eku settings now refuse a certificate whose every verified path has an intermediate CA whose extended key usage extension lists neither the role's usage nor anyExtendedKeyUsage.
* **verifier:** X5ChainIssuerKeyResolver with no LeafPolicy, and wallet.VerifyIssuedCredential with no IssuerLeafPolicy, now refuse an mdoc whose document signer certificate is an OCSP signer's or has a key usage extension without digitalSignature. Set a LeafPolicy (or IssuerLeafPolicy) to replace the check.
* **issuer:** under AssuranceProduction, issuer.New refuses Limits.MaxTxCodeAttempts above issuer.MaxProductionTxCodeAttempts (10) when Dependencies.PreAuthorizedCodes is set. Lower it to 10 or less.

### Features

* **issuer:** let notification_ids expire, and prune the in-memory stores ([d47e1fe](https://github.com/IDFoundry/OID4VCgo/commit/d47e1fec2852e3c1092fbf22b129c5cd8ae16474))
* **issuer:** optionally add decoy digests to issued SD-JWT VCs ([5e41cd5](https://github.com/IDFoundry/OID4VCgo/commit/5e41cd5ff4e3209a7c9407c3053bdf50aa7c1ba7))
* **mdoc:** add RoundedValidity for an MSO's validityInfo ([b8779b3](https://github.com/IDFoundry/OID4VCgo/commit/b8779b3a1b14780074c23248931b4db0a7aa9ff5))
* **statuslist:** report whether a Fetcher keeps its full address policy ([d318fda](https://github.com/IDFoundry/OID4VCgo/commit/d318fdadd628159b76310483346698be21906750))
* **wallet:** fetch a request_uri by POST through the Wallet's hardened fetcher ([ffbf733](https://github.com/IDFoundry/OID4VCgo/commit/ffbf733667b647bcea2714468d1ed08434df8adc))
* **wallet:** send OpenID4VP responses through the Wallet's own HTTP client ([274ce31](https://github.com/IDFoundry/OID4VCgo/commit/274ce31b09e4024e730fff964af3c623c169da75))


### Bug Fixes

* bound the total data items in a CBOR message ([5571d00](https://github.com/IDFoundry/OID4VCgo/commit/5571d0098b74fec3e6256d995bdf6ad927488eda))
* **certchain:** bound a presented chain's length, and refuse a self-issued anchor without a signature check ([cf38ca5](https://github.com/IDFoundry/OID4VCgo/commit/cf38ca56fe37918ad409c5fd9184c8de3e8e0305))
* **certchain:** refuse a leaf certificate with a small-order Ed25519 key ([7ad2dc6](https://github.com/IDFoundry/OID4VCgo/commit/7ad2dc67c25b51f780c38307bac05972b05707ff))
* **dcql:** bound claim_sets entries, trusted_authorities and vct_values ([40c3349](https://github.com/IDFoundry/OID4VCgo/commit/40c3349be9dce2f53e4ede10e2497008d90f45ff))
* **issuer:** bound the DPoP jti the replay record keeps ([6043a8d](https://github.com/IDFoundry/OID4VCgo/commit/6043a8d930c39e82e59b5b2986bb6a60ffdc2417))
* **issuer:** cap Limits.MaxTxCodeAttempts under AssuranceProduction ([c733b81](https://github.com/IDFoundry/OID4VCgo/commit/c733b81d854373d8883a4c530c77e57d27100b55))
* **mdoc:** share one item budget across an IssuerSigned's items ([221c871](https://github.com/IDFoundry/OID4VCgo/commit/221c8710b781e75fc8f9d242893f2bdbb0d5013b))
* **proximity:** decode within credential/mdoc's CBOR bounds ([7b1d4eb](https://github.com/IDFoundry/OID4VCgo/commit/7b1d4eb8c6686fa4eb6c17c9fbf2b8cdba4c6171))
* **proximity:** drop session secrets when a session closes ([055d946](https://github.com/IDFoundry/OID4VCgo/commit/055d946a0b0d47e3bdefb1a63375b07504c9a231))
* **proximity:** hold a role's extended key usage to the verified path, not just the leaf ([1c751bb](https://github.com/IDFoundry/OID4VCgo/commit/1c751bb7fbf8d62946c423f3e99234120ee23edf))
* **storage:** drop a deferred transaction's Credentials on Invalidate ([113d30d](https://github.com/IDFoundry/OID4VCgo/commit/113d30df304a100ca104736be0153e71cbb03a7f))
* **verifier:** refuse a credential without iss under RequireIssuerName ([2591640](https://github.com/IDFoundry/OID4VCgo/commit/2591640ecd6fee86cee0768c76cdbe5677605c67))
* **verifier:** refuse an IACA's OCSP signer as an mdoc document signer ([99bb345](https://github.com/IDFoundry/OID4VCgo/commit/99bb3451f757429dd99dd09a69b66b18da0156fa))
* **verifier:** stop reporting a completed transaction's result indefinitely ([0c583c9](https://github.com/IDFoundry/OID4VCgo/commit/0c583c95d4ed6a87b3f3eccdaf7cd179002b3fb9))
* **wallet:** decode each held credential once when matching a DCQL query ([fd8aebf](https://github.com/IDFoundry/OID4VCgo/commit/fd8aebf3f076002e25baacc9001b4c24b436bfc7))
* **wallet:** default to one credential for a query that takes several ([1691796](https://github.com/IDFoundry/OID4VCgo/commit/1691796935ecc506afb5e8434bc9e86c9255ffe5))
* **walletflow:** bound the Credential Requests one issuance makes ([17dcff0](https://github.com/IDFoundry/OID4VCgo/commit/17dcff0230997bee2bd49f0eeebfe3fd4d822f7f))
* **walletflow:** check role separation for VerifierTrust given by pointer ([cfa78f9](https://github.com/IDFoundry/OID4VCgo/commit/cfa78f996875a96d6f10741a15498bc0f2cab6ec))
* **walletflow:** don't hand out a deferred credential settled while listing ([cb769d7](https://github.com/IDFoundry/OID4VCgo/commit/cb769d78734c58145f7bea01839f2c0afd95baf3))
* **walletflow:** drop issuer logos on IP addresses and localhost ([bd7d41a](https://github.com/IDFoundry/OID4VCgo/commit/bd7d41adf1f6d72b8d879e66a5a70e11861c6348))
* **walletflow:** keep a copy marked when a later presentation reserved it ([c884b43](https://github.com/IDFoundry/OID4VCgo/commit/c884b43ccbedbd454e20896371124c4f52f91146))
* **walletflow:** report copies an issuer correlated as linkable ([d1971a9](https://github.com/IDFoundry/OID4VCgo/commit/d1971a9a868d3ebb616706af410d146eee22851f))
* **walletflow:** reuse a copy only the returning Verifier has seen ([7311bb6](https://github.com/IDFoundry/OID4VCgo/commit/7311bb6d2b94f99e026ecd7fdfa2db28cdf79dd3))
* **wallet:** refuse an encrypted Credential Response with another enc than requested ([8c382c0](https://github.com/IDFoundry/OID4VCgo/commit/8c382c0c3b2e54a0f11233636edbce9676dc65b4))
* **wallet:** refuse Fetch.AllowedLoopbackHosts under AssuranceProduction ([cee9c88](https://github.com/IDFoundry/OID4VCgo/commit/cee9c88b80dfdccfc26793ebf38f365be4ce0944))
* **wallet:** require crypto/rand.Reader as Random under AssuranceProduction ([773dbc0](https://github.com/IDFoundry/OID4VCgo/commit/773dbc0b00874efad25eb57e02ad9a33a6515ad7))
* **wallet:** time out requests through a given HTTP client without a Timeout ([580096b](https://github.com/IDFoundry/OID4VCgo/commit/580096b21def8f4f6d7ba941e8424402ed3e78f0))

## [0.51.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.50.0...v0.51.0) (2026-10-22)


### ⚠ BREAKING CHANGES

* **walletflow:** outside Development, walletflow.New refuses a Config whose IssuerMetadataRoots is the same certificate pool as IssuerRoots, RegistrarRoots, MdocReaderRoots or the VerifierTrust roots, unless both roles have a leaf policy. Give IssuerMetadataLeafPolicy and the other role's leaf policy an extended key usage each, or use separate pools.
* **walletflow:** walletflow refuses an SD-JWT VC whose iss isn't the offer's credential_issuer. A wallet receiving from an issuer whose credentials carry a different iss sets Config.AllowForeignIss (mobile: allow_foreign_iss), where its IssuerRoots certify that issuer alone.
* **mdocdcapi:** mdocdcapi.VerifyParams.Assurance is required; a zero value is refused. Set verifier.AssuranceDevelopment to keep the previous behaviour, or verifier.AssuranceProduction with IssuerAuthorized or AnyIssuerForAnyType, and Accept (e.g. verifier.RequireValidStatus(checker)) or NoStatusCheck. A status check done on Verified after VerifyResponse returns can move into Accept, where Verified.Credential's IssuerChain lets RequireValidStatus bind the status list to the issuer.
* **issuer:** SignMetadataJWS's JWS now expires DefaultMetadataLifetime (24 hours) after it is signed. A deployment that signs metadata once and serves that copy indefinitely must sign it again before it expires, or serve it with NewMetadataHandler, which re-signs every MetadataSigner.Refresh.

### Bug Fixes

* decode raw JSON members with strictjson ([0c3f570](https://github.com/IDFoundry/OID4VCgo/commit/0c3f57052bb8329b9d7f7bfc6e3e18fc61d0c93e))
* decode signed payloads and issuer metadata with strictjson ([1ab155b](https://github.com/IDFoundry/OID4VCgo/commit/1ab155b9ee5575c7280215d2538790ef4644d344))
* **issuer:** check the grant before running a deferred Resolve ([4d6aee0](https://github.com/IDFoundry/OID4VCgo/commit/4d6aee09d2346ff6bc91f8ef38d7d2aa2e7a44d3))
* **issuer:** give signed Credential Issuer Metadata an exp ([1420001](https://github.com/IDFoundry/OID4VCgo/commit/1420001f9d760abef3a6e3d9509a47e9bcf09a02))
* **issuer:** ignore authorization details located at another issuer ([e31192e](https://github.com/IDFoundry/OID4VCgo/commit/e31192e767f88c8cbe92263ae5693fd42e907cca))
* **jose,jwe,sdjwtvc:** decode base64url strictly ([5501d7e](https://github.com/IDFoundry/OID4VCgo/commit/5501d7e5a12a3adb26ab45b43eab7a1409e2f8e9))
* **jose,jwe:** reject duplicate header parameters and an empty crit ([932dc5b](https://github.com/IDFoundry/OID4VCgo/commit/932dc5b207b38672b1e23237459b3416c3149fcc))
* **jwk:** decode base64url strictly ([50b3dc4](https://github.com/IDFoundry/OID4VCgo/commit/50b3dc4002bb8f90fff96a0be0e27c44072bdd53))
* **mdocdcapi:** require production's issuer and status decisions ([f692881](https://github.com/IDFoundry/OID4VCgo/commit/f6928817fd1d6e4e08c41d6e907f7aeb4d9f090c))
* **mobile:** sanitise mdoc reader names as walletflow does display text ([f338b8a](https://github.com/IDFoundry/OID4VCgo/commit/f338b8af14d66e9ca8dac592051e092e42b4767f))
* parse Digital Credentials API data with strictjson ([485f1e1](https://github.com/IDFoundry/OID4VCgo/commit/485f1e168b7b5e1d81a081e97885f0bf6753f2da))
* refuse duplicate CBOR map keys inside raw fragments ([4c1ca57](https://github.com/IDFoundry/OID4VCgo/commit/4c1ca575dc932493d04a4e3d8d99fac95ae5524f))
* **verifier:** keep sender-chosen text out of a request's LastError ([91c4408](https://github.com/IDFoundry/OID4VCgo/commit/91c44081a9a3d4a20a3201726a6cf54fcdb3e09d))
* **verifier:** refuse one credential presented twice under multiple ([7de2d89](https://github.com/IDFoundry/OID4VCgo/commit/7de2d890462169f7cf33a831e6b1e7393b3cf338))
* **verifier:** stop the response endpoint revealing whether the holder presented ([7012ea7](https://github.com/IDFoundry/OID4VCgo/commit/7012ea703b614d2e1f867cb9e8760b67dbe20f35))
* **walletflow:** drop invisible format characters and line separators from display text ([b22dd13](https://github.com/IDFoundry/OID4VCgo/commit/b22dd1314e79c134ac0899a655db5830b3d3bfd6))
* **walletflow:** keep issuer metadata roots apart from other roles' in production ([a8948a4](https://github.com/IDFoundry/OID4VCgo/commit/a8948a47f6aac9a861f6d26cd01978bac2eb7c8f))
* **walletflow:** refresh the Credential Dataset a credential holds ([7276e5e](https://github.com/IDFoundry/OID4VCgo/commit/7276e5ef8813a650b2029c1a6f9cbd677b9d63ec))
* **walletflow:** refuse an SD-JWT VC naming another issuer than the one asked ([fc9052f](https://github.com/IDFoundry/OID4VCgo/commit/fc9052f7e9cb0f7325afd44d94e1e49db9ccc9d4))
* **walletflow:** send key attestations in audience-bound jwt proofs ([2e3458e](https://github.com/IDFoundry/OID4VCgo/commit/2e3458e7cb068479a6066f0bc07d351b555236a2))

## [0.50.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.49.0...v0.50.0) (2026-10-21)


### Features

* **proximity:** add Android NFC engagement ([36b1e4c](https://github.com/IDFoundry/OID4VCgo/commit/36b1e4c37e9b755442942accfbe21500362bdc58))
* **proximity:** add nfcapdu, NFC's APDU protocols without I/O ([a818b26](https://github.com/IDFoundry/OID4VCgo/commit/a818b267a4ea62753db0dd03193e4c60bbff36aa))
* **proximity:** arbitrate independent QR and NFC offers ([36b1e4c](https://github.com/IDFoundry/OID4VCgo/commit/36b1e4c37e9b755442942accfbe21500362bdc58))
* **verifier:** run Digital Credentials API requests through Transactions ([3c3d1c4](https://github.com/IDFoundry/OID4VCgo/commit/3c3d1c4503d1d78e4869e781856c2a46c6b7617d))


### Bug Fixes

* **proximity:** accept TNEP requests without collision records ([36b1e4c](https://github.com/IDFoundry/OID4VCgo/commit/36b1e4c37e9b755442942accfbe21500362bdc58))
* **proximity:** commit NFC after completed handover ([36b1e4c](https://github.com/IDFoundry/OID4VCgo/commit/36b1e4c37e9b755442942accfbe21500362bdc58))

## [0.49.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.48.0...v0.49.0) (2026-10-20)


### Features

* **issuer:** send a DPoP nonce for the Credential Endpoint in the Nonce Response ([c476e8c](https://github.com/IDFoundry/OID4VCgo/commit/c476e8c9009e6eef1b95a323d2832fbeeea6bcd0))
* **walletflowtest:** send the Credential Endpoint's DPoP nonce in the Nonce Response ([11252a9](https://github.com/IDFoundry/OID4VCgo/commit/11252a9db9ffeaa07b9f5f2ab5b565a4aa3cb430))
* **wallet:** use the Nonce Response's DPoP nonce, and send Accept-Language for issuer metadata ([0eced4b](https://github.com/IDFoundry/OID4VCgo/commit/0eced4b00aae408505f1a8cab14264826bcbfdd2))


### Bug Fixes

* **deps:** pin FAPIgo v0.59.0 ([a92595a](https://github.com/IDFoundry/OID4VCgo/commit/a92595a7936d7882ba329b110a06bb66b4d819e3))
* **deps:** pin FAPIgo v0.60.0 ([a2e9155](https://github.com/IDFoundry/OID4VCgo/commit/a2e9155c0b3a75057254357d135a40702b8ab545))

## [0.48.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.47.0...v0.48.0) (2026-10-20)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo v0.58.0's breaking changes reach code built on OID4VCgo's wallet and walletflow (which use fapigo/client and fapihttp) and on issuer (which pairs with fapigo/server). A client.Config Scope element must be one scope; under AssuranceProduction, AuthorizationResponseIssPolicy TolerateAbsentAuthorizationResponseIss and CallbackBindingDeviceLocalStore over a store declaring CrossInstanceConsistent are refused; a request object lifetime is at most 60 minutes; sealing keys made entirely of printable text are refused; fapihttp.NewClient offers only ECDHE AES-GCM suites under TLS 1.2; resource.OpaqueAccessTokens needs Audience under production; a federation entity key may not be a protocol key. See FAPIgo's UPGRADING.md, v0.58.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.58.0 ([e856044](https://github.com/IDFoundry/OID4VCgo/commit/e856044fcf40c5e53e92ec09d88b36b8701dbece))

## [0.47.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.46.0...v0.47.0) (2026-10-19)


### ⚠ BREAKING CHANGES

* **walletflow:** in production with IssuerRoots set, walletflow.New refuses Keys without durable custody, a non-crypto Random, non-Durable Grants with RequestRefresh, and non-Durable Authorizations with a RedirectURI. It refuses one certificate pool given to two roles without a leaf policy on each, and an unknown IssuanceProfile or CopyPolicy, or a negative BatchSize.
* **wallet:** a Request Object whose aud is present and isn't https://self-issued.me/v2, whose exp has passed, or whose nbf hasn't come, is refused.
* **issuer:** RequestCredential returns an error for an SD-JWT VC status claim without a valid status_list, and mdoc.Issue refuses a Claims.Status with an empty URI.
* **statuslist:** IssueToken and IssueTokenCWT refuse TokenClaims with no Iat, a TTL that isn't positive, or an Exp not after Iat.
* **attestation:** attestation.Issue and IssueWalletAttestation refuse a Header.X5C that isn't base64 DER, whose leaf isn't the signer's, whose leaf is self-signed, or that includes the trust anchor.
* **issuer:** RequestCredential returns an error, rather than signing, when a claim credential_metadata marks mandatory is missing.
* issuer.New and CredentialMetadata.Validate refuse display arrays with two objects for one language, and claims that describe one path twice.
* **haip:** haip.ValidateIssuerConfig refuses configurations of different Credential Types that share a scope.
* **issuer:** a Credential or Deferred Credential Request whose credential_response_encryption.jwk lacks alg is refused.
* **issuer:** RequestCredential returns invalid_credential_request, not invalid_proof, for two proof types, an empty proof array or an unsupported proof type. It returns a plain error (500), not credential_request_denied, when a credential can't be signed.
* **issuer:** New refuses a credential configuration with an unknown format, no binding methods, "jwk" or a "did:" method for an mdoc, "cose_key" for an SD-JWT VC, signing algorithms that don't list the signer's, or a signer certificate that isn't currently valid.
* **issuer:** RequestCredential refuses claims whose vct isn't the resolved configuration's, even when aka_vcts lists it.
* **issuer:** CreatePreAuthorizedOffer requires Subject, and Scopes or CredentialIdentifiers that grant each offered configuration. Under AssuranceProduction it refuses a TxCode under 6 characters and a Lifetime over a week.
* ParseDirectPostJWTResponse refuses a response whose enc the Verifier didn't offer. A Status List Token without exp, checked without MaxAge, is refused once issued more than 24 hours ago. A nil RootsByDocType entry is refused instead of falling back to Roots. CheckCWTX5Chain applies Issuer and IssuerKey.
* **proximity:** a document type mapped to a nil root pool in WithRootsByDocType is refused instead of falling back to the general roots.
* **verifier:** under AssuranceProduction, VerifyResponse refuses MdocIssuerKeys that isn't an MdocIssuerChainResolver and doesn't Unwrap to one.
* **verifier:** VerifyResponse, NewTransactions and mdocdcapi.VerifyResponse refuse a MaxClockSkew or MaxKeyBindingAge above an hour, or negative.
* **verifier:** under AssuranceProduction, VerifyResponse and NewTransactions need VerifyResponseRequest.IssuerAuthorized or AnyIssuerForAnyType, and a direct VerifyResponse also needs Accept or NoStatusCheck. TransactionsConfig.Verify must not set Accept or NoStatusCheck.

### Features

* **issuer:** add NewMetadataHandler, which checks its signer and signs metadata once per refresh ([77cb57e](https://github.com/IDFoundry/OID4VCgo/commit/77cb57e7632ba4199fe9a50c90d4a848c96f3e67))
* **issuer:** verify a jwt proof's key_attestation, and allow key_attestations_required on the jwt proof type ([8f39fde](https://github.com/IDFoundry/OID4VCgo/commit/8f39fde3fe9caaf24cd55f33d11354d54601b7f4))
* **proximity:** give a reader the issuer chain it verified, and no general roots for a document type named without its own ([8e172bc](https://github.com/IDFoundry/OID4VCgo/commit/8e172bcd049b0cb24da4a8445a23200767a75a2d))
* **wallet:** a leaf policy for the issuer metadata signer ([dca9096](https://github.com/IDFoundry/OID4VCgo/commit/dca90968047425e343b2a00faf86dd946a94dd91))
* **walletflow:** send jwt proofs carrying a key attestation where the issuer takes only those ([6e51df2](https://github.com/IDFoundry/OID4VCgo/commit/6e51df243b9f00a868ae5ed53820ebce6e4f6a4c))
* **wallet:** request a configuration without a scope by authorization_details ([72b8b8d](https://github.com/IDFoundry/OID4VCgo/commit/72b8b8d4dd3bb7667ad24b783f7daeb6b59cfe02))


### Bug Fixes

* **attestation:** check an attestation's x5c chain at issuance ([9d83d81](https://github.com/IDFoundry/OID4VCgo/commit/9d83d819a7edda4fdbac597d3313eac4bd82f37e))
* decrypt only offered encryptions, bound status list freshness, and bind a CWT list's signer ([880342c](https://github.com/IDFoundry/OID4VCgo/commit/880342cd9d4a48d093f81a6a47b5d4e00d12bf9f))
* **haip:** require each scope to map to one Credential Type ([41539a9](https://github.com/IDFoundry/OID4VCgo/commit/41539a96a52d708488f10cd1a6a9a6edf45b67f6))
* **issuer:** a deferred poll must still be authorized for its configuration, and holders must be told apart ([d901992](https://github.com/IDFoundry/OID4VCgo/commit/d901992b846c91f2c24feacef4dc6ed02f3db713))
* **issuer:** accept a fractional iat in a jwt proof ([b20f61b](https://github.com/IDFoundry/OID4VCgo/commit/b20f61b9058404a51f2a2d2cf91d60f124454a86))
* **issuer:** answer a malformed proofs or an unsupported proof type with invalid_credential_request, and a signing failure with a server error ([64fbb7b](https://github.com/IDFoundry/OID4VCgo/commit/64fbb7bc3ebcd5ffd7d896d0b5eea08b243f24ad))
* **issuer:** check a key attestation's freshness before its status, and window it without a Nonce Endpoint ([e5b5c6b](https://github.com/IDFoundry/OID4VCgo/commit/e5b5c6bd3f37d3004bc88206573f385548a0e4b5))
* **issuer:** decode proof and attestation claims with exact member names ([a44ab18](https://github.com/IDFoundry/OID4VCgo/commit/a44ab1845cbca9540ccad6b71f266ea2daa4ad8b))
* **issuer:** echo a pre-authorized Token Request's authorization_details, and set locations ([de2c31c](https://github.com/IDFoundry/OID4VCgo/commit/de2c31ca9dcfd2bb5e62c754afa2e251f9276c6c))
* **issuer:** enforce required request encryption whoever calls RequestCredential ([2298c0d](https://github.com/IDFoundry/OID4VCgo/commit/2298c0d0364f16a30384f8062e04aa417e71a0c8))
* **issuer:** refuse a credential configuration the issuer can't issue as it advertises ([d42905e](https://github.com/IDFoundry/OID4VCgo/commit/d42905ebc528f1f6e4b997053125d16894170c89))
* **issuer:** refuse a pre-authorized offer without a subject or a grant for what it offers, and bound its PIN and lifetime in production ([e440aee](https://github.com/IDFoundry/OID4VCgo/commit/e440aee7f629b53c53d8f324faaa13ccaa0fb6fa))
* **issuer:** refuse a request body whose members match a field only case-insensitively ([42b86df](https://github.com/IDFoundry/OID4VCgo/commit/42b86dfb8093a5cdbe79f809a997b322fe676ac4))
* **issuer:** refuse to sign a credential missing a claim its credential_metadata marks mandatory ([8b2b6a0](https://github.com/IDFoundry/OID4VCgo/commit/8b2b6a0ac97cc0759b192654a26d1690ee4faf87))
* **issuer:** refuse to sign a status claim a Verifier would refuse ([d090a54](https://github.com/IDFoundry/OID4VCgo/commit/d090a543bad2b2588c8825cf625a20f1b6b8941c))
* **issuer:** require alg in the Wallet's response-encryption JWK ([ebd588a](https://github.com/IDFoundry/OID4VCgo/commit/ebd588a06cf76ee1a3a1d6b5eb9359b81a20dc95))
* **issuer:** send Pragma: no-cache with the pre-authorized Token Response ([55f6d29](https://github.com/IDFoundry/OID4VCgo/commit/55f6d29216c33789e4921a647acde5ae296fe421))
* **issuer:** sign an SD-JWT VC only with the configuration's exact vct ([e004c50](https://github.com/IDFoundry/OID4VCgo/commit/e004c5057c18a7f4a7bc4b4eb1b2e3198f2e36e8))
* keep forged names and identifiers off the holder's consent screen ([274ef3a](https://github.com/IDFoundry/OID4VCgo/commit/274ef3ae4dfbc90dcdf907aadfbe7d815dfb94a5))
* **mdoc:** issue validity times in UTC with whole seconds ([90c9e45](https://github.com/IDFoundry/OID4VCgo/commit/90c9e456cf17ee997b25609345f1d8d57369ff73))
* **mdoc:** refuse a DeviceAuth carrying both deviceSignature and deviceMac ([9a2124c](https://github.com/IDFoundry/OID4VCgo/commit/9a2124c8e0fe827c9483d6833b05aff12257a7c2))
* **mdoc:** return the values Verify digested, not the editable struct's ([df31947](https://github.com/IDFoundry/OID4VCgo/commit/df3194786f4dc4906cc5cab9f8ec9ab552ff71df))
* refuse an Ed25519 key of the wrong length instead of panicking ([f8626fb](https://github.com/IDFoundry/OID4VCgo/commit/f8626fb3fb8af055e3cb8cd7f5c63f22bc8e0145))
* refuse duplicate display locales and claim descriptions in issuer metadata ([defa722](https://github.com/IDFoundry/OID4VCgo/commit/defa7221dc653bd9cf4733a442af1ed5971cff14))
* refuse duplicate JSON members, and case-only member matches at every depth ([2fe74a3](https://github.com/IDFoundry/OID4VCgo/commit/2fe74a36708aab895a2cdd40488d8e8b3e634317))
* **sdjwtvc:** add no decoys to an SD-JWT VC without selectively disclosable claims ([0b57c1d](https://github.com/IDFoundry/OID4VCgo/commit/0b57c1d5b829ef4f22d3f58a36a4e661b30db483))
* **sdjwtvc:** refuse a disclosure with a null salt or claim name, or a member twice ([2f42059](https://github.com/IDFoundry/OID4VCgo/commit/2f4205957798c6fd4d0a5f7031ebb0098079d4f4))
* **sdjwtvc:** refuse duplicate members in the issuer JWT and KB-JWT ([a489048](https://github.com/IDFoundry/OID4VCgo/commit/a489048fd219285f86d8953cdb4073a1c5e48eef))
* smaller wallet presentation gaps from the 2026-10-18 review ([7068465](https://github.com/IDFoundry/OID4VCgo/commit/7068465d6bb6ebc0360c879356470b2844072aea))
* **statuslist:** follow https redirects, parse the content type, and cap decompression at 16 MiB ([e30e0ef](https://github.com/IDFoundry/OID4VCgo/commit/e30e0ef2ebcfb7bfb1b4fa69ea7d2b31d5aa8c05))
* **statuslist:** refuse a Status List Token before its nbf, and accept fractional NumericDates ([0137579](https://github.com/IDFoundry/OID4VCgo/commit/0137579603ef21674af352d8d6c398483b38402b))
* **statuslist:** refuse token claims a Relying Party would refuse, and serve gzip ([6797970](https://github.com/IDFoundry/OID4VCgo/commit/67979709630478422665733ed31711a9af57798c))
* **verifier:** answer an unencrypted same-device error response with the redirect_uri ([50f2968](https://github.com/IDFoundry/OID4VCgo/commit/50f2968869f4ebc3231160f1e7fa3ec76649fd61))
* **verifier:** bound the clock skew and Key Binding JWT age a Verifier allows ([f9e3174](https://github.com/IDFoundry/OID4VCgo/commit/f9e3174563d71f2602bc68c48236934bac03241c))
* **verifier:** keep an mdoc's document signer checks through wrapped resolvers, and trust only the path that passed them ([ceeb9e2](https://github.com/IDFoundry/OID4VCgo/commit/ceeb9e27691bfd1fcd05fb5ce518361aa2e04f12))
* **verifier:** production must decide which issuers may issue which types, and whether revocation is checked ([267406e](https://github.com/IDFoundry/OID4VCgo/commit/267406ea0a3f81955171c2485dfc32d124d10651))
* **wallet:** check a request's DCQL query when it's parsed, ignoring exact duplicate claims ([c67b958](https://github.com/IDFoundry/OID4VCgo/commit/c67b958fcded97910a41c7760064275f8ee76e0f))
* **walletflow:** bound the credential_identifiers an issuance requests ([f57232f](https://github.com/IDFoundry/OID4VCgo/commit/f57232f301f721fb1050a4a82c3e163af867b7c9))
* **walletflow:** present one copy per credential per response, prefer valid copies, and keep a batch's copies alike ([67d81f2](https://github.com/IDFoundry/OID4VCgo/commit/67d81f279280f9c82658864bbb24cd61f727e0e6))
* **walletflow:** refuse a production wallet that can't safely receive credentials when it's made, not later ([af4f322](https://github.com/IDFoundry/OID4VCgo/commit/af4f32215428431595c3caeea19aff2c39e94465))
* **wallet:** follow an app's redirect_uri, accept application/jwt request objects, and send DC API errors as A.4 shapes them ([29051ac](https://github.com/IDFoundry/OID4VCgo/commit/29051acbd0c1b9baf5e34f65e35caa9584c6d8e5))
* **wallet:** preview what a presentation actually discloses ([b7a24a2](https://github.com/IDFoundry/OID4VCgo/commit/b7a24a206f29323326f9a5a358565f883fac6b3f))
* **wallet:** read errors from WWW-Authenticate, accept a fractional interval, and check a credential response's shape ([b1c0063](https://github.com/IDFoundry/OID4VCgo/commit/b1c006330b96698382578392d32f30d1a8964c70))
* **wallet:** refuse a Request Object for another audience, expired, or not yet valid ([4f3fc52](https://github.com/IDFoundry/OID4VCgo/commit/4f3fc5288083b6f411885468342452b0b5192f71))
* **wallet:** refuse an offer's credential_issuer with a query, always send Accept for metadata, and keep event_description to its characters ([1e01efb](https://github.com/IDFoundry/OID4VCgo/commit/1e01efb0105c5bbaea80ac33e51993dcb647f00a))

## [0.46.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.45.0...v0.46.0) (2026-10-17)


### ⚠ BREAKING CHANGES

* **issuer:** New refuses a Config.Issuer with a query or fragment.
* **walletflow:** StartPresentation returns a *RequestRefusedError (errors.Is ErrRequestRefused), no longer wrapping the *wallet.RequestRejectedError, for an authentic request the wallet refuses, after sending the Verifier the error response. StartDCAPIPresentation returns it, not ErrMalformedRequest, for such a request. On mobile, these are request_refused, not invalid_input.
* VerifyResponseRequest.MaxKeyBindingAge (and Transactions' Verify.MaxKeyBindingAge) is required for every dc+sd-jwt credential query, not only those requiring holder binding. A presentation of a cnf-bound credential without a valid KB-JWT is refused even where the query doesn't require holder binding.
* **mobile:** outside development, NewWallet refuses issuer_roots sharing a trust anchor with another role's unless issuer_require_eku is set, and mdoc_reader_roots sharing one unless mdoc_reader_require_eku is set.
* **walletflow:** StartIssuance and ResumeIssuance refuse a credential configuration whose format the wallet can't verify, or that names no vct or doctype, with an error wrapping ErrFormatUnsupported. ResumeIssuance applies the issuance profile, so a resumed issuance can now fail with ErrProfileViolation.
* **issuer:** an access token that doesn't authorize the requested Credential Configuration is answered 403 insufficient_scope, not 400 invalid_credential_request. AssuranceProduction requires SDJWTSigner.IssuerCertificate. A batch proving one key twice is refused. No notification_id is issued without Endpoints.Notification. New refuses proof signing algorithms it can't verify.
* **verifier:** VerifyResponse refuses a whole response in which any presentation is bound to another nonce or audience, rather than discarding that presentation. It also refuses more than 32 presentations for one credential query, and an Origin that isn't a serialized origin. BuildDCAPIAuthorizationRequest refuses such an expected_origins entry.
* **issuer:** RequestCredential refuses claims whose vct (or aka_vcts) or docType isn't the resolved Credential Configuration's, where it signed them before. Build claims for CredentialRequest.ResolvedConfigurationID.
* **statuslist:** a status list for an SD-JWT VC without an issuer name must now be signed with the credential's own key, or by a Status Issuer a StatusIssuerPolicy accepts. An mdoc's revocation list must chain to the Certificate its MSO's status names, or else to the CA that signed its document signer; one signed under another trusted CA is refused unless a StatusIssuerPolicy accepts it.
* **verifier:** verifier.IssuerAuthorization.Issuer is empty unless the issuer key resolver checked iss against the certificate (X5CIssuerKeyResolver.RequireIssuerName). A hook allowing issuers by name sees "" and refuses until that's set. Use ClaimedIssuer for the unchecked value, and IssuerChain to decide from the certificate.

### Features

* **mobile:** an issuer EKU, and the shared-anchor check for every role ([97fccd4](https://github.com/IDFoundry/OID4VCgo/commit/97fccd4284ffb973ed0888b30bfa686fee7c5b79))
* **wallet:** bind signed issuer metadata to the issuer, and bound its age ([78d75d8](https://github.com/IDFoundry/OID4VCgo/commit/78d75d8d6573ef54140a2c77433c32ce8dbfc26e))
* **walletflow:** issuer trust options: signed issuer metadata and the iss check ([18cc625](https://github.com/IDFoundry/OID4VCgo/commit/18cc62533bd8425d62a7a3a97468c360846542a5))
* **walletflow:** show the holder which claims the Verifier will keep ([8c6d61d](https://github.com/IDFoundry/OID4VCgo/commit/8c6d61d0c081aff1ab832037c206edbd66257df3))
* **wallet:** honor the Verifier's vp_formats_supported ([a0ee614](https://github.com/IDFoundry/OID4VCgo/commit/a0ee61400d5189e93807651a3345d85b1c1d3272))


### Bug Fixes

* a key-bound SD-JWT VC is always presented with a KB-JWT, and it's always checked ([e7c52b4](https://github.com/IDFoundry/OID4VCgo/commit/e7c52b4ed9ef67a54147060e8dc85b95f41b3091))
* a Status List Token or key attestation is expired at its exp ([492dee9](https://github.com/IDFoundry/OID4VCgo/commit/492dee9ad24c903ae800ce906c1e544683bedab7))
* **certchain:** refuse a signing leaf whose key usage doesn't allow signatures ([85b5717](https://github.com/IDFoundry/OID4VCgo/commit/85b57178a08f608d000bf97ed74ff883355980a7))
* **cose:** accept alg -9 (ESP256) as ES256 when verifying ([f72f49c](https://github.com/IDFoundry/OID4VCgo/commit/f72f49c9bf26fcbfa02c55957f15aa7bf3cc595c))
* **dcql:** check trusted_authorities chains at the verification time ([cd20e80](https://github.com/IDFoundry/OID4VCgo/commit/cd20e80db624556559c9eda1750277349e7fff92))
* **deps:** pin FAPIgo v0.57.1 ([3e9c5dc](https://github.com/IDFoundry/OID4VCgo/commit/3e9c5dc3e16eb41d33ed70617930b88e495e7847))
* **ecdsafixed:** refuse an out-of-range signature instead of panicking ([0fa73ae](https://github.com/IDFoundry/OID4VCgo/commit/0fa73ae1570b168b476642bdd4d57019ee3838c4))
* **issuer:** mark error and Deferred Credential Responses no-store ([d3aaefd](https://github.com/IDFoundry/OID4VCgo/commit/d3aaefdcba10c9d741cc337e1e1c59b898c62dc2))
* **issuer:** OpenID4VCI and HAIP conformance at the credential endpoint ([6c77c01](https://github.com/IDFoundry/OID4VCgo/commit/6c77c0174906b15d3dba7cea2c0c1d5b7265a0fa))
* **issuer:** refuse a Credential Issuer Identifier with a query or fragment ([5469d34](https://github.com/IDFoundry/OID4VCgo/commit/5469d34444cef3129031bac7f796b96824d1c104))
* **issuer:** refuse a trust anchor in a key attestation's x5c, and check it at the issuer's clock ([ee536e5](https://github.com/IDFoundry/OID4VCgo/commit/ee536e5663ce68d10b9a2090941276ad621f9b51))
* **issuer:** sign only credentials of the configuration the token authorized ([822c6be](https://github.com/IDFoundry/OID4VCgo/commit/822c6be8144fd40eca480f5317f913787097c9a5))
* match JSON and CBOR member names exactly, and refuse duplicate CWT claims ([77a09b0](https://github.com/IDFoundry/OID4VCgo/commit/77a09b0bde0f90eae8191b8d42d7fb5b777da5e0))
* **registration:** check the registrar's certificate at the verification time ([e33cec0](https://github.com/IDFoundry/OID4VCgo/commit/e33cec0ae3b92b929e885e79152acc1f0c3da2c6))
* **sdjwtvc:** a disclosure's form by its arity, a non-string _sd_alg, and what Issue can sign ([d5ea252](https://github.com/IDFoundry/OID4VCgo/commit/d5ea252e9a1dbcf94a9506d6142aa7e6275b13ec))
* **sdjwtvc:** seal SD markers inside typed containers, and refuse the ones it can't ([abc68c1](https://github.com/IDFoundry/OID4VCgo/commit/abc68c1f674dd7a53927f21e41682e5ed7a6612c))
* **statuslist:** bind a status list's signer whenever the credential's issuer is known ([8c74352](https://github.com/IDFoundry/OID4VCgo/commit/8c743527d08fd64c8a39be0af9a38d6b8df1f595))
* **statuslist:** refuse to publish with a chain HAIP forbids ([2cbb71c](https://github.com/IDFoundry/OID4VCgo/commit/2cbb71c9bc9ffc8d06c84233377491038f88a9a1))
* **verifier:** answer same-device declines with a redirect_uri, and acknowledge unencrypted error responses ([0327719](https://github.com/IDFoundry/OID4VCgo/commit/0327719885bfdfecbcee573f044cc2c65def2198))
* **verifier:** give IssuerAuthorized a checked issuer name only ([547c4fd](https://github.com/IDFoundry/OID4VCgo/commit/547c4fdad6b13e3834f5ae477204ebe51be4df69))
* **verifier:** refuse a response carrying another request's presentation, and tighten what a response may carry ([6c5f397](https://github.com/IDFoundry/OID4VCgo/commit/6c5f397a543d77d0de52b30e2d2a3153039d8786))
* **wallet:** check an issued credential's certificate at its own time, and read only the status list ([45c9ed4](https://github.com/IDFoundry/OID4VCgo/commit/45c9ed42ba90bacf7818ae368732216c50a38636))
* **walletflow:** keep a presentation's copies presented once the Verifier has replied ([ed12e57](https://github.com/IDFoundry/OID4VCgo/commit/ed12e578dac6df38be8439be929d884281d7600b))
* **walletflow:** refresh and revoke credentials whose configuration has no scope ([e8f8a45](https://github.com/IDFoundry/OID4VCgo/commit/e8f8a45f2fd496d8c5019e184b4a7b2c56f652d2))
* **walletflow:** refuse a credential the wallet can't receive, and recheck a resumed issuance ([f15209d](https://github.com/IDFoundry/OID4VCgo/commit/f15209dc7e677bb53132bb2a615ce568595035d7))
* **walletflow:** request every credential_identifier the token grants ([1208b10](https://github.com/IDFoundry/OID4VCgo/commit/1208b102dc002413d460c9366ab04e485de74128))
* **walletflow:** sanitize the issuer's display text and colors ([5d2a66d](https://github.com/IDFoundry/OID4VCgo/commit/5d2a66df7930dd4aaed234c0a483132a4129606e))
* **walletflow:** tell the Verifier when the wallet refuses its request ([21ff492](https://github.com/IDFoundry/OID4VCgo/commit/21ff49292f7ca8e6319899576a5546b50add35ed))
* **walletflow:** track each copy's own status and expiry ([947a9f5](https://github.com/IDFoundry/OID4VCgo/commit/947a9f5d93493e97798af692efeda3a717137659))

## [0.45.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.44.0...v0.45.0) (2026-10-16)


### Features

* **sdjwtvc:** check issued claims against their published Type Metadata ([673ce00](https://github.com/IDFoundry/OID4VCgo/commit/673ce004cf7a1d8dc31b443701f5011baf23429c))


### Bug Fixes

* **mdoc:** accept an IssuerAuth x5chain in the protected header ([99a91cd](https://github.com/IDFoundry/OID4VCgo/commit/99a91cdf24c87e2647a81bddd2bdb55617b20c71))
* **sdjwtvc:** require HTTPS or data: rendering URIs in TypeMetadata ([49d7834](https://github.com/IDFoundry/OID4VCgo/commit/49d7834c960a3bd2fbefd5e1e32ff15eada319ac))
* **statuslist:** answer a historical status list request with 501 ([81f5c5a](https://github.com/IDFoundry/OID4VCgo/commit/81f5c5aec34fc9efb5c198f550c66bb7f7bf573e))
* **statuslist:** check a token signer's certificates at VerifyOptions.Now ([62f0c11](https://github.com/IDFoundry/OID4VCgo/commit/62f0c113dcd1726e4d3c16ca957e73978a524cd6))
* **walletflow:** don't fetch an expired credential's status list ([485c955](https://github.com/IDFoundry/OID4VCgo/commit/485c955c8ad0bd44d39d04524be7e5d2292c6d59))
* **wallet:** refuse a request with no nonce or dcql_query ([5530caf](https://github.com/IDFoundry/OID4VCgo/commit/5530cafdd129b4160df755354565268e6f268240))

## [0.44.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.43.0...v0.44.0) (2026-10-16)


### ⚠ BREAKING CHANGES

* **sdjwtvc:** sdjwtvc.Verify refuses an Issuer-signed JWT whose typ is vc+sd-jwt, and sdjwtvc.LegacyTypHeader is removed. Issuers still using vc+sd-jwt must move to dc+sd-jwt (sdjwtvc.TypHeader).
* **sdjwtvc:** sdjwtvc.Verify, and with it the verifier and wallet, refuses an SD-JWT VC that makes a sub-claim of cnf, status or another registered claim selectively disclosable, and sdjwtvc.Issue refuses SD markers in Claims.Status and Claims.CNF.
* **verifier:** a SD-JWT VC, Request Object or signed metadata whose x5c includes a self-signed certificate after the leaf is refused; send the chain without the trust anchor. With VerifyResponseRequest.Now (or mdocdcapi's Now) set, issuer certificates are checked at that instant, not the current time.
* **verifier:** RequireValidStatus and walletflow's CheckStatus refuse an SD-JWT VC's Status List Token that another issuer signed: its signer must sign with the key that signed the credential, or have a certificate naming the credential's iss. A deployment whose status lists come from a separate Status Issuer names it with verifier.RequireValidStatusFrom (a StatusIssuerPolicy) or walletflow.Config.StatusIssuers (status_issuers in the mobile libraries).

### Features

* **sdjwtvc:** aka_vcts, and match vct_values by a credential's other types ([56748de](https://github.com/IDFoundry/OID4VCgo/commit/56748de0231f28ff93cd7dc441c67013138dadaf))
* **verifier:** IssuerAuthorized, an explicit per-type issuer authorization check ([841b673](https://github.com/IDFoundry/OID4VCgo/commit/841b673fd290a55938008c96be010b86e1acb019))
* **verifier:** RequireValidStatusFrom accepts a separate Status Issuer ([a860065](https://github.com/IDFoundry/OID4VCgo/commit/a86006503de1df9f55277b03b0be3656b97e1544))
* **walletflow:** Config.StatusIssuers for issuers whose status lists a Status Issuer signs ([321a7a8](https://github.com/IDFoundry/OID4VCgo/commit/321a7a8c32463d7ac707b8ccae488449d4b8f085))
* **wallet:** name the Credential Issuer as the resource of pre-authorized code tokens ([166e39c](https://github.com/IDFoundry/OID4VCgo/commit/166e39c78398c52481df5de3ef71f45a4242a925))


### Bug Fixes

* refuse a COSE structure behind a CBOR tag other than its own ([bb2b8a1](https://github.com/IDFoundry/OID4VCgo/commit/bb2b8a1d007e2885818de55492def23871e43d99))
* **sdjwtvc:** accept only the dc+sd-jwt typ ([e6d055b](https://github.com/IDFoundry/OID4VCgo/commit/e6d055b5550a1ff4bdfcc97356b9e47f57c81bea))
* **sdjwtvc:** check a Key Binding JWT's exp and nbf ([ea51c0e](https://github.com/IDFoundry/OID4VCgo/commit/ea51c0ef984dbf2cd0d191b4a72d52c8001ecc4d))
* **sdjwtvc:** refuse selectively disclosable sub-claims of registered claims ([ec1e0df](https://github.com/IDFoundry/OID4VCgo/commit/ec1e0dfaad9a4f37c77889c3bf68eae6760c46b9))
* **statuslist:** refuse a truncated or corrupt status list ([de244fe](https://github.com/IDFoundry/OID4VCgo/commit/de244fe96cb54f137c24ff4cc7c9b9ab5d4062e1))
* **verifier:** accept a status list signed with the credential's own key, whatever names its certificate carries ([58e24ff](https://github.com/IDFoundry/OID4VCgo/commit/58e24ffa6f2d8fd838ccafd3bd39a69a22d3ebeb))
* **verifier:** refuse a status list another issuer signed ([e51915c](https://github.com/IDFoundry/OID4VCgo/commit/e51915c5ad582db6ddce2a842e931590bfeaa77a))
* **verifier:** refuse a trust anchor sent in x5c, and check certificates at the verification time ([8df41e8](https://github.com/IDFoundry/OID4VCgo/commit/8df41e8d14932b2a3c3ff2b290e8e5061eec068b))
* **verifier:** RequireIssuerName, an opt-in check that an SD-JWT VC's iss names its x5c certificate, in the verifier's X5CIssuerKeyResolver and the wallet's VerifyIssuedCredentialParams ([4ec198d](https://github.com/IDFoundry/OID4VCgo/commit/4ec198d4faa9f99ebb0096c3da39dba787d32fe8))
* **verifier:** report a malformed direct_post.jwt response as a verifier.Error ([59b75c6](https://github.com/IDFoundry/OID4VCgo/commit/59b75c61a4e77d0d3bef2f20d158f03d0e4cffde))

## [0.43.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.42.0...v0.43.0) (2026-10-15)


### ⚠ BREAKING CHANGES

* **deps:** in fapigo/server, a TokenEndpointRequest's Parameters() no longer includes resource: a deployment serving its own token-endpoint grant type (an OpenID4VCI pre-authorized code grant beside issuer, say) that reads Parameters()["resource"] must read Resources() instead, and pass them in IssueAccessTokenRequest.Resources. With opaque access tokens, the server now records each token's audience and serverresource.NewVerifier checks it. See FAPIgo's UPGRADING.md, v0.57.0.

### Features

* **sdjwtvc:** ErrKeyBinding for a Key Binding JWT that fails ([0884c0e](https://github.com/IDFoundry/OID4VCgo/commit/0884c0eb695e5ee55ddced51a564db49e71b1c5c))
* **verifier:** Error.Reason says why verification failed ([9d8a2cb](https://github.com/IDFoundry/OID4VCgo/commit/9d8a2cb159f4a6446689b9fd4d4546069cb30da2))
* **walletflow:** ErrTxCodeRefused for a PIN the issuer refused ([92639d7](https://github.com/IDFoundry/OID4VCgo/commit/92639d7a69fac055b9d204709bb27326c3edc12a))
* **wallet:** say which endpoint an Error came from ([852fa04](https://github.com/IDFoundry/OID4VCgo/commit/852fa044e7f5c0100b28392b8fbeaa0bd5b8f614))
* **wallet:** send resource through fapigo/client, so the token request names it too ([3e809aa](https://github.com/IDFoundry/OID4VCgo/commit/3e809aa0ac6e41c2a3c7411a6dff1ece113c57cc))


### Bug Fixes

* **deps:** pin FAPIgo v0.57.0 ([4b0b0ae](https://github.com/IDFoundry/OID4VCgo/commit/4b0b0ae926788a7c1e40d045a507f7a39395b056))

## [0.42.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.41.1...v0.42.0) (2026-10-15)


### ⚠ BREAKING CHANGES

* **wallet:** under AssuranceProduction, wallet.New (and so walletflow.New) refuses a Dependencies.HTTP other than nil or fapihttp.NewClient's client with its transport intact and no loopback exception.
* **deps:** under production assurance, FAPIgo now refuses a client.Dependencies.HTTP that isn't fapihttp.NewClient's client with its transport intact (no Proxy, custom dialer, clone, wrapper such as an OpenTelemetry RoundTripper, or TLS verification change after construction), a JWKS key source fetched over any other client, and, with OpenID Federation, such a FederationHTTP. A walletflow wallet given Dependencies.HTTP, and an issuer or verifier deployment wiring fapigo/client, fapigo/server or keys.NewJWKSIssuerKeySource, must build that client with fapihttp.NewClient and set mutual TLS, a private CA (TransportConfig.RootCAs) or pinning in its TransportConfig. See FAPIgo's UPGRADING.md, v0.56.0.
* **issuer:** CredentialHandler, DeferredCredentialHandler and NotificationEndpointHandler refuse a URL other than the one Config.Endpoints publishes for them. Leave URL nil, or set it to that.
* **verifier:** Transactions.Begin refuses a query its TransactionsConfig.Verify can't verify an answer to (see above), where it used to create a request every answer to which would fail.
* **verifier:** for an mdoc, IssuerChain is the verified path, which can differ from the presented x5chain, and is nil when MdocIssuerKeys/IssuerKeys isn't an MdocIssuerChainResolver; a trusted_authorities query then fails for that credential.
* **walletflow:** Presentation.Decline's Presented.DCAPIResponse for a DC API request is {"error": "access_denied"} rather than {"response": <JWE>}. A Verifier page reading the decline should check data.error before data.response.
* **issuer:** under AssuranceProduction, CreateCredentialOffer refuses an offer with a pre-authorized code grant. Use CreatePreAuthorizedOffer instead.
* **issuer:** issuer.New refuses a credential configuration whose jwt proof type sets KeyAttestationsRequired; put the requirement on the attestation proof type instead. A Credential Request with more than one key attestation is refused with invalid_proof.
* **issuer:** a PreAuthorizedCodeStore must return ErrTxCodeRequired when the record has a TxCode and wantTxCode is empty (without counting an attempt), and ErrTxCodeUnexpected when the record has none and wantTxCode isn't empty (without consuming the code); issuertest.TestPreAuthorizedCodeStoreContract checks both. Token requests with a DPoP proof that doesn't verify get invalid_dpop_proof rather than invalid_request.
* **dcql:** dcql.Query.Validate, and so verifier.New, BuildAuthorizationRequest and the wallet's request parsing, refuse an empty claims, claim_sets or values array, a values element that isn't a string, integer or boolean, and an mso_mdoc claims path that isn't two strings. Leave an empty array out instead.
* under AssuranceProduction, issuer.New refuses a self-signed SDJWTSigner.IssuerCertificate or MdocSigner.X5Chain leaf, and verifier.New a self-signed ClientCertificate; use certificates issued by a CA the other side trusts. issuer.New also refuses a signer whose certificate's key isn't its own, at any assurance, and SignMetadataJWS refuses a self-signed certificate.
* **mdoc:** verifier.VerifyResponse, mdocdcapi.VerifyResponse and the proximity reader refuse a Photo ID (org.iso.23220.1) or EU PID (eu.europa.ec.eudi.pid.1) whose disclosed issuing_country isn't the document signer certificate's countryName, or whose issuing_jurisdiction isn't its stateOrProvinceName when it has one. Issuers set issuing_country to their own country.
* **verifier:** verifier.New refuses an EncValuesSupported value other than A128GCM, A192GCM or A256GCM, and, under AssuranceProduction, a list without both A128GCM and A256GCM. haip.RecommendedVerifierConfig already lists both.
* **issuer:** issuer.New refuses a Config with ResponseEncryption and no RequestEncryption. Configure RequestEncryption too (it can stay optional, Required false), or drop ResponseEncryption.
* under AssuranceProduction, issuer.New refuses a Dependencies.Random other than crypto/rand.Reader, any http URL in its Config, and an AttestationVerifier without AttestationStatus unless Config.NoAttestationStatusCheck is set; verifier.NewTransactions refuses a config with neither Accept nor NoStatusCheck. Use crypto/rand.Reader and https URLs; set AttestationStatus (an issuer.AttestationStatusChecker) and Accept (e.g. a status list check), or the explicit opt-outs.

### Features

* **issuer:** CreatePreAuthorizedOffer builds a pre-authorized offer in one step ([cf738d4](https://github.com/IDFoundry/OID4VCgo/commit/cf738d4bc4b7feb87b0337b20c622568c96bc5e4))
* **proximity:** WithIssuerRootsByDocType for the reader ([29ff39f](https://github.com/IDFoundry/OID4VCgo/commit/29ff39f7546d1be131e6db18e42fdbc16066af66))
* **registration:** register claims for a given type of credential ([9aef1a9](https://github.com/IDFoundry/OID4VCgo/commit/9aef1a91e41c9389803d9088e3a004efa481ab8f))
* send intermediate certificates in x5c, and refuse self-signed signers in production ([6184dd7](https://github.com/IDFoundry/OID4VCgo/commit/6184dd770873369f9c6e635336d7c28d52737e60))
* **verifier:** hold each mdoc document type to its own issuer roots ([96c037e](https://github.com/IDFoundry/OID4VCgo/commit/96c037e21c6e3fc4126f3cb942d2c9e80690313e))
* **verifier:** RequireValidStatus, an Accept that refuses non-VALID credentials ([90c4df0](https://github.com/IDFoundry/OID4VCgo/commit/90c4df0b531cd341d307d3b9e2f76d7010ee7d27))
* **wallet:** name the Credential Issuer as the authorization request's resource ([7619685](https://github.com/IDFoundry/OID4VCgo/commit/7619685af5b41c39042e0ea501769d85b3166d7e))
* **wallet:** present SD-JWT VC claims addressed into arrays ([b9f23fc](https://github.com/IDFoundry/OID4VCgo/commit/b9f23fc871af69ce945298c2c8f7dd499ae40b8d))
* **wallet:** show the holder which mdoc elements a verifier will keep ([86e31a7](https://github.com/IDFoundry/OID4VCgo/commit/86e31a7a0e59c1884c14e55f8837e67fc5f19436))
* **wallet:** verify signed Credential Issuer Metadata ([8375145](https://github.com/IDFoundry/OID4VCgo/commit/83751450529f6d5fcded81d73492664e6cc0d4f6))


### Bug Fixes

* count a tx_code description's characters, not its bytes ([2fa02e7](https://github.com/IDFoundry/OID4VCgo/commit/2fa02e7f4136389822c9b20df13fdf795574cacc))
* **dcql:** bound a query's size ([97acfa7](https://github.com/IDFoundry/OID4VCgo/commit/97acfa7f223ff448ae4d96525025f3e0ddfeb5dd))
* **dcql:** convert an mdoc's CBOR value to JSON before matching values ([2837c4a](https://github.com/IDFoundry/OID4VCgo/commit/2837c4a8c15d72c73c929e878afe56d2b23b8ec9))
* **dcql:** refuse claims queries OpenID4VP rules out ([b6dacd8](https://github.com/IDFoundry/OID4VCgo/commit/b6dacd8897d8c1e3a420833ae74353b10f53351c))
* **deps:** pin FAPIgo v0.56.0 ([9a8046e](https://github.com/IDFoundry/OID4VCgo/commit/9a8046ecfc83b1c30d29c5c74a58bb400b645d8b))
* **issuer:** build production pre-authorized offers only with CreatePreAuthorizedOffer ([26b61cb](https://github.com/IDFoundry/OID4VCgo/commit/26b61cb76f86fb99ed58b46979548578471a0a69))
* **issuer:** default handler URLs to the published endpoints, and refuse others ([f81fe00](https://github.com/IDFoundry/OID4VCgo/commit/f81fe00a1a795bc3637a0d908fa6551481f6aa39))
* **issuer:** keep error_description to the characters it allows ([92461d0](https://github.com/IDFoundry/OID4VCgo/commit/92461d016a3117d97a5f685194f217a3b856057b))
* **issuer:** refuse proof configurations and requests Appendix F rules out ([6ec13cc](https://github.com/IDFoundry/OID4VCgo/commit/6ec13cc6b1173ad95def95b942bcdf7bac2c0467))
* **issuer:** refuse response encryption without request encryption ([69a87bd](https://github.com/IDFoundry/OID4VCgo/commit/69a87bd5b5cf4e1b410da464580e8b43d46af75f))
* **issuer:** report tx_code and DPoP errors at the token endpoint as OID4VCI says ([3ce3595](https://github.com/IDFoundry/OID4VCgo/commit/3ce35951b4ce9e50d609e8dae74b3626743768ba))
* **mdoc:** bound the CBOR an untrusted mdoc decodes to ([8d7c1cf](https://github.com/IDFoundry/OID4VCgo/commit/8d7c1cfe2c219dc043965225206558f10f8ac404))
* **mdoc:** hold a photo ID's and a PID's issuing_country to the document signer ([e40d4b6](https://github.com/IDFoundry/OID4VCgo/commit/e40d4b63ac575e05134e1b201b2ada4d5d80762e))
* **mdoc:** refuse an empty document signer path instead of panicking ([c131fb0](https://github.com/IDFoundry/OID4VCgo/commit/c131fb0908de902aea8660ac1f3da50abbcf6ab4))
* read a parameterised application/jwt Content-Type as encrypted ([3dc28c8](https://github.com/IDFoundry/OID4VCgo/commit/3dc28c838e5b5c4f242fa62e802a64819e5c1085))
* refuse production configurations that would weaken issuance or verification ([ba1dadb](https://github.com/IDFoundry/OID4VCgo/commit/ba1dadbe11424e267dd683eacec4bddbea0f9289))
* **statuslist:** read one status in constant memory, not the whole list ([7fbe695](https://github.com/IDFoundry/OID4VCgo/commit/7fbe69555b77d4c9c20fb821f99c858afec7e406))
* **statuslist:** return INVALID with every error, and add RequireValid ([df1495e](https://github.com/IDFoundry/OID4VCgo/commit/df1495e5724924ea77269f7335024e7c96871a11))
* **verifier:** advertise only enc values it can decrypt, and HAIP's pair in production ([069c88b](https://github.com/IDFoundry/OID4VCgo/commit/069c88b68deeee31b17ab482e71aba260187f53c))
* **verifier:** discard a presentation that fails, not the whole response ([145d928](https://github.com/IDFoundry/OID4VCgo/commit/145d92888ba794a3832abc411b7afebde0ea5271))
* **verifier:** hand out only the verified mdoc issuer chain ([03fa2f4](https://github.com/IDFoundry/OID4VCgo/commit/03fa2f42c3b3b019c196f24c06759348955caab6))
* **verifier:** refuse requests Transactions can't verify, and answer its own faults with 500 ([6fab9e3](https://github.com/IDFoundry/OID4VCgo/commit/6fab9e3eb6b48fd0b606c3fa00be26d4e93be5b7))
* **wallet:** default to fapihttp's hardened client, and follow no redirect ([f437ddd](https://github.com/IDFoundry/OID4VCgo/commit/f437ddd885bfade5b0523033c75ef7869dff849a))
* **wallet:** encrypt a presentation to an ECDH-ES key with the strongest enc ([b3bdb56](https://github.com/IDFoundry/OID4VCgo/commit/b3bdb561295ccebab912793ccaf4d3bdf6740603))
* **walletflow:** decline a DC API request with Appendix A.4's error object ([cc3424f](https://github.com/IDFoundry/OID4VCgo/commit/cc3424f44782303b5b0e7f20cf16374771cfcbb5))
* **walletflow:** don't present a credential refreshed since the holder was shown it ([f6d7acf](https://github.com/IDFoundry/OID4VCgo/commit/f6d7acf77a938a8ebe6eced3d07c14a142072e79))
* **wallet:** honour require_cryptographic_holder_binding when presenting ([5f79e00](https://github.com/IDFoundry/OID4VCgo/commit/5f79e00984c6f9cc106c78842f89bda9111a228d))
* **wallet:** inflate a compressed Credential Response to at most 16 MiB ([0ef30c6](https://github.com/IDFoundry/OID4VCgo/commit/0ef30c61b4dfd989bb8408619b2a0d9bc3308bdd))
* **wallet:** issue in plaintext when optional encryption can't be used ([f0c42c2](https://github.com/IDFoundry/OID4VCgo/commit/f0c42c2e2968d209bd41960fc2b212234c87991a))
* **wallet:** take only fapihttp's hardened HTTP client in production ([33468fc](https://github.com/IDFoundry/OID4VCgo/commit/33468fc417b4af8853dc3e46468e9834ad37da0a))

## [0.41.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.41.0...v0.41.1) (2026-10-14)


### Bug Fixes

* **wallet:** name always-disclosed claims in a selection's preview too ([0afdb2c](https://github.com/IDFoundry/OID4VCgo/commit/0afdb2c5e86c8078e34d93d6e45440893332d9d6))

## [0.41.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.40.1...v0.41.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* **deps:** an application pairing OID4VCgo with fapigo/server gets FAPIgo v0.55.0's changes. A server.Config that isn't OAuthOnly must set Subjects; server.PublicSubjects keeps every sub as it is. Code reading resource.AuthorizationContext.Subject reads InternalSubject instead; SubjectKind keeps its name. See FAPIgo's UPGRADING.md for v0.55.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.55.0 ([294be98](https://github.com/IDFoundry/OID4VCgo/commit/294be98445b7698d3d77347a8ad795fcafc64e56))

## [0.40.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.40.0...v0.40.1) (2026-10-12)


### Bug Fixes

* **deps:** update fxamacker/cbor to v2.9.6 ([e416737](https://github.com/IDFoundry/OID4VCgo/commit/e4167379cc865d2ce44957d4c4f8559ed09286aa))

## [0.40.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.39.0...v0.40.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* **deps:** an application pairing OID4VCgo with fapigo/server gets FAPIgo v0.54.0's changes. CompleteAuthorization refuses an Authorize whose authentication time is in the future; pass the time the user authenticated to NewAuthenticationContext, which also refuses one before 1970. The fapigo client refuses an ID token whose auth_time is in the future. Under production assurance with CIBA, keep MaxBackchannelAuthenticationRequestLifetime at 60 minutes or less, and keep openid in a CIBA approval's granted scope. See FAPIgo's UPGRADING.md for v0.54.0.
* **statuslist:** a Status List Token without an iat, or issued more than a minute in the future, is refused. Set VerifyOptions.MaxClockSkew for a status list issuer whose clock runs further ahead, and MaxAge to bound how stale a list may be.
* **verifier:** VerifyResponse and mdocdcapi.VerifyResponse, with X5ChainIssuerKeyResolver, refuse an mdoc whose document signer certificate's countryName differs from its IACA's (or neither has one, which Annex B makes mandatory), which was signed outside the DS certificate's validity, or whose mDL issuing_country or issuing_jurisdiction doesn't match the DS certificate. trusted_authorities fails for a credential whose header chain didn't sign it. mdocdcapi.Verified.IssuerChain is nil in that case.
* **dcql:** with AKITrustedAuthoritiesChecker.Roots, an "aki" value naming an intermediate CA whose Subject Key Identifier isn't derived from its key (method 1 SHA-1, or SHA-256 truncated to 160 bits) no longer matches. Name the trust anchor, or the intermediate's key-derived identifier.

### Features

* **issuer:** redeem a pre-authorized code without issuing its token ([20d2be8](https://github.com/IDFoundry/OID4VCgo/commit/20d2be831abba0ed18acb7af28a4e889472d1cd1))
* **mdoc:** compute DeviceMac from an ECDH shared secret ([791b329](https://github.com/IDFoundry/OID4VCgo/commit/791b3294d68386d4a3cd5fa65716293c372cbd30))
* **mdocdcapi:** report the requested elements a document didn't disclose ([3145a5c](https://github.com/IDFoundry/OID4VCgo/commit/3145a5c1cb74840fc6921bc21f6f3af605bd61fb))
* **proximity:** answer with MAC device authentication ([b7c164e](https://github.com/IDFoundry/OID4VCgo/commit/b7c164e35a72f49909e4558b268879a9fe03cca7))
* **walletflow:** prefer MAC device authentication in person ([d5fd7b8](https://github.com/IDFoundry/OID4VCgo/commit/d5fd7b8aecf62ddad2042df6847eff861dc2a340))
* **wallet:** the preview names the claims every presentation discloses, and the copy that's sent ([5c1c6b0](https://github.com/IDFoundry/OID4VCgo/commit/5c1c6b0e432dfd776e91e67c02b5f1d5dc8484cd))


### Bug Fixes

* **android:** keep a holder key in StrongBox rather than move it to the TEE to agree keys ([fdf676c](https://github.com/IDFoundry/OID4VCgo/commit/fdf676c93743c0a3efc61f184c3b6be35573b486))
* compare JWT times instead of negating ages, and refuse dates outside 1970–9999 ([9197622](https://github.com/IDFoundry/OID4VCgo/commit/91976222e2820df294dd33ad7c35400e3002acbd))
* **dcql:** match an intermediate CA only by a key identifier derived from its key ([a7fadf0](https://github.com/IDFoundry/OID4VCgo/commit/a7fadf091d7e6828c91f7e69803ec23be2e32e26))
* **deps:** pin FAPIgo v0.54.0 ([5af8405](https://github.com/IDFoundry/OID4VCgo/commit/5af84058f8d2de58fd7f7c98506e1c3517e29068))
* **issuer:** a pointer client-authentication choice, and deferred notification_ids bound to the holder ([9972b2e](https://github.com/IDFoundry/OID4VCgo/commit/9972b2e63e4f24bdaa477577159c426502e5ebc4))
* **jwk:** refuse small-order Ed25519 keys, and give each key one thumbprint ([f2c457c](https://github.com/IDFoundry/OID4VCgo/commit/f2c457c2e336eef5bfb87c14d10fc0d08ec8530d))
* **proximity:** limit what one DeviceRequest may ask for ([c73a2b5](https://github.com/IDFoundry/OID4VCgo/commit/c73a2b5612a35bb00f124de847d68f10926f6b02))
* **statuslist:** require a Status List Token's iat, and allow a maximum age ([604f5c2](https://github.com/IDFoundry/OID4VCgo/commit/604f5c221cb7f735fa8ef7baf875b566a1710e3e))
* **verifier:** tie an issuer's chain to the key that verified it, and check mdoc document signers ([74bdf8b](https://github.com/IDFoundry/OID4VCgo/commit/74bdf8bcf30b79963607fb14d9d62b859388cfa6))
* **walletflow:** an issuance's keys survive another closing, and a batch's copies must agree ([2960f37](https://github.com/IDFoundry/OID4VCgo/commit/2960f37c5320d79e96de5edba0d017fe587bd711))
* **walletflow:** trust an in-person reader only when every document request is signed by it ([a3945bc](https://github.com/IDFoundry/OID4VCgo/commit/a3945bc6a45654650d67cfd44c1cb6dcd9784954))

## [0.39.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.38.0...v0.39.0) (2026-10-10)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo v0.53.0's breaking changes reach applications that use its server beside OID4VCgo's issuer. server.NewSubjectID refuses a value over 255 bytes or outside printable ASCII: use a stable ID of your own as the subject, not a DID or an email address. Under production assurance, server.New refuses Limits outside FAPI 2.0's (MaxClockSkew outside 10 to 60 seconds, an authorization code lifetime over 60 seconds, a pushed request lifetime of 600 seconds or more, a request object lifetime over 60 minutes): start from server.RecommendedLimits, as haip does. A CIBA endpoint can't be combined with OAuthOnly, and a CIBA request needs openid. An id_token_hint or claims sub is now enforced. Sealer and cookie keys that are one byte repeated are refused. See FAPIgo's UPGRADING.md for v0.53.0.
* **issuer:** under AssuranceProduction with Dependencies.PreAuthorizedCodes set, and a PreAuthorizedCodeClientAuthentication other than VerifiedPreAuthorizedCode, issuer.New refuses a Limits.MaxDPoPClockSkew under 10 seconds (zero included) or over 60. Set it to 10 seconds.

### Bug Fixes

* **deps:** pin FAPIgo v0.53.0 ([#542](https://github.com/IDFoundry/OID4VCgo/issues/542)) ([464eeae](https://github.com/IDFoundry/OID4VCgo/commit/464eeaecaa91afd00c6a778022cd9bb0c31f1b16))
* **issuer:** hold the DPoP clock skew to FAPI 2.0's bounds under production ([#542](https://github.com/IDFoundry/OID4VCgo/issues/542)) ([464eeae](https://github.com/IDFoundry/OID4VCgo/commit/464eeaecaa91afd00c6a778022cd9bb0c31f1b16))

## [0.38.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.37.1...v0.38.0) (2026-10-10)


### Features

* **walletflow:** ErrMalformedRequest for a Digital Credentials API request that can't be parsed ([76bf989](https://github.com/IDFoundry/OID4VCgo/commit/76bf98931d6cabedf5e3c019349f89405a3358dc))

## [0.37.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.37.0...v0.37.1) (2026-10-09)


### Bug Fixes

* **issuer:** accept only an end user's access token at the Credential Endpoint ([f9f8d4d](https://github.com/IDFoundry/OID4VCgo/commit/f9f8d4d5709958bb1a81e604074b4659bb0a93b1))

## [0.37.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.36.0...v0.37.0) (2026-10-09)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo v0.52.0's breaking changes reach applications that use its packages beside OID4VCgo's. A deployment of issuer with fapigo/server or fapigo/serverresource at production assurance must set server.Config.Deployment (and resource.Config's), in place of HorizontallyScaled, and give X5CAttesterChain an anchor source declaring keys.KeySourceAssurance LiveFetchHardened (server.StaticAttesterAnchors and StaticAttesterTrustAnchors do). Every extension.Definition registered beside oid4vci.IssuerStateExtension must set Sensitivity. A client.TokenSet built by hand for RefreshTokens must set Issuer. keys.NewKeyManagerFromSigners takes []keys.SignerSpec. Go 1.26.9 or later is now required, as FAPIgo's go.mod requires it. See FAPIgo's UPGRADING.md for v0.52.0.

### Bug Fixes

* **deps:** pin FAPIgo v0.52.1 ([4155b0d](https://github.com/IDFoundry/OID4VCgo/commit/4155b0db4a69f840985fc1b0ee2c28e00200ad67))

## [0.36.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.35.0...v0.36.0) (2026-10-09)


### Features

* **proximity:** the holder offers mdoc central client mode, or both modes ([797466d](https://github.com/IDFoundry/OID4VCgo/commit/797466d9e3643408828b7735922dbabe295076c4))
* **walletflow:** pin hosts' certificates for the wallet's HTTPS requests (`Config.TLSPins`) ([#506](https://github.com/IDFoundry/OID4VCgo/issues/506)) ([055d13b](https://github.com/IDFoundry/OID4VCgo/commit/055d13bd2079cbd41deaea1fe95859d302f9738c))

## [0.35.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.34.0...v0.35.0) (2026-10-08)


### Features

* **proximity:** reader authentication, status 12, case-sensitive keys ([ae8cdb9](https://github.com/IDFoundry/OID4VCgo/commit/ae8cdb95136ef8d059d41a071e05ece02857d1d8))


### Bug Fixes

* **deps:** pin FAPIgo v0.50.1 ([2bc0e73](https://github.com/IDFoundry/OID4VCgo/commit/2bc0e732c1f01f3cb6655f62403616d7a0d75dec))
* **deps:** pin FAPIgo v0.51.0 ([c92b0cd](https://github.com/IDFoundry/OID4VCgo/commit/c92b0cd23e4a518b8447c4a15c0cf536892cb68b))

## [0.34.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.33.0...v0.34.0) (2026-10-06)


### Features

* **walletflow:** answer OpenID4VP requests over the Digital Credentials API ([#471](https://github.com/IDFoundry/OID4VCgo/issues/471)) ([b640739](https://github.com/IDFoundry/OID4VCgo/commit/b64073941d54f5c423f83a28bc35a6fd7f93347a))


### Bug Fixes

* **walletflow:** let an abandoned authorization begin again ([#467](https://github.com/IDFoundry/OID4VCgo/issues/467)) ([ae5f09b](https://github.com/IDFoundry/OID4VCgo/commit/ae5f09bc48d655efb3603041c7a469d7c2bf1b28))
* **walletflow:** retire an authorization begun again; refuse unsigned DC API requests on request ([471b7c2](https://github.com/IDFoundry/OID4VCgo/commit/471b7c2de20f3f8313d48eacc74e66b290eb0611))

## [0.33.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.32.0...v0.33.0) (2026-10-06)


### ⚠ BREAKING CHANGES

* **proximity:** `BuildDeviceResponse` takes the `DocRequest` it answers in place of its docType — `BuildDeviceResponse(req, issuerSigned, holder, sessionTranscriptBytes, elements)` — and refuses elements the request doesn't list: pass the `DocRequest` from `ParseDeviceRequest` ([06df34b](https://github.com/IDFoundry/OID4VCgo/commit/06df34b))
* verifier.VerifyResponseRequest needs ExpectedOrigins whenever Origin is set. Pass the ExpectedOrigins field of the BuildDCAPIAuthorizationRequestResult the request came from, and set Origin to this Verifier's own origin, never to a value from the response's HTTP request.

### Features

* check mdoc reader certificates' purpose and optionally require a trusted reader ([eb7fe8b](https://github.com/IDFoundry/OID4VCgo/commit/eb7fe8b9e3f6959dec47d872376ff53b679ba0f3))


### Bug Fixes

* bound the work a Digital Credentials API request can cause ([f2c8bac](https://github.com/IDFoundry/OID4VCgo/commit/f2c8bac0709a87371002f2949b43452219f1442c))
* **mobile:** warn of linkable presentations in the iOS document provider ([6b2b6c8](https://github.com/IDFoundry/OID4VCgo/commit/6b2b6c8e008f7909c2e2794c9a36f823aad2d253))
* **proximity:** disclose only requested elements; reader clock skew and document signer policy ([06df34b](https://github.com/IDFoundry/OID4VCgo/commit/06df34b))
* **proximity:** stop an empty message crashing the reader; check document signers by default ([fef1a60](https://github.com/IDFoundry/OID4VCgo/commit/fef1a60ab17c2226f85d2b366dace8899c5225a5))
* **proximity:** take the issuer algorithm from its certificate, expose the MSO status ([c854dae](https://github.com/IDFoundry/OID4VCgo/commit/c854daedc81c002c72897ee12ad8ba375e49d841))
* verify a DC API response's origin against the request; tighten unsigned-request trust ([a054621](https://github.com/IDFoundry/OID4VCgo/commit/a054621379a067c9f6ccfee54e8a92ad0c366ce2))

## [0.32.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.31.1...v0.32.0) (2026-10-06)


### Features

* **mdocdcapi:** answer an org-iso-mdoc request as a wallet ([1efa2c4](https://github.com/IDFoundry/OID4VCgo/commit/1efa2c48421c173bc784c7ac31bd1767a76bd6ce))
* **mdocdcapi:** verify ISO mdoc presented over the Digital Credentials API ([bbf2925](https://github.com/IDFoundry/OID4VCgo/commit/bbf2925891b9ab6514434cdcb862a20a4dd61978))
* **proximity:** ISO/IEC 18013-5 in-person presentation over BLE, holder and reader sides ([#439](https://github.com/IDFoundry/OID4VCgo/pull/439)) ([75211ad](https://github.com/IDFoundry/OID4VCgo/commit/75211ad))
* **wallet:** accept unsigned and multi-signed DC API requests ([6ac6709](https://github.com/IDFoundry/OID4VCgo/commit/6ac67092872584c59c015c833a581c3ee6e03355))
* **walletflow:** present an mdoc over the Digital Credentials API ([de2fcec](https://github.com/IDFoundry/OID4VCgo/commit/de2fcec8f0564277b05208401f73b7a38e005723))

## [0.31.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.31.0...v0.31.1) (2026-10-05)


### Bug Fixes

* bind the Wallet Provider's trust anchor to its provider ([c955299](https://github.com/IDFoundry/OID4VCgo/commit/c9552999a022a73b6355002ceaeff5ca42889d73))

## [0.31.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.30.1...v0.31.0) (2026-10-05)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo's own breaking changes since v0.48.1 reach integrators who use its packages beside OID4VCgo, e.g. an issuer's Authorization Server or resource verifier. Among them: server.RegisteredAttesterKeys needs Keys, a keys.AttesterKeySource of the attesters' own keys (keys.StaticAttesterKeys); resource.Config needs Assurance; production assurance refuses loopback http issuers and endpoints and needs a hardened CIBA notifier; prompt=login is enforced at CompleteAuthorization; and a federation Resolve Response is trusted only from the named resolver. See FAPIgo's CHANGELOG.

### Features

* **dcql:** add SDJWTVCQuery, MdocQuery and KeyPath ([b509fea](https://github.com/IDFoundry/OID4VCgo/commit/b509fea0b97ef1a49f61ac1a980799b21a72d935))
* **verifier:** allow issuer clock skew on presented credentials ([bbad51f](https://github.com/IDFoundry/OID4VCgo/commit/bbad51fe5a97c121a70f2d250b864b12266a9a65))


### Bug Fixes

* **deps:** pin FAPIgo v0.50.0 ([a52a260](https://github.com/IDFoundry/OID4VCgo/commit/a52a2600395d83335d32861bd53e49928006293d), [6710083](https://github.com/IDFoundry/OID4VCgo/commit/6710083349e4d46e5036cae803d3f604390067d6))
* **haip:** declare the recommendations with public types ([5da504e](https://github.com/IDFoundry/OID4VCgo/commit/5da504ec7295abea58c5daea6b0317a9c1337325))
* name only public types in exported declarations ([deb3ad3](https://github.com/IDFoundry/OID4VCgo/commit/deb3ad30fd2c56a7bf265af6135678701db93e94))
* **verifier:** don't present a refused answer as the holder's doing ([dd4e608](https://github.com/IDFoundry/OID4VCgo/commit/dd4e60825e548918d59efecff431b01411257605))

## [0.30.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.30.0...v0.30.1) (2026-10-04)


### Bug Fixes

* **wallet:** allow a minute of issuer clock skew on received credentials ([9672adb](https://github.com/IDFoundry/OID4VCgo/commit/9672adb679f05e952abbdcc02301a2bf57355563))

## [0.30.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.29.0...v0.30.0) (2026-10-04)


### ⚠ BREAKING CHANGES

* **walletflow:** a walletflow.Wallet outside Development no longer reaches issuers, Authorization Servers or Verifiers at private, loopback or link-local addresses, or follows redirects, by default; set Dependencies.HTTP to a client that does if a deployment needs it. Presentation.Respond can return ErrLinkable.
* **issuer:** issuer.PreAuthorizedCodeStore.Consume takes a fourth argument, maxAttempts (0 or less: no limit), and must invalidate the code and return issuer.ErrTooManyTxCodeAttempts, without comparing, once the code has maxAttempts wrong guesses, and invalidate it when a wrong guess reaches maxAttempts, atomically with the comparison. Custom store implementations need updating; issuertest's contract covers it.
* **dcql:** Query.Validate (and so the verifier and wallet) refuses a dc+sd-jwt Credential Query without vct_values and an mso_mdoc one without doctype_value; NewSDJWTVCMeta and NewMdocMeta refuse empty input.
* **registration:** Verify requires the registrar's iss to be a URI SAN of its signing certificate: reissue registrar certificates with one.
* Certificate chains with a nil root pool, or a CA certificate as the leaf, no longer verify.
* **verifier:** New under AssuranceProduction requires Dependencies.Random to be crypto/rand.Reader; Transactions.Begin requires a browser binding of at least 16 bytes; VerifiedCredential.StatusListRef returns an error for an mdoc whose status is only an identifier list.

### Features

* **verifier:** add ClientIDForCertificate, and check carried registrations ([d1afd1e](https://github.com/IDFoundry/OID4VCgo/commit/d1afd1edc8663cab6d5663e5887386cad5b4951b))


### Bug Fixes

* bound the demo's public state, and hide the offer code until revealed ([6441298](https://github.com/IDFoundry/OID4VCgo/commit/6441298018753ae95324d7d6f7ded7cca853554d))
* harden trust anchors, DCQL types, registrar trust and status checks ([3d38e88](https://github.com/IDFoundry/OID4VCgo/commit/3d38e88271b37947de7a29cc93e30424afc5b2d9))
* **issuer:** bound tx_code guesses atomically, and tighten the endpoints ([1f90d73](https://github.com/IDFoundry/OID4VCgo/commit/1f90d735d41065a5c7753c090d9947058238e011))
* **walletflow:** recheck linkability at Respond, and harden the default client ([05f0c03](https://github.com/IDFoundry/OID4VCgo/commit/05f0c03fd9032b274bb9cce1ee711fde6ad76fc4))

## [0.29.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.28.0...v0.29.0) (2026-10-04)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo's Server.RevokeToken returns (TokenRevocationResult, error) instead of error. Code built on this version of OID4VCgo that calls fapigo/server's RevokeToken itself must take the result, or discard it with _, err := srv.RevokeToken(...) (FAPIgo's UPGRADING.md, v0.48.0).

### Features

* carry and check verifier registrations in verifier_info ([93fc83a](https://github.com/IDFoundry/OID4VCgo/commit/93fc83a27413e2b04833665198b4d4ca6644ce53))
* **wallet:** ErrUntrustedVerifier for a request from an untrusted Verifier ([7495d50](https://github.com/IDFoundry/OID4VCgo/commit/7495d50b73431ffa83985acd1dfa02cc753c324f))


### Bug Fixes

* **deps:** pin FAPIgo v0.48.1 ([fe3dec3](https://github.com/IDFoundry/OID4VCgo/commit/fe3dec3dde6822d70d31489667c6cd9f07e31fbd), [7b0002a](https://github.com/IDFoundry/OID4VCgo/commit/7b0002a3a7ae74768c139a211e4360cbb9a93277))

## [0.28.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.27.0...v0.28.0) (2026-10-04)


### Features

* **walletflow:** choose credential copies per presentation or per verifier ([321785a](https://github.com/IDFoundry/OID4VCgo/commit/321785a39ff60d5c4856c90f840856687152a156))
* **walletflow:** report when presentations of a credential can be linked ([3f7a42e](https://github.com/IDFoundry/OID4VCgo/commit/3f7a42ee96536d8c53b398e89af19517cb390ec3))
* **walletflow:** reuse the least-shown copy once every copy has been presented ([0743641](https://github.com/IDFoundry/OID4VCgo/commit/0743641a05fcf6ae48eb8aa084f3a7ad774a8bbb))


## [0.27.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.26.0...v0.27.0) (2026-10-04)


### ⚠ BREAKING CHANGES

* **deps:** an Authorization Server built on fapigo/server now refuses to redeem a refresh token issued to an attested client unless the refresh request's Client Attestation is for the same instance key: invalid_grant, "refresh_token was issued to another client instance". A wallet must keep the instance key it received the refresh token with, and refresh with it, as walletflow does. Refresh tokens issued before this version have no recorded key and stay redeemable.

### Features

* **issuer:** let a pre-authorized code's Token Response carry a refresh token ([4d2c461](https://github.com/IDFoundry/OID4VCgo/commit/4d2c461278da2cfb02b2bd48f500387c13fa5ccf))
* **walletflow:** refresh a credential's copies with a refresh token ([0c6ccc2](https://github.com/IDFoundry/OID4VCgo/commit/0c6ccc27534fb116aa0c21be59b11287b784d402))
* **walletflow:** refresh credentials received with a pre-authorized code ([9e2b110](https://github.com/IDFoundry/OID4VCgo/commit/9e2b110445ce9a770fbd2b289a871eb1346551af))
* **walletflow:** revoke a refresh token when its last credential is deleted ([6f3ce24](https://github.com/IDFoundry/OID4VCgo/commit/6f3ce243fb38b05af60b6abb65ea9508af3e57bf))
* **wallet:** read a pre-authorized code Token Response's refresh token ([6ad3cd4](https://github.com/IDFoundry/OID4VCgo/commit/6ad3cd4e7363fbae1b08f1707283a93c8b2750d6))
* **wallet:** read an Authorization Server's revocation endpoint ([2d69e72](https://github.com/IDFoundry/OID4VCgo/commit/2d69e720da90f06f80069e65416c27aa7d6e3187))


### Bug Fixes

* **dcql:** let credential sets that share a query each take one option ([db9afce](https://github.com/IDFoundry/OID4VCgo/commit/db9afce275578835c091dbc1b7c2824b1c7abe13))
* **deps:** pin FAPIgo v0.47.0, binding refresh tokens to the wallet instance key ([102690b](https://github.com/IDFoundry/OID4VCgo/commit/102690b5301c5b6e055ca36974a231952cc4137b))
* **issuer:** keep the pre-authorized Token Response out of caches ([ff12994](https://github.com/IDFoundry/OID4VCgo/commit/ff12994eb49120624776286353e67795d32e4b3d))
* **walletflow:** serialize credential changes, and check refresh grants ([6813e8d](https://github.com/IDFoundry/OID4VCgo/commit/6813e8d13c24d2766989d835126782522692da8a))

## [0.26.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.25.0...v0.26.0) (2026-10-03)


### ⚠ BREAKING CHANGES

* **mobile:** ABI version 8. Candidates is replaced by Queries, and Preview and Respond take a selection object instead of an array of credential IDs. In Swift, candidates becomes queries, and preview(credentialIDs:) and respond(credentialIDs:) become preview(selection:) and respond(selection:); call defaultSelection() for the former nil.
* **walletflow:** Presentation.Candidates and the Candidates type are replaced by Queries and Query (QueryID becomes ID). Preview and Respond take a Selection instead of []string: pass walletflow.Selection{queryID: {credentialID}} for each query answered. Where nil let the request choose, pass p.DefaultSelection(ctx).

### Features

* **dcql:** check which credential queries a response answers ([a1eea1e](https://github.com/IDFoundry/OID4VCgo/commit/a1eea1ef11e82298a4b297cfb0b0ae472c5f1c48))
* **mobile:** choose a presentation by selection (ABI 8) ([052c66e](https://github.com/IDFoundry/OID4VCgo/commit/052c66e61611a9183c4940b8da5b67268032df1b))
* **walletflow:** present exactly the application's selection ([7eaeba2](https://github.com/IDFoundry/OID4VCgo/commit/7eaeba2d4f762df0624e5385cabf00e7172f1874))
* **wallet:** validate and present a selection exactly ([67ce687](https://github.com/IDFoundry/OID4VCgo/commit/67ce6878e58fbc160a3ea42b4aa466297221fb15))


### Bug Fixes

* **verifier:** refuse a response that answers what the query didn't ask ([bc3aedd](https://github.com/IDFoundry/OID4VCgo/commit/bc3aedd5f189e4acdc1f18ab38b4c0f7cc1b226b))
* **wallet:** refuse a selection that answers two alternatives ([b84b6ae](https://github.com/IDFoundry/OID4VCgo/commit/b84b6aef39dcde1d16c52a18acff34fd04220ccc))

## [0.25.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.24.0...v0.25.0) (2026-10-03)


### Features

* **walletflow:** add session-oriented wallet orchestration ([32a522a](https://github.com/IDFoundry/OID4VCgo/commit/32a522a10593b875361a7a0ce94c92c768ea42b0))
* **walletflow:** add walletflowtest, an in-process HAIP issuer for wallet tests ([39db564](https://github.com/IDFoundry/OID4VCgo/commit/39db5643cd25442213ac7e033f8abeef8467f5a0))
* **wallet:** report an issued credential's expiry and status list ([20aca69](https://github.com/IDFoundry/OID4VCgo/commit/20aca691a0235d9f08880afdcf3f5a1e2c127ad9))


### Bug Fixes

* **deps:** pin FAPIgo v0.46.0 ([b1ed1d8](https://github.com/IDFoundry/OID4VCgo/commit/b1ed1d85c38247c58e307583258f5609e3de1bc3))
* **verifier:** answer a Wallet's error response with 200 ([0bf23c2](https://github.com/IDFoundry/OID4VCgo/commit/0bf23c2e7d18dd985df57725976fec8f9f73f1ed))
* **wallet:** add PlanPreAuthorizedCode, refusing an unlisted Authorization Server ([7b06ab8](https://github.com/IDFoundry/OID4VCgo/commit/7b06ab87b4ac533951a230959c46c50409c7be44))

## [0.24.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.23.0...v0.24.0) (2026-10-02)


### ⚠ BREAKING CHANGES

* **deps:** FAPIgo v0.43.0's breaking changes since v0.41.0 reach deployments using fapigo directly alongside OID4VCgo, including those pairing issuer with a fapigo/server.Server. Server: a malformed max_age is rejected at PAR, and an authentication older than the requested max_age gets login_required; a client sending authorization_details must list every type in storage.RegisteredClientConfig.AuthorizationDetailsTypes (an empty list allows none), or the request is refused with invalid_authorization_details; server.TrustedClientCAs requires Roots and Revocation. Resource: resource.Verifier answers a Bearer request without a client certificate with 401 invalid_token (was 400 invalid_request). Client: a custom storage.SessionStore must persist NewSession.Record and return it as ConsumedSession.Record; a fapigo/client requesting max_age refuses an ID token without auth_time or older than max_age. See FAPIgo's UPGRADING.md for v0.42.0 and v0.43.0.
* **wallet:** ParseAuthorizationRequest and FetchAuthorizationRequest refuse a Request Object whose response_type isn't vp_token or whose response_mode isn't direct_post.jwt, and ParseDCAPIRequest one whose response_type isn't vp_token.

### Features

* redeem the pre-authorized_code grant with the Authorization Server's client and DPoP checks ([762c6ab](https://github.com/IDFoundry/OID4VCgo/commit/762c6ab55fe633ba9afa40a28baac5c9f20ec96a))


### Bug Fixes

* **conformance:** deliver the multiple-clients module's second Credential Offer ([73e56cc](https://github.com/IDFoundry/OID4VCgo/commit/73e56ccd1c3c1f39f494de9870a7d76f8af064c3))
* **deps:** pin FAPIgo v0.43.0 ([1a670f4](https://github.com/IDFoundry/OID4VCgo/commit/1a670f4754266dea11fdafdffa156332d619672d))
* read resource and authorization requests with FAPIgo's HTTP helpers ([6e9f798](https://github.com/IDFoundry/OID4VCgo/commit/6e9f79827cdd03782c260e7c39e752b5ec5e265a))
* **wallet:** require vp_token and the flow's Response Mode, and parse DC API requests with the Wallet's trust ([08dabe5](https://github.com/IDFoundry/OID4VCgo/commit/08dabe56c3f35ebccb065c63fede146e3201437e))

## [0.23.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.22.0...v0.23.0) (2026-10-01)


### ⚠ BREAKING CHANGES

* **wallet:** X5CVerifierRoots refuses a Request Object whose x5c includes the trust anchor its chain verifies to; a Verifier must send its leaf, and any intermediates, only.
* **wallet:** X5CVerifierRoots refuses a Verifier leaf that is a CA certificate or whose key usage doesn't include digitalSignature.
* **statuslist:** Fetcher ignores HTTP.Transport's Proxy (and so HTTPS_PROXY) unless AllowProxy is set, and refuses an HTTP.Transport that isn't an *http.Transport unless UncheckedTransport is set. A status list host that only resolves to a special-purpose address is refused.
* **issuer:** a Credential Request with CredentialRequest.Defer set needs AuthorizedRequest.Subject; set it from the verified access token's subject (issuer/fapiresource does). DeferredTransactionRecord gains Subject, which a persistent DeferredTransactionStore must save. Limits.DeferredIssuancePollInterval below one second is refused.

### Features

* **wallet:** verify a DC API request against the platform's origin ([19d43df](https://github.com/IDFoundry/OID4VCgo/commit/19d43df41173e74d39571f7433ed2e77a796e18a))


### Bug Fixes

* **issuer:** bind a deferred transaction to the token's subject ([4d2da01](https://github.com/IDFoundry/OID4VCgo/commit/4d2da01f0a528548ada4a1786330b5f95604ee2b))
* **issuer:** check a deferred poll before Resolve, and deny an unsent deferral ([c6151c0](https://github.com/IDFoundry/OID4VCgo/commit/c6151c00936e0910b5318e02807d3692807c79c7))
* **statuslist:** close the gaps in Fetcher's address policy ([be802ec](https://github.com/IDFoundry/OID4VCgo/commit/be802ec7fdb9741bcf824f68988a239926cd87e4))
* tie the demo's outcome to the committed answer, and correct misleading docs ([cbbcb74](https://github.com/IDFoundry/OID4VCgo/commit/cbbcb7415e28aec3fd50d643403be395c51ccd5b))
* **wallet:** refuse a Verifier x5c chain that includes its trust anchor ([73cd8f7](https://github.com/IDFoundry/OID4VCgo/commit/73cd8f78a938f450cca3142486e52ca23e211b7d))
* **wallet:** refuse Verifier certificates that can't sign requests ([0d54682](https://github.com/IDFoundry/OID4VCgo/commit/0d546822ca6be0791d6fba836613c7f1383444cd))

## [0.22.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.21.0...v0.22.0) (2026-09-30)


### ⚠ BREAKING CHANGES

* **deps:** Wallets calling the Credential, Deferred Credential or Notification Endpoints now get 401 with no error code for a request without credentials (was 400 invalid_request), and invalid_dpop_proof for an invalid DPoP proof at any endpoint (was invalid_request or invalid_token); FAPIgo v0.41.0's own federation changes are breaking too, for code using fapigo/federation directly — see FAPIgo's UPGRADING.md.
* **issuer:** issuer.DeferredTransactionStore adds Create and Update (atomic per transaction), and under AssuranceProduction must declare AtomicConsume as well as Durable; issuer.Limits.DeferredTransactionLifetime is required when Endpoints.DeferredCredential is set; DeferredCredentialHandler takes a DeferredCredentialHandlerConfig (embed your ProtectedEndpointConfig).
* **statuslist:** statuslist.Fetcher refuses non-public addresses — set AllowLoopback or AllowPrivate for a status list served on loopback or a private network; statuslist.Publisher's methods now have pointer receivers, so serve &statuslist.Publisher{...}, and call Invalidate after a status changes to serve it at once.
* **verifier:** verifier.Transactions.Begin refuses an empty browserBinding for cross-device requests too; pass a secret you keep (a cookie, or a server-side value) and give the same one to Lookup.
* **statuslist:** statuslist.StatusListRef.Idx is a uint64 (was int); convert an int index with uint64(idx), and copy it to or from credential/mdoc.StatusListRef.Idx directly.

### Features

* **haip:** recommend a HAIP Authorization Server config and Wallet client ([9cbb57d](https://github.com/IDFoundry/OID4VCgo/commit/9cbb57d25ac24c250b99c86714212cdc2c609c84))
* **issuer:** defer issuance from a Credential Request ([9e11bbd](https://github.com/IDFoundry/OID4VCgo/commit/9e11bbd8897909956baed99ee64baf6a37d99e86))
* **issuer:** serve the Deferred Credential and Notification Endpoints ([10ea446](https://github.com/IDFoundry/OID4VCgo/commit/10ea446bf44c56be2f2b625631cf25cd567867d2))


### Bug Fixes

* bind client-less tokens explicitly, and skip signing keys for encryption ([7818d33](https://github.com/IDFoundry/OID4VCgo/commit/7818d33866cea40bdef41780dd809964bf728cd1))
* **conformance:** check the Verifier's certificate chain in conformance-wallet-vp ([92766de](https://github.com/IDFoundry/OID4VCgo/commit/92766de7e1f56ba4e8c2a6f691bf68cd66f0467c))
* **deps:** build resource verifiers with fapigo/serverresource ([dfeb4df](https://github.com/IDFoundry/OID4VCgo/commit/dfeb4df909037188a810d3e3857aa2563c9a5976))
* **deps:** pin FAPIgo v0.41.0 ([9efcf84](https://github.com/IDFoundry/OID4VCgo/commit/9efcf84bf02c78efcdf8a30bb5e1f0d73921baf8))
* **statuslist:** fetch only public addresses, and cache served tokens ([#309](https://github.com/IDFoundry/OID4VCgo/issues/309)) ([7657dc9](https://github.com/IDFoundry/OID4VCgo/commit/7657dc9fb637c9dd84f5530b466f93e8558629b2))
* **statuslist:** make StatusListRef.Idx a uint64 ([91bfe83](https://github.com/IDFoundry/OID4VCgo/commit/91bfe8390f8de922d2d56cd547055872027a5dd8))
* **verifier:** require a binding for every presentation request ([69a59e9](https://github.com/IDFoundry/OID4VCgo/commit/69a59e946ec7de2e1b66ecb3a3e037907e027607))

## [0.21.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.20.0...v0.21.0) (2026-09-30)


### ⚠ BREAKING CHANGES

* **deps:** wallet.Config.Fetch.AllowLoopbackHTTP no longer admits a hostname that merely resolves to a loopback address — list it in Fetch.AllowedLoopbackHosts; for https-only local setups use Fetch.AllowLoopbackHosts, which AssuranceProduction refuses.
* import github.com/idfoundry/oid4vcgo/issuer/issuertest for issuer.Test…StoreContract / issuer.Test…CheckerContract, and github.com/idfoundry/oid4vcgo/verifier/verifiertest for verifier.TestX5CTrustContract, TestX5ChainTrustContract, ContractCA, ContractLeaf and ContractSelfSignedLeaf; the names are unchanged.

### Features

* **issuer:** let callers build error responses with NewError ([59d0c3f](https://github.com/IDFoundry/OID4VCgo/commit/59d0c3fa345ea6ba9a95f0f638ca60d5fba2e217))
* **issuer:** serve the Credential Endpoint with CredentialHandler ([a4b5a81](https://github.com/IDFoundry/OID4VCgo/commit/a4b5a810bee5f5309febeb0337d683c3e87de393))
* **statuslist:** fetch and check a credential's status in one call ([e80efa4](https://github.com/IDFoundry/OID4VCgo/commit/e80efa40f0704bb59ec840c99e03be1eda25cf47))
* **statuslist:** serve a Status List Token with Publisher ([c03b101](https://github.com/IDFoundry/OID4VCgo/commit/c03b101a53f2ad1686708f0bef71ee60ba2135f1))
* **verifier:** track presentation requests end to end with Transactions ([82cbf0d](https://github.com/IDFoundry/OID4VCgo/commit/82cbf0dc50c2d46ead86fa77f9f3f631f9c35264))
* **wallet:** choose credential encryption from metadata, and answer a request in one call ([27f9cbb](https://github.com/IDFoundry/OID4VCgo/commit/27f9cbb8dbfdf1e4e997905bddc4ea018418aa43))


### Bug Fixes

* **deps:** pin FAPIgo v0.40.0 ([69bed71](https://github.com/IDFoundry/OID4VCgo/commit/69bed71cd9d60cbbeb207c80a4b23ddec5287418))
* give the JOSE and COSE algorithm types public names ([1328ca0](https://github.com/IDFoundry/OID4VCgo/commit/1328ca09b4824cb34f2daec731110dac4384385b))
* move the reusable contract tests out of issuer and verifier ([dafcdf9](https://github.com/IDFoundry/OID4VCgo/commit/dafcdf9a34432be25d1e73d98b7032fac469bcd9))
* **storage:** copy transactions in and out of VerifierTransactionStore ([bcc40ba](https://github.com/IDFoundry/OID4VCgo/commit/bcc40bac000762465240cffe2df6f2d780b7e1fa))

## [0.20.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.19.0...v0.20.0) (2026-09-28)


### ⚠ BREAKING CHANGES

* **deps:** deployments that use fapigo directly alongside this library move to fapigo v0.39.0; its release notes list the migrations (server.GrantedAuthorization.ApprovedIdentityClaims for OIDC claims-parameter identity claims, renamed ReturnInTokenClaims extensions, backchannelhttp.New Config.Transport, federation VerifyTrustMark accreditation and Limits.MaxAuthorityHints).
* **issuer:** a production issuer (AssuranceProduction) that supports the "attestation" proof type must configure Config.Endpoints.Nonce.
* **issuer:** a production issuer (AssuranceProduction) using the pre-authorized code flow must set Config.PreAuthorizedCodeClientAuthentication: issuer.AnonymousPreAuthorizedCode{}.
* **dcql:** verifier.VerifyResponse refuses a dcql.AKITrustedAuthoritiesChecker without Roots when a credential query declares trusted_authorities. Set Roots to the issuer key resolver's trust anchors, e.g. `dcql.AKITrustedAuthoritiesChecker{Roots: issuerRoots}`.

### Bug Fixes

* **dcql:** match aki trusted_authorities against the verified chain ([4127dce](https://github.com/IDFoundry/OID4VCgo/commit/4127dce95c925df9d086ab7cce6c1095312798b1))
* **deps:** pin fapigo v0.39.0 ([27e1639](https://github.com/IDFoundry/OID4VCgo/commit/27e1639785b9248251b88af8849edefe6e11477d))
* enforce dcql claim values, refuse unrequested zip, document error responses ([dc3bb91](https://github.com/IDFoundry/OID4VCgo/commit/dc3bb91facfa59c588b5ce85329ccb8cec492987))
* **issuer:** add x5c leaf policies and require a nonce for attestation proofs ([5150f6c](https://github.com/IDFoundry/OID4VCgo/commit/5150f6cdc15fe60b8e66a2de0d2ac8a5b8c0e7d4))
* **issuer:** check key attestation status; refuse anonymous pre-auth in haip validation ([d1ba241](https://github.com/IDFoundry/OID4VCgo/commit/d1ba2416658d44981d12cda57dc6ffccc45dadf7))
* **issuer:** require an explicit choice to redeem pre-authorized codes anonymously ([4716dfa](https://github.com/IDFoundry/OID4VCgo/commit/4716dfa0b1cea5aba7fb3a3d1f9f91db12d202a0))

## [0.19.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.18.0...v0.19.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* **deps:** OID4VCgo now requires fapigo v0.38.0, which brings three breaking changes. (1) server.X5CAttesterChain needs IssuerBinding set: a deployment pairing issuer with a fapigo/server that uses X5CAttesterChain must choose AttesterIssuerInCertificate (its attester certificates name the attester as a URI SAN) or AttesterIssuerByTrustAnchors (only when each client's anchors belong to its attester alone). (2) A Wallet driving fapigo/client's Authorization Code Flow must keep the SessionHandle BeginAuthorization returns with the user agent it sends to the authorization URL (e.g. an HttpOnly, Secure, SameSite=Lax cookie) and pass it back as AuthorizationCallback.Session; a callback without it is rejected. (3) Under AssuranceProduction, fapigo requires declared key custody and crypto/rand.Reader as Dependencies.Random. For the passport-vdc demo: a wallet-provider.pem created before this must be regenerated, and walletapp.Approver now takes and returns the session handle.
* sdjwtvc.TypeMetadata no longer has Schema, SchemaURI or SchemaURIIntegrity; TypeDisplay.Lang and ClaimDisplay.Lang are renamed Locale and serialize as "locale"; TypeMetadata.Validate requires VCT.
* **issuer:** a CredentialConfiguration without a Scope is issued only through an authorization_details grant naming it. A credential_configuration_id request is refused when the token's authorization detail for it carries credential_identifiers. issuer.New requires Limits.MaxProofAge when Endpoints.Nonce is not set. A DeferredTransactionStore's Invalidate must fail when the transaction_id is unknown or already invalidated (storage.DeferredTransactionStore does).

### Features

* **issuer:** vary each credential of a batch, and refuse a shared status reference ([c59d9e9](https://github.com/IDFoundry/OID4VCgo/commit/c59d9e9d43ad6729484fd0f62c5364150a2ee8a5))
* **statuslist:** issue and check Status List Tokens by their certificate chain ([15156a6](https://github.com/IDFoundry/OID4VCgo/commit/15156a6a3bd6ec578505f1899cef0a17a31d4fdc))
* target the SD-JWT VC and Token Status List versions HAIP 1.0 pins ([3ccd963](https://github.com/IDFoundry/OID4VCgo/commit/3ccd9632a4ba5b933f3f95fa9abbeb22f15d779a))


### Bug Fixes

* **deps:** require fapigo v0.36.0, which binds attester certificates to the client's attester ([d32afcf](https://github.com/IDFoundry/OID4VCgo/commit/d32afcfbc6327b00a324be8dec0cc2125e6a3939))
* **deps:** require fapigo v0.38.0, which binds authorization callbacks to their user agent ([dce26f7](https://github.com/IDFoundry/OID4VCgo/commit/dce26f7146b4d70ae3c7ab413b51b1ca9b2fa57a))
* **issuer:** authorize every credential configuration, and enforce key attestation levels and proof freshness ([21b770d](https://github.com/IDFoundry/OID4VCgo/commit/21b770d2be6f28797aee00285ed4d530db4a6fbd))
* **issuer:** bind credentials to the proof key's public members only, and refuse private JWKs ([f386714](https://github.com/IDFoundry/OID4VCgo/commit/f38671490fe22b79f448aae945ebef337a88adc2))
* **sdjwtvc:** refuse disclosable registered claims and empty key binding expectations, and reject COSE crit ([9810adc](https://github.com/IDFoundry/OID4VCgo/commit/9810adc4e59810746199744e0f4ba9453705c291))
* **verifier:** refuse compressed responses, surface mdoc status, and apply Now to mdoc validity ([978d45c](https://github.com/IDFoundry/OID4VCgo/commit/978d45cdd76d367486167f96b138d8553f6f362b))
* **wallet:** never follow redirects when submitting a direct_post response ([#265](https://github.com/IDFoundry/OID4VCgo/issues/265)) ([23cdd7f](https://github.com/IDFoundry/OID4VCgo/commit/23cdd7f6bfc0aae1e0271d7daf3de3082c11ab5d))
* **wallet:** require an https response_uri and harden verifier-supplied text ([658302d](https://github.com/IDFoundry/OID4VCgo/commit/658302dfff6e24fd421a3cba34d469f094f2bef2))

## [0.18.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.17.0...v0.18.0) (2026-09-27)


### Features

* export JWE encryption parameters and enforce required response encryption ([7ead104](https://github.com/IDFoundry/OID4VCgo/commit/7ead104f98c13a8093dc2b10547fc8edaae26e29))
* parse credential requests, and helpers for attested keys, AKI trusted authorities and type metadata ([5e8f75b](https://github.com/IDFoundry/OID4VCgo/commit/5e8f75b7cbe0988376b17016741daac2143a60bd))
* verify issued credentials, submit direct_post responses and route them by kid ([668e2a3](https://github.com/IDFoundry/OID4VCgo/commit/668e2a33e41db8de0aa2e35de6a4ce0dd8c5efcc))
* **wallet:** plan authorizations, preview presentations and parse request links ([3ff14d1](https://github.com/IDFoundry/OID4VCgo/commit/3ff14d139bf1cdbbe3c918cb7afd73ddef173ab8))

## [0.17.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.16.0...v0.17.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* OID4VCgo now requires fapigo v0.34.0, so a fapigo/server built with Config.AttestationBasedClientAuthentication must set Dependencies.AttesterTrust — server.X5CAttesterChain for HAIP's certificate-based trust, or server.RegisteredAttesterKeys{} for the previous kid lookup.

### Features

* trust Wallet Attestations by their x5c certificate chain ([658ebc6](https://github.com/IDFoundry/OID4VCgo/commit/658ebc6ac1e5d2dc37e8bd7db1f414eac16641b4))

## [0.16.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.15.0...v0.16.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* **wallet:** ParseAuthorizationRequestParams.VerifierTrust is required, and FetchAuthorizationRequest fails unless Config.VerifierTrust is set. Set wallet.X5CVerifierRoots{Roots: ...} with the trust anchors of the Verifiers to accept, or wallet.NoVerifierTrust{} to opt out explicitly (not permitted under AssuranceProduction).

### Bug Fixes

* **issuer:** check a key attestation's alg against the advertised algorithms ([b63942b](https://github.com/IDFoundry/OID4VCgo/commit/b63942bad69e7a9ae36200325b3784f8dbd19679))
* **wallet:** check fetched metadata names the issuer it was fetched for ([c033727](https://github.com/IDFoundry/OID4VCgo/commit/c03372739d2b6640dd58b9441960a77faea84e3b))
* **wallet:** validate the Verifier's certificate trust chain ([4641672](https://github.com/IDFoundry/OID4VCgo/commit/464167289e8112b014dc25f9564d0372246cfcfa))

## [0.15.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.14.0...v0.15.0) (2026-09-26)


### Features

* support authorization_servers in Credential Issuer Metadata ([0497eea](https://github.com/IDFoundry/OID4VCgo/commit/0497eeae35f708a0871d576aad5ee2e51135d580))


### Bug Fixes

* **wallet:** discover a loopback http issuer when AllowLoopbackHTTP is set ([c9115f4](https://github.com/IDFoundry/OID4VCgo/commit/c9115f4dac26ad2b5e1426c07f18d3afe950a52e))

## [0.14.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.13.0...v0.14.0) (2026-09-26)


### Features

* **attestation:** add IssueWalletAttestation for Wallet Providers ([#228](https://github.com/IDFoundry/OID4VCgo/issues/228)) ([4c93453](https://github.com/IDFoundry/OID4VCgo/commit/4c93453051363c3e2b8de265cf7216c6c2e64868))
* **issuer:** carry a pre-authorized_code's subject into the access token ([f56f49a](https://github.com/IDFoundry/OID4VCgo/commit/f56f49a8a9d4237e3cc65c56fb859e5efeb00539))


### Bug Fixes

* **sdjwtvc:** bound a whole SD-JWT presentation at 1 MiB, not 64 KiB ([1a59a75](https://github.com/IDFoundry/OID4VCgo/commit/1a59a7505e1ad527765d5339b8086c56940f6502))

## [0.13.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.12.0...v0.13.0) (2026-09-26)


### ⚠ BREAKING CHANGES

* verifier.Config and wallet.Config gain a required Assurance field; New rejects the zero value. Existing callers must set verifier.AssuranceDevelopment/wallet.AssuranceDevelopment to keep their current behavior, or the Production level to opt into the new checks. A custom SDJWTVCIssuerKeyResolver/MdocIssuerKeyResolver used with a production verifier must implement verifier.KeySourceAssurance.

### Features

* add a required AssuranceLevel to verifier.New and wallet.New ([e4afefc](https://github.com/IDFoundry/OID4VCgo/commit/e4afefc7b11431dc5503b2a1d5fb635154d3e96d))


### Bug Fixes

* **conformance:** don't fill the screenshot placeholder for wallet-VP error-response modules ([9ee66bf](https://github.com/IDFoundry/OID4VCgo/commit/9ee66bf49690ac646d32de82fa7aa806e75d2909))
* **conformance:** serve wallet-VP's authorize result page as text/plain ([66bff90](https://github.com/IDFoundry/OID4VCgo/commit/66bff90f7280dcdf707a69f49572dc6a80f6ecf7))
* **conformance:** stop warning on the 4 negative tests that correctly return 200 ([e4f945a](https://github.com/IDFoundry/OID4VCgo/commit/e4f945a9e3a02a2fa5ee7d0c71a5feb47c49b983))
* **sdjwtvc:** bound IssueOptions.Decoys ([99f626e](https://github.com/IDFoundry/OID4VCgo/commit/99f626eee17b9b6d2b03850bdd43855e7a907af0))

## [0.12.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.11.1...v0.12.0) (2026-09-23)


### Features

* add wallet.BuildDirectPostErrorResponse, use it once a request is verified legitimate ([f8460a5](https://github.com/IDFoundry/OID4VCgo/commit/f8460a535c6dbd2e7aa2290ac7d3e2dac367ea4d))
* send an OID4VP error response for redirect_uri/transaction_data violations too ([f58fc28](https://github.com/IDFoundry/OID4VCgo/commit/f58fc284ce633df4d66629d9874f6988e6a0fa18))


### Bug Fixes

* **wallet-vp:** support every ISO 18013-5 mandatory mDL claim in the mdoc fixture ([3809710](https://github.com/IDFoundry/OID4VCgo/commit/38097103ca07a0f696d7c418665fda611fa70006))
* **wallet:** send access_denied, not invalid_request, for an unsatisfiable DCQL query ([36c297f](https://github.com/IDFoundry/OID4VCgo/commit/36c297f99507878e9cacd271cd8df88715835ff9))

## [0.11.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.11.0...v0.11.1) (2026-09-22)


### Bug Fixes

* close two mdoc gaps found live against the public OIDF suite ([680bbc0](https://github.com/IDFoundry/OID4VCgo/commit/680bbc0d415abeded3f5956e8db8a7683af4d6ab))

## [0.11.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.10.0...v0.11.0) (2026-09-21)


### ⚠ BREAKING CHANGES

* enforce ISO/IEC 18013-5's docType, ValidityInfo, KeyAuthorizations, and X5Chain constraints in credential/mdoc
* replace ClientIDIntentionallyUnset bool with a typed ClientIdentity opt-out ([#182](https://github.com/IDFoundry/OID4VCgo/issues/182))

### Features

* **issuer:** extend AssuranceProduction to cover key-source resolvers ([1f9fee1](https://github.com/IDFoundry/OID4VCgo/commit/1f9fee1e3be0fba055687825b405499db620a87b))


### Bug Fixes

* enforce ISO/IEC 18013-5's docType, ValidityInfo, KeyAuthorizations, and X5Chain constraints in credential/mdoc ([43759bc](https://github.com/IDFoundry/OID4VCgo/commit/43759bc7e7f6a6be3c4fb20bf30dbfffb1184934))
* **issuer:** derive ProofBindingKeyResolver's algorithm from the resolved key, not the untrusted header ([c57c7c2](https://github.com/IDFoundry/OID4VCgo/commit/c57c7c24e6edb06b90ae3f3e465bcd960be4874f))
* **issuer:** reject a CredentialConfiguration whose Format disagrees with VCT/DocType/alg-form ([5dcad51](https://github.com/IDFoundry/OID4VCgo/commit/5dcad5124cfe7737cc7005fab85343554b367eda))
* **issuer:** reject a negative Config.Limits.MaxDPoPClockSkew ([#185](https://github.com/IDFoundry/OID4VCgo/issues/185)) ([7a025c0](https://github.com/IDFoundry/OID4VCgo/commit/7a025c0429d843c41880ed663e427c2cbf5401eb))
* **lint:** remove unused assuredProofBindingKeyResolver test wrapper ([c68a657](https://github.com/IDFoundry/OID4VCgo/commit/c68a657002320b16943fcc793e98dbefdea5f7ac))
* **mdoc:** bound UnmarshalIssuerSigned/UnmarshalDeviceSigned to MaxBytes ([#188](https://github.com/IDFoundry/OID4VCgo/issues/188)) ([3b957d8](https://github.com/IDFoundry/OID4VCgo/commit/3b957d8dc2defc3e93785394d09de6e25ef3c50f))
* replace ClientIDIntentionallyUnset bool with a typed ClientIdentity opt-out ([#182](https://github.com/IDFoundry/OID4VCgo/issues/182)) ([1a0ec0e](https://github.com/IDFoundry/OID4VCgo/commit/1a0ec0e4cb61eca7d2be581d81c249dbd51ff784))
* **sdjwtvc:** avoid a panic when Issue's signer/certificate check meets a non-comparable Signer ([3c9dfcf](https://github.com/IDFoundry/OID4VCgo/commit/3c9dfcf716d69ec4c756ba789895c1ba59f85a03))
* validate every jose.Alg/cose.Alg signing config field against the supported set ([5e3b7a4](https://github.com/IDFoundry/OID4VCgo/commit/5e3b7a43dfc268893adce29a7a152f2607fb3535))
* **verifier:** distinguish Wallet-caused failures from caller mistakes with a typed error ([62c6349](https://github.com/IDFoundry/OID4VCgo/commit/62c6349a2dc29e930f5fc8610bf3d26b4981884b))

## [0.10.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.9.0...v0.10.0) (2026-09-21)


### Features

* **wallet:** add FetchAuthorizationRequest for OID4VP §5.10 request_uri fetch ([1ab9359](https://github.com/IDFoundry/OID4VCgo/commit/1ab9359ebddb2062d3098431574d308f0cbb8ee9))


### Bug Fixes

* **ci:** stop masking Issuer container-startup failures too; fix likely root cause ([f6206de](https://github.com/IDFoundry/OID4VCgo/commit/f6206de1edc4a040955ba210190225f885d2c1db))
* **ci:** stop the conformance workflow from reporting false success ([401788e](https://github.com/IDFoundry/OID4VCgo/commit/401788e59d44cda656726632c94cf54ffafc94ae))
* cmd/conformance-verifier never actually verified anything; fix a real core-library bug found along the way ([#172](https://github.com/IDFoundry/OID4VCgo/issues/172)) ([1c51d0b](https://github.com/IDFoundry/OID4VCgo/commit/1c51d0bf10ae39060c279b1d3b35a8a310bed140))
* **lint:** silence gosec G306 on the three intentional 0o644 writes ([97cd4c3](https://github.com/IDFoundry/OID4VCgo/commit/97cd4c3ea91cf35fdeb4b25b673dc7f0df5e5f73))

## [0.9.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.8.0...v0.9.0) (2026-09-20)


### Features

* close OID4VP Verifier and Wallet iso_mdl certification gaps ([095fd1b](https://github.com/IDFoundry/OID4VCgo/commit/095fd1b4147c40b49b7368b68715fa76c1f12041))


### Bug Fixes

* dedupe remaining wallet_initiated literal flagged by SonarCloud ([3d09af5](https://github.com/IDFoundry/OID4VCgo/commit/3d09af53c64a4ae3d504d06a4a400c8dd82d09e3))
* extract shared driving-loop/summary logic to kill new duplication ([34d7fbf](https://github.com/IDFoundry/OID4VCgo/commit/34d7fbf8cd949e2931bf58319d79a28b1e774704))
* reduce duplicated string literals in run-all.sh's matrix output ([5a074f8](https://github.com/IDFoundry/OID4VCgo/commit/5a074f8d980a48f3fa4a23883ee8c5af7376ba79))

## [0.8.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.7.2...v0.8.0) (2026-09-20)


### Features

* add issuer-initiated Credential Offer support, close Issuer-HAIP module gap ([51b0c23](https://github.com/IDFoundry/OID4VCgo/commit/51b0c2324f4e77acf5139500cb20ef20c76bb976))


### Bug Fixes

* scope issuer-initiated Credential Offer to VCI-specific modules; add certification profile matrix to run-all.sh ([4e9f6cc](https://github.com/IDFoundry/OID4VCgo/commit/4e9f6cc7495c4361cabdc904f93826e5140965cb))

## [0.7.2](https://github.com/IDFoundry/OID4VCgo/compare/v0.7.1...v0.7.2) (2026-09-20)


### Bug Fixes

* fully flatten decryptedCredentialRequest's nested anonymous structs ([9c3e3d3](https://github.com/IDFoundry/OID4VCgo/commit/9c3e3d33a24aba7b2fc7b2d071c3c5ca1498c57a))
* resolve 36 safe SonarCloud findings (S1192/S107/S7682/S7688/S8193/S8205/S8239/S978) ([143e450](https://github.com/IDFoundry/OID4VCgo/commit/143e450ef22e775186bdfe143efbb9a336678cdd))

## [0.7.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.7.0...v0.7.1) (2026-09-19)


### Bug Fixes

* **cose:** bound COSE_Sign1/COSE_Sign1_Tagged/COSE_Mac0 parse size ([7f5bdd8](https://github.com/IDFoundry/OID4VCgo/commit/7f5bdd8ad6410640a9e2ed1e5da9247b7dec8846))
* **issuer:** bound consecutive wrong tx_code guesses per pre-authorized_code ([abef2d4](https://github.com/IDFoundry/OID4VCgo/commit/abef2d4929f4ccf1242580c4b8938d753972f87b))
* **issuer:** cap attestation attested_keys fan-out at batch_size ([0d3f1e6](https://github.com/IDFoundry/OID4VCgo/commit/0d3f1e69069ecc293dac9f69f6ca1a20d7036b85))
* **sdjwtvc:** bound ResolveDisclosures's own recursion depth ([ea9ce43](https://github.com/IDFoundry/OID4VCgo/commit/ea9ce43349e91ff776735d2ac8142f4136061d7b))
* **verifier:** bound Presentation/DeviceResponse parse size regardless of flow ([da50891](https://github.com/IDFoundry/OID4VCgo/commit/da5089112afe6c4e6a9d7e029bc20c93381e04c2))
* **verifier:** enforce a Credential Query's own trusted_authorities restriction ([e87f0cb](https://github.com/IDFoundry/OID4VCgo/commit/e87f0cb43fdad5daecf37176e042e471aa499f0a))
* **wallet:** bound Issuer response body reads in credential/notification calls ([925d355](https://github.com/IDFoundry/OID4VCgo/commit/925d3550486e786e647cfd21e26fa691690ce51f))
* **wallet:** enforce a Credential Query's own trusted_authorities restriction ([f7af874](https://github.com/IDFoundry/OID4VCgo/commit/f7af8748cc7cc7f0feb7af138487e1366893fdfa))

## [0.7.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.6.0...v0.7.0) (2026-09-19)


### Features

* **issuer,verifier:** add exported contract test suites ([da5190b](https://github.com/IDFoundry/OID4VCgo/commit/da5190ba7acb000a04d5e53d50ff014930490ad2))
* **issuer:** add a production-assurance gate for store dependencies ([e658eae](https://github.com/IDFoundry/OID4VCgo/commit/e658eae92da263cb0a2900315e4a7e4c5528e0bd))
* **issuer:** add structured audit logging, required under AssuranceProduction ([571986a](https://github.com/IDFoundry/OID4VCgo/commit/571986abbaef4adf2fe987dffe677307f494e962))
* **issuer:** add X5C reference implementations for the two attestation/proof-binding resolvers ([68d9a9f](https://github.com/IDFoundry/OID4VCgo/commit/68d9a9f75d7c3de4ab54ea44c8ac2884bc279642))
* **sdjwtvc:** require an explicit KeyBindingRequirement, not a bare bool ([3f02a26](https://github.com/IDFoundry/OID4VCgo/commit/3f02a260d3a4ad3b1bf7fbb007bedcb65f04054c))


### Bug Fixes

* **issuer:** require an explicit decision on AuthorizedRequest.ClientID ([ac33b85](https://github.com/IDFoundry/OID4VCgo/commit/ac33b8506b9c8ca8f8310b823d42243ac91e3982))
* **jose,jwe:** bound pre-verification input size and reject unrecognized crit ([388b713](https://github.com/IDFoundry/OID4VCgo/commit/388b71360cd1d199df2ac5ce67157b7037ddc0ea))
* **sdjwtvc,verifier:** require MaxKeyBindingAge whenever key binding is required ([6df09dd](https://github.com/IDFoundry/OID4VCgo/commit/6df09dd137de533a4f28f5015108a8a631c8dda6))
* **verifier:** dedup leaf-cert-chain verification onto a shared helper ([2a60204](https://github.com/IDFoundry/OID4VCgo/commit/2a6020419510f48196191e3f9fcb976261870f26))

## [0.6.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.5.0...v0.6.0) (2026-09-18)


### Features

* **jwk:** add private-key marshaling and JWK Set entry support ([6ed2d07](https://github.com/IDFoundry/OID4VCgo/commit/6ed2d07991bde708776230e462175cb091cb9c88))
* **verifier:** add VPFormatsSupported typed builders ([3ba7e6a](https://github.com/IDFoundry/OID4VCgo/commit/3ba7e6a1cf6d8f587049b6fe98c42a842eed2c83))


### Bug Fixes

* **cmd:** dedup PEM parsing onto internal/conformancecert helpers ([f605b2e](https://github.com/IDFoundry/OID4VCgo/commit/f605b2ee479d569a7c68d0be2ac4653a14411924))
* **conformancecert:** dedup Client Attestation JWT minting ([07cca8e](https://github.com/IDFoundry/OID4VCgo/commit/07cca8e55d476618b62535183c3b4f594ffd1b60))

## [0.5.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.4.1...v0.5.0) (2026-09-18)


### Features

* add Go native fuzz testing, daily CI job (mirrors FAPIgo) ([45a3174](https://github.com/IDFoundry/OID4VCgo/commit/45a3174d60444468e0d89f29637c18753c712ca7))
* extend fuzz coverage to remaining untrusted-input boundaries ([3853363](https://github.com/IDFoundry/OID4VCgo/commit/3853363ca42edbf30c207efee3673257bd06710c))


### Bug Fixes

* dedupe exp/nbf test setup, fixing SonarCloud's duplication gate ([09d9016](https://github.com/IDFoundry/OID4VCgo/commit/09d90168da21ae5ad82bcbe1ba47aa8aceaf0b88))
* dedupe fuzz seed setup, fixing SonarCloud's duplication gate ([38f82bb](https://github.com/IDFoundry/OID4VCgo/commit/38f82bbdc70088119d10b8bd7ce5697da4202786))
* **issuer:** don't burn a pre-authorized_code on a wrong tx_code ([29b77be](https://github.com/IDFoundry/OID4VCgo/commit/29b77be0043f06c09be2bb9b43b2b1b42cb9e09e))
* **issuer:** don't burn a pre-authorized_code on a wrong tx_code ([49581ad](https://github.com/IDFoundry/OID4VCgo/commit/49581ad9ae96846b5a3a907fec9ed7218d3af80c))
* **jwe:** bound inflate against a pre-authentication decompression bomb ([52a3094](https://github.com/IDFoundry/OID4VCgo/commit/52a3094acede85846869e7158524971fbfd7514b))
* **sdjwtvc,oid4vpmdoc:** check exp/nbf, require thumbprint binding ([df87bc1](https://github.com/IDFoundry/OID4VCgo/commit/df87bc17aa5b88ab7a919a1d987e4146dc0e868e))
* **sdjwtvc,oid4vpmdoc:** check exp/nbf, require thumbprint binding ([74b0688](https://github.com/IDFoundry/OID4VCgo/commit/74b0688b6ffd9166486d675adeddf78b6324e0f0))
* **statuslist:** bound decompress against a decompression bomb ([cd727ab](https://github.com/IDFoundry/OID4VCgo/commit/cd727abf77ed7f7ab4de95b1f66a1d2569a5b553))
* **verifier:** stop panicking on non-stdlib signers, document footguns ([f196dc0](https://github.com/IDFoundry/OID4VCgo/commit/f196dc032f6590524af6c043210ea91235bdea2a))
* **verifier:** stop panicking on non-stdlib signers, document footguns ([f404ea5](https://github.com/IDFoundry/OID4VCgo/commit/f404ea5951cfd8b2b3459013e82f98f27078c2e0))
* **wallet:** fail closed instead of over-disclosing on unsupported claim paths ([a4e8237](https://github.com/IDFoundry/OID4VCgo/commit/a4e82372cd53a93bcc27f5dbb121af5b34557eda))
* **wallet:** fail closed instead of over-disclosing on unsupported claim paths ([61c1d6d](https://github.com/IDFoundry/OID4VCgo/commit/61c1d6de1a69351380b6aed756b7fd947cd124b7))

## [0.4.1](https://github.com/IDFoundry/OID4VCgo/compare/v0.4.0...v0.4.1) (2026-09-18)


### Bug Fixes

* **conformance-wallet:** thread issuer_state through the FAPI2SP battery too, not just VCIWalletTest* ([a5ea01a](https://github.com/IDFoundry/OID4VCgo/commit/a5ea01a9bf05a10a842f28554c1888bff3a3b2de))
* **mdoc:** make Document Signer/IACA certificates ISO/IEC 18013-5 Annex B compliant ([1edbfdd](https://github.com/IDFoundry/OID4VCgo/commit/1edbfdd26fec225430aeb197d21adea930f2e36b))
* **wallet:** skip unusable keys in client_metadata.jwks instead of only trying keys[0] ([b885240](https://github.com/IDFoundry/OID4VCgo/commit/b88524059f2e654518816a8ecd5612d5367bc4fa))

## [0.4.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.3.0...v0.4.0) (2026-09-18)


### Features

* **conformance:** automate Wallet-VP's alternate-happy-flow fragment relay ([3b79e00](https://github.com/IDFoundry/OID4VCgo/commit/3b79e00d7448761e60dd03ae3ab018475821a83d))
* **conformance:** close both Issuer base-plan negative-test skips ([aedd45f](https://github.com/IDFoundry/OID4VCgo/commit/aedd45f9b8faacf37ad3d36e6c5fc75af6ed6a43))


### Bug Fixes

* **conformance:** share one revocation store between the AS and resource verifier ([8f03150](https://github.com/IDFoundry/OID4VCgo/commit/8f0315063b3c71059ab894522aea6847c5c090c5))

## [0.3.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.2.0...v0.3.0) (2026-09-18)


### Features

* **conformance:** issue a real mDL, not a PID-shaped doctype, in the Issuer's mdoc battery ([721965a](https://github.com/IDFoundry/OID4VCgo/commit/721965ae47c6849c2089402edf43a2999f1153cc))

## [0.2.0](https://github.com/IDFoundry/OID4VCgo/compare/v0.1.0...v0.2.0) (2026-09-17)


### Features

* **conformance-verifier:** add mso_mdoc DCQL query support, close the iso_mdl certification gap ([8f4f432](https://github.com/IDFoundry/OID4VCgo/commit/8f4f432a6e64e5d77a0d419ab9a87f080924bb27))
* **conformance-verifier:** add run-sdjwt-modules, closing the last "driven by hand" gap ([844c961](https://github.com/IDFoundry/OID4VCgo/commit/844c9614dd5b1779f1ccd1626ad84a2eb5bc955d))
* **conformance-wallet-vp:** add run-modules, closing 13 of 14 driven-by-hand modules ([e33dffd](https://github.com/IDFoundry/OID4VCgo/commit/e33dffdd93dadac3eeb8fa519c52a31374726ddb))
* **conformance:** add run-all.sh, one command for every conformance run ([d64906f](https://github.com/IDFoundry/OID4VCgo/commit/d64906fcb5d7df4e1748de7c6d1a615bc1c8bc34))
* **conformance:** automate Notification Endpoint HAIP coverage, clarify Deferred Credential Endpoint ([5d75d14](https://github.com/IDFoundry/OID4VCgo/commit/5d75d1463062443c13d4312971a3ffa85efce3ce))
* **issuer:** add SignMetadataJWS/MetadataHandler, promoted from conformance-issuer ([3a4f64e](https://github.com/IDFoundry/OID4VCgo/commit/3a4f64efe62be67d185122f9c6a0c607bfece71b))
* **issuer:** add SignMetadataJWS/MetadataHandler, promoted from conformance-issuer ([35ddf4b](https://github.com/IDFoundry/OID4VCgo/commit/35ddf4beb3e386555013e5168e93ea60226e86e8))
* **issuer:** add WriteError, promoted from conformance-issuer ([8de6ada](https://github.com/IDFoundry/OID4VCgo/commit/8de6adab6a5e220aacacc6f3dbb02a13aeed7fcc))
* **issuer:** add WriteError, promoted from conformance-issuer ([27d8a77](https://github.com/IDFoundry/OID4VCgo/commit/27d8a77da336eda34f7c719577caa34d599bf133))
* **oid4vci,wallet:** move Credential Issuer Metadata to oid4vci, add wallet fetch ([5a3ccca](https://github.com/IDFoundry/OID4VCgo/commit/5a3ccca0b44ab0111e0ab4e850920708f4a31215))
* **oid4vci,wallet:** move Credential Issuer Metadata to oid4vci, add wallet fetch ([f926e3d](https://github.com/IDFoundry/OID4VCgo/commit/f926e3d441715ee7a7b3faae84b4c231499e3bc8))
* **wallet:** add OID4VP request/response support, promoted from conformance-wallet-vp ([8ece88f](https://github.com/IDFoundry/OID4VCgo/commit/8ece88fb7e0cd26570ac04edbf7cf75a67e0d80e))
* **wallet:** add OID4VP request/response support, promoted from conformance-wallet-vp ([b39bf37](https://github.com/IDFoundry/OID4VCgo/commit/b39bf37fa9df48d97b71a274516c6692efbb56d4))


### Bug Fixes

* extract Flags/Setup into conformanceverifier, closing remaining duplication ([4e84eb5](https://github.com/IDFoundry/OID4VCgo/commit/4e84eb518c7d640d5930b129cc7d9dfeee9d13b4))
* extract internal/conformanceverifier, eliminating duplication between the two driver scripts ([3eb7084](https://github.com/IDFoundry/OID4VCgo/commit/3eb70847cfdea11d82717ca8ad33070ff11460f5))
* suppress another gosec G101 false positive after the Setup refactor ([9dc4e49](https://github.com/IDFoundry/OID4VCgo/commit/9dc4e49d8a9216929c96cdbda7e025c765bd07f3))

## 0.1.0 (2026-09-17)


### Features

* add dcql and verifier packages (OID4VP Authorization Request, Phase 1) ([92fba43](https://github.com/IDFoundry/OID4VCgo/commit/92fba4360c46b72592913dd52e24c01972c8d3d7))
* add haip profile layer for issuer ([cd9bcff](https://github.com/IDFoundry/OID4VCgo/commit/cd9bcffb249a1f37d5531ecd899bdb84ca4e0866))
* add haip.RecommendedWalletConfig ([aeed512](https://github.com/IDFoundry/OID4VCgo/commit/aeed512320d8b9d6d24cd03fcbb0b21edf2e4630))
* add in-memory reference implementations of issuer's stores ([6280b44](https://github.com/IDFoundry/OID4VCgo/commit/6280b443eee92e46eb5de67877832de616041ae2))
* add internal/dpop (RFC 9449 verification) and JWK.Thumbprint (RFC 7638) ([dafb32e](https://github.com/IDFoundry/OID4VCgo/commit/dafb32ed536c25b36777b7643628d0edfd086e46))
* add internal/jwe, a JWE primitive for OID4VCI 1.0 §10 encryption ([f28ec2c](https://github.com/IDFoundry/OID4VCgo/commit/f28ec2ce6461cf57c5d78d4aaf3bf2fd555c08f0))
* add issuer.ExchangePreAuthorizedCode Token Endpoint ([ac9caba](https://github.com/IDFoundry/OID4VCgo/commit/ac9caba08fbb71e56fadd68350d0ea6c8ab9aa81))
* add mso_mdoc OID4VP presentation support (verifier + wallet) ([1fa8acd](https://github.com/IDFoundry/OID4VCgo/commit/1fa8acd8ac7a08d0ca8487a04952777d62dff18d))
* add mso_mdoc OID4VP presentation support (verifier + wallet) ([0b87ee9](https://github.com/IDFoundry/OID4VCgo/commit/0b87ee9db017c133549f9abc9919f72fc3e86b58))
* add shared issuer_state extension + issuer/fapigo-server integration recipe ([62a4050](https://github.com/IDFoundry/OID4VCgo/commit/62a405036ae82396ff441c2344e2eb684d308018))
* add verifier response parsing and dc+sd-jwt response verification (Phase 2a) ([802b97f](https://github.com/IDFoundry/OID4VCgo/commit/802b97fb9bb3cfe6e64074ae786c6b973a50035c))
* add wallet (OID4VCI client role): offer resolution + Credential Request/Response ([8baf1b9](https://github.com/IDFoundry/OID4VCgo/commit/8baf1b92d70492f8412768f7735dea7e54ecbfc0))
* add wallet-side OID4VP presentation for dc+sd-jwt ([8c88425](https://github.com/IDFoundry/OID4VCgo/commit/8c88425c326e1796a6f479cfa7033977e6fbbc23))
* add wallet's attestation proof type ([86e20ba](https://github.com/IDFoundry/OID4VCgo/commit/86e20ba3a4cfdc48208cae654c9ec94396d06056))
* add wallet's Deferred Credential and Notification Endpoint clients ([5b0f911](https://github.com/IDFoundry/OID4VCgo/commit/5b0f91171a22b52a29a506842e068961892894af))
* add wallet's Pre-Authorized Code Flow Token Request ([9b97576](https://github.com/IDFoundry/OID4VCgo/commit/9b97576cec58966e18cfc9c08e565cc720506f2c))
* **cmd/conformance-issuer,cmd/conformance-wallet:** drive mso_mdoc credential format ([c79f820](https://github.com/IDFoundry/OID4VCgo/commit/c79f82092497f39c8a2cf76ddca62ccc423d946b))
* **cmd/conformance-wallet,conformance/issuer:** drive the base non-HAIP OID4VCI plans ([69651a4](https://github.com/IDFoundry/OID4VCgo/commit/69651a43f5ba7646956b3e5c3ea3695261856159))
* **cmd/conformance-wallet:** add OID4VCI Wallet role conformance binary ([03f8611](https://github.com/IDFoundry/OID4VCgo/commit/03f8611bbf8b00e5b410eb3c9ff86376eed2dd5c))
* **cmd/conformance-wallet:** drive deferred and encrypted issuance-mode crossings ([7d3b9a3](https://github.com/IDFoundry/OID4VCgo/commit/7d3b9a3df110c20586edd0668f64b306128667d7))
* **cmd/conformance-wallet:** drive HAIP Key Attestation (Appendix D) ([1165f84](https://github.com/IDFoundry/OID4VCgo/commit/1165f84a04b3939ebe5939754f483adaa3ee42ea))
* **cmd/conformance-wallet:** drive the HAIP plan's generic FAPI2SP client battery ([8f9370d](https://github.com/IDFoundry/OID4VCgo/commit/8f9370d71d7f437cae205655897f09fd9298bb3b))
* **cmd/conformance-wallet:** drive the issuer_initiated flow variant ([994807a](https://github.com/IDFoundry/OID4VCgo/commit/994807af1a5c02050e68ee44ab2deeb8b473233a))
* **conformance-issuer:** serve RFC 8414 well-known path, add client2 ([f3e7228](https://github.com/IDFoundry/OID4VCgo/commit/f3e7228a7b91e674c5ab29192eaa7b66788e0756))
* **conformance/issuer:** drive the generic FAPI2SP battery (42 modules) ([300dc34](https://github.com/IDFoundry/OID4VCgo/commit/300dc34d83b5416dbb3cd2cced0ff2a689a98e49))
* **conformance:** set exp on issued credentials ([f638626](https://github.com/IDFoundry/OID4VCgo/commit/f638626a743b0e10ac44a5e1128322ed9db7e41d))
* **conformance:** stand up cmd/conformance-issuer (OID4VCI HAIP Issuer role) ([a0e3e17](https://github.com/IDFoundry/OID4VCgo/commit/a0e3e1776a8ff8f6a25c3d13c0dea9db3e9b006a))
* **conformance:** stand up cmd/conformance-issuer (OID4VCI HAIP Issuer role) ([0133bbb](https://github.com/IDFoundry/OID4VCgo/commit/0133bbbb0a53af330274f529dd75fb45dc2e27da))
* **conformance:** stand up cmd/conformance-verifier (OID4VP HAIP Verifier role) ([68bc135](https://github.com/IDFoundry/OID4VCgo/commit/68bc135e00c9d0ac315255a0bc133e838d163109))
* **conformance:** stand up cmd/conformance-wallet-vp (OID4VP HAIP Wallet role) ([24befdb](https://github.com/IDFoundry/OID4VCgo/commit/24befdba5ac08097cd85c1fdfd5b1b737fc5ea15))
* **conformance:** support Credential Request/Response Encryption (OID4VCI §10) ([ffab73a](https://github.com/IDFoundry/OID4VCgo/commit/ffab73a6b8b1f92f4b7254d5ce136bba079ded7d))
* **conformance:** support request_uri_method=post for Verifier and Wallet-VP roles ([8d3f46c](https://github.com/IDFoundry/OID4VCgo/commit/8d3f46c1aa047961923b4b5b246c32f21c33333a))
* **conformance:** support signed Credential Issuer Metadata (OID4VCI §12.2.3) ([40fed4f](https://github.com/IDFoundry/OID4VCgo/commit/40fed4f14857a6f9d982ebcc229ce991f9b9bb94))
* **conformance:** wire up batch credential issuance for the Issuer role ([38e4c07](https://github.com/IDFoundry/OID4VCgo/commit/38e4c07483f71481238095d01540d85b47882d35))
* **credential/mdoc:** wire MSO revocation status_list into the MSO ([b5d0907](https://github.com/IDFoundry/OID4VCgo/commit/b5d0907bf0f0ac15f52dbb7e9ef032192ce4433c))
* **dcql:** implement §6.4.1 claim_sets alternative-claim-combination rule ([202d9d9](https://github.com/IDFoundry/OID4VCgo/commit/202d9d97e878a8ab7655bb56aa39fa7e16c31902))
* **dcql:** implement §6.4.1 claim_sets alternative-claim-combination rule ([0a45111](https://github.com/IDFoundry/OID4VCgo/commit/0a45111d0497407b84006350e7c67fafb165b7fe))
* **haip:** add RecommendedVerifierConfig ([b49421e](https://github.com/IDFoundry/OID4VCgo/commit/b49421e1fc0ae797df46c9e913f0767226009e37))
* **haip:** add RecommendedVerifierConfig ([8a202b1](https://github.com/IDFoundry/OID4VCgo/commit/8a202b1f9ce8dc9cbead3f72ab7ac7896d7650d0))
* handle a Credential Response that defers issuance at first response ([8195cc4](https://github.com/IDFoundry/OID4VCgo/commit/8195cc4b93fbf764265fbcd3110f5743e85fa975))
* implement §6.1 multiple selection rule ([1d57337](https://github.com/IDFoundry/OID4VCgo/commit/1d573373208ecbecc846c5fd9cd8a556115549c3))
* implement §6.1 multiple selection rule ([082332f](https://github.com/IDFoundry/OID4VCgo/commit/082332f1eb1f879229f8a7c41a72f0080ea21020))
* implement §6.4.2 credential_sets selection rules ([7c8e46a](https://github.com/IDFoundry/OID4VCgo/commit/7c8e46a013ecfc55bc0aba1e5f8545f37ac83825))
* implement §6.4.2 credential_sets selection rules ([419313c](https://github.com/IDFoundry/OID4VCgo/commit/419313c9bf9d75dbbed415948feeb2640989ca9f))
* implement credential/mdoc issuer-side (IssuerSigned, MSO, IssuerAuth) ([9978625](https://github.com/IDFoundry/OID4VCgo/commit/99786250ce58879f1a0a26433be8a72dcdbe12d5))
* implement DeviceSigned for mdoc presentation ([6434616](https://github.com/IDFoundry/OID4VCgo/commit/64346167a3ae416669d55a8da8f12b1ac1a64c7d))
* implement internal/cose COSE_Sign1 signer/verifier ([c264aee](https://github.com/IDFoundry/OID4VCgo/commit/c264aeef5f167b72fd4038da5b826644bac0a568))
* implement issuer Nonce Endpoint and a first Metadata shape ([1c0d6cf](https://github.com/IDFoundry/OID4VCgo/commit/1c0d6cf03a751cd1a701b566e09b628c02a1ed98))
* implement Key Attestation and Wallet Attestation extra claims ([8401ae5](https://github.com/IDFoundry/OID4VCgo/commit/8401ae5bba4bb286293d04917123a0e12d5f45fe))
* implement SD-JWT VC (draft-11) credential format ([edd3b00](https://github.com/IDFoundry/OID4VCgo/commit/edd3b00b7485581434959cad3b80296fe91f0834))
* implement statuslist CWT/COSE encoding ([5034c9a](https://github.com/IDFoundry/OID4VCgo/commit/5034c9a165b581461f50aff11c546e587d202e46))
* implement the Credential Offer (OID4VCI 1.0 §4) ([c957220](https://github.com/IDFoundry/OID4VCgo/commit/c95722083b5c38767605b81c1808a25b79c91e3c))
* implement the Deferred Credential Endpoint (OID4VCI 1.0 §9) ([fafa369](https://github.com/IDFoundry/OID4VCgo/commit/fafa369112145064220b3c3192b3bf4d6aaec301))
* implement the Notification Endpoint (OID4VCI 1.0 §11) ([b4e0e11](https://github.com/IDFoundry/OID4VCgo/commit/b4e0e11feba24bfdd14e2d53a68ffcd46f87405e))
* implement Token Status List (draft-12) ([0c764c2](https://github.com/IDFoundry/OID4VCgo/commit/0c764c25676c07621aba7955896340e40dc17fd1))
* implement wallet minimal-disclosure trimming for dc+sd-jwt ([46a56ae](https://github.com/IDFoundry/OID4VCgo/commit/46a56ae37667c5ccf4a70e9e8af89c11de9b23bf))
* **issuer:** add batch_credential_issuance, display, credential_metadata ([e49b45c](https://github.com/IDFoundry/OID4VCgo/commit/e49b45cd51dde9fb8fd18de50ae4727b0ab0b85f))
* **issuer:** add RFC 9449 §8 DPoP nonce-challenge support for ExchangePreAuthorizedCode ([b71015c](https://github.com/IDFoundry/OID4VCgo/commit/b71015c4ac5fcfb0f27dd3ce5c772134952aeeb2))
* **issuer:** enforce batch_credential_issuance's own batch_size ([9facb1c](https://github.com/IDFoundry/OID4VCgo/commit/9facb1c7eb6750665ad7c408307d38b3425710a4))
* **issuer:** mint credential_identifier/authorization_details in ExchangePreAuthorizedCode ([d050958](https://github.com/IDFoundry/OID4VCgo/commit/d050958bcb9ddb8c62286cd38943892ceb5ffe11))
* **issuer:** support credential_identifier-based Credential Requests ([5f82caa](https://github.com/IDFoundry/OID4VCgo/commit/5f82caa379f6d72183cda9523a933f67b1ff6004))
* **mdoc:** support the identifier_list MSO revocation mechanism (§12.3.6.4) ([4378228](https://github.com/IDFoundry/OID4VCgo/commit/4378228c184be37c56b2a616af03d182fe7d09e9))
* **oid4vpmdoc:** add BuildDCAPISessionTranscriptBytes for the DC API flow ([a50247c](https://github.com/IDFoundry/OID4VCgo/commit/a50247cb7d94fe8443d1bf1eea5b4ef97feaf4a1))
* **sdjwtvc:** add x5c header support to Issue ([62c209c](https://github.com/IDFoundry/OID4VCgo/commit/62c209c27e17b04e07ce0f563ec2704455d6b472))
* **storage:** add in-memory DPoPNonceStore and DPoPReplayChecker ([e091824](https://github.com/IDFoundry/OID4VCgo/commit/e091824e29a8b53c5997d29cb15be2faf7465206))
* support kid/x5c-conveyed binding keys for the jwt proof type ([c92c4ec](https://github.com/IDFoundry/OID4VCgo/commit/c92c4ec0dd5cec4e0c2d72e276b6c779b08a1ddb))
* **verifier:** add BuildDCAPIAuthorizationRequest for the DC API flow ([2a12d00](https://github.com/IDFoundry/OID4VCgo/commit/2a12d004d884c7c8ea73249d279dea944e5d6c4e))
* **verifier:** add X5ChainIssuerKeyResolver for mso_mdoc ([1768728](https://github.com/IDFoundry/OID4VCgo/commit/1768728e24deff70430da5560a21abf70becd541))
* **verifier:** add X5CIssuerKeyResolver, a real x5c chain validator ([576fdfc](https://github.com/IDFoundry/OID4VCgo/commit/576fdfc65d8ac44b3f04e0114db3cb1900982364))
* **verifier:** make VerifyResponse accept DC API responses ([5f48256](https://github.com/IDFoundry/OID4VCgo/commit/5f4825689bed7d4c3866ef7a6f0fe144f7a86fdd))
* **wallet,cmd/conformance-wallet:** drive Key Attestation nested in a jwt-type proof (Appendix D.1) ([2545317](https://github.com/IDFoundry/OID4VCgo/commit/25453174dbdc3573bc0ff95bdfae3200376b8888))
* **wallet,credential/mdoc:** add mso_mdoc minimal-disclosure trimming ([a0ad545](https://github.com/IDFoundry/OID4VCgo/commit/a0ad545ae8b6581db5129b7f0a503e85ef2bb167))
* **wallet:** build DC API presentations ([43fde55](https://github.com/IDFoundry/OID4VCgo/commit/43fde5599f87e4287ccdf7823feabec452d40d24))
* **wallet:** prove Wallet Attestation client auth end-to-end ([716c9b0](https://github.com/IDFoundry/OID4VCgo/commit/716c9b0d172e0d5ba6074c0ab235d36733eecbce))
* **wallet:** support credential_identifier in CredentialRequest ([f2d51f2](https://github.com/IDFoundry/OID4VCgo/commit/f2d51f252e2ab824db09fca0628bd161f6b65230))
* wire credential/mdoc and credential/sdjwtvc into issuer's Credential Endpoint ([29f0db7](https://github.com/IDFoundry/OID4VCgo/commit/29f0db70c1cf67a906205367c14863fb9de3267b))
* wire internal/jwe into issuer for §10 Encrypted Requests/Responses ([d545e20](https://github.com/IDFoundry/OID4VCgo/commit/d545e20a79d6061280368fcc63eb10a5821ab0a3))
* wire internal/jwe into wallet for §10 Encrypted Requests/Responses ([d85d1b0](https://github.com/IDFoundry/OID4VCgo/commit/d85d1b016e98423320747f5a3058651c6f4223a5))
* wire issuer Metadata for the mso_mdoc credential format ([1f7c168](https://github.com/IDFoundry/OID4VCgo/commit/1f7c168345a1e696fbd9f5ff5506d3cdd131684f))
* wire the Authorization Code Flow's OID4VCI-specific request shape ([895ac82](https://github.com/IDFoundry/OID4VCgo/commit/895ac82ed21c053461353239e5e3432535040a2e))


### Bug Fixes

* address CI failures in internal/cose ([298e712](https://github.com/IDFoundry/OID4VCgo/commit/298e7129f9e259e4dce42aa25b4cc2c77a54a417))
* **conformance-issuer:** configure FAPI-RW TLS cipher suites ([7d78113](https://github.com/IDFoundry/OID4VCgo/commit/7d78113f0ee60d7766737a957744090c1de10bd2))
* **conformance-wallet-vp:** reject redirect_uri and transaction_data ([08383c5](https://github.com/IDFoundry/OID4VCgo/commit/08383c5f0ae967533539c332246f885c74aef3b3))
* **conformance:** fix three real bugs found by a full PAR-to-credential flow test ([5218cfc](https://github.com/IDFoundry/OID4VCgo/commit/5218cfcccfbe099c9ea54cafee8de8d10fa1fdc3))
* **conformance:** fix three real bugs found by a full PAR-to-credential flow test ([b765734](https://github.com/IDFoundry/OID4VCgo/commit/b765734dcc9344408514634ceaf1f2bf1a279e75))
* **conformance:** round exp to the issuance day to close a linkability gap ([fdd2453](https://github.com/IDFoundry/OID4VCgo/commit/fdd2453646386725e18842bca0da3fadddc4f41d))
* **conformance:** stop clobbering FAPIgo's own conformance-as ports ([a53d069](https://github.com/IDFoundry/OID4VCgo/commit/a53d069eefba25fe9de3bd694158678af74ce1d6))
* consolidate near-duplicate batch-size tests to satisfy SonarCloud ([5ca2e02](https://github.com/IDFoundry/OID4VCgo/commit/5ca2e021f192713b72d401efcef98db3bffdb26f))
* extract shared config-writing test helper, further cut duplication ([ea71ed5](https://github.com/IDFoundry/OID4VCgo/commit/ea71ed5a5c88dfb0e2f3a78aac9e39dcbccfb38e))
* extract shared conformancecert package, reduce test complexity ([e678be6](https://github.com/IDFoundry/OID4VCgo/commit/e678be60d36da63d7792f73c8231d0cb1ff7f0ac))
* extract shared present-and-verify tail to satisfy SonarCloud ([f23362e](https://github.com/IDFoundry/OID4VCgo/commit/f23362eee0a6a40579ebd4517e46652ab80875b9))
* **jwe:** incorporate apu/apv into the Concat KDF on decrypt ([70b1eaa](https://github.com/IDFoundry/OID4VCgo/commit/70b1eaa03cc22b1ae9fac9841c26369c494b936f))
* pin the FAPIgo PAR fix, fix issuer's own x5c gap, re-confirm live ([3a4d165](https://github.com/IDFoundry/OID4VCgo/commit/3a4d165edd61ba87183117b6d8b6b900f7e83048))
* reduce test duplication flagged by SonarCloud ([1a88111](https://github.com/IDFoundry/OID4VCgo/commit/1a88111d1ec810a5d14614e11718b70b147086f7))
* stop flipping the last base64url char in the tamper test ([9bd95bb](https://github.com/IDFoundry/OID4VCgo/commit/9bd95bb924ed2e6f73dac6f225e9d89eece33b8f))
* stop overstating identifier_list/status_list as a spec MUST ([7569ed4](https://github.com/IDFoundry/OID4VCgo/commit/7569ed4cfd045e71fd45d0df578195572ff9c876))
* **verifier:** stop calling implemented functionality "not yet" done ([cf41675](https://github.com/IDFoundry/OID4VCgo/commit/cf41675c68a6dbdc46915b2bc51e3fc39f609fc0))
