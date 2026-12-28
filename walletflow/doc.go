// Package walletflow is a holder's wallet as a set of sessions: it
// receives credentials from a Credential Offer (OpenID4VCI 1.0, and
// optionally only from issuers following HAIP 1.0 §4) and presents them
// in answer to an Authorization Request (OpenID4VP 1.0, HAIP 1.0 §5),
// orchestrating the wallet package and
// fapigo/client step by step so an app can stop at each point that needs
// the holder: to show an offer, open the issuer's authorization page,
// ask for a PIN, or choose what to disclose.
// An issuance accepts at most 16 distinct credential identifiers per
// configuration and 32 in total. An oversized grant is refused before
// the wallet requests any credentials.
//
// The app supplies the platform: a KeyStore whose keys never leave it
// (secure hardware on a phone: walletflow only asks a Key to sign a
// digest), a CredentialStore and optionally a WalletProvider that attests
// the wallet and its keys. A DeferredStore, an AuthorizationStore and a
// GrantStore let deferred credentials, an authorization in progress and
// refresh tokens survive a restart
// (Wallet.Deferred, Wallet.ResumeIssuance, Wallet.RefreshCredential).
// walletflow/storetest holds contract tests for an app's own stores.
// Several Wallets may share one set of stores — an app and its
// extension, or a server's replicas, each in its own process: every
// read-modify-write of a stored record is one atomic store operation
// (AuthorizationStore.ConsumeAuthorization, CredentialStore.Update,
// GrantStore.UpdateGrant), so no two of them complete one
// authorization, present one copy as unused, or redeem one refresh token
// under a live claim (ErrRefreshInProgress). Replicas sharing a GrantStore
// need synchronized clocks with skew well below 15 seconds. What a Wallet knows only in memory —
// the keys and grants its open issuances hold — isn't shared: sweep
// keys (KeysInUse) only while no Wallet sharing the stores has an
// issuance or refresh under way.
// At production assurance, receiving credentials needs a KeyStore
// declaring durable custody and both a CredentialStore and a DeferredStore
// implementing DurableStore and returning true. A redirect also needs a
// durable AuthorizationStore and RequestRefresh a durable GrantStore.
// Each of the CredentialStore, DeferredStore, GrantStore and
// AuthorizationStore must declare it seals its records
// (sealing.Store, as sqlstore's do with a Sealer), unless
// Config.UnsealedStores accepts them, as on a phone, whose data
// protection keeps them. Memory stores keep nothing at rest and are
// exempt only from sealing. Config.RedirectURI is a private-use URI scheme in
// reverse.domain:/path form, such as com.example.wallet:/callback (RFC
// 8252 §7.1), or with an authority, com.example.wallet://callback, or
// loopback http (§7.3) — or, in Development only, https —
// with no fragment or credentials; New refuses anything else, since no
// issuance could authenticate with it. walletflow owns the protocols:
// every network request, every protocol message, and every check on
// what comes back.
//
// # Configuring a Go wallet
//
// [GroupedConfig] places issuance, credential trust, status and presentation
// settings together by role. For example, a wallet accepting one SD-JWT issuer
// with daily status lists can use its issuer trust pool and revocation checkers:
//
//	cfg := walletflow.GroupedConfig{
//		Issuance: walletflow.IssuanceConfig{
//			Issuers: walletflow.ListedIssuers("https://issuer.example"),
//		},
//		Credentials: walletflow.CredentialConfig{
//			SDJWT: walletflow.IssuerTrust{Roots: issuerRoots},
//			Revocation: issuerCRLs,
//		},
//		Status: walletflow.StatusConfig{
//			Age: walletflow.MaxAge(24 * time.Hour), Revocation: statusCRLs,
//		},
//	}
//	w, err := cfg.New(deps)
//
// Construction uses [New]'s production validation and trust snapshots.
// A Go caller can continue to pass a [Config] to [New].
//
// # Following the issuer's metadata
//
// Under Config.IssuanceProfile's default, ProfileOpenID4VCI, an
// issuance does what the issuer's and its Authorization Server's
// metadata ask, as OpenID4VCI 1.0 has a Wallet do:
//
//   - the grant: of an offer's two, the authorization code grant where
//     the wallet can complete it, else the pre-authorized code (§4.1.1);
//   - client authentication at the token endpoint: a Wallet Attestation
//     where the server takes one (attest_jwt_client_auth) and a
//     WalletProvider can give it, else for a pre-authorized code none,
//     where the server allows that (pre-authorized_grant_anonymous_access_supported,
//     §12.3) — none, too, where both would do, so the server learns
//     nothing of the wallet; the authorization code grant always needs
//     a Wallet Attestation, as fapigo/client's public client redeems
//     only a pre-authorized code;
//   - the proof: a jwt proof (Appendix F.1), carrying a key attestation
//     in its key_attestation header (Appendix D.1) where the issuer
//     requires one (key_attestations_required), or under ProfileHAIP
//     takes one, and as the attestation proof type (Appendix F.3) only
//     to an issuer that takes no jwt proof. A key attestation names no
//     audience, and its c_nonce comes from an unauthenticated Nonce
//     Endpoint, so any issuer it's sent to — in a jwt proof's
//     key_attestation header too, which carries the same JWT — could
//     redeem it as the attestation proof type at another issuer that
//     takes that proof type, for a credential bound to the holder's
//     keys; only that other issuer can rule it out, by not taking it.
//     Receiving refuses an SD-JWT VC naming an issuer other than the
//     offer's (Config.AllowForeignIss), but an SD-JWT VC needn't name
//     one and an mdoc names none: for those, nothing on the wallet's
//     side stops the relay but the issuers it trusts (see SECURITY.md).
//     A key attestation is for the issuance's instance key, whose
//     status it carries (WalletProvider.KeyAttestation): an issuance
//     with none, authenticating no client, makes one and has the
//     WalletProvider attest it first, which needs Config.ClientID.
//     A credential bound to no key isn't received (ErrProofUnsupported);
//   - a c_nonce where the issuer has a nonce endpoint (§7), and none
//     where it hasn't;
//   - a DPoP-bound access token, or, with Config.AllowBearerAccessTokens,
//     a Bearer one where the server issues that (§13.2).
//
// Some checks are the holder's, and never relax: https outside
// Development, the issuer's and Authorization Server's identifiers
// matching their metadata exactly, an offer's Authorization Server being
// one the issuer lists, PKCE, PAR and the authorization response's iss
// in the authorization code grant, and every credential checked against
// Config.IssuerRoots, or an SD-JWT VC against Config.IssuerRootsByVCT
// and an mdoc against Config.MdocIssuerRoots or
// MdocIssuerRootsByDocType where set, and for revocation with
// Config.IssuerRevocation (each trust role, from status lists to mdoc
// readers, has its own *Revocation field, since a certrevocation.CRLs
// fails closed for a CA it has no list from; outside Development, New
// requires one for each role in use, certrevocation.NoCheck{} to
// decline, and only in Development does nil check nothing). An SD-JWT
// VC whose iss isn't the
// offer's credential_issuer is refused too, unless
// Config.AllowForeignIss allows it; one with no iss, like an mdoc,
// names no issuer to check. ProfileHAIP also refuses an issuer
// outside HAIP 1.0 §4, with ErrProfileViolation: see its doc comment.
//
// An issuance runs:
//
//	s, err := w.StartIssuance(ctx, offerURI)  // show s.Offer()
//	defer s.Close(ctx)
//	// the authorization code grant:
//	authURL, err := s.BeginAuthorization(ctx) // open in a browser
//	err = s.CompleteAuthorization(ctx, redirect)
//	// or the pre-authorized code grant:
//	err = s.RedeemPreAuthorizedCode(ctx, pin)
//	result, err := s.RequestCredentials(ctx)  // stored; poll result.Deferred
//
// A deferred credential outlives its Issuance: after a restart,
// w.Deferred(ctx) lists the pending ones to Poll, kept in the
// DeferredStore with the access token and DPoP key ID that poll them.
// While an issuer has Config.MaxPendingDeferredPerIssuer of them pending
// (64 by default), or the wallet Config.MaxPendingDeferred in all (256),
// StartIssuance and RefreshCredential take nothing more from it
// (ErrTooManyDeferred). A saved record counts until collection or Abandon,
// including after its reported token expiry.
//
// and a presentation:
//
//	p, err := w.StartPresentation(ctx, requestLink) // show p.Verifier()
//	queries, sets := p.Queries(), p.CredentialSets()
//	sel := walletflow.Selection{"pid": {credentialID}} // the holder's (or app's) choice,
//	                                                   // or start from p.DefaultSelection(ctx)
//	disclosed, err := p.Preview(ctx, sel)              // holder consents
//	presented, err := p.Respond(ctx, sel)              // or p.Decline(ctx)
//
// The wallet presents exactly the Selection, after checking it answers
// the request (ErrInvalidSelection otherwise): which credential answers
// which query, and which credential_sets option, are the application's
// to decide.
//
// An error from StartIssuance or StartPresentation never carries the
// offer's credential_offer_uri or the request's request_uri, nor the
// link either came in: each serves what it refers to — a by-reference
// offer its pre-authorized code — to whoever reads the logs the error
// ends up in. A failed fetch of one is a *url.Error naming a placeholder,
// with its cause kept for errors.Is and errors.As. Other errors quote
// the endpoints they failed at — the issuer's and Authorization
// Server's metadata, nonce, token, credential and notification
// endpoints, and status list URLs — which carry no secret.
//
// A Digital Credentials API request names its protocol, and that, not
// the platform, decides which entry point answers it: "openid4vp-v1-
// unsigned", "-signed" and "-multisigned" (wallet.DCAPIProtocolUnsigned
// and the rest) are OpenID4VP, answered by StartDCAPIPresentation, and
// "org-iso-mdoc" (mdocdcapi.Protocol) is ISO/IEC TS 18013-7 Annex C,
// answered by StartMdocPresentation. Today Chrome on Android sends
// OpenID4VP, through Credential Manager, and Safari on iOS org-iso-mdoc,
// to a document provider.
//
// Each takes the origin the platform reports for the calling page,
// which the response is bound to: on iOS,
// ISO18013MobileDocumentRequestContext.requestingWebsiteOrigin,
// serialized as scheme://host[:port] with no trailing slash; on Android,
// Credential Manager's CallingAppInfo origin, a web origin for a browser
// on the privileged-browsers list, or "android:apk-key-hash:" and the
// app's signing certificate digest for an app. StartDCAPIPresentation
// refuses an origin in neither form, an opaque origin's "null"
// included, and StartMdocPresentation takes web origins only
// (mdocdcapi.ParseRequest refuses anything else). Never take the origin
// from the request itself.
//
// An OpenID4VP request over the Digital Credentials API (OpenID4VP 1.0
// Appendix A) is a Presentation too, answered through the platform
// rather than the network:
//
//	p, err := w.StartDCAPIPresentation(ctx, protocol, data, origin) // show p.Verifier().Origin
//	queries, sets := p.Queries(), p.CredentialSets()                // choose sel as above
//	disclosed, err := p.Preview(ctx, sel)                           // holder consents
//	presented, err := p.Respond(ctx, sel)                           // or p.Decline(ctx)
//	// return presented.DCAPIResponse to the platform
//
// An mdoc asked for as "org-iso-mdoc" (package mdocdcapi) is presented
// the same way, without OpenID4VP:
//
//	p, err := w.StartMdocPresentation(ctx, data, origin) // show p.Origin(), p.Reader()
//	requests := p.Requests()                             // documents, elements, held mdocs
//	presented, err := p.Respond(ctx, 0, credentialID, elements) // holder consents
//	// return presented.EncryptedResponse to the platform; to decline, cancel there
//
// The reader is recognized when it signs the request with a certificate
// under Config.MdocReaderRoots that Config.MdocReaderLeafPolicy accepts;
// otherwise the holder is shown its origin, or, with
// Config.RequireTrustedMdocReader, the request is refused.
// Its copies are recorded as shown to the origin, as an OpenID4VP
// Verifier over the Digital Credentials API would be ("origin:" +
// origin), not to the reader: under CopyPerVerifier, readers one
// origin serves (a multi-tenant verification service) share a copy,
// and Linkable doesn't report it, where OpenID4VP's signed requests are
// keyed by client_id too. The origin is what MdocLinkable knows when
// iOS asks for consent, before the request.
//
// In person, over Bluetooth (ISO/IEC 18013-5 device retrieval, package
// proximity), the holder shows a QR code and the reader that scans it
// connects:
//
//	p, err := w.StartProximityPresentation()  // mdoc peripheral server mode
//	qr := p.QRCode()                           // show it; advertise p.ServiceUUID()
//	ev := p.HandleMessage(ctx, msg)            // each message the transport receives:
//	                                           // send ev.Send; ev.Ended: disconnect;
//	                                           // ev.Rejected: drop that device, wait on
//	reader, requests := p.Reader(), p.Requests() // once the request arrives: ask the holder
//	presented, err := p.Respond(ctx, 0, credentialID, elements) // send presented.Send
//	// or, to decline, send p.Terminate()
//
// The app carries the BLE GATT transport, whole messages in and out;
// walletflow does the rest. The reader is recognized as for
// org-iso-mdoc (Config.MdocReaderRoots, MdocReaderLeafPolicy), and with
// Config.RequireTrustedMdocReader a request from any other reader ends
// the session, with an event whose Err wraps ErrUntrustedVerifier,
// before the holder sees it. So does a request carrying a reader
// signature that doesn't verify, whatever the Config: it may have been
// changed since it was signed, or replayed.
//
// Each requested element says whether the reader will keep it
// (MdocElement.Retain). That is the reader's word: show it with who is
// asking (Reader), and take an unsigned or untrusted reader's "not
// kept" for no more than that.
//
// When an issuer offers batch issuance, a credential arrives as several
// copies (Config.BatchSize), each bound to its own key. Where the
// issuer takes a key attestation, the WalletProvider attests the copies'
// keys together in one Key Attestation, sent alone or in one jwt proof
// (Appendix F.1); a Wallet Provider attests several keys together only
// when platform evidence shows they share one storage component, which
// Android Key Attestation and App Attest don't, so from a provider that
// doesn't say it does (BatchKeyAttester) the wallet requests one copy.
// By default each
// presentation uses a copy no Verifier has seen, so presentations can't
// be linked by the credential, not even by one Verifier; with
// Config.CopyPolicy CopyPerVerifier, a Verifier is shown the copy it has
// seen before, and only a new Verifier a new copy. Each copy records
// which Verifiers saw it, as hashes of their client_ids
// (StoredCredential.ShownTo) — over the Digital Credentials API, of the
// origin, and the client_id with it for a signed request
// (StartDCAPIPresentation). Once every copy has been presented, a
// copy only the same Verifier has seen is reused, if there is one, else
// the one shown to the fewest Verifiers, which those Verifiers can
// link. With Config.RequestRefresh, the authorization code
// grant asks for a refresh token (offline_access), kept in a GrantStore,
// and w.RefreshCredential(ctx, id) replaces a credential's copies with a
// fresh batch without the holder signing in (OpenID4VCI 1.0 §14.5),
// though new holder keys sign its proofs; when it can't
// (ErrReissueRequired), receive the credential again from a new offer.
//
// Every key walletflow creates is P-256 (ES256). Each issuance uses a
// fresh DPoP key and, where it authenticates with one or asks for a key
// attestation, a fresh wallet instance key (with a fresh Wallet
// Attestation), deleted by
// Issuance.Close (the DPoP key once no pending deferred credential polls
// with it), so issuers can't link two issuances by them; each credential
// is bound to its own holder key, deleted with it. An issuance that kept
// a refresh grant keeps the key its refreshes need with it instead,
// until the last credential using the grant is deleted: the instance
// key, since every refresh must authenticate with the same one
// (draft-ietf-oauth-attestation-based-client-auth-07 §10.3), or for a
// grant that authenticated no client, the DPoP key its refresh token is
// bound to (RFC 9449 §5).
package walletflow
