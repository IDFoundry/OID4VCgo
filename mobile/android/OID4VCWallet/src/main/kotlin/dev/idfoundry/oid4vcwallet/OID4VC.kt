package dev.idfoundry.oid4vcwallet

import android.content.Context
import android.content.pm.ApplicationInfo
import dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile
import dev.idfoundry.oid4vcwallet.gomobile.mobile.Operation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * An error from OID4VCgo: a stable [code], the issuer's, Authorization
 * Server's or Verifier's own error code when it gave one
 * ([protocolError]), and a [message] for logs: it never carries personal
 * data, a remote party's own description, a URL's path or query, or
 * control characters. [description] is a sentence fit to show the
 * holder; [isRetryable] says whether trying the same step again may
 * succeed.
 */
public class WalletException internal constructor(
    /** What kind of failure this is: stable across releases, so an app can act on it. */
    public val code: Code,
    /**
     * The remote party's OAuth error code, such as `invalid_grant` (a wrong PIN) or
     * `access_denied`, when it gave one; or the wallet's own for a revocation check, on any
     * code: `certificate_revoked` or `no_current_crl` ([isCertificateRevoked],
     * [isNoCurrentCRL]). For [Code.invalidInput] it's `not_configured`
     * (`Mobile.DetailNotConfigured`) when the wallet's configuration lacks what the call
     * needs — such as `issuers.roots` or `redirectURI` to receive credentials, or
     * `verifiers.roots` to present them — rather than an argument being malformed: the
     * app's configuration to fix, which [message] names by its JSON key (`issuer_roots`).
     * For [Code.platform] it's the Wallet Provider's error code when the provider refused
     * ([WalletProviderRefusedException]): `instance_not_active` (the installation is
     * suspended), `instance_revoked`, `invalid_signed_request`, and so on.
     */
    public val protocolError: String?,
    message: String,
) : Exception(message) {
    /**
     * Where the Verifier asked to take the holder after the wallet refused its request: for
     * a [Code.requestRefused] from [Wallet.startPresentation], the `redirect_uri` it answered
     * the wallet's error with, null for none. Open it, as OpenID4VP §8.2 has a wallet do for a
     * same-device request; the holder has done no more than open the link, so ask them before
     * opening one that isn't `https`: it opens another app. It's this call's own, so
     * presentations started concurrently each get their Verifier's, unlike
     * [Wallet.takeRefusalRedirect]. Never in [message]. From OID4VCWallet 0.41.0.
     */
    public var refusalRedirect: String? = null
        internal set

    /** The destination label for a refusal redirect prompt. */
    public val displayRefusalRedirect: String? get() = refusalRedirect?.let(OID4VC::displayURL)

    /**
     * An error code, as the Go side names it.
     *
     * @property rawValue The code as the Go side names it, such as `network`.
     */
    @JvmInline
    public value class Code(public val rawValue: String) {
        /** The code as the Go side names it. */
        override fun toString(): String = rawValue

        /** The codes. */
        public companion object {
            /** An argument, a link or the configuration is malformed. */
            public val invalidInput: Code = Code(Mobile.CodeInvalidInput)
            /**
             * A key store, credential store or Wallet Provider call failed; its message follows.
             * For the Wallet Provider refusing, [WalletException.protocolError] is its
             * protocol's error code, such as `instance_revoked`.
             */
            public val platform: Code = Code(Mobile.CodePlatform)
            /** A request couldn't be made, got no answer, or timed out. Retryable. */
            public val network: Code = Code(Mobile.CodeNetwork)
            /** The service answered with HTTP 5xx or 429. Retryable later. */
            public val unavailable: Code = Code(Mobile.CodeUnavailable)
            /**
             * The call was cancelled, or the holder dismissed a holder key's prompt
             * ([HolderCancelledException]).
             */
            public val cancelled: Code = Code(Mobile.CodeCancelled)
            /**
             * No key, credential, deferred credential or authorization in progress with that ID.
             */
            public val notFound: Code = Code(Mobile.CodeNotFound)
            /** A session method was called out of turn, or after the session ended. */
            public val wrongStep: Code = Code(Mobile.CodeWrongStep)
            /** The Authorization Server refused the authorization: the holder declined, say. */
            public val authorizationDenied: Code = Code(Mobile.CodeAuthorizationDenied)
            /** The issuer refused a deferred credential. */
            public val credentialDenied: Code = Code(Mobile.CodeCredentialDenied)
            /** Nothing held answers the Verifier's request. */
            public val noMatchingCredential: Code = Code(Mobile.CodeNoMatchingCredential)

            /**
             * A presentation's selection doesn't answer the request as it
             * asks: an unknown query or credential, one that doesn't answer
             * its query, more than one for a query that takes one, or a
             * required credential set left unanswered.
             */
            public val invalidSelection: Code = Code(Mobile.CodeInvalidSelection)

            /**
             * A credential can't be refreshed: no refresh token was kept, or
             * the Authorization Server no longer accepts it. Receive it again
             * from a new offer.
             */
            public val reissueRequired: Code = Code(Mobile.CodeReissueRequired)

            /**
             * Sending a presentation failed in a way that leaves it unknown
             * whether the Verifier received it: it's not sent again.
             */
            public val deliveryUnknown: Code = Code(Mobile.CodeDeliveryUnknown)

            /**
             * The Verifier's request is signed with a certificate that
             * doesn't chain to `verifiers.roots`: it's refused unread.
             */
            public val untrustedVerifier: Code = Code(Mobile.CodeUntrustedVerifier)
            /**
             * The offer names a Credential Issuer outside
             * `issuers.credentialIssuers`: it's refused before fetching its
             * metadata. Also an issuer whose metadata isn't signed, or is
             * signed naming another issuer, under `issuerMetadata`'s
             * `requireSigned` and `requireName`; and resuming, refreshing
             * or polling a deferred credential from an issuer the list no
             * longer names, which keeps what the wallet holds from it.
             */
            public val untrustedIssuer: Code = Code(Mobile.CodeUntrustedIssuer)
            /**
             * A pinned host's certificate matched none of its `tlsPins`: an
             * interception, or a server whose keys changed beyond its pins.
             * Nothing was sent to it.
             */
            public val tlsPin: Code = Code(Mobile.CodeTLSPin)
            /**
             * Under the `haip` issuance profile, the issuer doesn't follow
             * HAIP 1.0: it's refused.
             */
            public val profileViolation: Code = Code(Mobile.CodeProfileViolation)
            /**
             * The Authorization Server issued a Bearer access token, which
             * the wallet takes only with
             * [WalletConfiguration.IssuanceOptions.allowBearerAccessTokens];
             * or a refresh grant or deferred credential was kept with one.
             * Nothing was sent to the issuer with it, and what the wallet
             * keeps is kept.
             */
            public val bearerAccessToken: Code = Code(Mobile.CodeBearerAccessToken)
            /**
             * The offer's Authorization Server takes no client
             * authentication the wallet can give: a Wallet Attestation
             * needs a `WalletProvider` and a `clientId`.
             */
            public val clientAuthUnsupported: Code = Code(Mobile.CodeClientAuthUnsupported)
            /**
             * The wallet can't hold an offered credential — it's bound to
             * no key, or by a method other than `jwk` or `cose_key` — or
             * the issuer takes no proof it can give: a key attestation
             * needs a `WalletProvider`.
             */
            public val proofUnsupported: Code = Code(Mobile.CodeProofUnsupported)
            /**
             * The wallet refused a Verifier's request it must not answer —
             * `transaction_data` it doesn't support, or a parameter
             * OpenID4VP forbids — and told the Verifier:
             * [WalletException.protocolError] is the error code it sent.
             */
            public val requestRefused: Code = Code(Mobile.CodeRequestRefused)
            /**
             * An issuer, Authorization Server or Verifier answered with an
             * error, or with something the wallet refuses:
             * [WalletException.protocolError] carries its OAuth error code,
             * when it gave one.
             */
            public val protocol: Code = Code(Mobile.CodeProtocol)
            /**
             * A reader whose configuration checks status
             * ([ProximityReaderConfiguration.statusCheck]) verified a
             * document whose revocation status isn't valid:
             * [WalletException.protocolError] is the status, such as
             * `invalid` (revoked) or `suspended`.
             */
            public val documentNotValid: Code = Code(Mobile.CodeDocumentNotValid)
            /** A bug. */
            public val internal: Code = Code(Mobile.CodeInternal)
        }
    }

    /** Detail for logs: it never carries personal data, a remote party's own description, or a URL's path or query. */
    override val message: String get() = super.message ?: ""

    /**
     * Whether a certificate revocation check caused this: a certificate in a chain checked
     * under `revocation` is on its CA's revocation list — a credential's issuer on receipt, a
     * Verifier's or reader's request signer, a status list's signer, or a document's signer a
     * [ProximityReader] verified. [protocolError] is then `certificate_revoked`
     * (`Mobile.DetailCertificateRevoked`), whatever the [code]. From OID4VCWallet 0.27.0.
     */
    public val isCertificateRevoked: Boolean get() = protocolError == Mobile.DetailCertificateRevoked

    /**
     * Whether a certificate revocation check couldn't be decided for want of a current
     * revocation list from the certificate's CA, so the chain was refused: refresh the lists
     * ([Wallet.refreshCRLs], [ProximityReader.refreshCRLs]) and try again. [protocolError] is
     * then `no_current_crl` (`Mobile.DetailNoCurrentCRL`), whatever the [code]. From
     * OID4VCWallet 0.27.0.
     */
    public val isNoCurrentCRL: Boolean get() = protocolError == Mobile.DetailNoCurrentCRL

    /** The code, the remote party's error code if any, and the message, for logs. */
    override fun toString(): String =
        protocolError?.let { "[${code.rawValue}:$it] $message" } ?: "[${code.rawValue}] $message"

    /**
     * Whether the same step may succeed if tried again: the network
     * failed or timed out, the service was unavailable, the issuer
     * refused the PIN (`invalid_grant`, up to its limit) or a stale
     * nonce (`invalid_nonce`: a retry fetches a fresh one), or asked to
     * be tried later.
     */
    public val isRetryable: Boolean
        get() = when (code) {
            Code.network, Code.unavailable -> true
            Code.protocol -> protocolError in setOf("invalid_grant", "invalid_nonce", "temporarily_unavailable", "slow_down")
            else -> false
        }

    /** A sentence fit to show the holder. */
    public val description: String
        get() = when {
            isCertificateRevoked -> "A certificate this depends on has been revoked by its authority."
            isNoCurrentCRL -> "The wallet's revocation lists are out of date. Refresh them and try again."
            code == Code.network -> "The service couldn't be reached. Check your connection and try again."
            code == Code.unavailable -> "The service is unavailable just now. Try again later."
            code == Code.cancelled -> "Cancelled."
            code == Code.authorizationDenied -> "The issuer didn't authorize the request."
            code == Code.credentialDenied -> "The issuer declined to issue the credential."
            code == Code.noMatchingCredential -> "You have no credential that answers this request."
            code == Code.invalidSelection -> "Those credentials don't answer this request."
            code == Code.reissueRequired -> "This credential can't be refreshed. Receive it again from the issuer."
            code == Code.deliveryUnknown -> "Your response may not have reached the verifier. Check with them before sharing again."
            code == Code.documentNotValid && protocolError == "suspended" -> "This document is suspended."
            code == Code.documentNotValid -> "This document has been revoked or can't be confirmed as valid."
            code == Code.untrustedVerifier -> "This verifier isn't one your wallet trusts, so its request wasn't opened."
            code == Code.untrustedIssuer -> "This issuer isn't one your wallet takes credentials from."
            code == Code.requestRefused -> "This verifier's request asks for something this wallet doesn't support, so it was refused."
            code == Code.profileViolation || code == Code.clientAuthUnsupported || code == Code.proofUnsupported ||
                code == Code.bearerAccessToken ->
                "This wallet can't receive credentials from this issuer."
            code == Code.protocol && protocolError == "invalid_grant" -> "That code or PIN wasn't accepted."
            code == Code.protocol -> "The service refused the request."
            code == Code.tlsPin -> "The service's identity couldn't be confirmed, so nothing was sent to it."
            code == Code.platform && protocolError == "instance_not_active" ->
                "This wallet is suspended by its provider. Contact them, or try again later."
            code == Code.platform && protocolError == "instance_revoked" ->
                "This wallet's registration with its provider was withdrawn. Try again to register it anew."
            code == Code.platform && protocolError == "clock_skew" ->
                "Check the device date and time, then try again with your wallet provider."
            code == Code.platform && protocolError == "invalid_signed_request" ->
                "The wallet's provider couldn't verify this device's request. Check the date and time, then try again."
            code == Code.platform && protocolError != null -> "The wallet's provider refused the request."
            code == Code.platform -> "The wallet couldn't use its keys or storage."
            code == Code.invalidInput && protocolError == Mobile.DetailNotConfigured -> "This wallet isn't set up for that."
            code == Code.invalidInput -> "That link or code isn't valid."
            code == Code.notFound -> "That credential is no longer in the wallet."
            code == Code.wrongStep -> "That step isn't available now."
            else -> "Something went wrong."
        }

    internal companion object {
        /**
         * Parses an error crossing the boundary: its text is "[code]
         * message" or "[code:detail] message".
         */
        fun from(error: Throwable): WalletException {
            if (error is WalletException) return error
            val text = error.message ?: ""
            val close = text.indexOf(']')
            if (!text.startsWith("[") || close < 0) return WalletException(Code.internal, null, text)
            val tag = text.substring(1, close)
            val message = text.substring(close + 1).trim()
            val colon = tag.indexOf(':')
            return if (colon >= 0) {
                WalletException(Code(tag.substring(0, colon)), tag.substring(colon + 1), message)
            } else {
                WalletException(Code(tag), null, message)
            }
        }
    }
}

/** The first network destination of an external offer. */
@Serializable
public data class OfferLinkPreview(
    /** The host and optional port to show for consent. */
    public val host: String,
    /** Whether the offer will be retrieved by reference. */
    public val referenced: Boolean,
)

/** An OpenID4VP request link's parts. */
@Serializable
public data class RequestLink(
    /** The Verifier's client ID. */
    @SerialName("client_id") val clientID: String,
    /** Where the request object is fetched from. */
    @SerialName("request_uri") val requestURI: String,
    /** How to fetch it: `post` when the Verifier asks for POST; null means GET. */
    @SerialName("request_uri_method") val requestURIMethod: String? = null,
)

/**
 * OID4VCgo's mobile API. Every call runs off the caller's thread: Go
 * calls block, and must never run on the main thread.
 */
public object OID4VC {
    /** An ASCII label for a wallet URL. Use the original URL to open a link. */
    public fun displayURL(raw: String): String = Mobile.displayURL(raw)

    /** The ABI version of the Go side this library was built against. */
    public val abiVersion: Int get() = try { Mobile.bindingVersion().toInt() } catch (_: LinkageError) { 0 }

    /** Compatible additions in the current Go ABI. */
    public val abiRevision: Int get() = try { Mobile.bindingRevision().toInt() } catch (_: LinkageError) { 0 }

    /**
     * The ABI version these Kotlin sources were written for. A wallet
     * isn't made on a Go library of another — a stale build, or the Go
     * side changed without these sources — rather than misreading its
     * JSON. The Go tests keep it equal to the mobile package's.
     */
    public const val expectedABIVersion: Int = 21

    internal fun checkABI(version: Int = abiVersion) {
        if (version != expectedABIVersion) {
            throw WalletException(WalletException.Code.internal, null,
                "the linked Go library has ABI $version, these sources ABI $expectedABIVersion: rebuild it")
        }
    }

    /**
     * Whether the linked Go library is the test build, carrying an
     * in-process test issuer and Verifier (`-tags mobiletest`): an app
     * should refuse to run on it.
     */
    public val isTestBuild: Boolean = Mobile.isTestBuild()

    @Volatile
    private var developmentAllowed = false

    /**
     * Enables development configurations for this process when the installed application
     * is debuggable. Call from Application.onCreate before constructing a [Wallet] or
     * [ProximityReader]. Returns whether this host qualifies for the opt-in.
     */
    public fun allowDevelopment(context: Context): Boolean {
        val debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        if (debuggable) developmentAllowed = true
        return debuggable
    }

    /** Compatibility opt-in. Callers must enforce their host's debug-build check. */
    @Deprecated("Use allowDevelopment(context) to check the installed application's flags")
    public fun allowDevelopment() {
        developmentAllowed = true
    }

    /** Refuses a configuration with `development` set unless [allowDevelopment] was called. */
    internal fun checkDevelopment(development: Boolean) {
        if (development && !developmentAllowed && !isTestBuild) {
            throw WalletException(
                WalletException.Code.invalidInput, null,
                "development requires a debuggable host opted in with OID4VC.allowDevelopment(context)",
            )
        }
    }

    /** Inspects an offer without contacting the issuer or reference host. */
    public suspend fun previewOfferLink(link: String): OfferLinkPreview =
        decode(offMain { Mobile.previewOfferLink(link) })

    /**
     * Parses an OpenID4VP request link (`openid4vp://…`) into its parts, without fetching
     * anything. [Wallet.startPresentation] does this itself.
     */
    public suspend fun parseRequestLink(link: String): RequestLink =
        decode(offMain { Mobile.parseRequestLink(link) })

    /**
     * Exercises [keyStore] as the wallet will — for each purpose: create
     * a key, sign with it, look it up, delete it — and returns the
     * purposes checked. A store asking for user presence on holder keys
     * prompts once.
     */
    public suspend fun checkKeyStore(keyStore: KeyStore): List<KeyPurpose> {
        val adapter = KeyStoreAdapter(keyStore)
        val report = decode<KeyStoreReport>(offMain { Mobile.checkKeyStore(adapter) })
        return report.checked.mapNotNull(KeyPurpose::fromRawValue)
    }

    /**
     * Exercises [agreement] with a holder key from [keyStore] as the
     * wallet will in person: true when it agrees keys (deviceMac), false
     * when it can't (the wallet signs). A store asking for user presence
     * on holder keys may prompt.
     */
    public suspend fun checkKeyAgreement(keyStore: KeyStore, agreement: KeyAgreement): Boolean {
        val keys = KeyStoreAdapter(keyStore)
        val ka = KeyAgreementAdapter(agreement)
        val report = decode<KeyAgreementReport>(offMain { Mobile.checkKeyAgreement(keys, ka) })
        return report.keyAgreement == "supported"
    }

    /**
     * Runs [body] with an Operation, off the caller's thread; cancelling
     * the calling coroutine cancels the Operation, so the Go call returns
     * at once, and the coroutine ends with its CancellationException.
     */
    internal suspend fun <T> cancellable(body: (Operation) -> T): T {
        val op = Mobile.newOperation(0)
        return coroutineScope {
            val call = async(Dispatchers.IO) {
                try {
                    wrap { body(op) }
                } catch (e: WalletException) {
                    // Go's answer to the cancel below: the coroutine's own
                    // cancellation, not an error of the call's.
                    if (e.code == WalletException.Code.cancelled && !isActive) throw CancellationException(e.message)
                    throw e
                }
            }
            try {
                call.await()
            } catch (e: CancellationException) {
                op.cancel()
                throw e
            }
        }
    }

    /** Runs [body] off the caller's thread, turning its error into a WalletException. */
    internal suspend fun <T> offMain(body: () -> T): T = withContext(Dispatchers.IO) { wrap(body) }

    /** Runs a gomobile call, turning its error into a WalletException. */
    internal inline fun <T> wrap(body: () -> T): T =
        try {
            body()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw WalletException.from(e)
        }
}

/** CheckKeyStore's result. */
@Serializable
internal data class KeyStoreReport(val checked: List<String>)

/** CheckKeyAgreement's result. */
@Serializable
internal data class KeyAgreementReport(@SerialName("key_agreement") val keyAgreement: String)

internal val json = Json { ignoreUnknownKeys = true }

/** Decodes one of the Go side's JSON results. */
internal inline fun <reified T> decode(text: String): T =
    try {
        json.decodeFromString<T>(text)
    } catch (e: kotlinx.serialization.SerializationException) {
        // Only where: the decoder's own text can quote a value, a claim.
        throw WalletException(WalletException.Code.internal, null, "malformed result from the Go side")
    } catch (e: IllegalArgumentException) {
        throw WalletException(WalletException.Code.internal, null, "malformed result from the Go side")
    }
