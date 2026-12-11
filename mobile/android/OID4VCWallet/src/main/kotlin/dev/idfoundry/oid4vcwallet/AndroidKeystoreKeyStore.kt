package dev.idfoundry.oid4vcwallet

import android.annotation.SuppressLint
import android.app.Activity
import android.hardware.biometrics.BiometricManager.Authenticators
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import android.util.Log
import androidx.annotation.ChecksSdkIntAtLeast
import androidx.annotation.RequiresApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.UUID
import javax.crypto.KeyAgreement as JavaKeyAgreement
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import java.security.KeyStore as JavaKeyStore

/**
 * Authenticates the holder for one signature by a holder key: a key
 * that needs the holder's biometrics or screen lock for each use. The
 * key store calls it on Go's thread, which waits.
 * [BiometricPromptAuthenticator] is the standard one.
 *
 * Cancelling the call it's for — the coroutine that started the
 * presentation, issuance or refresh — cancels the coroutine
 * [authenticate] runs in: an implementation dismisses its prompt then
 * (`suspendCancellableCoroutine`'s `invokeOnCancellation`, as
 * [BiometricPromptAuthenticator] cancels its CancellationSignal), so
 * the call ends at once.
 */
public fun interface HolderAuthenticator {
    /**
     * Returns once [signature] is authorized — after BiometricPrompt
     * succeeds with it as the CryptoObject — and throws if the holder
     * cancels.
     */
    public suspend fun authenticate(signature: Signature)

    /**
     * Returns once the holder is authenticated, with no CryptoObject:
     * for holder keys usable for a while after it
     * ([AndroidKeystoreKeyStore.Options.holderAuthenticationTimeout]).
     * Throws if the holder cancels. This default throws: an
     * authenticator used with such keys implements it.
     */
    public suspend fun authenticate() {
        throw StoreException("this HolderAuthenticator can't authenticate the holder without a signature")
    }
}

/**
 * BiometricPrompt's errors for the holder dismissing it: their cancel, or
 * the system cancelling it (another app in front). The prompt allows the
 * screen lock, so it has no negative button. (API 28's constants, but
 * compile-time ints, used only by the API 30 prompt.)
 */
@SuppressLint("InlinedApi")
private val HOLDER_CANCELLED = setOf(
    BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
    BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
)

// API 30's: it allows biometrics or the screen lock (setAllowedAuthenticators),
// as the per-use holder keys it's for do, which need 30 too.
/**
 * The system's biometric prompt over the app's current activity
 * (`activity`'s, null when none is showing), allowing a strong biometric
 * or the screen lock, as Face ID or the passcode on iOS.
 *
 * Cancelling the coroutine that started the presentation (or issuance,
 * or refresh) while the prompt shows dismisses it, through the prompt's
 * CancellationSignal, and the call ends with that cancellation.
 */
@RequiresApi(Build.VERSION_CODES.R)
public class BiometricPromptAuthenticator(
    private val activity: () -> Activity?,
    private val title: String = "Confirm it's you",
    private val subtitle: String? = "Your credential's key signs what you share.",
) : HolderAuthenticator {
    override suspend fun authenticate(signature: Signature): Unit = prompt(signature)

    override suspend fun authenticate(): Unit = prompt(null)

    /** Shows the prompt, over [signature] when it isn't null. */
    private suspend fun prompt(signature: Signature?): Unit = withContext(Dispatchers.Main) {
        val host = activity() ?: throw StoreException("no activity to ask the holder in")
        suspendCancellableCoroutine { cont ->
            val cancel = CancellationSignal()
            cont.invokeOnCancellation { cancel.cancel() }
            val prompt = BiometricPrompt.Builder(host)
                .setTitle(title)
                .apply { subtitle?.let(::setSubtitle) }
                .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
                .build()
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    cont.resume(Unit)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val failure = if (errorCode in HOLDER_CANCELLED) {
                        HolderCancelledException("the holder cancelled: $errString")
                    } else {
                        StoreException("the holder wasn't authenticated: $errString")
                    }
                    cont.resumeWithException(failure)
                }
            }
            if (signature != null) {
                prompt.authenticate(BiometricPrompt.CryptoObject(signature), cancel, host.mainExecutor, callback)
            } else {
                prompt.authenticate(cancel, host.mainExecutor, callback)
            }
        }
    }
}

/**
 * The wallet's keys, in Android Keystore: non-exportable P-256 keys
 * made in StrongBox where the device has it ([Options.strongBox]), else
 * the TEE — or, on a device whose Keystore has no secure hardware, in
 * Keystore's software, which [securityLevel] reports and a key's
 * attestation chain shows the Wallet Provider. Each key's ID is its
 * Keystore alias after [Options.aliasPrefix]. On API 28 and later keys require an
 * unlocked device. On 26–27 they may remain usable after the first unlock.
 * If [Options.holderUserAuthentication] is set, holder keys sign only after
 * [authenticator] has authenticated the holder: the store refuses to be
 * made without one then. A key made with an attestation challenge — the
 * one the wallet's [WalletProvider.attestationChallenge] gives — carries
 * an Android Key Attestation chain ([attestationChain]), which the wallet
 * hands the Wallet Provider with the key.
 *
 * The default [Options] need API 30 (per-use holder authentication):
 * below it, construction throws IllegalStateException rather than make
 * weaker keys. On a minSdk below 30, pass [Options.forDevice] and
 * authenticate the holder in the app where it turns that off.
 */
public class AndroidKeystoreKeyStore(
    /** How the store makes keys. */
    public val options: Options = Options(),
    private val authenticator: HolderAuthenticator? = null,
) : KeyStore, KeyAgreement {
    init {
        // Per-use authentication by biometrics or the screen lock is API
        // 30's: below it, fail now rather than make weaker keys.
        check(!options.holderUserAuthentication || Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            "holderUserAuthentication needs API 30; use Options.forDevice() and authenticate the holder in the app"
        }
        // Without one, holder keys could never sign: say so now, not at
        // the first presentation.
        require(!options.holderUserAuthentication || authenticator != null) {
            "holderUserAuthentication needs an authenticator (BiometricPromptAuthenticator, say)"
        }
        // deleteKeys deletes every key under the prefix: an empty one, or
        // one over the credential store's key, would delete that too.
        require(options.aliasPrefix.isNotEmpty() && !FileCredentialStore.DEFAULT_KEY_ALIAS.startsWith(options.aliasPrefix)) {
            "aliasPrefix must be non-empty and not cover the credential store's key"
        }
        val window = options.holderAuthenticationTimeout
        require(window == kotlin.time.Duration.ZERO || (window >= kotlin.time.Duration.parse("1s") && window <= kotlin.time.Duration.parse("5m"))) {
            "holderAuthenticationTimeout must be zero or from 1 second to 5 minutes"
        }
        require(window == kotlin.time.Duration.ZERO || options.holderUserAuthentication) {
            "holderAuthenticationTimeout needs holderUserAuthentication"
        }
    }

    /** Where keys are made. */
    public enum class StrongBox {
        /**
         * In StrongBox when the device makes the key there, else the TEE.
         * Any StrongBox failure turns to the TEE, with a warning logged
         * (tag `OID4VCWallet`); [securityLevel] says where a key is.
         * Creating a key tries at most every storage, purpose set and
         * digest set (8 generations for a holder key that agrees keys),
         * each retried up to 3 times where Keystore reports its failure
         * transient.
         */
        PREFERRED,

        /** Only in StrongBox: creating a key fails on a device without it. */
        REQUIRED,

        /** Always the TEE: faster, where StrongBox's speed matters more. */
        OFF,
    }

    /**
     * How an [AndroidKeystoreKeyStore] makes keys: by default in StrongBox where the device has
     * it, holder keys asking for the holder each time.
     */
    public data class Options(
        /**
         * Where keys are made. PREFERRED by default, where
         * [FileCredentialStore.Options.strongBox] is OFF by default, on
         * purpose: a holder key signs once per presentation, while the
         * credential store's key is used on every record read and write.
         */
        val strongBox: StrongBox = StrongBox.PREFERRED,
        /**
         * Require the holder's biometrics or screen lock for each
         * signature by a holder key: to present a credential, and to
         * sign the Credential Request's jwt proofs, so receiving and
         * refreshing credentials ask too — once per copy
         * ([WalletConfiguration.IssuanceOptions.batchSize]), or once per Credential
         * Request when its jwt proof carries a key attestation, and
         * again if the issuer refuses the nonce — and a refresh can't
         * run without the holder. Keystore enforces it.
         * Off, the app asks for it itself (BiometricPrompt) before every
         * presentation — in the app, from a link, through Credential
         * Manager, and in person over QR, BLE or NFC — a check the app's
         * own code keeps, not the key. It needs a secure lock screen;
         * without one, creating a holder key fails. It needs API 30:
         * below it the key store refuses it at construction; set it
         * false there, and authenticate the holder in the app before
         * every presentation.
         */
        val holderUserAuthentication: Boolean = true,
        /**
         * Prefixes every key's alias, before its ID, a UUID. The store
         * lists and sweeps only aliases of that form
         * ([AndroidKeystoreKeyStore.keyIDs],
         * [AndroidKeystoreKeyStore.deleteKeys]), so the keys of a store
         * whose prefix extends this one's aren't its own; but two stores
         * under one prefix sweep each other's keys. Give each store — each
         * wallet's, and each Wallet Provider's registration keys' — a
         * prefix where neither extends the other. It must be non-empty,
         * and must not cover [FileCredentialStore]'s default key alias.
         * The wallet's mustn't cover, or fall under,
         * [HttpWalletProvider.REGISTRATION_KEY_ALIAS_PREFIX], nor the
         * prefix of its Wallet Provider's registration key store:
         * [Wallet.sweepOrphanedKeys] refuses such a store, and
         * [HttpWalletProvider.sweepOrphanedRegistrationKeys] a
         * registration key store over the wallet's.
         */
        val aliasPrefix: String = "org.idfoundry.oid4vcgo.key.",
        /**
         * Make holder keys able to agree keys too (`PURPOSE_AGREE_KEY`),
         * for deviceMac in person
         * ([WalletConfiguration.ProximityDeviceAuth.MAC_PREFERRED]). It
         * needs API 31; below it, or where the hardware refuses a key for
         * both, holder keys sign only, and the wallet signs. StrongBox
         * comes first: a holder key StrongBox can't make for both is made
         * there to sign, never moved to the TEE to agree keys. A holder key
         * that also requires the holder ([holderUserAuthentication]) signs
         * too: the holder is authenticated for a signature, not an
         * agreement — unless [holderAuthenticationTimeout] makes it usable
         * for a while after the holder authenticates: it then agrees keys.
         */
        val holderKeyAgreement: Boolean = false,
        /**
         * With [holderUserAuthentication], how long one authentication
         * of the holder lets holder keys be used. Zero, the default:
         * each signature asks the holder, bound to that one signature,
         * so presenting three documents at once asks three times.
         * Positive, from 1 second to 5 minutes, in whole seconds: holder
         * keys made from now on can be used for that long after the
         * holder authenticates, so one prompt covers every document of a
         * presentation. A presentation prompts
         * at its first signature, or not at all when the holder
         * authenticated — or unlocked the device, which Android counts —
         * within the window. Any code in the app can use any holder key
         * during it, not only the signature the holder saw. Keys made
         * before keep the setting they were made with: per-use keys keep
         * prompting until their credentials are refreshed or issued
         * again.
         */
        val holderAuthenticationTimeout: kotlin.time.Duration = kotlin.time.Duration.ZERO,
    ) {
        /** Options for the device the app runs on. */
        public companion object {
            /**
             * [base] as this device can make it: on API 30 and later
             * unchanged; below it, with [holderUserAuthentication] (and
             * [holderAuthenticationTimeout]) off, since Keystore can't
             * require the holder for each use there. Then nothing in the
             * key asks for the holder: the app must authenticate them
             * itself (BiometricPrompt, or the keyguard) before every
             * presentation, as [holderUserAuthentication] describes.
             * Without it, the default options fail on API 26–29. On API 26–27,
             * a key may remain usable after the device relocks.
             */
            public fun forDevice(base: Options = Options(), sdkInt: Int = Build.VERSION.SDK_INT): Options =
                if (sdkInt >= Build.VERSION_CODES.R) {
                    base
                } else {
                    base.copy(holderUserAuthentication = false, holderAuthenticationTimeout = kotlin.time.Duration.ZERO)
                }
        }
    }

    private val keystore: JavaKeyStore = JavaKeyStore.getInstance(PROVIDER).apply { load(null) }

    // The holder authentications in progress, by key ID, for cancelKeyUse.
    private val holderWaits = CancellableWaits()

    /** Keystore keys survive the app quitting. */
    override val isDurable: Boolean get() = true

    override fun createKey(purpose: KeyPurpose): String = createKey(purpose, null)

    /**
     * Creates a key for [purpose], as [createKey] does; with an
     * [attestationChallenge] (1 to 128 bytes), Android Keystore attests
     * it over the challenge (`setAttestationChallenge`), and
     * [attestationChain] returns its chain. A storage that makes the key
     * but doesn't attest it counts as failing: StrongBox then turns to the
     * TEE, as [StrongBox] says.
     */
    override fun createKey(purpose: KeyPurpose, attestationChallenge: ByteArray?): String {
        checkCreatable(attestationChallenge)
        val id = UUID.randomUUID().toString()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        val agree = purpose == KeyPurpose.HOLDER && options.holderKeyAgreement
        var failure: Exception? = null
        var noStrongBox = false
        var toldTEE = false
        for (attempt in keyAttempts(options.strongBox, agree, Build.VERSION.SDK_INT)) {
            if (attempt.strongBox == true && noStrongBox) continue
            if (attempt.strongBox == false && failure != null && options.strongBox == StrongBox.PREFERRED && !toldTEE) {
                // Once, as the attempts turn to the TEE: where a key lives
                // is securityLevel(id)'s to say.
                Log.w(TAG, "StrongBox couldn't make a $purpose key (${failure.javaClass.simpleName}): making it in the TEE")
                toldTEE = true
            }
            val e = tryGenerate(generator, id, purpose, attempt, attestationChallenge) ?: return id
            failure = e
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) noStrongBox = true
        }
        throw failure ?: StoreException("no key storage to try")
    }

    /**
     * Throws when [createKey] can't try at all: an [attestationChallenge]
     * outside 1 to 128 bytes, or [StrongBox.REQUIRED] below API 28.
     */
    private fun checkCreatable(attestationChallenge: ByteArray?) {
        if (attestationChallenge != null && (attestationChallenge.isEmpty() || attestationChallenge.size > MAX_ATTESTATION_CHALLENGE)) {
            throw StoreException("an attestation challenge must be 1 to $MAX_ATTESTATION_CHALLENGE bytes, not ${attestationChallenge.size}")
        }
        if (options.strongBox == StrongBox.REQUIRED && Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw StoreException("StrongBox needs API 28")
        }
    }

    /**
     * Generates key [id] as [attempt] says, checking it's really there;
     * null when it is, else why not, the attempt's leftovers deleted.
     */
    private fun tryGenerate(generator: KeyPairGenerator, id: String, purpose: KeyPurpose, attempt: KeyAttempt, challenge: ByteArray?): Exception? {
        val purposes = if (attempt.agree) KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_AGREE_KEY else KeyProperties.PURPOSE_SIGN
        return try {
            generator.initialize(spec(id, purpose, purposes, attempt.digests.toTypedArray(), attempt.strongBox, challenge))
            retryingTransient { generator.generateKeyPair() }
            checkGenerated(id)
            if (challenge != null && attestationChain(id) == null) throw ProviderException("Keystore didn't attest key $id")
            null
        } catch (e: GeneralSecurityException) {
            keystore.deleteEntry(alias(id))
            e
        } catch (e: ProviderException) {
            keystore.deleteEntry(alias(id))
            e
        }
    }

    /**
     * ECDH between holder key [id] and [peerPublicKey] inside Android
     * Keystore. A key made without `PURPOSE_AGREE_KEY` (see
     * [Options.holderKeyAgreement]), below API 31, or requiring the
     * holder for each use, throws [KeyAgreementUnsupportedException]: the
     * wallet signs. One usable for a while after the holder authenticates
     * ([Options.holderAuthenticationTimeout]) agrees, asking the holder
     * first when they haven't lately.
     *
     * The wallet signs instead without telling the app: under the default
     * [Options] — no [Options.holderKeyAgreement], and per-use holder
     * authentication — every response under
     * [WalletConfiguration.ProximityDeviceAuth.MAC_PREFERRED] is a
     * deviceSignature, asking the holder as a signature does.
     */
    override fun agree(id: String, peerPublicKey: ByteArray): ByteArray {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) throw KeyAgreementUnsupportedException("key agreement in Android Keystore needs API 31")
        val key = keystore.getKey(alias(id), null) as? PrivateKey ?: throw StoreException("no key $id")
        val info = info(key)
        if (info.purposes and KeyProperties.PURPOSE_AGREE_KEY == 0) throw KeyAgreementUnsupportedException("key $id signs only")
        if (info.isUserAuthenticationRequired && perUse(info)) throw KeyAgreementUnsupportedException("key $id requires the holder for each signature")
        val agreement = withHolder(id) { JavaKeyAgreement.getInstance("ECDH", PROVIDER).apply { init(key) } }
        agreement.doPhase(peerKey(peerPublicKey), true)
        return agreement.generateSecret()
    }

    // Lint can't follow digests through KeyAttempt: they are only ever
    // DIGEST_FALLBACKS' KeyProperties.DIGEST_ constants, which setDigests
    // takes.
    @SuppressLint("WrongConstant")
    private fun spec(id: String, purpose: KeyPurpose, purposes: Int, digests: Array<String>, strongBox: Boolean?, challenge: ByteArray?): KeyGenParameterSpec {
        val spec = KeyGenParameterSpec.Builder(alias(id), purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(*digests)
        // API 28's: below it, a key works while the device is locked,
        // once unlocked since boot.
        if (supportsUnlockedDeviceRequired) spec.setUnlockedDeviceRequired(true)
        // Only holder keys can require the holder: instance and DPoP keys
        // sign protocol messages silently (a Client Attestation PoP at PAR
        // and the token endpoint, a DPoP proof on every protocol request),
        // so prompting for them would interrupt each issuance several
        // times.
        // The constructor refused holderUserAuthentication below API 30.
        if (purpose == KeyPurpose.HOLDER && options.holderUserAuthentication && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Zero: per use. Otherwise for the window after the holder
            // authenticates, whichever key that was for.
            spec.setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    options.holderAuthenticationTimeout.inWholeSeconds.toInt(),
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
                // As iOS's user presence: a new fingerprint doesn't void the key.
                .setInvalidatedByBiometricEnrollment(false)
        }
        if (strongBox != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(strongBox)
        // Android Key Attestation: the key's certificate chain, to a
        // Google root, says where it lives and which app made it, over
        // the Wallet Provider's challenge.
        if (challenge != null) spec.setAttestationChallenge(challenge)
        return spec.build()
    }

    /**
     * Fails unless key [id] is in Keystore as a key it generated: some
     * devices report success for a key that then isn't there.
     */
    private fun checkGenerated(id: String) {
        val key = keystore.getKey(alias(id), null) as? PrivateKey
            ?: throw ProviderException("Keystore reported generating key $id, but it isn't there")
        if (info(key).origin != KeyProperties.ORIGIN_GENERATED) throw ProviderException("key $id wasn't generated in Keystore")
    }

    // An uncompressed X9.63 P-256 point as a Java public key.
    private fun peerKey(point: ByteArray): PublicKey {
        if (point.size != 65 || point[0] != 4.toByte()) throw StoreException("the peer key isn't an uncompressed P-256 point")
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        val w = ECPoint(BigInteger(1, point.copyOfRange(1, 33)), BigInteger(1, point.copyOfRange(33, 65)))
        if (!onCurve(w, params)) throw StoreException("the peer key isn't a point on P-256")
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(w, params))
    }

    override fun publicKey(id: String): ByteArray? {
        val pub = keystore.getCertificate(alias(id))?.publicKey as? ECPublicKey ?: return null
        return byteArrayOf(4) + fixed(pub.w.affineX) + fixed(pub.w.affineY)
    }

    override fun sign(id: String, digest: ByteArray): ByteArray {
        val key = keystore.getKey(alias(id), null) as? PrivateKey ?: throw StoreException("no key $id")
        val info = info(key)
        val signature = if (info.isUserAuthenticationRequired && !perUse(info)) {
            // Usable for a while after the holder authenticates: without a
            // prompt when they just did, else after one.
            withHolder(id) { Signature.getInstance("NONEwithECDSA").apply { initSign(key) } }
        } else {
            Signature.getInstance("NONEwithECDSA").apply { initSign(key) }.also { signature ->
                if (info.isUserAuthenticationRequired) {
                    val auth = authenticator ?: throw StoreException("holder key $id needs a HolderAuthenticator to sign")
                    authenticating(id) { auth.authenticate(signature) }
                }
            }
        }
        signature.update(digest)
        return signature.sign()
    }

    /**
     * [use] for key [id], usable for a while after the holder
     * authenticates; when Keystore says the holder hasn't lately, it asks
     * them once, with no CryptoObject, and tries again.
     */
    private fun <T> withHolder(id: String, use: () -> T): T =
        try {
            use()
        } catch (e: UserNotAuthenticatedException) {
            val auth = authenticator ?: throw StoreException("holder key $id needs a HolderAuthenticator to sign")
            authenticating(id) { auth.authenticate() }
            use()
        }

    /**
     * Runs [authenticate] for key [id] on Go's thread — never the main
     * one — which waits for the holder, until [cancelKeyUse] cancels it:
     * its prompt is then dismissed, and this throws.
     */
    private fun authenticating(id: String, authenticate: suspend () -> Unit) {
        try {
            holderWaits.await(id, authenticate)
        } catch (e: CancellationException) {
            throw StoreException("the holder's authentication for key $id was cancelled", e)
        }
    }

    /**
     * Dismisses the prompt a [sign] or [agree] with key [id] shows the
     * holder, because the call it's for was cancelled: that [sign] or
     * [agree] throws. The wallet calls it; nothing waiting for [id] is
     * fine.
     */
    override fun cancelKeyUse(id: String) {
        holderWaits.cancel(id)
    }

    /** Whether a key that requires the holder asks for each use: its validity after authentication is zero. */
    @Suppress("DEPRECATION")
    private fun perUse(info: KeyInfo): Boolean = info.userAuthenticationValidityDurationSeconds <= 0

    override fun deleteKey(id: String) {
        keystore.deleteEntry(alias(id))
    }

    /**
     * Key [id]'s Android Key Attestation certificate chain
     * (`KeyStore.getCertificateChain`), each certificate DER-encoded, the
     * key's own first, up to a Google attestation root: null when the key
     * wasn't made with an attestation challenge (its only certificate is
     * then a self-signed placeholder, with no attestation extension) or
     * there's no such key. A Wallet Provider verifies the chain and reads
     * the leaf's attestation extension (OID 1.3.6.1.4.1.11129.2.1.17):
     * its challenge, security level, the key's purposes and
     * authorizations, and the app that made it.
     */
    override fun attestationChain(id: String): List<ByteArray>? {
        val chain = keystore.getCertificateChain(alias(id)) ?: return null
        val leaf = chain.firstOrNull() as? X509Certificate ?: return null
        if (leaf.getExtensionValue(KEY_ATTESTATION_OID) == null) return null
        return chain.map { it.encoded }
    }

    /** The ID of the key whose public key is [point] (uncompressed X9.63), or null. */
    internal fun keyID(point: ByteArray): String? = keyIDs().firstOrNull { publicKey(it)?.contentEquals(point) == true }

    /**
     * The IDs of the keys this store holds: those whose alias is
     * [Options.aliasPrefix] and an ID as [createKey] makes it, a UUID.
     * Any other alias under the prefix — a key of a store whose prefix
     * extends this one's — isn't listed.
     */
    public fun keyIDs(): List<String> = storeKeyIDs(keystore.aliases().toList(), options.aliasPrefix)

    /**
     * Deletes every key this store holds ([keyIDs]) except [except], and
     * returns how many it deleted. `Wallet.sweepOrphanedKeys` calls it
     * with the keys the wallet's credentials are bound to.
     *
     * It deletes only key pairs (`KeyStore.PrivateKeyEntry`) whose alias
     * is [Options.aliasPrefix] and a UUID, as this store makes them: a
     * secret key under the prefix — [FileCredentialStore]'s, under a
     * custom [FileCredentialStore.Options.keyAlias], or the status
     * cache's — is kept, and so are the keys of a store whose prefix
     * extends this one's.
     */
    public fun deleteKeys(except: Set<String>): Int {
        var deleted = 0
        for (id in keyIDs()) {
            if (id !in except && keystore.entryInstanceOf(options.aliasPrefix + id, JavaKeyStore.PrivateKeyEntry::class.java)) {
                deleteKey(id)
                deleted++
            }
        }
        return deleted
    }

    /**
     * Where key [id] lives, as a KeyProperties.SECURITY_LEVEL_ value:
     * StrongBox, the TEE, or software. Android 11 can't tell StrongBox from
     * the TEE: there, a key in secure hardware is the TEE's. (The
     * constants are API 31's, but compile-time ints: they work on 30.)
     */
    @SuppressLint("InlinedApi")
    public fun securityLevel(id: String): Int? {
        val key = keystore.getKey(alias(id), null) as? PrivateKey ?: return null
        val info = info(key)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) return info.securityLevel
        @Suppress("DEPRECATION")
        return if (info.isInsideSecureHardware) KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT else KeyProperties.SECURITY_LEVEL_SOFTWARE
    }

    private fun info(key: PrivateKey): KeyInfo =
        KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)

    private fun alias(id: String): String {
        if (id.isEmpty() || !id.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }) throw StoreException("malformed key ID")
        return options.aliasPrefix + id
    }

    private fun fixed(n: BigInteger): ByteArray {
        val b = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - b.size) + b
    }

    /** Platform protection capabilities for new Android Keystore keys. */
    public companion object {
        /**
         * Whether this Android version supports requiring an unlocked device for
         * newly generated Keystore keys. Both this store and [FileCredentialStore]
         * use this capability. Existing keys retain the policy set at creation.
         */
        @get:ChecksSdkIntAtLeast(api = Build.VERSION_CODES.P)
        public val supportsUnlockedDeviceRequired: Boolean
            get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P

        private const val PROVIDER = "AndroidKeyStore"

        private const val TAG = "OID4VCWallet"

        // The Android Key Attestation extension.
        private const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    }
}

/** A key ID as [AndroidKeystoreKeyStore.createKey] makes it: a UUID, as [UUID.toString] writes it. */
private val KEY_ID = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

/**
 * The IDs of the keys among Keystore [aliases] that an
 * [AndroidKeystoreKeyStore] under [prefix] makes: the prefix, then a
 * UUID. The remainder of any other alias under the prefix isn't such an
 * ID: a key of a store whose prefix extends [prefix] leaves more than a
 * UUID after it.
 */
internal fun storeKeyIDs(aliases: List<String>, prefix: String): List<String> =
    aliases.filter { it.startsWith(prefix) }.map { it.substring(prefix.length) }.filter(KEY_ID::matches)

/** One key generation [AndroidKeystoreKeyStore] tries: where, whether the key also agrees keys, and its digests. */
internal data class KeyAttempt(val strongBox: Boolean?, val agree: Boolean, val digests: List<String>)

// Go hands over a SHA-256 digest, which NONEwithECDSA signs as is: only
// DIGEST_NONE is needed. SHA-256 comes first, as keys always had it; some
// Keystore implementations fail generation for some digest sets, so NONE
// alone is tried next.
internal val DIGEST_FALLBACKS: List<List<String>> = listOf(
    listOf(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256),
    listOf(KeyProperties.DIGEST_NONE),
)

/**
 * The key generations to try, in order, for [strongBox] on API level
 * [apiLevel]: storage first (StrongBox, then the TEE, as [strongBox]
 * allows; null below API 28, which has no StrongBox), so a holder key
 * whose StrongBox can't agree keys is still made in StrongBox, to sign,
 * before the TEE is tried — deviceMac never costs a key its StrongBox.
 * Within a storage, a key that also agrees keys ([agree], from API 31)
 * comes before one that only signs, each with every digest set.
 */
internal fun keyAttempts(strongBox: AndroidKeystoreKeyStore.StrongBox, agree: Boolean, apiLevel: Int): List<KeyAttempt> {
    val agreements = if (agree && apiLevel >= 31) listOf(true, false) else listOf(false)
    return keyStorages(strongBox, apiLevel).flatMap { storage -> agreements.flatMap { a -> DIGEST_FALLBACKS.map { KeyAttempt(storage, a, it) } } }
}

/**
 * Where to try making a Keystore key, in order, for [strongBox] on API
 * level [apiLevel], as `setIsStrongBoxBacked` takes it: StrongBox (true),
 * then the TEE (false), as [strongBox] allows; null below API 28, which
 * has no StrongBox. The wallet's keys and [FileCredentialStore]'s key
 * both follow it.
 */
internal fun keyStorages(strongBox: AndroidKeystoreKeyStore.StrongBox, apiLevel: Int): List<Boolean?> = when {
    apiLevel < 28 -> listOf(null)
    strongBox == AndroidKeystoreKeyStore.StrongBox.OFF -> listOf(false)
    strongBox == AndroidKeystoreKeyStore.StrongBox.REQUIRED -> listOf(true)
    else -> listOf(true, false)
}

// As the platform's own guidance for a transient KeyStoreException: a
// few tries, backing off.
private const val TRANSIENT_RETRIES = 3
private const val TRANSIENT_BACKOFF_MILLIS = 100L

/**
 * Runs [generate], a Keystore key generation, trying again up to
 * [TRANSIENT_RETRIES] times when Keystore reports a transient failure
 * (API 33's KeyStoreException.isTransientFailure: Keystore busy, say).
 */
internal fun <T> retryingTransient(generate: () -> T): T {
    var attempt = 0
    while (true) {
        try {
            return generate()
        } catch (e: ProviderException) {
            if (attempt++ >= TRANSIENT_RETRIES || !isTransient(e)) throw e
            Thread.sleep(TRANSIENT_BACKOFF_MILLIS * attempt)
        }
    }
}

private fun isTransient(e: Throwable): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
    val cause = generateSequence(e) { it.cause }.filterIsInstance<android.security.KeyStoreException>().firstOrNull() ?: return false
    return cause.isTransientFailure && !cause.isSystemError
}

/**
 * Whether [w] is a point on the curve [params] gives, over a prime
 * field: both coordinates reduced, and y² = x³ + ax + b. KeyFactory
 * doesn't check it.
 */
internal fun onCurve(w: ECPoint, params: ECParameterSpec): Boolean {
    val p = (params.curve.field as? ECFieldFp)?.p ?: return false
    val x = w.affineX ?: return false
    val y = w.affineY ?: return false
    if (x.signum() < 0 || y.signum() < 0 || x >= p || y >= p) return false
    val rhs = x.pow(3).add(params.curve.a.multiply(x)).add(params.curve.b).mod(p)
    return y.pow(2).mod(p) == rhs
}
