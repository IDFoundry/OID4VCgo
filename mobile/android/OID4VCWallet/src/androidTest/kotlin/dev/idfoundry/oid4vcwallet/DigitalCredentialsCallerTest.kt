package dev.idfoundry.oid4vcwallet

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.ExperimentalDigitalCredentialApi
import androidx.credentials.GetDigitalCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.MessageDigest

/**
 * DigitalCredentials' checks on who is asking: whether the app that
 * started the provider activity is Credential Manager, and which origin
 * the request is answered for. The test app itself, signed with the
 * debug key, stands in for both the caller and the apps the allowlists
 * name.
 *
 * SigningInfo is API 28's: it appears only in [Signing]'s signatures, not
 * this class's, which JUnit reflects over on API 26 too.
 */
@RunWith(AndroidJUnit4::class)
class DigitalCredentialsCallerTest {
    private val context = InstrumentationRegistry.getInstrumentation().context
    private val pm: PackageManager = context.packageManager
    private val pkg: String = context.packageName

    @RequiresApi(Build.VERSION_CODES.P)
    private object Signing {
        fun of(pm: PackageManager, pkg: String): SigningInfo =
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo!!

        fun caller(pm: PackageManager, pkg: String, origin: String?): CallingAppInfo = CallingAppInfo(pkg, of(pm, pkg), origin)

        @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
        fun signedBy(pkg: String, signers: List<Signature>): CallingAppInfo =
            CallingAppInfo(pkg, SigningInfo(SigningInfo.VERSION_SIGNING_BLOCK_V2, signers, emptyList(), null), null)
    }

    private val certificate: Signature by lazy {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Signing.of(pm, pkg).apkContentsSigners.single()
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures!!.single()
        }
    }

    private val sha256: ByteArray by lazy { MessageDigest.getInstance("SHA-256").digest(certificate.toByteArray()) }

    private fun caller(origin: String?): CallingAppInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) Signing.caller(pm, pkg, origin)
        else CallingAppInfo(pkg, listOf(certificate), origin)

    /** A privileged-browsers allowlist naming [packageName] signed with [fingerprint]. */
    private fun allowlist(packageName: String, fingerprint: ByteArray): String {
        val hex = fingerprint.joinToString(":") { "%02X".format(it) }
        return """{"apps":[{"type":"android","info":{"package_name":"$packageName",""" +
            """"signatures":[{"build":"release","cert_fingerprint_sha256":"$hex"}]}}]}"""
    }

    private fun wrong(bytes: ByteArray): ByteArray = bytes.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }

    // Credential Manager sends a framework parcelable from API 34, and an
    // AndroidX bundle on earlier releases. Use each one's own encoder.
    @RequiresApi(34)
    @OptIn(ExperimentalDigitalCredentialApi::class)
    private object FrameworkRequest {
        fun put(intent: Intent, pm: PackageManager, pkg: String, option: GetDigitalCredentialOption) {
            val app = android.service.credentials.CallingAppInfo(pkg, Signing.of(pm, pkg))
            val credential = android.credentials.CredentialOption.Builder(option.type, option.requestData, option.candidateQueryData).build()
            intent.putExtra(android.service.credentials.CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST,
                android.service.credentials.GetCredentialRequest(app, listOf(credential)))
        }
    }

    @OptIn(ExperimentalDigitalCredentialApi::class)
    @Test
    fun providerActivityChecksItsCallerBeforeReadingTheRequest() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val launcher = instrumentation.startActivitySync(
            Intent(context, CallerTestActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        val monitor = instrumentation.addMonitor(ProviderTestActivity::class.java.name, null, false)
        var provider: ProviderTestActivity? = null
        try {
            val intent = Intent(context, ProviderTestActivity::class.java)
            val data = """{"request":"test-request"}"""
            val option = GetDigitalCredentialOption("""{"requests":[{"protocol":"openid4vp-v1-signed","data":$data}]}""")
            if (Build.VERSION.SDK_INT >= 34) {
                FrameworkRequest.put(intent, pm, pkg, option)
            } else {
                val request = ProviderGetCredentialRequest(listOf(option), caller(null))
                intent.putExtra("android.service.credentials.extra.GET_CREDENTIAL_REQUEST", ProviderGetCredentialRequest.asBundle(request))
            }
            instrumentation.runOnMainSync {
                @Suppress("DEPRECATION")
                launcher.startActivityForResult(intent, 1)
            }
            val activity = instrumentation.waitForMonitorWithTimeout(monitor, 10_000) as? ProviderTestActivity
                ?: throw AssertionError("The provider activity did not start")
            provider = activity
            assertEquals(pkg, activity.callingPackage)
            val allowed = DigitalCredentials.CredentialManagerApp(pkg, listOf(sha256))
            val noPrivilegedBrowsers = """{"apps":[]}"""
            var refused: DigitalCredentials.Request? = null
            var accepted: DigitalCredentials.Request? = null
            var refusedReads = -1
            var allowedReads = -1
            instrumentation.runOnMainSync {
                val before = activity.intentReads
                refused = DigitalCredentials.request(activity, noPrivilegedBrowsers)
                refusedReads = activity.intentReads - before
                val afterRefusal = activity.intentReads
                accepted = DigitalCredentials.request(activity, noPrivilegedBrowsers, listOf(allowed))
                allowedReads = activity.intentReads - afterRefusal
            }
            assertNull(refused)
            assertEquals("ordinary caller's intent was read", 0, refusedReads)
            assertTrue("explicitly trusted caller's intent was never read", allowedReads > 0)
            assertNotNull("trusted request was not decoded", accepted)
            assertEquals("openid4vp-v1-signed", accepted?.protocol)
            assertEquals(data, accepted?.data)
            assertEquals(DigitalCredentials.appOrigin(certificate.toByteArray()), accepted?.origin)
        } finally {
            instrumentation.removeMonitor(monitor)
            instrumentation.runOnMainSync {
                provider?.finish()
                launcher.finish()
            }
        }
    }

    @Test
    fun anAppIsNotCredentialManagerByDefault() {
        // Debug-signed, not with the platform's key, and on no list.
        assertFalse(DigitalCredentials.isCredentialManager(pm, pkg, emptyList()))
        assertFalse(DigitalCredentials.isCredentialManager(pm, pkg, listOf(DigitalCredentials.GOOGLE_PLAY_SERVICES)))
    }

    /** The framework itself is the platform's Credential Manager caller. */
    @Test
    fun theFrameworkIsCredentialManager() {
        assertTrue(DigitalCredentials.isCredentialManager(pm, "android", emptyList()))
    }

    /**
     * An app signed with the platform's key isn't Credential Manager
     * unless it's the platform's own selector: on many builds that key
     * signs dozens of apps, any of which could otherwise hand the wallet
     * a request with whatever origin it liked.
     */
    @Test
    fun anotherPlatformSignedAppIsNotCredentialManager() {
        @Suppress("DEPRECATION")
        val platformSigned = pm.getInstalledPackages(0).map { it.packageName }.filter {
            it !in DigitalCredentials.PLATFORM_CREDENTIAL_MANAGER_PACKAGES &&
                pm.checkSignatures("android", it) == PackageManager.SIGNATURE_MATCH
        }
        assumeTrue("no other platform-signed package is visible", platformSigned.isNotEmpty())
        for (p in platformSigned) {
            assertFalse(p, DigitalCredentials.isCredentialManager(pm, p, emptyList()))
        }
    }

    /** A package not installed, under a Credential Manager name or not, isn't one. */
    @Test
    fun anUninstalledPackageIsNotCredentialManager() {
        assertFalse(DigitalCredentials.isCredentialManager(pm, "$pkg.absent", emptyList()))
        // The selector's name, when the device doesn't have it, vouches
        // for nothing; when it does, it's the system's own.
        val selector = "com.android.credentialmanager"
        val flags = runCatching { pm.getApplicationInfo(selector, 0).flags }.getOrDefault(0)
        assertEquals(flags and ApplicationInfo.FLAG_SYSTEM != 0 && pm.checkSignatures("android", selector) == PackageManager.SIGNATURE_MATCH,
            DigitalCredentials.isCredentialManager(pm, selector, emptyList()))
    }

    @Test
    fun credentialManagerByPackageAndCertificate() {
        val pinned = DigitalCredentials.CredentialManagerApp(pkg, listOf(sha256))
        assertTrue(DigitalCredentials.isCredentialManager(pm, pkg, listOf(pinned)))
        // Any one of an app's pinned certificates will do.
        val rotated = DigitalCredentials.CredentialManagerApp(pkg, listOf(wrong(sha256), sha256))
        assertTrue(DigitalCredentials.isCredentialManager(pm, pkg, listOf(rotated)))
    }

    @Test
    fun credentialManagerNeedsItsCertificate() {
        // The right package, signed with another key: an app squatting
        // on Credential Manager's package name.
        val otherKey = DigitalCredentials.CredentialManagerApp(pkg, listOf(wrong(sha256)))
        val diagnostics = mutableListOf<Pair<String, List<String>>>()
        val report: (String, List<String>) -> Unit = { name, fingerprints -> diagnostics.add(name to fingerprints) }
        assertFalse(DigitalCredentials.isCredentialManager(pm, pkg, listOf(otherKey), report))
        val current = sha256.joinToString(":") { "%02X".format(java.util.Locale.ROOT, it) }
        assertEquals(listOf(pkg to listOf(current)), diagnostics)
        diagnostics.clear()
        assertTrue(DigitalCredentials.isCredentialManager(pm, pkg, listOf(DigitalCredentials.CredentialManagerApp(pkg, listOf(sha256))), report))
        assertFalse(DigitalCredentials.isCredentialManager(pm, pkg, emptyList(), report))
        assertTrue(diagnostics.isEmpty())
        assertFalse(DigitalCredentials.isCredentialManager(pm, pkg, listOf(DigitalCredentials.CredentialManagerApp(pkg, emptyList()))))
        // The right certificate under another package name.
        val otherPackage = DigitalCredentials.CredentialManagerApp("$pkg.other", listOf(sha256))
        assertFalse(DigitalCredentials.isCredentialManager(pm, pkg, listOf(otherPackage)))
    }

    @Test
    fun aPrivilegedBrowserVouchesForItsPage() {
        val origin = "https://verifier.example"
        assertEquals(origin, DigitalCredentials.callerOrigin(caller(origin), allowlist(pkg, sha256)))
    }

    @Test
    fun anUnprivilegedBrowsersPageHasNoOrigin() {
        val origin = "https://verifier.example"
        // Neither the page's origin nor, falling back, the app's own.
        assertNull(DigitalCredentials.callerOrigin(caller(origin), allowlist(pkg, wrong(sha256))))
        assertNull(DigitalCredentials.callerOrigin(caller(origin), allowlist("$pkg.other", sha256)))
        assertNull(DigitalCredentials.callerOrigin(caller(origin), """{"apps":[]}"""))
        assertNull(DigitalCredentials.callerOrigin(caller(origin), "not JSON"))
    }

    @Test
    fun anAppIsItsSigningKey() {
        val appOrigin = DigitalCredentials.appOrigin(certificate.toByteArray())
        assertNotNull(appOrigin)
        assertTrue(appOrigin!!.startsWith("android:apk-key-hash:"))
        assertEquals(appOrigin, DigitalCredentials.callerOrigin(caller(null), allowlist(pkg, wrong(sha256))))
    }

    /**
     * From API 28 the platform reports such an app's several signers;
     * before it, the compat layer reports them as its certificate history
     * instead, and never multiple signers, so the wallet counts them.
     */
    @Test
    fun anAppSignedBySeveralKeysHasNoOrigin() {
        val other = Signature(ByteArray(64) { it.toByte() })
        val caller = when {
            Build.VERSION.SDK_INT < Build.VERSION_CODES.P -> CallingAppInfo(pkg, listOf(certificate, other), null)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM -> Signing.signedBy(pkg, listOf(certificate, other))
            // API 28–34 has no public way to make a SigningInfo.
            else -> null
        }
        assumeTrue(caller != null)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            assertTrue(caller!!.signingInfoCompat.hasMultipleSigners)
        } else {
            assertEquals(2, caller!!.signingInfoCompat.signingCertificateHistory.size)
        }
        assertNull(DigitalCredentials.callerOrigin(caller, allowlist(pkg, sha256)))
    }
}
