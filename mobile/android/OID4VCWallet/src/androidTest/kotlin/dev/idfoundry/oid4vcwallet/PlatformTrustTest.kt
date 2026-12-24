package dev.idfoundry.oid4vcwallet

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPrivateKeySpec
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

@RunWith(AndroidJUnit4::class)
class PlatformTrustTest {
    private val context = InstrumentationRegistry.getInstrumentation().context

    private fun resource(name: String): ByteArray {
        val id = context.resources.getIdentifier(name, "raw", context.packageName)
        return context.resources.openRawResource(id).use { it.readBytes() }
    }

    private fun cert(name: String): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(resource(name).inputStream()) as X509Certificate

    @Test
    fun productionBindingsRequirePlatformTrust() {
        val missing = "requires a platform TLS trust manager"
        val wallet = assertThrows(Exception::class.java) {
            Mobile.newWallet("{}", KeyStoreAdapter(SoftwareKeyStore()), CredentialStoreAdapter(MemoryCredentialStore()), null)
        }
        val cfg = JSONObject().put("issuer_roots", resource("platform_test_root").decodeToString())
        val reader = assertThrows(Exception::class.java) { Mobile.newProximityReader(cfg.toString(), null) }
        org.junit.Assert.assertTrue(wallet.message.orEmpty().contains(missing))
        org.junit.Assert.assertTrue(reader.message.orEmpty().contains(missing))
    }

    @Test
    fun readerChecksABIBeforeOpeningItsCache() {
        val directory = java.io.File(context.cacheDir, java.util.UUID.randomUUID().toString())
        val cfg = ProximityReaderConfiguration(
            issuers = ProximityReaderConfiguration.IssuerTrust(roots = ""), status = StatusLists(cacheDir = directory.path),
        )
        val failure = assertThrows(WalletException::class.java) { ProximityReader(cfg, null, 0) }
        assertEquals(WalletException.Code.internal, failure.code)
        assertEquals(false, directory.exists())
    }

    @Test
    fun hostScopedTrust() {
        val chain = cert("platform_test_allowed").encoded + cert("platform_test_root").encoded
        AndroidPlatformTrust.verify("localhost", chain, null, null)
        assertThrows(CertificateException::class.java) {
            AndroidPlatformTrust.verify("other.example.test", chain, null, null)
        }
    }

    @Test
    fun backgroundWalletRefreshUsesBothPinPolicies() {
        refresh("allowed", 1, allowedPin, "updated", 1)
        refresh("other", 2, otherPin, "failed", 0)
        refresh("allowed", 1, otherPin, "failed", 0)
    }

    private fun refresh(leaf: String, scalar: Int, sdkPin: String, outcome: String, requests: Int) {
        val root = cert("platform_test_root")
        val certificate = cert("platform_test_" + leaf)
        // The public test vectors use the first two scalar multiples of the P-256 generator.
        val key = KeyFactory.getInstance("EC").generatePrivate(
            ECPrivateKeySpec(BigInteger.valueOf(scalar.toLong()), (certificate.publicKey as ECPublicKey).params),
        )
        val store = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("server", key, charArrayOf(), arrayOf(certificate, root))
        }
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(store, charArrayOf())
        }
        // TLS 1.3 is API 29's.
        val protocol = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) "TLSv1.3" else "TLSv1.2"
        val tls = SSLContext.getInstance(protocol).apply { init(managers.keyManagers, null, null) }
        (tls.serverSocketFactory.createServerSocket(0) as SSLServerSocket).use { server ->
            val received = AtomicInteger()
            val worker = thread(isDaemon = true) {
                runCatching {
                    (server.accept() as SSLSocket).use { socket ->
                        socket.soTimeout = 5000
                        socket.startHandshake()
                        val reader = socket.inputStream.bufferedReader()
                        while (true) {
                            val line = reader.readLine() ?: return@use
                            if (line.isEmpty()) break
                        }
                        received.incrementAndGet()
                        val body = resource("platform_test_crl")
                        val headers = "HTTP/1.1 200 OK\r\nContent-Length: " + body.size + "\r\nConnection: close\r\n\r\n"
                        socket.outputStream.write(headers.toByteArray(Charsets.US_ASCII))
                        socket.outputStream.write(body)
                        socket.outputStream.flush()
                    }
                }
            }
            val ca = resource("platform_test_root").decodeToString()
            val url = "https://localhost:" + server.localPort + "/issuer.crl"
            val cfg = JSONObject().put("development", true).put("development_roots", ca)
                .put("verifier_roots", ca).put("revocation", JSONArray().put("verifier"))
                .put("tls_pins", JSONObject().put("localhost", JSONArray().put(sdkPin)))
                .put("crl_distribution_points", JSONArray().put(JSONObject().put("url", url).put("issuer", ca)))
            val wallet = Mobile.newWalletWithPlatformTrust(
                cfg.toString(), KeyStoreAdapter(SoftwareKeyStore()), CredentialStoreAdapter(MemoryCredentialStore()),
                null, AndroidPlatformTrust,
            )
            val results = JSONObject(wallet.refreshCRLs(null)).getJSONArray("results")
            val result = results.getJSONObject(0)
            assertEquals(result.toString(), outcome, result.getString("outcome"))
            worker.join(5000)
            assertEquals(requests, received.get())
        }
    }

    private companion object {
        const val allowedPin = "XNJS+wzokyQ2+vjM0QQJgbie5K1rn+niorfnGqyyfNM="
        const val otherPin = "3AzmM9vMkT2vr6S4msRNjOaD/fw/YMi98hITufK1NLo="
    }
}
