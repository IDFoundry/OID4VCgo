package dev.idfoundry.oid4vcwallet

import android.net.http.X509TrustManagerExtensions
import android.os.Build
import dev.idfoundry.oid4vcwallet.gomobile.mobile.PlatformTrust
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** The application's host-specific TLS policy, including its Network Security Configuration. */
internal object AndroidPlatformTrust : PlatformTrust {
    private val trust by lazy {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        X509TrustManagerExtensions(factory.trustManagers.filterIsInstance<X509TrustManager>().single())
    }

    override fun verify(host: String, chainDER: ByteArray, ocsp: ByteArray?, sctList: ByteArray?) {
        val chain = CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(chainDER))
            .map { it as X509Certificate }.toTypedArray()
        val authType = chain.first().publicKey.algorithm
        if (Build.VERSION.SDK_INT >= 36) {
            trust.checkServerTrusted(chain, ocsp?.takeIf { it.isNotEmpty() }, sctList?.takeIf { it.isNotEmpty() }, authType, host)
        } else {
            trust.checkServerTrusted(chain, authType, host)
        }
    }
}
