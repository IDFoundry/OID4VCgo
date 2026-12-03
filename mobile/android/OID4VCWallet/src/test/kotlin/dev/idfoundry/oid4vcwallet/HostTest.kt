package dev.idfoundry.oid4vcwallet

import kotlinx.coroutines.delay
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException

/** What runs on the host JVM: nothing here loads the Go library. */
class HostTest {
    @Test
    fun compiledDisclosureCallersKeepRegisteredConsentMetadata() {
        val type = Presentation.Disclosure::class.java
        val text = String::class.java
        val list = List::class.java
        val empty = emptyList<List<PathElement>>()
        val oldConstructor = type.getConstructor(text, text, list, list, list)
        val old = oldConstructor.newInstance("query", "credential", empty, empty, empty)
        assertEquals(emptyList<String>(), old.alwaysSentRegistered)
        val integer = Int::class.javaPrimitiveType
        val marker = Class.forName("kotlin.jvm.internal.DefaultConstructorMarker")
        val defaultConstructor = type.getConstructor(text, text, list, list, list, integer, marker)
        assertEquals(old, defaultConstructor.newInstance("query", "credential", empty, null, null, 0b11000, null))

        val current = old.copy(alwaysSentRegistered = listOf("jti"))
        val oldCopy = type.getMethod("copy", text, text, list, list, list)
        assertEquals(current, oldCopy.invoke(current, "query", "credential", empty, empty, empty))
        val defaultCopy = type.getMethod("copy\$default", type, text, text, list, list, list, integer, Any::class.java)
        val renamed = defaultCopy.invoke(null, current, "next", null, null, null, null, 0b11110, null) as Presentation.Disclosure
        assertEquals(current.copy(queryID = "next"), renamed)
    }

    @Test
    fun disclosureDecodesRegisteredMetadataFromCurrentAndOlderCores() {
        val json = kotlinx.serialization.json.Json
        val old = """{"query_id":"q","credential_id":"c","claims":[]}"""
        val current = """{"query_id":"q","credential_id":"c","claims":[],"always_sent_registered":["jti","status"]}"""
        assertEquals(emptyList<String>(), json.decodeFromString<Presentation.Disclosure>(old).alwaysSentRegistered)
        assertEquals(listOf("jti", "status"), json.decodeFromString<Presentation.Disclosure>(current).alwaysSentRegistered)
    }

    @Test
    fun walletExceptionParsing() {
        fun parse(text: String) = WalletException.from(Exception(text))
        val pin = parse("[protocol:invalid_grant] walletflow: token: wrong tx_code")
        assertEquals(WalletException.Code.protocol, pin.code)
        assertEquals("invalid_grant", pin.protocolError)
        assertTrue(pin.isRetryable)
        assertEquals("That code or PIN wasn't accepted.", pin.description)
        assertEquals("[protocol:invalid_grant] walletflow: token: wrong tx_code", pin.toString())

        val network = parse("[network] dial tcp: refused")
        assertEquals(WalletException.Code.network, network.code)
        assertNull(network.protocolError)
        assertTrue(network.isRetryable)

        assertTrue(parse("[unavailable] the issuer refused the request (HTTP 503)").isRetryable)
        assertTrue(parse("[protocol:invalid_nonce] stale").isRetryable)
        assertFalse(parse("[protocol:invalid_client] no").isRetryable)
        assertFalse(parse("[delivery_unknown] maybe").isRetryable)
        assertFalse(parse("[credential_denied] no").isRetryable)
        val plain = parse("no code")
        assertEquals(WalletException.Code.internal, plain.code)
        assertEquals("no code", plain.message)
    }

    /** The suspending provider bridge: Go blocks its thread while the provider answers. */
    @Test
    fun providerBridge() {
        val slow = WalletProviderAdapter(object : WalletProvider {
            override suspend fun walletAttestation(clientID: String, instanceKey: ByteArray): String {
                delay(50)
                return "wa-$clientID-${instanceKey.size}"
            }

            override suspend fun keyAttestation(instanceKey: ByteArray, keys: List<ByteArray>, nonce: String): String {
                if (nonce == "fail") throw StoreException("provider down")
                return "ka-${instanceKey.size}-${keys.size}-$nonce"
            }
        })
        val instance = """{"kty":"EC"}""".toByteArray()
        assertEquals("wa-c-12", slow.walletAttestation("c", instance).decodeToString())
        assertEquals("ka-12-2-n", slow.keyAttestation(instance, """[{"a":1},{"b":2}]""".toByteArray(), "n").decodeToString())
        expectFailure { slow.keyAttestation(instance, "[]".toByteArray(), "fail") }
        expectFailure { slow.keyAttestation(instance, "{}".toByteArray(), "n") }

        // An IOException reaches Go marked as a network failure.
        val offline = WalletProviderAdapter(object : WalletProvider {
            override suspend fun walletAttestation(clientID: String, instanceKey: ByteArray): String = throw IOException("offline")
            override suspend fun keyAttestation(instanceKey: ByteArray, keys: List<ByteArray>, nonce: String): String = ""
        })
        try {
            offline.walletAttestation("c", "{}".toByteArray())
            fail("an offline provider answered")
        } catch (e: StoreException) {
            assertTrue(e.message, e.message!!.startsWith("[network] "))
        }
    }

    @Test
    fun origin() {
        assertEquals("https://verifier.example", MdocPresentation.origin("https://verifier.example/"))
        assertEquals("https://verifier.example", MdocPresentation.origin("https://Verifier.Example:443/path?q"))
        assertEquals("https://verifier.example:8443", MdocPresentation.origin("https://verifier.example:8443/"))
        assertEquals("http://localhost", MdocPresentation.origin("http://localhost:80"))
        assertNull(MdocPresentation.origin("not a url"))
    }

    private fun expectFailure(body: () -> Unit) {
        try {
            body()
            fail("expected a failure")
        } catch (e: Exception) {
            // As expected.
        }
    }
}
