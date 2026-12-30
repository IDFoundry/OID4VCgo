package dev.idfoundry.oid4vcwallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The credential_identifier of a stored, a pending and a failed credential: read, and null when absent. */
class CredentialIdentifierTest {
    private val member = """, "credential_identifier": "pid-1"}"""

    @Test
    fun summary() {
        val text = """{"id": "a", "credential_issuer": "https://issuer.example", "configuration_id": "c", "format": "dc+sd-jwt",
            "received_at": "2026-12-30T00:00:00Z", "copies": 1, "copies_left": 1"""
        assertEquals("pid-1", json.decodeFromString<CredentialSummary>(text + member).credentialIdentifier)
        assertNull(json.decodeFromString<CredentialSummary>("$text}").credentialIdentifier)
    }

    @Test
    fun deferred() {
        val text = """{"id": "d", "credential_issuer": "https://issuer.example", "configuration_id": "c",
            "interval_seconds": 5, "deferred_at": "2026-12-30T00:00:00Z""""
        assertEquals("pid-1", json.decodeFromString<DeferredCredential>(text + member).credentialIdentifier)
        assertNull(json.decodeFromString<DeferredCredential>("$text}").credentialIdentifier)
    }

    @Test
    fun failed() {
        val text = """{"configuration_id": "c", "code": "protocol""""
        assertEquals("pid-1", json.decodeFromString<Issuance.FailedCredential>(text + member).credentialIdentifier)
        assertNull(json.decodeFromString<Issuance.FailedCredential>("$text}").credentialIdentifier)
    }
}
