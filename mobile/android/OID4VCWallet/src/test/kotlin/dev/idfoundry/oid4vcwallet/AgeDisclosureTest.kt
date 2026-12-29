package dev.idfoundry.oid4vcwallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The element a document discloses for an age question another of its age elements answers. */
class AgeDisclosureTest {
    private val mdl = "org.iso.18013.5.1.mDL"
    private val photoId = "org.iso.23220.photoid.1"

    private fun document(doctype: String, namespace: String) = json.decodeFromString<MdocPresentation.Document>(
        """{"doctype": "$doctype", "elements": [{"namespace": "$namespace", "identifier": "age_over_19", "retain": true}],
           "age_attestations": {"older": {"age_over_19": {"identifier": "age_over_21", "value": true}}, "unknown": {"age_over_19": {}}}}""",
    )

    @Test
    fun anotherThresholdAnswers() {
        for ((doctype, namespace) in listOf(mdl to "org.iso.18013.5.1", photoId to "org.iso.23220.1")) {
            assertEquals(namespace, MdocPresentation.ageNamespace(doctype))
            val document = document(doctype, namespace)
            val asked = document.elements.single()
            assertEquals(asked.copy(identifier = "age_over_21"), document.disclosure(asked, "older"))
            assertNull(document.disclosure(asked, "unknown"))
        }
    }

    /** Another namespace's question is answered only by the element asked for. */
    @Test
    fun answersKeepToTheirNamespace() {
        for ((doctype, namespace) in listOf(mdl to "org.iso.23220.1", photoId to "org.iso.18013.5.1", "org.example.card" to "org.iso.18013.5.1")) {
            val document = document(doctype, namespace)
            assertEquals(document.elements.single(), document.disclosure(document.elements.single(), "older"))
        }
        assertNull(MdocPresentation.ageNamespace("org.example.card"))
    }
}
