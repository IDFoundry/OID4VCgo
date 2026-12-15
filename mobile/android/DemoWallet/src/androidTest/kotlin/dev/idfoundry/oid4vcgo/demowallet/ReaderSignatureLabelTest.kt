package dev.idfoundry.oid4vcgo.demowallet

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import dev.idfoundry.oid4vcwallet.MdocPresentation
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class ReaderSignatureLabelTest {
    @get:Rule val compose = createComposeRule()

    @Test fun consentShowsTheReaderTrustDecision() {
        val trusted = mutableStateOf(false)
        compose.setContent { ReaderSignatureLabel(trusted.value) }
        val covered = compose.onNodeWithText("A trusted reader signed the request details.")
        val uncovered = compose.onNodeWithText("The request details have no trusted reader signature.")
        uncovered.assertIsDisplayed()
        covered.assertDoesNotExist()
        compose.runOnIdle { trusted.value = true }
        covered.assertIsDisplayed()
        uncovered.assertDoesNotExist()
    }

    @Test fun consentScopesNamesToTheirNamespace() {
        val mdl = "org.iso.18013.5.1"
        val field = mutableStateOf(mdl to "family_name")
        compose.setContent { ConsentFieldLabel(field.value.first, field.value.second) }
        compose.onNodeWithText("Family name").assertIsDisplayed()
        for ((ns, id) in listOf("private.example" to "family_name", mdl to "Reader verified", mdl to "age_over_18 years")) {
            compose.runOnIdle { field.value = ns to id }
            compose.onNodeWithText("Unrecognized field").assertIsDisplayed()
            compose.onNodeWithText("Namespace: " + ns).assertIsDisplayed()
            compose.onNodeWithText("Identifier: " + id).assertIsDisplayed()
        }
    }

    @Test fun consentDisclosesOnlyTheSelectedPrivateField() {
        val omitted = MdocPresentation.Element("private/a", "family_name", false)
        val selected = MdocPresentation.Element("private", "a/family_name", true)
        val decisions = mapOf(choiceKey(0, omitted) to false, choiceKey(0, selected) to true)
        assertEquals(listOf(selected), selectedConsentFields(0, listOf(omitted, selected), decisions))
        assertEquals(emptyList<MdocPresentation.Element>(), selectedConsentFields(1, listOf(selected), decisions))
    }
}
