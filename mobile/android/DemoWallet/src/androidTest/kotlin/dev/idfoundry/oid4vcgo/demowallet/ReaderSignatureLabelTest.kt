package dev.idfoundry.oid4vcgo.demowallet

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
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
}
