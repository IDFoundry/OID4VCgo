package dev.idfoundry.oid4vcgo.demowallet

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import dev.idfoundry.oid4vcwallet.ProximityPresentation.State
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

/** The holder's Cancel is offered for as long as the in-person session isn't over. */
class InPersonCancelUiTest {
    @get:Rule val compose = createComposeRule()

    @Test fun cancelIsOfferedUntilTheSessionIsOver() {
        val state = mutableStateOf<State?>(null)
        var cancelled = 0
        compose.setContent { MaterialTheme { InPersonCancel(state.value, onCancel = { cancelled++ }) } }
        val cancel = compose.onNodeWithTag("in-person-cancel")
        for (underWay in listOf(null, State.WaitingForReader, State.Connected, State.Responding)) {
            compose.runOnIdle { state.value = underWay }
            cancel.assertIsDisplayed()
        }
        cancel.performClick()
        compose.runOnIdle { assertEquals(1, cancelled) }
        val over = listOf(
            State.Presented(linkable = false), State.Declined, State.ReaderEnded, State.Cancelled,
            State.Failed(IllegalStateException("the session failed")),
        )
        for (s in over) {
            compose.runOnIdle { state.value = s }
            cancel.assertDoesNotExist()
        }
    }
}
