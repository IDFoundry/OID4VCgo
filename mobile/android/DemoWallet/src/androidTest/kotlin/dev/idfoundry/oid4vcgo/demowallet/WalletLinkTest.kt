package dev.idfoundry.oid4vcgo.demowallet

import android.content.Intent
import android.net.Uri
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Rule
import org.junit.Test

class WalletLinkTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    @Test fun incomingLinksWaitForConfirmation() {
        for ((scheme, title) in mapOf(
            "openid-credential-offer" to "Open this credential offer?",
            "haip-vci" to "Open this credential offer?",
            "openid4vp" to "Open this presentation request?",
            "haip-vp" to "Open this presentation request?",
        )) {
            compose.activityRule.scenario.onActivity { activity ->
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse("$scheme://?example=1"))
                    .setPackage(activity.packageName)
                    .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                activity.startActivity(intent)
            }
            compose.waitUntil(20_000) { compose.onAllNodesWithText(title).fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText(title).assertIsDisplayed()
            compose.onNodeWithText("Cancel").performClick()
        }
    }
}
