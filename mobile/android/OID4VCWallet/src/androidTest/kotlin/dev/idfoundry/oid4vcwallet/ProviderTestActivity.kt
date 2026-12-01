package dev.idfoundry.oid4vcwallet

import android.app.Activity
import android.content.Intent

class CallerTestActivity : Activity()

/** Counts reads of the same intent under both caller policies. */
class ProviderTestActivity : Activity() {
    var intentReads: Int = 0
        private set

    override fun getIntent(): Intent {
        intentReads++
        return super.getIntent()
    }
}
