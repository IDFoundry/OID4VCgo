package dev.idfoundry.oid4vcwallet

import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.idfoundry.oid4vcwallet.gomobile.mobile.Mobile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WorkerBoundaryTest {
    @Test
    fun internalBoundaryFailure() {
        try {
            Mobile.testBoundaryFailure()
            fail("expected the test operation to fail")
        } catch (e: Exception) {
            val error = WalletException.from(e)
            assertEquals(WalletException.Code.internal, error.code)
            assertTrue(error.message?.contains("private callback") == false)
        }
    }
}
