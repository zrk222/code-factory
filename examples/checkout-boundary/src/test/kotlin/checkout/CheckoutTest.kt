package checkout

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CheckoutTest {
    @Test fun twoItemsStayBelowTheMinimum() {
        assertFalse(canCheckOut(2))
    }

    @Test fun fourItemsCanCheckOut() {
        assertTrue(canCheckOut(4))
    }

    @Test fun threeItemsUnlockCheckout() {
        assertTrue("Checkout should open at exactly three items", canCheckOut(3))
    }
}
