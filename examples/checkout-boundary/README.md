# The missing checkout test

A shopper adds three items. The checkout button should turn on. Two passing tests can still miss an error at exactly three.

Open this folder as a Gradle project in Android Studio or IntelliJ IDEA. The sample tests a Kotlin rule on the JVM. It needs JDK 17 and Gradle 8.10.2. No Android emulator, account or API key is required. The first build may download Kotlin and JUnit.

1. Run `gradle test`. All three tests should pass.
2. In `src/main/kotlin/checkout/Checkout.kt`, change `quantity >= 3` to `quantity > 3` and save.
3. Run `gradle test --tests '*twoItemsStayBelowTheMinimum' --tests '*fourItemsCanCheckOut'`. Both tests still pass.
4. Run `gradle test` again. Only `threeItemsUnlockCheckout` should fail.
5. Restore `>= 3` and rerun `gradle test`. Keep the test for three items.

## Review with FactoryLine AI Proof

Use a trusted local Git checkout with a baseline commit. Install the plugin and the Code Factory CLI separately. Confirm `factory --version` in the IDE terminal. After step 2, choose **Tools → FactoryLine → Review Current Diff**. Compare the changed line with the result of step 4. Review again after the correction. An unchanged file may disappear from the diff.

Gradle supplies the test outcomes. The example does not verify Android device behavior or prove that the plugin independently detects the error.
