package app.factoryline.intellij

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FactoryLineLivePanelTest {
    private val workspace = "a".repeat(64)
    private val now = 40_000L
    private fun marker(host: String = "jetbrains", port: String = "43117", started: Long = now) =
        """{"schema":"factory.live-panel.v1","host":"$host","port":$port,"workspace_sha256":"$workspace","started_ms":$started}"""

    @Test
    fun onlyFreshJetBrainsAndJunieSignalsAreEligible() {
        for (host in listOf("jetbrains", "junie")) {
            val signal = assertNotNull(LivePanelSignal.parse(marker(host), now))
            assertEquals("http://127.0.0.1:43117/activity?view=guided&panel=1", signal.activity)
        }
        assertNull(LivePanelSignal.parse(marker("cursor"), now))
        assertNull(LivePanelSignal.parse(marker(started = now - 30_001), now))
        assertNull(LivePanelSignal.parse(marker(started = now + 1), now))
        assertNull(LivePanelSignal.parse(marker(port = "65536"), now))
        assertNull(LivePanelSignal.parse(marker(port = "\"43117\""), now))
    }

    @Test
    fun liveSignalsBindBuildAndProjectIncludingAppScope() {
        val build = "c".repeat(64)
        val scope = "live-" + "a".repeat(24)
        val root = "/sample"
        val hash = java.security.MessageDigest.getInstance("SHA-256")
            .digest((root + scope.removePrefix("live")).toByteArray())
            .joinToString("") { "%02x".format(it) }
        val json = marker().replace(workspace, hash).dropLast(1) + ""","viewer_sha256":"$build"}"""
        val signal = assertNotNull(LivePanelSignal.parse(json, now))
        val health = """{"schema":"factory.live-view.v1","workspace_sha256":"$hash","viewer_sha256":"$build"}"""
        assertTrue(signal.matchesProject(root, scope))
        assertFalse(signal.matchesProject(root, "live"))
        assertFalse(signal.matchesProject("/elsewhere", scope))
        assertTrue(signal.matchesHealth(health))
        assertFalse(signal.matchesHealth(health.replace(build, workspace)))
        assertFalse(signal.matchesHealth("""{"schema":"factory.live-view.v1","workspace_sha256":"$hash"}"""))
        assertNull(LivePanelSignal.parse(json.replace(build, "invalid"), now))
    }

    @Test
    fun onlyMatchingWorkspaceHealthAndExactLoopbackOriginAreAccepted() {
        val signal = assertNotNull(LivePanelSignal.parse(marker(), now))
        assertTrue(signal.matchesHealth("""{"schema":"factory.live-view.v1","workspace_sha256":"$workspace"}"""))
        assertFalse(signal.matchesHealth("""{"schema":"factory.live-view.v1","workspace_sha256":"wrong"}"""))
        assertFalse(signal.matchesHealth("""{"schema":"wrong","workspace_sha256":"$workspace"}"""))
        assertTrue(LivePanelSignal.allowsNavigation(signal.activity, signal.port))
        assertFalse(LivePanelSignal.allowsNavigation("https://127.0.0.1:43117/activity", signal.port))
        assertFalse(LivePanelSignal.allowsNavigation("http://localhost:43117/activity", signal.port))
        assertFalse(LivePanelSignal.allowsNavigation("http://127.0.0.1:43118/activity", signal.port))
        assertFalse(LivePanelSignal.allowsNavigation("http://outside@127.0.0.1:43117/activity", signal.port))
    }
}
