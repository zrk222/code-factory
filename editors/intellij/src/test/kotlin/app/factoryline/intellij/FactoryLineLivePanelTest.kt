package app.factoryline.intellij

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

class FactoryLineLivePanelTest {
    @Test
    fun cancellationPreventsBothStartupPathsFromSchedulingAgain() {
        val executor = ScheduledThreadPoolExecutor(1)
        try {
            for (started in listOf(false, true)) {
                val watcher = LivePanelWatcher()
                val future = if (started) {
                    executor.schedule({}, 1, TimeUnit.DAYS).also { watcher.start { it } }
                } else null
                watcher.cancel()
                if (future != null) assertTrue(future.isCancelled)
                fun start() = watcher.start { error("Scheduling after disposal") }
                startLivePanelIfAvailable({}, ::start)
                start()
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun startupSkipsMissingOrUnlinkableJcef() {
        var starts = 0
        startLivePanelIfAvailable({ throw ClassNotFoundException() }) { starts++ }
        startLivePanelIfAvailable({ throw NoClassDefFoundError() }) { starts++ }
        assertEquals(0, starts)
    }

    @Test
    fun reconnectDoesNotRevealTheSamePaneAgain() {
        val url = "http://127.0.0.1:43117/activity?view=guided&panel=1"
        assertTrue(shouldRevealLive(false, null, url))
        assertFalse(shouldRevealLive(false, url, url))
        assertTrue(shouldRevealLive(true, url, url))
        assertTrue(shouldRevealLive(false, url, url.replace("43117", "43118")))
    }

    @Test
    fun unavailableEmbeddedBrowserLeavesNativeFallbackAvailable() {
        var embedded = false
        startLivePanelIfAvailable({}) { throw NoClassDefFoundError() }
        startLivePanelIfAvailable({ throw ClassNotFoundException() }) { embedded = true }
        assertFalse(embedded)
        startLivePanelIfAvailable({}) { embedded = true }
        assertTrue(embedded)
    }

    @Test
    fun bundledAndOptionalStartupScheduleExactlyOncePerProject() {
        val executor = ScheduledThreadPoolExecutor(1)
        try {
            for (version in listOf("2025.2", "2025.3.0", "2025.3.1", "2026.2")) {
                val watcher = LivePanelWatcher()
                var starts = 0
                fun start() = watcher.start {
                    starts++
                    executor.schedule({}, 1, TimeUnit.DAYS)
                }
                startLivePanelIfAvailable({
                    if (version == "2026.2") throw ClassNotFoundException()
                }, ::start)
                if (version == "2025.3.1" || version == "2026.2") start()
                assertEquals(1, starts, version)
                watcher.cancel()
            }
        } finally {
            executor.shutdownNow()
        }
    }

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
    fun manualReopenRequiresTheSameListeningWorkspaceAndBuild() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val port = server.address.port
        val build = "c".repeat(64)
        val health = """{"schema":"factory.live-view.v1","workspace_sha256":"$workspace","viewer_sha256":"$build"}"""
        val json = marker(port = "$port").dropLast(1) + ""","viewer_sha256":"$build"}"""
        val signal = assertNotNull(LivePanelSignal.parse(json, now))
        server.createContext("/api/live/health") { request ->
            val bytes = health.toByteArray()
            request.sendResponseHeaders(200, bytes.size.toLong())
            request.responseBody.use { it.write(bytes) }
        }
        server.start()
        try {
            val later = now + 60_000
            assertNull(LivePanelSignal.parse(json, later))
            assertNull(LivePanelSignal.parse(json, later, signal.activity + "other"))
            assertNull(LivePanelSignal.parse(json, now - 1, signal.activity))
            val existing = assertNotNull(LivePanelSignal.parse(json, later, signal.activity))
            assertTrue(existing.healthy())
            assertFalse(existing.copy(workspace = build).healthy())
            assertFalse(existing.copy(viewer = workspace).healthy())
        } finally {
            server.stop(0)
        }
        assertFalse(signal.healthy())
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
