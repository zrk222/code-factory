package app.factoryline.intellij

import com.google.gson.JsonParser
import com.intellij.ide.BrowserUtil
import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.project.Project
import com.intellij.openapi.startup.ProjectActivity
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.ui.content.ContentFactory
import com.intellij.ui.content.ContentManagerEvent
import com.intellij.ui.content.ContentManagerListener
import com.intellij.ui.jcef.JBCefApp
import com.intellij.ui.jcef.JBCefBrowser
import com.intellij.util.concurrency.AppExecutorUtil
import org.cef.browser.CefBrowser
import org.cef.browser.CefFrame
import org.cef.handler.CefLifeSpanHandlerAdapter
import org.cef.handler.CefLoadHandler
import org.cef.handler.CefLoadHandlerAdapter
import org.cef.handler.CefRequestHandlerAdapter
import org.cef.network.CefRequest
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URI
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.awt.BorderLayout
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel

internal data class LivePanelSignal(val port: Int, val workspace: String, val started: Long, val viewer: String?) {
    val origin get() = "http://127.0.0.1:$port"
    val activity get() = "$origin/activity?view=guided&panel=1"

    fun isFresh(now: Long) = started in (now - 30_000)..now

    fun matchesProject(root: String, directory: String): Boolean =
        MessageDigest.getInstance("SHA-256")
            .digest((root + directory.removePrefix("live")).toByteArray())
            .joinToString("") { "%02x".format(it) } == workspace

    fun matchesHealth(json: String): Boolean = runCatching {
        val health = JsonParser.parseString(json).asJsonObject
        val build = health.getAsJsonPrimitive("viewer_sha256")
        health.get("schema")?.asString == "factory.live-view.v1" &&
            health.get("workspace_sha256")?.asString == workspace &&
            (build == null || build.isString) && build?.asString == viewer
    }.getOrDefault(false)

    fun healthy(): Boolean = runCatching {
        val connection = URI("$origin/api/live/health").toURL()
            .openConnection(Proxy.NO_PROXY) as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 500
            connection.readTimeout = 500
            connection.responseCode == 200 && connection.inputStream.use { input ->
                val bytes = input.readNBytes(4_097)
                bytes.size <= 4_096 && matchesHealth(bytes.toString(Charsets.UTF_8))
            }
        } finally {
            connection.disconnect()
        }
    }.getOrDefault(false)

    companion object {
        private val digest = Regex("[0-9a-f]{64}")

        fun parse(json: String, now: Long, reopen: String? = null, continuing: String? = null): LivePanelSignal? = runCatching {
            val marker = JsonParser.parseString(json).asJsonObject
            if (marker.get("schema")?.asString != "factory.live-panel.v1" ||
                marker.get("host")?.asString !in setOf("jetbrains", "junie")
            ) return null
            val port = marker.getAsJsonPrimitive("port").takeIf { it.isNumber }
                ?.asString?.toIntOrNull() ?: return null
            val started = marker.getAsJsonPrimitive("started_ms").takeIf { it.isNumber }
                ?.asString?.toLongOrNull() ?: return null
            val workspace = marker.get("workspace_sha256")?.asString ?: return null
            val viewer = marker.getAsJsonPrimitive("viewer_sha256")?.let {
                if (!it.isString || !digest.matches(it.asString)) return null
                it.asString
            }
            LivePanelSignal(port, workspace, started, viewer).takeIf {
                // Only a manual health probe or reconnect to a previously attached stream
                // may revisit an older marker for the already known URL.
                port in 1..65_535 && digest.matches(workspace) &&
                    if (reopen == null) {
                        it.isFresh(now) || (continuing != null && started in 0..now && it.activity == continuing)
                    } else {
                        started in 0..now && it.activity == reopen
                    }
            }
        }.getOrNull()

        fun allowsNavigation(url: String, port: Int): Boolean =
            url == "about:blank" || runCatching {
                val uri = URI(url)
                uri.scheme == "http" && uri.host == "127.0.0.1" && uri.port == port && uri.userInfo == null
            }.getOrDefault(false)
    }
}

// Older IDEs bundle JCEF without the optional module alias, including 2025.3.0.
internal fun startLivePanelIfAvailable(probe: () -> Unit, start: () -> Unit) {
    try {
        probe()
        start()
    } catch (_: ClassNotFoundException) {
        return
    } catch (_: LinkageError) {
        return
    }
}

internal fun shouldRevealLive(manual: Boolean, previous: String?, activity: String) =
    manual || previous != activity

class FactoryLineLegacyLiveStartup : ProjectActivity {
    override suspend fun execute(project: Project) {
        project.service<FactoryLineLivePanel>().start()
    }
}

class FactoryLineLiveStartup : ProjectActivity {
    override suspend fun execute(project: Project) {
        project.service<FactoryLineLivePanel>().start()
    }
}

// On IDEs with the alias both startup activities can reach the same project service.
internal class LivePanelWatcher {
    private var scheduled: ScheduledFuture<*>? = null
    private var cancelled = false

    @Synchronized
    fun start(schedule: () -> ScheduledFuture<*>) {
        if (!cancelled && scheduled == null) scheduled = schedule()
    }

    @Synchronized
    fun cancel() {
        cancelled = true
        scheduled?.cancel(false)
        scheduled = null
    }
}

@Service(Service.Level.PROJECT)
class FactoryLineLivePanel(private val project: Project) : Disposable {
    private val liveDirectoryName = Regex("live(?:-[0-9a-f]{24})?")
    private val watcher = LivePanelWatcher()
    @Volatile private var userDismissed = false
    @Volatile private var pending = false
    private var loadPage: ((String) -> Unit)? = null
    @Volatile private var loadedUrl: String? = null
    @Volatile private var lastLoadedUrl: String? = null
    @Volatile private var allowedPort = 0

    fun start() {
        if (project.isDisposed) return
        watcher.start {
            AppExecutorUtil.getAppScheduledExecutorService().scheduleWithFixedDelay(::poll, 1, 2, TimeUnit.SECONDS)
        }
    }

    private fun poll() {
        if (!userDismissed && !pending && canOpenAutomatically()) {
            val prior = lastLoadedUrl
            val signal = runCatching { currentSignal(continuing = prior) }.getOrNull()
            if (signal != null && signal.activity != loadedUrl) {
                pending = true
                ApplicationManager.getApplication().invokeLater {
                    try {
                        if (!userDismissed && canOpenAutomatically() &&
                            (signal.isFresh(System.currentTimeMillis()) || signal.activity == prior)
                        ) {
                            show(signal.activity, manual = false)
                        }
                    } finally {
                        pending = false
                    }
                }
            }
        }
    }

    /**
     * JCEF is an optional platform feature. From 2026.2 its classes live in the bundled
     * Web Browser (JCEF) plugin instead of the core classloader, so a missing class means
     * "no embedded Live panel" rather than a failure that reaches the IDE log.
     */
    private fun canOpenAutomatically(): Boolean =
        !project.isDisposed && TrustedProjects.isProjectTrusted(project) &&
            FactoryLineSettings.instance().autoOpenLive()

    private fun currentSignal(reopen: String? = null, continuing: String? = null): LivePanelSignal? {
        val root = project.basePath?.let(Path::of)?.toRealPath() ?: return null
        val factory = root.resolve(".factory")
        if (!Files.isDirectory(factory, NOFOLLOW_LINKS) || factory.toRealPath() != factory) return null
        val now = System.currentTimeMillis()
        return Files.newDirectoryStream(factory, "live*").use { directories ->
            directories.asSequence().take(32)
                .filter { liveDirectoryName.matches(it.fileName.toString()) }
                .mapNotNull { readSignal(it, now, reopen, continuing) }
                .sortedByDescending { it.started }
                // An attached pane checks its own stream. Never replace it with an
                // older marker merely because a newer workspace is starting up.
                .firstOrNull { (reopen == null && it.activity == loadedUrl) || it.healthy() }
        }
    }

    private fun readSignal(directory: Path, now: Long, reopen: String?, continuing: String?): LivePanelSignal? = runCatching {
        if (!Files.isDirectory(directory, NOFOLLOW_LINKS) || directory.toRealPath() != directory) return null
        val marker = directory.resolve("panel.json")
        if (!Files.isRegularFile(marker, NOFOLLOW_LINKS) || marker.toRealPath() != marker) return null
        Files.newInputStream(marker, NOFOLLOW_LINKS).use { input ->
            val bytes = input.readNBytes(4_097)
            if (bytes.size > 4_096) null else LivePanelSignal.parse(bytes.toString(Charsets.UTF_8), now, reopen, continuing)
                ?.takeIf { it.matchesProject(directory.parent.parent.toString(), directory.fileName.toString()) }
        }
    }.getOrNull()

    /** Check the existing listener off the UI thread before skipping the normal confirmed attach. */
    fun reopenLoaded(attach: () -> Unit) {
        val url = loadedUrl ?: return attach()
        AppExecutorUtil.getAppExecutorService().execute {
            val reusable = runCatching { currentSignal(url) != null }.getOrDefault(false)
            ApplicationManager.getApplication().invokeLater {
                if (project.isDisposed || !TrustedProjects.isProjectTrusted(project) || loadedUrl != url) return@invokeLater
                if (!reusable || !show(url)) {
                    loadedUrl = null
                    attach()
                }
            }
        }
    }

    /** Select the interactive Live content without activating the window or editor focus. */
    fun show(url: String, manual: Boolean = true): Boolean {
        val validUrl = StudioUrl.activity(url.substringBefore('?')) ?: return false
        if (project.isDisposed || !TrustedProjects.isProjectTrusted(project)) return false
        if (manual) userDismissed = false
        val toolWindow = ToolWindowManager.getInstance(project).getToolWindow(FactoryLineIds.TOOL_WINDOW) ?: return false
        allowedPort = URI(validUrl).port
        val activity = "$validUrl?view=guided&panel=1"
        val manager = toolWindow.contentManager
        val content = manager.findContent("Code Factory Live") ?: run {
            val panel = JPanel(BorderLayout())
            val content = ContentFactory.getInstance().createContent(panel, "Code Factory Live", false)
            startLivePanelIfAvailable({ Class.forName("com.intellij.ui.jcef.JBCefApp", false, javaClass.classLoader) }) {
                if (!EmbeddedLive.available()) return@startLivePanelIfAvailable
                val view = EmbeddedLive({ allowedPort }) { loadedUrl = null }
                panel.add(view.component, BorderLayout.CENTER)
                content.setDisposer(view)
                loadPage = view::load
            }
            if (loadPage == null) {
                panel.add(JLabel("Code Factory Live is available in your browser."), BorderLayout.NORTH)
                panel.add(JButton("Open in browser").apply {
                    addActionListener { openInBrowser() }
                }, BorderLayout.SOUTH)
            }
            content.also {
                manager.addContent(it)
                val listener = object : ContentManagerListener {
                    override fun contentRemoved(event: ContentManagerEvent) {
                        if (event.content === it) {
                            manager.removeContentManagerListener(this)
                            if (!project.isDisposed) {
                                userDismissed = true
                                loadedUrl = null
                                lastLoadedUrl = null
                                loadPage = null
                            }
                        }
                    }
                }
                manager.addContentManagerListener(listener)
            }
        }
        val reveal = shouldRevealLive(manual, lastLoadedUrl, activity)
        if (activity != loadedUrl) {
            loadPage?.invoke(activity)
            loadedUrl = activity
            lastLoadedUrl = activity
        }
        if (reveal) {
            manager.setSelectedContent(content, false)
            toolWindow.show()
        }
        return true
    }

    private fun openInBrowser() {
        if (project.isDisposed || !TrustedProjects.isProjectTrusted(project)) return
        val url = loadedUrl ?: return
        AppExecutorUtil.getAppExecutorService().execute {
            if (runCatching { currentSignal(url) != null }.getOrDefault(false)) {
                ApplicationManager.getApplication().invokeLater {
                    if (!project.isDisposed && TrustedProjects.isProjectTrusted(project) && loadedUrl == url) {
                        BrowserUtil.browse(url)
                    }
                }
            }
        }
    }

    override fun dispose() {
        watcher.cancel()
    }
}

// Keep optional JCEF classes out of the project service's fields and startup path.
private class EmbeddedLive(port: () -> Int, disconnected: () -> Unit) : Disposable {
    private val view = JBCefBrowser()
    val component get() = view.component
    fun load(url: String) = view.loadURL(url)
    override fun dispose() = view.dispose()

    init {
        view.setProperty(JBCefBrowser.Properties.FOCUS_ON_SHOW, false)
        view.setProperty(JBCefBrowser.Properties.FOCUS_ON_NAVIGATION, false)
        view.jbCefClient.addLifeSpanHandler(object : CefLifeSpanHandlerAdapter() {
            override fun onBeforePopup(
                browser: CefBrowser, frame: CefFrame, targetUrl: String, targetFrameName: String,
            ): Boolean = true
        }, view.cefBrowser)
        view.jbCefClient.addRequestHandler(object : CefRequestHandlerAdapter() {
            override fun onBeforeBrowse(
                browser: CefBrowser, frame: CefFrame, request: CefRequest,
                userGesture: Boolean, isRedirect: Boolean,
            ): Boolean = !LivePanelSignal.allowsNavigation(request.url, port())
        }, view.cefBrowser)
        view.jbCefClient.addLoadHandler(object : CefLoadHandlerAdapter() {
            override fun onLoadError(
                browser: CefBrowser, frame: CefFrame, errorCode: CefLoadHandler.ErrorCode,
                errorText: String, failedUrl: String,
            ) {
                if (!frame.isMain || errorCode == CefLoadHandler.ErrorCode.ERR_ABORTED) return
                disconnected()
                view.loadHTML(RECONNECTING_HTML, "about:blank")
            }
        }, view.cefBrowser)
    }

    companion object {
        fun available() = JBCefApp.isSupported()
        private const val RECONNECTING_HTML =
            "<!doctype html><html><head><meta charset='utf-8'>" +
                "<style>html,body{margin:0;height:100%;display:grid;place-items:center;" +
                "font:14px/1.5 system-ui,sans-serif;background:#0f1419;color:#e6edf3}" +
                ".box{max-width:340px;padding:18px 20px;border:1px solid rgba(255,203,107,.4);" +
                "border-radius:12px;background:#161d24;text-align:center}" +
                "h1{margin:0 0 6px;font-size:15px;color:#ffcb6b}p{margin:0;color:#9fb0c0;font-size:13px}</style>" +
                "</head><body><div class='box'><h1>Reconnecting to Code Factory Live…</h1>" +
                "<p>Auto-retrying local connection. The Foundry view resumes automatically.</p></div></body></html>"
    }
}
