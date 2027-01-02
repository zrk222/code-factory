package app.factoryline.intellij

import com.intellij.execution.configurations.GeneralCommandLine
import com.google.gson.JsonParser
import com.intellij.execution.process.CapturingProcessHandler
import com.intellij.execution.process.OSProcessHandler
import com.intellij.execution.process.ProcessEvent
import com.intellij.execution.process.ProcessListener
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ApplicationInfo
import com.intellij.openapi.components.PersistentStateComponent
import com.intellij.openapi.components.service
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import com.intellij.openapi.options.Configurable
import com.intellij.ide.PowerSaveMode
import com.intellij.openapi.project.DumbService
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.SystemInfo
import com.intellij.openapi.util.Disposer
import com.intellij.openapi.util.Key
import com.intellij.openapi.vfs.newvfs.ManagingFS
import com.intellij.ui.components.JBCheckBox
import com.intellij.ui.components.JBTextField
import com.intellij.util.concurrency.AppExecutorUtil
import com.intellij.util.ui.FormBuilder
import java.io.IOException
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Modifier
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.FileVisitResult
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import javax.swing.JComponent
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

internal object RepairApprovalInputValidation {
    private val digest = Regex("[a-f0-9]{64}")
    private val image = Regex("[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,254}")

    data class ChecksReview(val sha256: String, val descriptions: List<String>)

    private fun quoteForDisplay(value: String): String = buildString {
        append('"')
        value.forEach { char ->
            when {
                char == '\\' -> append("\\\\")
                char == '"' -> append("\\\"")
                char == '\n' -> append("\\n")
                char == '\r' -> append("\\r")
                char == '\t' -> append("\\t")
                Character.getType(char) in setOf(
                    Character.CONTROL.toInt(),
                    Character.FORMAT.toInt(),
                    Character.LINE_SEPARATOR.toInt(),
                    Character.PARAGRAPH_SEPARATOR.toInt(),
                ) -> append("\\u${char.code.toString(16).padStart(4, '0')}")
                else -> append(char)
            }
        }
        append('"')
    }

    fun checks(path: Path): ChecksReview? = runCatching {
        if (!Files.isRegularFile(path) || Files.size(path) !in 2..1_000_000) return null
        val bytes = Files.newInputStream(path).use { it.readNBytes(1_000_001) }
        if (bytes.size !in 2..1_000_000) return null
        val root = JsonParser.parseString(String(bytes, StandardCharsets.UTF_8)).asJsonArray
        if (root.size() !in 2..16) return null
        val ids = mutableSetOf<String>()
        val kinds = mutableSetOf<String>()
        val descriptions = mutableListOf<String>()
        for (item in root) {
            if (!item.isJsonObject) return null
            val obj = item.asJsonObject
            val id = obj.get("id")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: return null
            val kind = obj.get("kind")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: return null
            val argv = obj.get("argv")?.takeIf { it.isJsonArray }?.asJsonArray ?: return null
            val failure = obj.get("failure")?.takeIf { it.isJsonObject }?.asJsonObject ?: return null
            val exit = failure.get("exit_code")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt ?: return null
            val signature = failure.get("signature")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: return null
            if (!Regex("[a-z][a-z0-9_-]{0,47}").matches(id) || !ids.add(id) || kind !in setOf("positive", "negative") ||
                argv.size() !in 1..64 || argv.any { !it.isJsonPrimitive || !it.asJsonPrimitive.isString || it.asString.isEmpty() || it.asString.length > 4096 } ||
                exit !in 1..255 || exit in setOf(125, 126, 127) || signature.isBlank() || signature.length > 512) return null
            kinds += kind
            val displayArgv = argv.joinToString(" ") { quoteForDisplay(it.asString) }
            descriptions += "$id [$kind]: $displayArgv (expected failure: exit $exit, signature ${quoteForDisplay(signature)})"
        }
        if (kinds != setOf("positive", "negative")) return null
        ChecksReview(java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }, descriptions)
    }.getOrNull()

    fun validImage(image: String, digest: String): Boolean = this.image.matches(image) && this.digest.matches(digest)
}
object FactoryLineIds {
    const val TOOL_WINDOW = "FactoryLine"
    const val OUTPUT_LIMIT = 1_000_000
    const val TIMEOUT_MS = 300_000
    const val REPAIR_RUN_TIMEOUT_MS = 900_000
}

object FeatureName {
    private val pattern = Regex("[A-Za-z0-9][A-Za-z0-9_-]*")

    fun isValid(value: String): Boolean = pattern.matches(value)
}

object StudioUrl {
    fun activity(output: String): String? {
        val url = output.trim()
        val port = Regex("http://127[.]0[.]0[.]1:([0-9]{1,5})/activity").matchEntire(url)
            ?.groupValues?.get(1)?.toIntOrNull() ?: return null
        return url.takeIf { port in 1..65535 }
    }

    private val pattern = Regex("Factory Studio:\\s+(http://127\\.0\\.0\\.1:\\d+/)")

    fun find(output: String): String? = pattern.find(output)?.groupValues?.get(1)

    fun graphOps(base: String): String? = base.takeIf { it.matches(Regex("http://127\\.0\\.0\\.1:\\d+/")) }
        ?.plus("graph-ops")

    fun productMissions(base: String): String? = base.takeIf { it.matches(Regex("http://127\\.0\\.0\\.1:\\d+/")) }
        ?.plus("?mode=product")
}

/** Per-project, in-memory local Studio connection. It is never persisted or remote. */
object FactoryLineStudioSession {
    private val urlKey: Key<String> = Key.create("app.factoryline.intellij.studioUrl")

    fun connectedUrl(project: Project): String? = project.getUserData(urlKey)

    fun remember(project: Project, url: String) {
        if (StudioUrl.find("Factory Studio: $url") == url) project.putUserData(urlKey, url)
    }

    fun clear(project: Project) {
        project.putUserData(urlKey, null)
    }
}

object WorkspacePath {
    fun resolve(root: Path, value: String): Path? {
        if (value.isBlank()) return null
        val candidate = runCatching {
            val raw = Path.of(value.trim())
            (if (raw.isAbsolute) raw else root.resolve(raw)).normalize().toAbsolutePath()
        }.getOrNull() ?: return null
        val normalizedRoot = root.normalize().toAbsolutePath()
        return candidate.takeIf { it.startsWith(normalizedRoot) }
    }
}

object OutputRedactor {
    private val namedValue = Regex("(?i)(api[_-]?key|token|secret|password)([\\\"']?\\s*[:=]\\s*[\\\"']?)([^\\s\\\"',}]+)")
    private val bearer = Regex("(?i)(bearer\\s+)[A-Za-z0-9._~+/-]{8,}")
    private val tokenPrefixes = Regex("(?i)\\b(?:sk-|hf_|pypi-|ghp_|perm-)[A-Za-z0-9._=-]{6,}")

    fun redact(value: String): String = value
        .replace(namedValue) { "${it.groupValues[1]}${it.groupValues[2]}[REDACTED]" }
        .replace(bearer) { "${it.groupValues[1]}[REDACTED]" }
        .replace(tokenPrefixes, "[REDACTED]")
}

enum class MissionGraphOperation(val label: String, val command: String) {
    STATUS("Show status and budget", "status"),
    INIT("Initialize durable graph", "init"),
    HISTORY("Show transition history", "history"),
    VERIFY("Verify graph and receipts", "verify"),
    EXPORT("Export Mermaid topology", "export"),
    EVENT("Record guarded event", "event"),
    ROUTE("Route BYOK provider", "route")
}

object FactoryLineCommands {
    fun firstProof(): List<String> = listOf("doctor", "--json")

    fun workspaceAdvisor(root: Path, outDir: Path? = null): List<String> = buildList {
        addAll(listOf("workspace", "inspect", "--root", root.toString()))
        outDir?.let { addAll(listOf("--out-dir", it.toString())) }
        add("--json")
    }

    fun indexContinuityBaseline(root: Path, out: Path): List<String> = listOf(
        "workspace", "continuity", "baseline", "--root", root.toString(), "--out", out.toString(), "--json",
    )

    fun indexContinuityCompare(root: Path, baseline: Path): List<String> = listOf(
        "workspace", "continuity", "compare", "--root", root.toString(), "--baseline", baseline.toString(), "--json",
    )

    fun proofReview(root: Path, changedPath: String? = null, outDir: Path? = null): List<String> = buildList {
        addAll(listOf("change", "review", "--root", root.toString()))
        changedPath?.let { addAll(listOf("--changed", it)) }
        outDir?.let { addAll(listOf("--out-dir", it.toString())) }
        add("--json")
    }

    fun repairScope(root: Path, changeList: String, changedPaths: List<String>, outDir: Path): List<String> {
        require(changeList.isNotBlank())
        require(changedPaths.isNotEmpty())
        return buildList {
            addAll(listOf("repair", "scope", "--root", root.toString(), "--change-list", changeList))
            changedPaths.forEach { addAll(listOf("--changed", it)) }
            addAll(listOf("--out-dir", outDir.toString(), "--json"))
        }
    }

    fun repairCandidate(root: Path, scope: Path, patch: Path, outDir: Path): List<String> = listOf(
        "repair", "candidate", "--root", root.toString(), "--scope", scope.toString(),
        "--patch", patch.toString(), "--out-dir", outDir.toString(), "--json",
    )

    fun repairApprove(
        root: Path,
        scope: Path,
        patch: Path,
        approvedBy: String,
        confirmation: String,
        expiresAt: String,
        containerImage: String,
        containerDigest: String,
        checks: Path,
        checksSha256: String,
    ): List<String> = listOf(
        "repair", "approve", "--root", root.toString(), "--scope", scope.toString(),
        "--patch", patch.toString(), "--approved-by", approvedBy,
        "--confirmation", confirmation, "--expires-at", expiresAt,
        "--container-image", containerImage, "--container-digest", containerDigest,
        "--checks", checks.toString(), "--checks-sha256", checksSha256, "--json",
    )

    fun repairRun(root: Path, approval: Path): List<String> = listOf(
        "repair", "run", "--root", root.toString(), "--approval", approval.toString(), "--json",
    )

    fun repairRevoke(root: Path, approvalSha256: String, requestedBy: String, reason: String): List<String> = listOf(
        "repair", "revoke", "--root", root.toString(), "--approval-sha256", approvalSha256,
        "--requested-by", requestedBy, "--reason", reason, "--json",
    )

    fun repairStop(root: Path, approvalSha256: String, requestedBy: String, reason: String): List<String> = listOf(
        "repair", "stop", "--root", root.toString(), "--approval-sha256", approvalSha256,
        "--requested-by", requestedBy, "--reason", reason, "--json",
    )

    fun intentCapture(
        root: Path,
        changeList: String,
        changedPaths: List<String>,
        confirmedBy: String,
        promise: String,
        nonGoal: String,
        failureCase: String,
        confirmation: String,
    ): List<String> {
        require(changeList.isNotBlank())
        require(changedPaths.isNotEmpty())
        return buildList {
            addAll(listOf("intent", "capture", "--root", root.toString(), "--change-list", changeList))
            changedPaths.forEach { addAll(listOf("--changed", it)) }
            addAll(listOf(
                "--confirmed-by", confirmedBy,
                "--promise", promise,
                "--non-goal", nonGoal,
                "--failure-case", failureCase,
                "--confirmation", confirmation,
                "--json",
            ))
        }
    }

    fun intentInspect(root: Path, changeList: String, changedPaths: List<String>): List<String> {
        require(changeList.isNotBlank())
        return buildList {
            addAll(listOf("intent", "inspect", "--root", root.toString(), "--change-list", changeList))
            changedPaths.forEach { addAll(listOf("--changed", it)) }
            add("--json")
        }
    }

    fun judgmentStatus(root: Path): List<String> =
        listOf("judgment", "status", "--root", root.toString(), "--json")

    fun judgmentSafetyCase(root: Path, changedPaths: List<String>, changeProfile: Path? = null): List<String> {
        require(changedPaths.isNotEmpty())
        return buildList {
            addAll(listOf("judgment", "safety-case", "--root", root.toString()))
            changedPaths.forEach { addAll(listOf("--changed", it)) }
            changeProfile?.let { addAll(listOf("--change-profile", it.toString())) }
            add("--json")
        }
    }

    fun savings(root: Path): List<String> =
        listOf("savings", "report", "--root", root.toString(), "--json")

    fun saasStatus(root: Path): List<String> =
        listOf("saas", "status", "--root", root.toString(), "--json")

    fun appforgeStatus(root: Path): List<String> =
        listOf("revenue", "appforge-status", "--root", root.toString(), "--json")

    fun oracleFirewallStatus(root: Path): List<String> =
        listOf("oracle", "status", "--root", root.toString(), "--json")

    fun saasVerify(root: Path, contract: Path, evidence: Path, out: Path): List<String> = listOf(
        "saas", "verify", "--root", root.toString(),
        "--contract", contract.toString(), "--evidence", evidence.toString(),
        "--out", out.toString(), "--json",
    )

    fun mcpInstall(root: Path, client: String): List<String> {
        require(client in setOf("junie", "copilot"))
        val label = if (client == "junie") "Junie" else "Copilot"
        return listOf("mcp", "install", "--root", root.toString(), "--client", client, "--confirmation", "INSTALL $label MCP", "--json")
    }

    fun junieTaxonomy(root: Path): List<String> =
        listOf("junie", "taxonomy", "--root", root.toString(), "--json")

    fun junieStatus(root: Path) = listOf("junie", "status", "--drift", "--root", root.toString(), "--json")

    fun junieInstallPack(root: Path): List<String> = listOf(
        "junie", "install", "--root", root.toString(),
        "--confirmation", "INSTALL Junie FactoryLine Pack", "--json",
    )

    fun jetbrainsHandshake(
        root: Path,
        scope: Path,
        changedPaths: List<String>,
        analysisSarif: Path,
        analysisProvider: String = "auto",
        e2eReceipt: Path? = null,
    ): List<String> {
        require(changedPaths.isNotEmpty())
        require(analysisProvider in setOf("auto", "qodana", "sonarqube"))
        return buildList {
            addAll(listOf("jetbrains", "handshake", "--root", root.toString(), "--scope", scope.toString()))
            changedPaths.forEach { addAll(listOf("--changed", it)) }
            addAll(listOf("--analysis-sarif", analysisSarif.toString(), "--analysis-provider", analysisProvider))
            e2eReceipt?.let { addAll(listOf("--e2e-receipt", it.toString())) }
            addAll(listOf("--out", root.resolve(".factory/jetbrains-handshake/latest.json").toString(), "--json"))
        }
    }

    fun missionGraph(operation: MissionGraphOperation, mission: Path, root: Path): List<String> {
        require(operation !in setOf(MissionGraphOperation.EVENT, MissionGraphOperation.ROUTE))
        return listOf("langgraph", operation.command, mission.toString(), "--root", root.toString(), "--json")
    }

    fun missionEvent(
        mission: Path,
        root: Path,
        event: String,
        actor: String,
        role: String,
        idempotencyKey: String,
        receipt: Path,
        payload: Path? = null
    ): List<String> = buildList {
        addAll(listOf(
            "langgraph", "event", mission.toString(), "--root", root.toString(),
            "--event", event, "--actor", actor, "--role", role,
            "--idempotency-key", idempotencyKey, "--receipt", receipt.toString(),
        ))
        payload?.let { addAll(listOf("--payload", it.toString())) }
        add("--json")
    }

    fun providerRoute(
        policy: Path,
        mission: Path,
        root: Path,
        risk: String,
        preferredProvider: String? = null,
        preferredModel: String? = null
    ): List<String> = buildList {
        addAll(listOf(
            "provider", "route", policy.toString(), mission.toString(), "--root", root.toString(),
            "--ide", "jetbrains", "--risk", risk,
        ))
        preferredProvider?.takeIf { it.isNotBlank() }?.let { addAll(listOf("--preferred-provider", it)) }
        preferredModel?.takeIf { it.isNotBlank() }?.let { addAll(listOf("--preferred-model", it)) }
        add("--json")
    }
}

enum class FactoryLineOperation(val arguments: List<String>, val title: String) {
    ASSEMBLE(listOf("assemble"), "Spec-to-Ship Assembly"),
    CONTINUE(listOf("continue"), "Continue Assembly"),
    VERIFY(listOf("verify"), "Verify Feature Receipts")
}

data class CommandResult(
    val title: String,
    val command: List<String>,
    val exitCode: Int?,
    val timedOut: Boolean,
    val output: String
)

data class ReceiptSummary(val source: Path, val fields: Map<String, String>, val rawJson: String) {
    val display: String
        get() = buildString {
            appendLine("Receipt: $source")
            appendLine("Trust: unassessed. Signature presence is not identity verification.")
            if (fields.isEmpty()) appendLine("No common receipt fields found; showing raw JSON.")
            fields.forEach { (key, value) -> appendLine("$key: $value") }
        }

    companion object {
        private val scalar = Regex("\"([^\"]+)\"\\s*:\\s*(\"([^\"]*)\"|true|false|null|-?\\d+(?:\\.\\d+)?)")
        private val preferredKeys = listOf("feature", "status", "stage", "gate", "verdict", "ok", "result", "schema")

        fun fromJson(source: Path, rawJson: String): ReceiptSummary {
            val values = scalar.findAll(rawJson).associate { match ->
                match.groupValues[1] to match.groupValues[2].removeSurrounding("\"")
            }
            val selected = preferredKeys.mapNotNull { key -> values[key]?.let { key to it } }.toMap()
            return ReceiptSummary(source, selected, rawJson)
        }
    }
}

data class MeterSummary(val fields: Map<String, String>, val rawJson: String) {
    val display: String
        get() = buildString {
            appendLine("Local FactoryLine Meter")
            appendLine("Token totals are measured only when modules report usage.")
            fields.forEach { (key, value) -> appendLine("$key: $value") }
        }

    companion object {
        private val scalar = Regex("\\\"([^\\\"]+)\\\"\\s*:\\s*(\\\"([^\\\"]*)\\\"|true|false|null|-?\\d+(?:\\.\\d+)?)")
        private val preferredKeys = listOf(
            "stages_measured", "build_wall_ms", "build_model_calls", "build_tokens",
            "tokens_reported_by_modules", "runs_observed", "stages_successful", "stages_failed",
            "stage_success_rate", "last_measurement_at", "flow_efficiency", "usage_quality", "mission_id",
            "agent_ms", "deterministic_tool_ms", "human_wait_ms", "review_minutes", "rework_ratio",
            "replay_hits", "model_calls_avoided", "first_pass_gate_rate", "retry_count",
            "requirements_per_1000_tokens", "requirements_per_engineering_hour", "cost_usd",
            "token_quality", "cost_quality", "escaped_defects_per_release", "rollback_rate"
        )

        fun fromJson(rawJson: String): MeterSummary {
            val values = scalar.findAll(rawJson).associate { match ->
                match.groupValues[1] to match.groupValues[2].removeSurrounding("\\\"")
            }
            return MeterSummary(preferredKeys.mapNotNull { key -> values[key]?.let { key to it } }.toMap(), rawJson)
        }
    }
}

object ReceiptLocator {
    private val roots = listOf(".factory", "receipts")
    private val excluded = setOf(".git", "node_modules", ".pnpm", "build", "dist", ".gradle", "out")

    fun latest(projectRoot: Path): Path? {
        val candidates = roots.map { projectRoot.resolve(it) }.filter { Files.isDirectory(it) }
        val receipts = mutableListOf<Path>()
        candidates.forEach { root ->
            try {
                Files.walkFileTree(root, object : SimpleFileVisitor<Path>() {
                    override fun preVisitDirectory(directory: Path, attributes: BasicFileAttributes): FileVisitResult {
                        return if (directory != root && directory.fileName.toString() in excluded) {
                            FileVisitResult.SKIP_SUBTREE
                        } else {
                            FileVisitResult.CONTINUE
                        }
                    }

                    override fun visitFile(file: Path, attributes: BasicFileAttributes): FileVisitResult {
                        if (attributes.isRegularFile && file.fileName.toString().endsWith(".json")) receipts.add(file)
                        return FileVisitResult.CONTINUE
                    }

                    override fun visitFileFailed(file: Path, error: IOException): FileVisitResult = FileVisitResult.CONTINUE
                })
            } catch (_: IOException) {
                // Receipts can disappear while a build is cleaning its output. Keep the view read-only and best-effort.
            }
        }
        return receipts.mapNotNull { receipt ->
            runCatching { receipt to Files.getLastModifiedTime(receipt).toMillis() }.getOrNull()
        }.maxByOrNull { (_, modifiedAt) -> modifiedAt }?.first
    }

    fun read(path: Path): ReceiptSummary {
        require(Files.size(path) <= FactoryLineIds.OUTPUT_LIMIT) { "Receipt is larger than 1 MB." }
        return ReceiptSummary.fromJson(path, Files.readString(path, StandardCharsets.UTF_8))
    }
}

@State(name = "FactoryLineSettings", storages = [Storage("factoryline.xml")])
class FactoryLineSettings : PersistentStateComponent<FactoryLineSettings.State> {
    data class State(var command: String = "factory", var forgeCommand: String = "", var autoOpenLive: Boolean = true)

    private var state = State()

    override fun getState(): State = state

    override fun loadState(state: State) {
        this.state = state
    }

    fun executable(): String {
        val configured = state.command.trim().ifBlank { "factory" }
        return if (SystemInfo.isWindows && configured == "factory") "factory.exe" else configured
    }

    fun autoOpenLive(): Boolean = state.autoOpenLive

    fun setAutoOpenLive(enabled: Boolean) { state.autoOpenLive = enabled }

    fun configuredCommand(): String = state.command

    fun forgeExecutable(): Path? = ForgeLineExecutable.resolve(state.forgeCommand)

    fun configuredForgeCommand(): String = state.forgeCommand

    fun setConfiguredCommand(command: String) {
        state.command = command.trim().ifBlank { "factory" }
    }

    fun setConfiguredForgeCommand(command: String) {
        state.forgeCommand = command.trim()
    }

    companion object {
        fun instance(): FactoryLineSettings = ApplicationManager.getApplication().service()
    }
}

class FactoryLineSettingsConfigurable : Configurable {
    private var commandField: JBTextField? = null
    private var forgeCommandField: JBTextField? = null
    private var autoOpenLiveField: JBCheckBox? = null

    override fun getDisplayName(): String = "FactoryLine"

    override fun createComponent(): JComponent {
        commandField = JBTextField(FactoryLineSettings.instance().configuredCommand())
        forgeCommandField = JBTextField(FactoryLineSettings.instance().configuredForgeCommand())
        autoOpenLiveField = JBCheckBox("Open Code Factory Live on activity", FactoryLineSettings.instance().autoOpenLive())
        return FormBuilder.createFormBuilder()
            .addComponent(autoOpenLiveField!!)
            .addLabeledComponent("FactoryLine executable:", commandField!!)
            .addLabeledComponent("ForgeLine executable (absolute path):", forgeCommandField!!)
            .addComponentFillVertically(javax.swing.JPanel(), 0)
            .panel
    }

    override fun isModified(): Boolean =
        commandField?.text?.trim() != FactoryLineSettings.instance().configuredCommand() ||
            forgeCommandField?.text?.trim() != FactoryLineSettings.instance().configuredForgeCommand() ||
            autoOpenLiveField?.isSelected != FactoryLineSettings.instance().autoOpenLive()

    override fun apply() {
        FactoryLineSettings.instance().setConfiguredCommand(commandField?.text.orEmpty())
        FactoryLineSettings.instance().setConfiguredForgeCommand(forgeCommandField?.text.orEmpty())
        autoOpenLiveField?.let { FactoryLineSettings.instance().setAutoOpenLive(it.isSelected) }
    }

    override fun reset() {
        commandField?.text = FactoryLineSettings.instance().configuredCommand()
        forgeCommandField?.text = FactoryLineSettings.instance().configuredForgeCommand()
        autoOpenLiveField?.isSelected = FactoryLineSettings.instance().autoOpenLive()
    }

    override fun disposeUIResources() {
        commandField = null
        forgeCommandField = null
        autoOpenLiveField = null
    }
}

/** Resolves only an explicitly configured ForgeLine executable; never falls back to PATH. */
object ForgeLineExecutable {
    fun resolve(configured: String): Path? {
        val candidate = runCatching { Path.of(configured.trim()) }.getOrNull() ?: return null
        if (!candidate.isAbsolute || !Files.isRegularFile(candidate) || !Files.isExecutable(candidate)) return null
        return runCatching { candidate.toRealPath() }.getOrNull()
    }
}

object FactoryLineRunner {
    private val activeChecks = AtomicInteger()

    /** Budget only CF children. The core also throttles for host load and available memory. */
    internal fun workerBudget(
        processors: Int, concurrent: Int, indexing: Boolean, powerSave: Boolean, configured: Int?,
    ): Int {
        if (powerSave) return 1
        val available = (processors.coerceAtLeast(1) - 1).coerceAtLeast(1)
        val share = if (indexing) available / 2 else available
        val quota = configured?.takeIf { it > 0 } ?: available
        return (minOf(share, quota) / concurrent.coerceAtLeast(1)).coerceAtLeast(1)
    }

    private fun budgetedCommand(project: Project, command: GeneralCommandLine, concurrent: Int): GeneralCommandLine {
        val quota = workerBudget(
            Runtime.getRuntime().availableProcessors(), concurrent, DumbService.isDumb(project),
            PowerSaveMode.isEnabled(), System.getenv("FACTORY_CPU_QUOTA")?.toIntOrNull(),
        )
        return command.withEnvironment("FACTORY_CPU_QUOTA", quota.toString())
    }

    internal fun <T> withCheckSlot(run: (Int) -> T): T {
        val concurrent = activeChecks.incrementAndGet()
        try {
            return run(concurrent)
        } finally {
            activeChecks.decrementAndGet()
        }
    }

    fun live(project: Project): CommandResult =
        execute(project, "Open Code Factory Live", listOf("live", "--host", "jetbrains", "--attach"))


    fun firstProof(project: Project): CommandResult =
        execute(project, "Run First Proof", FactoryLineCommands.firstProof())

    fun workspaceAdvisor(project: Project, outDir: Path? = null): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Workspace Load Advisor", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedOutDir = outDir?.let { WorkspacePath.resolve(root, it.toString()) }
        if (outDir != null && boundedOutDir == null) {
            return CommandResult("Save Workspace Advisor Report", emptyList(), null, false, "Blocked: the report directory must stay inside the project.")
        }
        val title = if (boundedOutDir == null) "Workspace Load Advisor" else "Save Workspace Advisor Report"
        return execute(project, title, FactoryLineCommands.workspaceAdvisor(root, boundedOutDir))
    }

    fun indexContinuityBaseline(project: Project, out: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Capture Index Continuity Baseline", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedOut = WorkspacePath.resolve(root, out.toString())
            ?: return CommandResult("Capture Index Continuity Baseline", emptyList(), null, false, "Blocked: the baseline must stay inside the project.")
        return execute(project, "Capture Index Continuity Baseline", FactoryLineCommands.indexContinuityBaseline(root, boundedOut))
    }

    fun indexContinuityCompare(project: Project, baseline: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Compare Index Continuity Baseline", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedBaseline = WorkspacePath.resolve(root, baseline.toString())
            ?: return CommandResult("Compare Index Continuity Baseline", emptyList(), null, false, "Blocked: the baseline must stay inside the project.")
        return execute(project, "Compare Index Continuity Baseline", FactoryLineCommands.indexContinuityCompare(root, boundedBaseline))
    }

    fun proofReview(project: Project, changedPath: String? = null, outDir: Path? = null): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Proof Review", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedOutDir = outDir?.let { WorkspacePath.resolve(root, it.toString()) }
        if (outDir != null && boundedOutDir == null) {
            return CommandResult("Save Proof Review Handoff", emptyList(), null, false, "Blocked: the handoff directory must stay inside the project.")
        }
        val title = if (boundedOutDir == null) "Proof Review" else "Save Proof Review Handoff"
        return execute(project, title, FactoryLineCommands.proofReview(root, changedPath, boundedOutDir))
    }

    fun repairScope(project: Project, changeList: String, changedPaths: List<String>, outDir: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Prepare Repair Scope", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedOutDir = WorkspacePath.resolve(root, outDir.toString())
            ?: return CommandResult("Prepare Repair Scope", emptyList(), null, false, "Blocked: the repair artifact directory must stay inside the project.")
        if (changedPaths.isEmpty()) {
            return CommandResult("Prepare Repair Scope", emptyList(), null, false, "Blocked: a Change List must contain at least one project file.")
        }
        return execute(project, "Prepare Repair Scope", FactoryLineCommands.repairScope(root, changeList, changedPaths, boundedOutDir))
    }

    fun repairCandidate(project: Project, scope: Path, patch: Path, outDir: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Validate Repair Candidate", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedScope = WorkspacePath.resolve(root, scope.toString())
            ?: return CommandResult("Validate Repair Candidate", emptyList(), null, false, "Blocked: the scope packet must stay inside the project.")
        val boundedPatch = WorkspacePath.resolve(root, patch.toString())
            ?: return CommandResult("Validate Repair Candidate", emptyList(), null, false, "Blocked: the candidate patch must stay inside the project.")
        val boundedOutDir = WorkspacePath.resolve(root, outDir.toString())
            ?: return CommandResult("Validate Repair Candidate", emptyList(), null, false, "Blocked: the repair artifact directory must stay inside the project.")
        return execute(project, "Validate Repair Candidate", FactoryLineCommands.repairCandidate(root, boundedScope, boundedPatch, boundedOutDir))
    }

    fun repairApprove(
        project: Project,
        scope: Path,
        patch: Path,
        approvedBy: String,
        expiresAt: String,
        containerImage: String,
        containerDigest: String,
        checks: Path,
        checksSha256: String,
        candidateSha256: String,
    ): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return blocked("Approve Repair", "Blocked: the project has no local workspace path.")
        val boundedScope = WorkspacePath.resolve(root, scope.toString())
            ?: return blocked("Approve Repair", "Blocked: the scope packet must stay inside the project.")
        val boundedPatch = WorkspacePath.resolve(root, patch.toString())
            ?: return blocked("Approve Repair", "Blocked: the candidate patch must stay inside the project.")
        val boundedChecks = WorkspacePath.resolve(root, checks.toString())
            ?: return blocked("Approve Repair", "Blocked: the checks file must stay inside the project.")
        if (!Files.isRegularFile(boundedScope) || !Files.isRegularFile(boundedPatch) || !Files.isRegularFile(boundedChecks)) {
            return blocked("Approve Repair", "Blocked: scope, patch, and checks must be existing regular files.")
        }
        if (!Regex("[a-f0-9]{64}").matches(checksSha256)) {
            return blocked("Approve Repair", "Blocked: the reviewed checks hash is malformed.")
        }
        val currentChecksSha256 = runCatching {
            if (Files.size(boundedChecks) !in 2..1_000_000) return blocked("Approve Repair", "Blocked: checks must remain within the 1 MB review limit.")
            val bytes = Files.newInputStream(boundedChecks).use { it.readNBytes(1_000_001) }
            if (bytes.size !in 2..1_000_000) return blocked("Approve Repair", "Blocked: checks changed or exceed the 1 MB review limit.")
            java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        }.getOrNull()
        if (currentChecksSha256 != checksSha256) return blocked("Approve Repair", "Blocked: checks changed after review; reopen and approve the current checks file.")
        if (!Regex("[a-f0-9]{64}").matches(candidateSha256)) {
            return blocked("Approve Repair", "Blocked: the candidate hash is malformed.")
        }
        val expiry = runCatching { java.time.OffsetDateTime.parse(expiresAt).toInstant() }.getOrNull()
            ?: return blocked("Approve Repair", "Blocked: expiry must be ISO-8601 with a timezone.")
        if (!expiry.isAfter(java.time.Instant.now())) {
            return blocked("Approve Repair", "Blocked: approval expiry must be in the future.")
        }
        if (approvedBy.isBlank() || containerImage.isBlank() || !Regex("[a-f0-9]{64}").matches(containerDigest)) {
            return blocked("Approve Repair", "Blocked: operator, image, and SHA-256 image digest are required.")
        }
        val confirmation = "APPROVE REPAIR $candidateSha256"
        return execute(project, "Approve Repair", FactoryLineCommands.repairApprove(
            root, boundedScope, boundedPatch, approvedBy, confirmation, expiresAt,
            containerImage, containerDigest, boundedChecks, checksSha256,
        ))
    }

    fun repairRun(project: Project, approval: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return blocked("Run Approved Repair", "Blocked: the project has no local workspace path.")
        val boundedApproval = WorkspacePath.resolve(root, approval.toString())
            ?: return blocked("Run Approved Repair", "Blocked: the approval packet must stay inside the project.")
        if (!Files.isRegularFile(boundedApproval)) {
            return blocked("Run Approved Repair", "Blocked: approval packet is not an existing regular file.")
        }
        return execute(project, "Run Approved Repair", FactoryLineCommands.repairRun(root, boundedApproval), FactoryLineIds.REPAIR_RUN_TIMEOUT_MS)
    }

    fun repairRevoke(project: Project, approvalSha256: String, requestedBy: String, reason: String): CommandResult =
        repairApprovalAction(project, "Revoke Repair Approval", approvalSha256, requestedBy, reason, false)

    fun repairStop(project: Project, approvalSha256: String, requestedBy: String, reason: String): CommandResult =
        repairApprovalAction(project, "Stop Repair Attempt", approvalSha256, requestedBy, reason, true)

    private fun repairApprovalAction(
        project: Project,
        title: String,
        approvalSha256: String,
        requestedBy: String,
        reason: String,
        stop: Boolean,
    ): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return blocked(title, "Blocked: the project has no local workspace path.")
        if (!Regex("[a-f0-9]{64}").matches(approvalSha256) || requestedBy.isBlank() || reason.isBlank()) {
            return blocked(title, "Blocked: approval hash, operator, and reason are required.")
        }
        val args = if (stop) FactoryLineCommands.repairStop(root, approvalSha256, requestedBy, reason)
            else FactoryLineCommands.repairRevoke(root, approvalSha256, requestedBy, reason)
        return execute(project, title, args)
    }

    private fun blocked(title: String, message: String) = CommandResult(title, emptyList(), null, false, message)

    fun captureIntentLedger(
        project: Project,
        changeList: String,
        changedPaths: List<String>,
        confirmedBy: String,
        promise: String,
        nonGoal: String,
        failureCase: String,
        confirmation: String,
    ): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Capture Intent Ledger", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        if (changedPaths.isEmpty()) {
            return CommandResult("Capture Intent Ledger", emptyList(), null, false, "Blocked: a Change List must contain at least one project file.")
        }
        return execute(project, "Capture Intent Ledger", FactoryLineCommands.intentCapture(
            root, changeList, changedPaths, confirmedBy, promise, nonGoal, failureCase, confirmation,
        ))
    }

    fun inspectIntentLedger(project: Project, changeList: String, changedPaths: List<String>): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect Intent Ledger", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Inspect Intent Ledger", FactoryLineCommands.intentInspect(root, changeList, changedPaths))
    }

    fun judgmentStatus(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect Engineering Judgment", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Inspect Engineering Judgment", FactoryLineCommands.judgmentStatus(root))
    }

    fun judgmentSafetyCase(project: Project, changedPaths: List<String>): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect Judgment Safety Case", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        if (changedPaths.isEmpty()) {
            return CommandResult("Inspect Judgment Safety Case", emptyList(), null, false, "Blocked: a Change List must contain at least one project file.")
        }
        val profile = root.resolve(".factory/judgment/change-profile.json").takeIf { Files.isRegularFile(it) }
        return execute(project, "Inspect Judgment Safety Case", FactoryLineCommands.judgmentSafetyCase(root, changedPaths, profile))
    }

    fun run(project: Project, operation: FactoryLineOperation, feature: String): CommandResult {
        if (!FeatureName.isValid(feature)) {
            return CommandResult(operation.title, emptyList(), null, false, "Blocked: feature names use letters, digits, hyphens, and underscores only.")
        }
        return execute(project, operation.title, operation.arguments + feature + rootArguments(project))
    }

    fun analyzeChangedProof(project: Project): CommandResult =
        execute(project, "Analyze Changed Proof", listOf("risk-diff") + rootArguments(project) + "--json")

    fun receiptStatus(project: Project, receipt: Path): CommandResult =
        execute(project, "Check Receipt Signature State", listOf("receipt", "status", receipt.toString()))

    fun meter(project: Project): CommandResult =
        execute(project, "Open Local Meter", listOf("meter") + rootArguments(project) + "--json")

    fun savings(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Open Paired Savings Report", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Open Paired Savings Report", FactoryLineCommands.savings(root))
    }

    fun mcpInstall(project: Project, client: String): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Install Proof Adapter", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Install ${client.replaceFirstChar { it.uppercase() }} Proof Adapter", FactoryLineCommands.mcpInstall(root, client))
    }

    fun junieStatus(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Junie status", emptyList(), null, false, "Open a local project first.")
        return execute(project, "Junie status", FactoryLineCommands.junieStatus(root))
    }

    fun junieTaxonomy(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect Junie Taxonomy", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Inspect Junie Taxonomy", FactoryLineCommands.junieTaxonomy(root))
    }

    fun junieInstallPack(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Install Junie FactoryLine Pack", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Install Junie FactoryLine Pack", FactoryLineCommands.junieInstallPack(root))
    }

    fun jetbrainsHandshake(
        project: Project,
        scope: Path,
        changedPaths: List<String>,
        analysisSarif: Path,
        analysisProvider: String,
        e2eReceipt: Path?,
    ): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Verify Agent + Analyzer", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedScope = WorkspacePath.resolve(root, scope.toString())
            ?: return CommandResult("Verify Agent + Analyzer", emptyList(), null, false, "Blocked: the scope packet must stay inside the project.")
        val boundedSarif = WorkspacePath.resolve(root, analysisSarif.toString())
            ?: return CommandResult("Verify Agent + Analyzer", emptyList(), null, false, "Blocked: the SARIF report must stay inside the project.")
        val boundedE2e = e2eReceipt?.let { WorkspacePath.resolve(root, it.toString()) }
        if (e2eReceipt != null && boundedE2e == null) {
            return CommandResult("Verify Agent + Analyzer", emptyList(), null, false, "Blocked: the E2E receipt must stay inside the project.")
        }
        return execute(project, "Verify Agent + Analyzer", FactoryLineCommands.jetbrainsHandshake(
            root, boundedScope, changedPaths, boundedSarif, analysisProvider, boundedE2e,
        ))
    }

    fun saasStatus(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect SaaS Reality", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Inspect SaaS Reality", FactoryLineCommands.saasStatus(root))
    }

    fun appforgeStatus(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect AppForge Mission Control", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Inspect AppForge Mission Control", FactoryLineCommands.appforgeStatus(root))
    }

    fun oracleFirewallStatus(project: Project): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Inspect Oracle Firewall", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, "Inspect Oracle Firewall", FactoryLineCommands.oracleFirewallStatus(root))
    }

    fun saasVerify(project: Project, contract: Path, evidence: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Verify SaaS Journey", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        val boundedContract = WorkspacePath.resolve(root, contract.toString())
            ?: return CommandResult("Verify SaaS Journey", emptyList(), null, false, "Blocked: the promise contract must stay inside the project.")
        val boundedEvidence = WorkspacePath.resolve(root, evidence.toString())
            ?: return CommandResult("Verify SaaS Journey", emptyList(), null, false, "Blocked: the observed evidence must stay inside the project.")
        if (!Files.isRegularFile(boundedContract) || !Files.isRegularFile(boundedEvidence)) {
            return CommandResult("Verify SaaS Journey", emptyList(), null, false, "Blocked: choose existing contract and evidence JSON files.")
        }
        val out = root.resolve(".factory/saas-proof/latest.json")
        return execute(project, "Verify SaaS Journey", FactoryLineCommands.saasVerify(root, boundedContract, boundedEvidence, out))
    }

    fun runMissionGraph(project: Project, operation: MissionGraphOperation, mission: Path): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult(operation.label, emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(project, operation.label, FactoryLineCommands.missionGraph(operation, mission, root))
    }

    fun runMissionEvent(
        project: Project,
        mission: Path,
        event: String,
        actor: String,
        role: String,
        idempotencyKey: String,
        receipt: Path,
        payload: Path?
    ): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Record guarded event", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(
            project,
            "Record guarded event",
            FactoryLineCommands.missionEvent(mission, root, event, actor, role, idempotencyKey, receipt, payload),
        )
    }

    fun routeProvider(
        project: Project,
        policy: Path,
        mission: Path,
        risk: String,
        preferredProvider: String?,
        preferredModel: String?
    ): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult("Route BYOK provider", emptyList(), null, false, "Blocked: the project has no local workspace path.")
        return execute(
            project,
            "Route BYOK provider",
            FactoryLineCommands.providerRoute(policy, mission, root, risk, preferredProvider, preferredModel),
        )
    }

    fun startStudio(
        project: Project,
        onStarted: (String) -> Unit,
        onFailure: (String) -> Unit,
        onStopped: () -> Unit = {},
    ) {
        val application = ApplicationManager.getApplication()
        val failureReported = AtomicBoolean(false)
        application.executeOnPooledThread {
            try {
                check(!project.isDisposed) { "The project is already closed." }
                val root = project.basePath?.let(Path::of)
                    ?: throw IllegalStateException("The project has no local workspace path.")
                val executable = FactoryLineSettings.instance().executable()
                val arguments = listOf("studio", "--root", root.toString(), "--port", "0", "--no-browser")
                val commandLine = GeneralCommandLine(executable)
                    .withParameters(arguments)
                    .withWorkDirectory(root.toFile())
                val handler = withPreparedExternalRead {
                    check(!project.isDisposed) { "The project closed while preparing saved files." }
                    OSProcessHandler(commandLine)
                }
                val output = StringBuilder()
                val completed = AtomicBoolean(false)
                val timeout = AppExecutorUtil.getAppScheduledExecutorService().schedule({
                    if (completed.compareAndSet(false, true)) {
                        handler.destroyProcess()
                        ApplicationManager.getApplication().invokeLater {
                            if (failureReported.compareAndSet(false, true)) {
                                onFailure("Factory Studio did not report a loopback URL within 15 seconds.")
                            }
                        }
                    }
                }, 15, TimeUnit.SECONDS)
                try {
                    handler.addProcessListener(object : ProcessListener {
                        override fun onTextAvailable(event: ProcessEvent, outputType: Key<*>) {
                            if (output.length < FactoryLineIds.OUTPUT_LIMIT) {
                                output.append(event.text.take(FactoryLineIds.OUTPUT_LIMIT - output.length))
                            }
                            val url = StudioUrl.find(output.toString())
                            if (url != null && completed.compareAndSet(false, true)) {
                                timeout.cancel(false)
                                ApplicationManager.getApplication().invokeLater {
                                    if (!failureReported.get()) onStarted(url)
                                }
                            }
                        }

                        override fun processTerminated(event: ProcessEvent) {
                            ApplicationManager.getApplication().invokeLater(onStopped)
                            if (completed.compareAndSet(false, true)) {
                                timeout.cancel(false)
                                ApplicationManager.getApplication().invokeLater {
                                    if (failureReported.compareAndSet(false, true)) {
                                        onFailure("Factory Studio exited before reporting a loopback URL (code ${event.exitCode}).")
                                    }
                                }
                            }
                        }
                    })
                    Disposer.register(project) { if (!handler.isProcessTerminated) handler.destroyProcess() }
                    handler.startNotify()
                } catch (error: Exception) {
                    completed.set(true)
                    timeout.cancel(false)
                    try {
                        try {
                            handler.destroyProcess()
                        } finally {
                            // Handler destruction is deferred until startNotify; registration may have failed first.
                            handler.process.destroyForcibly()
                        }
                    } catch (cleanupError: Exception) {
                        error.addSuppressed(cleanupError)
                    }
                    throw error
                }
            } catch (error: Exception) {
                if (failureReported.compareAndSet(false, true)) {
                    application.invokeLater {
                        onFailure("Failed to start Factory Studio: ${error.message}")
                    }
                }
            }
        }
    }

    internal fun <T> withPreparedExternalRead(
        baseline: Int = ApplicationInfo.getInstance().build.baselineVersion,
        fileSystem: Any = ManagingFS.getInstance(),
        onDispatchThread: Boolean = ApplicationManager.getApplication().isDispatchThread,
        underReadAction: Boolean = ApplicationManager.getApplication().isReadAccessAllowed,
        underWriteAction: Boolean = ApplicationManager.getApplication().isWriteAccessAllowed,
        read: () -> T,
    ): T {
        check(!onDispatchThread && !underReadAction && !underWriteAction) {
            "Blocked: external reads require a background thread outside read/write actions."
        }
        // Keep the 252 SDK: this documented API was introduced after that baseline.
        val api = if (fileSystem is ManagingFS) ManagingFS::class.java else fileSystem.javaClass
        val flush = try {
            api.getMethod("flushPendingUpdates")
        } catch (missing: NoSuchMethodException) {
            check(baseline in 252..261) {
                "Blocked: this IDE must provide ManagingFS.flushPendingUpdates()."
            }
            null
        }
        if (flush != null) {
            check(flush.returnType == Void.TYPE && !Modifier.isStatic(flush.modifiers)) {
                "Blocked: ManagingFS.flushPendingUpdates() has an incompatible signature."
            }
            try {
                flush.invoke(fileSystem)
            } catch (error: InvocationTargetException) {
                throw error.targetException
            }
        }
        return read()
    }

    private fun rootArguments(project: Project): List<String> {
        val root = project.basePath?.let(Path::of) ?: return emptyList()
        return listOf("--root", root.toString())
    }

    private fun execute(project: Project, title: String, arguments: List<String>, timeoutMs: Int = FactoryLineIds.TIMEOUT_MS): CommandResult {
        val root = project.basePath?.let(Path::of)
            ?: return CommandResult(title, emptyList(), null, false, "Blocked: the project has no local workspace path.")
        if (arguments.isEmpty() || (arguments.contains("--root") && arguments.last() == "--root")) {
            return CommandResult(title, emptyList(), null, false, "Blocked: the project has no local workspace path.")
        }
        val executable = FactoryLineSettings.instance().executable()
        val commandLine = GeneralCommandLine(executable)
            .withParameters(arguments)
            .withEnvironment("FACTORY_LIVE_HOST", "jetbrains")
            .withWorkDirectory(root.toFile())
        return try {
            val output = withPreparedExternalRead {
                withCheckSlot { concurrent ->
                    CapturingProcessHandler(budgetedCommand(project, commandLine, concurrent)).runProcess(timeoutMs)
                }
            }
            val combined = OutputRedactor.redact((output.stdout + output.stderr).take(FactoryLineIds.OUTPUT_LIMIT))
            CommandResult(title, listOf(executable) + arguments, output.exitCode, output.isTimeout, combined)
        } catch (error: Exception) {
            CommandResult(title, listOf(executable) + arguments, null, false, "Failed to start FactoryLine: ${error.message}")
        }
    }
}
