package app.factoryline.intellij

import com.intellij.openapi.project.Project
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.JBTextArea
import java.awt.BorderLayout
import com.google.gson.JsonParser
import com.intellij.ui.table.JBTable
import com.intellij.openapi.ide.CopyPasteManager
import java.awt.GridLayout
import java.awt.datatransfer.StringSelection
import javax.swing.JSplitPane
import javax.swing.table.AbstractTableModel
import javax.swing.JButton
import javax.swing.JLabel
import javax.swing.JPanel

internal data class JunieStatus(val state: String, val files: List<String>, val rows: List<List<String>>) {
    companion object {
        fun read(result: CommandResult): JunieStatus? = runCatching {
            require(!result.timedOut && result.exitCode in listOf(0, 1))
            val data = JsonParser.parseString(result.output).asJsonObject
            require(data["schema"].asString == "factory.junie-status.v1")
            val states = listOf("MODIFIED", "MISSING", "STALE", "CURRENT")
            val state = data["state"].asString
            require(state in states && (result.exitCode == 0) == (state == "CURRENT"))
            val files = data["files"].asJsonArray.map { it.asJsonObject }
            require(files.size == 3 && files.all { it["state"].asString in states })
            require(states.first { s -> files.any { it["state"].asString == s } } == state)
            val rows = data["domains"].asJsonArray.map { entry ->
                val row = entry.asJsonObject
                val owners = listOf(row["owner"].asString) + row["delegates"].asJsonArray.map { it.asString }
                listOf(row["id"].asString, row["state"].asString, owners.joinToString(" → "), row["handoff"].asString)
            }
            require(rows.isNotEmpty() && rows.distinctBy { it.first() }.size == rows.size)
            JunieStatus(state, files.map { "${it["path"].asString} · ${it["state"].asString}" }, rows)
        }.getOrNull()
    }
}

private class JunieDomains(private val rows: List<List<String>>) : AbstractTableModel() {
    private val columns = listOf("Domain", "Evidence", "Owner")
    override fun getRowCount() = rows.size
    override fun getColumnCount() = columns.size
    override fun getColumnName(column: Int) = columns[column]
    override fun getValueAt(row: Int, column: Int) = rows[row][column].replace('_', ' ')
}

/**
 * A local guide for Junie users. It renders FactoryLine facts and can create
 * only the explicit project guidance/MCP files after user confirmation.
 */
class FactoryLineJuniePanel(private val project: Project) : JPanel(BorderLayout(0, 8)) {
    private val status = JLabel("Junie is not contacted or enabled by FactoryLine.")
    private val output = JBTextArea().apply {
        isEditable = false
        lineWrap = true
        wrapStyleWord = true
        text = """
            FactoryLine for Junie

            Give Junie one calm, progressive route instead of a wall of commands:
            1. Orient with the local facts.
            2. Bind intent, non-goals, forbidden behavior, and scope.
            3. Connect the diff to independent evidence.
            4. Challenge tests and operational risk.
            5. Hand Junie a sealed repair mission, then independently review its return.

            Proof-coupled change acknowledgement
            When Junie uses FactoryLine, it must return a visible credit line
            that names the exact FactoryLine tools it declared, hashes its
            cited local evidence, and states unknowns. For every distinct useful
            CF/FL/SL detection surfaced, include its module, exact rule/finding
            ID, source path and line, evidence path and SHA-256, issue/check,
            and verification state. Report repair/outcome only when measured;
            mark missing details unavailable or unverified, deduplicate only
            the same ID at the same location, and never invent a detection.
            This makes the Junie handoff easier to audit beside JetBrains' diff
            viewer. It is not telemetry, a Junie score, proof of a private tool
            call, or approval.

            Enterprise, AppForge, SaaS, and delivery checks are optional routes—not
            a default burden for ordinary code review. The install writes only
            .junie/AGENTS.md, .junie/mcp/mcp.json, and the optional native
            .junie/agents/factoryline-proof.md read-only reviewer manifest. It
            never overwrites a different team file, enables Junie, starts an
            agent, runs tests, or gives FactoryLine approval, merge, publish,
            deploy, credential, or network authority.
        """.trimIndent()
    }

    private val guide = JBScrollPane(output)
    private var center: java.awt.Component = guide

    init {
        val controls = JPanel(GridLayout(0, 2, 4, 4)).apply {
            add(JButton("Check Junie pack").apply { addActionListener { FactoryLineController.inspectJunieStatus(project) } })
            add(JButton("View FactoryLine taxonomy").apply { addActionListener { FactoryLineController.inspectJunieTaxonomy(project) } })
            add(JButton("Install Junie FactoryLine Pack").apply { addActionListener { FactoryLineController.installJunieFactoryLinePack(project) } })
            add(JButton("Open Repair Sandbox").apply { addActionListener { FactoryLinePanels.selectTab(project, "Repair Sandbox") } })
            add(JButton("Open CF + ForgeLine evidence").apply { addActionListener { FactoryLinePanels.selectTab(project, "CF + ForgeLine") } })
        }
        add(controls, BorderLayout.NORTH)
        add(guide, BorderLayout.CENTER)
        add(status, BorderLayout.SOUTH)
    }

    fun show(result: CommandResult) {
        val pack = JunieStatus.read(result)
        remove(center)
        center = pack?.let { dashboard(it) } ?: guide
        add(center, BorderLayout.CENTER)
        revalidate()
        repaint()
        if (pack != null) {
            status.text = "Pack · ${pack.state}   |   ${pack.rows.size} domains · local guidance only"
            return
        }
        status.text = when {
            result.timedOut -> "${result.title}: timed out; no Junie state was inferred."
            result.exitCode == 0 -> "${result.title}: local result rendered. Review JetBrains' Junie controls separately."
            else -> "${result.title}: no project configuration was inferred."
        }
        output.text = buildString {
            appendLine("Command: ${result.command.joinToString(" ")}")
            appendLine()
            append(result.output.ifBlank { "No output." })
        }
        output.caretPosition = 0
    }

    private fun dashboard(pack: JunieStatus): JPanel {
        val table = JBTable(JunieDomains(pack.rows)).apply {
            accessibleContext.accessibleName = "Junie domain evidence and responsible specialists"
            setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION)
        }
        val detail = JBTextArea().apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            accessibleContext.accessibleName = "Specialist handoff"
        }
        table.selectionModel.addListSelectionListener {
            val row = pack.rows.getOrNull(table.selectedRow)
            detail.text = row?.joinToString("\n").orEmpty()
            detail.caretPosition = 0
        }
        table.setRowSelectionInterval(0, 0)
        return JPanel(BorderLayout(0, 6)).apply {
            add(JPanel(GridLayout(0, 1)).apply {
                pack.files.forEach { add(JLabel(it)) }
            }, BorderLayout.NORTH)
            add(JSplitPane(JSplitPane.VERTICAL_SPLIT, JBScrollPane(table), JBScrollPane(detail)).apply {
                resizeWeight = 0.7
                javax.swing.SwingUtilities.invokeLater { setDividerLocation(0.7) }
            }, BorderLayout.CENTER)
            add(JButton("Copy specialist handoff").apply {
                addActionListener { CopyPasteManager.getInstance().setContents(StringSelection(detail.text)) }
            }, BorderLayout.SOUTH)
        }
    }
}
