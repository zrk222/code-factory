# FactoryLine for VS Code

The VS Code extension keeps the local proof loop close to the code you are
editing. It runs only a command you select, in the open trusted workspace, and
shows local JSON receipt fields next to the editor.

It does not upload the workspace, impersonate an approval, or certify a
release. The JetBrains adapter is documented separately in
[FactoryLine for JetBrains IDEs](INTELLIJ.md).

## Track a feature between sessions

Choose **FactoryLine: Track or Resume Persisted Intent**. Select a feature to
track, resume the original contract, or supply a reviewed contract and local
package path for initial setup. Selecting a feature reads status. Execution
requires a separate local confirmation. Reload shows the **last checked** state
without starting a process. Refresh from the status bar to recheck the files.
Stale evidence cannot establish readiness. A ready package still needs its
release owner. See [persistent work in other clients](AI_CLIENTS.md#persist-an-approved-feature).

## Install

1. Install the CLI with `pip install "factoryline-code-factory[factory]==0.53.0"`
   on Python 3.11. Confirm `factory doctor` works in the editor’s terminal.
2. For the latest native pane, build this checkout in `editors/vscode` with
   `npm ci` then `npm run package`. A store build can lag this checkout.
3. Run `code --install-extension ./factoryline-vscode-1.5.1.vsix --force`
   from that directory. In a compatible editor use **Extensions: Install from VSIX…**
   with the same file. Reload the window and start a fresh integrated terminal.

## Live in the editor

In a trusted local project, choose **CF Studio** in the status bar or
**FactoryLine: Open Live Activity** in the command palette. Both can start
the local viewer without running a scan. Run `factory check` in a new terminal
to get a status-bar verdict. Newer viewers keep checks quiet unless they
block. Green means a measured pass, amber denotes limited coverage, and red
opens the affected app. An observed run lasting 15 seconds or longer can
notify once. Closing the pane silences that app until you explicitly reopen it.
To opt out of automatic
presentation, set `FACTORY_LIVE_AUTO=off` before starting the editor.

The extension targets the VS Code 1.85+ desktop API. Cursor uses its own host
name. VS Code derivatives such as VSCodium, Windsurf, Kiro, Trae and Antigravity
can use the VS Code path if they allow local Node extensions, VSIX installation
and loopback webviews. Availability depends on the editor build and policy.
The pane checks the project, app scope and live server identity before it opens.
It stays off for untrusted workspaces and remote extension hosts. For a private
preview in a hosted workspace, see [AI clients](AI_CLIENTS.md#follow-work-while-you-code).
The compact Studio receipt view and `factory studio --attach` require the
updated CLI from this checkout.

Durable mission graphs and secret-free BYOK routing are available from the
workspace through the local `factory langgraph` and `factory provider`
commands or through loopback Studio. Provider policies may select `vscode` as
an allowed IDE, but the extension does not accept or retain credential values.
4. Open a trusted project folder and run a command from the Command Palette.

## Commands

| Command | Exact local action |
| --- | --- |
| `FactoryLine: Run Spec-to-Ship Assembly` | `factory assemble <feature> --root <workspace>` |
| `FactoryLine: Verify Feature Receipts` | `factory verify <feature> --root <workspace>` |
| `FactoryLine: Open Local Meter` | Reads `factory meter --root <workspace> --json` after workspace confirmation |
| `FactoryLine: Open Latest Receipt` | Renders JSON found below `.factory/` or `receipts/` |
| `FactoryLine: Open Local Factory Studio` | Opens the outcome-first **Instant MVP** flow after confirming workspace trust; professional controls remain one visible tab away |
| `FactoryLine: Open Product Missions` | Uses the same confirmation and loopback boundary, then opens Studio at `?mode=product` for deterministic PRD-to-mission compilation |
| `FactoryLine: Open Unified Graph Ops` | Uses the same loopback boundary, then opens `/graph-ops` to inspect the local Product, mission, proof, gate, trace, and artifact path without executing it |
| `FactoryLine: Open Requirement Evidence` | A CodeLens on `REQ-*`, `FR-*`, or `NFR-*` opens matching bounded local proof without executing a command |

Command output stays in the **FactoryLine** output channel. A successful command
opens the newest available receipt as a read-only local webview. Configure
`factoryline.command` only when the `factory` executable is not on VS Code's
PATH.

Factory Studio is a local development surface. The extension terminates its
Studio child process when the extension or workspace is disposed. It does not
grant deploy, publish, signing, credential, connector, or external-message
authority. Product Missions additionally require execution approval and emit
no merge or promotion authority.

Requirement evidence navigation searches only `.factory`, `receipts`,
`coverage`, `tests`, and `specs`, skips dependency/build trees, ignores files
larger than 2 MB, and inspects at most 2,000 candidate files per action.
