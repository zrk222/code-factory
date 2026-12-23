---
name: cf-audit
description: Audit changed files with Code Factory, read its findings, and open its side pane. Use after editing code, when Code Factory reports a finding, or when the user asks for a Code Factory check.
---

# Code Factory audit

## Check files

Call `factory.audit_file` with up to 25 workspace paths. For each finding, read:

- `new`: `true` means the last commit did not have it. Fix these first.
- `severity`: `error` blocks. `warning` and `note` need a look.
- `line` and `message`: where it is and what to do.

If `state` is not `audited`, the file was not checked. Say so.

## False positives

Tell the user which finding is wrong and why. Do not reword code only to hide it.
Code Factory asks about each finding once, then lets you finish.

## Wider checks

- `factory check` in a terminal checks the whole staged change and saves a receipt.
- `factory.next_action` gives the next step for the workspace.

## Pane

Call `factory.live_panel` to open the side pane. It shows the edited files, their
findings and the Optimize CPU button.

## CPU settings

- `factory doctor --optimize-cpu` previews the Windows CPU steps.
- `factory doctor --optimize-cpu --revert` restores the earlier power plan.

Change CPU settings only when the user asks.

## Turn off the stop gate

Set `FACTORY_AGY_GATE=off` before starting Antigravity. Findings still show, but
they no longer hold the agent.
