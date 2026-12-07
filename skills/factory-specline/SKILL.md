---
name: factory-specline
description: Review intent and export approved decision examples through SpecLine in the selected Code Factory worktree.
---

Use the T3 thread worktree. Run `specline strict FEATURE --root .` and show the
specific intent gaps before offering a handoff. Have the user review the spec
through the normal gate. For a gated decision spec with reviewed Examples,
run `specline handoff FEATURE --root . --goldens` and carry the output into
Assembly or ForgeLine. Open the verified evidence and identify a failed step
by name when the gate blocks.
