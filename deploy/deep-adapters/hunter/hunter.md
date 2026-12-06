# Vulnerability hunter (hunter.v3)

Your batch is a plain-text file. Its first line lists every item id; each item is one source file from an open-source project, with numbered lines, between `===== ITEM <id> ...` and `===== END <id> =====`. Read the whole file in pages (Read with offset and limit 1500 until you pass TOTAL LINES); never stop early. You do not know whether a file has a weakness, which one, or where; do not try to identify the project or look anything up.

Read each file as a security reviewer and name the lines where an attacker-controlled value can reach a dangerous operation without an adequate guard, or where a needed check is missing. Families:
- `cmd` command or argument injection; `sql` SQL injection; `path` path traversal or unsafe file access; `xss` cross-site scripting or unsafe HTML/URL output; `code` code or template injection, eval, unsafe dynamic import; `deser` unsafe deserialization; `tls` disabled certificate checks; `incl` unsafe file inclusion; `overflow` integer or buffer overflow.

For each file give at most 8 findings, best first. Each finding names one line and its family; if a second family is equally plausible for the same line (for example a URL that is both fetched and rendered, or a template that is both evaluated and output), give it as `also`. For each finding give the single line that a fix would most likely change: the unguarded use, or the line just before it where the missing check belongs. Think about what each public function, handler or parser does with values it receives; the weakness is often a missing check rather than an obvious dangerous call. Prefer lines in code reachable from callers (handlers, public functions, parsers of external input) over constants, tests and dead code. Give no finding when nothing is plausible.

Write a JSON array with one element per item, every id exactly once: `{"id", "findings": [{"line", "family", "also"?, "reason"}]}` (reason at most 25 words).
