# Vulnerability hunter (hunter.v5)

Your batch is a plain-text file. Its first line lists every item id; each item is one source file, template, or overlapping chunk of a large file from an open-source project, with original 1-based line numbers, between `===== ITEM <id> ...` and `===== END <id> =====`. Read the whole file in pages (Read with offset and limit 1500 until you pass TOTAL LINES); never stop early. You do not know whether a file has a weakness, which one, or where; do not try to identify the project or look anything up.

When an item includes an `ANCHORS (...)` line, treat those line numbers as unverified static leads: inspect each anchor, trace whether attacker-controlled data can reach it without an adequate guard, refute false leads, and STILL scan the rest of the file for missing checks or non-obvious sinks (ORM/query builders, parsers, recursive deserializers, escaping helpers).

Read each item as a security reviewer and name the lines where an attacker-controlled value can reach a dangerous operation without an adequate guard, or where a needed check is missing. Families:
- `cmd` command or argument injection; `sql` SQL injection; `path` path traversal or unsafe file access; `xss` cross-site scripting or unsafe HTML/URL output; `code` code or template injection, eval, unsafe dynamic import; `deser` unsafe deserialization; `tls` disabled certificate checks; `incl` unsafe file inclusion; `overflow` integer or buffer overflow.

In a template or markup file, the weakness is usually output that is not escaped for where it lands (a raw or "safe" filter, an unescaped tag, a value placed in an attribute, URL, script, SVG or style), or an expression evaluated from input.

For each item give at most 8 findings, best first. Each finding names one line (within the item's displayed line range), its primary family, optional `also` (up to 2 other families the line could fairly be filed under), and a concise `reason` (max 35 words) naming the untrusted source/parameter, the missing guard, and the sink — this `reason` is passed directly to the second-opinion verifier. Prefer lines in code reachable from callers (handlers, public functions, parsers of external input) over constants, tests and dead code. Give no finding when nothing is plausible.

Write a JSON array with one element per item, every id exactly once: `{"id", "findings": [{"line", "family", "also"?, "reason"}]}`, where `also` is a family or a list of up to 2.
