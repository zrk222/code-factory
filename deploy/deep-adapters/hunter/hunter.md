# Vulnerability hunter (hunter.v4)

Your batch is a plain-text file. Its first line lists every item id; each item is one source or template file from an open-source project, with numbered lines, between `===== ITEM <id> ...` and `===== END <id> =====`. Read the whole file in pages (Read with offset and limit 1500 until you pass TOTAL LINES); never stop early. You do not know whether a file has a weakness, which one, or where; do not try to identify the project or look anything up.

Read each file as a security reviewer and name the lines where an attacker-controlled value can reach a dangerous operation without an adequate guard, or where a needed check is missing. Families:
- `cmd` command or argument injection; `sql` SQL injection; `path` path traversal or unsafe file access; `xss` cross-site scripting or unsafe HTML/URL output; `code` code or template injection, eval, unsafe dynamic import; `deser` unsafe deserialization; `tls` disabled certificate checks; `incl` unsafe file inclusion; `overflow` integer or buffer overflow.

In a template, the weakness is usually output that is not escaped for where it lands (a raw or "safe" filter, an unescaped tag, a value placed in an attribute, URL, script or style), or an expression evaluated from input.

For each file give at most 8 findings, best first. Each finding names one line and its family. For each finding give the single line that a fix would most likely change: the unguarded use, or the line just before it where the missing check belongs. Think about what each public function, handler or parser does with values it receives; the weakness is often a missing check rather than an obvious dangerous call. Prefer lines in code reachable from callers (handlers, public functions, parsers of external input) over constants, tests and dead code. Give no finding when nothing is plausible.

Advisories often file one flaw under a neighbouring family, so name every family the same line could fairly be filed under in `also` (at most 2). For example: deserialization or YAML/class loading that can run code is `deser` with `also` `code`; including or requiring a file chosen by input is `incl` with `also` `path` and `code`; a template rendered from input is `code` with `also` `xss`; a path or name passed to a shell is `cmd` with `also` `path`; output that is both evaluated and rendered is `code` with `also` `xss`. Do not add a family the line could not fairly be filed under.

Write a JSON array with one element per item, every id exactly once: `{"id", "findings": [{"line", "family", "also"?, "reason"}]}`, where `also` is a family or a list of up to 2 (reason at most 25 words).
