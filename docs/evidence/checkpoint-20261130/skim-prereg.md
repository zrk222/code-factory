# Haiku file-selection skim (written 2026-11-30 19:40 EST, before any skim ran)

Question: can a cheap Haiku pass over a compressed outline of the repository pick files so that the fixed file falls inside a 10,000-line review budget more often than the lexical ranking?

Outline: candidate files (same filter as before) ordered by the lexical score; at most 400 files; for each file its path, line count and up to 6 risk lines (lines matching the sink pattern, preferring those that also match the source pattern), each cut to 140 characters. No advisory, CWE, fix or rule output.
Haiku task: return up to 40 paths ranked by likelihood of containing an exploitable vulnerability.
Selection S_skim: Haiku's paths in order, then the lexical order, filling 10,000 lines (same greedy fill).
Baseline S_lex: lexical order filling 10,000 lines.
Stage 1 (tuning, 40 tuning cases): exploratory; prompt may be adjusted once.
Stage 2 (confirmation, the 50-case check cohort, prompt frozen): success if S_skim covers the fixed file in at least 5 more cases than S_lex (lexical: 24/50).
Cost reported as outline tokens per case.
