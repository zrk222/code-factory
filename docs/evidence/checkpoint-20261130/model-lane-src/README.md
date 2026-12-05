# Model-lane selector and review-input sources (pinned 2026-12-04)

The [immutable study source tree](https://github.com/zrk222/code-factory/tree/8ad191ccb731180d8bbc77f8f96e3c7b5c12d726/docs/evidence/checkpoint-20261130/model-lane-src) contains the exact study files. The `SHA256SUMS` paths and checksums refer to that tree, including its original README. The prompts are also preserved here. Paths inside the study scripts are relative to `report/realscope/`.

- `selector.py`: candidate files per ecosystem (`candidates`), plus the `SINK`, `SRC` and `PATHB` patterns.
- `seed/evaluate.py`: `score_lex` (lexical file score) and `pick` (whole-file budget fill).
- `skim/prompt.txt`: the Haiku outline-skim prompt. `review50/reviewer_prompt.txt`: the Sonnet review prompt (at most 5 findings).
- `sepoct/build.py`: fetches cases and writes outlines and in-scope rows. `sepoct/build_skim.py`: turns a skim result into the 10,000-line selection (skim ranking first, then lexical fill) and writes the review part.
- `cohortB/build_parts.py`: the same selection for cohort B; it writes `parts/SKIM{n}.json` (first pass) and `parts/REV{n}.json` (the same files in reversed order).
- `fresh4/build.py`: builds the fresh4 cases from the advisory pool.
- `fresh4/build_parts.py`: the review-input command for fresh4. Run `python3 fresh4/build_parts.py` from the study folder; it writes `parts/B{n}.json` (first 10,000 lines of the skim-then-lexical order), and, for repositories over 10,000 lines, `parts/X1{n}.json` and `parts/X2{n}.json` (the next two 10,000-line chunks), plus one prompt file per part.
- `fresh2_ctx_build.py`, `cohortB/ctx_build.py`: context packets for Haiku confirmation and labels (enclosing function plus up to 3 call sites).
- `cohortB/score.py`, `cohortB/misses.py`: gate scoring and the miss-stage record.

Selection rule, in every run: repositories with at most 10,000 in-scope lines review every file. Otherwise, files are taken in skim-then-lexical order; a whole file is taken if it fits the remaining budget, and filling stops when less than 50 lines remain.
