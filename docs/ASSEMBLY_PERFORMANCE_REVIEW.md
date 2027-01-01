# Assembly efficiency: shared observations, unchanged gates

## Local performance evidence, December 12

[Raw Windows trials](evidence/scan-benchmark-20261212.json) cover synthetic
Python corpora of 8, 80 and 200 files. The median cold times were 2.687,
9.536 and 32.19 seconds on a busy host. All outputs repeated byte for byte.
The 8 and 200 file trials had unstable timing. Each group has only three
samples, so the reported p95 and p99 describe sample maxima. Static coverage
included every generated file. The overall result remains INCOMPLETE because
the run requests only static checks.

To reproduce, use an unused directory and repeat with 80 and 200 files.

```sh
node scripts/scan_benchmark.mjs prices8 result8.json --generate 8 --runs 3 --workers 1
```

Automatic pools read CPU affinity, memory headroom and, when two recent
samples are available, CPU pressure. They do not sleep to collect samples.
An explicit worker setting overrides automatic CPU pressure adjustment.
Large receipt inventories group up to 16 reads per task and keep at most
two tasks queued per worker. Dependency waves retain individual tasks.

A four-thread scheduling microbenchmark reduced median traced Python peak
allocations from 16,604,241 to 541,600 bytes. It compared identical ordered
results for 10,000 trivial calls. The timing excludes I/O and file validation.
Use the cold trials to evaluate scan time separately.

## CI timing balance

The two macOS shards now use seed 35, the two secondary Ubuntu shards use
27 and the four Windows shards use 99. Primary coverage keeps seed 87.
The shard counts, test selection, worker counts and timeouts stay unchanged.

Replay used the 28 individual shard reports from GitHub Actions runs
48937196384 and 48938217349. For each platform, we minimized the worst and
mean relative imbalance across the 500 slowest tests per profile using
seeds 1 through 150, excluding 87. Replaying all 17,345 test IDs per profile
reproduced every original assignment. The largest sum of historical test
durations per profile fell by 0.7 to 20.8 percent in this replay.
Parallel execution and queue delays mean these are workload estimates.
Measure elapsed time on subsequent hosted runs.

macOS runner supply is the limit, not test time. On 2026-12-22 the queue held
16 waiting macOS jobs with one running, and the last four finished `main`
runs had failed because GitHub cancelled a macOS job that no runner picked up.
Two shards ask for half as many runners as four and run the same tests.

`ci-runner-retry.yml` retries a failed run when every failure traces to a job
that never started. It allows three attempts in all and skips a branch that has
a newer commit. It never retries after a job that started has failed.

## Delivered slice

Graph Ops previously loaded four evidence projections and loaded them again
through Mission Control. It now passes the request-local Mission observations
to the graph renderers. The human and agent control planes consume the same
observations. There is no persistent cache and no bypass of gate verification.
Oracle contract rendering still verifies the contract independently.

The paired regression test executes both paths and requires identical graph
output. It measures eight versus four direct calls to the four shared readers.
This is a call-count reduction, not a claim of 50% faster overall execution.
Freshness tests insert invalid evidence between requests and require the next
request to block. Explicit empty observations do not accidentally trigger rereads.

## Diagnose before optimizing

```console
factory mission-control profile --root . --json
```

This read-only command returns five named reader spans, canonical SHA-256
fingerprints, an aggregate evidence identity and zero action authority. It omits
raw evidence bodies. Timings are separate from evidence identity and include
reader execution only, not interpreter startup or all six modules' runtimes.
Hashes are integrity identifiers, not signatures or proof of truthful inputs.
Neither profiling nor projection sharing provides an atomic filesystem snapshot.
Execution gates must verify their own current inputs.

## Six-piece assembly review scope

| Piece | Existing role | Optimization boundary |
|---|---|---|
| SpecLine | Intent, spec and task contract | Never reuse approval after a contract change. |
| ForgeLine | Ordered execution and behavioral gates | Preserve dependency order; only independent read-only work is a parallelization candidate. |
| HSF | Deterministic compilation | Reuse only through existing exact-input proof verification. |
| Prestige | Design verification when UI is in scope | Do not run irrelevant UI gates; absence of UI evidence is not design approval. |
| FactoryLine | Orchestration, graph and human/agent control | Shared request-local reads and bounded profiling delivered here. |
| AppForge | Mobile evidence when mobile work is in scope | Remains conditional, not the default center of every assembly. |

These are reviewed operating boundaries, not measured performance improvements
in the other five components. Native IDE responsiveness, large populated receipt
stores, subprocess startup, end-to-end gate duration, and concurrent filesystem
writes still require workload-specific measurement. Deep Defect Mesh, its repair
comparisons and comprehensive finding lineage remain a separate pending slice;
their design documents are not evidence of delivered implementation.

## Verification boundaries

The focused four-file test command passed 42 tests. Forge architecture, scoped
review, QA and smoke passed. The scaffold challenge failed at import, so it
proves scaffold rejection, not that every semantic mutation is detected; the
paired behavioral tests independently exercise read counts and fresh blockers.
The CLI's architecture gate labels its operator approval as human; it was
invoked by the assistant under the user's implementation request, not a
separate independent human review or release approval.

The whole-file SpecLine drift scanner reported pre-existing CLI/graph numeric
literals against this narrow spec, including the `8` in UTF-8. Its failure must
not be represented as an assembly-wide clean audit. The focused new-module
audit and regression suite are the appropriate evidence for this slice.

Historical slice-specific local regression receipt (2026-09-03, Windows/Python 3.11; superseded by the release gate):
`python -m pytest -q` returned **1125 passed, 3 skipped in 171.22s**.
`python -m compileall -q` passed for all three changed Python modules.
`specline audit` on the Mission Control module passed all four functions.
No remote publication, native IDE benchmark, or production speed claim follows
from these local results.

The final 0.46.2 release-gate regression later reported **1324 passed, 3 skipped**; that broader result does not rewrite this earlier slice receipt.
