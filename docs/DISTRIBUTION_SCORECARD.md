# Distribution and activation scorecard

## Measure a listing change

Record the publisher, live timestamp, version and public read-back before
starting a comparison. For JetBrains, compare Android Studio unique downloads
in matched 28-day windows, skipping the transition day and allowing at least
24 hours for processing. Keep other IDEs separate. Record search terms,
the product filter and the result cutoff. A missing top-20 result has no
known rank. Record release and holiday effects alongside the comparison.

For VS Code, track installs separately from updates and downloads. For Open
VSX, compare download deltas. Capture GitHub traffic before each 14-day
window expires. Keep GHCR pulls per image digest separate from Zenodo
downloads per archived version. Use the source tag and matching archive
when reproducing a result. Do not add any of these events to a user count.

In voluntary onboarding sessions, count a first review only when a developer
can identify a result or gap for a real change. Record separate counts for
setup, review and seven-day returns. Only include participants with seven
days of follow-up in the return denominator. Keep the free path available
and report team evaluations separately from paid orders. Record aggregate
counts only. Leave unavailable outcomes blank.

## Evidence

Use the [launch measurement procedure](RELEASE_CHANNELS.md#launch-measurement-procedure)
for dated provider snapshots. Keep those raw counters in the local launch
receipt with their observation time. Downloads, installs, stars, and clones
measure different kinds of activity and cannot be added into a user total.

`factory adoption status --root .` reports local sandbox milestones. Record
real-repository adoption separately when a user voluntarily shares a verified
project receipt. Public provider counters alone establish distribution, and
real-repository activation remains unmeasured here.
