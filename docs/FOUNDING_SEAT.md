# Local founding registration

A founding registration records a date on this machine. It grants no paid
access, discount or licence. No account, payment or network connection is
required. The command leaves usage limits and entitlements unchanged.

## Record and inspect

```sh
factory commercial founding claim
factory commercial founding status
factory commercial founding verify --json
```

Run the commands with a build that includes the founding subcommand. New
registrations close at 00:00 UTC on the bundled commercial policy's
`prelaunch_free_until` date. The record expires at the same UTC time one
calendar year after creation, using February 28 for a leap-day registration.

The default file is `~/.factoryline/founding-seat.json`. Set
`FACTORY_FOUNDING_SEAT` or use `--seat-file PATH` to select another location.
A repeated claim leaves the existing file unchanged. Each path is independent.

## Interpret results

- `RECORDED` means the command created a local record. `CURRENT` means its dates,
  policy revision and checksum match this build.
- `MISSING` means the file is absent. `CLOSED` means new registration has ended.
- `EXPIRED` means the anniversary has arrived. `INVALID` covers unreadable,
  changed or incompatible records and storage errors.

Verification succeeds only for a current record. Status also returns success
when a record is missing or expired. Errors return exit code 2. Use `--json`
for structured output. The checksum detects accidental edits. Anyone who
controls the file can recreate it, so it cannot establish identity, prove
when a registration occurred or authorize an entitlement.
