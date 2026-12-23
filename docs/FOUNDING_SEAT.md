# Founding seat

Anyone who installs Code Factory before metering starts can claim founding
status: one seat, free for twelve months from the claim date. It needs no
checkout, no account and no email. The offer page is
[founding.html](founding.html).

## Claim

```sh
python -m pip install factoryline-code-factory
factory commercial founding claim
```

```
Founding seat claimed.

  Seat        fnd-0472aa13f9940c7c879603c14b9f1c58
  Claimed     2026-12-23 (before metering starts on 2027-02-02)
  Free until  2027-12-23 (twelve months)
  Receipt     /home/you/.factoryline/founding-seat.json
```

The claim is one JSON file:

```json
{
  "schema": "factory.founding-seat.v1",
  "seat_id": "fnd-0472aa13f9940c7c879603c14b9f1c58",
  "claimed_at": "2026-12-23T09:06:39Z",
  "claim_deadline": "2027-02-02",
  "free_until": "2027-12-23",
  "policy_revision": "sha256:93567f89...",
  "package_version": "0.55.0",
  "claim_sha256": "69b1bc95..."
}
```

Every date and price in that receipt is read from the commercial policy that
shipped in the build you ran, so the claim can never quote a launch date the
package does not hold. The digest covers every other field, which makes an
edited receipt detectable rather than honoured.

## Read it back

```sh
factory commercial founding status     # ACTIVE, EXPIRED, MISSING, TAMPERED
factory commercial founding verify --json
```

`--seat-file PATH` reads or writes a claim somewhere else, and
`FACTORY_FOUNDING_SEAT` sets the default path. Both exist for shared machines
and for tests.

## What a later licence check can honour

The receipt is designed so a licence check can honour it without a server:

- the schema and `seat_id` identify the claim;
- `claimed_at` and `free_until` bound the free year;
- `policy_revision` records the terms the claim was made under;
- `claim_sha256` makes any later edit visible.

A check that finds an `ACTIVE` receipt can grant the free year. A check that
finds `TAMPERED`, `EXPIRED` or nothing at all should not. Wiring that into
`factory commercial entitlements` is a separate change: this build records and
verifies the claim, and does not change metering, pricing or the licence.

## Limits, stated plainly

- It is a local, self-asserted receipt, not a payment, invoice or licence key.
- It covers one person and does not transfer.
- It lives on the machine that claimed it; a licence check can honour it only
  where it finds the file.
- Claiming again never restarts the twelve months.
- After the claim deadline the command refuses instead of back-dating.
