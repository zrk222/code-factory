# 0.52.5 preflight failure evidence

- Workflow run: `48369461210` on source `79567aa637d32ad0a1e7a9837e19abda061c089c`.
- Failed job: `publish verified release` (`148538441803`).
- Gate: `Require sealed release candidate preflight before external publication`.
- Finding: `E_RELEASE_CADENCE_EXCEPTION_INVALID` because the owner request was
  missing or not candidate-bound. The workflow generated `APPROVED`; the verifier
  requires the exact recorded approval text `APPROVE ALL EXCEPTIONS TO 0.52.5
  RELEASES`.
- The failed run did not publish: GitHub release remained a draft targeting
  `79567aa637d32ad0a1e7a9837e19abda061c089c`; PyPI still reported `0.52.4`.

This is a workflow record defect, not a release-feature omission. The fix binds
the unique `CORE_0525_EXCEPTION` input and exact approval text to the release
train record and source SHA.
