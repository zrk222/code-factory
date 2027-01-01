# Spec: mobile-agent-assurance
Status: approved
SpecFactor-target: 0.75–2.5

## MUST — Functional core
### Description
Extend AppForge's release evidence to Android and connect LangGraph's live runtime to its existing replay and evidence chain.

### User roles
- Mobile maintainer verifying a candidate build.
- Agent maintainer qualifying graph changes from reproducible outcomes.

### Requirements (EARS)
- When `android_source_matches_contract` is true, Native Surface shall return `APPFORGE_NATIVE_SURFACE_READY`.
- If `android_manifest_or_source_is_unsafe` is true, Native Surface shall return `APPFORGE_NATIVE_SURFACE_BLOCKED`.
- When `mobile_tool_artifact_matches_candidate` is true, Mobile Evidence shall retain `VERIFIED_ARTIFACT_BINDING`.
- When `named_kotlin_assertion_fails_on_mutant` is true, First Proof shall return `CAUGHT`.
- When `observed_langgraph_transitions_match` is true, the replay verifier shall return `LANGGRAPH_RESUME_PARITY_VERIFIED`.
- When `observed_langgraph_transitions_differ` is true, the replay verifier shall return `LANGGRAPH_REPLAY_DIVERGENCE`.
- If `replay_evaluation_misses_a_required_invariant` is true, evaluation shall return `LANGGRAPH_EVALUATION_BLOCKED`.

- When `all_release_lanes_bind_the_candidate` is true, the dossier verifier shall return `APPFORGE_DOSSIER_VERIFIED`.
- When `a_ready_lane_regresses` is true, the dossier shall return `APPFORGE_DOSSIER_REVIEW_REQUIRED`.
- When `a_frozen_store_outcome_cohort_is_reconciled` is true, the evaluation shall return `APPFORGE_OUTCOMES_MEASURED`.

- When `approved_device_mutant_fails_the_named_assertion` is true, Device First Proof shall return `APPFORGE_DEVICE_FIRST_PROOF_CAUGHT`.
- If `initialized_mobile_candidate_uses_legacy_release_evidence` is true, Assembly shall return `RELEASE_CONTRACT_MOBILE_WORKFLOW_REQUIRED`.

- When `provider_results_match_pins` is true, Mobile Evidence shall return `APPFORGE_MOBILE_EVIDENCE_READY`.
- If `provider_results_are_missing_or_drifted` is true, Mobile Evidence shall return `APPFORGE_PROVIDER_RESULT_BLOCKED`.
- When `mission_delivery_evidence_matches_checkpoint` is true, T3 shall return `delivery_proof`.
- If `mission_delivery_evidence_is_stale` is true, T3 shall return `drifted`.
- When `signed_oracle_facts_replay_consistently` is true, HSF shall return `active`.
- If `required_oracle_evidence_is_unavailable` is true, HSF shall return `blocked`.

- When `completed_provider_export_paths_are_bound` is true, AppForge shall return `APPFORGE_PROVIDER_EXPORT_WRITTEN`.
- When `studio_delivery_is_requested` is true, Studio shall return `delivery_evidence`.
- When `mission_summary_is_requested` is true, T3 shall return `Release evidence`.
- When `isolated_shadow_matches_reviewed_delta` is true, HSF shall return `DECLARED_CHANGE_VERIFIED`.

- When `the_selected_mobile_kit_receipt_is_current` is true, AppForge shall return `selected_delivery_evidence`.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Android adaptive source and reviewed merged manifest
  Given `android_source_matches_contract` is true
  When the Android candidate evidence is verified
  Then the command returns `APPFORGE_NATIVE_SURFACE_READY`

Scenario: Android declared manifest or source check fails
  Given `android_manifest_or_source_is_unsafe` is true
  When the Android candidate evidence is verified
  Then the command returns `APPFORGE_NATIVE_SURFACE_BLOCKED`

Scenario: CI reports identify the reviewed mobile build
  Given `mobile_tool_artifact_matches_candidate` is true
  When the artifact digest and candidate are rechecked
  Then the verifier retains `VERIFIED_ARTIFACT_BINDING`

Scenario: Kotlin source mutation reaches its named test
  Given `named_kotlin_assertion_fails_on_mutant` is true
  When the original, mutant, and restored versions run
  Then the proof returns `CAUGHT`

Scenario: Independent runtime traces agree
  Given `observed_langgraph_transitions_match` is true
  When two runtime lineages are verified
  Then the command returns `LANGGRAPH_RESUME_PARITY_VERIFIED`

Scenario: Observed state or tool sequence diverges
  Given `observed_langgraph_transitions_differ` is true
  When two runtime lineages are verified
  Then the command returns `LANGGRAPH_REPLAY_DIVERGENCE`

Scenario: Frozen cohort fails the expected graph behavior
  Given `replay_evaluation_misses_a_required_invariant` is true
  When all registered graph samples are evaluated
  Then evaluation returns `LANGGRAPH_EVALUATION_BLOCKED`
Scenario: external verifier rechecks one sealed release graph and its parent
  Given `all_release_lanes_bind_the_candidate` is true
  When the evidence objects, trusted root, and leaf commitments are verified
  Then the verifier returns `APPFORGE_DOSSIER_VERIFIED`

Scenario: current evidence is blocked after a ready predecessor
  Given `a_ready_lane_regresses` is true
  When the current dossier is compared with the predecessor
  Then it returns `APPFORGE_DOSSIER_REVIEW_REQUIRED`

Scenario: an opt-in store-outcome cohort is reconciled
  Given `a_frozen_store_outcome_cohort_is_reconciled` is true
  When the frozen predictions are matched to candidate-bound observations
  Then it returns `APPFORGE_OUTCOMES_MEASURED`
Scenario: named imported device mutation results
  Given `approved_device_mutant_fails_the_named_assertion` is true
  When candidate, baseline, mutant and restored device evidence are replayed
  Then the verifier returns `APPFORGE_DEVICE_FIRST_PROOF_CAUGHT`

Scenario: a selected mobile profile cannot fall back to legacy evidence
  Given `initialized_mobile_candidate_uses_legacy_release_evidence` is true
  When Assembly verifies the approved release contract
  Then the gate returns `RELEASE_CONTRACT_MOBILE_WORKFLOW_REQUIRED`

Scenario: reviewed CI return matches the candidate
  Given `provider_results_match_pins` is true
  When Mobile Evidence verifies the exports for the required platforms
  Then the verifier returns `APPFORGE_MOBILE_EVIDENCE_READY`

Scenario: drifted or omitted CI return
  Given `provider_results_are_missing_or_drifted` is true
  When Mobile Evidence validates the required continuity references
  Then the verifier records `APPFORGE_PROVIDER_RESULT_BLOCKED`

Scenario: delivery receipt is useful inside T3
  Given `mission_delivery_evidence_matches_checkpoint` is true
  When T3 reads the current local mission
  Then the mission exposes `delivery_proof`

Scenario: rewind or working source drift
  Given `mission_delivery_evidence_is_stale` is true
  When T3 reads the current local mission
  Then the delivery proof state is `drifted`

Scenario: replay an HSF decision from pinned facts
  Given `signed_oracle_facts_replay_consistently` is true
  When HSF verifies and replays the declared decision
  Then the decision state is `active`

Scenario: pin or replay evidence is absent
  Given `required_oracle_evidence_is_unavailable` is true
  When HSF verifies the declared decision
  Then the decision state is `blocked`

Scenario: artifact export at the end of a CI job
  Given `completed_provider_export_paths_are_bound` is true
  When AppForge binds the workspace artifact bytes
  Then it returns `APPFORGE_PROVIDER_EXPORT_WRITTEN`

Scenario: inspect mobile evidence without polling large artifacts
  Given `studio_delivery_is_requested` is true
  When the owner chooses the release evidence check
  Then Studio shows `delivery_evidence`

Scenario: readable mission readback
  Given `mission_summary_is_requested` is true
  When T3 requests the current checkpoint mission
  Then the console shows `Release evidence`

Scenario: verify a repaired decision without changing active files
  Given `isolated_shadow_matches_reviewed_delta` is true
  When the approved evidence is replayed in independent workspaces
  Then HSF returns `DECLARED_CHANGE_VERIFIED`

Scenario: AppForge, Studio and T3 use the selected mobile kit
  Given `the_selected_mobile_kit_receipt_is_current` is true
  When the workflow rechecks the newest attempt in that kit
  Then it returns `selected_delivery_evidence`
```

## SHOULD — Technical/structural
- Reuse shipped native surface, mobile evidence, First Proof, LangGraph assurance, and graph lineage validators.
- Keep candidate binding and tool-specific meaning explicit. Digests identify bytes. A trusted root or verified signature establishes the external trust anchor.
- Bound local input sizes. Record observed checkpoint and state digests. Keep raw inputs, outputs, and provider credentials outside receipts.
- Keep iOS and existing declared-lineage receipts readable.

## Non-goals
- Device farm operation, store writes, credential handling, or a replacement mobile SAST engine.
- Production provenance for a graph recorder running inside the application process.

## Risks and rollback
- Risk: producer evidence may describe the wrong binary or a runtime unsupported by the adapter. Reject identity mismatches and report unavailable observations.
- Rollback: retain existing receipt contracts and remove the new opt-in profiles.
