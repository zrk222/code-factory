import * as assert from "node:assert/strict";
import test from "node:test";
import { blockingFindingCount, DECISION_BOARD_URL, decisionBoardMessage, decisionBoardPromptKey, featureOutcome, shouldOfferDecisionBoard } from "../decision_board";

test("the decision board offer only appears after a run that left blocking findings", () => {
  assert.equal(shouldOfferDecisionBoard(0, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(-1, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(Number.NaN, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard("3", undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(0.5, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(Number.MAX_SAFE_INTEGER + 1, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(2, undefined, "2.1.7"), true);
  assert.equal(shouldOfferDecisionBoard(2, "2.1.7", "2.1.7"), false, "once per version");
  assert.equal(shouldOfferDecisionBoard(2, "2.1.6", "2.1.7"), true);
});

test("the message names the count it actually saw", () => {
  assert.match(decisionBoardMessage(1), /1 blocker\..*No receipt is sent/);
  assert.match(decisionBoardMessage(4), /4 blockers/);
  assert.equal(DECISION_BOARD_URL, "https://sudhi.app/?ref=cf-vscode");
  assert.equal(decisionBoardPromptKey(), "factoryline.decisionBoardPromptedVersion");
});

test("a blocking count is read from a receipt without assuming one schema", () => {
  assert.equal(blockingFindingCount({ blocking_findings: 3 }), 3);
  assert.equal(blockingFindingCount({ blocking_findings: -1, route: "BLOCKED" }), 0);
  assert.equal(blockingFindingCount({ blocking_findings: 0.1 }), 0);
  assert.equal(blockingFindingCount({ blockers: [null, {}, {code: " "}] }), 0);
  assert.equal(blockingFindingCount({ findings: [{ severity: "blocking" }, { severity: "low" }, { severity: "HIGH" }] }), 2);
  assert.equal(blockingFindingCount({ route: "BLOCKED" }), 1);
  assert.equal(blockingFindingCount({ route: "review_ready", findings: [{ severity: "low" }] }), 0);
  assert.equal(blockingFindingCount(null), 0);
  assert.equal(blockingFindingCount("nope"), 0);
});

test("verify binds the decision to the current feature, exit and v2 report", () => {
  const report = { schema: "factory.verify.v2", feature: "ship", shippable: false, blockers: [{code: "A"}, {code: "B"}] };
  const failure = { state: "FAILED" as const, exitCode: 1, stdout: JSON.stringify(report) };
  assert.deepEqual(featureOutcome("verify", "ship", failure), { report, success: false, blockers: 2 });
  assert.equal(featureOutcome("verify", "other", failure), undefined);
  assert.equal(featureOutcome("assemble", "ship", failure), undefined);
  for (const stdout of ["", "{", failure.stdout + failure.stdout, JSON.stringify({...report, shippable: true}), JSON.stringify({...report, schema: "other"})]) {
    assert.equal(featureOutcome("verify", "ship", { ...failure, stdout }), undefined);
  }
  for (const state of ["CANCELLED", "TIMEOUT", "INCOMPLETE", "ERROR"] as const) {
    assert.equal(featureOutcome("verify", "ship", { ...failure, state }), undefined);
  }
  assert.equal(featureOutcome("verify", "ship", { ...failure, exitCode: 2 }), undefined);
  const clean = { state: "OBSERVED" as const, exitCode: 0, stdout: JSON.stringify({...report, shippable: true, blockers: []}) };
  assert.equal(featureOutcome("verify", "ship", clean)?.success, true);
  assert.equal(featureOutcome("verify", "ship", {...clean, stdout: failure.stdout}), undefined);
  assert.equal(featureOutcome("verify", "ship", {...clean, stdout: JSON.stringify({...report, shippable: true})}), undefined);
});

test("only a real halted assembly offers a decision, never a pause or dry run", () => {
  const report = { feature: "ship", dry_run: false, run_id: "r", stages: [], status: "halted", halted_at: "specline:intent" };
  const failure = { state: "FAILED" as const, exitCode: 1, stdout: JSON.stringify(report) };
  assert.equal(featureOutcome("assemble", "ship", failure)?.blockers, 1);
  assert.equal(featureOutcome("assemble", "ship", { ...failure, stdout: JSON.stringify({...report, dry_run: true}) }), undefined);
  assert.equal(featureOutcome("assemble", "ship", { ...failure, exitCode: 3 }), undefined);
  assert.equal(featureOutcome("assemble", "ship", { ...failure, stdout: JSON.stringify({...report, status: "waiting_for_human"}) }), undefined);
  const done = { ...report, status: "completed", halted_at: undefined };
  const clean = { state: "OBSERVED" as const, exitCode: 0, stdout: JSON.stringify(done) };
  assert.equal(featureOutcome("assemble", "ship", clean)?.success, true);
  for (const invalid of [{ run_id: " " }, { halted_at: "check" }, { blocking_findings: 3 }]) {
    assert.equal(featureOutcome("assemble", "ship", { ...clean, stdout: JSON.stringify({...done, ...invalid}) }), undefined);
  }
});
