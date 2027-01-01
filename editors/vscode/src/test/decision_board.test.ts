import * as assert from "node:assert/strict";
import test from "node:test";
import { blockingFindingCount, DECISION_BOARD_URL, decisionBoardMessage, decisionBoardPromptKey, shouldOfferDecisionBoard } from "../decision_board";

test("the decision board offer only appears after a run that left blocking findings", () => {
  assert.equal(shouldOfferDecisionBoard(0, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(-1, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(Number.NaN, undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard("3", undefined, "2.1.7"), false);
  assert.equal(shouldOfferDecisionBoard(2, undefined, "2.1.7"), true);
  assert.equal(shouldOfferDecisionBoard(2, "2.1.7", "2.1.7"), false, "once per version");
  assert.equal(shouldOfferDecisionBoard(2, "2.1.6", "2.1.7"), true);
});

test("the message names the count it actually saw", () => {
  assert.equal(decisionBoardMessage(1), "This run left 1 blocking finding. If the release call is contested, take the receipt to the SUDHI board.");
  assert.match(decisionBoardMessage(4), /4 blocking findings/);
  assert.equal(DECISION_BOARD_URL, "https://sudhi.app/?ref=cf-vscode");
  assert.equal(decisionBoardPromptKey(), "factoryline.decisionBoardPromptedVersion");
});

test("a blocking count is read from a receipt without assuming one schema", () => {
  assert.equal(blockingFindingCount({ blocking_findings: 3 }), 3);
  assert.equal(blockingFindingCount({ findings: [{ severity: "blocking" }, { severity: "low" }, { severity: "HIGH" }] }), 2);
  assert.equal(blockingFindingCount({ route: "BLOCKED" }), 1);
  assert.equal(blockingFindingCount({ route: "review_ready", findings: [{ severity: "low" }] }), 0);
  assert.equal(blockingFindingCount(null), 0);
  assert.equal(blockingFindingCount("nope"), 0);
});
