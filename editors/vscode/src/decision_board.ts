import { parseReport, type State } from "@factoryline/proof-client";

export const DECISION_BOARD_URL = "https://sudhi.app/?ref=cf-vscode";

export function decisionBoardPromptKey(): string {
  return "factoryline.decisionBoardPromptedVersion";
}

/**
 * The offer belongs to the moment a run leaves a blocking finding behind and
 * the developer is deciding whether to ship anyway. A clean run has no
 * decision to weigh, so it never asks.
 */
export function shouldOfferDecisionBoard(blockingFindings: unknown, promptedForVersion: unknown, installedVersion: string): boolean {
  return typeof blockingFindings === "number" && Number.isSafeInteger(blockingFindings) &&
    blockingFindings > 0 && !!installedVersion.trim() && promptedForVersion !== installedVersion;
}

export function decisionBoardMessage(blockingFindings: number): string {
  const issues = blockingFindings === 1 ? "1 blocker" : `${blockingFindings} blockers`;
  return `FactoryLine found ${issues}. See the output channel for details. Open SUDHI to discuss the release? No receipt is sent.`;
}

const BLOCKING_SEVERITIES = new Set(["blocking", "critical", "high"]);

/** Counts what would stop a release in a receipt, without assuming one schema. */
export function blockingFindingCount(receipt: unknown): number {
  if (!receipt || typeof receipt !== "object") return 0;
  const value = receipt as Record<string, unknown>;
  if ("blocking_findings" in value) {
    const n = value.blocking_findings;
    return typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : 0;
  }
  if ("blockers" in value) {
    if (!Array.isArray(value.blockers)) return 0;
    return value.blockers.filter(item => typeof item?.code === "string" && item.code.trim()).length;
  }
  const findings = Array.isArray(value.findings) ? value.findings : [];
  const blocking = findings.filter((item) => {
    if (!item || typeof item !== "object") return false;
    const severity = (item as Record<string, unknown>).severity;
    return typeof severity === "string" && BLOCKING_SEVERITIES.has(severity.toLowerCase());
  }).length;
  if (blocking > 0) return blocking;
  return value.route === "BLOCKED" || (typeof value.halted_at === "string" && value.halted_at.trim()) ? 1 : 0;
}

/** Only the result returned by this invocation can trigger a prompt. */
export function featureOutcome(command: "assemble" | "verify", feature: string,
    result: { state: State; exitCode: number | null; stdout: string }) {
  const success = result.state === "OBSERVED" && result.exitCode === 0;
  if (!success && !(result.state === "FAILED" && result.exitCode === 1)) return;
  let report: Record<string, unknown>;
  try { report = parseReport(result.stdout); } catch { return; }
  if (report.feature !== feature) return;
  if (command === "verify") {
    if (report.schema !== "factory.verify.v2" || report.shippable !== success || !Array.isArray(report.blockers)) return;
  } else {
    if (report.dry_run !== false || !Array.isArray(report.stages) || !report.run_id) return;
    if (success ? report.status !== "completed" : !["halted", "BLOCKED"].includes(String(report.status))) return;
  }
  const blockers = blockingFindingCount(report);
  if (success && blockers) return;
  return { report, success, blockers };
}
