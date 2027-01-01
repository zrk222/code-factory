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

function countFindings(findings: unknown): number {
  if (!Array.isArray(findings)) return 0;
  return findings.filter((item) => {
    if (!item || typeof item !== "object") return false;
    const severity = (item as Record<string, unknown>).severity;
    return typeof severity === "string" && BLOCKING_SEVERITIES.has(severity.toLowerCase());
  }).length;
}

function verifyBlockers(blockers: unknown): number {
  if (!Array.isArray(blockers)) return 0;
  return blockers.filter(item => typeof item?.code === "string" && item.code.trim()).length;
}

/** A reported count takes precedence over inferred findings. */
export function blockingFindingCount(receipt: unknown): number {
  if (!receipt || typeof receipt !== "object") return 0;
  const value = receipt as Record<string, unknown>;
  if ("blocking_findings" in value) {
    const n = value.blocking_findings;
    return typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : 0;
  }
  if ("blockers" in value) return verifyBlockers(value.blockers);
  return countFindings(value.findings) || Number(value.route === "BLOCKED");
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function assemblyBlockers(report: Record<string, unknown>, success: boolean): number | undefined {
  if (report.dry_run !== false || !Array.isArray(report.stages)) return;
  if (!nonempty(report.run_id)) return;
  const blockers = blockingFindingCount(report);
  if (success) {
    if (report.status !== "completed" || report.halted_at || blockers) return;
    return 0;
  }
  if (report.status !== "halted" && report.status !== "BLOCKED") return;
  return Math.max(blockers, Number(nonempty(report.halted_at)));
}

function verificationBlockers(report: Record<string, unknown>, success: boolean): number | undefined {
  if (report.schema !== "factory.verify.v2" || report.shippable !== success || !Array.isArray(report.blockers)) return;
  if (success && report.blockers.length) return;
  return verifyBlockers(report.blockers);
}

/** Only the result returned by this invocation can trigger a prompt. */
export function featureOutcome(command: "assemble" | "verify", feature: string,
    result: { state: State; exitCode: number | null; stdout: string }) {
  const success = result.state === "OBSERVED" && result.exitCode === 0;
  if (!success && !(result.state === "FAILED" && result.exitCode === 1)) return;
  let report: Record<string, unknown>;
  try { report = parseReport(result.stdout); } catch { return; }
  if (report.feature !== feature) return;
  const blockers = command === "verify" ? verificationBlockers(report, success) : assemblyBlockers(report, success);
  if (blockers === undefined) return;
  return { report, success, blockers };
}
