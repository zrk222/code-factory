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
  if (typeof blockingFindings !== "number" || !Number.isFinite(blockingFindings) || blockingFindings <= 0) return false;
  return typeof promptedForVersion !== "string" || promptedForVersion !== installedVersion;
}

export function decisionBoardMessage(blockingFindings: number): string {
  const findings = blockingFindings === 1 ? "1 blocking finding" : `${blockingFindings} blocking findings`;
  return `This run left ${findings}. If the release call is contested, take the receipt to the SUDHI board.`;
}

const BLOCKING_SEVERITIES = new Set(["blocking", "critical", "high"]);

/** Counts what would stop a release in a receipt, without assuming one schema. */
export function blockingFindingCount(receipt: unknown): number {
  if (!receipt || typeof receipt !== "object") return 0;
  const value = receipt as Record<string, unknown>;
  if (typeof value.blocking_findings === "number" && Number.isFinite(value.blocking_findings)) return value.blocking_findings;
  const findings = Array.isArray(value.findings) ? value.findings : [];
  const blocking = findings.filter((item) => {
    if (!item || typeof item !== "object") return false;
    const severity = String((item as Record<string, unknown>).severity ?? "").toLowerCase();
    return BLOCKING_SEVERITIES.has(severity);
  }).length;
  if (blocking > 0) return blocking;
  return String(value.route ?? "").toUpperCase() === "BLOCKED" ? 1 : 0;
}
