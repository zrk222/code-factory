export function factoryExecutable(command: string, platform = process.platform): string {
  const trimmed = command.trim() || "factory";
  return platform === "win32" && trimmed === "factory" ? "factory.exe" : trimmed;
}

export function isFeatureName(value: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(value);
}

export function factoryStudioUrl(output: string): string | undefined {
  const match = output.match(/Factory Studio:\s+(http:\/\/127\.0\.0\.1:\d+\/)/);
  return match?.[1];
}

const intentStates = {
  LOCAL_PACKAGE_READY: { label: "Local package ready", detail: "Hand the verified local package receipt to the release owner." },
  WAITING_FOR_HUMAN: { label: "Review required", detail: "Complete the Assembly human gate before resuming." },
  BLOCKED: { label: "Blocked", detail: "Restore the verified inputs or resolve the failed release gate." },
} as const;

function verifiedIntent(result: Record<string, unknown>, feature: string): boolean {
  return result.schema === "factory.continuation-package-result.v1" && result.feature === feature &&
    typeof result.status === "string" && Object.prototype.hasOwnProperty.call(intentStates, result.status) &&
    [result.state_sha256, result.intent_sha256].every(pin => typeof pin === "string" && /^[a-f0-9]{64}$/.test(pin));
}

function humanCheckpoint(status: string, checkpoint: unknown): string {
  if (status !== "WAITING_FOR_HUMAN" || typeof checkpoint !== "string" || !/^[a-z_]{1,64}$/.test(checkpoint)) return "";
  return checkpoint.replace(/_/g, " ") + ". ";
}

function parseLastJson(output: string): Record<string, unknown> | undefined {
  try {
    const parsed = JSON.parse(output);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
  } catch {
    // Fall back to scanning non-empty lines in reverse when wrappers emit prefix/suffix noise.
  }
  const lines = output.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
    } catch {
      continue;
    }
  }
  return undefined;
}

export function persistedIntentStatus(output: string, feature: string): { label: string; detail?: string; existing?: true } {
  const unavailable = { label: "Status unavailable" };
  const result = parseLastJson(output);
  if (!result) return unavailable;
  if (result.state === "not_started") return { label: "Not started" };
  if (result.state === "stale") return { label: "Stale", detail: "Restore the verified inputs and check status again.", existing: true };
  if (!verifiedIntent(result, feature)) return unavailable;
  const status = result.status as keyof typeof intentStates;
  const { label, detail } = intentStates[status];
  return { label, detail: humanCheckpoint(status, result.checkpoint) + detail, existing: true };
}

export function validIntentPath(value: string): boolean {
  return !!value && !/^[\\/]|[:\u0000-\u001f]/.test(value) &&
    !value.split(/[\\/]/).includes("..") && value.split(/[\\/]/).some(part => part !== "" && part !== ".");
}
