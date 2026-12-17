export function factoryExecutable(command: string, platform = process.platform): string {
  return platform === "win32" && command === "factory" ? "factory.exe" : command;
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

export function persistedIntentStatus(output: string, feature: string): { label: string; detail?: string; existing?: true } {
  const unavailable = { label: "Status unavailable" };
  try {
    const result = JSON.parse(output);
    if (result?.state === "not_started") return { label: "Not started" };
    if (result?.state === "stale") return { label: "Stale", detail: "Restore the verified inputs and check status again.", existing: true };
    if (!result || !verifiedIntent(result, feature)) return unavailable;
    const status = result.status as keyof typeof intentStates;
    const { label, detail } = intentStates[status];
    return { label, detail: humanCheckpoint(status, result.checkpoint) + detail, existing: true };
  } catch {
    return unavailable;
  }
}

export function validIntentPath(value: string): boolean {
  return !!value && !/^[\\/]|[:\u0000-\u001f]/.test(value) &&
    !value.split(/[\\/]/).includes("..") && value.split(/[\\/]/).some(part => part !== "" && part !== ".");
}
