// Portable mutation receipts. Accept only the canonical ASCII wire format.
const encoder = new TextEncoder()
const hex = bytes => Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, "0")).join("")
const digest = x => typeof x === "string" && x.length === 64 && /^[a-f0-9]+$/.test(x)

export function emitMutations(entries) {
  if (!Array.isArray(entries) || !entries.length || entries.length > 1000) throw Error("Invalid trial count")
  const trials = new Set(), receipts = new Set()
  const rows = Array.from(entries, row => {
    if (!Array.isArray(row) || row.length !== 3) throw Error("Invalid trial")
    const [trial, receipt, verdict] = row
    if (!digest(trial) || !digest(receipt) || !["CAUGHT", "SURVIVED"].includes(verdict)
      || trials.has(trial) || receipts.has(receipt)) throw Error("Invalid or duplicate proof")
    trials.add(trial)
    receipts.add(receipt)
    return [trial, receipt, verdict]
  })
  rows.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  return encoder.encode(JSON.stringify({entries: rows, schema: "factory.mutation-set.v1"}))
}

export async function verifyMutations(bytes, expected) {
  if (!(bytes instanceof Uint8Array) || bytes.length > 160000 || !digest(expected)) throw Error("Invalid input or pin")
  const raw = new Uint8Array(bytes)
  if (hex(await crypto.subtle.digest("SHA-256", raw)) !== expected) throw Error("Digest mismatch")
  const {entries} = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(raw))
  const canonical = emitMutations(entries)
  if (canonical.length !== raw.length || canonical.some((byte, i) => byte !== raw[i])) throw Error("Noncanonical bytes")
  return {caught: entries.filter(row => row[2] === "CAUGHT").length, total: entries.length}
}

export async function verifyWitness(bytes, expected, publicKey, signature) {
  const summary = await verifyMutations(bytes, expected)
  const key = await crypto.subtle.importKey("raw", publicKey, "Ed25519", false, ["verify"])
  const message = encoder.encode("factory.mutation-witness.v1\n" + expected)
  if (!await crypto.subtle.verify("Ed25519", key, signature, message)) throw Error("Witness mismatch")
  return summary
}
