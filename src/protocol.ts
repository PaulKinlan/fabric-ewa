// Shared pure helpers for fabric-ewa: content hashing, path sanitization,
// patch application (returning updated file maps + line diffs), and static
// extraction of EWA plugin manifests without executing plugin code.

export interface ChangeOp {
  path: string;
  old?: string;
  new: string | null;
}

export interface PluginManifest {
  id: string;
  name: string;
  description?: string;
  version?: string;
  runs?: string;
  permissions: string[];
  slots?: string[];
  places?: Record<string, { at: string; put: string }>;
}

export async function sha256Hex(input: string | ArrayBuffer | Uint8Array): Promise<string> {
  const bytes =
    typeof input === "string"
      ? new TextEncoder().encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

export function sanitizeRepoPath(rawPath: string): string | null {
  const normalized = rawPath.trim().replace(/^\/+/, "");
  if (!normalized || normalized.length > 200) return null;
  if (normalized.includes("\\") || normalized.includes("\0")) return null;
  const parts = normalized.split("/");
  if (parts.some((p) => !p || p === "." || p === ".." || p.startsWith("."))) return null;
  if (!/^[a-zA-Z0-9._/-]+$/.test(normalized)) return null;
  return normalized;
}

function summarizeLineDiff(path: string, before: string | undefined, after: string | null): string {
  if (after === null) {
    const count = before === undefined ? 0 : before.split("\n").length;
    return `--- a/${path}\n+++ /dev/null\n@@ deleted (${count} lines) @@`;
  }
  if (before === undefined) {
    const lines = after.split("\n").slice(0, 24).map((l) => `+${l}`);
    return `--- /dev/null\n+++ b/${path}\n${lines.join("\n")}`;
  }
  const aLines = before.split("\n");
  const bLines = after.split("\n");
  const out: string[] = [`--- a/${path}`, `+++ b/${path}`];
  const maxLen = Math.max(aLines.length, bLines.length);
  let shown = 0;
  for (let i = 0; i < maxLen && shown < 24; i++) {
    const a = aLines[i];
    const b = bLines[i];
    if (a === b) continue;
    out.push(`@@ line ${i + 1} @@`);
    if (a !== undefined) out.push(`-${a}`);
    if (b !== undefined) out.push(`+${b}`);
    shown++;
  }
  if (out.length === 2) out.push("(no textual difference)");
  return out.join("\n");
}

export type ApplyChangesResult =
  | { ok: true; files: Record<string, string>; diff: string; appliedCount: number }
  | { ok: false; status: number; error: string };

export function applyChanges(baseFiles: Record<string, string>, rawChanges: unknown): ApplyChangesResult {
  if (!Array.isArray(rawChanges) || rawChanges.length === 0) {
    return { ok: false, status: 400, error: "`changes` must be a non-empty array." };
  }
  if (rawChanges.length > 30) {
    return { ok: false, status: 400, error: "At most 30 file changes are allowed per request." };
  }

  const working: Record<string, string> = { ...baseFiles };
  const diffs: string[] = [];

  for (let i = 0; i < rawChanges.length; i++) {
    const item = rawChanges[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      return { ok: false, status: 400, error: `changes[${i}] must be an object.` };
    }
    const op = item as Record<string, unknown>;
    if (typeof op.path !== "string") {
      return { ok: false, status: 400, error: `changes[${i}].path must be a string.` };
    }
    const safePath = sanitizeRepoPath(op.path);
    if (!safePath) {
      return { ok: false, status: 400, error: `changes[${i}].path is invalid: ${op.path}` };
    }
    if (op.new !== null && typeof op.new !== "string") {
      return { ok: false, status: 400, error: `changes[${i}].new must be a string or null.` };
    }
    if (op.old !== undefined && typeof op.old !== "string") {
      return { ok: false, status: 400, error: `changes[${i}].old must be a string when provided.` };
    }

    const current = working[safePath];
    if (op.new === null) {
      if (current === undefined) {
        return { ok: false, status: 409, error: `Cannot delete ${safePath}: file does not exist in base version.` };
      }
      delete working[safePath];
      diffs.push(summarizeLineDiff(safePath, current, null));
      continue;
    }

    if (op.old === undefined) {
      working[safePath] = op.new;
      diffs.push(summarizeLineDiff(safePath, current, op.new));
      continue;
    }

    if (current === undefined) {
      return { ok: false, status: 409, error: `Cannot patch ${safePath}: file does not exist in base version.` };
    }
    if (!op.old) {
      return { ok: false, status: 400, error: `changes[${i}].old cannot be empty.` };
    }

    const first = current.indexOf(op.old);
    if (first === -1) {
      return { ok: false, status: 409, error: `Patch conflict in ${safePath}: \`old\` text was not found.` };
    }
    if (current.indexOf(op.old, first + op.old.length) !== -1) {
      return { ok: false, status: 409, error: `Patch conflict in ${safePath}: \`old\` text occurs more than once.` };
    }

    const next = current.slice(0, first) + op.new + current.slice(first + op.old.length);
    working[safePath] = next;
    diffs.push(summarizeLineDiff(safePath, current, next));
  }

  return {
    ok: true,
    files: working,
    diff: diffs.join("\n\n").slice(0, 16_000),
    appliedCount: rawChanges.length,
  };
}

/**
 * Applies pull request changes to the live files when the live version may have moved on from
 * the version the pull request was written against.
 *
 * An exact `old`/`new` patch is safe on newer content, because applyChanges() rejects it when
 * the text it replaces has gone. A whole-file write or a delete has no such check, so it is
 * only allowed when the file has not changed since the base version.
 */
export function applyChangesToLive(
  baseFiles: Record<string, string>,
  liveFiles: Record<string, string>,
  rawChanges: unknown,
): ApplyChangesResult {
  if (Array.isArray(rawChanges)) {
    const conflicts = new Set<string>();
    for (const item of rawChanges) {
      if (!item || typeof item !== "object") continue;
      const op = item as Record<string, unknown>;
      const safePath = typeof op.path === "string" ? sanitizeRepoPath(op.path) : null;
      if (!safePath || (op.new !== null && op.old !== undefined)) continue;
      if (liveFiles[safePath] !== baseFiles[safePath]) conflicts.add(safePath);
    }
    if (conflicts.size > 0) {
      return {
        ok: false,
        status: 409,
        error: `Changed since the pull request's base version: ${[...conflicts].join(", ")}. Merging would discard the newer content. Resubmit against the live version.`,
      };
    }
  }
  return applyChanges(liveFiles, rawChanges);
}

export type RevertResult =
  | { ok: true; files: Record<string, string> }
  | { ok: false; status: number; error: string };

/**
 * Reverses what one version changed (`before` to `after`) and keeps every later change to other
 * files. Refuses when a later version also changed one of the same files.
 */
export function revertVersion(
  before: Record<string, string>,
  after: Record<string, string>,
  live: Record<string, string>,
): RevertResult {
  const files = { ...live };
  const conflicts: string[] = [];
  let reverted = 0;
  for (const filePath of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (before[filePath] === after[filePath] || live[filePath] === before[filePath]) continue;
    if (live[filePath] !== after[filePath]) {
      conflicts.push(filePath);
      continue;
    }
    if (before[filePath] === undefined) delete files[filePath];
    else files[filePath] = before[filePath];
    reverted++;
  }
  if (conflicts.length > 0) {
    return {
      ok: false,
      status: 409,
      error: `Changed again by a later version: ${conflicts.join(", ")}. Undo the later version first, or publish a new version by hand.`,
    };
  }
  if (reverted === 0) {
    return { ok: false, status: 409, error: "Nothing to undo: the live version no longer contains these changes." };
  }
  return { ok: true, files };
}

// Extracts balanced `{ ... }` starting at `openIdx` ignoring strings and comments.
function extractBalancedObject(source: string, openIdx: number): string | null {
  let depth = 0;
  let inQuote: string | null = null;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = openIdx; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inQuote) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === inQuote) inQuote = null;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      inQuote = ch;
      continue;
    }
    if (ch === "{") depth++;
    if (ch === "}") {
      depth--;
      if (depth === 0) return source.slice(openIdx, i + 1);
    }
  }
  return null;
}

// Statically parses `export const manifest = { ... };` without running code.
// Accepts strict JSON, relaxed JS object literals, and falls back to safe
// top-level property extraction for rich EWA manifests containing helper expressions.
export function parsePluginManifest(source: string): { ok: true; manifest: PluginManifest } | { ok: false; error: string } {
  const match = source.match(/export\s+const\s+manifest\s*=\s*\{/);
  if (!match || match.index === undefined) {
    return { ok: false, error: "Plugin must declare `export const manifest = { ... }`." };
  }
  const openIdx = source.indexOf("{", match.index);
  const rawObj = extractBalancedObject(source, openIdx);
  if (!rawObj) {
    return { ok: false, error: "Manifest object literal is unterminated." };
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    const res = JSON.parse(rawObj);
    if (res && typeof res === "object" && !Array.isArray(res)) parsed = res as Record<string, unknown>;
  } catch {
    const normalized = rawObj
      .replace(/\/\/[^\n]*/g, "")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/([{,]\s*)([a-zA-Z_$][a-zA-Z0-9_$]*)\s*:/g, '$1"$2":')
      .replace(/,\s*([}\]])/g, "$1");
    try {
      const res = JSON.parse(normalized);
      if (res && typeof res === "object" && !Array.isArray(res)) parsed = res as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }

  if (parsed) {
    if (typeof parsed.id !== "string" || !/^[a-z0-9][a-z0-9-]{0,40}$/.test(parsed.id)) {
      return { ok: false, error: "Manifest `id` must match /^[a-z0-9][a-z0-9-]{0,40}$/." };
    }
    if (typeof parsed.name !== "string" || !parsed.name.trim()) {
      return { ok: false, error: "Manifest `name` must be a non-empty string." };
    }
    if (!Array.isArray(parsed.permissions) || !parsed.permissions.every((p) => typeof p === "string")) {
      return { ok: false, error: "Manifest `permissions` must be an array of strings." };
    }

    const manifest: PluginManifest = {
      id: parsed.id,
      name: parsed.name.trim(),
      permissions: parsed.permissions as string[],
    };
    if (typeof parsed.description === "string") manifest.description = parsed.description;
    if (typeof parsed.version === "string") manifest.version = parsed.version;
    if (typeof parsed.runs === "string") manifest.runs = parsed.runs;
    if (Array.isArray(parsed.slots) && parsed.slots.every((s) => typeof s === "string")) {
      manifest.slots = parsed.slots as string[];
    }
    if (parsed.places && typeof parsed.places === "object" && !Array.isArray(parsed.places)) {
      manifest.places = parsed.places as Record<string, { at: string; put: string }>;
    }
    return { ok: true, manifest };
  }

  // Fallback extraction for real EWA plugins with JS expressions inside collections/settings/etc.
  const idMatch = rawObj.match(/\bid\s*:\s*["']([a-z0-9][a-z0-9-]{0,40})["']/);
  const nameMatch = rawObj.match(/\bname\s*:\s*["']([^"']+)["']/);
  if (!idMatch || !nameMatch) {
    return { ok: false, error: "Manifest must define string `id` and `name` fields." };
  }
  const descMatch = rawObj.match(/\bdescription\s*:\s*["']([^"']+)["']/);
  const verMatch = rawObj.match(/\bversion\s*:\s*["']([^"']+)["']/);
  const runsMatch = rawObj.match(/\bruns\s*:\s*["']([^"']+)["']/);
  const permMatch = rawObj.match(/\bpermissions\s*:\s*\[([^\]]*)\]/);
  const permissions = permMatch
    ? [...permMatch[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1])
    : [];
  const manifest: PluginManifest = {
    id: idMatch[1],
    name: nameMatch[1].trim(),
    permissions,
  };
  if (descMatch) manifest.description = descMatch[1];
  if (verMatch) manifest.version = verMatch[1];
  if (runsMatch) manifest.runs = runsMatch[1];
  return { ok: true, manifest };
}

export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}
