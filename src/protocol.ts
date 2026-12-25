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
// Accepts strict JSON objects or JS object literals with simple unquoted keys.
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

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawObj);
  } catch {
    // Normalize simple unquoted keys and trailing commas for readable JS literals.
    const normalized = rawObj
      .replace(/\/\/[^\n]*/g, "")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/([{,]\s*)([a-zA-Z_$][a-zA-Z0-9_$]*)\s*:/g, '$1"$2":')
      .replace(/,\s*([}\]])/g, "$1");
    try {
      parsed = JSON.parse(normalized);
    } catch (err) {
      return {
        ok: false,
        error: `Manifest must be static JSON-compatible data: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "Manifest must be an object." };
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.id !== "string" || !/^[a-z0-9][a-z0-9-]{0,40}$/.test(obj.id)) {
    return { ok: false, error: "Manifest `id` must match /^[a-z0-9][a-z0-9-]{0,40}$/." };
  }
  if (typeof obj.name !== "string" || !obj.name.trim()) {
    return { ok: false, error: "Manifest `name` must be a non-empty string." };
  }
  if (!Array.isArray(obj.permissions) || !obj.permissions.every((p) => typeof p === "string")) {
    return { ok: false, error: "Manifest `permissions` must be an array of strings." };
  }

  const manifest: PluginManifest = {
    id: obj.id,
    name: obj.name.trim(),
    permissions: obj.permissions as string[],
  };
  if (typeof obj.description === "string") manifest.description = obj.description;
  if (typeof obj.version === "string") manifest.version = obj.version;
  if (Array.isArray(obj.slots) && obj.slots.every((s) => typeof s === "string")) {
    manifest.slots = obj.slots as string[];
  }
  if (obj.places && typeof obj.places === "object" && !Array.isArray(obj.places)) {
    manifest.places = obj.places as Record<string, { at: string; put: string }>;
  }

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
