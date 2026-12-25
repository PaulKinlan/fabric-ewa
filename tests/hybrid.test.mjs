import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { applyChanges, parsePluginManifest, sanitizeRepoPath, sha256Hex } from "../src/protocol.ts";
import { SAMPLE_USER_PLUGINS, SEED_FILES } from "../src/seed.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

test("every seed and sample client plugin has a valid static manifest", () => {
  for (const [p, body] of Object.entries(SEED_FILES)) {
    if (!p.startsWith("client/plugins/")) continue;
    const res = parsePluginManifest(body);
    assert.equal(res.ok, true, `Expected ${p} manifest to parse: ${res.ok ? "" : res.error}`);
  }
  for (const sample of SAMPLE_USER_PLUGINS) {
    const res = parsePluginManifest(sample.source);
    assert.equal(res.ok, true, `Expected sample ${sample.id} manifest to parse: ${res.ok ? "" : res.error}`);
  }
});

test("parsePluginManifest handles unquoted JS object literals and rejects missing fields", () => {
  const jsStyle = `export const manifest = { id: "demo", name: "Demo", permissions: ["ui"], };`;
  const parsed = parsePluginManifest(jsStyle);
  assert.equal(parsed.ok, true);
  if (parsed.ok) assert.equal(parsed.manifest.id, "demo");

  const bad = parsePluginManifest(`export default function () {}`);
  assert.equal(bad.ok, false);
});

test("applyChanges supports create, exact patch, delete, and conflicts", () => {
  const base = { "a.txt": "line1\nline2\n", "drop.txt": "bye" };
  const okPatch = applyChanges(base, [{ path: "a.txt", old: "line2", new: "LINE_TWO" }]);
  assert.equal(okPatch.ok, true);
  if (okPatch.ok) assert.equal(okPatch.files["a.txt"], "line1\nLINE_TWO\n");

  const okCreate = applyChanges(base, [{ path: "client/plugins/x.js", new: "export const manifest={};" }]);
  assert.equal(okCreate.ok, true);

  const okDel = applyChanges(base, [{ path: "drop.txt", new: null }]);
  assert.equal(okDel.ok, true);
  if (okDel.ok) assert.equal("drop.txt" in okDel.files, false);

  const conflict = applyChanges(base, [{ path: "a.txt", old: "missing", new: "x" }]);
  assert.equal(conflict.ok, false);
  if (!conflict.ok) assert.equal(conflict.status, 409);
});

test("sanitizeRepoPath blocks traversal and dotfiles", () => {
  assert.equal(sanitizeRepoPath("server/app.js"), "server/app.js");
  assert.equal(sanitizeRepoPath("../x"), null);
  assert.equal(sanitizeRepoPath(".secret"), null);
});

test("sha256Hex returns standard digest", async () => {
  assert.equal(await sha256Hex("hello"), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
});

test("public/ewa-host.js contains zero unsafe HTML injection sinks", () => {
  const src = fs.readFileSync(path.join(root, "public/ewa-host.js"), "utf8");
  assert.equal(/\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(src), false);
});
