import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { applyChanges, parsePluginManifest, sanitizeRepoPath, sha256Hex } from "../src/protocol.ts";
import { EWA_DEMO_META, EWA_DEMO_NAMES, EWA_DEMOS_SEED } from "../src/ewa-demos-seed.ts";
import { wrapEwaServerPlugin } from "../src/ewa-server-plugin.ts";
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

test("public/ewa-host.js and public/fabric-embed.js contain zero unsafe HTML injection sinks", () => {
  for (const rel of ["public/ewa-host.js", "public/fabric-embed.js"]) {
    const src = fs.readFileSync(path.join(root, rel), "utf8");
    assert.equal(/\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(src), false, `Unsafe sink in ${rel}`);
  }
});

test("all 13 synced EWA demos exist with app.html and survey server plugin wraps cleanly", () => {
  assert.equal(EWA_DEMO_NAMES.length, 13);
  for (const slug of EWA_DEMO_NAMES) {
    const files = EWA_DEMOS_SEED[slug];
    assert.ok(files, `Missing seed for ${slug}`);
    assert.ok(typeof files["app.html"] === "string" && files["app.html"].length > 0, `Missing app.html for ${slug}`);
    for (const [p, body] of Object.entries(files)) {
      if (!p.endsWith(".js") || !body.includes("export const manifest")) continue;
      const parsed = parsePluginManifest(body);
      assert.equal(parsed.ok, true, `Failed parsing manifest in ${slug}/${p}: ${parsed.ok ? "" : parsed.error}`);
    }
  }
  assert.equal(EWA_DEMO_META.survey.hasServerPlugin, true);
  const wrapped = wrapEwaServerPlugin(EWA_DEMOS_SEED.survey["collect.js"]);
  assert.equal(wrapped.mainModule, "harness.js");
  assert.ok(wrapped.modules["harness.js"].includes("export class ServerPluginFacet extends DurableObject"));
  assert.ok(wrapped.modules["plugin.js"].includes('runs: "server"'));
});

test("public/sw.js bypasses Fabric, preview, API, and server-plugin routes and makes /demos/ network-first", () => {
  const swSrc = fs.readFileSync(path.join(root, "public/sw.js"), "utf8");
  assert.ok(swSrc.includes("function isFabricBypass(pathname)"), "Expected isFabricBypass helper");
  assert.ok(swSrc.includes("if (isFabricBypass(url.pathname)) return;"), "Expected fetch handler bypass");
  assert.ok(swSrc.includes("if (isFabricBypass(url.pathname)) return port.postMessage(false);"), "Expected sw:screen bypass");
  assert.ok(swSrc.includes('!path.startsWith("/demos/")'), "Expected /demos/ to be network-first");

  const match = swSrc.match(/function isFabricBypass\(pathname\)\s*\{[\s\S]*?\n\}/);
  assert.ok(match, "Could not extract isFabricBypass body");
  const isFabricBypass = new Function(`${match[0]}; return isFabricBypass;`)();

  for (const bypassPath of [
    "/_fabric",
    "/_fabric/fork",
    "/demos/beats/_fabric",
    "/demos/beats/_fabric/source/live",
    "/demos/beats/_preview/pr/2/",
    "/demos/survey/answer",
    "/api/apps",
  ]) {
    assert.equal(isFabricBypass(bypassPath), true, `Expected bypass for ${bypassPath}`);
  }

  for (const appPath of [
    "/demos/beats/",
    "/demos/reading-list/book/42",
    "/platform/host.js",
  ]) {
    assert.equal(isFabricBypass(appPath), false, `Expected SW handling for ${appPath}`);
  }

  const headers = fs.readFileSync(path.join(root, "public/_headers"), "utf8");
  assert.match(headers, /^\/sw\.js\s*\n\s*Cache-Control:\s*no-cache/m);
});
