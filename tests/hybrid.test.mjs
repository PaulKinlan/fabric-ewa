import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { identify, resetAccessCache } from "../src/access.ts";
import { resolvePasskeyProviderName, ZERO_AAGUID } from "../src/aaguid.ts";
import {
  createOwnerSessionCookieValue,
  formatOwnerClearCookie,
  formatOwnerSetCookie,
  OWNER_COOKIE_NAME,
  parseCookie,
  verifyOwnerSessionCookieValue,
  createPreviewToken,
  verifyPreviewToken,
} from "../src/auth.ts";
import {
  createAuthenticationOptions,
  createRegistrationOptions,
  generateBase64UrlId,
  isValidBase64Url,
  normalizeUsername,
} from "../src/passkeys.ts";
import { buildUiUrl, parseUiState } from "../public/ui-state.js";
import { generateInboxReply } from "../src/inbox-agent.ts";
import { applyChanges, applyChangesToLive, parsePluginManifest, revertVersion, sanitizeRepoPath, sha256Hex } from "../src/protocol.ts";
import { EWA_DEMO_META, EWA_DEMO_NAMES, EWA_DEMOS_SEED } from "../src/ewa-demos-seed.ts";
import { previewFileHeaders, secureServerPreviewResponse, serverPreviewRequestHeaders } from "../src/preview-headers.ts";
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

test("public client scripts contain zero unsafe HTML injection sinks", () => {
  for (const rel of [
    "public/ewa-host.js",
    "public/plugin-worker.js",
    "public/fabric-embed.js",
    "public/ui-state.js",
    "public/passkey-auth.js",
    "public/preview-shell.js",
    "public/preview-bridge.js",
  ]) {
    const src = fs.readFileSync(path.join(root, rel), "utf8");
    assert.equal(/\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(src), false, `Unsafe sink in ${rel}`);
  }
});

test("security: workbench plugins run in a worker with no network access", () => {
  // The policy must be in both files, because sync-ewa.mjs regenerates public/_headers.
  for (const rel of ["public/_headers", "scripts/sync-ewa.mjs"]) {
    const src = fs.readFileSync(path.join(root, rel), "utf8");
    const policy = src.match(/^\/plugin-worker\.js\n\s+Content-Security-Policy: (.*)$/m)?.[1] ?? "";
    assert.match(policy, /connect-src 'none'/, rel);
    assert.match(policy, /script-src blob:;/, rel);
    assert.match(policy, /worker-src 'none'/, rel);
  }
  // A blob: worker would inherit the page's policy, which allows same-origin requests.
  const host = fs.readFileSync(path.join(root, "public/ewa-host.js"), "utf8");
  assert.match(host, /new Worker\("\/plugin-worker\.js"\)/);
  assert.doesNotMatch(host, /createObjectURL/);
  const worker = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
  const pagePolicy = worker.match(/const WORKBENCH_CSP =\s*"([^"]+)"/)?.[1] ?? "";
  assert.match(pagePolicy, /worker-src 'self';/);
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
  assert.ok(swSrc.includes('const CACHE = "platform-v2";'), "Expected CACHE bump to platform-v2");
  assert.ok(swSrc.includes("caches.keys()"), "Expected activate handler to evict old caches");
  assert.ok(swSrc.includes('return path.startsWith("/assets/")'), "Expected cacheFirst restricted to immutable platform assets");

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
  assert.match(headers, /^\/ewa-host\.js\s*\n\s*Cache-Control:\s*no-cache/m);
});

test("ui-state parses and serializes deep links cleanly", () => {
  assert.deepEqual(parseUiState(""), {
    embed: false,
    drawer: null,
    inspectApp: "workbench",
    tab: "source",
    file: null,
    pr: null,
  });
  assert.equal(buildUiUrl({ drawer: null }), "/");

  const srcState = parseUiState("?inspect=beats&tab=source&file=beat-pad.js");
  assert.deepEqual(srcState, {
    embed: false,
    drawer: "fabric",
    inspectApp: "beats",
    tab: "source",
    file: "beat-pad.js",
    pr: null,
  });
  assert.equal(buildUiUrl(srcState), "/?inspect=beats&tab=source&file=beat-pad.js");

  const prState = parseUiState("?inspect=beats&tab=prs&pr=2&embed=1");
  assert.deepEqual(prState, {
    embed: true,
    drawer: "fabric",
    inspectApp: "beats",
    tab: "prs",
    file: null,
    pr: 2,
  });
  assert.equal(buildUiUrl(prState), "/?embed=1&inspect=beats&tab=prs&pr=2");

  const custState = parseUiState("?drawer=customize&embed=1");
  assert.deepEqual(custState, {
    embed: true,
    drawer: "customize",
    inspectApp: "workbench",
    tab: "source",
    file: null,
    pr: null,
  });
  assert.equal(buildUiUrl(custState), "/?embed=1&drawer=customize");

  const badState = parseUiState("?inspect=survey&tab=bogus&pr=abc");
  assert.equal(badState.tab, "source");
  assert.equal(badState.pr, null);

  const acctState = parseUiState("?drawer=account&embed=1");
  assert.equal(acctState.drawer, "account");
  assert.equal(acctState.embed, true);
  assert.equal(buildUiUrl(acctState), "/?embed=1&drawer=account");
});

test("AAGUID resolver skips zeroed AAGUID and maps known providers", () => {
  assert.equal(resolvePasskeyProviderName(ZERO_AAGUID, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)"), "macOS Passkey");
  assert.equal(resolvePasskeyProviderName(ZERO_AAGUID, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)"), "iOS Passkey");
  assert.equal(resolvePasskeyProviderName(ZERO_AAGUID, "Mozilla/5.0 (Windows NT 10.0)"), "Windows Passkey");
  assert.equal(resolvePasskeyProviderName("fbfc3007-154e-4ecc-8c0b-6e020557d7bd", ""), "iCloud Keychain");
  assert.equal(resolvePasskeyProviderName("11111111-2222-3333-4444-555555555555", ""), "Unknown passkey provider");
});

test("passkey helpers validate usernames, Base64URL IDs, and generate WebAuthn options", async () => {
  assert.equal(normalizeUsername("  Paul_K "), "paul_k");
  assert.equal(normalizeUsername("a"), null);
  assert.equal(normalizeUsername("-bad"), null);
  assert.equal(normalizeUsername("has space"), null);

  const userId = generateBase64UrlId(24);
  assert.equal(isValidBase64Url(userId), true);
  assert.equal(userId.includes("="), false);
  assert.equal(isValidBase64Url("bad+id="), false);

  const reg = await createRegistrationOptions({
    rpId: "fabric-ewa.kinlan-test.workers.dev",
    rpName: "fabric-ewa",
    userId,
    userName: "paul",
    userDisplayName: "Paul Kinlan",
  });
  assert.equal(reg.options.rp.id, "fabric-ewa.kinlan-test.workers.dev");
  assert.equal(reg.options.authenticatorSelection?.residentKey, "required");
  assert.equal(reg.options.authenticatorSelection?.userVerification, "preferred");
  assert.equal(reg.options.authenticatorSelection?.authenticatorAttachment, undefined);
  assert.equal(isValidBase64Url(reg.options.challenge), true);

  const auth = await createAuthenticationOptions({ rpId: "fabric-ewa.kinlan-test.workers.dev" });
  assert.equal(auth.options.rpId, "fabric-ewa.kinlan-test.workers.dev");
  assert.deepEqual(auth.options.allowCredentials, []);
  assert.equal(auth.options.userVerification, "preferred");
  assert.equal(isValidBase64Url(auth.options.challenge), true);
});

test("owner session cookie HMAC creation, verification, and formatting", async () => {
  const secret = "test-owner-secret-123";
  const now = 1_700_000_000_000;
  const cookieVal = await createOwnerSessionCookieValue(secret, now, 60_000);
  assert.equal(await verifyOwnerSessionCookieValue(cookieVal, secret, now + 1000), true);
  assert.equal(await verifyOwnerSessionCookieValue(cookieVal, secret, now + 61_000), false);
  assert.equal(await verifyOwnerSessionCookieValue(cookieVal, "wrong-secret", now + 1000), false);
  assert.equal(await verifyOwnerSessionCookieValue(`${cookieVal.slice(0, -1)}0`, secret, now + 1000), false);
  assert.equal(await verifyOwnerSessionCookieValue("not-a-cookie", secret, now), false);

  const header = `other=1; ${OWNER_COOKIE_NAME}=${cookieVal}; theme=dark`;
  assert.equal(parseCookie(header, OWNER_COOKIE_NAME), cookieVal);
  assert.equal(parseCookie(header, "missing"), null);

  const setHttps = formatOwnerSetCookie(cookieVal, true, 3600);
  assert.match(setHttps, /^fabric_owner=.*; Path=\/; HttpOnly; SameSite=Strict; Max-Age=3600; Secure$/);
  const clearHttp = formatOwnerClearCookie(false);
  assert.equal(clearHttp, "fabric_owner=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
});

test("generateInboxReply grounds Workers AI prompt in live app files", async () => {
  let capturedSystem = "";
  const res = await generateInboxReply({
    ai: {
      async run(_model, inputs) {
        capturedSystem = inputs.messages[0].content;
        return { response: "euclid.js builds Euclidean rhythms." };
      },
    },
    appName: "beats",
    fabricPrefix: "/demos/beats/_fabric",
    version: 1,
    files: { "euclid.js": "export const manifest = { id: 'euclid' };" },
    history: [],
    question: "What does euclid.js do?",
    fallbackReply: "fallback",
  });
  assert.equal(res.reply, "euclid.js builds Euclidean rhythms.");
  assert.ok(capturedSystem.includes("/demos/beats/_fabric/source/live/<path>"));
  assert.ok(capturedSystem.includes("### euclid.js"));
});

test("Dynamic Worker loader enforces cpuMs/subRequests limits, wall timeouts, rate limits, and fault circuit breaker", async () => {
  const fs = await import("node:fs");
  const bootSrc = fs.readFileSync(new URL("../src/boot.ts", import.meta.url), "utf8");
  const workerSrc = fs.readFileSync(new URL("../src/worker.ts", import.meta.url), "utf8");

  assert.match(bootSrc, /const LIVE_WORKER_LIMITS = \{ cpuMs: 50, subRequests: 10 \};/);
  assert.match(bootSrc, /const UNTRUSTED_WORKER_LIMITS = \{ cpuMs: 25, subRequests: 5 \};/);
  assert.match(bootSrc, /const MAX_CONSECUTIVE_FAULTS = 3;/);
  assert.equal((bootSrc.match(/limits,\s*\n\s*\}\)\);/g) || []).length, 2);
  assert.match(bootSrc, /fetchFacetWithTimeout/);
  assert.match(bootSrc, /this\.checkRateLimit\("preview-srv", senderKey, 30, HOUR_MS, 250\)/);
  assert.match(bootSrc, /faults >= MAX_CONSECUTIVE_FAULTS/);
  assert.match(workerSrc, /boot\.forwardToPrPreviewServerPlugin\(\s*"survey",\s*prId,\s*"collect\.js",\s*innerReq,\s*senderPrefix\(request\)/);
});

test("Option C + A & B: opaque-origin PR preview sandbox, owner-only server previews, fresh facets, and user-owned fork paths", async () => {
  const fs = await import("node:fs");
  const bootSrc = fs.readFileSync(new URL("../src/boot.ts", import.meta.url), "utf8");
  const workerSrc = fs.readFileSync(new URL("../src/worker.ts", import.meta.url), "utf8");
  const headersSrc = fs.readFileSync(new URL("../public/_headers", import.meta.url), "utf8");

  // Opaque-origin sandbox CSP without allow-same-origin
  const previewHeaders = previewFileHeaders("https://lab.example");
  assert.match(previewHeaders["Content-Security-Policy"], /^sandbox allow-scripts allow-forms;/);
  assert.match(previewHeaders["Content-Security-Policy"], /form-action 'none'/);
  assert.equal(previewHeaders["Referrer-Policy"], "no-referrer");

  // Public CORS on read-only static libs so opaque-origin previews can import modules
  for (const prefix of ["/assets/*", "/elements/*", "/platform/*", "/std/*", "/vendor/*", "/styles.css"]) {
    assert.ok(headersSrc.includes(prefix), `missing ${prefix} in _headers`);
  }

  // Server PR preview route gated behind resolveAuthContext
  assert.match(
    workerSrc,
    /surveyPrAnswerMatch[\s\S]{0,300}const owner = await resolveAuthContext\(request, env, boot\);[\s\S]{0,450}403/,
  );
  // trialPullRequest receives owner.ok and never clones live data
  assert.match(workerSrc, /boot\.trialPullRequest\(\s*appId,\s*Number\(trialMatch\[1\]\),\s*senderPrefix\(request\),\s*owner\.ok,/);
  assert.match(bootSrc, /allowServerExecution,\s*cloneLive: false,/);
  assert.match(bootSrc, /status: "OWNER_REQUIRED"/);

  // forwardToPrPreviewServerPlugin never clones liveFacet
  const previewFn = bootSrc.slice(
    bootSrc.indexOf("async forwardToPrPreviewServerPlugin("),
    bootSrc.indexOf("async mergePullRequest("),
  );
  assert.doesNotMatch(previewFn, /facets\.clone/);

  // Options A & B on /_fabric/fork
  assert.match(workerSrc, /https:\/\/deploy\.workers\.cloudflare\.com\/\?url=https:\/\/github\.com\/PaulKinlan\/fabric-ewa/);
  assert.match(workerSrc, /if \(subPath === "\/fork\.mjs" && method === "GET"\)/);
  assert.match(workerSrc, /renderForkMarkdown/);
});

test("Pattern 1: host-brokered shadow storage shell, bridge, and sanitizeDraftPath", async () => {
  const { sanitizeDraftPath } = await import("../public/preview-shell.js");
  assert.equal(sanitizeDraftPath("notes/todo.json"), "notes/todo.json");
  assert.equal(sanitizeDraftPath("../escape.js"), null);
  assert.equal(sanitizeDraftPath("/abs.js"), null);
  assert.equal(sanitizeDraftPath("a\\b.js"), null);
  assert.equal(sanitizeDraftPath("fabric-pr-drafts/other/x.json"), null);

  const shellSrc = fs.readFileSync(path.join(root, "public/preview-shell.js"), "utf8");
  const bridgeSrc = fs.readFileSync(path.join(root, "public/preview-bridge.js"), "utf8");
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");

  assert.match(shellSrc, /ev\.source !== iframe\.contentWindow/);
  assert.match(shellSrc, /MAX_FILE_BYTES = 512 \* 1024/);
  assert.match(shellSrc, /MAX_DRAFT_BYTES = 4 \* 1024 \* 1024/);
  assert.match(shellSrc, /Copy live work into draft/);
  assert.match(shellSrc, /Export draft JSON/);
  assert.match(shellSrc, /Promote draft to live/);
  assert.match(shellSrc, /Discard draft/);
  assert.match(bridgeSrc, /window\.fabricPreviewStorage = storageApi;/);
  assert.match(bridgeSrc, /fabric:preview-port/);
  assert.match(bridgeSrc, /SecurityError/);
  assert.match(workerSrc, /renderPreviewShellPage/);
  assert.match(workerSrc, /<script src="\/preview-bridge\.js"><\/script>/);
});

test("security: every static PR preview file gets the opaque-origin sandbox", () => {
  const csp = previewFileHeaders("https://lab.example")["Content-Security-Policy"];
  assert.match(csp, /^sandbox allow-scripts allow-forms;/);
  assert.doesNotMatch(csp, /allow-same-origin/);

  // The headers must be spread for every file, outside the app.html-only branch.
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
  const route = workerSrc.slice(workerSrc.indexOf("// 7c."), workerSrc.indexOf("// 8. Live versioned"));
  const spread = route.indexOf("...previewFileHeaders(url.origin)");
  assert.ok(spread > 0 && spread < route.indexOf("if (isAppHtml)"));
});

test("security: server-plugin previews cannot see owner credentials or choose their own headers", async () => {
  const forwarded = serverPreviewRequestHeaders(
    new Headers({ cookie: "session=secret", authorization: "Bearer secret", "content-type": "application/json" }),
  );
  assert.deepEqual([...forwarded], [["content-type", "application/json"]]);

  const res = secureServerPreviewResponse(
    new Response("<script>1</script>", {
      headers: {
        "Content-Type": "text/html",
        "Content-Security-Policy": "script-src *",
        "Set-Cookie": "session=forged",
        "Access-Control-Allow-Origin": "*",
      },
    }),
    "https://lab.example",
    "/demos/survey/_preview/pr/1/answer",
    1,
  );
  const csp = res.headers.get("content-security-policy");
  assert.match(csp, /script-src 'none'/);
  assert.doesNotMatch(csp, /allow-scripts|script-src \*/);
  assert.match(csp, /form-action https:\/\/lab\.example\/demos\/survey\/_preview\/pr\/1\/answer/);
  assert.equal(res.headers.get("set-cookie"), null);
  assert.equal(res.headers.get("access-control-allow-origin"), null);
  assert.equal(await res.text(), "<script>1</script>");
});

test("merging a pull request with an old base keeps newer live content", () => {
  const base = { "a.txt": "one\ntwo\n", "b.txt": "b\n" };
  const live = { "a.txt": "ONE\ntwo\n", "b.txt": "b\n" };

  // Whole-file writes and deletes of a file that has moved on are refused.
  for (const change of [{ path: "a.txt", new: "mine\n" }, { path: "a.txt", new: null }]) {
    const res = applyChangesToLive(base, live, [change]);
    assert.equal(res.ok, false);
    assert.equal(res.status, 409);
    assert.match(res.error, /a\.txt/);
  }
  // So is creating a file that someone else has created since.
  assert.equal(applyChangesToLive({}, { "new.txt": "theirs" }, [{ path: "new.txt", new: "mine" }]).status, 409);

  // An exact patch elsewhere in the file keeps the newer line, and untouched files merge as before.
  const patched = applyChangesToLive(base, live, [{ path: "a.txt", old: "two", new: "TWO" }, { path: "b.txt", new: "B\n" }]);
  assert.equal(patched.ok, true);
  assert.deepEqual(patched.files, { "a.txt": "ONE\nTWO\n", "b.txt": "B\n" });
  // A patch to text that has since changed is refused.
  assert.equal(applyChangesToLive(base, live, [{ path: "a.txt", old: "one", new: "1" }]).status, 409);
});

test("undoing a version reverses only that version", () => {
  const v1 = { "a.txt": "1", "gone.txt": "g", "c.txt": "c" };
  const v2 = { "a.txt": "2", "added.txt": "n", "c.txt": "c" };
  const v3 = { ...v2, "c.txt": "C" };

  const res = revertVersion(v1, v2, v3);
  assert.equal(res.ok, true);
  assert.deepEqual(res.files, { "a.txt": "1", "gone.txt": "g", "c.txt": "C" });

  const conflict = revertVersion(v1, v2, { ...v3, "a.txt": "3" });
  assert.equal(conflict.status, 409);
  assert.match(conflict.error, /a\.txt/);

  assert.equal(revertVersion(v1, v2, res.files).status, 409);
});

test("security: visitor submissions stay out of the public export, and anonymous writes are limited", () => {
  const bootSrc = fs.readFileSync(path.join(root, "src/boot.ts"), "utf8");
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");

  // Only seeded collections are public, so `answers` is withheld by default.
  const harness = wrapEwaServerPlugin(EWA_DEMOS_SEED.survey["collect.js"]).modules["harness.js"];
  assert.match(harness, /PUBLIC_COLLECTIONS = new Set\(Object\.keys\(SEED_DATA\)\)/);
  assert.match(harness, /!includePrivate && !PUBLIC_COLLECTIONS\.has\(r\.collection\)/);
  assert.match(harness, /result\.html\.replace\("<form", \(\) => FORM_NOTICE/);
  // A changed harness replaces the running plugin.
  assert.equal((bootSrc.match(/:\$\{HARNESS_REVISION\}`/g) || []).length, 2);

  // The full export is behind the owner check.
  const dataRoute = workerSrc.slice(workerSrc.indexOf("const dataMatch"), workerSrc.indexOf('if (subPath === "/pull-requests")'));
  assert.ok(dataRoute.indexOf("if (!owner.ok)") > 0);
  assert.ok(dataRoute.indexOf("if (!owner.ok)") < dataRoute.indexOf("getPublicData(appId, vArg, true)"));

  assert.match(workerSrc, /checkPublicWrite\("items", method, senderPrefix\(request\)\)/);
  assert.match(workerSrc, /checkPublicWrite\("survey", method, senderPrefix\(request\)\)/);
});

test("moderation: only the owner can close or hide a pull request, and hidden ones are not served", () => {
  const bootSrc = fs.readFileSync(path.join(root, "src/boot.ts"), "utf8");
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");

  const route = workerSrc.slice(workerSrc.indexOf("const moderateMatch"), workerSrc.indexOf('if (subPath === "/inbox" && method === "POST")'));
  assert.ok(route.indexOf("if (!owner.ok)") > 0);
  assert.ok(route.indexOf("if (!owner.ok)") < route.indexOf("boot.moderatePullRequest("));
  assert.match(workerSrc, /listPullRequests\(appId, viewer\.ok\)/);

  // Previews and trials read a pull request only when it is not hidden.
  const body = (name) => bootSrc.slice(bootSrc.indexOf(`  async ${name}(`), bootSrc.indexOf("\n  }\n", bootSrc.indexOf(`  async ${name}(`)));
  assert.match(body("getPullRequestFiles"), /AND hidden = 0/);
  assert.match(body("trialPullRequest"), /AND hidden = 0/);
  assert.match(body("mergePullRequest"), /pr\.status === "closed"/);
  assert.match(body("mergePullRequest"), /pr\.hidden/);
  assert.doesNotMatch(bootSrc, /DELETE FROM pull_requests/);
});

test("MCP trial_pr runs server code for the owner, on fresh storage and without bindings or network", () => {
  const bootSrc = fs.readFileSync(path.join(root, "src/boot.ts"), "utf8");
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");

  assert.match(bootSrc, /trialPullRequest\(target, Number\(args\.id\), "owner-mcp", true\)/);
  // The owner check comes before any MCP tool runs.
  const route = workerSrc.slice(workerSrc.indexOf('if (subPath === "/mcp"'));
  assert.ok(route.indexOf("if (!owner.ok)") > 0);
  assert.ok(route.indexOf("if (!owner.ok)") < route.indexOf("boot.handleMcp("));
  // Every loaded worker gets an empty env and no outbound network.
  const loads = bootSrc.match(/this\.env\.LOADER\.get\(/g).length;
  assert.equal(bootSrc.match(/env: \{\},\s*globalOutbound: null,/g).length, loads);
});

test("workbench views and customize panel are wired to their navigation controls", () => {
  const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
  for (const name of ["customize", "fabric", "account"]) {
    const button = html.indexOf(`id="open-${name}-btn"`);
    const panel = html.indexOf(`<section id="${name}-drawer"`);
    assert.ok(button > 0 && button < panel, `${name} button must precede its panel`);
  }
  for (const view of ["apps", "inbox", "prs", "code"]) {
    assert.ok(html.includes(`id="nav-${view}-btn"`), `missing top-bar button for ${view}`);
  }
  const appsStart = html.indexOf('<section id="apps-view"');
  const fabricStart = html.indexOf('<section id="fabric-drawer"');
  const accountStart = html.indexOf('<section id="account-drawer"');
  const customizeStart = html.indexOf('<section id="customize-drawer"');
  const slotsStart = html.indexOf('id="slot-header-extra"');
  assert.ok(appsStart > 0 && appsStart < slotsStart && slotsStart < customizeStart && customizeStart < fabricStart && fabricStart < accountStart);
});

test("inbox: only the owner can list conversations across apps", () => {
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
  const start = workerSrc.indexOf('subPath === "/inbox" && method === "GET"');
  const route = workerSrc.slice(start, workerSrc.indexOf('if (subPath === "/inbox" && method === "POST")'));
  assert.ok(start > 0);
  assert.ok(route.indexOf("if (!owner.ok)") > 0);
  assert.ok(route.indexOf("if (!owner.ok)") < route.indexOf("boot.listInboxThreads("));
});

test("preview token opens one pull request in one app, for one hour", async () => {
  const now = 1_700_000_000_000;
  const token = await createPreviewToken("secret", "beats", 7, now);
  assert.equal(await verifyPreviewToken("secret", token, "beats", 7, now + 3_599_000), true);
  assert.equal(await verifyPreviewToken("secret", token, "beats", 7, now + 3_600_000), false);
  assert.equal(await verifyPreviewToken("secret", token, "beats", 8, now), false);
  assert.equal(await verifyPreviewToken("secret", token, "notes", 7, now), false);
  assert.equal(await verifyPreviewToken("other", token, "beats", 7, now), false);
  assert.equal(await verifyPreviewToken("", token, "beats", 7, now), false);
  // Moving the expiry without the secret breaks the signature.
  assert.equal(await verifyPreviewToken("secret", token.replace(/^\d+/, String(now + 9e9)), "beats", 7, now), false);
  assert.equal(await verifyPreviewToken("secret", "", "beats", 7, now), false);
});

test("client previews check for the owner before reading the pull request", () => {
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
  const shell = workerSrc.slice(workerSrc.indexOf("// 7b2."), workerSrc.indexOf("// 7c."));
  assert.ok(shell.indexOf("if (!owner.ok)") > 0);
  assert.ok(shell.indexOf("if (!owner.ok)") < shell.indexOf("boot.getPullRequestFiles("));
  const files = workerSrc.slice(workerSrc.indexOf("// 7c."), workerSrc.indexOf("// 8. Live versioned"));
  assert.ok(files.indexOf("if (!allowed)") > 0);
  assert.ok(files.indexOf("if (!allowed)") < files.indexOf("boot.getPullRequestFiles("));
});

test("sandboxed previews start workers from blobs without loosening the policy", () => {
  const read = (rel) => fs.readFileSync(path.join(root, rel), "utf8");
  const bridge = read("public/preview-bridge.js");
  assert.match(bridge, /if \(window\.origin === "null"\)/);
  assert.match(bridge, /if \(!\/\^kernel\(:\|\$\)\/\.test\(options\.name \?\? ""\)\) return;/);
  assert.match(read("public/preview-worker.js"), /base\.pathname\.startsWith\("\/assets\/runtime-"\)/);
  const policy = previewFileHeaders("https://example.com")["Content-Security-Policy"];
  assert.ok(policy.startsWith("sandbox allow-scripts allow-forms;"));
  assert.ok(policy.includes("connect-src https://example.com;"));
  // The script is loaded from an opaque origin, so it needs the CORS header, and sync-ewa.mjs
  // regenerates _headers.
  const headers = read("public/_headers");
  assert.match(headers, /\/preview-worker\.js\n  Cache-Control: no-cache\n  Access-Control-Allow-Origin: \*/);
  assert.ok(read("scripts/sync-ewa.mjs").includes(headers.replaceAll("`", "\\`")));
});

const ACCESS = { ACCESS_TEAM_DOMAIN: "team.example", ACCESS_AUD: "lab-aud" };
const RS256 = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) };
const accessKeys = await crypto.subtle.generateKey(RS256, true, ["sign", "verify"]);
const accessJwk = { ...(await crypto.subtle.exportKey("jwk", accessKeys.publicKey)), kid: "k1" };
const accessFetch = async (url) => {
  assert.equal(url, "https://team.example/cdn-cgi/access/certs");
  return Response.json({ keys: [accessJwk] });
};
const base64url = (data) => Buffer.from(data).toString("base64url");
async function accessToken(claims, header = {}, key = accessKeys.privateKey) {
  const body = { aud: ["lab-aud"], iss: "https://team.example", exp: Date.now() / 1000 + 60, ...claims };
  const signed = `${base64url(JSON.stringify({ alg: "RS256", kid: "k1", ...header }))}.${base64url(JSON.stringify(body))}`;
  return `${signed}.${base64url(await crypto.subtle.sign(RS256.name, key, Buffer.from(signed)))}`;
}
const as = (token) => ({ "cf-access-jwt-assertion": token });
const OWNER = as(await accessToken({ email: "owner@example.com" }));
const AGENT = as(await accessToken({ common_name: "abc.access", sub: "" }));

test("Access tokens tell the owner from an agent, and invalid ones are refused", async () => {
  const who = (token, config = ACCESS) => identify(new Request("https://ewa.example/_fabric/admin", { headers: token ? as(token) : {} }), config, accessFetch);
  assert.deepEqual(await who(OWNER["cf-access-jwt-assertion"]), { role: "owner", name: "owner@example.com" });
  assert.equal((await who(AGENT["cf-access-jwt-assertion"])).role, "owner-agent");
  assert.equal(await who(OWNER["cf-access-jwt-assertion"], {}), null);

  const email = "owner@example.com";
  const stranger = await crypto.subtle.generateKey(RS256, true, ["sign", "verify"]);
  const [head, , signature] = OWNER["cf-access-jwt-assertion"].split(".");
  const refused = {
    none: "",
    garbage: "a.b.c",
    "no identity": await accessToken({}),
    "other application": await accessToken({ email, aud: ["other"] }),
    "other team": await accessToken({ email, iss: "https://other.example" }),
    expired: await accessToken({ email, exp: Date.now() / 1000 - 1 }),
    "no expiry": await accessToken({ email, exp: undefined }),
    "not valid yet": await accessToken({ email, nbf: Date.now() / 1000 + 600 }),
    "other key": await accessToken({ email }, {}, stranger.privateKey),
    "unknown key": await accessToken({ email }, { kid: "k2" }),
    unsigned: await accessToken({ email }, { alg: "none" }),
    "changed claims": `${head}.${base64url(JSON.stringify({ email, aud: ["lab-aud"], iss: "https://team.example", exp: 9e9 }))}.${signature}`,
  };
  for (const [name, token] of Object.entries(refused)) assert.equal(await who(token), null, name);

  resetAccessCache();
  const down = async () => new Response("", { status: 500 });
  assert.equal(await identify(new Request("https://ewa.example/_fabric/admin", { headers: OWNER }), ACCESS, down), null);
});

test("Cloudflare sign-in checks who is calling before it starts a session or runs a tool", () => {
  const workerSrc = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
  const route = workerSrc.slice(workerSrc.indexOf('subPath === "/admin"'), workerSrc.indexOf("// Passkey & account auth endpoints"));
  const check = route.indexOf("if (!who) return");
  assert.ok(check > 0);
  assert.ok(check < route.indexOf("boot.handleMcp("));
  assert.ok(route.indexOf('who.role !== "owner-agent" || request.headers.has("origin")') < route.indexOf("boot.handleMcp("));
  assert.ok(route.indexOf('if (who.role !== "owner") return') > 0);
  assert.ok(route.indexOf('if (who.role !== "owner") return') < route.indexOf("boot.startAccessOwnerSession("));

  const reply = workerSrc.slice(workerSrc.indexOf("const replyMatch"), workerSrc.indexOf('subPath === "/source"'));
  assert.ok(reply.indexOf("if (!owner.ok)") > 0);
  assert.ok(reply.indexOf("if (!owner.ok)") < reply.indexOf("boot.addOwnerReply("));
});
