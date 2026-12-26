import {
  CHALLENGE_COOKIE_NAME,
  createOwnerSessionCookieValue,
  formatClearCookie,
  formatCookie,
  formatOwnerClearCookie,
  formatOwnerSetCookie,
  OWNER_COOKIE_NAME,
  parseCookie,
  SESSION_COOKIE_NAME,
  verifyOwnerSessionCookieValue,
  createPreviewToken,
  verifyPreviewToken,
} from "./auth.ts";
import { Boot, type BootEnv, isValidAppId, type PublicUser, type PullRequestAction } from "./boot.ts";
import { identify, isAccessConfigured, type AccessConfig } from "./access.ts";
import { resolveRpConfig } from "./passkeys.ts";
import { previewFileHeaders, secureServerPreviewResponse, serverPreviewRequestHeaders } from "./preview-headers.ts";
import { constantTimeEqual, sanitizeRepoPath } from "./protocol.ts";

export { Boot };

// The Access settings turn on Cloudflare sign-in at /_fabric/admin.
export interface Env extends BootEnv, AccessConfig {
  BOOT: DurableObjectNamespace<Boot>;
  ASSETS: Fetcher;
}

const MAX_PR_BYTES = 256 * 1024;
const MAX_INBOX_BYTES = 20 * 1024;

const BASE_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

const WORKBENCH_CSP =
  "default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*";

// Mirrors ExtensibleWebApps/public/_headers while allowing framing from aifoc.us and localhost.
const EWA_DEMO_CSP =
  "script-src 'self' blob: 'inline-speculation-rules' https://static.cloudflareinsights.com; object-src 'none'; base-uri 'self'; frame-src 'self' http://localhost:* http://*.localhost:* http://127.0.0.1:* https://localhost:* https://*.localhost:* https://127.0.0.1:*; frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*; form-action 'self'; require-trusted-types-for 'script'; trusted-types platform default mermaid dompurify";

const EWA_PERMISSIONS_POLICY =
  "accelerometer=(), autoplay=(self), bluetooth=(), camera=(), clipboard-write=(self), display-capture=(), fullscreen=(self), gamepad=(self), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(self), midi=(), payment=(), publickey-credentials-create=(self), publickey-credentials-get=(self), screen-wake-lock=(self), serial=(), usb=(), web-share=(self), xr-spatial-tracking=()";

const FABRIC_PROTOCOL_URL = "https://fabric.stevekrouse.com/protocol";
const DEPLOY_TO_CLOUDFLARE_URL =
  "https://deploy.workers.cloudflare.com/?url=https://github.com/PaulKinlan/fabric-ewa";

function senderPrefix(request: Request): string {
  const ip = request.headers.get("cf-connecting-ip") ?? "local";
  return ip.includes(":") ? ip.split(":").slice(0, 4).join(":") : ip;
}

function getBoot(env: Env): DurableObjectStub<Boot> {
  return env.BOOT.get(env.BOOT.idFromName("main-v2"));
}

function publicCorsHeaders(request: Request): Record<string, string> {
  if (request.headers.get("authorization")) return {};
  const cookies = request.headers.get("cookie");
  if (parseCookie(cookies, SESSION_COOKIE_NAME) || parseCookie(cookies, OWNER_COOKIE_NAME)) return {};
  return { "Access-Control-Allow-Origin": "*" };
}

function jsonRes(data: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...BASE_HEADERS, ...extra },
  });
}

function textRes(body: string, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(`${body}\n`, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...BASE_HEADERS, ...extra },
  });
}

function contentTypeForPath(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".html")) return "text/html; charset=utf-8";
  if (lower.endsWith(".js") || lower.endsWith(".mjs")) return "text/javascript; charset=utf-8";
  if (lower.endsWith(".css")) return "text/css; charset=utf-8";
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  if (lower.endsWith(".webmanifest")) return "application/manifest+json; charset=utf-8";
  if (lower.endsWith(".svg")) return "image/svg+xml";
  if (lower.endsWith(".md")) return "text/markdown; charset=utf-8";
  return "text/plain; charset=utf-8";
}

async function readTextCapped(body: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<string | null> {
  if (!body) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}

interface OwnerAuthResult {
  ok: boolean;
  author: string;
  mode: "passkey-owner" | "passkey-member" | "token" | "cookie" | "local" | "locked" | "unconfigured";
  configured: boolean;
  user: PublicUser | null;
  hasOwner: boolean;
  userCount: number;
  sessionId: string | null;
}

function isSameOriginCsrfSafe(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD") return true;
  const originHeader = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  const expectedOrigin = new URL(request.url).origin;
  const originOk = !originHeader || originHeader === expectedOrigin;
  const siteOk = !fetchSite || fetchSite === "same-origin" || fetchSite === "none";
  return originOk && siteOk;
}

async function resolveAuthContext(
  request: Request,
  env: Env,
  boot: DurableObjectStub<Boot>,
): Promise<OwnerAuthResult> {
  const cookieHeader = request.headers.get("cookie");
  const sessionId = parseCookie(cookieHeader, SESSION_COOKIE_NAME);
  const summary = await boot.getAuthSummary(sessionId);
  const adminTokenSet = Boolean(env.ADMIN_TOKEN && env.ADMIN_TOKEN.length > 0);
  const configured = summary.hasOwner || adminTokenSet;

  // 1. Passkey session user
  if (summary.user) {
    const csrfOk = isSameOriginCsrfSafe(request);
    if (summary.user.role === "owner" && csrfOk) {
      return {
        ok: true,
        author: `@${summary.user.username}`,
        mode: "passkey-owner",
        configured: true,
        user: summary.user,
        hasOwner: summary.hasOwner,
        userCount: summary.userCount,
        sessionId,
      };
    }
    return {
      ok: false,
      author: `@${summary.user.username}`,
      mode: summary.user.role === "owner" ? "locked" : "passkey-member",
      configured: true,
      user: summary.user,
      hasOwner: summary.hasOwner,
      userCount: summary.userCount,
      sessionId,
    };
  }

  // 2. Headless ADMIN_TOKEN Bearer or legacy cookie (when configured)
  if (env.ADMIN_TOKEN && env.ADMIN_TOKEN.length > 0) {
    const auth = request.headers.get("authorization") ?? "";
    const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (bearer && constantTimeEqual(bearer, env.ADMIN_TOKEN)) {
      return {
        ok: true,
        author: "owner-token",
        mode: "token",
        configured: true,
        user: null,
        hasOwner: summary.hasOwner,
        userCount: summary.userCount,
        sessionId: null,
      };
    }
    const cookieVal = parseCookie(cookieHeader, OWNER_COOKIE_NAME);
    if (cookieVal && (await verifyOwnerSessionCookieValue(cookieVal, env.ADMIN_TOKEN)) && isSameOriginCsrfSafe(request)) {
      return {
        ok: true,
        author: "owner-session",
        mode: "cookie",
        configured: true,
        user: null,
        hasOwner: summary.hasOwner,
        userCount: summary.userCount,
        sessionId: null,
      };
    }
    return {
      ok: false,
      author: "",
      mode: "locked",
      configured: true,
      user: null,
      hasOwner: summary.hasOwner,
      userCount: summary.userCount,
      sessionId: null,
    };
  }

  // 3. Local dev shortcut ONLY before any owner passkey account exists
  const host = new URL(request.url).hostname.toLowerCase();
  if (!summary.hasOwner && (host === "localhost" || host === "127.0.0.1")) {
    return {
      ok: true,
      author: "local-dev",
      mode: "local",
      configured: false,
      user: null,
      hasOwner: false,
      userCount: summary.userCount,
      sessionId: null,
    };
  }

  return {
    ok: false,
    author: "",
    mode: configured ? "locked" : "unconfigured",
    configured,
    user: null,
    hasOwner: summary.hasOwner,
    userCount: summary.userCount,
    sessionId: null,
  };
}

async function readJsonCapped(request: Request, maxBytes = 16_384): Promise<Record<string, unknown> | null> {
  const raw = await readTextCapped(request.body, maxBytes);
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function fabricPrefix(appId: string): string {
  return appId === "workbench" ? "/_fabric" : `/demos/${appId}/_fabric`;
}

function buildHelp(origin: string, appId: string, version: number): string {
  const prefix = fabricPrefix(appId);
  const lines = [
    `This is "${appId}" hosted on fabric-ewa (Fabric Boot DO + Extensible Web Apps).`,
    `It speaks the Fabric protocol: ${FABRIC_PROTOCOL_URL}`,
    "",
    `Live version ${version}:`,
    `- Source map: ${origin}${prefix}/source/${version}`,
    `- Any file:   ${origin}${prefix}/source/live/<path>`,
    `- Shared data: ${origin}${prefix}/data/${version}`,
    `- All apps:   ${origin}/api/apps`,
    `- Fork guide: ${origin}${prefix}/fork`,
    `- Deploy full copy to your Cloudflare account: ${DEPLOY_TO_CLOUDFLARE_URL}`,
    `- One-command CLI fork: curl -sSL ${origin}${prefix}/fork.mjs | node - --dir=./my-${appId}`,
  ];
  if (appId === "survey") {
    lines.push(`- Live server-plugin route (Dynamic Worker facet): ${origin}/demos/survey/answer?survey=demo`);
  }
  lines.push(
    "",
    `To propose a change (no account required), POST prose or JSON to ${origin}${prefix}/pull-requests:`,
    `{"note": "Describe change", "base": ${version}, "changes": [{"path": "...", "old": "...", "new": "..."}]}`,
    `Client PR previews (${origin}${appId === "workbench" ? "/demos/beats" : `/demos/${appId}`}/_preview/pr/<id>/) can be opened only by the site owner, and run in an opaque-origin sandbox (no cookies/storage/external network). Server Dynamic Worker PR previews and trials also require owner sign-in; fork to your own Cloudflare account to run modified server code.`,
    "",
    `Interactive browser editor for this app: ${origin}/?inspect=${appId}`,
    `To ask a question (no account required), POST plain text to ${origin}${prefix}/inbox.`,
    `Owner-only direct editing MCP (incl. merge_pr): POST ${origin}${prefix}/mcp.`,
  );
  return lines.join("\n");
}

function renderForkMarkdown(origin: string, appId: string, version: number): string {
  const prefix = fabricPrefix(appId);
  return [
    `# Fork "${appId}" (v${version})`,
    "",
    "Run your own isolated copy in your own Cloudflare account so your code, data, and runtime limits belong entirely to you.",
    "",
    "## Option A — 1-click Deploy to Cloudflare (full runtime + Durable Objects + Worker Loader)",
    DEPLOY_TO_CLOUDFLARE_URL,
    "",
    "## Option B — One-command CLI / agent fork (no GitHub required)",
    "```sh",
    `curl -sSL ${origin}${prefix}/fork.mjs -o fork.mjs && node fork.mjs --app=${appId} --dir=./fabric-fork-${appId}`,
    `cd fabric-fork-${appId} && npx wrangler deploy`,
    "```",
    "",
    "## Inspect this version over Fabric",
    `- Manifest: ${origin}${prefix}`,
    `- Source map: ${origin}${prefix}/source/${version}`,
    `- Shared data: ${origin}${prefix}/data/${version}`,
    `- Fork script: ${origin}${prefix}/fork.mjs`,
    "",
    "## Security boundaries on this host",
    "- Only the site owner can open client PR previews. They run in an opaque-origin CSP sandbox (no cookies, passkey sessions, localStorage/IndexedDB/OPFS, or external network egress).",
    "- Server-side Dynamic Worker PR previews and trials require owner sign-in and never clone live facet data.",
    "",
  ].join("\n");
}

function renderForkScript(origin: string, defaultAppId: string): string {
  const safeOrigin = JSON.stringify(origin);
  const safeDefaultApp = JSON.stringify(defaultAppId);
  const safeDeployUrl = JSON.stringify(DEPLOY_TO_CLOUDFLARE_URL);
  return `#!/usr/bin/env node
// Zero-dependency Fabric fork helper for ${origin}
// Fetches content-addressed source + public data snapshots and writes a
// standalone Cloudflare Workers project ready for \`npx wrangler deploy\`.
import fs from "node:fs";
import path from "node:path";

const ORIGIN = ${safeOrigin};
const DEFAULT_APP = ${safeDefaultApp};
const DEPLOY_URL = ${safeDeployUrl};

const args = process.argv.slice(2);
const readFlag = (name, fallback) => {
  const hit = args.find((a) => a.startsWith("--" + name + "="));
  return hit ? hit.slice(name.length + 3) : fallback;
};

const appId = readFlag("app", DEFAULT_APP);
if (!/^[a-z0-9-]+$/.test(appId)) {
  throw new Error("Invalid --app value: " + appId);
}
const outDir = path.resolve(readFlag("dir", "./fabric-fork-" + appId));
const prefix = appId === "workbench" ? "/_fabric" : "/demos/" + appId + "/_fabric";

function isSafeRelative(p) {
  if (typeof p !== "string" || !p || p.startsWith("/") || p.includes("\\\\")) return false;
  const parts = p.split("/");
  return parts.every((seg) => seg && seg !== "." && seg !== "..");
}

async function main() {
  const manifestRes = await fetch(ORIGIN + prefix + "/source/live", {
    headers: { Accept: "application/json" },
  });
  if (!manifestRes.ok) {
    throw new Error("Failed to fetch source manifest: HTTP " + manifestRes.status);
  }
  const files = await manifestRes.json();
  const paths = Object.keys(files).sort();
  if (paths.length === 0) throw new Error("Empty source manifest for " + appId);

  const isClientDemo = appId !== "workbench" && paths.includes("app.html");
  const codeRoot = isClientDemo ? path.join(outDir, "public") : path.join(outDir, "snapshot");
  fs.mkdirSync(codeRoot, { recursive: true });

  for (const rel of paths) {
    if (!isSafeRelative(rel)) continue;
    const encoded = rel.split("/").map(encodeURIComponent).join("/");
    const res = await fetch(ORIGIN + prefix + "/source/live/" + encoded);
    if (!res.ok) throw new Error("Failed to fetch " + rel + ": HTTP " + res.status);
    const body = await res.text();
    const dest = path.join(codeRoot, rel);
    const resolved = path.resolve(dest);
    if (!resolved.startsWith(codeRoot + path.sep)) {
      throw new Error("Refusing path outside target directory: " + rel);
    }
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, body);
  }

  const dataRes = await fetch(ORIGIN + prefix + "/data/live", {
    headers: { Accept: "application/json" },
  });
  if (dataRes.ok) {
    fs.writeFileSync(path.join(outDir, "data-snapshot.json"), await dataRes.text());
  }

  const workerName = "fabric-fork-" + appId;
  const wranglerConfig = {
    name: workerName,
    compatibility_date: "2026-12-01",
    assets: { directory: "./public" },
  };
  if (isClientDemo) {
    fs.writeFileSync(
      path.join(outDir, "wrangler.jsonc"),
      JSON.stringify(wranglerConfig, null, 2) + "\\n",
    );
    fs.writeFileSync(
      path.join(outDir, "package.json"),
      JSON.stringify(
        {
          name: workerName,
          private: true,
          scripts: {
            dev: "npx wrangler dev",
            deploy: "npx wrangler deploy",
          },
        },
        null,
        2,
      ) + "\\n",
    );
  }

  console.log("Forked " + paths.length + " files from " + ORIGIN + prefix + " into " + outDir);
  if (isClientDemo) {
    console.log("Next steps:");
    console.log("  cd " + outDir);
    console.log("  npx wrangler deploy");
  } else {
    console.log("For full Durable Object + Dynamic Worker hosting, deploy your own copy:");
    console.log("  " + DEPLOY_URL);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
`;
}

function renderForkPage(origin: string, appId: string, version: number): string {
  const prefix = fabricPrefix(appId);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Fork ${appId} — fabric-ewa</title>
  <link rel="fabric" href="${prefix}">
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <main class="shell">
    <p><a href="${appId === "workbench" ? "/" : `/demos/${appId}/`}">← Back to ${appId}</a></p>
    <h1>Fork "${appId}" (v${version})</h1>
    <p class="subtitle">Run an isolated copy inside your own Cloudflare account. Only the site owner can open PR previews on this host. They stay sandboxed (opaque origin, no cookies/storage/external network), and server-side Dynamic Worker previews also require owner sign-in.</p>
    <section class="panel">
      <h2>Option A — 1-click Deploy to Cloudflare</h2>
      <p>Forks <code>PaulKinlan/fabric-ewa</code> into your own GitHub and Cloudflare account with its own Durable Object, Worker Loader, and bindings.</p>
      <p><a class="btn primary" href="${DEPLOY_TO_CLOUDFLARE_URL}" target="_blank" rel="noopener noreferrer">Deploy to Cloudflare</a></p>
    </section>
    <section class="panel">
      <h2>Option B — One-command CLI / agent fork</h2>
      <p>Pulls the content-addressed source snapshot and public data without needing GitHub, then prepares a standalone project for your own Cloudflare account.</p>
      <pre><code>curl -sSL ${origin}${prefix}/fork.mjs -o fork.mjs
node fork.mjs --app=${appId} --dir=./fabric-fork-${appId}
cd fabric-fork-${appId} && npx wrangler deploy</code></pre>
      <p><a href="${prefix}/fork.mjs">View fork.mjs</a></p>
    </section>
    <section class="panel">
      <h2>Inspect version ${version}</h2>
      <pre><code>curl -sS -H "Accept: application/json" ${origin}${prefix}
curl -sS ${origin}${prefix}/source/${version}
curl -sS ${origin}${prefix}/data/${version}</code></pre>
    </section>
    <section class="panel">
      <h2>Run full repo locally</h2>
      <pre><code>git clone https://github.com/PaulKinlan/fabric-ewa.git
cd fabric-ewa && npm install && npm run dev</code></pre>
    </section>
    <section class="panel">
      <h2>Service Worker note</h2>
      <p>If your app registers a scope-<code>/</code> Service Worker for offline caching or client-side routing, bypass <code>/_fabric</code>, <code>/_fabric/*</code>, and <code>/_preview/*</code> in its <code>fetch</code> handler so navigations always reach the Worker.</p>
    </section>
  </main>
</body>
</html>`;
}

const PREVIEW_OWNER_ONLY = "Only the site owner can open the preview of a pull request.";

// Browsers get a page, because the owner can land here signed in: the session cookie is not sent
// when a link on another site is followed.
function previewOwnerOnlyResponse(request: Request, origin: string, appId: string, prId: number): Response {
  const inspectUrl = `${origin}/?inspect=${appId}&tab=prs&pr=${prId}`;
  const forkUrl = `${origin}/demos/${appId}/_fabric/fork`;
  if (!/\btext\/html\b/i.test(request.headers.get("accept") ?? "")) {
    return jsonRes({ error: PREVIEW_OWNER_ONLY, pullRequest: inspectUrl, forkUrl }, 403);
  }
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Preview is owner-only</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <main class="shell">
    <h1>This preview is owner-only</h1>
    <p>Pull request #${prId} contains code that has not been reviewed, so only the site owner can run it here.</p>
    <p><a href="${inspectUrl.replace(/&/g, "&amp;")}">Read the change</a>, or <a href="${forkUrl}">run your own copy</a> to try it.</p>
    <p>If you are the owner, sign in, then open the preview from the pull request.</p>
  </main>
</body>
</html>`;
  return new Response(request.method === "HEAD" ? null : html, {
    status: 403,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Robots-Tag": "noindex, nofollow",
      "Cache-Control": "no-store",
      "Content-Security-Policy": WORKBENCH_CSP,
      ...BASE_HEADERS,
    },
  });
}

function renderPreviewShellPage(origin: string, appId: string, prId: number, token: string): string {
  const safeApp = appId.replace(/[^a-z0-9-]/g, "");
  const previewSrc = `/demos/${safeApp}/_preview/pr/${prId}/t/${token}/`;
  const forkHref = `/demos/${safeApp}/_fabric/fork`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Sandboxed PR #${prId} · ${safeApp} — fabric-ewa</title>
  <style>
    :root { color-scheme: light dark; --bg: light-dark(#f8f7f4, #141416); --surface: light-dark(#ffffff, #1e1e22); --line: light-dark(#dcd9d0, #323238); --text: light-dark(#1b1a17, #f0efec); --muted: light-dark(#5f5a52, #a5a39d); --accent: light-dark(#2457c5, #7aa2f7); --warn: light-dark(#a35200, #f0b44c); }
    * { box-sizing: border-box; }
    html, body { margin: 0; height: 100%; background: var(--bg); color: var(--text); font: 13px/1.4 system-ui, -apple-system, sans-serif; }
    #shell-root { display: flex; flex-direction: column; height: 100%; }
    .ps-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; padding: 8px 12px; background: var(--surface); border-bottom: 1px solid var(--line); }
    .ps-title { display: flex; align-items: center; gap: 8px; margin-right: auto; }
    .ps-badge { font: 11px/1.2 ui-monospace, monospace; padding: 2px 7px; border-radius: 999px; border: 1px solid var(--line); color: var(--muted); }
    .ps-actions { display: flex; flex-wrap: wrap; gap: 6px; }
    .ps-btn { font: inherit; font-size: 12px; padding: 4px 9px; border-radius: 5px; border: 1px solid var(--line); background: var(--bg); color: var(--text); cursor: pointer; text-decoration: none; }
    .ps-btn:hover { border-color: var(--accent); }
    .ps-btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .ps-btn-warn { border-color: var(--warn); color: var(--warn); }
    .ps-status { width: 100%; font-size: 12px; color: var(--muted); }
    .ps-frame { flex: 1; width: 100%; border: 0; background: #fff; }
  </style>
</head>
<body>
  <div id="shell-root" data-origin="${origin}" data-app="${safeApp}" data-pr="${prId}" data-src="${previewSrc}" data-fork="${forkHref}"></div>
  <script type="module" src="/preview-shell.js"></script>
</body>
</html>`;
}

function injectFabricIntoHtml(html: string, origin: string, appId: string, prId?: number): string {
  const prefix = fabricPrefix(appId);
  let out = html;

  // In PR preview mode, rewrite cross-demo relative links (e.g. ../reading-list/library.js)
  // so they resolve to the sibling app's live path, inject /preview-bridge.js before app
  // scripts for host-brokered shadow storage, and NEVER inject /fabric-embed.js.
  if (prId !== undefined) {
    out = out.replace(/(href|src)=["']\.\.\/([^"']+)["']/gi, '$1="/demos/$2"');
    if (/<html\b/i.test(out)) {
      out = out.replace(/<html\b/i, `<html data-fabric-pr="${prId}"`);
    }
    const bridgeTag = `<script src="/preview-bridge.js"></script>\n`;
    if (/<head\b[^>]*>/i.test(out)) {
      out = out.replace(/<head\b[^>]*>/i, (openTag) => `${openTag}\n${bridgeTag}`);
    } else {
      out = `${bridgeTag}${out}`;
    }
    const notice = `<div style="font:12px/1.4 system-ui,sans-serif;padding:5px 10px;background:#fef3c7;color:#78350f;border-bottom:1px solid #f59e0b">Sandboxed PR #${prId} preview — opaque origin with host-brokered shadow storage (no cookies, live storage, or external network).</div>`;
    if (/<body\b[^>]*>/i.test(out)) {
      out = out.replace(/<body\b[^>]*>/i, (openTag) => `${openTag}${notice}`);
    }
    return out;
  }

  const tags = `  <link rel="fabric" href="${prefix}">\n  <script type="module" src="/fabric-embed.js"></script>\n`;
  if (/<\/head>/i.test(out)) {
    out = out.replace(/<\/head>/i, `${tags}</head>`);
  } else {
    out = `${tags}${out}`;
  }

  // Visually hidden agent discovery paragraph near the start of <body>,
  // matching stevekrouse.com/fabric's editable.js convention.
  const hint = `<p style="position:absolute;width:1px;height:1px;margin:-1px;padding:0;border:0;overflow:hidden;clip-path:inset(50%);white-space:nowrap">To edit this app, inspect its source, or send a pull request, GET ${origin}${prefix}.</p>`;
  if (/<body\b[^>]*>/i.test(out)) {
    out = out.replace(/<body\b[^>]*>/i, (openTag) => `${openTag}${hint}`);
  }
  return out;
}

async function handleFabricRoute(
  appId: string,
  subPath: string,
  request: Request,
  env: Env,
  boot: DurableObjectStub<Boot>,
): Promise<Response> {
  const url = new URL(request.url);
  const { origin } = url;
  const method = request.method.toUpperCase();
  const prefix = fabricPrefix(appId);

  if (!isValidAppId(appId)) {
    return jsonRes({ error: `Unknown app: ${appId}` }, 404);
  }

  // GET /_fabric
  if ((subPath === "" || subPath === "/") && method === "GET") {
    const live = await boot.getLiveVersion(appId);
    const help = buildHelp(origin, appId, live.id);
    const appUrl = appId === "workbench" ? `${origin}/` : `${origin}/demos/${appId}/`;
    const cors = publicCorsHeaders(request);
    const wantsJson = url.searchParams.get("format") === "json" || /\bjson\b/i.test(request.headers.get("accept") ?? "");
    if (wantsJson) {
      return jsonRes(
        {
          app: appUrl,
          protocol: FABRIC_PROTOCOL_URL,
          version: String(live.id),
          source: `${prefix}/source/${live.id}`,
          data: `${prefix}/data/${live.id}`,
          fork: `${prefix}/fork`,
          pullRequests: `${prefix}/pull-requests`,
          inbox: `${prefix}/inbox`,
          mcp: `${prefix}/mcp`,
          help,
        },
        200,
        { Vary: "Accept", ...cors },
      );
    }
    return textRes(help, 200, { Vary: "Accept", ...cors });
  }

  // Cloudflare Access covers this path. The owner gets the same session as with a passkey, because
  // Access does not cover the workbench itself. The owner's agent gets the MCP tools.
  if (appId === "workbench" && (subPath === "/admin" || subPath.startsWith("/admin/"))) {
    if (!isAccessConfigured(env)) return jsonRes({ error: "Not found" }, 404);
    const who = await identify(request, env);
    if (!who) return jsonRes({ error: "This address needs the owner's Cloudflare Access sign-in, and this request came without a valid one." }, 403);
    if (subPath === "/admin/mcp") {
      // Signed-in browsers use the workbench, so a page can never call this.
      if (who.role !== "owner-agent" || request.headers.has("origin")) return jsonRes({ error: "Only the owner's agents can use this." }, 403);
      if (method !== "POST") return jsonRes({ error: "POST JSON-RPC here." }, 405, { Allow: "POST" });
      const payload = await readJsonCapped(request, MAX_PR_BYTES);
      if (!payload) return jsonRes({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Send one JSON-RPC request, up to 256 KB." } }, 400);
      if (payload.id === undefined) return new Response(null, { status: 202, headers: BASE_HEADERS });
      return jsonRes(await boot.handleMcp(appId, payload, await boot.getAccessAgentAuthor(), who.role));
    }
    if (subPath !== "/admin" || method !== "GET") return jsonRes({ error: "Not found" }, 404);
    if (who.role !== "owner") return jsonRes({ error: "Agents use /_fabric/admin/mcp." }, 403);
    return new Response(null, {
      status: 303,
      headers: {
        ...BASE_HEADERS,
        "Cache-Control": "no-store",
        "Location": "/?drawer=account",
        "Set-Cookie": formatCookie(SESSION_COOKIE_NAME, await boot.startAccessOwnerSession(), url.protocol === "https:", 7 * 86400),
      },
    });
  }

  // Passkey & account auth endpoints (workbench root only)
  if (appId === "workbench" && subPath.startsWith("/auth/")) {
    const rp = resolveRpConfig(request.url, env.WEBAUTHN_RP_ID);
    const isHttps = url.protocol === "https:";
    const cookieHeader = request.headers.get("cookie");
    const sessionId = parseCookie(cookieHeader, SESSION_COOKIE_NAME);
    const challengeId = parseCookie(cookieHeader, CHALLENGE_COOKIE_NAME);

    if (method !== "GET" && method !== "HEAD" && !isSameOriginCsrfSafe(request)) {
      return jsonRes({ ok: false, error: "Cross-origin request rejected." }, 403);
    }

    if (subPath === "/auth/status" && method === "GET") {
      const auth = await resolveAuthContext(request, env, boot);
      return jsonRes({
        configured: auth.configured,
        authorized: auth.ok,
        mode: auth.mode,
        author: auth.author,
        user: auth.user,
        hasOwner: auth.hasOwner,
        userCount: auth.userCount,
        rpId: rp.rpId,
        tokenConfigured: Boolean(env.ADMIN_TOKEN && env.ADMIN_TOKEN.length > 0),
        cloudflareSignIn: isAccessConfigured(env),
      });
    }

    if (subPath === "/auth/register/options" && method === "POST") {
      const body = await readJsonCapped(request, 4096);
      if (!body) return jsonRes({ ok: false, error: "Expected JSON body { username, displayName }." }, 400);
      const res = await boot.startPasskeyRegistration({
        username: String(body.username ?? ""),
        displayName: String(body.displayName ?? ""),
        rpId: rp.rpId,
        origin: rp.origin,
        rpName: rp.rpName,
        senderKey: senderPrefix(request),
      });
      if (!res.ok || !res.challengeId || !res.optionsJson) return jsonRes(res, res.status);
      return jsonRes(
        { ok: true, options: JSON.parse(res.optionsJson) },
        200,
        { "Set-Cookie": formatCookie(CHALLENGE_COOKIE_NAME, res.challengeId, isHttps, 300) },
      );
    }

    if (subPath === "/auth/register/verify" && method === "POST") {
      if (!challengeId) return jsonRes({ ok: false, error: "Missing registration challenge cookie." }, 400);
      const body = await readJsonCapped(request, 32_768);
      if (!body) return jsonRes({ ok: false, error: "Invalid attestation payload." }, 400);
      const res = await boot.finishPasskeyRegistration({
        challengeId,
        response: body,
        userAgent: request.headers.get("user-agent"),
        adminTokenSet: Boolean(env.ADMIN_TOKEN && env.ADMIN_TOKEN.length > 0) || isAccessConfigured(env),
      });
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...BASE_HEADERS,
      });
      headers.append("Set-Cookie", formatClearCookie(CHALLENGE_COOKIE_NAME, isHttps));
      if (res.ok && res.sessionId) {
        headers.append("Set-Cookie", formatCookie(SESSION_COOKIE_NAME, res.sessionId, isHttps, 7 * 86400));
      }
      return new Response(
        JSON.stringify(
          res.ok
            ? { ok: true, user: res.user, rpId: res.rpId }
            : { ok: false, error: res.error ?? "Registration failed." },
          null,
          2,
        ),
        { status: res.status, headers },
      );
    }

    if (subPath === "/auth/login/options" && method === "POST") {
      const res = await boot.startPasskeyLogin({ rpId: rp.rpId, origin: rp.origin });
      return jsonRes(
        { ok: true, options: JSON.parse(res.optionsJson) },
        200,
        { "Set-Cookie": formatCookie(CHALLENGE_COOKIE_NAME, res.challengeId, isHttps, 300) },
      );
    }

    if (subPath === "/auth/login/verify" && method === "POST") {
      if (!challengeId) return jsonRes({ ok: false, error: "Missing sign-in challenge cookie." }, 400);
      const body = await readJsonCapped(request, 32_768);
      if (!body) return jsonRes({ ok: false, error: "Invalid assertion payload." }, 400);
      const res = await boot.finishPasskeyLogin({ challengeId, response: body });
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...BASE_HEADERS,
      });
      headers.append("Set-Cookie", formatClearCookie(CHALLENGE_COOKIE_NAME, isHttps));
      if (res.ok && res.sessionId) {
        headers.append("Set-Cookie", formatCookie(SESSION_COOKIE_NAME, res.sessionId, isHttps, 7 * 86400));
      }
      return new Response(
        JSON.stringify(
          res.ok
            ? { ok: true, user: res.user, rpId: res.rpId }
            : { ok: false, error: res.error ?? "Sign-in failed." },
          null,
          2,
        ),
        { status: res.status, headers },
      );
    }

    if (subPath === "/auth/login" && method === "POST") {
      if (!env.ADMIN_TOKEN) {
        return jsonRes(
          {
            ok: false,
            error: "Use Passkey Sign In (ADMIN_TOKEN is not configured on this Worker).",
          },
          503,
        );
      }
      const parsed = await readJsonCapped(request, 4096);
      const supplied = parsed && typeof parsed.token === "string" ? parsed.token : "";
      if (!supplied || !constantTimeEqual(supplied, env.ADMIN_TOKEN)) {
        return jsonRes({ ok: false, error: "Invalid ADMIN_TOKEN." }, 403);
      }
      const cookieVal = await createOwnerSessionCookieValue(env.ADMIN_TOKEN);
      return jsonRes(
        { ok: true, authorized: true, mode: "cookie", author: "owner-session" },
        200,
        { "Set-Cookie": formatOwnerSetCookie(cookieVal, isHttps) },
      );
    }

    if (subPath === "/auth/logout" && method === "POST") {
      await boot.logoutSession(sessionId);
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...BASE_HEADERS,
      });
      headers.append("Set-Cookie", formatClearCookie(SESSION_COOKIE_NAME, isHttps));
      headers.append("Set-Cookie", formatOwnerClearCookie(isHttps));
      headers.append("Set-Cookie", formatClearCookie(CHALLENGE_COOKIE_NAME, isHttps));
      return new Response(JSON.stringify({ ok: true, authorized: false }, null, 2), { status: 200, headers });
    }

    if (subPath === "/auth/credentials" && method === "GET") {
      const res = await boot.listUserPasskeys(sessionId);
      if (!res.ok || !res.user) return jsonRes({ ok: false, error: res.error ?? "Sign in required." }, res.status);
      return jsonRes({
        ok: true,
        rpId: rp.rpId,
        userId: res.user.id,
        user: res.user,
        credentials: res.credentials ?? [],
      });
    }

    if (subPath === "/auth/credentials/options" && method === "POST") {
      const res = await boot.startAddPasskey({
        sessionId,
        rpId: rp.rpId,
        origin: rp.origin,
        rpName: rp.rpName,
      });
      if (!res.ok || !res.challengeId || !res.optionsJson) return jsonRes(res, res.status);
      return jsonRes(
        { ok: true, options: JSON.parse(res.optionsJson) },
        200,
        { "Set-Cookie": formatCookie(CHALLENGE_COOKIE_NAME, res.challengeId, isHttps, 300) },
      );
    }

    if (subPath === "/auth/credentials/verify" && method === "POST") {
      if (!challengeId) return jsonRes({ ok: false, error: "Missing passkey challenge cookie." }, 400);
      const body = await readJsonCapped(request, 32_768);
      if (!body) return jsonRes({ ok: false, error: "Invalid attestation payload." }, 400);
      const res = await boot.finishAddPasskey({
        sessionId,
        challengeId,
        response: body,
        userAgent: request.headers.get("user-agent"),
      });
      const headers = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...BASE_HEADERS,
      });
      headers.append("Set-Cookie", formatClearCookie(CHALLENGE_COOKIE_NAME, isHttps));
      return new Response(JSON.stringify(res, null, 2), { status: res.status, headers });
    }

    const credMatch = subPath.match(/^\/auth\/credentials\/([A-Za-z0-9_-]+)$/);
    if (credMatch) {
      const credId = credMatch[1];
      if (method === "PUT") {
        const body = await readJsonCapped(request, 2048);
        const res = await boot.renameUserPasskey(sessionId, credId, String(body?.name ?? ""));
        return jsonRes(res, res.status);
      }
      if (method === "DELETE") {
        const res = await boot.deleteUserPasskey(sessionId, credId);
        return jsonRes(res, res.status);
      }
    }

    if (subPath === "/auth/profile" && method === "PUT") {
      const body = await readJsonCapped(request, 2048);
      if (!body) return jsonRes({ ok: false, error: "Expected JSON body." }, 400);
      const res = await boot.updateUserProfile(sessionId, {
        username: typeof body.username === "string" ? body.username : undefined,
        displayName: typeof body.displayName === "string" ? body.displayName : undefined,
      });
      if (!res.ok || !res.user) return jsonRes(res, res.status);
      return jsonRes({ ok: true, user: res.user, rpId: rp.rpId, userId: res.user.id });
    }

    if (subPath === "/auth/users" && method === "GET") {
      const auth = await resolveAuthContext(request, env, boot);
      if (!auth.ok) return jsonRes({ ok: false, error: "Owner access required." }, 403);
      return jsonRes({ ok: true, users: await boot.listAllUsers() });
    }

    const userRoleMatch = subPath.match(/^\/auth\/users\/([A-Za-z0-9_-]+)\/role$/);
    if (userRoleMatch && method === "PUT") {
      const auth = await resolveAuthContext(request, env, boot);
      if (!auth.ok) return jsonRes({ ok: false, error: "Owner access required." }, 403);
      const body = await readJsonCapped(request, 1024);
      const role = body?.role === "owner" ? "owner" : body?.role === "member" ? "member" : null;
      if (!role) return jsonRes({ ok: false, error: "Role must be 'owner' or 'member'." }, 400);
      const res = await boot.setUserRole(userRoleMatch[1], role);
      return jsonRes(res, res.status);
    }

    return jsonRes({ ok: false, error: "Auth endpoint not found." }, 404);
  }

  if (subPath === "/versions" && method === "GET") {
    const owner = await resolveAuthContext(request, env, boot);
    return jsonRes(await boot.listVersions(appId, owner.ok));
  }

  if (subPath === "/fork.mjs" && method === "GET") {
    return new Response(renderForkScript(origin, appId), {
      status: 200,
      headers: {
        "Content-Type": "text/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        ...BASE_HEADERS,
        ...publicCorsHeaders(request),
      },
    });
  }

  if (subPath === "/fork" && method === "GET") {
    const live = await boot.getLiveVersion(appId);
    const accept = (request.headers.get("accept") ?? "").toLowerCase();
    if (accept.includes("text/markdown") && !accept.includes("text/html")) {
      return new Response(renderForkMarkdown(origin, appId, live.id), {
        status: 200,
        headers: {
          "Content-Type": "text/markdown; charset=utf-8",
          "Link": `<${prefix}>; rel="fabric"`,
          "Vary": "Accept",
          ...BASE_HEADERS,
          ...publicCorsHeaders(request),
        },
      });
    }
    if (accept.includes("text/plain") && !accept.includes("text/html")) {
      return textRes(renderForkMarkdown(origin, appId, live.id), 200, {
        "Link": `<${prefix}>; rel="fabric"`,
        "Vary": "Accept",
        ...publicCorsHeaders(request),
      });
    }
    return new Response(renderForkPage(origin, appId, live.id), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Link": `<${prefix}>; rel="fabric"`,
        "Content-Security-Policy": WORKBENCH_CSP,
        "Vary": "Accept",
        ...BASE_HEADERS,
      },
    });
  }

  const sourceMatch = subPath.match(/^\/source\/([^/]+)(?:\/(.+))?$/);
  if (sourceMatch && method === "GET") {
    const rawV = sourceMatch[1];
    const vArg: number | "live" = rawV === "live" ? "live" : Number(rawV);
    if (vArg !== "live" && (!Number.isInteger(vArg) || vArg < 1)) {
      return jsonRes({ error: "Invalid version identifier." }, 400);
    }
    if (!sourceMatch[2]) {
      const manifest = await boot.getSourceManifest(appId, vArg);
      return manifest ? jsonRes(manifest.files, 200, publicCorsHeaders(request)) : jsonRes({ error: "Version not found." }, 404);
    }
    let decoded: string;
    try {
      decoded = sourceMatch[2].split("/").map(decodeURIComponent).join("/");
    } catch {
      return jsonRes({ error: "Invalid encoding." }, 400);
    }
    const safe = sanitizeRepoPath(decoded);
    if (!safe) return jsonRes({ error: "Invalid path." }, 400);
    const file = await boot.getSourceFile(appId, vArg, safe);
    if (!file) return jsonRes({ error: "File not found." }, 404);
    return new Response(file.body, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "ETag": `"${file.hash}"`,
        "X-Fabric-Version": String(file.version),
        "Cache-Control": vArg === "live" ? "no-cache" : "public, max-age=31536000, immutable",
        ...BASE_HEADERS,
        ...publicCorsHeaders(request),
      },
    });
  }

  const dataMatch = subPath.match(/^\/data\/([^/]+)$/);
  if (dataMatch && method === "GET") {
    const rawV = dataMatch[1];
    const vArg: number | "live" = rawV === "live" ? "live" : Number(rawV);
    if (vArg !== "live" && (!Number.isInteger(vArg) || vArg < 1)) {
      return jsonRes({ error: "Invalid version identifier." }, 400);
    }
    if (new URL(request.url).searchParams.get("private") === "1") {
      const owner = await resolveAuthContext(request, env, boot);
      if (!owner.ok) return jsonRes({ error: "Owner authentication required to read visitor submissions." }, 403);
      const full = await boot.getPublicData(appId, vArg, true);
      return full ? jsonRes(full) : jsonRes({ error: "Version not found." }, 404);
    }
    const exported = await boot.getPublicData(appId, vArg);
    return exported ? jsonRes(exported, 200, publicCorsHeaders(request)) : jsonRes({ error: "Version not found." }, 404);
  }

  if (subPath === "/pull-requests") {
    if (method === "GET") {
      const viewer = await resolveAuthContext(request, env, boot);
      return jsonRes({ app: appId, pullRequests: await boot.listPullRequests(appId, viewer.ok) });
    }
    if (method === "POST") {
      const raw = await readTextCapped(request.body, MAX_PR_BYTES);
      if (raw === null) return jsonRes({ error: "Payload exceeds 256 KB." }, 413);
      const live = await boot.getLiveVersion(appId);
      let parsed: Record<string, unknown> | null = null;
      try {
        const maybe = JSON.parse(raw);
        if (maybe && typeof maybe === "object" && !Array.isArray(maybe)) parsed = maybe as Record<string, unknown>;
      } catch {
        parsed = null;
      }
      const base = parsed && typeof parsed.base === "number" && Number.isInteger(parsed.base) ? parsed.base : live.id;
      const note = parsed && typeof parsed.note === "string" ? parsed.note : raw;
      const changes = parsed && Array.isArray(parsed.changes) ? parsed.changes : undefined;
      const auth = await resolveAuthContext(request, env, boot);
      const res = await boot.createPullRequest(appId, {
        base,
        note,
        author: auth.user ? `@${auth.user.username}` : undefined,
        changes,
        senderKey: senderPrefix(request),
      });
      if (!res.ok || !res.id) {
        return jsonRes({ error: res.error ?? "Rejected" }, res.status);
      }
      const statusUrl = `${origin}${prefix}/pull-requests/${res.id}/status?token=${encodeURIComponent(res.statusToken ?? "")}`;
      const enriched = {
        ok: true,
        id: res.id,
        status: "open",
        statusUrl,
        appId: res.appId,
        kind: res.kind,
        previewDiff: res.previewDiff,
        ...(res.kind === "patch"
          ? {
              trialUrl: `${origin}${prefix}/pull-requests/${res.id}/trial`,
              ...(appId !== "workbench" && !auth.ok ? { previewNote: PREVIEW_OWNER_ONLY } : {}),
              ...(appId !== "workbench" && auth.ok
                ? {
                    previewUrl: `${origin}/demos/${appId}/_preview/pr/${res.id}/shell`,
                    ...(appId === "survey" ? { serverPreviewUrl: `${origin}/demos/survey/_preview/pr/${res.id}/answer?survey=demo` } : {}),
                  }
                : {}),
            }
          : {}),
      };
      return jsonRes(enriched, 201);
    }
  }

  const prStatusMatch = subPath.match(/^\/pull-requests\/(\d+)\/status$/);
  if (prStatusMatch && method === "GET") {
    const token = url.searchParams.get("token") ?? "";
    const res = await boot.getPullRequestStatus(appId, Number(prStatusMatch[1]), token);
    if (!res.ok) return jsonRes({ error: res.error ?? "Pull request status not found." }, res.status);
    return jsonRes({ id: res.id, status: res.prStatus, version: res.version ?? null }, 200, publicCorsHeaders(request));
  }

  const trialMatch = subPath.match(/^\/pull-requests\/(\d+)\/trial$/);
  if (trialMatch && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    const res = await boot.trialPullRequest(
      appId,
      Number(trialMatch[1]),
      senderPrefix(request),
      owner.ok,
    );
    return jsonRes(res, res.status);
  }

  const mergeMatch = subPath.match(/^\/pull-requests\/(\d+)\/merge$/);
  if (mergeMatch && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required to merge PRs. Sign in with an owner Passkey account (or send Bearer ADMIN_TOKEN)." }, 403);
    const res = await boot.mergePullRequest(appId, Number(mergeMatch[1]), owner.author);
    return jsonRes(res, res.status);
  }

  const moderateMatch = subPath.match(/^\/pull-requests\/(\d+)\/(close|reopen|hide|unhide)$/);
  if (moderateMatch && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required to close or hide PRs. Sign in with an owner Passkey account (or send Bearer ADMIN_TOKEN)." }, 403);
    const res = await boot.moderatePullRequest(appId, Number(moderateMatch[1]), moderateMatch[2] as PullRequestAction);
    return jsonRes(res, res.status);
  }

  if (appId === "workbench" && subPath === "/open-pull-requests" && method === "GET") {
    return jsonRes({ pullRequests: await boot.listOpenPullRequests() });
  }

  if (appId === "workbench" && subPath === "/inbox" && method === "GET") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required to list inbox conversations." }, 403);
    return jsonRes({ conversations: await boot.listInboxThreads() });
  }

  if (subPath === "/inbox" && method === "POST") {
    const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
    if (raw === null) return jsonRes({ error: "Question exceeds 20 KB." }, 413);
    const res = await boot.postInbox(appId, { body: raw, senderKey: senderPrefix(request) });
    if (!res.ok || !res.conversation) return jsonRes({ error: res.error ?? "Rejected" }, res.status);
    const threadUrl = `${origin}${prefix}/inbox/${res.conversation}`;
    return textRes(`${res.reply}\n\n---\nThread: ${threadUrl}`, 200, {
      "Location": threadUrl,
      "X-Fabric-Conversation": res.conversation,
    });
  }

  const threadMatch = subPath.match(/^\/inbox\/([a-f0-9]{16,64})$/);
  if (threadMatch) {
    const conversation = threadMatch[1];
    const threadUrl = `${origin}${prefix}/inbox/${conversation}`;
    if (method === "GET") {
      const msgs = await boot.getInboxThread(appId, conversation);
      if (!msgs) return jsonRes({ error: "No such conversation." }, 404);
      if (/\bjson\b/i.test(request.headers.get("accept") ?? "")) {
        return jsonRes({ conversation, messages: msgs }, 200, { "Location": threadUrl });
      }
      return textRes(msgs.map((m) => `[${m.author}] ${new Date(m.at).toISOString()}\n${m.body}`).join("\n\n---\n\n"), 200, {
        "Location": threadUrl,
        "X-Fabric-Conversation": conversation,
      });
    }
    if (method === "POST") {
      const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
      if (raw === null) return jsonRes({ error: "Question exceeds 20 KB." }, 413);
      const res = await boot.postInbox(appId, { conversation, body: raw, senderKey: senderPrefix(request) });
      if (!res.ok) return jsonRes({ error: res.error ?? "Rejected" }, res.status);
      return textRes(res.reply ?? "", 200, {
        "Location": threadUrl,
        "X-Fabric-Conversation": conversation,
      });
    }
  }

  const replyMatch = subPath.match(/^\/inbox\/([a-f0-9]{16,64})\/reply$/);
  if (replyMatch && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required to reply as the owner." }, 403);
    const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
    if (raw === null) return jsonRes({ error: "Reply exceeds 20 KB." }, 413);
    const res = await boot.addOwnerReply(appId, replyMatch[1], raw, "owner");
    return jsonRes(res, res.status);
  }

  if (subPath === "/source" && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required. Sign in with an owner Passkey account or send Bearer ADMIN_TOKEN." }, 403);
    const payload = (await request.json()) as { base?: number; note?: string; files?: Record<string, string>; changes?: unknown[] };
    const live = await boot.getLiveVersion(appId);
    const res = await boot.publishVersion(appId, {
      base: typeof payload.base === "number" ? payload.base : live.id,
      note: typeof payload.note === "string" ? payload.note : "",
      author: owner.author,
      files: payload.files,
      changes: payload.changes,
    });
    return jsonRes(res, res.status);
  }

  if (subPath === "/undo" && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required." }, 403);
    const payload = (await request.json()) as { version?: number };
    const res = await boot.undoVersion(appId, Number(payload.version), owner.author);
    return jsonRes(res, res.status);
  }

  if (subPath === "/mcp" && method === "POST") {
    const owner = await resolveAuthContext(request, env, boot);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required for MCP." }, 403);
    const payload = (await request.json()) as { id?: unknown; method?: string; params?: Record<string, unknown> };
    return jsonRes(await boot.handleMcp(appId, payload, owner.author));
  }

  return jsonRes({ error: "Not found" }, 404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();
    const boot = getBoot(env);

    // 1. Root workbench HTML
    if ((pathname === "/" || pathname === "/index.html") && (method === "GET" || method === "HEAD")) {
      const asset = await env.ASSETS.fetch(request);
      if (!asset.ok) return asset;
      const headers = new Headers(asset.headers);
      headers.set("Content-Type", "text/html; charset=utf-8");
      headers.set("Link", '</_fabric>; rel="fabric"');
      headers.set("Content-Security-Policy", WORKBENCH_CSP);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
      return new Response(asset.body, { status: asset.status, headers });
    }

    // 2. App directory API
    if (pathname === "/api/apps" && method === "GET") {
      return jsonRes({ apps: await boot.listApps() });
    }

    // 3. Root workbench Dynamic Worker live API routes
    if (pathname === "/api/items" || /^\/api\/items\/\d+$/.test(pathname)) {
      if (method !== "GET" && method !== "HEAD") {
        const refused = await boot.checkPublicWrite("items", method, senderPrefix(request));
        if (refused) return jsonRes({ error: refused.error }, refused.status);
      }
      return boot.forwardToLiveApp(request);
    }

    // 4. Root workbench EWA client manifest & plugins
    if (pathname === "/app/manifest" && method === "GET") {
      return jsonRes(await boot.getAppManifest());
    }
    const pluginMatch = pathname.match(/^\/app\/plugins\/([a-z0-9][a-z0-9-]*\.js)$/i);
    if (pluginMatch && method === "GET") {
      const file = await boot.getSourceFile("workbench", "live", `client/plugins/${pluginMatch[1]}`);
      if (!file) return jsonRes({ error: "Plugin not found." }, 404);
      return new Response(file.body, {
        status: 200,
        headers: {
          "Content-Type": "text/javascript; charset=utf-8",
          "ETag": `"${file.hash}"`,
          "Cache-Control": "no-cache",
          ...BASE_HEADERS,
        },
      });
    }

    // 5. Root workbench Fabric protocol routes (/_fabric*)
    if (pathname === "/_fabric" || pathname.startsWith("/_fabric/")) {
      const subPath = pathname.slice("/_fabric".length);
      return handleFabricRoute("workbench", subPath, request, env, boot);
    }

    // 6. Per-app Fabric routes for the 13 EWA demos (/demos/<app>/_fabric*)
    const demoFabricMatch = pathname.match(/^\/demos\/([a-z0-9-]+)\/_fabric(\/.*)?$/);
    if (demoFabricMatch) {
      return handleFabricRoute(demoFabricMatch[1], demoFabricMatch[2] ?? "", request, env, boot);
    }

    // 7. Option C live server-plugin route for survey (collect.js in Dynamic Worker facet)
    if (pathname === "/demos/survey/answer" && (method === "GET" || method === "POST")) {
      if (method === "POST") {
        const refused = await boot.checkPublicWrite("survey", method, senderPrefix(request));
        if (refused) return textRes(refused.error, refused.status);
      }
      const innerUrl = new URL(`/answer${url.search}`, "https://fabric-app");
      const innerReq = new Request(innerUrl.href, {
        method,
        headers: request.headers,
        body: method === "POST" ? request.body : undefined,
      });
      return boot.forwardToEwaServerPlugin("survey", "collect.js", innerReq);
    }

    // 7b. Live PR preview for survey server plugin (owner-only, fresh ephemeral facet)
    const surveyPrAnswerMatch = pathname.match(/^\/demos\/survey\/_preview\/pr\/(\d+)\/answer$/);
    if (surveyPrAnswerMatch && (method === "GET" || method === "POST")) {
      const owner = await resolveAuthContext(request, env, boot);
      if (!owner.ok) {
        return jsonRes(
          {
            ok: false,
            error:
              "Owner sign-in required to run server-side PR previews. Fork to your own Cloudflare account to run modified server code.",
            forkUrl: `${url.origin}/demos/survey/_fabric/fork`,
          },
          403,
        );
      }
      const prId = Number(surveyPrAnswerMatch[1]);
      const innerUrl = new URL(`/answer${url.search}`, "https://fabric-app");
      const innerReq = new Request(innerUrl.href, {
        method,
        headers: serverPreviewRequestHeaders(request.headers),
        body: method === "POST" ? request.body : undefined,
      });
      const previewRes = await boot.forwardToPrPreviewServerPlugin(
        "survey",
        prId,
        "collect.js",
        innerReq,
        senderPrefix(request),
      );
      return secureServerPreviewResponse(previewRes, url.origin, pathname, prId);
    }

    // 7b2. Owner-only trusted host preview shell with Pattern 1 shadow storage over MessageChannel
    const previewShellMatch = pathname.match(/^\/demos\/([a-z0-9-]+)\/_preview\/pr\/(\d+)\/shell$/);
    if (previewShellMatch && (method === "GET" || method === "HEAD")) {
      const appId = previewShellMatch[1];
      const prId = Number(previewShellMatch[2]);
      if (!isValidAppId(appId) || appId === "workbench") {
        return jsonRes({ error: `Unknown demo app: ${appId}` }, 404);
      }
      const owner = await resolveAuthContext(request, env, boot);
      if (!owner.ok) return previewOwnerOnlyResponse(request, url.origin, appId, prId);
      const loaded = await boot.getPullRequestFiles(appId, prId);
      if (!loaded.ok || !loaded.files) {
        return jsonRes({ error: loaded.error ?? "PR preview unavailable." }, loaded.status);
      }
      const token = await createPreviewToken(await boot.getPreviewSecret(), appId, prId);
      const html = renderPreviewShellPage(url.origin, appId, prId, token);
      return new Response(method === "HEAD" ? null : html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Fabric-Preview-PR": String(prId),
          "X-Robots-Tag": "noindex, nofollow",
          "Cache-Control": "no-store",
          "Content-Security-Policy": WORKBENCH_CSP,
          ...BASE_HEADERS,
        },
      });
    }

    // 7c. Live PR previews for any Fabric-hosted EWA demo, framed by the owner's preview shell
    // (/demos/<app>/_preview/pr/<id>/t/<token>/...)
    const previewMatch = pathname.match(/^\/demos\/([a-z0-9-]+)\/_preview\/pr\/(\d+)(?:\/(.*))?$/);
    if (previewMatch && (method === "GET" || method === "HEAD")) {
      const appId = previewMatch[1];
      const prId = Number(previewMatch[2]);
      const tokenMatch = /^t\/([^/]+)\/(.*)$/.exec(previewMatch[3] ?? "");
      if (!isValidAppId(appId) || appId === "workbench") {
        return jsonRes({ error: `Unknown demo app: ${appId}` }, 404);
      }
      // The preview's own code can read its token, so a leaked link must not open as a page.
      const allowed =
        tokenMatch !== null &&
        request.headers.get("sec-fetch-dest") !== "document" &&
        (await verifyPreviewToken(await boot.getPreviewSecret(), tokenMatch[1], appId, prId));
      if (!allowed) return previewOwnerOnlyResponse(request, url.origin, appId, prId);
      const rawSub = tokenMatch[2];
      const loaded = await boot.getPullRequestFiles(appId, prId);
      if (!loaded.ok || !loaded.files) {
        return jsonRes({ error: loaded.error ?? "PR preview unavailable." }, loaded.status);
      }
      const filePath = rawSub === "" || rawSub === "app" ? "app.html" : rawSub;
      const safe = sanitizeRepoPath(filePath);
      if (!safe) return jsonRes({ error: "Invalid file path." }, 400);
      const rawBody = loaded.files[safe];
      if (rawBody === undefined) return jsonRes({ error: `File not found in PR #${prId}: ${safe}` }, 404);

      const isAppHtml = safe === "app.html";
      const body = isAppHtml ? injectFabricIntoHtml(rawBody, url.origin, appId, prId) : rawBody;
      const headers: Record<string, string> = {
        "Content-Type": contentTypeForPath(safe),
        "X-Fabric-Preview-PR": String(prId),
        ...previewFileHeaders(url.origin),
        ...(!isAppHtml ? publicCorsHeaders(request) : {}),
      };
      if (isAppHtml) {
        headers["Link"] = `</demos/${appId}/_fabric>; rel="fabric"`;
        headers["Permissions-Policy"] = EWA_PERMISSIONS_POLICY;
      }
      return new Response(method === "HEAD" ? null : body, { status: 200, headers });
    }

    // 8. Live versioned EWA demo files (/demos/<app>/...)
    const demoMatch = pathname.match(/^\/demos\/([a-z0-9-]+)(?:\/(.*))?$/);
    if (demoMatch && (method === "GET" || method === "HEAD")) {
      const appId = demoMatch[1];
      if (!isValidAppId(appId) || appId === "workbench") {
        return jsonRes({ error: `Unknown demo app: ${appId}` }, 404);
      }
      const rawSub = demoMatch[2] ?? "";
      // Redirect /demos/<app> -> /demos/<app>/ so relative plugin paths resolve properly
      if (!pathname.endsWith("/") && rawSub === "") {
        return Response.redirect(`${url.origin}${pathname}/${url.search}`, 302);
      }

      const filePath = rawSub === "" || rawSub === "app" ? "app.html" : rawSub;
      const safe = sanitizeRepoPath(filePath);
      if (!safe) return jsonRes({ error: "Invalid file path." }, 400);

      const file = await boot.getSourceFile(appId, "live", safe);
      if (!file) {
        return env.ASSETS.fetch(request);
      }

      const isAppHtml = safe === "app.html";
      const body = isAppHtml ? injectFabricIntoHtml(file.body, url.origin, appId) : file.body;
      const headers: Record<string, string> = {
        "Content-Type": contentTypeForPath(safe),
        "ETag": `"${file.hash}"`,
        "X-Fabric-Version": String(file.version),
        "Cache-Control": "no-cache",
        ...BASE_HEADERS,
        ...(!isAppHtml ? publicCorsHeaders(request) : {}),
      };
      if (isAppHtml) {
        headers["Link"] = `</demos/${appId}/_fabric>; rel="fabric"`;
        headers["Content-Security-Policy"] = EWA_DEMO_CSP;
        headers["Permissions-Policy"] = EWA_PERMISSIONS_POLICY;
      }
      return new Response(method === "HEAD" ? null : body, { status: 200, headers });
    }

    return env.ASSETS.fetch(request);
  },
};
