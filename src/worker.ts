import {
  createOwnerSessionCookieValue,
  formatOwnerClearCookie,
  formatOwnerSetCookie,
  OWNER_COOKIE_NAME,
  parseCookie,
  verifyOwnerSessionCookieValue,
} from "./auth.ts";
import { Boot, type BootEnv, isValidAppId } from "./boot.ts";
import { constantTimeEqual, sanitizeRepoPath } from "./protocol.ts";

export { Boot };

export interface Env extends BootEnv {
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
  "default-src 'self'; script-src 'self' blob:; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*";

// Mirrors ExtensibleWebApps/public/_headers while allowing framing from aifoc.us and localhost.
const EWA_DEMO_CSP =
  "script-src 'self' blob: 'inline-speculation-rules' https://static.cloudflareinsights.com; object-src 'none'; base-uri 'self'; frame-src 'self' http://localhost:* http://*.localhost:* http://127.0.0.1:* https://localhost:* https://*.localhost:* https://127.0.0.1:*; frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*; form-action 'self'; require-trusted-types-for 'script'; trusted-types platform default mermaid dompurify";

const EWA_PERMISSIONS_POLICY =
  "accelerometer=(), autoplay=(self), bluetooth=(), camera=(), clipboard-write=(self), display-capture=(), fullscreen=(self), gamepad=(self), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(self), midi=(), payment=(), publickey-credentials-create=(self), publickey-credentials-get=(self), screen-wake-lock=(self), serial=(), usb=(), web-share=(self), xr-spatial-tracking=()";

function senderPrefix(request: Request): string {
  const ip = request.headers.get("cf-connecting-ip") ?? "local";
  return ip.includes(":") ? ip.split(":").slice(0, 4).join(":") : ip;
}

function getBoot(env: Env): DurableObjectStub<Boot> {
  return env.BOOT.get(env.BOOT.idFromName("main-v2"));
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
  mode: "token" | "cookie" | "local" | "locked" | "unconfigured";
  configured: boolean;
}

async function isOwnerAuthorized(request: Request, env: Env): Promise<OwnerAuthResult> {
  const token = env.ADMIN_TOKEN;
  if (token && token.length > 0) {
    const auth = request.headers.get("authorization") ?? "";
    const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (bearer && constantTimeEqual(bearer, token)) {
      return { ok: true, author: "owner-token", mode: "token", configured: true };
    }
    const cookieVal = parseCookie(request.headers.get("cookie"), OWNER_COOKIE_NAME);
    if (cookieVal && (await verifyOwnerSessionCookieValue(cookieVal, token))) {
      const method = request.method.toUpperCase();
      const needsCsrfCheck = method !== "GET" && method !== "HEAD";
      if (needsCsrfCheck) {
        const originHeader = request.headers.get("origin");
        const fetchSite = request.headers.get("sec-fetch-site");
        const expectedOrigin = new URL(request.url).origin;
        const originOk = !originHeader || originHeader === expectedOrigin;
        const siteOk = !fetchSite || fetchSite === "same-origin" || fetchSite === "none";
        if (!originOk || !siteOk) {
          return { ok: false, author: "", mode: "locked", configured: true };
        }
      }
      return { ok: true, author: "owner-session", mode: "cookie", configured: true };
    }
    return { ok: false, author: "", mode: "locked", configured: true };
  }
  const host = new URL(request.url).hostname.toLowerCase();
  if (host === "localhost" || host === "127.0.0.1") {
    return { ok: true, author: "local-dev", mode: "local", configured: false };
  }
  return { ok: false, author: "", mode: "unconfigured", configured: false };
}

function fabricPrefix(appId: string): string {
  return appId === "workbench" ? "/_fabric" : `/demos/${appId}/_fabric`;
}

function buildHelp(origin: string, appId: string, version: number): string {
  const prefix = fabricPrefix(appId);
  const lines = [
    `This is "${appId}" hosted on fabric-ewa (Fabric Boot DO + Extensible Web Apps).`,
    "",
    `Live version ${version}:`,
    `- Source map: ${origin}${prefix}/source/${version}`,
    `- Any file:   ${origin}${prefix}/source/live/<path>`,
    `- Shared data: ${origin}${prefix}/data/${version}`,
    `- All apps:   ${origin}/api/apps`,
    `- Fork guide: ${origin}${prefix}/fork`,
  ];
  if (appId === "survey") {
    lines.push(`- Live server-plugin route (Dynamic Worker facet): ${origin}/demos/survey/answer?survey=demo`);
  }
  lines.push(
    "",
    `To propose a change (no account required), POST prose or JSON to ${origin}${prefix}/pull-requests:`,
    `{"note": "Describe change", "base": ${version}, "changes": [{"path": "...", "old": "...", "new": "..."}]}`,
    `Each patch PR gets an instant live preview URL (${origin}${appId === "workbench" ? "/demos/beats" : `/demos/${appId}`}/_preview/pr/<id>/) and cloned-facet trial (POST ${origin}${prefix}/pull-requests/<id>/trial).`,
    "",
    `Interactive browser editor for this app: ${origin}/?inspect=${appId}`,
    `To ask a question (no account required), POST plain text to ${origin}${prefix}/inbox.`,
    `Owner-only direct editing MCP (incl. merge_pr): POST ${origin}${prefix}/mcp.`,
  );
  return lines.join("\n");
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
    <p class="subtitle">Inspect this app's SHA-256 content-addressed source tree, run your own copy of fabric-ewa, or submit a PR back over HTTP.</p>
    <section class="panel">
      <h2>1. Inspect version ${version}</h2>
      <pre><code>curl -sS -H "Accept: application/json" ${origin}${prefix}
curl -sS ${origin}${prefix}/source/${version}
curl -sS ${origin}${prefix}/data/${version}</code></pre>
    </section>
    <section class="panel">
      <h2>2. Run locally</h2>
      <pre><code>git clone https://github.com/PaulKinlan/fabric-ewa.git
cd fabric-ewa && npm install && npm run dev</code></pre>
    </section>
  </main>
</body>
</html>`;
}

function injectFabricIntoHtml(html: string, origin: string, appId: string, prId?: number): string {
  const prefix = fabricPrefix(appId);
  let out = html;

  // In PR preview mode, rewrite cross-demo relative links (e.g. ../reading-list/library.js)
  // so they resolve to the sibling app's live path instead of escaping the preview prefix.
  if (prId !== undefined) {
    out = out.replace(/(href|src)=["']\.\.\/([^"']+)["']/gi, '$1="/demos/$2"');
    if (/<html\b/i.test(out)) {
      out = out.replace(/<html\b/i, `<html data-fabric-pr="${prId}"`);
    }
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
    const wantsJson = url.searchParams.get("format") === "json" || /\bjson\b/i.test(request.headers.get("accept") ?? "");
    if (wantsJson) {
      return jsonRes(
        {
          app: appId,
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
        { Vary: "Accept" },
      );
    }
    return textRes(help, 200, { Vary: "Accept" });
  }

  // Owner session auth endpoints (workbench root only)
  if (appId === "workbench" && subPath === "/auth/status" && method === "GET") {
    const auth = await isOwnerAuthorized(request, env);
    return jsonRes({
      configured: auth.configured,
      authorized: auth.ok,
      mode: auth.mode,
      author: auth.author,
    });
  }

  if (appId === "workbench" && subPath === "/auth/login" && method === "POST") {
    if (!env.ADMIN_TOKEN) {
      return jsonRes(
        {
          ok: false,
          error: "ADMIN_TOKEN secret is not configured on this Worker. Run: npx wrangler secret put ADMIN_TOKEN",
        },
        503,
      );
    }
    const raw = await readTextCapped(request.body, 4096);
    if (raw === null) return jsonRes({ ok: false, error: "Payload too large." }, 413);
    let parsed: Record<string, unknown> | null = null;
    try {
      const maybe = JSON.parse(raw);
      if (maybe && typeof maybe === "object" && !Array.isArray(maybe)) parsed = maybe as Record<string, unknown>;
    } catch {
      return jsonRes({ ok: false, error: "Expected JSON body { token }." }, 400);
    }
    const supplied = parsed && typeof parsed.token === "string" ? parsed.token : "";
    if (!supplied || !constantTimeEqual(supplied, env.ADMIN_TOKEN)) {
      return jsonRes({ ok: false, error: "Invalid ADMIN_TOKEN." }, 403);
    }
    const cookieVal = await createOwnerSessionCookieValue(env.ADMIN_TOKEN);
    const isHttps = url.protocol === "https:";
    return jsonRes(
      { ok: true, authorized: true, mode: "cookie", author: "owner-session" },
      200,
      { "Set-Cookie": formatOwnerSetCookie(cookieVal, isHttps) },
    );
  }

  if (appId === "workbench" && subPath === "/auth/logout" && method === "POST") {
    const isHttps = url.protocol === "https:";
    return jsonRes(
      { ok: true, authorized: false },
      200,
      { "Set-Cookie": formatOwnerClearCookie(isHttps) },
    );
  }

  if (subPath === "/versions" && method === "GET") {
    const owner = await isOwnerAuthorized(request, env);
    return jsonRes(await boot.listVersions(appId, owner.ok));
  }

  if (subPath === "/fork" && method === "GET") {
    const live = await boot.getLiveVersion(appId);
    return new Response(renderForkPage(origin, appId, live.id), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Link": `<${prefix}>; rel="fabric"`,
        "Content-Security-Policy": WORKBENCH_CSP,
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
      return manifest ? jsonRes(manifest.files) : jsonRes({ error: "Version not found." }, 404);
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
    const exported = await boot.getPublicData(appId, vArg);
    return exported ? jsonRes(exported) : jsonRes({ error: "Version not found." }, 404);
  }

  if (subPath === "/pull-requests") {
    if (method === "GET") {
      return jsonRes({ app: appId, pullRequests: await boot.listPullRequests(appId) });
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
      const res = await boot.createPullRequest(appId, { base, note, changes, senderKey: senderPrefix(request) });
      if (res.ok && res.id && res.kind === "patch") {
        const enriched = {
          ...res,
          trialUrl: `${origin}${prefix}/pull-requests/${res.id}/trial`,
          ...(appId !== "workbench"
            ? {
                previewUrl: `${origin}/demos/${appId}/_preview/pr/${res.id}/`,
                ...(appId === "survey" ? { serverPreviewUrl: `${origin}/demos/survey/_preview/pr/${res.id}/answer?survey=demo` } : {}),
              }
            : {}),
        };
        return jsonRes(enriched, res.status);
      }
      return jsonRes(res, res.status);
    }
  }

  const trialMatch = subPath.match(/^\/pull-requests\/(\d+)\/trial$/);
  if (trialMatch && method === "POST") {
    const res = await boot.trialPullRequest(appId, Number(trialMatch[1]), senderPrefix(request));
    return jsonRes(res, res.status);
  }

  const mergeMatch = subPath.match(/^\/pull-requests\/(\d+)\/merge$/);
  if (mergeMatch && method === "POST") {
    const owner = await isOwnerAuthorized(request, env);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required to merge PRs. Sign in via Owner Sign In, send Bearer ADMIN_TOKEN, or run locally via wrangler dev." }, 403);
    const res = await boot.mergePullRequest(appId, Number(mergeMatch[1]), owner.author);
    return jsonRes(res, res.status);
  }

  if (subPath === "/inbox" && method === "POST") {
    const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
    if (raw === null) return textRes("Question exceeds 20 KB.", 413);
    const res = await boot.postInbox(appId, { body: raw, senderKey: senderPrefix(request) });
    if (!res.ok || !res.conversation) return textRes(res.error ?? "Rejected", res.status);
    return textRes(`${res.reply}\n\n---\nThread: ${origin}${prefix}/inbox/${res.conversation}`, 200, {
      "X-Fabric-Conversation": res.conversation,
    });
  }

  const threadMatch = subPath.match(/^\/inbox\/([a-f0-9]{16,64})$/);
  if (threadMatch) {
    const conversation = threadMatch[1];
    if (method === "GET") {
      const msgs = await boot.getInboxThread(appId, conversation);
      if (!msgs) return jsonRes({ error: "No such conversation." }, 404);
      if (/\bjson\b/i.test(request.headers.get("accept") ?? "")) return jsonRes({ conversation, messages: msgs });
      return textRes(msgs.map((m) => `[${m.author}] ${new Date(m.at).toISOString()}\n${m.body}`).join("\n\n---\n\n"));
    }
    if (method === "POST") {
      const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
      if (raw === null) return textRes("Question exceeds 20 KB.", 413);
      const res = await boot.postInbox(appId, { conversation, body: raw, senderKey: senderPrefix(request) });
      if (!res.ok) return textRes(res.error ?? "Rejected", res.status);
      return textRes(res.reply ?? "", 200, { "X-Fabric-Conversation": conversation });
    }
  }

  if (subPath === "/source" && method === "POST") {
    const owner = await isOwnerAuthorized(request, env);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required. Set ADMIN_TOKEN secret or run locally via wrangler dev." }, 403);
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
    const owner = await isOwnerAuthorized(request, env);
    if (!owner.ok) return jsonRes({ error: "Owner authentication required." }, 403);
    const payload = (await request.json()) as { version?: number };
    const res = await boot.undoVersion(appId, Number(payload.version), owner.author);
    return jsonRes(res, res.status);
  }

  if (subPath === "/mcp" && method === "POST") {
    const owner = await isOwnerAuthorized(request, env);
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
      const innerUrl = new URL(`/answer${url.search}`, "https://fabric-app");
      const innerReq = new Request(innerUrl.href, {
        method,
        headers: request.headers,
        body: method === "POST" ? request.body : undefined,
      });
      return boot.forwardToEwaServerPlugin("survey", "collect.js", innerReq);
    }

    // 7b. Live PR preview for survey server plugin (cloned ephemeral Dynamic Worker facet)
    const surveyPrAnswerMatch = pathname.match(/^\/demos\/survey\/_preview\/pr\/(\d+)\/answer$/);
    if (surveyPrAnswerMatch && (method === "GET" || method === "POST")) {
      const prId = Number(surveyPrAnswerMatch[1]);
      const innerUrl = new URL(`/answer${url.search}`, "https://fabric-app");
      const innerReq = new Request(innerUrl.href, {
        method,
        headers: request.headers,
        body: method === "POST" ? request.body : undefined,
      });
      return boot.forwardToPrPreviewServerPlugin("survey", prId, "collect.js", innerReq);
    }

    // 7c. Live PR previews for any Fabric-hosted EWA demo (/demos/<app>/_preview/pr/<id>/...)
    const previewMatch = pathname.match(/^\/demos\/([a-z0-9-]+)\/_preview\/pr\/(\d+)(?:\/(.*))?$/);
    if (previewMatch && (method === "GET" || method === "HEAD")) {
      const appId = previewMatch[1];
      const prId = Number(previewMatch[2]);
      const rawSub = previewMatch[3] ?? "";
      if (!isValidAppId(appId) || appId === "workbench") {
        return jsonRes({ error: `Unknown demo app: ${appId}` }, 404);
      }
      if (!pathname.endsWith("/") && rawSub === "") {
        return Response.redirect(`${url.origin}${pathname}/${url.search}`, 302);
      }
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
        "X-Robots-Tag": "noindex, nofollow",
        "Cache-Control": "no-store",
        ...BASE_HEADERS,
      };
      if (isAppHtml) {
        headers["Link"] = `</demos/${appId}/_fabric>; rel="fabric"`;
        headers["Content-Security-Policy"] = EWA_DEMO_CSP;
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
