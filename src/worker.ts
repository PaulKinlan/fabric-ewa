import { Boot, type BootEnv } from "./boot.ts";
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

const HTML_CSP =
  "default-src 'self'; script-src 'self' blob:; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*";

function senderPrefix(request: Request): string {
  const ip = request.headers.get("cf-connecting-ip") ?? "local";
  return ip.includes(":") ? ip.split(":").slice(0, 4).join(":") : ip;
}

function getBoot(env: Env): DurableObjectStub<Boot> {
  return env.BOOT.get(env.BOOT.idFromName("main"));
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

function isOwnerAuthorized(request: Request, env: Env): { ok: boolean; author: string } {
  const token = env.ADMIN_TOKEN;
  if (token && token.length > 0) {
    const auth = request.headers.get("authorization") ?? "";
    const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (bearer && constantTimeEqual(bearer, token)) {
      return { ok: true, author: "owner-token" };
    }
    return { ok: false, author: "" };
  }
  const host = new URL(request.url).hostname.toLowerCase();
  if (host === "localhost" || host === "127.0.0.1") {
    return { ok: true, author: "local-dev" };
  }
  return { ok: false, author: "" };
}

function buildHelp(origin: string, version: number): string {
  return [
    "This is fabric-ewa: a hybrid runtime combining Steve Krouse's Fabric HTTP protocol",
    "(Boot DO, Dynamic Workers, cloned SQLite facets) with Extensible Web Apps",
    "(capability-gated browser Web Worker plugins).",
    "",
    `Live version ${version}:`,
    `- Source map: ${origin}/_fabric/source/${version}`,
    `- Any file:   ${origin}/_fabric/source/live/<path>`,
    `- Shared data: ${origin}/_fabric/data/${version}`,
    `- App plugins: ${origin}/app/manifest`,
    `- Fork guide:  ${origin}/_fabric/fork`,
    "",
    `To submit a change (no account required), POST prose or JSON to ${origin}/_fabric/pull-requests:`,
    `{"note": "Add a plugin", "base": ${version}, "changes": [{"path": "client/plugins/my-plugin.js", "new": "..."}]}`,
    `Then test any queued patch PR on a cloned Dynamic Worker facet via POST ${origin}/_fabric/pull-requests/:id/trial.`,
    "",
    `To ask a question (no account required), POST plain text to ${origin}/_fabric/inbox.`,
    `Owner-only direct editing MCP: POST ${origin}/_fabric/mcp.`,
  ].join("\n");
}

function renderForkPage(origin: string, version: number): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Fork fabric-ewa</title>
  <link rel="fabric" href="/_fabric">
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <main class="shell">
    <p><a href="/">← Back to fabric-ewa</a></p>
    <h1>Fork this hybrid Fabric × EWA app</h1>
    <p class="subtitle">Clone the repo to run your own Boot Durable Object, Dynamic Worker, and browser plugin host locally or on Cloudflare Workers.</p>
    <section class="panel">
      <h2>1. Inspect version ${version}</h2>
      <pre><code>curl -sS -H "Accept: application/json" ${origin}/_fabric
curl -sS ${origin}/_fabric/source/${version}
curl -sS ${origin}/_fabric/data/${version}</code></pre>
    </section>
    <section class="panel">
      <h2>2. Run locally</h2>
      <pre><code>git clone https://github.com/PaulKinlan/fabric-ewa.git
cd fabric-ewa && npm install && npm run dev</code></pre>
    </section>
    <section class="panel">
      <h2>3. Trial a PR on a cloned Dynamic Worker facet</h2>
      <pre><code>curl -sS -X POST ${origin}/_fabric/pull-requests/1/trial</code></pre>
    </section>
  </main>
</body>
</html>`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname, origin } = url;
    const method = request.method.toUpperCase();
    const boot = getBoot(env);

    // HTML shell
    if ((pathname === "/" || pathname === "/index.html") && (method === "GET" || method === "HEAD")) {
      const asset = await env.ASSETS.fetch(request);
      if (!asset.ok) return asset;
      const headers = new Headers(asset.headers);
      headers.set("Content-Type", "text/html; charset=utf-8");
      headers.set("Link", '</_fabric>; rel="fabric"');
      headers.set("Content-Security-Policy", HTML_CSP);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
      return new Response(asset.body, { status: asset.status, headers });
    }

    // Dynamic Worker live API routes
    if (pathname === "/api/items" || /^\/api\/items\/\d+$/.test(pathname)) {
      return boot.forwardToLiveApp(request);
    }

    // Client EWA plugin manifest & versioned plugin source
    if (pathname === "/app/manifest" && method === "GET") {
      return jsonRes(await boot.getAppManifest());
    }
    const pluginMatch = pathname.match(/^\/app\/plugins\/([a-z0-9][a-z0-9-]*\.js)$/i);
    if (pluginMatch && method === "GET") {
      const file = await boot.getSourceFile("live", `client/plugins/${pluginMatch[1]}`);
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

    // Fabric discovery
    if (pathname === "/_fabric" && method === "GET") {
      const live = await boot.getLiveVersion();
      const help = buildHelp(origin, live.id);
      const wantsJson = url.searchParams.get("format") === "json" || /\bjson\b/i.test(request.headers.get("accept") ?? "");
      if (wantsJson) {
        return jsonRes(
          {
            version: String(live.id),
            source: `/_fabric/source/${live.id}`,
            data: `/_fabric/data/${live.id}`,
            fork: "/_fabric/fork",
            pullRequests: "/_fabric/pull-requests",
            inbox: "/_fabric/inbox",
            mcp: "/_fabric/mcp",
            plugins: "/app/manifest",
            help,
          },
          200,
          { Vary: "Accept" },
        );
      }
      return textRes(help, 200, { Vary: "Accept" });
    }

    if (pathname === "/_fabric/versions" && method === "GET") {
      const owner = isOwnerAuthorized(request, env);
      return jsonRes(await boot.listVersions(owner.ok));
    }

    if (pathname === "/_fabric/fork" && method === "GET") {
      const live = await boot.getLiveVersion();
      return new Response(renderForkPage(origin, live.id), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Link": '</_fabric>; rel="fabric"',
          "Content-Security-Policy": HTML_CSP,
          ...BASE_HEADERS,
        },
      });
    }

    // Content-addressed source read
    const sourceMatch = pathname.match(/^\/_fabric\/source\/([^/]+)(?:\/(.+))?$/);
    if (sourceMatch && method === "GET") {
      const rawV = sourceMatch[1];
      const vArg: number | "live" = rawV === "live" ? "live" : Number(rawV);
      if (vArg !== "live" && (!Number.isInteger(vArg) || vArg < 1)) {
        return jsonRes({ error: "Invalid version identifier." }, 400);
      }
      if (!sourceMatch[2]) {
        const manifest = await boot.getSourceManifest(vArg);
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
      const file = await boot.getSourceFile(vArg, safe);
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

    // Data export
    const dataMatch = pathname.match(/^\/_fabric\/data\/([^/]+)$/);
    if (dataMatch && method === "GET") {
      const rawV = dataMatch[1];
      const vArg: number | "live" = rawV === "live" ? "live" : Number(rawV);
      if (vArg !== "live" && (!Number.isInteger(vArg) || vArg < 1)) {
        return jsonRes({ error: "Invalid version identifier." }, 400);
      }
      const exported = await boot.getPublicData(vArg);
      return exported ? jsonRes(exported) : jsonRes({ error: "Version not found." }, 404);
    }

    // Pull requests & cloned-facet trials
    if (pathname === "/_fabric/pull-requests") {
      if (method === "GET") {
        return jsonRes({ pullRequests: await boot.listPullRequests() });
      }
      if (method === "POST") {
        const raw = await readTextCapped(request.body, MAX_PR_BYTES);
        if (raw === null) return jsonRes({ error: "Payload exceeds 256 KB." }, 413);
        const live = await boot.getLiveVersion();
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
        const res = await boot.createPullRequest({ base, note, changes, senderKey: senderPrefix(request) });
        return jsonRes(res, res.status);
      }
    }

    const trialMatch = pathname.match(/^\/_fabric\/pull-requests\/(\d+)\/trial$/);
    if (trialMatch && method === "POST") {
      const res = await boot.trialPullRequest(Number(trialMatch[1]), senderPrefix(request));
      return jsonRes(res, res.status);
    }

    // Agent inbox
    if (pathname === "/_fabric/inbox" && method === "POST") {
      const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
      if (raw === null) return textRes("Question exceeds 20 KB.", 413);
      const res = await boot.postInbox({ body: raw, senderKey: senderPrefix(request) });
      if (!res.ok || !res.conversation) return textRes(res.error ?? "Rejected", res.status);
      return textRes(`${res.reply}\n\n---\nThread: ${origin}/_fabric/inbox/${res.conversation}`, 200, {
        "X-Fabric-Conversation": res.conversation,
      });
    }
    const threadMatch = pathname.match(/^\/_fabric\/inbox\/([a-f0-9]{16,64})$/);
    if (threadMatch) {
      const conversation = threadMatch[1];
      if (method === "GET") {
        const msgs = await boot.getInboxThread(conversation);
        if (!msgs) return jsonRes({ error: "No such conversation." }, 404);
        if (/\bjson\b/i.test(request.headers.get("accept") ?? "")) return jsonRes({ conversation, messages: msgs });
        return textRes(msgs.map((m) => `[${m.author}] ${new Date(m.at).toISOString()}\n${m.body}`).join("\n\n---\n\n"));
      }
      if (method === "POST") {
        const raw = await readTextCapped(request.body, MAX_INBOX_BYTES);
        if (raw === null) return textRes("Question exceeds 20 KB.", 413);
        const res = await boot.postInbox({ conversation, body: raw, senderKey: senderPrefix(request) });
        if (!res.ok) return textRes(res.error ?? "Rejected", res.status);
        return textRes(res.reply ?? "", 200, { "X-Fabric-Conversation": conversation });
      }
    }

    // Owner-gated publish / undo / MCP
    if (pathname === "/_fabric/source" && method === "POST") {
      const owner = isOwnerAuthorized(request, env);
      if (!owner.ok) return jsonRes({ error: "Owner authentication required. Set ADMIN_TOKEN secret or run locally via wrangler dev." }, 403);
      const payload = (await request.json()) as { base?: number; note?: string; files?: Record<string, string>; changes?: unknown[] };
      const live = await boot.getLiveVersion();
      const res = await boot.publishVersion({
        base: typeof payload.base === "number" ? payload.base : live.id,
        note: typeof payload.note === "string" ? payload.note : "",
        author: owner.author,
        files: payload.files,
        changes: payload.changes,
      });
      return jsonRes(res, res.status);
    }

    if (pathname === "/_fabric/undo" && method === "POST") {
      const owner = isOwnerAuthorized(request, env);
      if (!owner.ok) return jsonRes({ error: "Owner authentication required." }, 403);
      const payload = (await request.json()) as { version?: number };
      const res = await boot.undoVersion(Number(payload.version), owner.author);
      return jsonRes(res, res.status);
    }

    if (pathname === "/_fabric/mcp" && method === "POST") {
      const owner = isOwnerAuthorized(request, env);
      if (!owner.ok) return jsonRes({ error: "Owner authentication required for /_fabric/mcp." }, 403);
      const payload = (await request.json()) as { id?: unknown; method?: string; params?: Record<string, unknown> };
      return jsonRes(await boot.handleMcp(payload, owner.author));
    }

    if (pathname.startsWith("/_fabric/")) {
      return jsonRes({ error: "Not found" }, 404);
    }

    return env.ASSETS.fetch(request);
  },
};
