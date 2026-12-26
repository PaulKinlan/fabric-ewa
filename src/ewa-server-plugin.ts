// Wraps a real Extensible Web Apps `runs: "server"` plugin (such as
// demos/survey/collect.js) inside an isolated Cloudflare Dynamic Worker
// Durable Object facet (`export class ServerPluginFacet extends DurableObject`).
//
// Provides an EWA-compatible `ctx` backed by the facet's own SQLite database:
// - ctx.call("data", "get"|"put"|"list"|"delete", collection, arg)
// - ctx.routes.add(method, path, handler)
// - ctx.storage.get/set
// - ctx.schedule.every (records registered jobs)
// - ctx.call("email", "send", msg) (records messages in email_outbox)
// - ctx.log
//
// Runs with globalOutbound: null and no_nodejs_compat inside env.LOADER.

export const DEFAULT_SURVEY_SEED = {
  surveys: [
    {
      id: "demo",
      title: "Fabric × EWA Quick Poll",
      open: true,
      questions: [
        "Which layer do you want to hack on first?: Client Worker plugins (EWA) | Server Dynamic Worker facets (Fabric) | Both together",
        "What should we port to fabric-ewa next?",
      ].join("\n"),
    },
  ],
};

// Part of the key that decides when a running plugin is replaced. Change it whenever the harness
// below changes: the plugin's own source hash stays the same, so a deployed fix would not load.
export const HARNESS_REVISION = "h2";

export function wrapEwaServerPlugin(
  pluginSource: string,
  seedCollections: Record<string, Array<Record<string, unknown>>> = DEFAULT_SURVEY_SEED,
): { mainModule: string; modules: Record<string, string> } {
  const seedJson = JSON.stringify(seedCollections);

  const harness = `import { DurableObject } from "cloudflare:workers";
import pluginMain, { manifest } from "./plugin.js";

const SEED_DATA = ${seedJson};

// Only collections the host itself seeded are public. Anything a visitor sends, such as survey
// answers, is withheld from the export unless the host asks for it on the owner's behalf.
const PUBLIC_COLLECTIONS = new Set(Object.keys(SEED_DATA));

// Shown above any form a plugin serves. It is added here, not in the plugin, because the host
// decides who can read what a form collects.
const FORM_NOTICE =
  "<p><small>This demo stores what you send. Only its owner can read it. The number of answers is public. " +
  "Please leave out personal details.</small></p>";

const HTML_CSP =
  "default-src 'none'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*";

export class ServerPluginFacet extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.readyPromise = null;
    this.routes = [];
    this.schedules = [];
  }

  ensureSchema() {
    this.ctx.storage.sql.exec(\`
      CREATE TABLE IF NOT EXISTS collections (
        collection TEXT NOT NULL,
        id TEXT NOT NULL,
        value_json TEXT NOT NULL,
        PRIMARY KEY (collection, id)
      );
      CREATE TABLE IF NOT EXISTS kv_store (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS email_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        payload_json TEXT NOT NULL,
        at INTEGER NOT NULL
      );
    \`);

    for (const [col, records] of Object.entries(SEED_DATA)) {
      const existing = [...this.ctx.storage.sql.exec(
        "SELECT count(*) AS cnt FROM collections WHERE collection = ?",
        col,
      )];
      if (existing[0].cnt === 0 && Array.isArray(records)) {
        for (const rec of records) {
          const id = String(rec.id ?? crypto.randomUUID());
          const value = { ...rec, id, createdAt: rec.createdAt ?? new Date().toISOString() };
          this.ctx.storage.sql.exec(
            "INSERT OR REPLACE INTO collections (collection, id, value_json) VALUES (?, ?, ?)",
            col,
            id,
            JSON.stringify(value),
          );
        }
      }
    }
  }

  async ensureBooted() {
    if (this.readyPromise) return this.readyPromise;
    this.readyPromise = (async () => {
      this.ensureSchema();
      const self = this;
      const ctx = {
        call: async (service, op, a, b) => {
          if (service === "data") {
            const col = String(a);
            if (op === "list") {
              const rows = [...self.ctx.storage.sql.exec(
                "SELECT value_json FROM collections WHERE collection = ?",
                col,
              )];
              return rows.map((r) => JSON.parse(r.value_json));
            }
            if (op === "get") {
              const id = String(b ?? "");
              const rows = [...self.ctx.storage.sql.exec(
                "SELECT value_json FROM collections WHERE collection = ? AND id = ?",
                col,
                id,
              )];
              return rows.length > 0 ? JSON.parse(rows[0].value_json) : null;
            }
            if (op === "put") {
              const rec = (b && typeof b === "object") ? { ...b } : {};
              const id = String(rec.id ?? crypto.randomUUID());
              rec.id = id;
              rec.createdAt = rec.createdAt ?? new Date().toISOString();
              self.ctx.storage.sql.exec(
                "INSERT OR REPLACE INTO collections (collection, id, value_json) VALUES (?, ?, ?)",
                col,
                id,
                JSON.stringify(rec),
              );
              return { ok: true, id, record: rec };
            }
            if (op === "delete") {
              self.ctx.storage.sql.exec(
                "DELETE FROM collections WHERE collection = ? AND id = ?",
                col,
                String(b ?? ""),
              );
              return { ok: true };
            }
          }
          if (service === "email" && op === "send") {
            self.ctx.storage.sql.exec(
              "INSERT INTO email_outbox (payload_json, at) VALUES (?, ?)",
              JSON.stringify(a ?? {}),
              Date.now(),
            );
            return { ok: true, queued: true };
          }
          throw new Error("Unsupported service call: " + service + "." + op);
        },
        storage: {
          get: async (key) => {
            const rows = [...self.ctx.storage.sql.exec(
              "SELECT value_json FROM kv_store WHERE key = ?",
              String(key),
            )];
            return rows.length > 0 ? JSON.parse(rows[0].value_json) : undefined;
          },
          set: async (key, value) => {
            self.ctx.storage.sql.exec(
              "INSERT OR REPLACE INTO kv_store (key, value_json) VALUES (?, ?)",
              String(key),
              JSON.stringify(value),
            );
          },
        },
        routes: {
          add: (method, path, handler) => {
            self.routes.push({
              method: String(method).toUpperCase(),
              path: String(path).replace(/^\\/+/, ""),
              handler,
            });
          },
        },
        schedule: {
          every: (name, intervalMs) => {
            self.schedules.push({ name: String(name), intervalMs: Number(intervalMs) });
          },
        },
        log: () => {},
      };
      if (typeof pluginMain === "function") {
        await pluginMain(ctx);
      }
    })();
    return this.readyPromise;
  }

  async fetch(request) {
    await this.ensureBooted();
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const routePath = url.pathname.replace(/^\\/+/, "");

    if (routePath === "_health" && method === "GET") {
      const colRows = [...this.ctx.storage.sql.exec("SELECT collection, count(*) AS cnt FROM collections GROUP BY collection")];
      return Response.json({
        ok: true,
        plugin: manifest?.id ?? "unknown",
        routes: this.routes.map((r) => r.method + " /" + r.path),
        schedules: this.schedules,
        collections: Object.fromEntries(colRows.map((r) => [r.collection, r.cnt])),
      });
    }

    if (routePath === "_share" && method === "GET") {
      const rows = [...this.ctx.storage.sql.exec("SELECT collection, value_json FROM collections ORDER BY collection, id")];
      const includePrivate = url.searchParams.get("private") === "1";
      const out = {};
      const withheld = {};
      for (const r of rows) {
        if (!includePrivate && !PUBLIC_COLLECTIONS.has(r.collection)) {
          withheld[r.collection] = (withheld[r.collection] ?? 0) + 1;
          continue;
        }
        if (!out[r.collection]) out[r.collection] = [];
        out[r.collection].push(JSON.parse(r.value_json));
      }
      return Response.json({ plugin: manifest?.id ?? "unknown", collections: out, withheld });
    }

    const match = this.routes.find((r) => r.method === method && r.path === routePath);
    if (!match) {
      return Response.json({ error: "No plugin route registered for " + method + " /" + routePath }, { status: 404 });
    }

    const query = Object.fromEntries(url.searchParams.entries());
    let form = null;
    if (method === "POST" || method === "PUT") {
      const ct = (request.headers.get("content-type") ?? "").toLowerCase();
      if (ct.includes("application/json")) {
        try { form = await request.json(); } catch { form = {}; }
      } else {
        const text = await request.text();
        form = Object.fromEntries(new URLSearchParams(text).entries());
      }
    }

    const result = await match.handler({ method, path: routePath, query, form });
    if (result instanceof Response) return result;
    const status = Number(result?.status ?? 200);
    if (typeof result?.html === "string") {
      // Inline the platform stylesheet link safely (no script allowed).
      return new Response(result.html.replace("<form", () => FORM_NOTICE + "<form"), {
        status,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": HTML_CSP,
          "X-Content-Type-Options": "nosniff",
        },
      });
    }
    return Response.json(result ?? { ok: true }, { status });
  }
}
`;

  return {
    mainModule: "harness.js",
    modules: {
      "harness.js": harness,
      "plugin.js": pluginSource,
    },
  };
}
