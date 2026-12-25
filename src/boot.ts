import { DurableObject } from "cloudflare:workers";
import { applyChanges, parsePluginManifest, type PluginManifest, sha256Hex } from "./protocol.ts";
import { SAMPLE_USER_PLUGINS, SEED_FILES, SEED_VERSION_NOTE } from "./seed.ts";

export interface BootEnv {
  LOADER: WorkerLoader;
  ADMIN_TOKEN?: string;
}

interface FacetsApi {
  get(name: string, factory: () => { class: unknown }): { fetch(req: Request | string): Promise<Response> };
  clone?(from: string, to: string): void;
  delete?(name: string): void;
  abort?(name: string, reason?: Error): void;
}

export interface VersionRecord {
  id: number;
  at: number;
  note: string;
  author: string;
}

export interface PullRequestRecord {
  id: number;
  base: number;
  kind: "prose" | "patch" | "source";
  note: string;
  changes: unknown[] | null;
  previewDiff: string | null;
  status: string;
  lastTrial: unknown | null;
  at: number;
}

export interface ProbeCheck {
  name: string;
  path: string;
  status: number | string;
  ok: boolean;
  detail: string;
}

export interface PluginAuditEntry {
  path: string;
  ok: boolean;
  manifest?: PluginManifest;
  error?: string;
}

export interface TrialReport {
  ok: boolean;
  clonedFacet: boolean;
  facetMode: "cloned" | "fresh";
  probes: ProbeCheck[];
  pluginAudit: PluginAuditEntry[];
}

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

export class Boot extends DurableObject<BootEnv> {
  private initialized = false;

  private get facets(): FacetsApi {
    return (this.ctx as unknown as { facets: FacetsApi }).facets;
  }

  private sqlExec<T extends Record<string, SqlStorageValue>>(query: string, ...bindings: SqlStorageValue[]): T[] {
    return [...this.ctx.storage.sql.exec<T>(query, ...bindings)];
  }

  private async ensureReady(): Promise<void> {
    if (this.initialized) return;

    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS versions (
        id INTEGER PRIMARY KEY,
        note TEXT NOT NULL,
        author TEXT NOT NULL,
        at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS blobs (
        hash TEXT PRIMARY KEY,
        body TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS version_files (
        version_id INTEGER NOT NULL,
        path TEXT NOT NULL,
        hash TEXT NOT NULL,
        PRIMARY KEY (version_id, path)
      );
      CREATE TABLE IF NOT EXISTS pull_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        base INTEGER NOT NULL,
        kind TEXT NOT NULL,
        note TEXT NOT NULL,
        changes_json TEXT,
        preview_diff TEXT,
        status TEXT NOT NULL DEFAULT 'queued',
        last_trial_json TEXT,
        at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS inbox_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        conversation TEXT NOT NULL,
        author TEXT NOT NULL,
        body TEXT NOT NULL,
        at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_inbox_conv ON inbox_messages (conversation);
      CREATE TABLE IF NOT EXISTS rate_limits (
        bucket TEXT NOT NULL,
        sender TEXT NOT NULL,
        at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rl_bucket_sender ON rate_limits (bucket, sender, at);
    `);

    const existing = this.sqlExec<{ id: number }>("SELECT id FROM versions LIMIT 1");
    if (existing.length === 0) {
      await this.writeVersionRow(1, SEED_FILES, SEED_VERSION_NOTE, "system");
    }

    this.initialized = true;
  }

  private async writeVersionRow(id: number, files: Record<string, string>, note: string, author: string): Promise<void> {
    this.ctx.storage.sql.exec(
      "INSERT INTO versions (id, note, author, at) VALUES (?, ?, ?, ?)",
      id,
      note.slice(0, 500),
      author.slice(0, 120),
      Date.now(),
    );
    for (const [filePath, body] of Object.entries(files)) {
      const hash = await sha256Hex(body);
      this.ctx.storage.sql.exec("INSERT OR IGNORE INTO blobs (hash, body) VALUES (?, ?)", hash, body);
      this.ctx.storage.sql.exec(
        "INSERT INTO version_files (version_id, path, hash) VALUES (?, ?, ?)",
        id,
        filePath,
        hash,
      );
    }
  }

  private async checkRateLimit(bucket: string, senderKey: string, maxPerWindow: number, windowMs: number, globalMax: number): Promise<boolean> {
    await this.ensureReady();
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM rate_limits WHERE bucket = ? AND at < ?", bucket, now - windowMs);
    const [{ gc }] = this.sqlExec<{ gc: number }>("SELECT count(*) AS gc FROM rate_limits WHERE bucket = ?", bucket);
    if (gc >= globalMax) return false;
    const [{ sc }] = this.sqlExec<{ sc: number }>(
      "SELECT count(*) AS sc FROM rate_limits WHERE bucket = ? AND sender = ?",
      bucket,
      senderKey,
    );
    if (sc >= maxPerWindow) return false;
    this.ctx.storage.sql.exec("INSERT INTO rate_limits (bucket, sender, at) VALUES (?, ?, ?)", bucket, senderKey, now);
    return true;
  }

  async getLiveVersion(): Promise<{ id: number; at: number; note: string }> {
    await this.ensureReady();
    const [row] = this.sqlExec<{ id: number; at: number; note: string }>(
      "SELECT id, at, note FROM versions ORDER BY id DESC LIMIT 1",
    );
    return { id: row.id, at: row.at, note: row.note };
  }

  async listVersions(includeAuthor: boolean): Promise<Array<{ id: number; at: number; note: string; author?: string }>> {
    await this.ensureReady();
    const rows = this.sqlExec<{ id: number; at: number; note: string; author: string }>(
      "SELECT id, at, note, author FROM versions ORDER BY id DESC LIMIT 100",
    );
    return rows.map((r) =>
      includeAuthor ? { id: r.id, at: r.at, note: r.note, author: r.author } : { id: r.id, at: r.at, note: r.note },
    );
  }

  async getSourceManifest(versionArg: number | "live"): Promise<{ version: number; files: Record<string, string> } | null> {
    await this.ensureReady();
    const targetId = versionArg === "live" ? (await this.getLiveVersion()).id : versionArg;
    const exists = this.sqlExec<{ id: number }>("SELECT id FROM versions WHERE id = ?", targetId);
    if (exists.length === 0) return null;
    const rows = this.sqlExec<{ path: string; hash: string }>(
      "SELECT path, hash FROM version_files WHERE version_id = ? ORDER BY path ASC",
      targetId,
    );
    const files: Record<string, string> = {};
    for (const r of rows) files[r.path] = r.hash;
    return { version: targetId, files };
  }

  async getSourceFile(versionArg: number | "live", filePath: string): Promise<{ version: number; path: string; hash: string; body: string } | null> {
    await this.ensureReady();
    const targetId = versionArg === "live" ? (await this.getLiveVersion()).id : versionArg;
    const rows = this.sqlExec<{ hash: string; body: string }>(
      `SELECT vf.hash AS hash, b.body AS body
       FROM version_files vf
       JOIN blobs b ON b.hash = vf.hash
       WHERE vf.version_id = ? AND vf.path = ?`,
      targetId,
      filePath,
    );
    if (rows.length === 0) return null;
    return { version: targetId, path: filePath, hash: rows[0].hash, body: rows[0].body };
  }

  private async getFileBodies(versionId: number): Promise<Record<string, string> | null> {
    const exists = this.sqlExec<{ id: number }>("SELECT id FROM versions WHERE id = ?", versionId);
    if (exists.length === 0) return null;
    const rows = this.sqlExec<{ path: string; body: string }>(
      `SELECT vf.path AS path, b.body AS body
       FROM version_files vf
       JOIN blobs b ON b.hash = vf.hash
       WHERE vf.version_id = ?`,
      versionId,
    );
    const out: Record<string, string> = {};
    for (const r of rows) out[r.path] = r.body;
    return out;
  }

  private loadDynamicAppClass(codeKey: string, files: Record<string, string>) {
    const serverModules: Record<string, string> = {};
    for (const [p, body] of Object.entries(files)) {
      if (p.startsWith("server/") && p.endsWith(".js")) {
        serverModules[p.slice("server/".length)] = body;
      }
    }
    if (!serverModules["app.js"]) {
      throw new Error("Missing server/app.js in version tree.");
    }
    const worker = this.env.LOADER.get(codeKey, () => ({
      compatibilityDate: "2026-12-01",
      compatibilityFlags: ["no_nodejs_compat", "no_nodejs_compat_v2"],
      mainModule: "app.js",
      modules: serverModules,
      env: {},
      globalOutbound: null,
    }));
    return worker.getDurableObjectClass("App");
  }

  async forwardToLiveApp(request: Request): Promise<Response> {
    await this.ensureReady();
    const live = await this.getLiveVersion();
    const files = await this.getFileBodies(live.id);
    if (!files) return Response.json({ error: "Live version missing." }, { status: 500 });
    const serverHash = await sha256Hex(files["server/app.js"] ?? "");
    const AppClass = this.loadDynamicAppClass(`fabric-ewa:live:v${live.id}:${serverHash.slice(0, 16)}`, files);
    const facetName = `app-live-v${live.id}`;
    // Keep one persistent SQLite facet across code upgrades by using a stable facet name
    // when possible, aborting only when the version changes.
    const stableFacet = "app-live";
    const key = this.ctx.storage.kv.get<string>("live-code-key");
    const nextKey = `v${live.id}:${serverHash.slice(0, 16)}`;
    if (key && key !== nextKey) {
      this.facets.abort?.(stableFacet, new Error("Code version updated"));
    }
    this.ctx.storage.kv.put("live-code-key", nextKey);
    void facetName;
    const stub = this.facets.get(stableFacet, () => ({ class: AppClass }));
    return stub.fetch(request);
  }

  async getPublicData(versionArg: number | "live"): Promise<{ version: number; app: unknown; policy: string } | null> {
    await this.ensureReady();
    const targetId = versionArg === "live" ? (await this.getLiveVersion()).id : versionArg;
    const exists = this.sqlExec<{ id: number }>("SELECT id FROM versions WHERE id = ?", targetId);
    if (exists.length === 0) return null;
    const shareRes = await this.forwardToLiveApp(new Request("https://fabric-app/_share"));
    const appData = shareRes.ok ? await shareRes.json() : {};
    return {
      version: targetId,
      app: appData,
      policy: "Only data returned by server/app.js GET /_share is exported. Rate-limit tables, inbox threads, and secrets stay behind.",
    };
  }

  async getAppManifest(): Promise<{ version: number; plugins: Array<{ path: string; manifest: PluginManifest }>; samples: typeof SAMPLE_USER_PLUGINS }> {
    await this.ensureReady();
    const live = await this.getLiveVersion();
    const files = await this.getFileBodies(live.id);
    const plugins: Array<{ path: string; manifest: PluginManifest }> = [];
    if (files) {
      for (const [p, body] of Object.entries(files).sort(([a], [b]) => a.localeCompare(b))) {
        if (!p.startsWith("client/plugins/") || !p.endsWith(".js")) continue;
        const parsed = parsePluginManifest(body);
        if (parsed.ok) plugins.push({ path: p, manifest: parsed.manifest });
      }
    }
    return { version: live.id, plugins, samples: SAMPLE_USER_PLUGINS };
  }

  // Runs candidate server/app.js in an isolated Dynamic Worker inside a cloned SQLite facet
  // (falling back to a fresh ephemeral facet if clone() is unavailable), and audits every plugin manifest.
  async trialFiles(candidateFiles: Record<string, string>, label: string): Promise<TrialReport> {
    await this.ensureReady();
    const probes: ProbeCheck[] = [];
    const pluginAudit: PluginAuditEntry[] = [];

    for (const [p, body] of Object.entries(candidateFiles).sort(([a], [b]) => a.localeCompare(b))) {
      if (!p.startsWith("client/plugins/") || !p.endsWith(".js")) continue;
      const res = parsePluginManifest(body);
      if (res.ok) pluginAudit.push({ path: p, ok: true, manifest: res.manifest });
      else pluginAudit.push({ path: p, ok: false, error: res.error });
    }

    const trialFacet = `trial-${label}-${crypto.randomUUID().slice(0, 8)}`;
    let clonedFacet = false;
    try {
      // Ensure live facet exists before cloning.
      await this.forwardToLiveApp(new Request("https://fabric-app/_health"));
      if (typeof this.facets.clone === "function") {
        this.facets.clone("app-live", trialFacet);
        clonedFacet = true;
      }
    } catch {
      clonedFacet = false;
    }

    try {
      const hash = await sha256Hex(candidateFiles["server/app.js"] ?? "");
      const AppClass = this.loadDynamicAppClass(`fabric-ewa:trial:${label}:${hash.slice(0, 16)}`, candidateFiles);
      const stub = this.facets.get(trialFacet, () => ({ class: AppClass }));

      const checks = [
        { name: "Health check", path: "/_health" },
        { name: "Items API", path: "/api/items" },
        { name: "Public share() export", path: "/_share" },
      ];
      for (const chk of checks) {
        try {
          const res = await stub.fetch(new Request(`https://fabric-app${chk.path}`));
          const text = await res.text();
          let ok = res.status === 200;
          let detail = `${text.length} bytes`;
          if (ok) {
            try {
              const parsed = JSON.parse(text) as Record<string, unknown>;
              if (chk.path === "/_health") ok = parsed.ok === true;
              if (chk.path === "/api/items" || chk.path === "/_share") ok = Array.isArray(parsed.items);
              if (Array.isArray(parsed.items)) detail = `${parsed.items.length} item(s) readable in ${clonedFacet ? "cloned" : "fresh"} facet`;
              else detail = text.slice(0, 160);
            } catch {
              ok = false;
              detail = "Response was not valid JSON.";
            }
          } else {
            detail = text.slice(0, 180);
          }
          probes.push({ name: chk.name, path: chk.path, status: res.status, ok, detail });
        } catch (err) {
          probes.push({
            name: chk.name,
            path: chk.path,
            status: "ERROR",
            ok: false,
            detail: err instanceof Error ? err.message : String(err),
          });
        }
      }
    } catch (err) {
      probes.push({
        name: "Dynamic Worker boot",
        path: "server/app.js",
        status: "BOOT_ERROR",
        ok: false,
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      try {
        this.facets.delete?.(trialFacet);
      } catch {
        // best-effort cleanup
      }
    }

    const ok = probes.every((p) => p.ok) && pluginAudit.every((a) => a.ok);
    return { ok, clonedFacet, facetMode: clonedFacet ? "cloned" : "fresh", probes, pluginAudit };
  }

  async publishVersion(input: {
    base: number;
    note: string;
    author: string;
    files?: Record<string, string>;
    changes?: unknown[];
  }): Promise<{ ok: boolean; status: number; error?: string; version?: number; trial?: TrialReport }> {
    await this.ensureReady();
    const live = await this.getLiveVersion();
    if (input.base !== live.id) {
      return { ok: false, status: 409, error: `Stale base version ${input.base}; live version is ${live.id}.` };
    }
    const baseFiles = await this.getFileBodies(live.id);
    if (!baseFiles) return { ok: false, status: 500, error: "Live version files missing." };

    let nextFiles: Record<string, string>;
    if (input.changes) {
      const applied = applyChanges(baseFiles, input.changes);
      if (!applied.ok) return { ok: false, status: applied.status, error: applied.error };
      nextFiles = applied.files;
    } else if (input.files) {
      nextFiles = { ...baseFiles, ...input.files };
    } else {
      return { ok: false, status: 400, error: "Provide `changes` or `files`." };
    }

    const trial = await this.trialFiles(nextFiles, `pub-${live.id + 1}`);
    if (!trial.ok) {
      return { ok: false, status: 422, error: "Pre-publish trial failed. Live version unchanged.", trial };
    }

    const nextId = live.id + 1;
    await this.writeVersionRow(nextId, nextFiles, input.note || `Version ${nextId}`, input.author);
    return { ok: true, status: 201, version: nextId, trial };
  }

  async undoVersion(targetVersion: number, author: string): Promise<{ ok: boolean; status: number; error?: string; version?: number }> {
    await this.ensureReady();
    const live = await this.getLiveVersion();
    if (targetVersion < 1 || targetVersion > live.id) {
      return { ok: false, status: 404, error: `Version ${targetVersion} not found.` };
    }
    const restoreFrom = targetVersion === 1 ? 1 : targetVersion - 1;
    const files = await this.getFileBodies(restoreFrom);
    if (!files) return { ok: false, status: 404, error: `Could not load version ${restoreFrom}.` };
    const nextId = live.id + 1;
    await this.writeVersionRow(nextId, files, `Undo v${targetVersion} (restored v${restoreFrom})`, author);
    return { ok: true, status: 200, version: nextId };
  }

  async listPullRequests(): Promise<PullRequestRecord[]> {
    await this.ensureReady();
    const rows = this.sqlExec<{
      id: number;
      base: number;
      kind: "prose" | "patch" | "source";
      note: string;
      changes_json: string | null;
      preview_diff: string | null;
      status: string;
      last_trial_json: string | null;
      at: number;
    }>("SELECT id, base, kind, note, changes_json, preview_diff, status, last_trial_json, at FROM pull_requests ORDER BY id DESC LIMIT 20");
    return rows.map((r) => ({
      id: r.id,
      base: r.base,
      kind: r.kind,
      note: r.note,
      changes: r.changes_json ? JSON.parse(r.changes_json) : null,
      previewDiff: r.preview_diff,
      status: r.status,
      lastTrial: r.last_trial_json ? JSON.parse(r.last_trial_json) : null,
      at: r.at,
    }));
  }

  async createPullRequest(input: {
    base: number;
    note: string;
    changes?: unknown[];
    senderKey: string;
  }): Promise<{ ok: boolean; status: number; error?: string; id?: number; kind?: string; previewDiff?: string | null }> {
    await this.ensureReady();
    const allowed = await this.checkRateLimit("pr", input.senderKey, 20, DAY_MS, 200);
    if (!allowed) return { ok: false, status: 429, error: "Daily PR limit reached (20/day per sender prefix)." };

    const baseFiles = await this.getFileBodies(input.base);
    if (!baseFiles) return { ok: false, status: 404, error: `Unknown base version: ${input.base}` };

    let kind: "prose" | "patch" = "prose";
    let changesJson: string | null = null;
    let previewDiff: string | null = null;

    if (input.changes !== undefined) {
      const applied = applyChanges(baseFiles, input.changes);
      if (!applied.ok) return { ok: false, status: applied.status, error: applied.error };
      kind = "patch";
      changesJson = JSON.stringify(input.changes);
      previewDiff = applied.diff;
    }

    const cleanNote = input.note.trim().slice(0, 8000);
    if (!cleanNote) return { ok: false, status: 400, error: "Provide a non-empty pull request description." };

    const [row] = this.sqlExec<{ id: number }>(
      `INSERT INTO pull_requests (base, kind, note, changes_json, preview_diff, status, at)
       VALUES (?, ?, ?, ?, ?, 'queued', ?) RETURNING id`,
      input.base,
      kind,
      cleanNote,
      changesJson,
      previewDiff,
      Date.now(),
    );
    return { ok: true, status: 201, id: row.id, kind, previewDiff };
  }

  async trialPullRequest(prId: number, senderKey: string): Promise<{ ok: boolean; status: number; error?: string; trial?: TrialReport }> {
    await this.ensureReady();
    const allowed = await this.checkRateLimit("trial", senderKey, 20, HOUR_MS, 200);
    if (!allowed) return { ok: false, status: 429, error: "Trial rate limit reached (20/hour)." };

    const rows = this.sqlExec<{ id: number; base: number; changes_json: string | null }>(
      "SELECT id, base, changes_json FROM pull_requests WHERE id = ?",
      prId,
    );
    if (rows.length === 0) return { ok: false, status: 404, error: `Pull request #${prId} not found.` };
    const pr = rows[0];
    if (!pr.changes_json) {
      return { ok: false, status: 400, error: `Pull request #${prId} is prose-only and has no structured changes to trial.` };
    }

    const baseFiles = await this.getFileBodies(pr.base);
    if (!baseFiles) return { ok: false, status: 404, error: `Base version ${pr.base} not found.` };
    const applied = applyChanges(baseFiles, JSON.parse(pr.changes_json));
    if (!applied.ok) return { ok: false, status: applied.status, error: applied.error };

    const trial = await this.trialFiles(applied.files, `pr-${prId}`);
    this.ctx.storage.sql.exec("UPDATE pull_requests SET last_trial_json = ? WHERE id = ?", JSON.stringify(trial), prId);
    return { ok: true, status: 200, trial };
  }

  private async buildInboxReply(question: string): Promise<string> {
    const q = question.toLowerCase();
    const live = await this.getLiveVersion();
    const manifest = await this.getAppManifest();
    const source = await this.getSourceManifest(live.id);
    const files = source ? Object.keys(source.files) : [];
    const [{ prCount }] = this.sqlExec<{ prCount: number }>("SELECT count(*) AS prCount FROM pull_requests");

    if (/plugin|ewa|worker|slot|place/.test(q)) {
      return [
        `Live version ${live.id} ships ${manifest.plugins.length} browser Worker plugins:`,
        ...manifest.plugins.map((p) => `- ${p.manifest.id} (${p.path}) permissions=[${p.manifest.permissions.join(", ")}]`),
        "Add user plugins inside Customize, then click Promote to Fabric PR to submit them upstream.",
      ].join("\n");
    }
    if (/trial|facet|clone|dynamic|server/.test(q)) {
      return [
        "server/app.js runs inside a Cloudflare Dynamic Worker (env.LOADER) with globalOutbound: null bound to a SQLite facet.",
        `Submit a patch PR via POST /_fabric/pull-requests, then run POST /_fabric/pull-requests/:id/trial to test it on a cloned ephemeral facet.`,
      ].join("\n");
    }
    if (/source|file|hash|sha/.test(q)) {
      return [
        `Version ${live.id} tracks ${files.length} content-addressed files:`,
        ...files.map((f) => `- /_fabric/source/live/${f}`),
      ].join("\n");
    }
    return [
      `fabric-ewa hybrid runtime is live on version ${live.id} (${files.length} files, ${manifest.plugins.length} plugins, ${prCount} queued PR(s)).`,
      "Ask about: plugins, Dynamic Worker facets/trials, or source files.",
    ].join("\n");
  }

  async postInbox(input: { conversation?: string; body: string; senderKey: string }): Promise<{ ok: boolean; status: number; error?: string; conversation?: string; reply?: string }> {
    await this.ensureReady();
    const allowed = await this.checkRateLimit("inbox", input.senderKey, 20, DAY_MS, 200);
    if (!allowed) return { ok: false, status: 429, error: "Daily inbox limit reached." };
    const body = input.body.trim().slice(0, 4000);
    if (!body) return { ok: false, status: 400, error: "POST a non-empty plain-text question." };
    const conversation = input.conversation ?? crypto.randomUUID().replace(/-/g, "");
    this.ctx.storage.sql.exec(
      "INSERT INTO inbox_messages (conversation, author, body, at) VALUES (?, 'them', ?, ?)",
      conversation,
      body,
      Date.now(),
    );
    const reply = await this.buildInboxReply(body);
    this.ctx.storage.sql.exec(
      "INSERT INTO inbox_messages (conversation, author, body, at) VALUES (?, 'agent', ?, ?)",
      conversation,
      reply,
      Date.now(),
    );
    return { ok: true, status: 200, conversation, reply };
  }

  async getInboxThread(conversation: string): Promise<Array<{ author: string; body: string; at: number }> | null> {
    await this.ensureReady();
    const rows = this.sqlExec<{ author: string; body: string; at: number }>(
      "SELECT author, body, at FROM inbox_messages WHERE conversation = ? ORDER BY id ASC",
      conversation,
    );
    return rows.length > 0 ? rows : null;
  }

  async handleMcp(body: { id?: unknown; method?: string; params?: Record<string, unknown> }, author: string): Promise<unknown> {
    await this.ensureReady();
    const reply = (payload: Record<string, unknown>) => ({ jsonrpc: "2.0", id: body.id ?? null, ...payload });
    const method = body.method;
    const params = body.params ?? {};

    if (method === "initialize") {
      return reply({
        result: {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "fabric-ewa", version: "0.1.0" },
          instructions: "Hybrid Fabric + Extensible Web Apps server. Call `list_plugins`, `read`, `history`, `trial_pr`, `publish`, or `undo`.",
        },
      });
    }
    if (method === "ping") return reply({ result: {} });
    if (method === "tools/list") {
      return reply({
        result: {
          tools: [
            { name: "history", description: "List versions.", inputSchema: { type: "object", properties: {} } },
            { name: "list_plugins", description: "List live client plugin manifests.", inputSchema: { type: "object", properties: {} } },
            {
              name: "read",
              description: "List all files or read specific file paths from the live version.",
              inputSchema: { type: "object", properties: { paths: { type: "array", items: { type: "string" } } } },
            },
            {
              name: "trial_pr",
              description: "Trial a queued pull request on a cloned Dynamic Worker facet.",
              inputSchema: { type: "object", properties: { id: { type: "integer" } }, required: ["id"] },
            },
            {
              name: "publish",
              description: "Trial and publish changes on top of base version.",
              inputSchema: {
                type: "object",
                properties: {
                  base: { type: "integer" },
                  note: { type: "string" },
                  changes: { type: "array", items: { type: "object" } },
                },
                required: ["base", "note", "changes"],
              },
            },
            {
              name: "undo",
              description: "Restore state prior to the specified version.",
              inputSchema: { type: "object", properties: { version: { type: "integer" } }, required: ["version"] },
            },
          ],
        },
      });
    }
    if (method === "tools/call") {
      const name = String(params.name ?? "");
      const args = (params.arguments ?? {}) as Record<string, unknown>;
      const textResult = (val: unknown, isError = false) =>
        reply({ result: { content: [{ type: "text", text: typeof val === "string" ? val : JSON.stringify(val, null, 2) }], isError } });

      if (name === "history") return textResult(await this.listVersions(true));
      if (name === "list_plugins") return textResult((await this.getAppManifest()).plugins);
      if (name === "read") {
        const live = await this.getLiveVersion();
        const files = await this.getFileBodies(live.id);
        if (!files) return textResult("Missing live version", true);
        if (!Array.isArray(args.paths) || args.paths.length === 0) {
          return textResult({ version: live.id, paths: Object.keys(files).sort() });
        }
        const out: Record<string, string> = {};
        for (const p of args.paths) out[String(p)] = files[String(p)] ?? "(no such file)";
        return textResult({ version: live.id, files: out });
      }
      if (name === "trial_pr") {
        const res = await this.trialPullRequest(Number(args.id), "owner-mcp");
        return textResult(res, !res.ok);
      }
      if (name === "publish") {
        const res = await this.publishVersion({
          base: Number(args.base),
          note: String(args.note ?? ""),
          author,
          changes: Array.isArray(args.changes) ? args.changes : undefined,
        });
        return textResult(res, !res.ok);
      }
      if (name === "undo") {
        const res = await this.undoVersion(Number(args.version), author);
        return textResult(res, !res.ok);
      }
      return reply({ error: { code: -32601, message: `Unknown tool: ${name}` } });
    }
    return reply({ error: { code: -32601, message: `Unknown method: ${String(method)}` } });
  }
}
