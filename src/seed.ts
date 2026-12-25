// Version 1 seed tree stored inside Boot's SQLite database.
// Holds both halves of the hybrid architecture in one Fabric version:
// - server/app.js: Dynamic Worker Durable Object running in a SQLite facet
// - client/plugins/*.js: Capability-gated browser Web Worker plugins
// - agents/curator.agent.md: Declarative agent manifest

export const SEED_VERSION_NOTE = "Initial hybrid Fabric + Extensible Web Apps v1";

export const SEED_FILES: Record<string, string> = {
  "README.md": `# fabric-ewa live app (v1)

This app combines Fabric (server-side Dynamic Worker + SQLite facet + /_fabric protocol)
with Extensible Web Apps (client-side capability-gated Web Worker plugins).

## Layout
- server/app.js — Dynamic Worker Durable Object owning the \`items\` SQLite table.
- client/app.html — Slot declarations and linked plugin list.
- client/plugins/notes-board.js — Primary board view (ui, items:read, items:write).
- client/plugins/tag-stats.js — Sidebar stats panel (ui, items:read).
- client/plugins/priority-filter.js — Header filter bar (ui, items:read).
- agents/curator.agent.md — Declarative agent manifest.
`,

  "server/app.js": `import { DurableObject } from "cloudflare:workers";

export class App extends DurableObject {
  ensureSchema() {
    this.ctx.storage.sql.exec(\`
      CREATE TABLE IF NOT EXISTS items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        tag TEXT NOT NULL DEFAULT 'idea',
        priority TEXT NOT NULL DEFAULT 'normal',
        done INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      )
    \`);
    const existing = [...this.ctx.storage.sql.exec("SELECT count(*) AS cnt FROM items")];
    if (existing[0].cnt === 0) {
      const now = Date.now();
      this.ctx.storage.sql.exec(
        "INSERT INTO items (title, tag, priority, done, created_at) VALUES (?, ?, ?, ?, ?)",
        "Inspect live /_fabric source tree",
        "fabric",
        "high",
        0,
        now - 120000,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO items (title, tag, priority, done, created_at) VALUES (?, ?, ?, ?, ?)",
        "Add a user plugin via Customize",
        "ewa",
        "high",
        0,
        now - 60000,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO items (title, tag, priority, done, created_at) VALUES (?, ?, ?, ?, ?)",
        "Promote local plugin to a Fabric PR and trial it on a cloned facet",
        "hybrid",
        "normal",
        0,
        now,
      );
    }
  }

  listItems() {
    this.ensureSchema();
    const rows = [...this.ctx.storage.sql.exec(
      "SELECT id, title, tag, priority, done, created_at FROM items ORDER BY id DESC"
    )];
    return rows.map((r) => ({
      id: r.id,
      title: r.title,
      tag: r.tag,
      priority: r.priority,
      done: Boolean(r.done),
      createdAt: r.created_at,
    }));
  }

  async fetch(request) {
    this.ensureSchema();
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    // Fabric pre-publish health probe.
    if (pathname === "/_health" && method === "GET") {
      const items = this.listItems();
      return Response.json({ ok: true, itemCount: items.length });
    }

    // Fabric public data export hook (explicitly excludes private metadata).
    if (pathname === "/_share" && method === "GET") {
      return Response.json({ items: this.listItems() });
    }

    if (pathname === "/api/items" && method === "GET") {
      return Response.json({ items: this.listItems() });
    }

    if (pathname === "/api/items" && method === "POST") {
      const body = await request.json();
      const title = String(body.title ?? "").trim().slice(0, 200);
      const tag = String(body.tag ?? "idea").trim().toLowerCase().slice(0, 24) || "idea";
      const priority = ["low", "normal", "high"].includes(body.priority) ? body.priority : "normal";
      if (!title) return Response.json({ error: "Title is required." }, { status: 400 });
      const [row] = [...this.ctx.storage.sql.exec(
        "INSERT INTO items (title, tag, priority, done, created_at) VALUES (?, ?, ?, 0, ?) RETURNING id, title, tag, priority, done, created_at",
        title, tag, priority, Date.now(),
      )];
      return Response.json({
        item: { id: row.id, title: row.title, tag: row.tag, priority: row.priority, done: Boolean(row.done), createdAt: row.created_at },
      }, { status: 201 });
    }

    const itemMatch = pathname.match(/^\\/api\\/items\\/(\\d+)$/);
    if (itemMatch && method === "PATCH") {
      const id = Number(itemMatch[1]);
      const existing = [...this.ctx.storage.sql.exec("SELECT id, title, tag, priority, done FROM items WHERE id = ?", id)];
      if (existing.length === 0) return Response.json({ error: "Item not found." }, { status: 404 });
      const body = await request.json();
      const cur = existing[0];
      const nextDone = typeof body.done === "boolean" ? (body.done ? 1 : 0) : cur.done;
      const nextTitle = typeof body.title === "string" && body.title.trim() ? body.title.trim().slice(0, 200) : cur.title;
      const nextPriority = ["low", "normal", "high"].includes(body.priority) ? body.priority : cur.priority;
      this.ctx.storage.sql.exec(
        "UPDATE items SET title = ?, priority = ?, done = ? WHERE id = ?",
        nextTitle, nextPriority, nextDone, id,
      );
      return Response.json({ ok: true, id, title: nextTitle, priority: nextPriority, done: Boolean(nextDone) });
    }

    if (itemMatch && method === "DELETE") {
      const id = Number(itemMatch[1]);
      this.ctx.storage.sql.exec("DELETE FROM items WHERE id = ?", id);
      return Response.json({ ok: true, deleted: id });
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  }
}
`,

  "client/app.html": `<!doctype html>
<html lang="en">
<head>
  <title>Fabric x EWA Workbench</title>
  <link rel="plugin" href="client/plugins/notes-board.js">
  <link rel="plugin" href="client/plugins/tag-stats.js">
  <link rel="plugin" href="client/plugins/priority-filter.js">
</head>
<body>
  <slot name="header-extra"></slot>
  <main><slot name="main"></slot></main>
  <aside><slot name="sidebar"></slot></aside>
  <footer><slot name="footer"></slot></footer>
</body>
</html>
`,

  "client/plugins/notes-board.js": `export const manifest = {
  "id": "notes-board",
  "name": "Notes Board",
  "description": "Primary list plugin synced with the Dynamic Worker App SQLite facet.",
  "version": "1.0.0",
  "permissions": ["ui", "items:read", "items:write"],
  "slots": ["main"]
};

export default function (ctx) {
  let filter = "all";

  async function draw() {
    const items = await ctx.items.list();
    const visible = filter === "all" ? items : items.filter((i) => i.priority === filter);

    const listChildren = visible.length === 0
      ? [{ tag: "p", attrs: { class: "muted-text" }, text: "No matching items yet." }]
      : visible.map((item) => ({
          tag: "li",
          attrs: { class: "item-row" + (item.done ? " is-done" : "") },
          children: [
            {
              tag: "button",
              attrs: { type: "button", class: "icon-btn", "data-action": "toggle:" + item.id },
              text: item.done ? "Done" : "Open",
            },
            {
              tag: "div",
              attrs: { class: "item-body" },
              children: [
                { tag: "span", attrs: { class: "item-title" }, text: item.title },
                {
                  tag: "span",
                  attrs: { class: "item-meta" },
                  text: "#" + item.tag + " · " + item.priority,
                },
              ],
            },
            {
              tag: "button",
              attrs: { type: "button", class: "icon-btn danger", "data-action": "delete:" + item.id },
              text: "Delete",
            },
          ],
        }));

    ctx.ui.render("main", {
      tag: "div",
      attrs: { class: "plugin-card" },
      children: [
        {
          tag: "div",
          attrs: { class: "card-head" },
          children: [
            { tag: "h3", text: "Shared Items (" + visible.length + ")" },
            { tag: "span", attrs: { class: "pill" }, text: "filter: " + filter },
          ],
        },
        {
          tag: "form",
          attrs: { class: "add-form", "data-action": "add" },
          children: [
            { tag: "input", attrs: { name: "title", type: "text", placeholder: "Add an item to the Dynamic Worker facet…", required: "true" } },
            {
              tag: "select",
              attrs: { name: "tag" },
              children: [
                { tag: "option", attrs: { value: "hybrid" }, text: "hybrid" },
                { tag: "option", attrs: { value: "fabric" }, text: "fabric" },
                { tag: "option", attrs: { value: "ewa" }, text: "ewa" },
              ],
            },
            {
              tag: "select",
              attrs: { name: "priority" },
              children: [
                { tag: "option", attrs: { value: "normal" }, text: "normal" },
                { tag: "option", attrs: { value: "high" }, text: "high" },
                { tag: "option", attrs: { value: "low" }, text: "low" },
              ],
            },
            { tag: "button", attrs: { type: "submit", class: "primary" }, text: "Add" },
          ],
        },
        { tag: "ul", attrs: { class: "item-list" }, children: listChildren },
      ],
    });
  }

  ctx.ui.onAction(async (action, value) => {
    if (action === "add" && value && typeof value.title === "string") {
      await ctx.items.add({
        title: value.title,
        tag: value.tag || "hybrid",
        priority: value.priority || "normal",
      });
      return;
    }
    if (action.startsWith("toggle:")) {
      const id = Number(action.slice(7));
      const items = await ctx.items.list();
      const target = items.find((i) => i.id === id);
      if (target) await ctx.items.toggle(id, !target.done);
      return;
    }
    if (action.startsWith("delete:")) {
      await ctx.items.remove(Number(action.slice(7)));
    }
  });

  ctx.on("items:changed", draw);
  ctx.on("filter:priority", (next) => {
    filter = typeof next === "string" ? next : "all";
    draw();
  });

  draw();
}
`,

  "client/plugins/tag-stats.js": `export const manifest = {
  "id": "tag-stats",
  "name": "Tag Stats",
  "description": "Read-only sidebar plugin aggregating counts by tag and completion.",
  "version": "1.0.0",
  "permissions": ["ui", "items:read"],
  "slots": ["sidebar"]
};

export default function (ctx) {
  async function draw() {
    const items = await ctx.items.list();
    const doneCount = items.filter((i) => i.done).length;
    const byTag = {};
    for (const item of items) {
      byTag[item.tag] = (byTag[item.tag] || 0) + 1;
    }

    const rows = Object.entries(byTag)
      .sort((a, b) => b[1] - a[1])
      .map(([tag, count]) => ({
        tag: "li",
        attrs: { class: "stat-row" },
        children: [
          { tag: "span", text: "#" + tag },
          { tag: "strong", text: String(count) },
        ],
      }));

    ctx.ui.render("sidebar", {
      tag: "div",
      attrs: { class: "plugin-card" },
      children: [
        { tag: "h3", text: "Tag Breakdown" },
        { tag: "p", attrs: { class: "muted-text" }, text: doneCount + " of " + items.length + " complete" },
        { tag: "ul", attrs: { class: "stat-list" }, children: rows },
      ],
    });
  }

  ctx.on("items:changed", draw);
  draw();
}
`,

  "client/plugins/priority-filter.js": `export const manifest = {
  "id": "priority-filter",
  "name": "Priority Filter",
  "description": "Broadcasts priority filter events to sibling plugins over the host bus.",
  "version": "1.0.0",
  "permissions": ["ui", "items:read"],
  "slots": ["header-extra"]
};

export default function (ctx) {
  let active = "all";

  function draw() {
    const opts = ["all", "high", "normal", "low"];
    ctx.ui.render("header-extra", {
      tag: "div",
      attrs: { class: "filter-bar" },
      children: [
        { tag: "span", attrs: { class: "muted-text" }, text: "Priority:" },
        ...opts.map((opt) => ({
          tag: "button",
          attrs: {
            type: "button",
            class: "chip" + (active === opt ? " active" : ""),
            "data-action": "set:" + opt,
          },
          text: opt,
        })),
      ],
    });
  }

  ctx.ui.onAction((action) => {
    if (!action.startsWith("set:")) return;
    active = action.slice(4);
    ctx.emit("filter:priority", active);
    draw();
  });

  draw();
}
`,

  "agents/curator.agent.md": `---
id: curator
name: Hybrid Curator
description: Reads shared items and proposes clean Fabric PRs when plugin enhancements are requested.
permissions:
  - items:read
  - fabric:propose
limits:
  runs-per-hour: 20
  steps: 6
---
Inspect the live version manifest via \`GET /_fabric\` (Accept: application/json).
Read \`client/plugins/*.js\` and \`server/app.js\` before drafting edits.
Submit changes through \`POST /_fabric/pull-requests\`, then verify them using
\`POST /_fabric/pull-requests/:id/trial\` on a cloned Dynamic Worker facet.
`,
};

export const SAMPLE_USER_PLUGINS: Array<{
  id: string;
  name: string;
  description: string;
  source: string;
}> = [
  {
    id: "high-priority-banner",
    name: "High-Priority Banner",
    description: "Uses CSS-selector `places` (no dedicated slot required) to highlight open high-priority items above the board.",
    source: `export const manifest = {
  "id": "high-priority-banner",
  "name": "High-Priority Banner",
  "description": "Counts open high-priority items and mounts above <main> via places.",
  "version": "1.0.0",
  "permissions": ["ui", "items:read"],
  "places": { "banner": { "at": "#app-main-slot", "put": "before" } }
};

export default function (ctx) {
  async function draw() {
    const items = await ctx.items.list();
    const openHigh = items.filter((i) => !i.done && i.priority === "high").length;
    ctx.ui.render("banner", {
      tag: "div",
      attrs: { class: "alert-banner" },
      text: openHigh === 0
        ? "All high-priority items are complete."
        : openHigh + " open high-priority item(s) waiting in the Dynamic Worker facet.",
    });
  }
  ctx.on("items:changed", draw);
  draw();
}
`,
  },
  {
    id: "midnight-paper-theme",
    name: "Midnight Paper Theme",
    description: "Applies a high-contrast slate accent palette using only the `theme` permission.",
    source: `export const manifest = {
  "id": "midnight-paper-theme",
  "name": "Midnight Paper Theme",
  "description": "Switches host accent tokens to deep indigo + warm cream.",
  "version": "1.0.0",
  "permissions": ["theme"]
};

export default function (ctx) {
  ctx.theme.set({
    "--accent": "#4f46e5",
    "--accent-fg": "#ffffff",
    "--bg": "#f5f3ff",
    "--surface": "#ffffff",
    "--line": "#c7d2fe"
  });
}
`,
  },
  {
    id: "markdown-export",
    name: "Markdown Export",
    description: "Adds a read-only Markdown summary panel in the sidebar slot.",
    source: `export const manifest = {
  "id": "markdown-export",
  "name": "Markdown Export",
  "description": "Renders the live items as copyable Markdown inside the sidebar.",
  "version": "1.0.0",
  "permissions": ["ui", "items:read"],
  "slots": ["sidebar"]
};

export default function (ctx) {
  async function draw() {
    const items = await ctx.items.list();
    const md = items.map((i) => "- [" + (i.done ? "x" : " ") + "] " + i.title + " (#" + i.tag + ")").join("\\n");
    ctx.ui.render("sidebar", {
      tag: "div",
      attrs: { class: "plugin-card" },
      children: [
        { tag: "h3", text: "Markdown Export" },
        { tag: "pre", attrs: { class: "mini-pre" }, text: md || "(empty)" },
      ],
    });
  }
  ctx.on("items:changed", draw);
  draw();
}
`,
  },
];
