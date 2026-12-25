// Minimal clean-room Extensible Web Apps host kernel + Fabric inspector.
// Runs each plugin inside its own isolated Web Worker via blob URL, enforces
// manifest permissions on every message, renders declarative node trees safely
// with createElement + textContent, and promotes local plugins to Fabric PRs.

import { buildUiUrl, parseUiState } from "./ui-state.js";

const initialUi = parseUiState(window.location.search);
if (initialUi.embed) {
  document.body.classList.add("is-embed");
}

function postHeight() {
  if (window.parent === window) return;
  window.parent.postMessage({ type: "aifocus:lab-height", height: Math.ceil(document.documentElement.scrollHeight) }, "*");
}

if (window.parent !== window && typeof ResizeObserver !== "undefined") {
  new ResizeObserver(() => postHeight()).observe(document.body);
}

const ALLOWED_TAGS = new Set(["div", "section", "h3", "h4", "p", "span", "strong", "ul", "li", "button", "form", "input", "select", "option", "pre", "code"]);
const ALLOWED_ATTRS = new Set(["class", "type", "name", "value", "placeholder", "required", "data-action"]);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else if (k === "textContent") node.textContent = v;
    else if (k === "hidden") node.hidden = Boolean(v);
    else node.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (typeof c === "string") node.appendChild(document.createTextNode(c));
    else if (c) node.appendChild(c);
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

const traceLog = document.getElementById("trace-log");
function logTrace(text, kind = "") {
  const line = el("div", { className: kind ? `trace-line ${kind}` : "trace-line", textContent: `[${new Date().toISOString().slice(11, 19)}] ${text}` });
  traceLog.prepend(line);
  while (traceLog.children.length > 40) traceLog.removeChild(traceLog.lastChild);
}
document.getElementById("clear-trace-btn").addEventListener("click", () => clearNode(traceLog));

// Runtime injected ahead of plugin code inside each isolated Web Worker.
const WORKER_BOOTSTRAP = `
let __nextId = 1;
const __pending = new Map();
const __handlers = new Map();
let __actionHandler = null;

function __call(service, op, arg) {
  return new Promise((resolve, reject) => {
    const id = __nextId++;
    __pending.set(id, { resolve, reject });
    self.postMessage({ type: "call", id, service, op, arg });
  });
}

const __ctx = {
  ui: {
    render(slot, tree) {
      self.postMessage({ type: "render", slot, tree });
    },
    onAction(fn) {
      __actionHandler = fn;
    }
  },
  items: {
    list() { return __call("items", "list"); },
    add(item) { return __call("items", "add", item); },
    toggle(id, done) { return __call("items", "toggle", { id, done }); },
    remove(id) { return __call("items", "remove", { id }); }
  },
  theme: {
    set(tokens) { return __call("theme", "set", tokens); }
  },
  on(event, fn) {
    if (!__handlers.has(event)) __handlers.set(event, []);
    __handlers.get(event).push(fn);
  },
  emit(event, payload) {
    self.postMessage({ type: "emit", event, payload });
  }
};

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === "reply") {
    const entry = __pending.get(msg.id);
    if (!entry) return;
    __pending.delete(msg.id);
    if (msg.ok) entry.resolve(msg.value);
    else entry.reject(new Error(msg.error || "Denied"));
    return;
  }
  if (msg.type === "event") {
    for (const fn of __handlers.get(msg.event) || []) {
      try { await fn(msg.payload); } catch (err) { self.postMessage({ type: "error", error: String(err) }); }
    }
    return;
  }
  if (msg.type === "action" && __actionHandler) {
    try { await __actionHandler(msg.action, msg.value); } catch (err) { self.postMessage({ type: "error", error: String(err) }); }
    return;
  }
};
`;

function renderSafeTree(spec, pluginId, worker) {
  if (!spec || typeof spec !== "object") return null;
  const tag = String(spec.tag || "").toLowerCase();
  if (!ALLOWED_TAGS.has(tag)) return null;
  const node = document.createElement(tag);
  if (spec.attrs && typeof spec.attrs === "object") {
    for (const [k, v] of Object.entries(spec.attrs)) {
      if (!ALLOWED_ATTRS.has(k)) continue;
      if (k === "required") {
        if (v) node.required = true;
      } else {
        node.setAttribute(k, String(v));
      }
    }
  }
  if (typeof spec.text === "string") {
    node.textContent = spec.text;
  }
  if (Array.isArray(spec.children)) {
    for (const childSpec of spec.children) {
      const child = renderSafeTree(childSpec, pluginId, worker);
      if (child) node.appendChild(child);
    }
  }
  if (tag === "form" && node.dataset.action) {
    node.addEventListener("submit", (event) => {
      event.preventDefault();
      const fd = new FormData(node);
      worker.postMessage({ type: "action", action: node.dataset.action, value: Object.fromEntries(fd.entries()) });
    });
  } else if (tag === "button" && node.dataset.action) {
    node.addEventListener("click", () => {
      worker.postMessage({ type: "action", action: node.dataset.action, value: null });
    });
  }
  return node;
}

const state = {
  version: 1,
  embed: initialUi.embed,
  drawer: initialUi.drawer,
  inspectApp: initialUi.inspectApp,
  ftab: initialUi.tab,
  editingPath: null,
  editingOriginal: "",
  focusedPr: initialUi.pr,
  fabricFiles: {},
  auth: { configured: false, authorized: false, mode: "checking", author: "" },
  apps: [],
  linkedPlugins: [],
  samples: [],
  userPlugins: new Map(), // id -> { manifest, source, enabled }
  workers: new Map(),     // id -> { worker, manifest, source, enabled, isUser }
  mountedSlots: new Map(),// pluginId -> Set<element>
  placedNodes: new Map(), // pluginId -> Map<slotName, element>
  bus: new Map(),
};

function syncUrl({ replace = false } = {}) {
  const next = buildUiUrl(
    {
      embed: state.embed,
      drawer: state.drawer,
      inspectApp: state.inspectApp,
      tab: state.ftab,
      file: state.ftab === "source" ? state.editingPath : null,
      pr: state.ftab === "prs" ? state.focusedPr : null,
    },
    window.location.pathname,
  );
  const current = `${window.location.pathname}${window.location.search}`;
  if (next === current) return;
  if (replace) history.replaceState(null, "", next);
  else history.pushState(null, "", next);
}

async function copyCurrentUrl(buttonEl, label = "Copy link") {
  const url = window.location.href;
  try {
    await navigator.clipboard.writeText(url);
    buttonEl.textContent = "Copied!";
  } catch {
    buttonEl.textContent = "Copy URL bar";
  }
  setTimeout(() => {
    buttonEl.textContent = label;
  }, 1500);
}

function broadcastEvent(event, payload) {
  for (const [id, entry] of state.workers.entries()) {
    if (!entry.enabled) continue;
    entry.worker.postMessage({ type: "event", event, payload });
    void id;
  }
}

function clearPluginUi(pluginId) {
  for (const container of document.querySelectorAll(`[data-plugin-owner="${pluginId}"]`)) {
    container.remove();
  }
}

function stopPlugin(pluginId) {
  const existing = state.workers.get(pluginId);
  if (existing) {
    existing.worker.terminate();
    state.workers.delete(pluginId);
  }
  clearPluginUi(pluginId);
}

function parseManifestClient(source) {
  const match = source.match(/export\s+const\s+manifest\s*=\s*\{/);
  if (!match || match.index === undefined) return { ok: false, error: "Missing `export const manifest = { ... }`." };
  const start = source.indexOf("{", match.index);
  let depth = 0;
  let quote = null;
  for (let i = start; i < source.length; i++) {
    const ch = source[i];
    if (quote) {
      if (ch === "\\") { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") { quote = ch; continue; }
    if (ch === "{") depth++;
    if (ch === "}") {
      depth--;
      if (depth === 0) {
        const raw = source.slice(start, i + 1);
        try {
          const obj = JSON.parse(raw);
          if (!obj.id || !obj.name || !Array.isArray(obj.permissions)) {
            return { ok: false, error: "Manifest requires id, name, and permissions array." };
          }
          return { ok: true, manifest: obj };
        } catch (err) {
          return { ok: false, error: `Manifest must be strict JSON: ${err.message}` };
        }
      }
    }
  }
  return { ok: false, error: "Unterminated manifest object." };
}

function mountPluginView(manifest, slotName, tree, worker) {
  const allowedSlot = Array.isArray(manifest.slots) && manifest.slots.includes(slotName);
  const placeSpec = manifest.places && manifest.places[slotName];
  if (!allowedSlot && !placeSpec) {
    logTrace(`${manifest.id}: denied render into undeclared slot/place "${slotName}"`, "deny");
    return;
  }
  const rendered = renderSafeTree(tree, manifest.id, worker);
  if (!rendered) return;

  const wrapperId = `plugin-${manifest.id}-${slotName}`;
  const prev = document.getElementById(wrapperId);
  if (prev) prev.remove();

  const wrapper = el("div", { id: wrapperId, "data-plugin-owner": manifest.id }, [rendered]);

  if (allowedSlot) {
    const targetSlot = document.getElementById(`slot-${slotName}`);
    if (!targetSlot) return;
    targetSlot.appendChild(wrapper);
  } else if (placeSpec) {
    const anchor = document.querySelector(placeSpec.at);
    if (!anchor) return;
    if (placeSpec.put === "before") anchor.before(wrapper);
    else if (placeSpec.put === "after") anchor.after(wrapper);
    else anchor.appendChild(wrapper);
  }
  postHeight();
}

function startPlugin(manifest, source, isUser = false) {
  stopPlugin(manifest.id);
  const moduleCode = `${WORKER_BOOTSTRAP}\n${source}\nexport const __run = typeof default === "function" ? default : null;\n`;
  // Transform `export default` into a callable binding inside the classic/module blob worker.
  const runnable = source
    .replace(/export\s+const\s+manifest\s*=/, "const manifest =")
    .replace(/export\s+default\s+/, "const __pluginMain = ");
  void moduleCode;
  const blobSource = `${WORKER_BOOTSTRAP}\n${runnable}\nif (typeof __pluginMain === "function") __pluginMain(__ctx);\n`;
  const url = URL.createObjectURL(new Blob([blobSource], { type: "text/javascript" }));
  const worker = new Worker(url);
  URL.revokeObjectURL(url);

  const perms = new Set(manifest.permissions || []);

  worker.onmessage = async (ev) => {
    const msg = ev.data || {};
    if (msg.type === "error") {
      logTrace(`${manifest.id}: error — ${msg.error}`, "deny");
      return;
    }
    if (msg.type === "render") {
      if (!perms.has("ui")) {
        logTrace(`${manifest.id}: denied ui render (missing "ui")`, "deny");
        return;
      }
      mountPluginView(manifest, String(msg.slot || ""), msg.tree, worker);
      return;
    }
    if (msg.type === "emit") {
      logTrace(`${manifest.id}: emit ${msg.event}`, "ok");
      broadcastEvent(String(msg.event || ""), msg.payload);
      return;
    }
    if (msg.type === "call") {
      const reply = (ok, value, error) => worker.postMessage({ type: "reply", id: msg.id, ok, value, error });
      try {
        if (msg.service === "items" && msg.op === "list") {
          if (!perms.has("items:read")) {
            logTrace(`${manifest.id}: denied items:read`, "deny");
            return reply(false, null, "Permission denied: items:read");
          }
          const res = await fetch("/api/items");
          const data = await res.json();
          return reply(true, data.items || []);
        }
        if (msg.service === "items" && msg.op === "add") {
          if (!perms.has("items:write")) {
            logTrace(`${manifest.id}: denied items:write`, "deny");
            return reply(false, null, "Permission denied: items:write");
          }
          const res = await fetch("/api/items", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(msg.arg || {}),
          });
          const data = await res.json();
          logTrace(`${manifest.id}: items.add -> HTTP ${res.status}`, res.ok ? "ok" : "deny");
          broadcastEvent("items:changed", { op: "add" });
          return reply(res.ok, data.item, data.error);
        }
        if (msg.service === "items" && msg.op === "toggle") {
          if (!perms.has("items:write")) return reply(false, null, "Permission denied: items:write");
          const res = await fetch(`/api/items/${Number(msg.arg.id)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ done: Boolean(msg.arg.done) }),
          });
          logTrace(`${manifest.id}: items.toggle #${msg.arg.id}`, res.ok ? "ok" : "deny");
          broadcastEvent("items:changed", { op: "toggle" });
          return reply(res.ok, true);
        }
        if (msg.service === "items" && msg.op === "remove") {
          if (!perms.has("items:write")) return reply(false, null, "Permission denied: items:write");
          const res = await fetch(`/api/items/${Number(msg.arg.id)}`, { method: "DELETE" });
          logTrace(`${manifest.id}: items.remove #${msg.arg.id}`, res.ok ? "ok" : "deny");
          broadcastEvent("items:changed", { op: "remove" });
          return reply(res.ok, true);
        }
        if (msg.service === "theme" && msg.op === "set") {
          if (!perms.has("theme")) {
            logTrace(`${manifest.id}: denied theme.set`, "deny");
            return reply(false, null, "Permission denied: theme");
          }
          const allowedVars = new Set(["--bg", "--surface", "--surface-2", "--fg", "--muted", "--line", "--accent", "--accent-fg"]);
          for (const [k, v] of Object.entries(msg.arg || {})) {
            if (allowedVars.has(k) && /^#[0-9a-fA-F]{3,8}$/.test(String(v))) {
              document.documentElement.style.setProperty(k, String(v));
            }
          }
          logTrace(`${manifest.id}: theme applied`, "ok");
          return reply(true, true);
        }
        return reply(false, null, `Unknown service ${msg.service}.${msg.op}`);
      } catch (err) {
        return reply(false, null, String(err));
      }
    }
  };

  state.workers.set(manifest.id, { worker, manifest, source, enabled: true, isUser });
  logTrace(`started worker "${manifest.id}" [${[...perms].join(", ")}]`, "ok");
}

// Drawers & UI controls
const customizeDrawer = document.getElementById("customize-drawer");
const fabricDrawer = document.getElementById("fabric-drawer");
const customizeStatus = document.getElementById("customize-status");
const editorEl = document.getElementById("custom-plugin-editor");

document.getElementById("open-customize-btn").addEventListener("click", () => {
  customizeDrawer.hidden = !customizeDrawer.hidden;
  if (!customizeDrawer.hidden) {
    fabricDrawer.hidden = true;
    state.drawer = "customize";
  } else {
    state.drawer = null;
  }
  syncUrl();
  renderCustomizeLists();
  postHeight();
});

document.getElementById("open-fabric-btn").addEventListener("click", () => {
  if (fabricDrawer.hidden) {
    openInspectorFor(state.inspectApp, { tab: state.ftab, file: state.editingPath, pr: state.focusedPr, sync: true });
  } else {
    fabricDrawer.hidden = true;
    state.drawer = null;
    syncUrl();
  }
  postHeight();
});

for (const btn of document.querySelectorAll("[data-close]")) {
  btn.addEventListener("click", () => {
    document.getElementById(btn.dataset.close).hidden = true;
    state.drawer = null;
    syncUrl();
    postHeight();
  });
}

document.getElementById("fabric-copy-link-btn").addEventListener("click", (ev) => {
  syncUrl({ replace: true });
  copyCurrentUrl(ev.currentTarget, "Copy link");
});

const ownerAuthBadge = document.getElementById("owner-auth-badge");
const ownerSigninToggleBtn = document.getElementById("owner-signin-toggle-btn");
const ownerSignoutBtn = document.getElementById("owner-signout-btn");
const ownerAuthForm = document.getElementById("owner-auth-form");
const ownerTokenInput = document.getElementById("owner-token-input");
const ownerAuthStatus = document.getElementById("owner-auth-status");

function renderAuthState() {
  const { configured, authorized, mode } = state.auth;
  if (authorized) {
    if (mode === "local") ownerAuthBadge.textContent = "Owner: local dev";
    else if (mode === "cookie") ownerAuthBadge.textContent = "Owner: signed in";
    else ownerAuthBadge.textContent = "Owner: authorized";
    ownerSigninToggleBtn.hidden = true;
    ownerAuthForm.hidden = true;
    ownerSignoutBtn.hidden = mode !== "cookie";
  } else if (configured) {
    ownerAuthBadge.textContent = "Owner: locked";
    ownerSigninToggleBtn.hidden = false;
    ownerSignoutBtn.hidden = true;
  } else {
    ownerAuthBadge.textContent = "Owner: ADMIN_TOKEN unset";
    ownerSigninToggleBtn.hidden = true;
    ownerAuthForm.hidden = true;
    ownerSignoutBtn.hidden = true;
  }
  postHeight();
}

async function refreshAuthStatus() {
  try {
    const res = await fetch("/_fabric/auth/status");
    if (res.ok) {
      state.auth = await res.json();
    }
  } catch {
    state.auth = { configured: false, authorized: false, mode: "locked", author: "" };
  }
  renderAuthState();
}

ownerSigninToggleBtn.addEventListener("click", () => {
  ownerAuthForm.hidden = !ownerAuthForm.hidden;
  ownerAuthStatus.textContent = "";
  if (!ownerAuthForm.hidden) ownerTokenInput.focus();
  postHeight();
});

ownerAuthForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = ownerTokenInput.value.trim();
  if (!token) return;
  ownerAuthStatus.textContent = "Signing in…";
  ownerAuthStatus.className = "status-line";
  const res = await fetch("/_fabric/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    ownerAuthStatus.textContent = data.error || `Sign in failed (${res.status}).`;
    ownerAuthStatus.className = "status-line err";
    return;
  }
  ownerTokenInput.value = "";
  ownerAuthForm.hidden = true;
  ownerAuthStatus.textContent = "Signed in as owner (HttpOnly cookie active for 24h).";
  ownerAuthStatus.className = "status-line ok";
  logTrace("owner session started", "ok");
  await refreshAuthStatus();
});

ownerSignoutBtn.addEventListener("click", async () => {
  await fetch("/_fabric/auth/logout", { method: "POST" });
  ownerAuthStatus.textContent = "Signed out.";
  ownerAuthStatus.className = "status-line";
  logTrace("owner session cleared");
  await refreshAuthStatus();
});

function renderCustomizeLists() {
  const linkedEl = document.getElementById("linked-plugins-list");
  clearNode(linkedEl);
  for (const p of state.linkedPlugins) {
    const running = state.workers.has(p.manifest.id);
    const btn = el("button", { type: "button", textContent: running ? "Disable" : "Enable" });
    btn.addEventListener("click", async () => {
      if (running) {
        stopPlugin(p.manifest.id);
        logTrace(`stopped "${p.manifest.id}"`);
      } else {
        const res = await fetch(`/app/plugins/${p.path.split("/").pop()}`);
        startPlugin(p.manifest, await res.text(), false);
      }
      renderCustomizeLists();
    });
    linkedEl.appendChild(
      el("div", { className: "plugin-row" }, [
        el("div", { className: "plugin-row-top" }, [
          el("strong", { textContent: `${p.manifest.name} (${p.manifest.id})` }),
          btn,
        ]),
        el("p", { className: "muted-text", textContent: `permissions: [${p.manifest.permissions.join(", ")}] · ${p.path}` }),
      ]),
    );
  }

  const samplesEl = document.getElementById("sample-plugins-list");
  clearNode(samplesEl);
  for (const s of state.samples) {
    const installed = state.workers.has(s.id);
    const btn = el("button", { type: "button", className: installed ? "" : "primary", textContent: installed ? "Remove" : "Review & Add" });
    btn.addEventListener("click", () => {
      if (installed) {
        stopPlugin(s.id);
        renderCustomizeLists();
      } else {
        editorEl.value = s.source;
        openReviewCard(s.source);
      }
    });
    samplesEl.appendChild(
      el("div", { className: "plugin-row" }, [
        el("div", { className: "plugin-row-top" }, [
          el("strong", { textContent: s.name }),
          btn,
        ]),
        el("p", { className: "muted-text", textContent: s.description }),
      ]),
    );
  }
}

let pendingReview = null;
const reviewCard = document.getElementById("review-card");

function openReviewCard(source) {
  const parsed = parseManifestClient(source);
  if (!parsed.ok) {
    customizeStatus.textContent = parsed.error;
    customizeStatus.className = "status-line err";
    return;
  }
  pendingReview = { manifest: parsed.manifest, source };
  document.getElementById("review-title").textContent = `Review: ${parsed.manifest.name} (${parsed.manifest.id})`;
  document.getElementById("review-meta").textContent = `Requested permissions: [${parsed.manifest.permissions.join(", ")}]${parsed.manifest.slots ? ` · slots: [${parsed.manifest.slots.join(", ")}]` : ""}${parsed.manifest.places ? ` · places: ${Object.keys(parsed.manifest.places).join(", ")}` : ""}`;
  document.getElementById("review-code").textContent = source.slice(0, 1200);
  reviewCard.hidden = false;
  postHeight();
}

document.getElementById("review-accept-btn").addEventListener("click", () => {
  if (!pendingReview) return;
  startPlugin(pendingReview.manifest, pendingReview.source, true);
  customizeStatus.textContent = `Mounted "${pendingReview.manifest.id}" in an isolated Web Worker.`;
  customizeStatus.className = "status-line ok";
  reviewCard.hidden = true;
  pendingReview = null;
  renderCustomizeLists();
});

document.getElementById("review-cancel-btn").addEventListener("click", () => {
  reviewCard.hidden = true;
  pendingReview = null;
  postHeight();
});

document.getElementById("preview-custom-btn").addEventListener("click", () => openReviewCard(editorEl.value));

document.getElementById("promote-custom-btn").addEventListener("click", async () => {
  const source = editorEl.value;
  const parsed = parseManifestClient(source);
  if (!parsed.ok) {
    customizeStatus.textContent = parsed.error;
    customizeStatus.className = "status-line err";
    return;
  }
  const path = `client/plugins/${parsed.manifest.id}.js`;
  customizeStatus.textContent = `Promoting ${path} to POST /_fabric/pull-requests…`;
  const res = await fetch("/_fabric/pull-requests", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      note: `Promote local EWA plugin "${parsed.manifest.name}" (${parsed.manifest.id})`,
      base: state.version,
      changes: [{ path, new: source }],
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    customizeStatus.textContent = `PR failed (${res.status}): ${data.error}`;
    customizeStatus.className = "status-line err";
    return;
  }
  customizeStatus.textContent = `Queued Fabric PR #${data.id} for ${path}! Open Fabric Inspector -> Pull Requests & Trials to test it on a cloned Dynamic Worker facet.`;
  customizeStatus.className = "status-line ok";
  logTrace(`promoted ${path} -> Fabric PR #${data.id}`, "ok");
});

// Fabric Inspector tabs & URL-synced state
function setFabricTab(tab, { sync = true } = {}) {
  const nextTab = ["source", "prs", "data", "inbox"].includes(tab) ? tab : "source";
  state.ftab = nextTab;
  for (const b of document.querySelectorAll("[data-ftab]")) {
    b.setAttribute("aria-selected", b.dataset.ftab === nextTab ? "true" : "false");
  }
  for (const p of document.querySelectorAll("[data-fpanel]")) {
    p.hidden = p.dataset.fpanel !== nextTab;
  }
  if (sync) syncUrl();
  postHeight();
}

for (const btn of document.querySelectorAll("[data-ftab]")) {
  btn.addEventListener("click", () => {
    setFabricTab(btn.dataset.ftab, { sync: true });
  });
}

function fabricBaseFor(appId) {
  return appId === "workbench" ? "/_fabric" : `/demos/${appId}/_fabric`;
}

function highlightActiveFileButton() {
  for (const b of document.querySelectorAll("#fabric-file-list .file-btn")) {
    b.classList.toggle("active", b.dataset.filePath === state.editingPath);
  }
}

async function selectFabricFile(filePath, { sync = true } = {}) {
  const base = fabricBaseFor(state.inspectApp);
  const hash = state.fabricFiles[filePath];
  if (hash === undefined) return false;
  state.editingPath = filePath;
  highlightActiveFileButton();
  document.getElementById("fabric-file-path").textContent = filePath;
  document.getElementById("fabric-file-hash").textContent = `sha256: ${hash}`;
  const fRes = await fetch(`${base}/source/live/${filePath.split("/").map(encodeURIComponent).join("/")}`);
  if (!fRes.ok) return false;
  const body = await fRes.text();
  state.editingOriginal = body;
  document.getElementById("fabric-file-editor").value = body;
  document.getElementById("fabric-editor-status").textContent = "";
  clearNode(document.getElementById("fabric-editor-links"));
  if (sync) syncUrl();
  postHeight();
  return true;
}

function openInspectorFor(appId, { tab = "source", file = null, pr = null, sync = true, replace = false } = {}) {
  const validApp = state.apps.some((a) => a.id === appId) ? appId : "workbench";
  const changedApp = state.inspectApp !== validApp;
  state.drawer = "fabric";
  state.inspectApp = validApp;
  state.focusedPr = pr;
  if (changedApp || !file) {
    state.editingPath = file;
    state.editingOriginal = "";
  }
  const sel = document.getElementById("fabric-app-select");
  if (sel) sel.value = validApp;
  if (changedApp) {
    inboxConv = null;
    clearNode(document.getElementById("fabric-inbox-log"));
  }
  document.getElementById("fabric-file-path").textContent = file || "Select a file";
  document.getElementById("fabric-file-hash").textContent = "";
  document.getElementById("fabric-file-editor").value = "";
  document.getElementById("fabric-pr-note").value = "";
  document.getElementById("fabric-editor-status").textContent = "";
  clearNode(document.getElementById("fabric-editor-links"));
  fabricDrawer.hidden = false;
  customizeDrawer.hidden = true;
  setFabricTab(tab, { sync: false });
  if (sync) syncUrl({ replace });
  loadFabricSource(file);
  loadFabricPrs();
  loadFabricData();
  postHeight();
}

document.getElementById("fabric-app-select").addEventListener("change", (ev) => {
  openInspectorFor(ev.target.value, { tab: state.ftab, file: null, pr: null, sync: true });
});

async function loadFabricSource(preferredFile = null) {
  const listEl = document.getElementById("fabric-file-list");
  clearNode(listEl);
  const base = fabricBaseFor(state.inspectApp);
  const res = await fetch(`${base}/source/live`);
  const files = await res.json();
  state.fabricFiles = files;
  const paths = Object.keys(files);
  for (const path of paths) {
    const btn = el("button", { type: "button", className: "file-btn", "data-file-path": path, textContent: path });
    btn.addEventListener("click", () => {
      selectFabricFile(path, { sync: true });
    });
    listEl.appendChild(btn);
  }
  const target = preferredFile && Object.hasOwn(files, preferredFile) ? preferredFile : state.editingPath && Object.hasOwn(files, state.editingPath) ? state.editingPath : null;
  if (target) {
    await selectFabricFile(target, { sync: false });
  } else {
    highlightActiveFileButton();
  }
}

document.getElementById("fabric-new-file-btn").addEventListener("click", () => {
  const suggested = state.inspectApp === "workbench" ? "client/plugins/my-plugin.js" : "samples/my-remix.js";
  const path = window.prompt("New file path inside this app:", suggested);
  if (!path || !path.trim()) return;
  const clean = path.trim().replace(/^\/+/, "");
  state.editingPath = clean;
  state.editingOriginal = "";
  document.getElementById("fabric-file-path").textContent = `${clean} (new file)`;
  document.getElementById("fabric-file-hash").textContent = "";
  document.getElementById("fabric-file-editor").value =
    `export const manifest = {\n  "id": "my-remix",\n  "name": "My Remix",\n  "permissions": ["ui"]\n};\n\nexport default function (ctx) {\n}\n`;
  document.getElementById("fabric-pr-note").value = `Add ${clean}`;
  postHeight();
});

document.getElementById("fabric-submit-pr-btn").addEventListener("click", async () => {
  const statusEl = document.getElementById("fabric-editor-status");
  const linksEl = document.getElementById("fabric-editor-links");
  clearNode(linksEl);
  if (!state.editingPath) {
    statusEl.textContent = "Select a file (or click + New File) first.";
    statusEl.className = "status-line err";
    return;
  }
  const content = document.getElementById("fabric-file-editor").value;
  if (content === state.editingOriginal) {
    statusEl.textContent = "No edits detected yet — modify the file before submitting a PR.";
    statusEl.className = "status-line err";
    return;
  }
  const note = document.getElementById("fabric-pr-note").value.trim() || `Update ${state.editingPath}`;
  const base = fabricBaseFor(state.inspectApp);
  const appMeta = state.apps.find((a) => a.id === state.inspectApp);
  const baseVersion = appMeta ? appMeta.version : 1;

  statusEl.textContent = `Submitting PR for ${state.editingPath}…`;
  statusEl.className = "status-line";

  const res = await fetch(`${base}/pull-requests`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      note,
      base: baseVersion,
      changes: [{ path: state.editingPath, new: content }],
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    statusEl.textContent = `PR failed (${res.status}): ${data.error ?? "Rejected"}`;
    statusEl.className = "status-line err";
    return;
  }

  // Automatically trigger trial on the submitted PR.
  let trialOk = null;
  if (data.trialUrl) {
    const tRes = await fetch(data.trialUrl, { method: "POST" });
    const tData = await tRes.json();
    trialOk = tData.ok;
  }

  statusEl.textContent = `Queued PR #${data.id}${trialOk === true ? " · Trial PASSED" : trialOk === false ? " · Trial FAILED" : ""}!`;
  statusEl.className = trialOk === false ? "status-line err" : "status-line ok";
  logTrace(`${state.inspectApp} PR #${data.id} queued (trial=${String(trialOk)})`, trialOk === false ? "deny" : "ok");

  if (data.previewUrl) {
    linksEl.appendChild(el("a", { href: data.previewUrl, target: "_blank", rel: "noopener", className: "preview-link", textContent: `Open Live Preview (PR #${data.id}) ↗` }));
  }
  if (data.serverPreviewUrl) {
    linksEl.appendChild(el("a", { href: data.serverPreviewUrl, target: "_blank", rel: "noopener", className: "preview-link", textContent: "Preview Survey Route ↗" }));
  }
  await loadFabricPrs();
  postHeight();
});

async function loadFabricPrs() {
  const listEl = document.getElementById("fabric-pr-list");
  clearNode(listEl);
  const base = fabricBaseFor(state.inspectApp);
  const res = await fetch(`${base}/pull-requests`);
  const data = await res.json();
  const prs = data.pullRequests || [];
  if (prs.length === 0) {
    listEl.appendChild(el("p", { className: "muted-text", textContent: `No pull requests yet for "${state.inspectApp}".` }));
    return;
  }
  for (const pr of prs) {
    const trialBox = el("pre", { hidden: !pr.lastTrial });
    if (pr.lastTrial) trialBox.textContent = JSON.stringify(pr.lastTrial, null, 2);
    const trialBtn = el("button", { type: "button", className: "primary", textContent: "Trial on Cloned Facet" });
    trialBtn.hidden = !pr.changes;
    trialBtn.addEventListener("click", async () => {
      trialBtn.disabled = true;
      trialBtn.textContent = "Trialing…";
      const tRes = await fetch(`${base}/pull-requests/${pr.id}/trial`, { method: "POST" });
      const tData = await tRes.json();
      trialBox.hidden = false;
      trialBox.textContent = JSON.stringify(tData, null, 2);
      trialBtn.disabled = false;
      trialBtn.textContent = "Re-run Facet Trial";
      logTrace(`${state.inspectApp} PR #${pr.id} trial: ok=${tData.ok}`, tData.ok ? "ok" : "deny");
      postHeight();
    });
    const actionRow = [];
    if (pr.changes && state.inspectApp !== "workbench") {
      actionRow.push(
        el("a", {
          href: `/demos/${state.inspectApp}/_preview/pr/${pr.id}/`,
          target: "_blank",
          rel: "noopener",
          className: "preview-link",
          textContent: "Live Preview ↗",
        }),
      );
      if (state.inspectApp === "survey") {
        actionRow.push(
          el("a", {
            href: `/demos/survey/_preview/pr/${pr.id}/answer?survey=demo`,
            target: "_blank",
            rel: "noopener",
            className: "preview-link",
            textContent: "Survey Route ↗",
          }),
        );
      }
    }
    if (pr.changes) actionRow.push(trialBtn);
    const prLinkBtn = el("button", { type: "button", className: "small-btn", textContent: "Copy link" });
    prLinkBtn.addEventListener("click", () => {
      state.focusedPr = pr.id;
      setFabricTab("prs", { sync: false });
      syncUrl();
      for (const elCard of document.querySelectorAll("#fabric-pr-list .queue-item")) {
        elCard.classList.toggle("is-focused", elCard.dataset.prId === String(pr.id));
      }
      copyCurrentUrl(prLinkBtn, "Copy link");
    });
    actionRow.push(prLinkBtn);

    if (pr.changes && pr.status !== "merged") {
      const mergeBtn = el("button", { type: "button", textContent: "Owner Merge" });
      mergeBtn.addEventListener("click", async () => {
        if (!state.auth.authorized) {
          if (state.auth.configured) {
            ownerAuthForm.hidden = false;
            ownerAuthStatus.textContent = "Sign in as owner above to merge PRs.";
            ownerAuthStatus.className = "status-line err";
            ownerTokenInput.focus();
          } else {
            ownerAuthStatus.textContent = "ADMIN_TOKEN is not configured on this Worker yet. Run: npx wrangler secret put ADMIN_TOKEN";
            ownerAuthStatus.className = "status-line err";
          }
          postHeight();
          return;
        }
        const mRes = await fetch(`${base}/pull-requests/${pr.id}/merge`, { method: "POST" });
        const mData = await mRes.json();
        trialBox.hidden = false;
        trialBox.textContent = JSON.stringify(mData, null, 2);
        logTrace(`${state.inspectApp} merge PR #${pr.id}: ok=${mData.ok}`, mData.ok ? "ok" : "deny");
        if (mRes.status === 403) {
          await refreshAuthStatus();
          return;
        }
        if (mData.ok) {
          await loadFabricPrs();
          const appsRes = await fetch("/api/apps");
          state.apps = (await appsRes.json()).apps || state.apps;
          renderAppsGallery();
        }
      });
      actionRow.push(mergeBtn);
    }

    const isFocused = state.focusedPr === pr.id;
    const card = el("div", { className: isFocused ? "queue-item is-focused" : "queue-item", "data-pr-id": String(pr.id) }, [
      el("div", { className: "plugin-row-top" }, [
        el("strong", { textContent: `#${pr.id} · ${pr.note}` }),
        el("div", { className: "app-card-links" }, actionRow),
      ]),
      el("p", { className: "muted-text", textContent: `${pr.kind} · base v${pr.base} · ${pr.status}` }),
      pr.previewDiff ? el("pre", {}, [el("code", { textContent: pr.previewDiff })]) : null,
      trialBox,
    ]);
    listEl.appendChild(card);
    if (isFocused && state.ftab === "prs") {
      requestAnimationFrame(() => card.scrollIntoView({ behavior: "smooth", block: "nearest" }));
    }
  }
  postHeight();
}
document.getElementById("refresh-prs-btn").addEventListener("click", loadFabricPrs);

async function loadFabricData() {
  const res = await fetch(`${fabricBaseFor(state.inspectApp)}/data/live`);
  document.getElementById("fabric-data-body").textContent = JSON.stringify(await res.json(), null, 2);
}

let inboxConv = null;
document.getElementById("fabric-inbox-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = document.getElementById("fabric-inbox-input");
  const q = input.value.trim();
  if (!q) return;
  input.value = "";
  const log = document.getElementById("fabric-inbox-log");
  log.appendChild(el("div", { className: "msg", textContent: `You: ${q}` }));
  const base = fabricBaseFor(state.inspectApp);
  const url = inboxConv ? `${base}/inbox/${inboxConv}` : `${base}/inbox`;
  const res = await fetch(url, { method: "POST", headers: { "Content-Type": "text/plain" }, body: q });
  const conv = res.headers.get("X-Fabric-Conversation");
  if (conv) inboxConv = conv;
  log.appendChild(el("div", { className: "msg", textContent: await res.text() }));
  postHeight();
});

function renderAppsGallery() {
  const gallery = document.getElementById("apps-gallery");
  const select = document.getElementById("fabric-app-select");
  clearNode(gallery);
  clearNode(select);

  for (const app of state.apps) {
    select.appendChild(el("option", { value: app.id, textContent: `${app.title} (v${app.version})` }));
    if (app.id === "workbench") continue;
    const inspectBtn = el("button", { type: "button", textContent: "Inspect / PR" });
    inspectBtn.addEventListener("click", () => {
      openInspectorFor(app.id, { tab: "source", file: null, pr: null, sync: true });
      fabricDrawer.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    const links = [
      el("a", { href: app.url, textContent: "Open app" }),
      el("a", { href: app.fabricUrl, target: "_blank", rel: "noopener", textContent: "/_fabric" }),
      inspectBtn,
    ];
    if (app.serverRoute) {
      links.push(el("a", { href: app.serverRoute, textContent: "Server route" }));
    }
    gallery.appendChild(
      el("article", { className: "app-card" }, [
        el("div", { className: "plugin-row-top" }, [
          el("h3", { textContent: app.title }),
          el("span", { className: "pill", textContent: app.hasServerPlugin ? `v${app.version} · server facet` : `v${app.version}` }),
        ]),
        el("p", { textContent: app.description || `EWA demo app "${app.id}" served from Fabric Boot.` }),
        el("div", { className: "app-card-links" }, links),
      ]),
    );
  }
  select.value = state.inspectApp;
}

function applyUiStateFromUrl() {
  const ui = parseUiState(window.location.search);
  state.embed = ui.embed;
  document.body.classList.toggle("is-embed", ui.embed);

  if (ui.drawer === "customize") {
    state.drawer = "customize";
    fabricDrawer.hidden = true;
    customizeDrawer.hidden = false;
    renderCustomizeLists();
  } else if (ui.drawer === "fabric") {
    openInspectorFor(ui.inspectApp, {
      tab: ui.tab,
      file: ui.file,
      pr: ui.pr,
      sync: false,
    });
  } else {
    state.drawer = null;
    customizeDrawer.hidden = true;
    fabricDrawer.hidden = true;
  }
  postHeight();
}

window.addEventListener("popstate", () => {
  applyUiStateFromUrl();
});

// Boot live app
async function boot() {
  const [manifestRes, appsRes] = await Promise.all([
    fetch("/app/manifest"),
    fetch("/api/apps"),
    refreshAuthStatus(),
  ]);
  const data = await manifestRes.json();
  const appsData = await appsRes.json();
  state.version = data.version;
  state.linkedPlugins = data.plugins || [];
  state.samples = data.samples || [];
  state.apps = appsData.apps || [];
  document.getElementById("version-badge").textContent = `v${state.version}`;
  if (state.samples[0]) editorEl.value = state.samples[0].source;
  renderAppsGallery();

  applyUiStateFromUrl();

  for (const p of state.linkedPlugins) {
    const fileRes = await fetch(`/app/plugins/${p.path.split("/").pop()}`);
    if (fileRes.ok) startPlugin(p.manifest, await fileRes.text(), false);
  }
  postHeight();
}

boot();
