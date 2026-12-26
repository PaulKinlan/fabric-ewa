// Minimal clean-room Extensible Web Apps host kernel + Fabric inspector.
// Runs each plugin inside its own network-blocked Web Worker (plugin-worker.js), enforces
// manifest permissions on every message, renders declarative node trees safely
// with createElement + textContent, and promotes local plugins to Fabric PRs.

import {
  addPasskeyToAccount,
  getPasskeyCapabilities,
  initConditionalLogin,
  registerAccountWithPasskey,
  signInWithPasskey,
  syncAcceptedCredentials,
  syncUserDetails,
} from "./passkey-auth.js";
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
  // Served with `connect-src 'none'`, so the plugin can only reach data through the messages below.
  const worker = new Worker("/plugin-worker.js");
  worker.postMessage({ type: "start", source });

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
          return reply(res.ok, true, res.ok ? undefined : (await res.json().catch(() => ({}))).error);
        }
        if (msg.service === "items" && msg.op === "remove") {
          if (!perms.has("items:write")) return reply(false, null, "Permission denied: items:write");
          const res = await fetch(`/api/items/${Number(msg.arg.id)}`, { method: "DELETE" });
          logTrace(`${manifest.id}: items.remove #${msg.arg.id}`, res.ok ? "ok" : "deny");
          broadcastEvent("items:changed", { op: "remove" });
          return reply(res.ok, true, res.ok ? undefined : (await res.json().catch(() => ({}))).error);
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

// Drawers & top-level workspace views
const appsView = document.getElementById("apps-view");
const customizeDrawer = document.getElementById("customize-drawer");
const fabricDrawer = document.getElementById("fabric-drawer");
const accountDrawer = document.getElementById("account-drawer");
const traceStrip = document.getElementById("trace-strip");
const customizeStatus = document.getElementById("customize-status");
const editorEl = document.getElementById("custom-plugin-editor");

const navButtons = {
  apps: document.getElementById("nav-apps-btn"),
  inbox: document.getElementById("nav-inbox-btn"),
  prs: document.getElementById("nav-prs-btn"),
  code: document.getElementById("nav-code-btn"),
};
const navInboxCount = document.getElementById("nav-inbox-count");
const navPrsCount = document.getElementById("nav-prs-count");

let activeAppPreview = "workbench";
let prStatusFilter = "open";
let inboxFilter = "all";
let inboxAppFilter = "all";
let inboxSearch = "";
let fileFilter = "";
let lastLoadedPrs = [];
let lastOtherPrs = [];
let lastLoadedThreads = [];

function relativeTime(ts) {
  const diff = Math.max(0, Date.now() - Number(ts || 0));
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d`;
  return new Date(ts).toLocaleDateString();
}

function renderDiffBox(diffText) {
  const box = el("div", { className: "diff-box" });
  const lines = String(diffText || "").replace(/\r\n/g, "\n").split("\n");
  for (const line of lines) {
    const cls = line.startsWith("@@")
      ? "diff-hunk"
      : line.startsWith("+") && !line.startsWith("+++")
        ? "diff-add"
        : line.startsWith("-") && !line.startsWith("---")
          ? "diff-del"
          : "";
    box.appendChild(el("div", { className: cls || undefined, textContent: line }));
  }
  return box;
}

function syncTopNav(viewName) {
  for (const [k, btn] of Object.entries(navButtons)) {
    if (!btn) continue;
    if (k === viewName) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  }
  appsView.hidden = viewName !== "apps";
  fabricDrawer.hidden = viewName !== "inbox" && viewName !== "prs" && viewName !== "code";
  accountDrawer.hidden = viewName !== "account";
}

function showAppsView({ appId = activeAppPreview, customize = false, sync = true } = {}) {
  activeAppPreview = appId;
  state.drawer = customize ? "customize" : null;
  syncTopNav("apps");
  customizeDrawer.hidden = !customize;
  if (customize) renderCustomizeLists();
  renderAppsGallery();
  updateActiveAppCanvas(appId);
  if (sync) syncUrl();
  postHeight();
}

function updateActiveAppCanvas(appId) {
  const wbBody = document.getElementById("wb-live-body");
  const wbActions = document.getElementById("wb-app-actions");
  const demoActions = document.getElementById("demo-app-actions");
  const demoFrame = document.getElementById("demo-app-frame");
  const titleEl = document.getElementById("active-app-title");
  const metaEl = document.getElementById("active-app-meta");
  const app = state.apps.find((a) => a.id === appId);
  if (!app || appId === "workbench") {
    titleEl.textContent = "Workbench";
    metaEl.textContent = "Dynamic Worker SQLite facet + Web Worker plugins";
    wbBody.hidden = false;
    wbActions.hidden = false;
    demoActions.hidden = true;
    demoFrame.hidden = true;
    return;
  }
  titleEl.textContent = app.title;
  metaEl.textContent = app.hasServerPlugin
    ? `v${app.version} · Dynamic Worker server facet`
    : `v${app.version} · ${app.description || "Extensible Web App"}`;
  wbBody.hidden = true;
  wbActions.hidden = true;
  demoActions.hidden = false;
  demoFrame.hidden = false;
  document.getElementById("demo-open-link").href = app.url;
  document.getElementById("demo-fabric-link").href = app.fabricUrl;
  const targetSrc = `${app.url}${app.url.includes("?") ? "&" : "?"}embed=1`;
  if (demoFrame.getAttribute("src") !== targetSrc) {
    demoFrame.setAttribute("src", targetSrc);
  }
}

navButtons.apps.addEventListener("click", () => showAppsView({ customize: false, sync: true }));
navButtons.inbox.addEventListener("click", () => {
  openInspectorFor(state.inspectApp, { tab: "inbox", file: null, pr: null, sync: true });
});
navButtons.prs.addEventListener("click", () => {
  openInspectorFor(state.inspectApp, { tab: "prs", file: null, pr: state.focusedPr, sync: true });
});
navButtons.code.addEventListener("click", () => {
  openInspectorFor(state.inspectApp, { tab: "source", file: state.editingPath, pr: null, sync: true });
});

document.getElementById("toggle-trace-btn").addEventListener("click", (ev) => {
  traceStrip.hidden = !traceStrip.hidden;
  ev.currentTarget.setAttribute("aria-expanded", String(!traceStrip.hidden));
  postHeight();
});
document.getElementById("inspect-active-code-btn").addEventListener("click", () => {
  openInspectorFor("workbench", { tab: "source", file: null, pr: null, sync: true });
});
document.getElementById("demo-edit-code-btn").addEventListener("click", () => {
  openInspectorFor(activeAppPreview, { tab: "source", file: null, pr: null, sync: true });
});
document.getElementById("demo-prs-btn").addEventListener("click", () => {
  openInspectorFor(activeAppPreview, { tab: "prs", file: null, pr: null, sync: true });
});

document.getElementById("code-mode-source-btn").addEventListener("click", () => setFabricTab("source", { sync: true }));
document.getElementById("code-mode-data-btn").addEventListener("click", () => setFabricTab("data", { sync: true }));
document.getElementById("data-back-to-code-btn").addEventListener("click", () => setFabricTab("source", { sync: true }));

document.getElementById("fabric-file-filter").addEventListener("input", (ev) => {
  fileFilter = ev.currentTarget.value;
  renderFileListButtons();
});

for (const btn of document.querySelectorAll("[data-pr-filter]")) {
  btn.addEventListener("click", () => {
    prStatusFilter = btn.dataset.prFilter;
    for (const b of document.querySelectorAll("[data-pr-filter]")) {
      b.setAttribute("aria-pressed", String(b === btn));
    }
    renderPrWorkspace();
  });
}

for (const btn of document.querySelectorAll("[data-inbox-filter]")) {
  btn.addEventListener("click", () => {
    inboxFilter = btn.dataset.inboxFilter;
    for (const b of document.querySelectorAll("[data-inbox-filter]")) {
      b.setAttribute("aria-pressed", String(b === btn));
    }
    renderInboxList();
  });
}

document.getElementById("inbox-app-filter").addEventListener("change", (ev) => {
  inboxAppFilter = ev.currentTarget.value;
  renderInboxList();
});

document.getElementById("inbox-search").addEventListener("input", (ev) => {
  inboxSearch = ev.currentTarget.value;
  renderInboxList();
});

document.getElementById("new-inbox-conv-btn").addEventListener("click", () => {
  startNewConversation();
  document.getElementById("fabric-inbox-input").focus();
});

document.getElementById("inbox-open-app-btn").addEventListener("click", () => {
  showAppsView({ appId: state.inspectApp, customize: false, sync: true });
});

document.getElementById("inbox-back-btn").addEventListener("click", () => {
  document.querySelector(".wb-rail")?.scrollIntoView({ behavior: "smooth", block: "start" });
});

// Keep each button's expanded state in step with its panel, however the panel was opened.
for (const [buttonId, drawer] of [
  ["open-customize-btn", customizeDrawer],
  ["open-fabric-btn", fabricDrawer],
  ["open-account-btn", accountDrawer],
]) {
  const button = document.getElementById(buttonId);
  if (!button) continue;
  new MutationObserver(() => button.setAttribute("aria-expanded", String(!drawer.hidden)))
    .observe(drawer, { attributes: true, attributeFilter: ["hidden"] });
}

document.getElementById("open-customize-btn").addEventListener("click", () => {
  const nextOpen = customizeDrawer.hidden;
  showAppsView({ appId: "workbench", customize: nextOpen, sync: true });
});

document.getElementById("open-fabric-btn").addEventListener("click", () => {
  if (fabricDrawer.hidden) {
    openInspectorFor(state.inspectApp, { tab: state.ftab, file: state.editingPath, pr: state.focusedPr, sync: true });
  } else {
    showAppsView({ customize: false, sync: true });
  }
});

function openAccountDrawer({ sync = true } = {}) {
  state.drawer = "account";
  syncTopNav("account");
  if (sync) syncUrl();
  refreshAccountPanels();
  postHeight();
}

document.getElementById("open-account-btn").addEventListener("click", () => {
  if (accountDrawer.hidden) openAccountDrawer({ sync: true });
  else showAppsView({ customize: false, sync: true });
});

document.getElementById("open-account-from-prs-btn").addEventListener("click", () => {
  openAccountDrawer({ sync: true });
});

for (const btn of document.querySelectorAll("[data-close]")) {
  btn.addEventListener("click", () => {
    const id = btn.dataset.close;
    document.getElementById(id).hidden = true;
    if (id === "customize-drawer") {
      state.drawer = null;
      syncUrl();
    } else {
      showAppsView({ customize: false, sync: true });
    }
    postHeight();
  });
}

document.getElementById("fabric-copy-link-btn").addEventListener("click", (ev) => {
  syncUrl({ replace: true });
  copyCurrentUrl(ev.currentTarget, "Copy link");
});

const openAccountBtn = document.getElementById("open-account-btn");
const ownerAuthBadge = document.getElementById("owner-auth-badge");
const ownerAuthStatus = document.getElementById("owner-auth-status");
const accountSignedOut = document.getElementById("account-signed-out");
const accountSignedIn = document.getElementById("account-signed-in");
const ownerClaimNotice = document.getElementById("owner-claim-notice");
const passkeyCapNotice = document.getElementById("passkey-cap-notice");
const accountStatus = document.getElementById("account-status");
const accountUserHeading = document.getElementById("account-user-heading");
const accountRoleBadge = document.getElementById("account-role-badge");
const accountProfileUsername = document.getElementById("account-profile-username");
const accountProfileDisplay = document.getElementById("account-profile-display");
const ownerUsersCard = document.getElementById("owner-users-card");

function setAccountStatus(text, kind = "") {
  accountStatus.textContent = text;
  accountStatus.className = kind ? `status-line ${kind}` : "status-line";
}

function renderAuthState() {
  const { authorized, mode, user, hasOwner } = state.auth;
  if (user) {
    openAccountBtn.textContent = `@${user.username}`;
    ownerAuthBadge.textContent = user.role === "owner" ? `Owner: @${user.username}` : `Member: @${user.username}`;
    accountSignedOut.hidden = true;
    accountSignedIn.hidden = false;
    accountUserHeading.textContent = `${user.displayName} (@${user.username})`;
    accountRoleBadge.textContent = user.role;
    accountProfileUsername.value = user.username;
    accountProfileDisplay.value = user.displayName;
    ownerUsersCard.hidden = user.role !== "owner";
  } else {
    openAccountBtn.textContent = "Sign In";
    accountSignedOut.hidden = false;
    accountSignedIn.hidden = true;
    ownerUsersCard.hidden = true;
    ownerClaimNotice.hidden = Boolean(hasOwner || state.auth.tokenConfigured || state.auth.cloudflareSignIn);
    document.getElementById("cloudflare-sign-in").hidden = !state.auth.cloudflareSignIn;
    if (authorized && mode === "local") ownerAuthBadge.textContent = "Owner: local dev (no passkey yet)";
    else if (authorized) ownerAuthBadge.textContent = "Owner: authorized";
    else if (!hasOwner && !state.auth.tokenConfigured && !state.auth.cloudflareSignIn) ownerAuthBadge.textContent = "No owner yet — register first passkey";
    else ownerAuthBadge.textContent = "Sign in to merge";
  }
  postHeight();
}

async function refreshAuthStatus() {
  const wasAuthorized = state.auth.authorized;
  try {
    const res = await fetch("/_fabric/auth/status");
    if (res.ok) {
      state.auth = await res.json();
    }
  } catch {
    state.auth = { configured: false, authorized: false, mode: "locked", author: "", user: null, hasOwner: true };
  }
  renderAuthState();
  // The owner sees hidden pull requests and extra buttons, so the list depends on who is signed in.
  if (state.inspectApp && state.auth.authorized !== wasAuthorized) await Promise.all([loadFabricPrs(), loadInboxThreads()]);
}

function formatDate(ts) {
  if (!ts) return "Never";
  return new Date(ts).toLocaleString();
}

async function loadPasskeysPanel() {
  const listEl = document.getElementById("passkey-list");
  clearNode(listEl);
  if (!state.auth.user) return;
  const res = await fetch("/_fabric/auth/credentials");
  if (!res.ok) return;
  const data = await res.json();
  const creds = data.credentials || [];
  await syncAcceptedCredentials(data.rpId, data.userId, creds);
  if (creds.length === 0) {
    listEl.appendChild(el("p", { className: "muted-text", textContent: "No passkeys found." }));
    return;
  }
  for (const cred of creds) {
    const renameBtn = el("button", { type: "button", className: "small-btn", textContent: "Rename" });
    renameBtn.addEventListener("click", async () => {
      const nextName = window.prompt("Nickname for this passkey:", cred.name);
      if (!nextName || !nextName.trim()) return;
      const rRes = await fetch(`/_fabric/auth/credentials/${encodeURIComponent(cred.id)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: nextName.trim() }),
      });
      const rData = await rRes.json();
      if (!rRes.ok) {
        setAccountStatus(rData.error || "Could not rename passkey.", "err");
        return;
      }
      setAccountStatus("Passkey renamed.", "ok");
      await loadPasskeysPanel();
    });

    const delBtn = el("button", { type: "button", className: "small-btn icon-btn danger", textContent: "Delete" });
    delBtn.addEventListener("click", async () => {
      if (!window.confirm(`Delete passkey "${cred.name}"?`)) return;
      const dRes = await fetch(`/_fabric/auth/credentials/${encodeURIComponent(cred.id)}`, { method: "DELETE" });
      const dData = await dRes.json();
      if (!dRes.ok) {
        setAccountStatus(dData.error || "Could not delete passkey.", "err");
        return;
      }
      setAccountStatus("Passkey deleted.", "ok");
      await loadPasskeysPanel();
    });

    listEl.appendChild(
      el("div", { className: "plugin-row" }, [
        el("div", { className: "plugin-row-top" }, [
          el("strong", { textContent: cred.name }),
          el("div", { className: "app-card-links" }, [
            el("span", { className: "pill", textContent: cred.backedUp ? "Synced" : cred.deviceType }),
            renameBtn,
            delBtn,
          ]),
        ]),
        el("p", {
          className: "muted-text",
          textContent: `Registered: ${formatDate(cred.registeredAt)} · Last used: ${formatDate(cred.lastUsedAt)}`,
        }),
      ]),
    );
  }
  postHeight();
}

async function loadOwnerUsersPanel() {
  const listEl = document.getElementById("owner-users-list");
  clearNode(listEl);
  if (!state.auth.user || state.auth.user.role !== "owner") return;
  const res = await fetch("/_fabric/auth/users");
  if (!res.ok) return;
  const data = await res.json();
  for (const u of data.users || []) {
    const nextRole = u.role === "owner" ? "member" : "owner";
    const toggleBtn = el("button", {
      type: "button",
      className: "small-btn",
      textContent: u.role === "owner" ? "Demote to member" : "Promote to owner",
    });
    toggleBtn.addEventListener("click", async () => {
      const uRes = await fetch(`/_fabric/auth/users/${encodeURIComponent(u.id)}/role`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role: nextRole }),
      });
      const uData = await uRes.json();
      if (!uRes.ok) {
        setAccountStatus(uData.error || "Could not update role.", "err");
        return;
      }
      setAccountStatus(`Updated @${u.username} to ${nextRole}.`, "ok");
      await refreshAuthStatus();
      await loadOwnerUsersPanel();
    });
    listEl.appendChild(
      el("div", { className: "plugin-row" }, [
        el("div", { className: "plugin-row-top" }, [
          el("strong", { textContent: `${u.displayName} (@${u.username})` }),
          el("div", { className: "app-card-links" }, [
            el("span", { className: "pill", textContent: `${u.role} · ${u.passkeyCount} key(s)` }),
            toggleBtn,
          ]),
        ]),
      ]),
    );
  }
  postHeight();
}

async function refreshAccountPanels() {
  const caps = await getPasskeyCapabilities();
  passkeyCapNotice.hidden = Boolean(caps.supported && caps.platformAuthenticator);
  if (state.auth.user) {
    await Promise.all([loadPasskeysPanel(), loadOwnerUsersPanel()]);
  } else {
    initConditionalLogin({
      onSuccess: async (data) => {
        setAccountStatus(`Signed in as @${data.user.username}.`, "ok");
        logTrace(`passkey sign-in: @${data.user.username} (${data.user.role})`, "ok");
        await refreshAuthStatus();
        await refreshAccountPanels();
      },
      onError: (msg) => setAccountStatus(msg, "err"),
    });
  }
}

document.getElementById("passkey-login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setAccountStatus("Waiting for passkey…");
  const res = await signInWithPasskey();
  if (!res.ok) {
    setAccountStatus(res.error || "Passkey sign-in failed.", res.cancelled ? "" : "err");
    initConditionalLogin({
      onSuccess: async (data) => {
        setAccountStatus(`Signed in as @${data.user.username}.`, "ok");
        await refreshAuthStatus();
        await refreshAccountPanels();
      },
      onError: (msg) => setAccountStatus(msg, "err"),
    });
    return;
  }
  setAccountStatus(`Signed in as @${res.user.username} (${res.user.role}).`, "ok");
  logTrace(`passkey sign-in: @${res.user.username} (${res.user.role})`, "ok");
  await refreshAuthStatus();
  await refreshAccountPanels();
});

document.getElementById("passkey-register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const username = document.getElementById("passkey-reg-username").value.trim();
  const displayName = document.getElementById("passkey-reg-display").value.trim();
  setAccountStatus("Creating passkey account…");
  const res = await registerAccountWithPasskey({ username, displayName });
  if (!res.ok) {
    setAccountStatus(res.error || "Account creation failed.", res.cancelled ? "" : "err");
    return;
  }
  document.getElementById("passkey-register-form").reset();
  setAccountStatus(`Welcome @${res.user.username}! Role: ${res.user.role}.`, "ok");
  logTrace(`created passkey account @${res.user.username} (${res.user.role})`, "ok");
  await refreshAuthStatus();
  await refreshAccountPanels();
});

document.getElementById("account-signout-btn").addEventListener("click", async () => {
  await fetch("/_fabric/auth/logout", { method: "POST" });
  setAccountStatus("Signed out.");
  logTrace("signed out");
  await refreshAuthStatus();
  await refreshAccountPanels();
});

document.getElementById("account-profile-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const username = accountProfileUsername.value.trim();
  const displayName = accountProfileDisplay.value.trim();
  const res = await fetch("/_fabric/auth/profile", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, displayName }),
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    setAccountStatus(data.error || "Could not update profile.", "err");
    return;
  }
  await syncUserDetails(data.rpId, data.userId, data.user.username, data.user.displayName);
  setAccountStatus("Profile saved.", "ok");
  await refreshAuthStatus();
  await loadOwnerUsersPanel();
});

document.getElementById("add-passkey-btn").addEventListener("click", async () => {
  setAccountStatus("Waiting for new passkey…");
  const res = await addPasskeyToAccount();
  if (!res.ok) {
    setAccountStatus(res.error || "Could not add passkey.", res.cancelled ? "" : "err");
    return;
  }
  setAccountStatus(`Added passkey "${res.credential.name}".`, "ok");
  await loadPasskeysPanel();
});

document.getElementById("refresh-users-btn").addEventListener("click", loadOwnerUsersPanel);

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
  const srcBtn = document.getElementById("code-mode-source-btn");
  const dataBtn = document.getElementById("code-mode-data-btn");
  if (srcBtn && dataBtn) {
    srcBtn.setAttribute("aria-pressed", String(nextTab === "source"));
    dataBtn.setAttribute("aria-pressed", String(nextTab === "data"));
  }
  const topView = nextTab === "inbox" ? "inbox" : nextTab === "prs" ? "prs" : "code";
  syncTopNav(topView);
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
    startNewConversation();
  }
  document.getElementById("fabric-file-path").textContent = file || "Select a file";
  document.getElementById("fabric-file-hash").textContent = "";
  document.getElementById("fabric-file-editor").value = "";
  document.getElementById("fabric-pr-note").value = "";
  document.getElementById("fabric-editor-status").textContent = "";
  clearNode(document.getElementById("fabric-editor-links"));
  setFabricTab(tab, { sync: false });
  if (sync) syncUrl({ replace });
  loadFabricSource(file);
  loadFabricPrs();
  loadOtherPrs();
  loadInboxThreads();
  loadFabricData();
  postHeight();
}

document.getElementById("fabric-app-select").addEventListener("change", (ev) => {
  openInspectorFor(ev.target.value, { tab: state.ftab, file: null, pr: null, sync: true });
});

function renderFileListButtons() {
  const listEl = document.getElementById("fabric-file-list");
  clearNode(listEl);
  const q = fileFilter.trim().toLowerCase();
  const paths = Object.keys(state.fabricFiles || {}).filter((p) => !q || p.toLowerCase().includes(q));
  for (const path of paths) {
    const btn = el("button", { type: "button", className: "file-btn", "data-file-path": path, textContent: path });
    btn.addEventListener("click", () => {
      selectFabricFile(path, { sync: true });
    });
    listEl.appendChild(btn);
  }
  highlightActiveFileButton();
}

async function loadFabricSource(preferredFile = null) {
  const base = fabricBaseFor(state.inspectApp);
  const res = await fetch(`${base}/source/live`);
  const files = await res.json();
  state.fabricFiles = files;
  renderFileListButtons();
  const target = preferredFile && Object.hasOwn(files, preferredFile) ? preferredFile : state.editingPath && Object.hasOwn(files, state.editingPath) ? state.editingPath : null;
  if (target) {
    await selectFabricFile(target, { sync: false });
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
  if (data.previewNote) {
    linksEl.appendChild(el("span", { className: "muted-text", textContent: data.previewNote }));
  }
  if (data.serverPreviewUrl) {
    linksEl.appendChild(el("a", { href: data.serverPreviewUrl, target: "_blank", rel: "noopener", className: "preview-link", textContent: "Preview Survey Route ↗" }));
  }
  await loadFabricPrs();
  postHeight();
});

function renderPrDetail(pr) {
  const detailEl = document.getElementById("fabric-pr-detail");
  clearNode(detailEl);
  if (!pr) {
    detailEl.appendChild(el("div", { className: "wb-empty", textContent: "Select a pull request on the left to inspect its diff, trial status, and review actions." }));
    return;
  }
  const base = fabricBaseFor(state.inspectApp);
  const trialPre = el("pre", { hidden: !pr.lastTrial });
  if (pr.lastTrial) trialPre.textContent = JSON.stringify(pr.lastTrial, null, 2);

  const headActions = [];
  const hasPreview = pr.changes && !pr.hidden && state.inspectApp !== "workbench";
  if (hasPreview && !state.auth.authorized) {
    headActions.push(el("span", { className: "muted-text", textContent: "Owner sign-in required for preview" }));
  } else if (hasPreview) {
    headActions.push(
      el("a", {
        href: `/demos/${state.inspectApp}/_preview/pr/${pr.id}/shell`,
        target: "_blank",
        rel: "noopener",
        className: "preview-link",
        textContent: "Sandboxed Preview ↗",
      }),
    );
    if (state.inspectApp === "survey") {
      headActions.push(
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
  const copyBtn = el("button", { type: "button", className: "small-btn", textContent: "Copy link" });
  copyBtn.addEventListener("click", () => {
    state.focusedPr = pr.id;
    syncUrl();
    copyCurrentUrl(copyBtn, "Copy link");
  });
  headActions.push(copyBtn);

  const head = el("div", { className: "wb-pane-head" }, [
    el("div", { className: "wb-pane-head-meta" }, [
      el("strong", { textContent: `${appTitle(state.inspectApp)} #${pr.id}` }),
      el("span", { className: "pill", textContent: pr.status }),
      el("span", { className: "pill", textContent: `base v${pr.base}` }),
      pr.hidden ? el("span", { className: "pill", textContent: "hidden" }) : null,
      el("span", { className: "muted-text", textContent: `${pr.author ? `by ${pr.author}` : "anonymous"} · ${relativeTime(pr.at)}` }),
    ]),
    el("div", { className: "header-actions" }, headActions),
  ]);

  const bodyChildren = [
    el("div", { className: "msg-card" }, [
      el("p", { className: "msg-body", textContent: pr.note || "(no note)" }),
    ]),
  ];
  if (pr.previewDiff) {
    bodyChildren.push(renderDiffBox(pr.previewDiff));
  } else {
    bodyChildren.push(el("p", { className: "muted-text", textContent: "Note-only pull request (no file changes)." }));
  }
  bodyChildren.push(trialPre);
  const body = el("div", { className: "wb-pane-scroll" }, bodyChildren);

  const footerActions = [];
  if (pr.changes && !pr.hidden) {
    const trialBtn = el("button", { type: "button", textContent: pr.lastTrial ? "Re-run Trial" : "Run Trial" });
    trialBtn.addEventListener("click", async () => {
      trialBtn.disabled = true;
      trialBtn.textContent = "Trialing…";
      const tRes = await fetch(`${base}/pull-requests/${pr.id}/trial`, { method: "POST" });
      const tData = await tRes.json();
      trialPre.hidden = false;
      trialPre.textContent = JSON.stringify(tData, null, 2);
      trialBtn.disabled = false;
      trialBtn.textContent = "Re-run Trial";
      logTrace(`${state.inspectApp} PR #${pr.id} trial: ok=${tData.ok}`, tData.ok ? "ok" : "deny");
    });
    footerActions.push(trialBtn);
  }
  if (pr.changes && pr.status === "open" && !pr.hidden) {
    const mergeBtn = el("button", { type: "button", className: "primary", textContent: "Owner Merge" });
    mergeBtn.addEventListener("click", async () => {
      if (!state.auth.authorized) {
        ownerAuthStatus.textContent = "Sign in with an owner account to merge PRs.";
        ownerAuthStatus.className = "status-line err";
        openAccountDrawer({ sync: true });
        return;
      }
      const mRes = await fetch(`${base}/pull-requests/${pr.id}/merge`, { method: "POST" });
      const mData = await mRes.json();
      trialPre.hidden = false;
      trialPre.textContent = JSON.stringify(mData, null, 2);
      logTrace(`${state.inspectApp} merge PR #${pr.id}: ok=${mData.ok}`, mData.ok ? "ok" : "deny");
      if (mRes.status === 403) return refreshAuthStatus();
      if (mData.ok) {
        await loadFabricPrs();
        const appsRes = await fetch("/api/apps");
        state.apps = (await appsRes.json()).apps || state.apps;
        renderAppsGallery();
      }
    });
    footerActions.push(mergeBtn);
  }
  if (state.auth.authorized) {
    const actions = [pr.hidden ? ["unhide", "Unhide"] : ["hide", "Hide"]];
    if (pr.status !== "merged") actions.unshift(pr.status === "closed" ? ["reopen", "Reopen"] : ["close", "Close"]);
    for (const [action, label] of actions) {
      const btn = el("button", { type: "button", textContent: label });
      btn.setAttribute("aria-label", `${label} pull request #${pr.id}`);
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        const res = await fetch(`${base}/pull-requests/${pr.id}/${action}`, { method: "POST" });
        const data = await res.json();
        logTrace(`${state.inspectApp} ${action} PR #${pr.id}: ok=${res.ok}`, res.ok ? "ok" : "deny");
        if (res.ok) return loadFabricPrs();
        btn.disabled = false;
        trialPre.hidden = false;
        trialPre.textContent = data.error ?? `Request failed (${res.status}).`;
        if (res.status === 403) await refreshAuthStatus();
      });
      footerActions.push(btn);
    }
  }

  const footer = el("div", { className: "wb-composer" }, [
    el("div", { className: "wb-composer-foot" }, [
      el("span", { className: "muted-text", textContent: pr.changes ? "Review the diff before merging to live." : "Prose suggestion only." }),
      el("div", { className: "row-actions" }, footerActions),
    ]),
  ]);

  detailEl.append(head, body, footer);
}

function renderPrWorkspace() {
  const listEl = document.getElementById("fabric-pr-list");
  clearNode(listEl);
  const filtered = lastLoadedPrs.filter((pr) => prStatusFilter === "all" || pr.status === prStatusFilter);
  const openCount = lastLoadedPrs.filter((pr) => pr.status === "open").length + lastOtherPrs.length;
  navPrsCount.textContent = openCount ? `(${openCount})` : "";

  if (filtered.length === 0) {
    listEl.appendChild(el("p", { className: "wb-empty", textContent: `No ${prStatusFilter === "all" ? "" : `${prStatusFilter} `}PRs in ${appTitle(state.inspectApp)}.` }));
    renderPrDetail(null);
    return;
  }

  let selected = filtered.find((p) => p.id === state.focusedPr) || filtered[0];
  state.focusedPr = selected.id;

  for (const pr of filtered) {
    const row = el("button", {
      type: "button",
      className: "wb-row",
      "data-pr-id": String(pr.id),
      "aria-current": pr.id === selected.id ? "true" : "false",
    }, [
      el("div", { className: "wb-row-top" }, [
        el("span", { textContent: `#${pr.id}` }),
        el("span", { className: "pill", textContent: pr.status }),
        pr.hidden ? el("span", { className: "pill", textContent: "hidden" }) : null,
        el("span", { className: "wb-row-time", textContent: relativeTime(pr.at) }),
      ]),
      el("div", { className: "wb-row-title", textContent: pr.note || "(no note)" }),
      el("div", { className: "wb-row-sub" }, [
        el("span", { textContent: appTitle(state.inspectApp) }),
        el("span", { textContent: pr.author || "anonymous" }),
      ]),
    ]);
    row.addEventListener("click", () => {
      state.focusedPr = pr.id;
      syncUrl();
      renderPrWorkspace();
    });
    listEl.appendChild(row);
  }
  renderPrDetail(selected);
  postHeight();
}

async function loadFabricPrs() {
  const base = fabricBaseFor(state.inspectApp);
  const res = await fetch(`${base}/pull-requests`);
  const data = await res.json();
  lastLoadedPrs = data.pullRequests || [];
  renderPrWorkspace();
}
document.getElementById("refresh-prs-btn").addEventListener("click", () => {
  loadFabricPrs();
  loadOtherPrs();
});

async function loadFabricData() {
  const res = await fetch(`${fabricBaseFor(state.inspectApp)}/data/live`);
  document.getElementById("fabric-data-body").textContent = JSON.stringify(await res.json(), null, 2);
}

let inboxConv = null;
// True when the owner opened someone's conversation from the list, so they answer it as the owner.
let inboxAsOwner = false;

function setInboxAsOwner(asOwner) {
  inboxAsOwner = asOwner;
  document.getElementById("fabric-inbox-send").textContent = asOwner ? "Reply as owner" : "Send";
  document.getElementById("fabric-inbox-mode-pill").textContent = asOwner ? "Owner reply" : "Visitor test";
  document.getElementById("fabric-inbox-hint").textContent = asOwner
    ? "Replying as site owner · Ctrl/Cmd+Enter to send"
    : "Gets an automatic reply · Ctrl/Cmd+Enter to send";
  document.getElementById("fabric-inbox-input").placeholder = asOwner
    ? "Your reply to the sender… (Ctrl/Cmd+Enter to send)"
    : "Ask about plugins, facets, trials, or source files… (Ctrl/Cmd+Enter to send)";
}

const INBOX_AUTHOR = { them: "Visitor", owner: "Site owner", "owner-agent": "Site owner's agent" };

function appTitle(appId) {
  return state.apps.find((a) => a.id === appId)?.title ?? appId;
}

// Pull requests are listed per app, so ones sent to another app are easy to miss.
async function loadOtherPrs() {
  const box = document.getElementById("fabric-other-prs");
  const listEl = document.getElementById("fabric-other-pr-list");
  const res = await fetch("/_fabric/open-pull-requests");
  const all = res.ok ? (await res.json()).pullRequests || [] : [];
  const others = all.filter((pr) => pr.appId !== state.inspectApp);
  lastOtherPrs = others;
  const openCount = lastLoadedPrs.filter((pr) => pr.status === "open").length + others.length;
  navPrsCount.textContent = openCount ? `(${openCount})` : "";
  clearNode(listEl);
  box.hidden = others.length === 0;
  for (const pr of others) {
    const row = el("button", { type: "button", className: "wb-row" }, [
      el("div", { className: "wb-row-top" }, [
        el("span", { textContent: `${appTitle(pr.appId)} #${pr.id}` }),
        el("span", { className: "wb-row-time", textContent: relativeTime(pr.at) }),
      ]),
      el("div", { className: "wb-row-title", textContent: pr.note || "(no note)" }),
    ]);
    row.addEventListener("click", () => {
      openInspectorFor(pr.appId, { tab: "prs", pr: pr.id, sync: true });
    });
    listEl.appendChild(row);
  }
  postHeight();
}

function startNewConversation() {
  inboxConv = null;
  setInboxAsOwner(false);
  clearNode(document.getElementById("fabric-inbox-log"));
  document.getElementById("fabric-inbox-heading").textContent = `New conversation · ${appTitle(state.inspectApp)}`;
  document.getElementById("inbox-open-app-btn").hidden = false;
  renderInboxList();
}

function appendInboxBubble(authorRole, label, timestamp, bodyText) {
  const log = document.getElementById("fabric-inbox-log");
  const card = el("article", {
    className: authorRole === "owner" ? "msg-card is-owner" : "msg-card",
  }, [
    el("div", { className: "msg-head" }, [
      el("strong", { textContent: label }),
      timestamp ? el("time", { textContent: formatDate(timestamp) }) : null,
    ]),
    el("p", { className: "msg-body", textContent: bodyText }),
  ]);
  log.appendChild(card);
  log.scrollTop = log.scrollHeight;
}

async function openInboxThread(appId, conversation) {
  const res = await fetch(`${fabricBaseFor(appId)}/inbox/${conversation}`, { headers: { Accept: "application/json" } });
  if (!res.ok) return;
  const { messages } = await res.json();
  if (state.inspectApp !== appId) {
    state.inspectApp = appId;
    const sel = document.getElementById("fabric-app-select");
    if (sel) sel.value = appId;
  }
  inboxConv = conversation;
  setInboxAsOwner(state.auth.authorized);
  document.getElementById("fabric-inbox-heading").textContent = `${appTitle(appId)} · ${conversation.slice(0, 8)}`;
  document.getElementById("inbox-open-app-btn").hidden = false;
  const log = document.getElementById("fabric-inbox-log");
  clearNode(log);
  for (const m of messages) {
    const who = INBOX_AUTHOR[m.author] ?? "Automatic reply";
    appendInboxBubble(m.author, who, m.at, m.body);
  }
  renderInboxList();
  postHeight();
}

function renderInboxList() {
  const listEl = document.getElementById("fabric-inbox-threads");
  if (!listEl) return;
  const q = inboxSearch.trim().toLowerCase();
  const threads = lastLoadedThreads.filter((t) => {
    if (inboxAppFilter !== "all" && t.appId !== inboxAppFilter) return false;
    if (inboxFilter === "needs" && t.lastAuthor === "owner") return false;
    if (q) {
      const hay = [t.appId, appTitle(t.appId), t.firstMessage, t.conversation].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  clearNode(listEl);
  if (!state.auth.authorized) return;
  if (threads.length === 0) {
    listEl.appendChild(el("p", { className: "wb-empty", textContent: lastLoadedThreads.length === 0 ? "No messages yet." : "No threads match this filter." }));
    return;
  }
  for (const t of threads) {
    const needs = t.lastAuthor !== "owner";
    const row = el("button", {
      type: "button",
      className: "wb-row",
      "aria-current": t.conversation === inboxConv ? "true" : "false",
    }, [
      el("div", { className: "wb-row-top" }, [
        needs ? el("span", { className: "wb-dot", "aria-label": "Needs reply" }) : null,
        el("span", { textContent: appTitle(t.appId) }),
        el("span", { className: "wb-row-time", textContent: relativeTime(t.at) }),
      ]),
      el("div", { className: "wb-row-title", textContent: t.firstMessage || "(empty message)" }),
      el("div", { className: "wb-row-sub" }, [
        el("span", { textContent: `${t.messages} msg` }),
      ]),
    ]);
    row.addEventListener("click", () => openInboxThread(t.appId, t.conversation));
    listEl.appendChild(row);
  }
}

async function loadInboxThreads() {
  const isOwner = state.auth.authorized;
  document.getElementById("fabric-inbox-owner").hidden = !isOwner;
  document.getElementById("fabric-inbox-note").textContent = isOwner
    ? "Pick a thread to reply as owner, or click New test to try the auto-reply."
    : "Sign in as owner to read all threads. You can still send a test message here.";
  if (!isOwner) {
    setInboxAsOwner(false);
    navInboxCount.textContent = "";
    return;
  }
  const res = await fetch("/_fabric/inbox");
  const threads = res.ok ? (await res.json()).conversations || [] : [];
  lastLoadedThreads = threads;
  navInboxCount.textContent = threads.length ? `(${threads.length})` : "";
  renderInboxList();
  postHeight();
}

document.getElementById("refresh-inbox-btn").addEventListener("click", loadInboxThreads);

const inboxInput = document.getElementById("fabric-inbox-input");
inboxInput.addEventListener("keydown", (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
    ev.preventDefault();
    document.getElementById("fabric-inbox-form").requestSubmit();
  }
});

document.getElementById("fabric-inbox-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const q = inboxInput.value.trim();
  if (!q) return;
  const sendBtn = document.getElementById("fabric-inbox-send");
  sendBtn.disabled = true;
  try {
    if (inboxAsOwner && inboxConv) {
      const res = await fetch(`${fabricBaseFor(state.inspectApp)}/inbox/${inboxConv}/reply`, {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: q,
      });
      if (res.ok) {
        inboxInput.value = "";
        appendInboxBubble("owner", "Site owner", Date.now(), q);
        await loadInboxThreads();
      } else {
        const msg = (await res.json().catch(() => ({}))).error || "Could not send the reply.";
        appendInboxBubble("auto", "Error", Date.now(), msg);
      }
      return;
    }
    inboxInput.value = "";
    appendInboxBubble("them", "You", Date.now(), q);
    const base = fabricBaseFor(state.inspectApp);
    const url = inboxConv ? `${base}/inbox/${inboxConv}` : `${base}/inbox`;
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "text/plain" }, body: q });
    const conv = res.headers.get("X-Fabric-Conversation");
    if (conv) inboxConv = conv;
    appendInboxBubble("auto", "Automatic reply", Date.now(), await res.text());
    postHeight();
  } finally {
    sendBtn.disabled = false;
  }
});

function renderAppsGallery() {
  const gallery = document.getElementById("apps-gallery");
  const select = document.getElementById("fabric-app-select");
  const inboxSelect = document.getElementById("inbox-app-filter");
  const appsCount = document.getElementById("apps-count");
  clearNode(gallery);
  clearNode(select);
  clearNode(inboxSelect);
  inboxSelect.appendChild(el("option", { value: "all", textContent: "All apps" }));
  if (appsCount) appsCount.textContent = `${state.apps.length}`;

  for (const app of state.apps) {
    select.appendChild(el("option", { value: app.id, textContent: `${app.title} (v${app.version})` }));
    inboxSelect.appendChild(el("option", { value: app.id, textContent: app.title }));
    const row = el("button", {
      type: "button",
      className: "wb-row",
      "aria-current": app.id === activeAppPreview ? "true" : "false",
    }, [
      el("div", { className: "wb-row-top" }, [
        el("strong", { textContent: app.title }),
        el("span", { className: "wb-row-time pill", textContent: `v${app.version}` }),
      ]),
      el("div", { className: "wb-row-sub" }, [
        el("span", { textContent: app.hasServerPlugin ? "Server facet + client" : app.id === "workbench" ? "Dynamic Worker + plugins" : "Client EWA demo" }),
      ]),
    ]);
    row.addEventListener("click", () => {
      showAppsView({ appId: app.id, customize: false, sync: false });
    });
    gallery.appendChild(row);
  }
  select.value = state.inspectApp;
  inboxSelect.value = inboxAppFilter;
}

function applyUiStateFromUrl() {
  const ui = parseUiState(window.location.search);
  state.embed = ui.embed;
  document.body.classList.toggle("is-embed", ui.embed);

  if (ui.drawer === "customize") {
    showAppsView({ appId: "workbench", customize: true, sync: false });
  } else if (ui.drawer === "account") {
    openAccountDrawer({ sync: false });
  } else if (ui.drawer === "fabric") {
    openInspectorFor(ui.inspectApp, {
      tab: ui.tab,
      file: ui.file,
      pr: ui.pr,
      sync: false,
    });
  } else {
    showAppsView({ appId: activeAppPreview, customize: false, sync: false });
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
