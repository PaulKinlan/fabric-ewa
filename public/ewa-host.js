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

// Drawers & UI controls
const customizeDrawer = document.getElementById("customize-drawer");
const fabricDrawer = document.getElementById("fabric-drawer");
const accountDrawer = document.getElementById("account-drawer");
const customizeStatus = document.getElementById("customize-status");
const editorEl = document.getElementById("custom-plugin-editor");

// Keep each button's expanded state in step with its panel, however the panel was opened.
for (const [buttonId, drawer] of [
  ["open-customize-btn", customizeDrawer],
  ["open-fabric-btn", fabricDrawer],
  ["open-account-btn", accountDrawer],
]) {
  const button = document.getElementById(buttonId);
  new MutationObserver(() => button.setAttribute("aria-expanded", String(!drawer.hidden)))
    .observe(drawer, { attributes: true, attributeFilter: ["hidden"] });
}

document.getElementById("open-customize-btn").addEventListener("click", () => {
  customizeDrawer.hidden = !customizeDrawer.hidden;
  if (!customizeDrawer.hidden) {
    fabricDrawer.hidden = true;
    accountDrawer.hidden = true;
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
    accountDrawer.hidden = true;
    openInspectorFor(state.inspectApp, { tab: state.ftab, file: state.editingPath, pr: state.focusedPr, sync: true });
  } else {
    fabricDrawer.hidden = true;
    state.drawer = null;
    syncUrl();
  }
  postHeight();
});

function openAccountDrawer({ sync = true } = {}) {
  state.drawer = "account";
  customizeDrawer.hidden = true;
  fabricDrawer.hidden = true;
  accountDrawer.hidden = false;
  if (sync) syncUrl();
  refreshAccountPanels();
  postHeight();
}

document.getElementById("open-account-btn").addEventListener("click", () => {
  if (accountDrawer.hidden) openAccountDrawer({ sync: true });
  else {
    accountDrawer.hidden = true;
    state.drawer = null;
    syncUrl();
    postHeight();
  }
});

document.getElementById("open-account-from-prs-btn").addEventListener("click", () => {
  openAccountDrawer({ sync: true });
  accountDrawer.scrollIntoView({ behavior: "smooth", block: "start" });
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
  fabricDrawer.hidden = false;
  customizeDrawer.hidden = true;
  accountDrawer.hidden = true;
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
  if (data.previewNote) {
    linksEl.appendChild(el("span", { className: "muted-text", textContent: data.previewNote }));
  }
  if (data.serverPreviewUrl) {
    linksEl.appendChild(el("a", { href: data.serverPreviewUrl, target: "_blank", rel: "noopener", className: "preview-link", textContent: "Preview Survey Route ↗" }));
  }
  await loadFabricPrs();
  postHeight();
});

async function loadFabricPrs() {
  const listEl = document.getElementById("fabric-pr-list");
  const base = fabricBaseFor(state.inspectApp);
  const res = await fetch(`${base}/pull-requests`);
  const data = await res.json();
  const prs = data.pullRequests || [];
  // Cleared after the fetch, so two overlapping loads cannot both add their cards.
  clearNode(listEl);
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
    const hasPreview = pr.changes && !pr.hidden && state.inspectApp !== "workbench";
    if (hasPreview && !state.auth.authorized) {
      actionRow.push(el("span", { className: "muted-text", textContent: "Only the site owner can open the preview." }));
    } else if (hasPreview) {
      actionRow.push(
        el("a", {
          href: `/demos/${state.inspectApp}/_preview/pr/${pr.id}/shell`,
          target: "_blank",
          rel: "noopener",
          className: "preview-link",
          textContent: "Sandboxed Preview ↗",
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
    if (pr.changes && !pr.hidden) actionRow.push(trialBtn);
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

    if (pr.changes && pr.status === "open" && !pr.hidden) {
      const mergeBtn = el("button", { type: "button", textContent: "Owner Merge" });
      mergeBtn.addEventListener("click", async () => {
        if (!state.auth.authorized) {
          ownerAuthStatus.textContent = state.auth.user
            ? `Signed in as @${state.auth.user.username} (${state.auth.user.role}). Only owners can merge PRs.`
            : "Sign in with an owner Passkey account to merge PRs.";
          ownerAuthStatus.className = "status-line err";
          openAccountDrawer({ sync: true });
          accountDrawer.scrollIntoView({ behavior: "smooth", block: "start" });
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

    if (state.auth.authorized) {
      const actions = [pr.hidden ? ["unhide", "Unhide"] : ["hide", "Hide"]];
      if (pr.status !== "merged") actions.unshift(pr.status === "closed" ? ["reopen", "Reopen"] : ["close", "Close"]);
      for (const [action, label] of actions) {
        const btn = el("button", { type: "button", className: "small-btn", textContent: label });
        btn.setAttribute("aria-label", `${label} pull request #${pr.id}`);
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          const res = await fetch(`${base}/pull-requests/${pr.id}/${action}`, { method: "POST" });
          const data = await res.json();
          logTrace(`${state.inspectApp} ${action} PR #${pr.id}: ok=${res.ok}`, res.ok ? "ok" : "deny");
          if (res.ok) return loadFabricPrs();
          btn.disabled = false;
          trialBox.hidden = false;
          trialBox.textContent = data.error ?? `Request failed (${res.status}).`;
          if (res.status === 403) await refreshAuthStatus();
        });
        actionRow.push(btn);
      }
    }

    const isFocused = state.focusedPr === pr.id;
    const card = el("div", { className: isFocused ? "queue-item is-focused" : "queue-item", "data-pr-id": String(pr.id) }, [
      el("div", { className: "plugin-row-top" }, [
        el("strong", { textContent: `#${pr.id} · ${pr.note}` }),
        el("div", { className: "app-card-links" }, actionRow),
      ]),
      el("p", { className: "muted-text", textContent: `${pr.kind} · base v${pr.base} · ${pr.status}${pr.hidden ? " · hidden from the public" : ""}${pr.author ? ` · by ${pr.author}` : " · anonymous"}` }),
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
  document.getElementById("fabric-inbox-input").placeholder = asOwner
    ? "Your reply to the sender…"
    : "Ask about plugins, facets, trials, or source files…";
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
  clearNode(listEl);
  box.hidden = others.length === 0;
  for (const pr of others) {
    const openBtn = el("button", { type: "button", className: "small-btn", textContent: "View" });
    openBtn.addEventListener("click", () => {
      openInspectorFor(pr.appId, { tab: "prs", pr: pr.id, sync: true });
    });
    listEl.appendChild(
      el("div", { className: "queue-item" }, [
        el("div", { className: "plugin-row-top" }, [
          el("strong", { textContent: `${appTitle(pr.appId)} #${pr.id}` }),
          openBtn,
        ]),
        el("p", { className: "muted-text", textContent: `${pr.note} · ${formatDate(pr.at)}` }),
      ]),
    );
  }
  postHeight();
}

function startNewConversation() {
  inboxConv = null;
  setInboxAsOwner(false);
  clearNode(document.getElementById("fabric-inbox-log"));
  document.getElementById("fabric-inbox-heading").textContent = `New conversation with ${appTitle(state.inspectApp)}`;
}

async function openInboxThread(appId, conversation) {
  const res = await fetch(`${fabricBaseFor(appId)}/inbox/${conversation}`, { headers: { Accept: "application/json" } });
  if (!res.ok) return;
  const { messages } = await res.json();
  if (state.inspectApp !== appId) openInspectorFor(appId, { tab: "inbox", sync: true });
  inboxConv = conversation;
  setInboxAsOwner(state.auth.authorized);
  const heading = document.getElementById("fabric-inbox-heading");
  heading.textContent = `Conversation with ${appTitle(appId)}`;
  const log = document.getElementById("fabric-inbox-log");
  clearNode(log);
  for (const m of messages) {
    const who = INBOX_AUTHOR[m.author] ?? "Automatic reply";
    log.appendChild(el("div", { className: "msg", textContent: `${who}, ${formatDate(m.at)}\n${m.body}` }));
  }
  heading.scrollIntoView({ behavior: "smooth", block: "start" });
  postHeight();
}

async function loadInboxThreads() {
  const isOwner = state.auth.authorized;
  document.getElementById("fabric-inbox-owner").hidden = !isOwner;
  document.getElementById("fabric-inbox-note").textContent = isOwner
    ? "Open a conversation to reply as the owner. A new conversation is sent as a visitor and gets an automatic reply."
    : "Messages get an automatic reply. The site owner can read them.";
  if (!isOwner) {
    setInboxAsOwner(false);
    return;
  }
  const listEl = document.getElementById("fabric-inbox-threads");
  const res = await fetch("/_fabric/inbox");
  const threads = res.ok ? (await res.json()).conversations || [] : null;
  clearNode(listEl);
  if (!threads || threads.length === 0) {
    listEl.appendChild(el("p", { className: "muted-text", textContent: threads ? "No messages yet." : "Could not load messages." }));
    return;
  }
  for (const t of threads) {
    const readBtn = el("button", { type: "button", className: "small-btn", textContent: "Read" });
    readBtn.addEventListener("click", () => openInboxThread(t.appId, t.conversation));
    listEl.appendChild(
      el("div", { className: "queue-item" }, [
        el("div", { className: "plugin-row-top" }, [el("strong", { textContent: appTitle(t.appId) }), readBtn]),
        el("p", { className: "msg-preview", textContent: t.firstMessage }),
        el("p", { className: "muted-text", textContent: `${t.messages} messages · ${formatDate(t.at)}` }),
      ]),
    );
  }
  postHeight();
}

document.getElementById("refresh-inbox-btn").addEventListener("click", loadInboxThreads);

document.getElementById("fabric-inbox-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = document.getElementById("fabric-inbox-input");
  const q = input.value.trim();
  if (!q) return;
  const log = document.getElementById("fabric-inbox-log");
  if (inboxAsOwner && inboxConv) {
    const res = await fetch(`${fabricBaseFor(state.inspectApp)}/inbox/${inboxConv}/reply`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: q,
    });
    if (res.ok) input.value = "";
    const text = res.ok ? `Site owner, ${formatDate(Date.now())}\n${q}` : (await res.json().catch(() => ({}))).error || "Could not send the reply.";
    log.appendChild(el("div", { className: "msg", textContent: text }));
    postHeight();
    return;
  }
  input.value = "";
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
    accountDrawer.hidden = true;
    customizeDrawer.hidden = false;
    renderCustomizeLists();
  } else if (ui.drawer === "account") {
    openAccountDrawer({ sync: false });
  } else if (ui.drawer === "fabric") {
    accountDrawer.hidden = true;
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
    accountDrawer.hidden = true;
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
