// Trusted host preview shell for Pattern 1 (Host-Brokered Shadow Storage).
// Runs on the main origin under WORKBENCH_CSP and embeds the untrusted PR
// inside an opaque-origin <iframe sandbox="allow-scripts allow-forms">.
//
// All storage reads/writes stay confined to OPFS:
//   fabric-pr-drafts/<appId>-pr-<prId>/
// Live user work is only copied in or promoted back via explicit human clicks
// on the trusted toolbar buttons outside the iframe.

const DRAFTS_TOP_DIR = "fabric-pr-drafts";
const KV_FILENAME = "_kv.json";
const MAX_FILE_BYTES = 512 * 1024;
const MAX_DRAFT_BYTES = 4 * 1024 * 1024;

export function sanitizeDraftPath(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 200) return null;
  if (trimmed.startsWith("/") || trimmed.endsWith("/")) return null;
  if (trimmed.includes("\\") || trimmed.includes("\0")) return null;
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  const parts = trimmed.split("/");
  if (parts[0] === DRAFTS_TOP_DIR) return null;
  for (const seg of parts) {
    if (!seg || seg === "." || seg === "..") return null;
  }
  return parts.join("/");
}

const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "text") node.textContent = String(v);
    else if (k === "className") node.className = v;
    else if (k === "disabled") node.disabled = Boolean(v);
    else if (k === "onClick" && typeof v === "function") node.addEventListener("click", v);
    else node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child === undefined || child === null || child === false) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
};

const byteLen = (str) => new TextEncoder().encode(String(str ?? "")).byteLength;

async function openSubdir(root, relDir, create) {
  let cur = root;
  if (!relDir) return cur;
  for (const seg of relDir.split("/").filter(Boolean)) {
    cur = await cur.getDirectoryHandle(seg, { create });
  }
  return cur;
}

async function listOpfsFiles(dirHandle, prefix = "", skipTopDirs = new Set()) {
  const out = [];
  for await (const [name, handle] of dirHandle.entries()) {
    if (!prefix && skipTopDirs.has(name)) continue;
    const rel = prefix ? `${prefix}/${name}` : name;
    if (handle.kind === "directory") {
      out.push(...(await listOpfsFiles(handle, rel)));
    } else if (handle.kind === "file") {
      const f = await handle.getFile();
      out.push({ path: rel, size: f.size });
    }
  }
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

async function readOpfsText(dirHandle, relPath) {
  const parts = relPath.split("/");
  const name = parts.pop();
  try {
    const parent = await openSubdir(dirHandle, parts.join("/"), false);
    const fh = await parent.getFileHandle(name, { create: false });
    const f = await fh.getFile();
    return await f.text();
  } catch (err) {
    if (err?.name === "NotFoundError") return null;
    throw err;
  }
}

async function writeOpfsText(dirHandle, relPath, text) {
  const parts = relPath.split("/");
  const name = parts.pop();
  const parent = await openSubdir(dirHandle, parts.join("/"), true);
  const fh = await parent.getFileHandle(name, { create: true });
  const writable = await fh.createWritable();
  await writable.write(text);
  await writable.close();
}

async function removeOpfsFile(dirHandle, relPath) {
  const parts = relPath.split("/");
  const name = parts.pop();
  try {
    const parent = await openSubdir(dirHandle, parts.join("/"), false);
    await parent.removeEntry(name);
    return true;
  } catch (err) {
    if (err?.name === "NotFoundError") return false;
    throw err;
  }
}

function createMemoryStore() {
  const files = new Map();
  const kv = new Map();
  return {
    mode: "memory",
    async listFiles() {
      return [...files.entries()]
        .filter(([p]) => p !== KV_FILENAME)
        .map(([path, body]) => ({ path, size: byteLen(body) }))
        .sort((a, b) => a.path.localeCompare(b.path));
    },
    async readFile(rel) {
      return files.has(rel) ? files.get(rel) : null;
    },
    async writeFile(rel, body) {
      const sz = byteLen(body);
      if (sz > MAX_FILE_BYTES) throw new Error(`File exceeds ${MAX_FILE_BYTES} byte limit.`);
      let total = sz;
      for (const [k, v] of files.entries()) {
        if (k !== rel) total += byteLen(v);
      }
      if (total > MAX_DRAFT_BYTES) throw new Error(`Draft exceeds ${MAX_DRAFT_BYTES} byte limit.`);
      files.set(rel, body);
    },
    async removeFile(rel) {
      return files.delete(rel);
    },
    async readKvAll() {
      return Object.fromEntries(kv.entries());
    },
    async writeKvAll(obj) {
      kv.clear();
      for (const [k, v] of Object.entries(obj)) kv.set(k, v);
    },
    async clearAll() {
      files.clear();
      kv.clear();
    },
    async copyFromLive() {
      return 0;
    },
    async promoteToLive() {
      return [];
    },
  };
}

async function createOpfsDraftStore(appId, prId) {
  if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
    return createMemoryStore();
  }
  const liveRoot = await navigator.storage.getDirectory();
  const draftKey = `${appId}-pr-${prId}`;
  const getDraftDir = async () => {
    const top = await liveRoot.getDirectoryHandle(DRAFTS_TOP_DIR, { create: true });
    return top.getDirectoryHandle(draftKey, { create: true });
  };
  await getDraftDir();

  const totalBytesExcluding = async (dir, excludePath) => {
    const items = await listOpfsFiles(dir);
    let total = 0;
    for (const item of items) {
      if (item.path !== excludePath) total += item.size;
    }
    return total;
  };

  return {
    mode: "opfs",
    async listFiles() {
      const dir = await getDraftDir();
      const all = await listOpfsFiles(dir);
      return all.filter((f) => f.path !== KV_FILENAME);
    },
    async readFile(rel) {
      const dir = await getDraftDir();
      return readOpfsText(dir, rel);
    },
    async writeFile(rel, body) {
      const sz = byteLen(body);
      if (sz > MAX_FILE_BYTES) throw new Error(`File exceeds ${MAX_FILE_BYTES} byte limit.`);
      const dir = await getDraftDir();
      const existingTotal = await totalBytesExcluding(dir, rel);
      if (existingTotal + sz > MAX_DRAFT_BYTES) {
        throw new Error(`Draft exceeds ${MAX_DRAFT_BYTES} byte limit.`);
      }
      await writeOpfsText(dir, rel, body);
    },
    async removeFile(rel) {
      const dir = await getDraftDir();
      return removeOpfsFile(dir, rel);
    },
    async readKvAll() {
      const dir = await getDraftDir();
      const raw = await readOpfsText(dir, KV_FILENAME);
      if (!raw) return {};
      try {
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
      } catch {
        return {};
      }
    },
    async writeKvAll(obj) {
      const serialized = JSON.stringify(obj);
      if (byteLen(serialized) > MAX_FILE_BYTES) {
        throw new Error("Draft KV store exceeds size limit.");
      }
      const dir = await getDraftDir();
      const existingTotal = await totalBytesExcluding(dir, KV_FILENAME);
      if (existingTotal + byteLen(serialized) > MAX_DRAFT_BYTES) {
        throw new Error(`Draft exceeds ${MAX_DRAFT_BYTES} byte limit.`);
      }
      await writeOpfsText(dir, KV_FILENAME, serialized);
    },
    async clearAll() {
      try {
        const top = await liveRoot.getDirectoryHandle(DRAFTS_TOP_DIR, { create: true });
        await top.removeEntry(draftKey, { recursive: true });
      } catch (err) {
        if (err?.name !== "NotFoundError") throw err;
      }
      await getDraftDir();
    },
    async copyFromLive() {
      const liveFiles = await listOpfsFiles(liveRoot, "", new Set([DRAFTS_TOP_DIR]));
      const dir = await getDraftDir();
      let copied = 0;
      let total = 0;
      for (const item of liveFiles) {
        if (item.size > MAX_FILE_BYTES) continue;
        if (total + item.size > MAX_DRAFT_BYTES) break;
        const safe = sanitizeDraftPath(item.path);
        if (!safe) continue;
        const text = await readOpfsText(liveRoot, safe);
        if (text === null) continue;
        await writeOpfsText(dir, safe, text);
        total += item.size;
        copied++;
      }
      return copied;
    },
    async promoteToLive() {
      const dir = await getDraftDir();
      const draftFiles = (await listOpfsFiles(dir)).filter((f) => f.path !== KV_FILENAME);
      const promoted = [];
      for (const item of draftFiles) {
        const safe = sanitizeDraftPath(item.path);
        if (!safe) continue;
        const text = await readOpfsText(dir, safe);
        if (text === null) continue;
        await writeOpfsText(liveRoot, safe, text);
        promoted.push(safe);
      }
      return promoted;
    },
  };
}

function mountShell() {
  const root = document.querySelector("#shell-root");
  if (!root) return;
  const appId = root.dataset.app || "";
  const prId = root.dataset.pr || "";
  const previewSrc = root.dataset.src || "";
  const forkHref = root.dataset.fork || "/_fabric/fork";

  const statusEl = el("span", { className: "ps-status", role: "status", "aria-live": "polite", text: "Initializing shadow draft…" });
  const badgeEl = el("span", { className: "ps-badge", text: "0 files" });
  const iframe = el("iframe", {
    className: "ps-frame",
    sandbox: "allow-scripts allow-forms",
    referrerpolicy: "no-referrer",
    title: `Sandboxed preview of ${appId} PR #${prId}`,
  });

  let store = null;
  let activePort = null;

  const refreshBadge = async () => {
    if (!store) return;
    const [files, kv] = await Promise.all([store.listFiles(), store.readKvAll()]);
    const kvCount = Object.keys(kv).length;
    badgeEl.textContent = `${files.length} file${files.length === 1 ? "" : "s"} · ${kvCount} kv`;
  };

  const handleRpc = async (op, args = {}) => {
    if (!store) throw new Error("Shadow store not ready.");
    if (op === "fs.list") return store.listFiles();
    if (op === "fs.read") {
      const p = sanitizeDraftPath(args.path);
      if (!p) throw new Error("Invalid draft file path.");
      return store.readFile(p);
    }
    if (op === "fs.write") {
      const p = sanitizeDraftPath(args.path);
      if (!p || p === KV_FILENAME) throw new Error("Invalid draft file path.");
      await store.writeFile(p, String(args.content ?? ""));
      await refreshBadge();
      return { ok: true, path: p };
    }
    if (op === "fs.remove") {
      const p = sanitizeDraftPath(args.path);
      if (!p) throw new Error("Invalid draft file path.");
      const removed = await store.removeFile(p);
      await refreshBadge();
      return { ok: true, removed };
    }
    if (op === "kv.list") {
      const kv = await store.readKvAll();
      return Object.keys(kv).sort();
    }
    if (op === "kv.get") {
      const kv = await store.readKvAll();
      const k = String(args.key ?? "");
      return Object.hasOwn(kv, k) ? kv[k] : null;
    }
    if (op === "kv.put") {
      const k = String(args.key ?? "");
      if (!k || k.length > 200) throw new Error("Invalid KV key.");
      const kv = await store.readKvAll();
      kv[k] = String(args.value ?? "");
      await store.writeKvAll(kv);
      await refreshBadge();
      return { ok: true };
    }
    if (op === "kv.delete") {
      const k = String(args.key ?? "");
      const kv = await store.readKvAll();
      delete kv[k];
      await store.writeKvAll(kv);
      await refreshBadge();
      return { ok: true };
    }
    throw new Error(`Unsupported preview storage operation: ${String(op)}`);
  };

  const attachPort = () => {
    if (!iframe.contentWindow) return;
    if (activePort) {
      activePort.close();
      activePort = null;
    }
    const ch = new MessageChannel();
    activePort = ch.port1;
    ch.port1.onmessage = async (ev) => {
      const msg = ev.data;
      if (!msg || typeof msg !== "object" || msg.id === undefined) return;
      try {
        const value = await handleRpc(msg.op, msg.args);
        ch.port1.postMessage({ id: msg.id, ok: true, value });
      } catch (err) {
        ch.port1.postMessage({
          id: msg.id,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    };
    ch.port1.start();
    iframe.contentWindow.postMessage(
      { type: "fabric:preview-port", appId, prId },
      "*",
      [ch.port2],
    );
  };

  window.addEventListener("message", (ev) => {
    if (ev.source !== iframe.contentWindow) return;
    if (ev.data?.type === "fabric:preview-ready") {
      attachPort();
    }
  });

  const reloadPreview = () => {
    iframe.src = previewSrc;
  };

  const copyBtn = el("button", {
    type: "button",
    className: "ps-btn",
    text: "Copy live work into draft",
    onClick: async () => {
      if (!store) return;
      if (store.mode !== "opfs") {
        statusEl.textContent = "OPFS unavailable in this browser; using in-memory draft.";
        return;
      }
      if (!window.confirm(`Copy your current live OPFS files into the isolated PR #${prId} draft? Your live files will not be modified.`)) {
        return;
      }
      const n = await store.copyFromLive();
      await refreshBadge();
      statusEl.textContent = `Copied ${n} live file${n === 1 ? "" : "s"} into PR #${prId} draft.`;
      reloadPreview();
    },
  });

  const exportBtn = el("button", {
    type: "button",
    className: "ps-btn",
    text: "Export draft JSON",
    onClick: async () => {
      if (!store) return;
      const fileEntries = await store.listFiles();
      const files = {};
      for (const f of fileEntries) {
        files[f.path] = await store.readFile(f.path);
      }
      const kv = await store.readKvAll();
      const blob = new Blob(
        [JSON.stringify({ appId, prId, exportedAt: new Date().toISOString(), files, kv }, null, 2)],
        { type: "application/json" },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `fabric-draft-${appId}-pr-${prId}.json`;
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      statusEl.textContent = `Exported ${fileEntries.length} file${fileEntries.length === 1 ? "" : "s"} and ${Object.keys(kv).length} KV entries.`;
    },
  });

  const promoteBtn = el("button", {
    type: "button",
    className: "ps-btn ps-btn-warn",
    text: "Promote draft to live",
    onClick: async () => {
      if (!store || store.mode !== "opfs") {
        statusEl.textContent = "Promote requires OPFS storage.";
        return;
      }
      const files = await store.listFiles();
      if (files.length === 0) {
        statusEl.textContent = "Draft has no files to promote.";
        return;
      }
      const preview = files.slice(0, 12).map((f) => `- ${f.path}`).join("\n");
      const more = files.length > 12 ? `\n... and ${files.length - 12} more` : "";
      if (!window.confirm(`Write ${files.length} file(s) from PR #${prId} draft back into your live OPFS storage?\n\n${preview}${more}`)) {
        return;
      }
      const promoted = await store.promoteToLive();
      statusEl.textContent = `Promoted ${promoted.length} file${promoted.length === 1 ? "" : "s"} to live OPFS.`;
    },
  });

  const discardBtn = el("button", {
    type: "button",
    className: "ps-btn",
    text: "Discard draft",
    onClick: async () => {
      if (!store) return;
      if (!window.confirm(`Delete all shadow draft files for ${appId} PR #${prId}? Your live work is untouched.`)) {
        return;
      }
      await store.clearAll();
      await refreshBadge();
      statusEl.textContent = `Cleared PR #${prId} draft.`;
      reloadPreview();
    },
  });

  const reloadBtn = el("button", {
    type: "button",
    className: "ps-btn",
    text: "Reload preview",
    onClick: reloadPreview,
  });

  const forkLink = el("a", {
    className: "ps-btn ps-btn-primary",
    href: forkHref,
    text: "Fork to your account",
  });

  const toolbar = el(
    "header",
    { className: "ps-bar" },
    el("div", { className: "ps-title" }, el("strong", { text: `Sandboxed PR #${prId} · ${appId}` }), badgeEl),
    el("div", { className: "ps-actions" }, copyBtn, exportBtn, promoteBtn, discardBtn, reloadBtn, forkLink),
    statusEl,
  );

  root.replaceChildren(toolbar, iframe);

  (async () => {
    try {
      store = await createOpfsDraftStore(appId, prId);
    } catch {
      store = createMemoryStore();
    }
    await refreshBadge();
    statusEl.textContent =
      store.mode === "opfs"
        ? `Isolated OPFS shadow draft ready (${DRAFTS_TOP_DIR}/${appId}-pr-${prId}). Live data is untouched.`
        : "In-memory shadow draft ready (OPFS unavailable).";
    reloadPreview();
  })();
}

if (typeof document !== "undefined") {
  mountShell();
}
