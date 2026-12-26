// Sandboxed iframe bridge for Pattern 1 (Host-Brokered Shadow Storage).
// Runs synchronously inside the opaque-origin PR preview iframe before app
// modules load. Talks exclusively to window.parent over a transferred
// MessageChannel port — zero ambient access to live cookies, storage, or OPFS.
(function () {
  "use strict";

  let port = null;
  let nextId = 1;
  const pending = new Map();
  const queue = [];
  const memFiles = new Map();
  const memKv = new Map();
  let useMemoryFallback = false;
  let resolveReady;
  const ready = new Promise((r) => {
    resolveReady = r;
  });

  function sendOverPort(op, args) {
    return new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      port.postMessage({ id, op, args });
    });
  }

  function flushQueue() {
    while (queue.length > 0 && port) {
      const item = queue.shift();
      sendOverPort(item.op, item.args).then(item.resolve, item.reject);
    }
  }

  function rpcMemory(op, args) {
    const a = args || {};
    if (op === "fs.list") {
      return Promise.resolve(
        [...memFiles.entries()].map(([path, body]) => ({ path, size: body.length })),
      );
    }
    if (op === "fs.read") {
      return Promise.resolve(memFiles.has(a.path) ? memFiles.get(a.path) : null);
    }
    if (op === "fs.write") {
      memFiles.set(String(a.path), String(a.content ?? ""));
      return Promise.resolve({ ok: true, path: String(a.path) });
    }
    if (op === "fs.remove") {
      return Promise.resolve({ ok: true, removed: memFiles.delete(String(a.path)) });
    }
    if (op === "kv.list") return Promise.resolve([...memKv.keys()].sort());
    if (op === "kv.get") return Promise.resolve(memKv.has(a.key) ? memKv.get(a.key) : null);
    if (op === "kv.put") {
      memKv.set(String(a.key), String(a.value ?? ""));
      return Promise.resolve({ ok: true });
    }
    if (op === "kv.delete") {
      memKv.delete(String(a.key));
      return Promise.resolve({ ok: true });
    }
    return Promise.reject(new Error("Unsupported storage op: " + op));
  }

  function rpc(op, args) {
    if (port) return sendOverPort(op, args);
    if (useMemoryFallback) return rpcMemory(op, args);
    return new Promise((resolve, reject) => {
      queue.push({ op, args, resolve, reject });
    });
  }

  window.addEventListener("message", (ev) => {
    if (ev.source !== window.parent) return;
    if (!ev.data || ev.data.type !== "fabric:preview-port") return;
    if (!ev.ports || !ev.ports[0]) return;
    port = ev.ports[0];
    port.onmessage = (pev) => {
      const msg = pev.data || {};
      const entry = pending.get(msg.id);
      if (!entry) return;
      pending.delete(msg.id);
      if (msg.ok) entry.resolve(msg.value);
      else entry.reject(new Error(msg.error || "Shadow storage error"));
    };
    port.start();
    useMemoryFallback = false;
    resolveReady(true);
    flushQueue();
  });

  if (window.parent && window.parent !== window) {
    try {
      window.parent.postMessage({ type: "fabric:preview-ready" }, "*");
    } catch {}
    setTimeout(() => {
      if (!port) {
        useMemoryFallback = true;
        resolveReady(false);
        while (queue.length > 0) {
          const item = queue.shift();
          rpcMemory(item.op, item.args).then(item.resolve, item.reject);
        }
      }
    }, 1500);
  } else {
    useMemoryFallback = true;
    resolveReady(false);
  }

  const storageApi = {
    ready,
    fs: {
      list: () => rpc("fs.list", {}),
      read: (path) => rpc("fs.read", { path }),
      write: (path, content) => rpc("fs.write", { path, content }),
      remove: (path) => rpc("fs.remove", { path }),
    },
    kv: {
      list: () => rpc("kv.list", {}),
      get: (key) => rpc("kv.get", { key }),
      put: (key, value) => rpc("kv.put", { key, value }),
      delete: (key) => rpc("kv.delete", { key }),
    },
  };
  window.fabricPreviewStorage = storageApi;

  // Opaque-origin sandbox shim for navigator.locks so EWA's host.js can boot
  // cleanly without stalling on SecurityError.
  const localLocks = new Map();
  const shimLockRequest = (...args) => {
    const name = String(args[0] || "default");
    const cb = typeof args[1] === "function" ? args[1] : args[2];
    const prev = localLocks.get(name) || Promise.resolve();
    const run = prev.then(
      () => (typeof cb === "function" ? cb({ name, mode: "exclusive" }) : undefined),
      () => (typeof cb === "function" ? cb({ name, mode: "exclusive" }) : undefined),
    );
    localLocks.set(name, run.then(() => undefined, () => undefined));
    return run;
  };
  try {
    if (!navigator.locks || typeof navigator.locks.request !== "function") {
      Object.defineProperty(navigator, "locks", {
        configurable: true,
        value: { request: shimLockRequest, query: async () => ({ held: [], pending: [] }) },
      });
    } else {
      const origRequest = navigator.locks.request.bind(navigator.locks);
      navigator.locks.request = (...args) => {
        try {
          return Promise.resolve(origRequest(...args)).catch((err) => {
            if (err && err.name === "SecurityError") return shimLockRequest(...args);
            throw err;
          });
        } catch (err) {
          if (err && err.name === "SecurityError") return shimLockRequest(...args);
          return Promise.reject(err);
        }
      };
    }
  } catch {}

  // An opaque origin cannot use a shared worker, or load a worker straight from this site. The
  // page's policy does allow blob: workers, so start each one from a blob that imports
  // preview-worker.js and then the real script. The platform uses a dedicated worker when SharedWorker is
  // missing. A blob worker inherits this page's policy and its opaque origin.
  if (window.origin === "null") {
    const NativeWorker = window.Worker;
    const site = new URL(document.currentScript.src).origin;
    try {
      delete window.SharedWorker;
    } catch {}
    // Reading navigator.serviceWorker throws here, which would stop the platform's script.
    Object.defineProperty(navigator, "serviceWorker", {
      configurable: true,
      value: Object.assign(new EventTarget(), {
        controller: null,
        ready: new Promise(() => {}),
        register: async () => {
          throw new DOMException("A sandboxed preview has no service worker.", "SecurityError");
        },
        getRegistration: async () => undefined,
        getRegistrations: async () => [],
      }),
    });
    window.Worker = class extends NativeWorker {
      constructor(url, options) {
        const target = new URL(url, document.baseURI);
        if (target.origin !== site || target.protocol === "blob:" || options?.type !== "module") {
          super(url, options);
          return;
        }
        const first = `${site}/preview-worker.js?for=${encodeURIComponent(target.href)}`;
        // Chrome does not start a module worker from an opaque origin's blob, so this is a classic
        // worker that imports the module. It holds messages until the module can receive them.
        const source = `const held = [];
const hold = (event) => { event.stopImmediatePropagation(); held.push(event); };
addEventListener("message", hold);
import(${JSON.stringify(first)}).then(() => import(${JSON.stringify(target.href)})).then(() => {
  removeEventListener("message", hold);
  for (const { data, ports } of held) dispatchEvent(new MessageEvent("message", { data, ports }));
}, (error) => setTimeout(() => { throw error; }));`;
        super(URL.createObjectURL(new Blob([source], { type: "text/javascript" })), { ...options, type: "classic" });
        // Only the platform's own worker opens storage. Plugin workers get none.
        if (!/^kernel(:|$)/.test(options.name ?? "")) return;
        const { port1, port2 } = new MessageChannel();
        port1.onmessage = ({ data }) =>
          rpc(data.op, data.args).then(
            (value) => port1.postMessage({ id: data.id, ok: true, value }),
            (err) => port1.postMessage({ id: data.id, error: String(err?.message ?? err) }),
          );
        this.postMessage({ type: "fabric:preview-storage" }, [port2]);
      }
    };
  }

  // Best-effort Storage-compatible fallback when localStorage throws SecurityError
  // inside an opaque origin; mirrors writes asynchronously to shadow KV.
  try {
    void window.localStorage.length;
  } catch {
    const data = new Map();
    const shim = {
      get length() {
        return data.size;
      },
      key(i) {
        return [...data.keys()][i] ?? null;
      },
      getItem(k) {
        const key = String(k);
        return data.has(key) ? data.get(key) : null;
      },
      setItem(k, v) {
        const key = String(k);
        const val = String(v);
        data.set(key, val);
        rpc("kv.put", { key: `ls:${key}`, value: val }).catch(() => {});
      },
      removeItem(k) {
        const key = String(k);
        data.delete(key);
        rpc("kv.delete", { key: `ls:${key}` }).catch(() => {});
      },
      clear() {
        for (const key of data.keys()) {
          rpc("kv.delete", { key: `ls:${key}` }).catch(() => {});
        }
        data.clear();
      },
    };
    try {
      Object.defineProperty(window, "localStorage", { configurable: true, value: shim });
    } catch {}
  }
})();
