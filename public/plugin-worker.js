// Runs one workbench plugin inside a Web Worker.
//
// This file is served with its own Content-Security-Policy (see public/_headers), which sets
// `connect-src 'none'`. A worker started from a blob: URL would inherit the page's policy
// instead, and the plugin could then call fetch() with the visitor's session cookie. The only
// way out of this worker is a message to public/ewa-host.js, which checks the plugin's
// permissions.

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
    },
  },
  items: {
    list() { return __call("items", "list"); },
    add(item) { return __call("items", "add", item); },
    toggle(id, done) { return __call("items", "toggle", { id, done }); },
    remove(id) { return __call("items", "remove", { id }); },
  },
  theme: {
    set(tokens) { return __call("theme", "set", tokens); },
  },
  on(event, fn) {
    if (!__handlers.has(event)) __handlers.set(event, []);
    __handlers.get(event).push(fn);
  },
  emit(event, payload) {
    self.postMessage({ type: "emit", event, payload });
  },
};

// The page sends the plugin source once. It is loaded from a blob: URL, which is the only
// script source the policy allows.
function __start(source) {
  const runnable = source
    .replace(/export\s+const\s+manifest\s*=/, "const manifest =")
    .replace(/export\s+default\s+/, "const __pluginMain = ");
  const url = URL.createObjectURL(
    new Blob([`${runnable}\nif (typeof __pluginMain === "function") __pluginMain(__ctx);\n`], { type: "text/javascript" }),
  );
  try {
    importScripts(url);
  } catch (err) {
    self.postMessage({ type: "error", error: String(err) });
  } finally {
    URL.revokeObjectURL(url);
  }
}

let __started = false;

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === "start" && !__started) {
    __started = true;
    __start(String(msg.source));
    return;
  }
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
  }
};
