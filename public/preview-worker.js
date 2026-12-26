// Runs first in every worker of a sandboxed pull request preview. preview-bridge.js starts them.
//
// The worker comes from a blob: URL with an opaque origin, so its location is not the site's and
// it has no storage. This sets the location that the real script expects, and stands in for the
// private file system with one that keeps files in the preview's draft.
const base = new URL(new URL(import.meta.url).searchParams.get("for"));

Object.defineProperty(self, "location", { configurable: true, value: base });

const nativeFetch = self.fetch.bind(self);
self.fetch = (input, init) => nativeFetch(input instanceof Request ? input : new URL(input, base), init);

// On the live site, _headers gives a plugin worker without the `network` permission a policy that
// blocks every connection. A blob worker gets the page's policy instead, so take the APIs away and
// let such a plugin fail here as it would there. The page's policy is what contains the code: it
// allows connections to this site only.
if (base.pathname.startsWith("/assets/runtime-")) {
  const refuse = async () => {
    throw new TypeError("This plugin does not have the network permission.");
  };
  Object.defineProperty(self, "fetch", { value: refuse });
  for (const name of ["XMLHttpRequest", "WebSocket", "EventSource", "WebTransport"]) {
    Object.defineProperty(self, name, { value: undefined });
  }
}

// Both throw or fail in an opaque origin. The platform checks whether they exist.
for (const name of ["caches", "BroadcastChannel"]) {
  Object.defineProperty(self, name, { configurable: true, value: undefined });
}

let connect;
const connected = new Promise((resolve) => (connect = resolve));
const pending = new Map();
let nextId = 1;

self.addEventListener("message", (event) => {
  if (event.data?.type !== "fabric:preview-storage") return;
  event.stopImmediatePropagation();
  const port = event.ports[0];
  port.onmessage = ({ data }) => {
    const { resolve, reject } = pending.get(data.id);
    pending.delete(data.id);
    if (data.ok) resolve(data.value);
    else reject(new Error(data.error));
  };
  connect(port);
});

async function call(op, args) {
  const port = await connected;
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    port.postMessage({ id, op, args });
  });
}

// The draft holds text only, so a binary file is refused, not damaged.
const asText = async (data) =>
  typeof data === "string"
    ? data
    : new TextDecoder("utf-8", { fatal: true }).decode(await new Blob([data]).arrayBuffer());

function fileHandle(path, name) {
  return {
    kind: "file",
    name,
    async getFile() {
      const content = await call("fs.read", { path });
      if (content === null) throw new DOMException(`${path} was not found`, "NotFoundError");
      return new File([content], name);
    },
    async createWritable() {
      let content = "";
      return {
        write: async (data) => void (content += await asText(data)),
        close: () => call("fs.write", { path, content }),
      };
    },
  };
}

// Directories exist only as part of a file's path, so opening one never fails.
function directoryHandle(prefix, name) {
  return {
    kind: "directory",
    name,
    getDirectoryHandle: async (child) => directoryHandle(`${prefix}${child}/`, child),
    getFileHandle: async (child) => fileHandle(`${prefix}${child}`, child),
    removeEntry: (child) => call("fs.remove", { path: `${prefix}${child}` }),
    async *entries() {
      const seen = new Set();
      for (const { path } of await call("fs.list", {})) {
        if (!path.startsWith(prefix)) continue;
        const [child, ...rest] = path.slice(prefix.length).split("/");
        if (seen.has(child)) continue;
        seen.add(child);
        yield [child, rest.length ? directoryHandle(`${prefix}${child}/`, child) : fileHandle(path, child)];
      }
    },
  };
}

Object.defineProperty(navigator, "storage", {
  configurable: true,
  value: {
    getDirectory: async () => directoryHandle("", ""),
    estimate: async () => ({ usage: 0, quota: 4 * 1024 * 1024 }),
    persist: async () => false,
    persisted: async () => false,
  },
});
