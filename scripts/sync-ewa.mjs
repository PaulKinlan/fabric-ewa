// Copies the immutable built Extensible Web Apps platform runtime into public/
// and embeds the unbuilt source trees of 13 selected EWA apps into
// src/ewa-demos-seed.ts so Fabric's Boot SQLite Durable Object can serve,
// version, diff, PR, and trial every app independently.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const ewaRoot = path.resolve(root, "..", "ExtensibleWebApps");
const ewaDist = path.join(ewaRoot, "dist");
const ewaDemos = path.join(ewaRoot, "demos");

const PLATFORM_ENTRIES = ["platform", "assets", "elements", "std", "sw", "sw.js", "vendor", "404.html"];

const SELECTED_DEMOS = [
  "beats",
  "board",
  "trails",
  "contacts",
  "calendar",
  "invoice",
  "trip",
  "librarian",
  "security",
  "reading-list",
  "markdown-editor",
  "debugger",
  "survey",
];

function fail(msg) {
  console.error(`sync-ewa: ${msg}`);
  process.exit(1);
}

if (!fs.existsSync(path.join(ewaDist, "platform", "host.js"))) {
  fail(`ExtensibleWebApps/dist is not built at ${ewaDist}. Run 'npm run build' in ../ExtensibleWebApps first.`);
}

// 1. Copy immutable EWA platform assets into public/
const publicDir = path.join(root, "public");
for (const entry of PLATFORM_ENTRIES) {
  const src = path.join(ewaDist, entry);
  const dst = path.join(publicDir, entry);
  if (!fs.existsSync(src)) {
    fail(`Missing expected dist entry: ${src}`);
  }
  fs.rmSync(dst, { recursive: true, force: true });
  fs.cpSync(src, dst, { recursive: true });
}

function patchServiceWorker(swPath) {
  let src = fs.readFileSync(swPath, "utf8");
  const replaceExact = (label, target, replacement) => {
    if (!src.includes(target)) {
      fail(`patchServiceWorker: missing anchor for ${label} in ${swPath}`);
    }
    src = src.replace(target, replacement);
  };

  replaceExact(
    "fetch listener",
    `self.addEventListener("fetch", (event) => {\n  const url = new URL(event.request.url);\n  if (url.origin !== location.origin) return;`,
    `/** Fabric protocol, PR previews, API, and server-plugin endpoints must always bypass the Service Worker. */
function isFabricBypass(pathname) {
  return (
    pathname === "/_fabric" ||
    pathname.startsWith("/_fabric/") ||
    /\\/_fabric(\\/|$)/.test(pathname) ||
    /\\/_preview(\\/|$)/.test(pathname) ||
    pathname === "/api" ||
    pathname.startsWith("/api/") ||
    pathname === "/demos/survey/answer" ||
    pathname.startsWith("/demos/survey/answer/")
  );
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== location.origin) return;
  if (isFabricBypass(url.pathname)) return;`,
  );

  replaceExact(
    "sw:screen bypass",
    `    const port = event.ports[0];`,
    `    const port = event.ports[0];\n    if (isFabricBypass(url.pathname)) return port.postMessage(false);`,
  );

  replaceExact(
    "sw:warm filter",
    `  const asked = event.data.urls.filter((u) => typeof u === "string" && new URL(u, location.href).origin === location.origin).slice(0, 200);`,
    `  const asked = event.data.urls.filter((u) => {\n    if (typeof u !== "string") return false;\n    const target = new URL(u, location.href);\n    return target.origin === location.origin && !isFabricBypass(target.pathname);\n  }).slice(0, 200);`,
  );

  replaceExact(
    "cache version bump",
    `const CACHE = "platform-v1";`,
    `const CACHE = "platform-v2";`,
  );

  replaceExact(
    "activate cache cleanup",
    `self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));`,
    `self.addEventListener("activate", (event) => event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())));`,
  );

  replaceExact(
    "cacheFirst policy",
    `  return !path.startsWith("/s/") && !path.startsWith("/auth/");`,
    `  return path.startsWith("/assets/") || path.startsWith("/platform/") || path.startsWith("/std/") || path.startsWith("/elements/") || path.startsWith("/vendor/");`,
  );

  fs.writeFileSync(swPath, src, "utf8");
}

patchServiceWorker(path.join(publicDir, "sw.js"));

// 2. Write public/_headers preserving EWA's plugin Worker CSP and Trusted Types
const headersContent = `# Plugin workers: no network unless the plugin has the \`network\` permission.
/assets/runtime-*
  Content-Security-Policy: default-src 'none'; script-src 'self' blob:; worker-src 'none'; connect-src 'none'

/assets/net-runtime-*
  Content-Security-Policy: default-src 'none'; script-src 'self' blob:; worker-src 'none'; connect-src 'self' https: wss:

# Workbench plugin worker: no network, and no scripts other than the plugin source it is given.
/plugin-worker.js
  Content-Security-Policy: default-src 'none'; script-src blob:; worker-src 'none'; connect-src 'none'
  Cache-Control: no-cache

/assets/*
  Cache-Control: public, max-age=31536000, immutable
  Access-Control-Allow-Origin: *

/elements/*
  Access-Control-Allow-Origin: *

/platform/*
  Access-Control-Allow-Origin: *

/std/*
  Access-Control-Allow-Origin: *

/vendor/*
  Access-Control-Allow-Origin: *

/sw.js
  Cache-Control: no-cache

/sw/*
  Cache-Control: no-cache

/ewa-host.js
  Cache-Control: no-cache

/ui-state.js
  Cache-Control: no-cache

/passkey-auth.js
  Cache-Control: no-cache

/fabric-embed.js
  Cache-Control: no-cache

/preview-shell.js
  Cache-Control: no-cache

/preview-bridge.js
  Cache-Control: no-cache
  Access-Control-Allow-Origin: *

/preview-worker.js
  Cache-Control: no-cache
  Access-Control-Allow-Origin: *

/styles.css
  Cache-Control: no-cache
  Access-Control-Allow-Origin: *

/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
`;
fs.writeFileSync(path.join(publicDir, "_headers"), headersContent, "utf8");

// 3. Read all text source files from the 13 selected demos
function walkFiles(baseDir, currentDir = baseDir, out = {}) {
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(baseDir, full, out);
    } else if (entry.isFile()) {
      const rel = path.relative(baseDir, full).split(path.sep).join("/");
      out[rel] = fs.readFileSync(full, "utf8");
    }
  }
  return out;
}

const demosSeed = {};
const demosMeta = {};

function extractMeta(html, name) {
  const re = new RegExp(`<meta\\s+name=["']${name}["']\\s+content=["']([^"']*)["']`, "i");
  return html.match(re)?.[1] ?? "";
}

let totalFiles = 0;
let totalBytes = 0;

for (const slug of SELECTED_DEMOS) {
  const dir = path.join(ewaDemos, slug);
  if (!fs.existsSync(path.join(dir, "app.html"))) {
    fail(`Missing ${slug}/app.html in ${ewaDemos}`);
  }
  const files = walkFiles(dir);
  const sorted = Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
  demosSeed[slug] = sorted;

  const appHtml = sorted["app.html"] ?? "";
  const title = appHtml.match(/<title>([^<]*)<\/title>/i)?.[1]?.trim() ?? slug;
  const description = extractMeta(appHtml, "description");
  const hasServerPlugin = Object.entries(sorted).some(
    ([p, body]) => p.endsWith(".js") && /runs\s*:\s*["']server["']/.test(body),
  );
  demosMeta[slug] = { title, description, hasServerPlugin };

  const fileEntries = Object.values(sorted);
  totalFiles += fileEntries.length;
  totalBytes += fileEntries.reduce((sum, body) => sum + Buffer.byteLength(body, "utf8"), 0);
}

const generated = `// AUTO-GENERATED by scripts/sync-ewa.mjs from ../ExtensibleWebApps/demos/.
// Do not edit by hand; re-run \`npm run sync:ewa\` after updating ExtensibleWebApps.

export interface EwaDemoMeta {
  title: string;
  description: string;
  hasServerPlugin: boolean;
}

export const EWA_DEMO_NAMES: readonly string[] = ${JSON.stringify(SELECTED_DEMOS, null, 2)} as const;

export const EWA_DEMO_META: Record<string, EwaDemoMeta> = ${JSON.stringify(demosMeta, null, 2)};

export const EWA_DEMOS_SEED: Record<string, Record<string, string>> = ${JSON.stringify(demosSeed, null, 2)};
`;

fs.writeFileSync(path.join(root, "src", "ewa-demos-seed.ts"), generated, "utf8");
console.log(
  `sync-ewa: copied ${PLATFORM_ENTRIES.length} platform entries to public/ and generated src/ewa-demos-seed.ts (${SELECTED_DEMOS.length} demos, ${totalFiles} files, ${(totalBytes / 1024).toFixed(1)} KiB)`,
);
