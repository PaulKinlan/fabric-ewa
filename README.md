# fabric-ewa

A clean-room hybrid runtime combining Steve Krouse's [Fabric](https://stevekrouse.com/fabric) (content-addressed server versioning, Cloudflare Dynamic Workers, SQLite Durable Object facets, HTTP federation, unauthenticated PRs, owner MCP) with Paul Kinlan's [Extensible Web Apps](https://extensibleweb.app/) (capability-gated browser Web Worker plugins, slots/places, review cards, and `.agent.md` agents).

- **Live deployment:** https://fabric-ewa.kinlan-test.workers.dev
- **Lab write-up:** https://aifoc.us/labs/malleable-software/fabric-ewa-runtime/
- **Companion protocol inspector:** https://github.com/PaulKinlan/fabric-protocol-lab
- **Run your own copy:** [Deploy to Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/PaulKinlan/fabric-ewa)

## Architecture

The runtime keeps **control plane**, **versioned app logic**, and **app data** strictly separated so unmerged pull requests and untrusted edits cannot mutate core state or leak live data.

```mermaid
flowchart TD
  subgraph Client["Browser"]
    Shell["Trusted Host Shell<br/>/demos/&lt;app&gt;/_preview/pr/&lt;id&gt;/shell<br/>(WORKBENCH_CSP, preview-shell.js)"]
    Iframe["Opaque-Origin PR Iframe<br/>sandbox='allow-scripts allow-forms'<br/>(preview-bridge.js, origin: null)"]
    LiveOPFS["Live OPFS / IndexedDB"]
    DraftOPFS["Shadow OPFS Draft<br/>fabric-pr-drafts/&lt;app&gt;-pr-&lt;id&gt;/"]
    Shell -->|"MessageChannel (fs.*, kv.*)"| Iframe
    Shell --> DraftOPFS
    Shell -.->|"Explicit human click only:<br/>Copy / Promote"| LiveOPFS
  end

  subgraph Edge["Cloudflare Worker (src/worker.ts)"]
    Router["HTTP + Fabric Router<br/>(Passkey / ADMIN_TOKEN auth)"]
    Static["Read-only Static Runtime<br/>/platform, /assets, /std, /elements<br/>(CORS: *)"]
  end

  subgraph DO["Boot SQLite Durable Object (src/boot.ts)"]
    Control["Control Plane SQLite<br/>versions, pull_requests, users, passkeys,<br/>sessions, inbox_threads, rate_limits,<br/>faults:&lt;codeKey&gt; KV"]
    LiveFacet["Live Dynamic Worker Facet<br/>env.LOADER (no_nodejs_compat,<br/>env: {}, globalOutbound: null,<br/>cpuMs: 50, subRequests: 10)"]
    PreviewFacet["Ephemeral Trial / PR Facet<br/>Fresh seeded SQLite (no live clone)<br/>cpuMs: 25, subRequests: 5<br/>2.5s timeout + 3-strike breaker"]
    Control -->|"loads codeKey"| LiveFacet
    Control -->|"owner-only preview/trial"| PreviewFacet
  end

  Router --> Control
  Router --> Static
```

### Three-layer separation

1. **Control plane (`Boot` SQLite Durable Object)** — Stores `versions`, `pull_requests`, `users`, `passkeys`, `sessions`, `inbox_threads`, `rate_limits`, and per-revision fault counters (`ctx.storage.kv`). App code never receives bindings to `Boot` or any external service.
2. **Versioned app logic (SHA-256 trees)** — Holds both the `workbench` app (`server/app.js`, `client/app.html`, `client/plugins/*.js`, `agents/curator.agent.md`) and 13 synced Extensible Web Apps demos (including `demos/survey/collect.js`, which runs `runs: "server"` straight out of the version tree).
3. **Isolated app data** — On the server, each Dynamic Worker runs inside its own Durable Object facet with a separate SQLite database (`collections`, `kv_store`, `email_outbox`). Public data exports only expose what `GET /_share` returns. On the client, live demos use normal origin OPFS/IndexedDB, while PR previews stay isolated in shadow storage.

### Dynamic Worker containment

Both `loadWorkbenchAppClass()` and `loadEwaServerPluginClass()` in [src/boot.ts](src/boot.ts) isolate every loaded module with:

- `compatibilityFlags: ["no_nodejs_compat", "no_nodejs_compat_v2"]`, `env: {}`, and `globalOutbound: null` (zero ambient network or binding access).
- **Hard CPU and subrequest limits** enforced by `workerd`:
  - Live app and live server plugins: `limits: { cpuMs: 50, subRequests: 10 }`
  - Untrusted trials and PR previews: `limits: { cpuMs: 25, subRequests: 5 }`
- **Parent-side wall-clock deadlines** (`fetchFacetWithTimeout`): `4s` for live requests and `2.5s` for trials/PR previews. Exceeding the deadline calls `this.facets.abort(...)` so async loops (`await new Promise(...)`) cannot hang requests, returning `504` (timeout) or `503`/`422` (limit/runtime error).
- **PR preview rate limit & circuit breaker:** `forwardToPrPreviewServerPlugin()` is capped at `30` requests/hour per sender prefix (`429`) and records consecutive CPU/timeout/boot faults per `codeKey` in DO KV (`faults:<codeKey>`). After `3` consecutive faults, that revision is disabled (`422`) without spawning an isolate.

### Sandboxed PR previews & Pattern 1 shadow storage

Serving unmerged client-side PR HTML/JS on your main origin lets malicious code access session cookies, `localStorage`/OPFS, or run crypto miners against visitors. To close that boundary without forcing users to lose their current work across reloads:

- **Opaque-origin preview iframe (`/demos/<app>/_preview/pr/<id>/`):** Every file in the pull request, not only `app.html`, is served with `Content-Security-Policy: sandbox allow-scripts allow-forms; ...; form-action 'none'`, `Referrer-Policy: no-referrer`, and origin-locked `connect-src`. It runs in an opaque origin (`null`) with zero access to cookies, passkey sessions, live storage, or external hosts. Cross-demo `../` paths are rewritten to live sibling paths, `/preview-bridge.js` is injected synchronously into `<head>`, and `/fabric-embed.js` is omitted in preview mode.
- **Trusted host preview shell (`/demos/<app>/_preview/pr/<id>/shell`):** Runs on the main origin under `WORKBENCH_CSP` ([public/preview-shell.js](public/preview-shell.js)) and frames the sandboxed PR. It owns a dedicated OPFS shadow directory (`fabric-pr-drafts/<appId>-pr-<prId>/`) and brokers scoped `fs.*` and `kv.*` RPCs over a transferred `MessageChannel` (`ev.source === iframe.contentWindow`, strict `sanitizeDraftPath()`, `512 KB`/file, `4 MB`/draft).
- **Opaque-origin compatibility shims ([public/preview-bridge.js](public/preview-bridge.js)):** Exposes `window.fabricPreviewStorage`, shims `navigator.locks.request` when blocked by `SecurityError` so EWA's `host.js` boots cleanly, and provides a shadow-KV-backed fallback if `window.localStorage` throws `SecurityError`.
- **Human-only powerbox controls (outside the iframe):**
  - **Copy live work into draft** — Clones live OPFS files (excluding `fabric-pr-drafts/`) into the shadow draft after confirmation; live data is untouched.
  - **Export draft JSON** — Downloads a portable JSON snapshot of draft files and KV entries.
  - **Promote draft to live** — Shows the file list and writes back to live OPFS only after explicit human confirmation.
  - **Discard draft** — Wipes the PR's shadow directory and reloads the preview.
  - **Fork to your account** — Links to `/demos/<app>/_fabric/fork`.
- **Server-side PR previews & trials:** `GET/POST /demos/survey/_preview/pr/<id>/answer` and Dynamic Worker trials inside `POST <prefix>/pull-requests/:id/trial` require owner authentication (`403` with `forkUrl` for non-owners). Even for owners, `forwardToPrPreviewServerPlugin()` and `trialPullRequest()` run against a **fresh seeded facet** rather than cloning live facet data; `facets.clone()` is reserved for owner pre-merge/publish checks inside `publishVersion()` and `mergePullRequest()`.

## Forking into your own Cloudflare account

- **Option A — 1-click Deploy to Cloudflare:** Use the [Deploy to Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/PaulKinlan/fabric-ewa) button (also on `/_fabric/fork`). Forks `PaulKinlan/fabric-ewa` into your GitHub and provisions your own Worker, `Boot` Durable Object, and `LOADER` binding.
- **Option B — One-command CLI / agent fork (no GitHub required):**
  ```sh
  curl -sSL https://fabric-ewa.kinlan-test.workers.dev/_fabric/fork.mjs -o fork.mjs
  node fork.mjs --app=beats --dir=./fabric-fork-beats
  cd fabric-fork-beats && npx wrangler deploy
  ```
  `GET /_fabric/fork` (and `/demos/<app>/_fabric/fork`) also negotiates `Accept: text/markdown` and `Accept: text/plain` for coding agents.

## Endpoints

The same `/_fabric/*` surface is mounted at root (`workbench`) and per demo (`/demos/<app>/_fabric/*`).

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/` & `/demos/<app>/` | `GET` | Public | Live app (workbench + Customize drawer + Fabric Inspector, or EWA demo) |
| `/app/manifest` | `GET` | Public | Live workbench version, linked plugins with parsed manifests, sample user plugins |
| `/app/plugins/:name` | `GET` | Public | Serves versioned `client/plugins/<name>` as `text/javascript` |
| `/api/items` & `/api/items/:id` | `GET/POST/PATCH/DELETE` | Public | Proxied into the live workbench Dynamic Worker SQLite facet |
| `/demos/survey/answer` | `GET/POST` | Public | Live `runs: "server"` plugin (`collect.js`) executing inside a Dynamic Worker facet |
| `/demos/<app>/_preview/pr/<id>/shell` | `GET` | Public | Trusted host preview shell with Pattern 1 OPFS shadow storage and powerbox controls |
| `/demos/<app>/_preview/pr/<id>/` | `GET` | Public | Opaque-origin sandboxed PR preview (`sandbox allow-scripts allow-forms`, no `allow-same-origin`) |
| `/demos/survey/_preview/pr/<id>/answer` | `GET/POST` | Owner | Runs patched `collect.js` inside a fresh ephemeral Dynamic Worker facet (`403` + `forkUrl` if unauthenticated) |
| `/_fabric` | `GET` | Public | Negotiated manifest (`text/plain` or `Accept: application/json`) |
| `/_fabric/versions` | `GET` | Public | Version history metadata |
| `/_fabric/source/:id` & `/_fabric/source/:id/<path>` | `GET` | Public | SHA-256 file map and `text/plain; nosniff` file contents |
| `/_fabric/data/:id` | `GET` | Public | Explicit public snapshot from `GET /_share` |
| `/_fabric/fork` | `GET` | Public | Fork guide (HTML, `text/markdown`, or `text/plain`) with Deploy to Cloudflare + CLI instructions |
| `/_fabric/fork.mjs` | `GET` | Public | Zero-dependency Node 20+ fork helper writing a deployable Cloudflare Workers project |
| `/_fabric/pull-requests` | `GET/POST` | Public | Queue prose or JSON `{ note, base, changes }` PRs (never executed live) |
| `/_fabric/pull-requests/:id/trial` | `POST` | Public (static) / Owner (Dynamic Worker) | Static checks for everyone; Dynamic Worker server trials require owner auth |
| `/_fabric/pull-requests/:id/merge` | `POST` | Owner | Merges PR onto live head after pre-publish checks. Returns `409` if it would overwrite files changed since its base version |
| `/_fabric/inbox` & `/_fabric/inbox/:conversation` | `POST/GET` | Public | Grounded plain-text Q&A thread (Workers AI backed by live files) |
| `/_fabric/auth/*` | `GET/POST/PUT/DELETE` | Public / Session / Owner | Passkey registration/sign-in, profile, passkey management, and user role administration |
| `/_fabric/source` | `POST` | Owner | Trial-run and publish a new version immediately |
| `/_fabric/undo` | `POST` | Owner | Reverses one published version on top of current head, keeping later versions. Returns `409` if a later version changed the same files |
| `/_fabric/mcp` | `POST` | Owner | JSON-RPC MCP server (`list_apps`, `history`, `read`, `trial_pr`, `merge_pr`, `publish`, `undo`) |

## Authentication & owner model

- **WebAuthn Passkeys (`@simplewebauthn/server`):** Users can create accounts and sign in with passkeys under `/_fabric/auth/*`. When no owner account exists and `ADMIN_TOKEN` is unset, the first registered passkey claims the `owner` role. Owners can manage user roles (`member` / `owner`).
- **`ADMIN_TOKEN` Bearer fallback:** For headless scripts or CI, set:
  ```sh
  npx wrangler secret put ADMIN_TOKEN
  ```
  Then pass `Authorization: Bearer <token>`.
- **Local dev (`localhost` / `127.0.0.1`):** Owner routes work immediately before any owner passkey account exists or `ADMIN_TOKEN` is set.

## Local development & verification

```sh
npm install
npm run check   # tsc --noEmit && node --test tests/*.test.mjs && npx wrangler deploy --dry-run
npm run dev     # local Wrangler dev server
npm run deploy  # deploy to Cloudflare Workers
```

## Deployment

Cloudflare Workers Builds is connected to this repository. Every push to `main` runs `npx wrangler deploy` and updates the [live deployment](https://fabric-ewa.kinlan-test.workers.dev). Tests do not run as part of that build, so run `npm run check` before merging.

Pushes to other branches run `npx wrangler preview`, which creates a separate preview with its own empty storage and without Workers AI.

## License

[Apache License 2.0](LICENSE).
