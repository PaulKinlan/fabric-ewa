# fabric-ewa

A clean-room hybrid runtime exploring the intersection of Steve Krouse's [Fabric](https://stevekrouse.com/fabric) (server-first versioning, Dynamic Workers, cloned SQLite facets, HTTP federation, unauthenticated PRs, owner MCP) and Paul Kinlan's [Extensible Web Apps](https://extensibleweb.app/) (client-first capability-gated Web Worker plugins, slots/places, review cards, and `.agent.md` agents).

- **Live deployment:** https://fabric-ewa.kinlan-test.workers.dev
- **Lab write-up:** https://aifoc.us/labs/malleable-software/fabric-ewa-runtime/
- **Companion protocol inspector:** https://github.com/PaulKinlan/fabric-protocol-lab

## Architecture

One content-addressed version tree inside a `Boot` SQLite Durable Object holds **both** layers:

- `server/app.js` — Runs on the server inside a Cloudflare Dynamic Worker (`env.LOADER`) bound to an isolated SQLite facet (`ctx.facets`). Candidate PRs can be trialed inside a **cloned ephemeral facet** against copied live data before publishing.
- `client/app.html` & `client/plugins/*.js` — Run in the browser inside isolated Web Workers managed by a small host kernel (`public/ewa-host.js` + `public/plugin-runtime.js`). Plugins declare `manifest` capabilities (`ui`, `items:read`, `items:write`, `theme`), slots or CSS-selector `places`, and render safe declarative node trees (zero raw HTML string sinks).
- `agents/curator.agent.md` — Declarative Markdown agent manifest describing permissions and budgets over the same repository.

Visitors can install local user plugins or write new ones inside **Customize** (gated behind a Manifest Review Card), then click **Promote to Fabric PR** to submit the new plugin directly to `POST /_fabric/pull-requests` as a real JSON patch against the live version tree.

## Endpoints

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/` | `GET` | Public | Live app + Customize drawer + Fabric Inspector |
| `/app/manifest` | `GET` | Public | Live version id, linked plugins with parsed manifests, sample user plugins |
| `/app/plugins/:name` | `GET` | Public | Serves versioned `client/plugins/<name>` as `text/javascript` |
| `/api/items` & `/api/items/:id` | `GET/POST/PATCH/DELETE` | Public | Proxied directly into the live Dynamic Worker `App` SQLite facet |
| `/_fabric` | `GET` | Public | Negotiated manifest (`text/plain` or `Accept: application/json`) |
| `/_fabric/versions` | `GET` | Public | Version history metadata |
| `/_fabric/source/:id` & `/_fabric/source/:id/<path>` | `GET` | Public | SHA-256 file map and `text/plain; nosniff` file contents |
| `/_fabric/data/:id` | `GET` | Public | Calls `GET /_share` inside the live Dynamic Worker facet |
| `/_fabric/pull-requests` | `GET/POST` | Public | Queue prose or JSON `{ note, base, changes }` PRs (never executed live) |
| `/_fabric/pull-requests/:id/trial` | `POST` | Public (rate-limited) | Runs the PR's patched `server/app.js` + plugins inside a cloned ephemeral Dynamic Worker facet |
| `/_fabric/inbox` & `/_fabric/inbox/:conversation` | `POST/GET` | Public | Deterministic plain-text agent Q&A thread grounded in live manifests & PRs |
| `/_fabric/fork` | `GET` | Public | Copy-paste fork and self-hosting guide |
| `/_fabric/source` | `POST` | Owner | Trial-run and publish a new version immediately |
| `/_fabric/undo` | `POST` | Owner | Undo a published version on top of current head |
| `/_fabric/mcp` | `POST` | Owner | JSON-RPC MCP server (`search`, `read`, `list_plugins`, `history`, `trial_pr`, `publish`, `undo`) |

## Owner auth model

- **Local (`npm run dev` on `localhost` / `127.0.0.1`):** Owner routes work immediately with zero setup when `ADMIN_TOKEN` is unset.
- **Production (`workers.dev` / custom domain):** Owner routes (`POST /_fabric/source`, `POST /_fabric/undo`, `POST /_fabric/mcp`) fail closed (`403`) until you set a secret:
  ```sh
  npx wrangler secret put ADMIN_TOKEN
  ```
  Then pass `Authorization: Bearer <token>`.

## Local development

```sh
npm install
npm run types
npm run typecheck
npm test
npm run dev
```

## License

[Apache License 2.0](LICENSE).
