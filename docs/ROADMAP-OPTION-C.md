# Roadmap to Full Option C (Fabric `Boot` × EWA `Spaces`)

For how the runtime works today, see [ARCHITECTURE.md](ARCHITECTURE.md).

Today, `fabric-ewa` implements **Option A** plus a live **Option C vertical slice**:

- **Live now (Option A):** 13 real Extensible Web Apps live inside `Boot`'s SQLite version store (`src/ewa-demos-seed.ts`), sharing EWA's immutable platform runtime (`/platform/`, `/assets/`, `/elements/`, `/std/`, `/sw/`, `/vendor/`) with per-app `/demos/<app>/_fabric` discovery, SHA-256 source trees, PR queues, and trials.
- **Live now (Option C slice):** `demos/survey/collect.js` (`runs: "server"`) executes straight out of Fabric `Boot`'s live version tree inside an isolated Cloudflare Dynamic Worker (`env.LOADER`, `globalOutbound: null`) bound to a SQLite facet (`ewa-srv-survey`), serving `GET`/`POST /demos/survey/answer?survey=demo`. Trialing a PR against `collect.js` runs it in a fresh facet with seed data. Only the pre-publish checks clone `ewa-srv-survey` with `ctx.facets.clone()`.

## Next Step to Full Option C inside `ExtensibleWebApps`

In `ExtensibleWebApps/src/server/cloudflare/worker.ts`, `PluginHost.site(url)` (around line 263) fetches an app's `app.html` and `runs: "server"` plugins from `env.ASSETS`:

```ts
site(url: string): Promise<Response> {
  const { pathname, search } = new URL(url);
  return this.env.ASSETS.fetch(new Request(`https://assets${pathname}${search}`));
}
```

Replacing that one seam with a lookup into a Fabric `Boot` Durable Object (falling back to `env.ASSETS` when no Fabric override exists) gives every EWA **Space**:

1. Live versioned upgrades to both client and `runs: "server"` plugins via `/_fabric/source` and `/_fabric/mcp`.
2. Copy-on-write SQLite facet trials (`ctx.facets.clone()`) across the full Space kernel before swapping live code.
3. Seamless rollback (`/_fabric/undo`) alongside EWA's existing passkeys, GitHub/Bluesky OAuth, encrypted per-user vaults, offline sync, and `NetworkGuard` egress allowlists.
