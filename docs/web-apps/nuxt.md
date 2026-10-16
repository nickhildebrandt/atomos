# Nuxt

## Version and sources

Nuxt 4.6.2 (npm `latest`). Its server layer `@nuxt/nitro-server` 4.6.2
depends on `nitropack ^2.13.4` and `h3 ^1.15.11`, so the correct Nitro
reference is the **v2** docs at v2.nitro.build. The main nitro.build site now
documents Nitro v3 (public beta), which current Nuxt does not use. Docs fetched
2026-10-16. Unversioned nuxt.com/docs/... URLs returned 404 to the fetcher; the
`/docs/4.x/` URLs are canonical.

- https://nuxt.com/docs/4.x/getting-started/deployment
- https://nuxt.com/docs/4.x/getting-started/installation
- https://nuxt.com/docs/4.x/getting-started/prerendering
- https://nuxt.com/docs/4.x/api/commands/build
- https://nuxt.com/docs/4.x/directory-structure/output
- https://nuxt.com/docs/4.x/guide/going-further/runtime-config
- https://nuxt.com/docs/4.x/api/nuxt-config
- https://nuxt.com/docs/4.x/api/composables/use-request-url
- https://nuxt.com/docs/4.x/getting-started/server
- https://v2.nitro.build/deploy/runtimes/node
- https://v2.nitro.build/guide/storage
- https://v2.nitro.build/guide/cache
- https://nitro.build/ and https://nitro.build/deploy/runtimes/node (v3, for contrast)
- https://v1.h3.dev/utils/request
- https://registry.npmjs.org/nuxt/latest (engines `^22.22.3 || ^24.15.0 || >=26.0.0`)
- https://registry.npmjs.org/@nuxt/nitro-server/latest

## Build

Starter: `npm create nuxt@latest <project-name>`.

Two official build routes:

- (b) Node server: `nuxt build` (`npm run build`). It "creates a `.output`
  directory with all your application, server and dependencies ready for
  production." The default Nitro preset for this is `node-server`; presets can
  be chosen via `nitro.preset` in `nuxt.config.ts` or `NITRO_PRESET`.
- (a) Static: `nuxt generate`, which "builds and pre-renders your application
  using the Nitro crawler" and "is equivalent to running `nuxt build` with
  `nitro.static` set to `true`". `nuxt build --prerender` exists too. For a
  pure client-side app set `ssr: false`; then `nuxt generate` outputs
  "`.output/public/index.html` entrypoint and JavaScript bundles like a
  classic client-side Vue.js application."

Selective prerendering inside a server build is done with `routeRules`
(`{ prerender: true }`) or the `nitro.prerender` options (`routes`, `ignore`,
`crawlLinks`).

Node: the installation page asks for "Node.js 22.x or newer (but we recommend
the active LTS release)"; the `nuxt` package engines field is
`^22.22.3 || ^24.15.0 || >=26.0.0`.

## Output

`nuxt build`: `.output/` with `.output/server/index.mjs` (entry),
`.output/server/...` (server code and traced dependencies) and
`.output/public/` (client assets). Nitro v2 docs: "You can now deploy fully
standalone `.output` directory to the hosting of your choice." Ship the whole
`.output/`; no `npm install` on the target. (The Nuxt `.output` page itself
does not discuss `node_modules`.)

`nuxt generate`: `.output/public/` with prerendered HTML, `_payload.json`
files, and the SPA fallbacks; the prerendering page says it emits "`200.html`
and `404.html` SPA fallbacks". Ship `.output/public/` only.

## Runtime

Static (`nuxt generate`): no process.

Server (`nuxt build`): Node process. Start command from the deployment page:
`NODE_ENV=production node .output/server/index.mjs` (listens on port 3000 by
default). Why `NODE_ENV` matters, verbatim: "Some dependencies (notably Vue
Router) only strip development-only warnings when this is set".

Graceful shutdown (Nitro v2): `NITRO_SHUTDOWN_DISABLED` (default `false`),
`NITRO_SHUTDOWN_SIGNALS` (default `SIGINT SIGTERM`), `NITRO_SHUTDOWN_TIMEOUT`
(default `30000` ms), `NITRO_SHUTDOWN_FORCE` (default `true`).

## Environment

Listener (Nitro v2 node-server):

| Variable | Default | Meaning |
|---|---|---|
| `NITRO_PORT` or `PORT` | `3000` | listen port |
| `NITRO_HOST` or `HOST` | `0.0.0.0` (per Nuxt deployment page) | listen address |
| `NITRO_UNIX_SOCKET` | - | "if provided (a path to the desired socket file) the service will be served over the provided UNIX socket." |
| `NITRO_SSL_CERT`, `NITRO_SSL_KEY` | - | HTTPS mode; not wanted behind Caddy |
| `NITRO_CLUSTER_WORKERS` | CPU count | only for the `node_cluster` preset |

App configuration: `runtimeConfig` values "are automatically replaced by
matching environment variables at runtime", with a `NUXT_` prefix
(`runtimeConfig.apiSecret` -> `NUXT_API_SECRET`,
`runtimeConfig.public.apiBase` -> `NUXT_PUBLIC_API_BASE`). Only keys declared
in `nuxt.config` can be overridden. "When you run your built server, your
`.env` file will not be read."

Base path at runtime: `app.baseURL` (default `/`) "Can be set at runtime via
the `NUXT_APP_BASE_URL` environment variable"; `app.cdnURL` via
`NUXT_APP_CDN_URL`. Built assets go to `app.buildAssetsDir` (default
`/_nuxt/`).

Runtime writes:

- Cache (`cachedEventHandler`, `cachedFunction`, `routeRules` swr/cache):
  "In production, it will use the memory driver by default." Nothing on disk.
- Default `useStorage()`: "Default storage is in memory".
- `useStorage('data')`: "You can use data storage to write data to default
  `.data/kv` directory". Only if the app uses it. On a read-only filesystem
  that mount must be pointed at the state directory (configure the `data`
  mount's `base`).

## Behind a reverse proxy

- TLS termination by a proxy is the documented model: "the Nitro server
  should be run behind a reverse proxy like nginx or Cloudflare which
  terminates SSL."
- Forwarded headers: the Nuxt pages fetched say nothing about trusting them.
  The underlying h3 v1 utilities: `getRequestProtocol` honours
  `x-forwarded-proto: https` by default (disable with
  `xForwardedProto: false`). `getRequestHost` uses `x-forwarded-host` only with
  `xForwardedHost: true`, otherwise the `Host` header. `getRequestIP` uses
  `x-forwarded-for` only with `xForwardedFor: true`. Caddy keeps `Host` and
  sets `X-Forwarded-Proto`, so request URLs come out right without settings.
- Caching of SSR responses: the `useRequestURL` page warns that with hybrid
  rendering caches "incoming request headers are dropped when handling the
  cached responses" and suggests `cache.varies` (e.g. `host`,
  `x-forwarded-host`).
- Base path: `NUXT_APP_BASE_URL` at runtime (see above).
- Static (`nuxt generate`) SPA fallback: serve `200.html` for unknown paths;
  Caddy `try_files {path} {path}/ /200.html` (atomos-side, untested).

## Static or process

Both, chosen at build time:

- `nuxt generate` (with `ssr: true` for prerendered pages, or `ssr: false`
  for a pure SPA): static, Caddy serves `.output/public/`.
- `nuxt build`: Node process `node .output/server/index.mjs`, self-contained
  `.output/`, Unix socket via `NITRO_UNIX_SOCKET`.

Server routes (`server/api/...`), runtime SSR, or `runtimeConfig` read per
request all need `nuxt build`. With `nuxt generate`, "pages that are not
linked to a discoverable page can't be pre-rendered automatically."

## Open points

- The Nuxt docs do not state the minimum Node for running `.output` (as
  opposed to building). Assume the build requirement (Node 22+).
- Unix socket file permissions with `NITRO_UNIX_SOCKET` are not documented
  (see sveltekit.md for the same concern).
- Whether Nitro sets long-lived `Cache-Control` on `/_nuxt/*` assets it
  serves from `.output/public` is not stated on the pages fetched.
- The exact path of the `data` mount in production (`.data/kv` relative to
  the working directory or to the build root) is not stated.
- Nuxt 5 / Nitro v3 is not current yet; when Nuxt moves to Nitro v3, env
  names and output layout must be re-checked against nitro.build.
