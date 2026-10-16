# SvelteKit

## Version and sources

SvelteKit 3.1.0 (npm `latest`; SvelteKit 3 was released 2026-10-01),
`@sveltejs/adapter-node` 6.0.0. Docs fetched 2026-10-16. The svelte.dev docs
now describe SvelteKit 3; anything written for SvelteKit 2 (config in
`svelte.config.js`, `ORIGIN` env var) is outdated.

- https://svelte.dev/docs/kit/adapter-node (also `/llms.txt`)
- https://svelte.dev/docs/kit/adapter-static
- https://svelte.dev/docs/kit/single-page-apps
- https://svelte.dev/docs/kit/building-your-app
- https://svelte.dev/docs/kit/creating-a-project
- https://svelte.dev/docs/kit/configuration
- https://svelte.dev/docs/kit/environment-variables
- https://svelte.dev/docs/kit/migrating-to-sveltekit-3
- https://svelte.dev/blog/sveltekit-3-release-candidate (2026-08-13)
- https://svelte.dev/blog/sveltekit-3-is-here (2026-10-01)
- https://svelte.dev/blog (post list)
- https://registry.npmjs.org/@sveltejs/kit/latest (3.1.0, engines `>=22.17`,
  peer `vite ^8.0.12`, `svelte ^5.57.1`)
- https://registry.npmjs.org/@sveltejs/adapter-node/latest (6.0.0)

## Build

Starter: `npx sv create my-app`.

Build: `npm run build`, which is `vite build`. Building-your-app page: "Vite
creates an optimized production build of your server code, your browser code,
and your service worker" and then "An adapter takes this production build and
tunes it for your target environment." Prerendering runs during the build.

Configuration moved in SvelteKit 3: "Configuration must move from
`svelte.config.js` to the `sveltekit` Vite plugin in `vite.config.js`"; the
adapter is passed as `sveltekit({ adapter: adapter() })`. `svelte.config.js`
"is no longer supported".

Adapters relevant here:

- (a) static site: `@sveltejs/adapter-static`, plus
  `export const prerender = true;` in the root layout. With
  `fallback: '200.html'` and `ssr = false` it becomes an SPA.
- (b) Node server: `@sveltejs/adapter-node`.

Minimum Node (SvelteKit 3 migration guide): "Node v22.17". The same guide
requires Vite 8.0.12 and Svelte 5.57.1.

## Output

adapter-static: `build/` by default (`pages` and `assets` options). Ship the
whole directory. Prerendered pages, assets, and the fallback page if set.

adapter-node: `build/` by default (`out` option). Contains `index.js` (the
default server) and `handler.js` (for custom servers). What to ship,
verbatim: "You will need the output directory, the project's `package.json`,
and the production dependencies in `node_modules` to run the application."
Production deps are generated with `npm ci --omit dev`.

Bundling rule, verbatim: "Development dependencies will be bundled into your
app using Rolldown. To control whether a given package is bundled or
externalised, place it in `devDependencies` or `dependencies` respectively in
your `package.json`." Consequence for atomos: if an app keeps everything in
`devDependencies`, `build/` is self-contained; every package in `dependencies`
must be present in `node_modules` at runtime. `npm ci --omit dev` must run at
image build time, never on the device.

`precompress` (adapter-node) generates `.br` and `.gz` variants of client and
prerendered assets at build time.

## Runtime

adapter-static: static files only.

adapter-node: Node process. Start command: `node build` (directory form; Node
runs `build/index.js`). Systemd example from the docs:
`ExecStart=/usr/bin/node /usr/bin/myapp/build` with
`Environment=NODE_ENV=production`. Minimum Node 22.17.

Graceful shutdown on `SIGTERM`/`SIGINT` is built in (`SHUTDOWN_TIMEOUT`,
default 30 s). systemd socket activation is supported (`.socket` unit with
`ListenStream=`, optional `IDLE_TIMEOUT` to exit when idle).

`.env` files: "In production, use the Node.js flag: `node --env-file=.env
build`". The environment-variables page says `.env` files are loaded "during
development, and at build time", not in production.

## Environment

adapter-node, all optionally prefixed via the `envPrefix` adapter option:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | listen port |
| `HOST` | `0.0.0.0` | listen address |
| `SOCKET_PATH` | - | "When this is done using the `SOCKET_PATH` environment variable, the `HOST` and `PORT` environment variables will be disregarded." |
| `PROTOCOL_HEADER` | - | e.g. `x-forwarded-proto` |
| `HOST_HEADER` | - | e.g. `x-forwarded-host` |
| `PORT_HEADER` | - | e.g. `x-forwarded-port` |
| `ADDRESS_HEADER` | - | header carrying the client IP (e.g. `True-Client-IP`, or `X-Forwarded-For`) |
| `XFF_DEPTH` | - | number of trusted proxies when `ADDRESS_HEADER=X-Forwarded-For` (read from the right) |
| `BODY_SIZE_LIMIT` | `512kb` | max request body; units K/M/G; `Infinity` disables |
| `SHUTDOWN_TIMEOUT` | `30` | seconds before force-closing on shutdown |
| `IDLE_TIMEOUT` | unset | seconds idle before exit (socket activation) |
| `KEEP_ALIVE_TIMEOUT`, `HEADERS_TIMEOUT` | - | Node http server timeouts (seconds) |

`ORIGIN` is gone. Migration guide: "The `ORIGIN` environment variable is
removed. Instead, set `paths.origin` in your Vite config". The adapter-node
page shows `paths: { origin: process.env.ORIGIN }` inside `vite.config.js`.

App variables: SvelteKit 3 declares them in `src/env.ts` with
`defineEnvVars()`. "Static" variables are inlined at build time; dynamic
(the default) are read at runtime; private ones via `$app/env/private`,
public via `$app/env/public`.

Runtime writes: none documented for adapter-node. It serves files "from a
list of files recorded during the build" (read-only access is enough).

## Behind a reverse proxy

- Origin: adapter-node docs, verbatim: "By default, SvelteKit will derive the
  origin from the request's `host` header (and the `https` protocol, if no
  `PROTOCOL_HEADER` is set)." Caddy's `reverse_proxy` keeps the original
  `Host` header and Caddy terminates TLS, so the default origin is correct
  behind Caddy without further settings. If it is wrong, form actions fail
  with "Cross-site POST form submissions are forbidden."
- Alternatives: `PROTOCOL_HEADER=x-forwarded-proto HOST_HEADER=x-forwarded-host`,
  or a fixed `paths.origin` in `vite.config.js`. Docs warn: only behind a
  trusted proxy, headers "can easily be spoofed".
- Client IP: `ADDRESS_HEADER=X-Forwarded-For` with `XFF_DEPTH=1` for one
  proxy (Caddy).
- Base path: `paths.base` (e.g. `/app`); root-relative links must be prefixed
  or built with `resolve()` from `$app/paths`.
- Caching: hashed assets live under `appDir` (`_app`, immutable assets under
  `_app/immutable/`). With adapter-static, Caddy must set long-lived headers
  for `_app/immutable/*` itself.
- adapter-static and trailing slashes: "If your host doesn't render `/a.html`
  for requests to `/a`, set `trailingSlash: 'always'` to create
  `/a/index.html`." Caddy's `file_server` does not map `/a` to `/a.html` on its
  own; use `try_files {path} {path}.html {path}/` or set
  `trailingSlash: 'always'` (Caddy syntax is atomos-side).
- SPA fallback (adapter-static with `fallback`): docs recommend `200.html`,
  "avoid `index.html`". Caddy: `try_files {path} {path}.html {path}/ /200.html`.
  The docs show only an Apache example.
- Websockets: not covered by the adapter-node docs.

## Static or process

Both, depending on the adapter chosen at build time:

- adapter-static (all pages prerendered, or SPA with `fallback`): static,
  served by Caddy, no Node on the device.
- adapter-node: Node process (`node build`), listening on `SOCKET_PATH` or
  `HOST`/`PORT` behind Caddy.

An app with server-only code (`+page.server.js` without prerender, form
actions, `+server.js` endpoints) needs adapter-node.

## Open points

- The docs show socket activation only with `ListenStream=3000` (TCP). Whether
  a `ListenStream=/run/...sock` Unix socket works the same way is not stated.
- Unix socket permissions with `SOCKET_PATH`: the docs do not say who creates
  the socket file or with which mode. Caddy must be able to connect; atomos
  must handle this (systemd `RuntimeDirectory=`, `UMask=`, or socket
  activation with `SocketMode=`/`SocketGroup=`).
- `paths.origin` is set in `vite.config.js`. The docs do not say whether a
  `process.env.ORIGIN` there is read at build time only or at runtime. Assume
  build time until tested.
- Whether adapter-node sets `Cache-Control: immutable` on `_app/immutable/*`
  itself is not stated on the pages fetched.
- Websocket support: not documented.
