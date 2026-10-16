# Next.js

## Version and sources

Next.js 16.4.2 (npm `latest`; the CLI page version table goes up to v16.4.0).
Docs fetched 2026-10-16 (pages show `lastUpdated` dates from 2025-06 to
2026-10-15).

- https://nextjs.org/docs/app/getting-started/deploying
- https://nextjs.org/docs/app/api-reference/config/next-config-js/output
- https://nextjs.org/docs/app/guides/self-hosting
- https://nextjs.org/docs/app/getting-started/installation
- https://nextjs.org/docs/app/api-reference/cli/next
- https://nextjs.org/docs/app/guides/static-exports
- https://nextjs.org/docs/app/api-reference/components/image
- https://nextjs.org/docs/app/api-reference/config/next-config-js/incrementalCacheHandlerPath
- https://nextjs.org/docs/app/guides/incremental-static-regeneration
- https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions
- https://nextjs.org/docs/app/api-reference/config/next-config-js/basePath
- https://nextjs.org/docs/app/api-reference/config/next-config-js/distDir
- https://nextjs.org/docs/app/guides/custom-server
- https://nextjs.org/telemetry
- https://registry.npmjs.org/next/latest (engines `>=20.9.0`, optional dep `sharp ^0.35.5`)

## Build

Starter: `npx create-next-app@latest` (defaults: TypeScript, Tailwind, ESLint,
App Router, Turbopack).

Build: `npm run build` = `next build`. Turbopack is the default bundler
(`--webpack` to opt out). Since Next.js 16, `next build` no longer runs the
linter.

Deployment options (deploying page): "Node.js server" (all features),
"Docker container" (all features), "Static export" (limited), "Adapters"
(platform-specific, via the new Deployment Adapter API).

- (a) Static: `output: 'export'` in `next.config.js`, then `next build`.
- (b) Node server, two variants:
  - `next start` after `next build` (the deploying page's default). It needs
    the project directory with full `node_modules` (including `next`).
  - `output: 'standalone'`: "This will create a folder at `.next/standalone`
    which can then be deployed on its own without installing
    `node_modules`." This is the variant that fits a device without npm.

Minimum Node: "Minimum Node.js version: 20.9".

Telemetry is collected for `next build`/`next dev`; disable in the build
sandbox with `NEXT_TELEMETRY_DISABLED=1`.

## Output

Standalone (`output: 'standalone'`):

- `.next/standalone/` contains `server.js`, the traced `node_modules` subset,
  and the needed `.next` server files.
- Verbatim: "This minimal server does not copy the `public` or `.next/static`
  folders by default as these should ideally be handled by a CDN instead,
  although these folders can be copied to the `standalone/public` and
  `standalone/.next/static` folders manually, after which `server.js` file
  will serve these automatically."
- Documented copy step:
  `cp -r public .next/standalone/ && cp -r .next/static .next/standalone/.next/`
- Tracing can miss files. Fix with `outputFileTracingIncludes`/`Excludes`;
  the docs give `node_modules/sharp/**/*` as a common include for native
  assets.

Static export: `out/` (renamable with `distDir`), one HTML file per route
(e.g. `out/blog/post-1.html`) plus `out/404.html`. Ship `out/`.

## Runtime

Static export: no process.

Standalone: Node process. Start command: `node .next/standalone/server.js`
(or `node server.js` from inside that directory). The `next start` route runs
`next start` from the project directory instead.

Graceful shutdown: on `SIGINT`/`SIGTERM` "The Next.js server will finish
in-flight requests and execute any pending `after()` callbacks before
exiting"; a 10-30 s drain period is recommended.

## Environment

| Variable / flag | Applies to | Meaning |
|---|---|---|
| `PORT` | `server.js`, `next start` (`-p`) | default 3000. "`PORT` cannot be set in `.env`" |
| `HOSTNAME` | `server.js` | listen address; docs example `PORT=8080 HOSTNAME=0.0.0.0 node server.js` |
| `-H/--hostname` | `next start` | default `0.0.0.0` |
| `--keepAliveTimeout` | `next start` | ms; should be larger than the proxy's keep-alive |
| `NEXT_PUBLIC_*` | build | "inlined into the JavaScript bundle during `next build`" |
| other `process.env.*` | runtime | readable server-side during dynamic rendering |
| `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` | build | fixed key, "embedded in the build output"; only needed across multiple instances |
| `NODE_OPTIONS` | both | passed through to Node |

Body size: Server Actions default limit 1 MB
(`experimental.serverActions.bodySizeLimit`).

Unix socket: no option documented for `next start` or `server.js`. The custom
server docs show only `.listen(port)`, and "When using standalone output mode,
it does not trace custom server files ... These cannot be used together."

Runtime writes (relevant for a read-only filesystem):

- ISR / route cache: "By default, this cache is stored on the local
  filesystem (on disk) of each Next.js server instance"; generated cache
  assets are "stored in memory (defaults to 50mb) and on disk". The
  cacheHandler page says the built-in filesystem cache promotes responses to
  `server/route-cache` inside the build directory.
- Image optimization (default loader): "will write optimized images to disk";
  location `<distDir>/cache/images`. Size via `images.maximumDiskCacheSize`
  (default: 50% of free disk at startup; `0` disables the disk cache).
- `distDir`: "Next.js takes ownership of `distDir` and will sometimes delete
  its contents."
- To avoid disk writes: custom `cacheHandler` with `cacheMaxMemorySize: 0`,
  `images.unoptimized` or `maximumDiskCacheSize: 0`, and no ISR/revalidation.
  Otherwise the `.next` directory inside the standalone tree must be
  writable, e.g. via systemd `BindPaths=` from the state directory
  (atomos-side, untested).

## Behind a reverse proxy

- A reverse proxy is the recommended setup: "it's recommended to use a
  reverse proxy (like nginx) in front of your Next.js server rather than
  exposing it directly to the internet."
- Server Actions CSRF: Next.js "compares the host in a request's `Origin`
  header against the app's own host, taken from `x-forwarded-host` or
  `host`". "Behind a reverse proxy, no entry is needed as long as the proxy
  forwards the public host in `x-forwarded-host`." Caddy preserves `Host`
  anyway. `serverActions.allowedOrigins` covers mismatches.
- Streaming: the proxy must not buffer. The docs show `X-Accel-Buffering: no`
  for nginx and require "Reverse proxies ... must also pass through chunked
  responses without buffering". Caddy's `reverse_proxy` flush behaviour was
  not checked here (atomos-side).
- Keep-alive: set `--keepAliveTimeout` higher than the proxy's (only for
  `next start`; no documented equivalent for `server.js`).
- Base path: `basePath` "must be set at build time and cannot be changed
  without re-building".
- Caching: "Next.js sets the `Cache-Control` header of `public,
  max-age=31536000, immutable` to truly immutable assets". Dynamic pages get
  `private, no-cache, no-store, max-age=0, must-revalidate`. With a static
  export Caddy must set immutable headers on `/_next/static/*` itself.
- Static export on a plain file server: route `/x` is emitted as `x.html`.
  The nginx example uses `try_files $uri $uri.html $uri/ =404;` and serves
  `404.html`. Caddy equivalent: `try_files {path} {path}.html {path}/`
  plus `handle_errors` for 404 (atomos-side, untested). `trailingSlash: true`
  emits `x/index.html` instead.
- Not supported in static export: dynamic routes without
  `generateStaticParams`, cookies, rewrites, redirects, headers, Proxy
  (the `proxy` file convention), ISR, default image optimization, Server Actions,
  draft mode, intercepting routes.

## Static or process

Both, chosen at build time:

- `output: 'export'`: static, Caddy serves `out/`.
- `output: 'standalone'`: Node process `node server.js` inside
  `.next/standalone` after copying `public/` and `.next/static/` in.
- Plain `next start` works too but ships the full `node_modules`.

Any use of Server Actions, Proxy, ISR, cookies/headers, or default image
optimization needs the process.

## Open points

- Unix socket: not supported by documented means. Options are TCP on
  `127.0.0.1` (`HOSTNAME=127.0.0.1`) or a custom server, which cannot be
  combined with standalone output.
- The default of `HOSTNAME` for `server.js` when unset is not stated. Set it
  explicitly to `127.0.0.1`.
- `--keepAliveTimeout` has no documented equivalent for standalone
  `server.js`.
- Exactly which paths under `.next` are written at runtime, and whether the
  server fails or only degrades when they are read-only, is not documented.
  Test ISR and `next/image` on a read-only root.
- `next build` may need network access (e.g. `next/font/google` downloads
  fonts at build time). This was not checked here; it matters for a sandboxed
  build.
