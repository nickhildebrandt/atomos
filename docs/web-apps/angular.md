# Angular

## Version and sources

Angular 22.2.3 (angular.dev footer "v22.2.3+sha-d9514bb"; `@angular/ssr`
22.2.3 on npm). Docs fetched 2026-10-16.

- https://angular.dev/tools/cli/deployment
- https://angular.dev/guide/ssr
- https://angular.dev/best-practices/security
- https://angular.dev/reference/versions
- https://angular.dev/tools/cli/build
- https://angular.dev/tools/cli/build-system-migration
- https://angular.dev/cli/build
- https://angular.dev/reference/configs/workspace-config
- https://angular.dev/api/ssr/node/AngularNodeAppEngine
- Angular CLI source (official repo), used because the docs do not spell out
  the start command:
  - https://raw.githubusercontent.com/angular/angular-cli/main/packages/schematics/angular/ssr/files/application-builder/server.ts.template
  - https://raw.githubusercontent.com/angular/angular-cli/main/packages/schematics/angular/ssr/index.ts
- https://registry.npmjs.org/@angular/ssr/latest

## Build

Build command: `ng build` (production configuration by default). Builder:
`@angular/build:application`, which "Builds an application with a client-side
bundle, a Node server, and build-time prerendered routes with esbuild."

Mode is decided by project setup and `angular.json`:

- No SSR (plain `ng new` without `--ssr`): client-side rendered SPA, static.
- SSR added with `ng new --ssr` or `ng add @angular/ssr`. The build option
  `outputMode` then selects:
  - `"static"`: "Generates a static site build artifact for deployment on any
    static hosting service." The SSR guide says Angular "generates
    pre-rendered HTML files for each route at build time" with no server.
  - `"server"`: "Generates a server application build artifact, required for
    applications using hybrid rendering or APIs."
- Per-route rendering in `app.routes.server.ts`: `RenderMode.Server`,
  `RenderMode.Client`, `RenderMode.Prerender`.

Node (versions page, Angular 22): `^22.22.3 || ^24.15.0 || ^26.0.0`.
TypeScript `>=6.0.0 <6.1.0`.

## Output

`ng build` "outputs the built artifacts to `dist/my-app/` by default"
(configurable via `outputPath` with `base`, `browser`, `server`, `media`
sub-options). With the application builder, the browser bundle "is located
in a `dist/<project-name>/browser` directory". Server builds add
`dist/<project-name>/server/`.

- Static (CSR, or `outputMode: "static"`): ship `dist/<project>/browser/`.
- Server (`outputMode: "server"`): ship `dist/<project>/` (both `browser/` and
  `server/`). The default `server.ts` serves the browser files from
  `../browser` relative to the server bundle, so the layout must be kept.

`node_modules` at runtime: the `externalDependencies` option is described as
"Exclude the listed external dependencies from being bundled into the bundle.
Instead, the created bundle relies on these dependencies to be available
during runtime." This implies dependencies are bundled by default and
`node_modules` is not needed unless `externalDependencies` is used. The docs
do not state this directly (see Open points).

## Runtime

Static modes: no process.

Server mode: Node process. The angular.dev guides do not give the start
command. The official CLI schematic adds the script
`serve:ssr:<project>` = `node dist/<project>/server/server.mjs` to
`package.json`. So the start command is:

```
node dist/<project>/server/server.mjs
```

The generated `server.ts` (it is app code, owned and editable by the app):

- `const port = process.env['PORT'] || 4000;`
- `app.listen(port, ...)`. No host argument, so it listens on all
  interfaces; there is no `HOST` variable.
- Starts only `if (isMainModule(import.meta.url) || process.env['pm_id'])`.
- Serves the browser build with `express.static(browserDistFolder, { maxAge:
  '1y', index: false, redirect: false })`.
- Uses Express (the schematic adds `express` as a dependency).

## Environment

| Variable | Source | Meaning |
|---|---|---|
| `PORT` | generated `server.ts` | listen port, default 4000 |
| `NG_ALLOWED_HOSTS` | security guide | comma-separated allowlist of host names, e.g. `"example.com,*.trusted-example.com"` (Node variant) |
| `NG_TRUST_PROXY_HEADERS` | security guide | comma-separated list of forwarding headers to trust, e.g. `"X-FORWARDED-HOST,X-FORWARDED-PREFIX"` |

`allowedHosts` and `trustProxyHeaders` can also be set in code
(`new AngularNodeAppEngine({ allowedHosts: [...], trustProxyHeaders: ... })`)
and `allowedHosts` in `angular.json` under
`architect.build.options.security.allowedHosts`.

Runtime writes: none documented.

## Behind a reverse proxy

- Host validation (SSRF protection), security guide: "Requests with
  unrecognized hostnames will result in a `400 Bad Request`." The public host
  name served by Caddy must be in `allowedHosts` / `NG_ALLOWED_HOSTS`.
- Forwarded headers, verbatim: "By default, the `Forwarded` header and all
  `X-Forwarded-*` headers are treated as untrusted and are removed from the
  request." Covered headers: `Forwarded`, `X-Forwarded-Host`,
  `X-Forwarded-Proto`, `X-Forwarded-Port`, `X-Forwarded-Prefix`. "Only enable
  `trustProxyHeaders` if your application is behind a trusted proxy." Caddy
  keeps `Host`, so host checks work without trusting `X-Forwarded-Host`.
  `X-Forwarded-Proto` must be trusted if the app needs to know the request was
  https.
- Base path: `<base href>` (build option `baseHref`). Deployment guide:
  "Prefer `<base href>` where possible" over `--deploy-url`, which "needs to
  be hard-coded into an application at build time". `X-Forwarded-Prefix` is
  honoured when trusted and "must start with `/` and contain only alphanumeric
  characters, hyphens, and underscores".
- SPA fallback (all static variants with the router), deployment guide: "If
  the application uses the Angular router, you must configure the server to
  return the application's host page (`index.html`) when asked for a file
  that it does not have." Caddy: `try_files {path} /index.html`
  (atomos-side, untested).
- Caching: the default `server.ts` serves static files with `maxAge: '1y'`.
  For static deployments Caddy must set this itself (hashed bundles long,
  `index.html` short).

## Static or process

Depends on the project:

- No SSR, or SSR with `outputMode: "static"`: static files in
  `dist/<project>/browser/`, served by Caddy with an `index.html` fallback.
- SSR with `outputMode: "server"` (any `RenderMode.Server` route, or server
  APIs): Node process `node dist/<project>/server/server.mjs`.

## Open points

- The start command is not in the angular.dev guides; it comes from the CLI
  schematic source. The SSR guide's `server.ts` excerpt has no `listen`,
  `PORT`, or `express.static`; those are only in the full generated template.
- Unix socket: no Angular option. Because `server.ts` is app code, it can be
  changed to listen on a path. Unverified idea: Node's `listen()` treats a
  non-numeric string as a pipe path, so `PORT=/run/app/app.sock` might already
  work with the stock template. Test before relying on it.
- Binding to localhost requires editing `server.ts` (no `HOST` variable).
  Otherwise use systemd `IPAddressDeny=`/`IPAddressAllow=` or a firewall.
- Default value of `allowedHosts` when nothing is configured (whether
  `localhost` is allowed, or whether SSR falls back to client rendering) is
  not stated on the pages fetched.
- Whether all server dependencies (Express included) are bundled into
  `server.mjs` is implied by the `externalDependencies` description but not
  stated outright. Verify by running the server without `node_modules`.
- In `outputMode: "static"` with `RenderMode.Client` routes, the name of the
  client-side fallback HTML file is not stated on the pages fetched.
