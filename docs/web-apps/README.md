# The seven frameworks, researched

The research the master prompt asks for before a web app adapter is built
(section 4.4): for each of the seven frameworks of section 15, the official
build and operation route as the framework's own documentation gives it today
— not the one anybody remembers. Nothing here is built yet; the `web_apps`
block is still refused as planned. It will run on **Bun**, not Node.js
([Q-140](../planning/decided.md#q-140--web-apps-run-on-bun)): whether each of the
seven builds and runs under Bun is [researched](bun.md) — four as they come,
three with a gap (Q-166, Q-167) — and the pages below, written against Node,
keep their commands with `bun --bun` for `node`.

Researched 2026-10-16 against each framework's own current documentation.
Every page lists the URLs actually fetched, quotes what decides a point, and
says under "Open points" what the documentation leaves unclear rather than
guessing it. Version context: Svelte 5.57 / SvelteKit 3.1, Vue 3.5 / Vue
Router 5.4, Nuxt 4.6 (Nitro v2), React 19.3, Angular 22.2, Next.js 16.4,
Vite 8.3. The frameworks change this area often: an adapter is built against
its page only after the page is checked again.

The Caddy lines on these pages are suggestions, untested — except Vue
Router's documented `try_files {path} /`: the reverse proxy exists now
([`caddy`](../modules/caddy.md)), and what a web app adapter writes for it is
tested with the adapter, which waits for how an app is built (Q-252, Q-253).

Pages: [svelte.md](svelte.md), [sveltekit.md](sveltekit.md), [vue.md](vue.md),
[nuxt.md](nuxt.md), [react.md](react.md), [angular.md](angular.md),
[nextjs.md](nextjs.md).

## Summary

| Framework | Static or process | Build command | Output directory (what to ship) | Start command | Unix socket possible | Runtime writes |
|---|---|---|---|---|---|---|
| Svelte (Vite) | static | `npm run build` (= `vite build`) | `dist/` | none, Caddy `file_server` | n/a | none |
| SvelteKit, adapter-static | static | `npm run build` (= `vite build`, adapter runs last) | `build/` | none (SPA: `try_files` to `200.html`) | n/a | none |
| SvelteKit, adapter-node | process | `npm run build` (= `vite build`) | `build/` + `package.json` + production `node_modules` (`npm ci --omit dev`) | `node build` | yes: `SOCKET_PATH`; also systemd socket activation | none documented |
| Vue (create-vue) | static | `npm run build` (Vite) | `dist/` | none (history mode: `try_files` to `index.html`) | n/a | none |
| Nuxt, `nuxt generate` | static | `nuxt generate` | `.output/public/` | none (fallback `200.html`) | n/a | none |
| Nuxt, `nuxt build` | process | `nuxt build` | `.output/` (self-contained, "fully standalone") | `NODE_ENV=production node .output/server/index.mjs` | yes: `NITRO_UNIX_SOCKET` | none by default (cache in memory); `.data/kv` only if the app uses `useStorage('data')` |
| React (Vite) | static | `npm run build` (= `vite build`) | `dist/` | none (router: `try_files` to `index.html`) | n/a | none |
| Angular, CSR or `outputMode: "static"` | static | `ng build` | `dist/<project>/browser/` | none (router: `try_files` to `index.html`) | n/a | none |
| Angular, `outputMode: "server"` | process | `ng build` | `dist/<project>/` (`browser/` + `server/`); deps bundled by default (inferred) | `node dist/<project>/server/server.mjs` (from CLI schematic, not in the guides) | no option; `server.ts` is app code and can be changed | none documented |
| Next.js, `output: 'export'` | static | `next build` | `out/` | none (`try_files {path} {path}.html`) | n/a | none |
| Next.js, `output: 'standalone'` | process | `next build` | `.next/standalone/` + copy in `public/` and `.next/static/` | `node server.js` (in `.next/standalone`) | no documented way | yes: image cache `<distDir>/cache/images`, ISR/route cache on disk under `.next` |

Listener defaults to override behind Caddy: SvelteKit `HOST=0.0.0.0`, Nuxt
`HOST=0.0.0.0`, Next.js `next start -H` default `0.0.0.0`. Angular's
generated `server.ts` listens on all interfaces on `PORT` (default 4000) and
has no host setting.

## What changed recently / surprises

1. **SvelteKit 3 (released 2026-10-01) changed deployment details.** Config
   moved from `svelte.config.js` into the `sveltekit()` plugin in
   `vite.config.js`. The `ORIGIN` env var is removed (use `paths.origin`).
   The default origin is now the `Host` header plus `https`, so behind Caddy
   (TLS terminated, `Host` preserved) it works without
   `PROTOCOL_HEADER`/`HOST_HEADER`. Node >=22.17. adapter-node is **not**
   self-contained: packages in `dependencies` stay external and need
   `node_modules`; only `devDependencies` are bundled (Rolldown).
2. **Node version vs Debian.** Debian trixie ships nodejs 20.19.2
   (https://packages.debian.org/trixie/nodejs). That is below SvelteKit 3
   (>=22.17), Angular 22 (^22.22.3 / ^24.15 / ^26), Nuxt 4.6 (^22.22.3 /
   ^24.15 / >=26), React Router 8 (>=22.22), and create-vue (^22.18 / >=24.12).
   Only Next.js 16 (>=20.9) and bare Vite 8 (20.19+) accept it. Per
   nodejs.org (fetched 2026-10-16), v24 "Krypton" and v22 "Jod" are LTS and
   v26 is "Current". atomos needs an upstream Node (24 LTS) both in the build
   sandbox and on devices that run a process.
3. **Nuxt docs vs Nitro docs.** nitro.build now documents Nitro v3 (beta), but
   Nuxt 4.6.2 still uses nitropack 2.13. Use v2.nitro.build. Nuxt's
   `.output` is self-contained and Nitro v2 supports `NITRO_UNIX_SOCKET`. It is
   the cleanest fit for the hardened-unit model.
4. **Next.js standalone is not complete by itself.** `public/` and
   `.next/static/` must be copied in. Next writes to its build directory at
   runtime (image cache, ISR/route cache), which clashes with a read-only
   root unless those features are disabled or the paths are bind-mounted from
   the state directory. There is no documented Unix socket option.
5. **Angular 22 SSR is strict behind proxies.** It rejects unknown `Host`
   values with 400 (`allowedHosts` / `NG_ALLOWED_HOSTS` must contain the
   public name). It strips `Forwarded` and `X-Forwarded-*` by default unless
   `NG_TRUST_PROXY_HEADERS` names them. The angular.dev guides do not state
   the production start command; it comes from the CLI's generated
   `serve:ssr:<project>` script.
6. **React has no "plain React" default any more.** react.dev recommends a
   framework first (Next.js, React Router, Expo). Create React App is
   deprecated (2025-02-14). The from-scratch route is Vite, Parcel, or
   Rsbuild. react.dev still says "React Router (v7)" while npm `latest` is
   8.4.0.
7. **Svelte recommends SvelteKit even for simple apps.** Plain Svelte
   (`npm create vite@latest`, svelte template) is documented as the
   alternative and yields static `dist/`.
8. **Static outputs need Caddy rewrites, and not only for SPAs.** History-mode
   routers (Vue Router, React Router, Angular router, SvelteKit SPA fallback)
   need a `try_files ... index.html` (or `200.html`) fallback. SvelteKit
   adapter-static (default `trailingSlash`) and Next.js export emit `/a.html`
   for `/a`, which Caddy's `file_server` does not resolve without
   `try_files {path} {path}.html`.

## Not verified / left open (details on each page)

- Unix socket permissions and socket-activation-by-path for SvelteKit and Nuxt.
- Angular: default `allowedHosts` when unset; whether `server.mjs` really
  runs without `node_modules`; whether `PORT=/path.sock` works.
- Next.js: `HOSTNAME` default for `server.js`; exact runtime write paths
  under `.next` and behaviour on a read-only filesystem; network access
  during `next build`.
- Nuxt: minimum Node for running `.output`; cache headers on `/_nuxt/*`.
- Caddy directive snippets on the pages are suggestions, not tested.
