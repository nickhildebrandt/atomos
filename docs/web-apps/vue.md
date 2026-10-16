# Vue (plain, without Nuxt)

## Version and sources

Vue 3.5.44, Vue Router 5.4.0, create-vue 3.24.0, Vite 8.3.4 (npm `latest`).
Docs fetched 2026-10-16. vuejs.org describes Vue 3.x; router.vuejs.org covers
Vue Router 4.x/5.x.

- https://vuejs.org/guide/quick-start.html
- https://vuejs.org/guide/best-practices/production-deployment.html
- https://vuejs.org/guide/scaling-up/ssr.html
- https://router.vuejs.org/guide/essentials/history-mode.html
- https://router.vuejs.org/api/
- https://vite.dev/guide/, https://vite.dev/guide/build, https://vite.dev/guide/static-deploy
- https://registry.npmjs.org/vue/latest, https://registry.npmjs.org/vue-router/latest,
  https://registry.npmjs.org/create-vue/latest (engines `^22.18.0 || >=24.12.0`)

## Build

Official starter: `npm create vue@latest` (create-vue, Vite-based). It prompts
for TypeScript, JSX, Vue Router, Pinia, Vitest, E2E tools, ESLint, Prettier.

Build command: `npm run build`. The quick-start page says it creates a
production-ready build in `./dist`. The underlying tool is Vite
(`vite build`).

Build-time Node prerequisite on the quick-start page: `^22.18.0 || >=24.12.0`.
This is stricter than Vite's own minimum (20.19+/22.12+).

The production-deployment page: projects created with create-vue "come
pre-configured for production builds"; nothing extra to set.

## Output

`dist/`: `index.html` plus hashed assets under `dist/assets/`. Ship the whole
directory. No `node_modules` at runtime.

## Runtime

Static files only. No process.

## Environment

None at runtime. Vite inlines `import.meta.env.*` at build time.

## Behind a reverse proxy

- Base path: Vite `base` at build time. Vue Router's history page: "If you
  deploy to a subfolder, you should use the `publicPath` option of Vue CLI and
  the related `base` property of the router." (Outdated wording that still
  names Vue CLI. For a Vite project that means Vite `base` plus the `base`
  argument of `createWebHistory()`.)
- SPA fallback: required with `createWebHistory()` (HTML5 mode), which needs
  "a simple catch-all fallback route to your server" serving `index.html`.
  Hash mode (`createWebHashHistory()`) needs no server setup. Vue Router's
  documented Caddy v2 config, verbatim:

  ```
  try_files {path} /
  ```

  The nginx equivalent shown is `try_files $uri $uri/ /index.html;`.
- 404s: "Your server will no longer report 404 errors as all not-found paths
  now serve up your `index.html` file. To get around the issue, you should
  implement a catch-all route within your Vue app to show a 404 page."
- Caching: Vite hashes files in `assets/`. Vite says to set
  `Cache-Control: no-cache` on the HTML file.
- No websockets, no forwarded headers, nothing written at runtime.

## Static or process

Static files suffice. Caddy serves `dist/`, with the `try_files` fallback when
the app uses Vue Router in HTML5 history mode.

For SSR the Vue SSR guide says: "we highly recommend using Vue frameworks if
you need SSR since they often have built-in SSR support", i.e. Nuxt (see
nuxt.md). For SEO on a few pages it points to SSG instead of SSR.

## Open points

- The Vue Router Caddy example `try_files {path} /` relies on `/` resolving to
  `index.html` through `file_server`. `try_files {path} /index.html` is the
  explicit form. Both are untested here.
- The create-vue Node requirement (`^22.18.0 || >=24.12.0`) applies to the
  build host only. Debian trixie ships nodejs 20.19.2
  (https://packages.debian.org/trixie/nodejs), so the atomos build sandbox
  needs a newer Node.
