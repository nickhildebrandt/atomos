# React (plain, without a framework)

## Version and sources

React 19.3.1 (npm `latest`; react.dev/versions lists 19.3, released
2026-09-09). Vite 8.3.4. React Router 8.4.0 (npm `latest` and
reactrouter.com header). Docs fetched 2026-10-16.

- https://react.dev/learn/creating-a-react-app
- https://react.dev/learn/build-a-react-app-from-scratch
- https://react.dev/blog/2025/02/14/sunsetting-create-react-app
- https://react.dev/versions
- https://reactrouter.com/start/modes
- https://reactrouter.com/start/framework/deploying
- https://reactrouter.com/how-to/spa
- https://reactrouter.com/api/other-api/serve
- https://reactrouter.com/api/other-api/dev
- https://reactrouter.com/api/framework-conventions/react-router.config.ts
- https://vite.dev/guide/, https://vite.dev/guide/build, https://vite.dev/guide/static-deploy
- https://registry.npmjs.org/react/latest, https://registry.npmjs.org/react-router/latest
  (8.4.0, engines `>=22.22.0`)

## Build

What the React docs recommend, verbatim: "If you want to build a new app or
website with React, we recommend starting with a framework." Listed:

- Next.js (App Router): `npx create-next-app@latest` (see nextjs.md)
- React Router (labelled "v7" on react.dev, although npm `latest` is 8.4.0):
  `npx create-react-router@latest`
- Expo (native apps): `npx create-expo-app@latest`
- "up-and-coming": TanStack Start (Beta), RedwoodSDK

The page also says: "All the frameworks on this page support client-side
rendering (CSR), single-page apps (SPA), and static-site generation (SSG).
These apps can be deployed to a CDN or static hosting service without a
server."

Create React App is deprecated (React blog, 2025-02-14): "we're deprecating
Create React App for new apps, and encouraging existing apps to migrate to a
framework, or to migrate to a build tool like Vite, Parcel, or RSBuild."

Plain React ("Build a React app from scratch") lists three build tools:

- Vite: `npm create vite@latest my-app -- --template react-ts`
- Parcel: `npm install --save-dev parcel`
- Rsbuild: `npx create-rsbuild --template react`

It warns: "If in the future your app needs support for server-side rendering
(SSR), static site generation (SSG), and/or React Server Components (RSC), you
will have to implement those on your own." For routing it points to React
Router or TanStack Router.

For the Vite route: build is `npm run build` = `vite build`. Build-time Node:
Vite 20.19+/22.12+.

## Output

Vite: `dist/` with `index.html` and hashed files in `dist/assets/`. Ship the
directory. No `node_modules` at runtime.

React Router in framework mode (if chosen instead) builds with
`react-router build` into `buildDirectory` (default `build`). With
`ssr: false` the docs say: "Deploy the `build/client` directory to your static
host"; the build writes `build/client/index.html`.

## Runtime

Plain React with Vite: static files only.

React Router framework mode with `ssr: true` (its default) needs a Node
server. Its stock server is `@react-router/serve` ("React Router is designed
for you to own your server, but if you don't want to set one up, you can use
the React Router App Server instead"), started as
`react-router-serve <server-build-path>`. It is an Express app installed as a
dependency, so `node_modules` are needed at runtime. Env: `PORT`, `HOST`.
This mode is effectively its own framework and is outside the seven covered
here.

## Environment

Plain React with Vite: none at runtime; `import.meta.env.*` is inlined at
build time.

## Behind a reverse proxy

- Base path: Vite `base` at build time; the router's basename must match
  (React Router: `basename` in `react-router.config.ts` for framework mode).
- SPA fallback: needed whenever a client-side router uses browser history.
  React Router SPA docs: "configure the host to redirect all URLs to
  `index.html`" and "If you're getting 404s at valid routes, you likely need
  to configure your host to serve `index.html` for all paths." Caddy:
  `try_files {path} /index.html` (atomos-side, untested).
- Caching: long-lived for `assets/*`; `Cache-Control: no-cache` on HTML (Vite
  build guide).
- Nothing written at runtime, no forwarded headers, no websockets.

## Static or process

Plain React (Vite, Parcel, or Rsbuild) is static. Caddy serves `dist/`, with
the SPA fallback when a history router is used. A process is only needed if
the project is really a framework app (Next.js, or React Router with SSR), and
then that framework's page applies.

## Open points

- react.dev still names "React Router (v7)" while React Router 8.4.0 is
  current and requires Node >=22.22 and React >=19.2.7. The react.dev page has
  not caught up.
- The fetched React Router deploying page contains no build/start commands or
  `node_modules` statement (only templates and hosting links). The
  `react-router-serve` details come from the separate `@react-router/serve`
  page.
- Parcel and Rsbuild output directories were not checked; only the Vite route
  is documented here.
