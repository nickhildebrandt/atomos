# Svelte (plain, without SvelteKit)

## Version and sources

Svelte 5.57.2 (npm `latest`), built with Vite 8.3.4. Docs fetched 2026-10-16.

- https://svelte.dev/docs/svelte/getting-started (also the `/llms.txt` variant)
- https://svelte.dev/docs/kit/single-page-apps (linked from the Svelte page for SPAs)
- https://vite.dev/guide/ (Node requirement, scaffolding; page states Vite 8.3.4)
- https://vite.dev/guide/build
- https://vite.dev/guide/static-deploy
- https://registry.npmjs.org/svelte/latest (version 5.57.2, engines `>=18`)
- https://registry.npmjs.org/vite/latest (version 8.3.4, engines `^20.19.0 || >=22.12.0`)

## Build

The Svelte docs do not recommend plain Svelte as the default. Verbatim: "We
recommend using SvelteKit, which lets you build almost anything. It's the
official application framework from the Svelte team and powered by Vite."
The starter for that is `npx sv create myapp` (see sveltekit.md).

Plain Svelte is the documented alternative. Verbatim: "You can also use Svelte
directly with Vite via vite-plugin-svelte by running `npm create vite@latest`
and selecting the `svelte` option (or, if working with an existing project,
adding the plugin to your `vite.config.js` file). With this, `npm run build`
will generate HTML, JS, and CSS files inside the `dist` directory. In most
cases, you will probably need to choose a routing library as well."

So the build is `npm run build`, which runs `vite build` (Vite's static-deploy
page: `"build": "vite build"`).

Build-time Node: Vite requires "Node.js version 20.19+, 22.12+" and notes that
"some templates require a higher Node.js version".

## Output

`dist/` (configurable with `build.outDir`). Contents: `index.html` plus hashed
JS/CSS and other assets under `dist/assets/` (Vite build guide). Everything in
`dist/` is shipped; nothing else. No `node_modules` at runtime.

## Runtime

Static files only. No process. Vite states that `vite preview` "is intended for
previewing the build locally and not meant as a production server".

## Environment

No runtime environment variables. Vite inlines `import.meta.env.*` values at
build time (`import.meta.env.BASE_URL` "undergoes static replacement during
build"), so any configuration must be known at image build time or fetched by
the client at runtime from a URL.

## Behind a reverse proxy

- Base path: set Vite `base` at build time (`'/sub/'`). If unknown, Vite allows
  a relative base: "you may set a relative base path with `"base": "./"`" (or
  `""`).
- SPA fallback: only needed if a history-mode router is used. Vite's
  static-deploy page shows a rewrite of `**` to `/index.html` (Firebase
  example). In Caddy this is `try_files {path} /index.html` before
  `file_server` (Caddy syntax is atomos-side, not from the Svelte docs).
- Caching: hashed files live in `assets/` and can be cached long-term. Vite's
  build guide: "make sure to set `Cache-Control: no-cache` on the HTML file,
  otherwise the old assets will be still referenced."
- No websockets, no forwarded-header handling, nothing written at runtime.

## Static or process

Static files suffice. Caddy serves `dist/` directly; Node is not needed on the
device.

## Open points

- The Svelte docs give no deployment section for the plain-Vite route; the
  above is from the Vite docs.
- Which routing library (if any) the app uses decides whether the SPA fallback
  is needed; the docs only point to a packages list.
