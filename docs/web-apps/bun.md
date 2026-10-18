# The seven frameworks under Bun

Q-140 decided that web apps run on **Bun** and asked first whether all seven
frameworks build and run under it. This is that research, done 2026-10-18 on
the build machine, outside atomos: each framework's official starter made with
Bun, built with Bun's runtime with **no network** — a network namespace of its
own with the loopback up and nothing else, as Q-140 2a has the build run —
and each server it builds run by Bun and asked for its first page.

## Bun itself

**Bun 1.4.3** (2026-10-10, the newest stable release on GitHub),
`bun-linux-x64.zip` from that release. Its `SHASUMS256.txt.asc` is signed with
the EdDSA key `F3DC C08A 8572 C074 9B3E 1888 8EAB 4D40 A7B2
2B59`, "Robobun <robobun@oven.sh>", which keys.openpgp.org serves for that
verified address; the signature is good and the zip's hash is the one signed.
Bun's installation page names no key — where atomos's trust in this one comes
from is Q-168.

## How it was done

| Step | Command | Network |
| --- | --- | --- |
| Make the starter, install its packages | the starter's own CLI through `bun x`, with Bun as the package manager | yes |
| Build | `bun --bun run build` — `--bun`, so that a script's `node` shebang runs Bun; no Node.js on the path | **no**: `unshare -rn`, loopback up |
| Run | the server output under `bun --bun`, asked `GET /` over TCP, and over a Unix socket where the framework has one | no |

The starters, as each CLI made them (versions installed):

| Starter | Made with | Versions |
| --- | --- | --- |
| Svelte (Vite) | `create-vite --template svelte` | Svelte 5.57.2, Vite 8.3.4 |
| React (Vite) | `create-vite --template react-ts` | React 19.3.1, Vite 8.3.4 |
| Vue | `create-vue --default` | Vue 3.5.44, vue-tsc 3.3.13, Vite 8.3.4 |
| SvelteKit, adapter-static | `sv create --template minimal`, `sv add sveltekit-adapter=adapter:static` | Kit 3.1.0, adapter-static 4.0.0 |
| SvelteKit, adapter-node | the same, `adapter:node` | Kit 3.1.0, adapter-node 6.0.0 |
| Nuxt | `create-nuxt --template minimal` | Nuxt 4.6.2 |
| Angular | `ng new --defaults --ssr=false` | Angular 22.2.3 |
| Angular, SSR | `ng new --defaults --ssr` | Angular 22.2.3 |
| Next.js | `create-next-app --yes` | Next.js 16.4.2 |

## What happened

| Starter | Installs with Bun | Builds under Bun, offline | Runs under Bun | Notes |
| --- | --- | --- | --- | --- |
| Svelte (Vite) | yes | **yes**, 0.2 s, 277 MiB | static | |
| React (Vite) | yes | **yes**, 0.7 s, 294 MiB | static | |
| Vue | yes | the app **yes**, its type-check **no** | static | 1 |
| SvelteKit, adapter-static | yes | **yes**, 0.8 s, 621 MiB | static | 2 |
| SvelteKit, adapter-node | yes | **yes**, 0.8 s, 635 MiB | **TCP yes, Unix socket no** | 3 |
| Nuxt | yes | **yes**, 2.1 s, 1057 MiB | **TCP and Unix socket yes** | |
| Angular | yes | **yes**, 1.0 s, 692 MiB | static | |
| Angular, SSR | yes | **no** | **yes**, built by Node | 4, 5 |
| Next.js | yes | **no** as the starter is; **yes**, 3.9 s, 1536 MiB, without Google Fonts | **TCP yes** (standalone) | 6 |

Times are of a second run, with the packages' own caches warm; the memory is
the largest resident set any process of the build reached.

1. **Vue's type-check fails under Bun, Vue's build does not.** The starter's
   `build` runs `vue-tsc --build` and `vite build` side by side. `vite build`
   writes `dist/`; `vue-tsc` fails with `TS2307: Cannot find module
   './App.vue'` under Bun and passes under Node 24 on the same tree.
2. SvelteKit's static adapter refuses a route that is not prerendered; the
   minimal starter's root is not. `export const prerender = true` in
   `src/routes/+layout.ts` — what the adapter's message says to do — and it
   builds. Not Bun's doing: the starter is minimal.
3. **SvelteKit's server cannot listen on a Unix socket under Bun.** With
   `SOCKET_PATH` set, Bun stops with `TypeError: Cannot specify both hostname
   and unix`: the adapter hands `listen()` a host beside the path, which Node
   ignores and Bun refuses. Node serves the same socket.
4. **Angular's SSR build fails under Bun**, at route extraction: `Cannot find
   package 'memory:' imported from …/@angular/build/src/utils/load-esm.js` —
   Angular loads its server bundles through an in-memory module scheme Bun's
   resolver does not know. Node 24 builds the same tree. Built by Node, the
   server runs under Bun and answers.
5. Angular's server answers only the hosts it is told are its own, and `400 Bad
   Request` otherwise, under Node as well: `NG_ALLOWED_HOSTS` (or `allowedHosts`
   in `angular.json`) is part of running it
   ([Angular's security guide](https://angular.dev/best-practices/security)).
6. **The Next.js starter needs the network to build**: `next/font/google`
   fetches its two fonts from `fonts.googleapis.com` at build time, and fails
   offline ("If you are offline or behind a proxy, self-host the font with
   next/font/local"). With the fonts taken out it builds offline under Bun, and
   `output: "standalone"` runs under Bun. Turbopack talks to a worker of its
   own over the loopback: in a network namespace with the loopback down —
   `unshare -n` alone — it fails with "Failed to write app endpoint". atomos's
   build sandbox has its loopback down today (decision 0034): a web app's
   build would have to bring it up, which reaches nothing beyond the sandbox.

## What follows

Four of the seven build and run under Bun as they come: Svelte, React,
SvelteKit with either adapter, Nuxt. Vue builds and runs, and its
type-check does not; Angular runs and its SSR build does not; Next.js builds
and runs once it does not fetch at build time. What atomos does about each is
asked rather than chosen: Q-166 (Angular's SSR build, Vue's type-check, Unix
sockets) and Q-167 (a build that fetches). The pages of the seven, written
against Node, keep their build and start commands; under Bun, `node` is `bun
--bun`.
