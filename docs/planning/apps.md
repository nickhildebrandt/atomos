# Apps — how they are built

What is decided ([apps](decided.md#apps)): **one block, `apps:`** (Q-217) —
a program already in the image as a package is an app without a build step,
and `services:` merges into it, so there is one way to run something and one
page. **No framework adapters** (Q-166): presets for web apps — a runtime and
a target path, always behind Caddy — for Rust, and a general one for an own
app with a service. **Runtimes** (Q-206): Node, its newest LTS, and Bun, its
newest release, each verified against a signing key whose fingerprint atomos
carries and pinned in the lock file (Q-168). **An app** (Q-167): its source --
a git repository by URL and branch or tag, an SSH key or token only through
the vault (Q-209), or a local path, whose working state is what is built
(Q-211) -- its build and test commands, the path to its artifact, a file or a
folder, placed in the image with ownership and modes atomos sets. Fetched,
built, tested only when testing, and built again only when its source
changed; a build may use the internet. **Build environments** of atomos's
own, clean and reproducible, an image each, built in parallel -- web (Node,
Bun) and Rust first; building on the host is no feature (Q-210). **Rust**
from the Rust project's own toolchain, verified and pinned, the app's
`rust-toolchain.toml` honoured (Q-212). **Where an app listens** (Q-208): a
port on the loopback by default, `PORT` and `HOST=127.0.0.1` in its
environment, or `listen: socket`, a socket path in the variable the app
knows; Caddy speaks to both. **Caches** (Q-213): global and per project, with
ceilings, the least recently used going first. Open: an app that names no
account (Q-232).

## The order it is built in

1. **The block.** `apps:` in place of `services:`, every field a service has
   with the same check, the same unit, the same claims and the same breakers,
   under the new name -- `apps.<field>`, claims `apps:<kind>/<name>`, and
   `exposure.apps` naming the apps the internet reaches; a configuration that
   still says `services:` was refused, with the line and the rename, until
   round 15's rules took that aid out. Every
   page, fixture and example moved with it; `docs/modules/apps.md` in place
   of `services.md`. *Built.*
2. **Where it listens** (Q-208): `listen: port` -- the default, `PORT` and
   `HOST=127.0.0.1` in the unit's environment -- or `listen: socket`, with the
   variable the app reads the path from; the socket in the app's runtime
   directory, which Caddy alone may reach. Claimed: the app answers on what
   it was told, and Caddy reaches it there. *Built for the port*
   (`apps:told`); the socket waits on how an app is written (Q-253).
3. **A source** (Q-167, Q-209, Q-211, and Q-253 for how it is written): `source: { git: <url>, ref: <branch or
   tag> }`, or `source: { path: <directory> }` beside the configuration. A
   clone in the build sandbox by Debian's `git`, an SSH key or token from the
   vault for it alone; the commit recorded in the lock file and the build's
   record. A path is taken as it is in the working folder, uncommitted
   changes and all. The source's digest is the step's input, so an app is
   built again only when it changed.
4. **The build environments** (Q-252, the exception §15 does not have yet):
   an image of atomos's own per environment, in
   the cache by the digest of what made it -- Debian's packages, and the
   runtime or toolchain verified (step 5) -- in which the app's build command
   runs, in the sandbox, the internet reachable, the source a copy. Its
   artifact -- a file or a folder the app names -- is taken out and placed in
   the image, owned and moded by atomos; nothing else of the environment
   reaches the image. Several apps built at once.
5. **Runtimes and toolchains** (Q-168, Q-206, Q-212): Node's newest LTS and
   Bun's newest release, the Rust project's newest stable -- or the version
   an app pins -- each download's checksum list verified against the
   project's signing key with atomos's own OpenPGP verifier (the archive's,
   held to `sqv` and `gpgv`), the key's fingerprint in a decision record and
   in the source, a change of key stopping the build. The version and the
   digest pinned in the lock file. A web app's runtime is put into the image
   too, for the app to run on; a Rust app's toolchain stays in its
   environment.
6. **Presets** (Q-166): `web` -- a runtime and the path the server starts
   from, served through Caddy; `rust` -- the binary the build makes, run as
   the app; and the general one, a command and a service as today. Each
   preset is the fields it sets, written out on the app's page, and a field
   an app writes beside it wins. The app's test command runs in its
   environment when a build is tested (`build --test`, `atomos test`), never
   otherwise.
7. **Caches** (Q-213): the global one -- downloads by digest, the
   environments and the steps' results -- under a ceiling of 50 GB,
   `ATOMOS_CACHE_SIZE` or `--cache-size` raising or lowering it; per project,
   the apps' builds in `.atomos/` beside the configuration, 20 GB; the least
   recently used goes first, measured.
8. **The claims**: each app running and confined, under its ceiling;
   answering where it listens, and reached through Caddy where it is a site;
   its artifact in place with the owner and modes atomos set; its runtime the
   version the lock file pins. Its breakers: the app stopped, its artifact
   moved aside.

## Not here

Go and C/C++ build environments (later, after web and Rust); PostgreSQL's
connector roles and connection strings, which an app names (W9); containers
(W10).
