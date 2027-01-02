# 0399 -- Real projects built without a network from their own locks

**Date:** 2026-12-25
**Question:** Does the owner's condition of 2026-12-23, 08:03 hold -- a
project's own commands get no network at build time, "provided it causes no
problems and a person can realise everything that way" ([decision
0326](../decisions/0326-a-project-s-build-time-commands.md), "The network")
-- when every dependency is fetched beforehand from the project's own lock,
by its address and hash alone, as point 21 rules, and laid in the form the
ecosystem's own tool reads offline? Five real projects per ecosystem (npm,
Python with `uv.lock`, Cargo, Go), among them one with a node-gyp native
module, one with a source distribution and one with a Cargo git dependency
(the brief 07-ecosystemrecipes, roadmap M15.92).
**Answer:** **Not yet for every common case.** Nine of twenty built on the
first try (all five Go projects; ripgrep, fd and bat; mitmproxy). Two more
build within point 21 as written once their install scripts are allowed by
name (uptime-kuma's better-sqlite3 through node-gyp, eslint.org's image
tools from the sources inside their packages). Four common situations
cannot be realised within point 21 as written:

1. **Python's build backends are in no lock.** `uv.lock` pins neither a
   source distribution's build backend nor the project's own
   `build-system.requires`; four of five projects needed setuptools,
   hatchling, flit-core or pdm-backend, and built offline once those wheels
   were added -- from PyPI, pinned by nothing the project wrote.
2. **npm entries pinned by SHA-1 alone** occur in current, maintained
   projects: 164 of jellyfin-web's 1,970 entries (8 %). npm keeps them on a
   refresh of the lock (164 of 164 after `npm install --package-lock-only`),
   and the registry publishes a SHA-512 that matches each of the 164
   tarballs.
3. **Version control dependencies** have no hash to pin: node-red's one git
   development dependency stops its whole `npm ci`; typst's 20 git entries
   from 8 repositories carry no checksum in `Cargo.lock`.
4. **Builds that fetch data while they run**: the 11ty.dev site fetches
   about 730 addresses for live data; offline its build fails hard on one
   and silently drops data on 17 others (star counts 0, empty lists) before
   that. helix's build script clones 301 grammars by git; the project's own
   switch builds the editor without them.

Items 1 and 2 have a fix that keeps strong pins (the backends resolved and
pinned by atomos in its lock list; the registry's SHA-512 taken and the
tarball held to it and to the lock's SHA-1). Items 3 and 4 are the owner's:
point 21 refuses them by design.

Part of the lab's outputs is not in the repository: the rounds' whole logs
(`all1.log` to `all8.log`), the npm lanes' summaries (`lane-npm.txt`,
`lane2-npm.txt`), four install and build logs of jellyfin-web, node-red and
uptime-kuma with node-red's two fetch summaries, and the build machine's
setup and probe logs name a person's address or the build machine's
account, and eslint.org's `rebuild.tail.txt` (735 bytes, SHA-256
`fa15ce3d1ec4f32399272f8bf13d44cd906efa0201442348c69068c0c205e214`) holds a
letter beyond ASCII that npm printed. The rest of the lab lies beside the
record.

## Input

Each project cloned at a fixed commit (`git clone --filter=blob:none`):

| # | Project | Commit | What it is |
| --- | --- | --- | --- |
| n1 | github.com/11ty/11ty-website | 9a1be69bbf9b782cb5a344663b603bb37761c5d2 | the 11ty.dev site (Eleventy, sharp) |
| n2 | github.com/eslint/eslint.org | 6fcb62f68c120a7c7862bcd3305b1113c0d3b6f4 | eslint.org (Astro), 2,202 packages |
| n3 | github.com/jellyfin/jellyfin-web | 4ea10c0501d56812edf5d5f079cb5afcf419c65b | Jellyfin's web client (webpack) |
| n4 | github.com/louislam/uptime-kuma | 90ad84f78c9f4ae9a00b0dc38cc90496694e6b73 | Uptime Kuma (vite, better-sqlite3) |
| n5 | github.com/node-red/node-red | 3d7a7c4b7432a52189bce4fc53fbdd8b8e281252 | Node-RED (a monorepo, grunt) |
| p1 | github.com/pallets/flask | 49943b5a94413a530761350f04e896f76e8d620e | Flask |
| p2 | github.com/mitmproxy/mitmproxy | 484d8a5b4f1354834435fcb6cb57e81d542a9e98 | mitmproxy |
| p3 | github.com/darrenburns/posting | 0ce7d887c90a02c24562bc9650add5037e393029 | Posting (pyperclip only as a source distribution) |
| p4 | github.com/fastapi/fastapi | a2041abbd9a840b67d3e0567852ac548303bbdde | FastAPI (jieba only as a source distribution) |
| p5 | github.com/paperless-ngx/paperless-ngx | 1965f35d70899bfe21f256463d4a222ac278edde | Paperless-ngx (Django; declared hosts) |
| c1 | github.com/BurntSushi/ripgrep | 496a9db8afade4e21334133af92fabff15f7cf4e | ripgrep |
| c2 | github.com/sharkdp/fd | d5e53849ce96ee1dd8a9a8daa50942bc820d7811 | fd |
| c3 | github.com/sharkdp/bat | 61398f0338a76f4d0295ef0abe0b326b514322a9 | bat |
| c4 | github.com/helix-editor/helix | ffcec2edeb996a0169ca50e5d3e707cf1a1fb4b4 | Helix |
| c5 | github.com/typst/typst | 172df910adba27499c471d187b2b4461ea109828 | Typst's command line (git dependencies) |
| g1 | github.com/junegunn/fzf | 1ae21f2e1d85d7a9f1065bb4f2ac1ab38df90c45 | fzf |
| g2 | github.com/cli/cli | 0c8853fe5d5b5ec65e967daaf026b1f8ea130771 | GitHub's `gh` |
| g3 | github.com/gohugoio/hugo | 6db7f67a95e7fe431df9c2b83e88aa4befdd832e | Hugo (cgo off) |
| g4 | github.com/caddyserver/caddy | 5d7ae8cad6598afddddab8fe68dcae058d67b0d6 | Caddy |
| g5 | github.com/charmbracelet/glow | 6ede681f674bf55802295860dd53cd43cdbfb50e | Glow |

The tools, each the vendor's archive held to the SHA-256 the vendor
publishes: Node.js v26.15.1 with npm 11.21.3
(`382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae`), uv
0.14.0 (`5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9`),
Go 1.27.5 (`174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`);
cargo and rustc 1.101.0 and Python 3.13.5 as the build VM has them.

## Hardware

atomos-build12: Azure Standard_D64ads_v7, AMD EPYC 9V45, 64 vCPU, 251 GiB,
NVMe RAID 0 under `/srv/work`, Debian 13, kernel 6.12.122+deb13-cloud. Every
run on it from the root of a checkout, everything written under `/var/tmp`.

## Procedure

1. A reader of the lock classified every entry by point 21's rules, fetched
   each admitted entry over HTTPS by its own address, held it to the lock's
   hash (npm's SHA-512, PyPI's and crates.io's SHA-256, Go's `h1:`) and laid
   it in the tool's offline form. Entries for another platform only (npm's
   `os`, `cpu`; wheel tags other than manylinux x86-64, cp313, abi3, any)
   were classified and not fetched; no tool asked for them.
2. The install and the project's build ran in
   `timeout 1200 unshare --user --map-root-user --net -- env -i HOME=<fresh> PATH=... <command>`:
   a network namespace whose one interface is a loopback that is down. Each
   tool's own cache was fresh for each run.
3. Every failure was read to its cause in its log, and a remedy tried.

The offline forms and their command lines, verbatim:

- **npm**: the cache's content store alone,
  `<cache>/_cacache/content-v2/<algorithm>/<hex[0:2]>/<hex[2:4]>/<hex[4:]>`,
  no index entries:
  `npm ci --offline --ignore-scripts --no-audit --no-fund --cache $CACHE`;
  for a package allowed by name, in the same namespaces,
  `npm rebuild <name> --offline --cache $CACHE --foreground-scripts` with
  `npm_config_nodedir` at Node.js's archive (its `include/node`).
- **Python**: a flat directory of the wheels and source distributions the
  lock pins. `uv sync --frozen --offline` takes no such directory, so:
  `uv export --frozen --no-emit-project -o req.txt`;
  `uv venv --offline --python /usr/bin/python3 .venv`;
  `uv pip install --offline --no-index --find-links $WHEELS --require-hashes -r req.txt`;
  `uv pip install --offline --no-index --find-links $WHEELS --no-deps .`,
  with `UV_CACHE_DIR` fresh, `UV_PYTHON_DOWNLOADS=never`, `UV_NO_CONFIG=1`.
- **Cargo**: a local registry -- the `.crate` files as fetched, and the
  index's lines kept only where `(vers, cksum)` is the lock's -- in
  `$CARGO_HOME/config.toml` as `local-registry`, then
  `cargo build --release --offline --locked`. A directory source
  (`.cargo-checksum.json` of `{"files":{},"package":"<sha256>"}`) was
  measured too.
- **Go**: a `GOPROXY=file://` tree from `go.sum` alone (`.mod` for each
  `/go.mod` line, `.zip` for each other, `.info` and `list`), then
  `GOFLAGS=-mod=readonly GOTOOLCHAIN=local CGO_ENABLED=0 go build`.

## Raw results

| # | Lock entries | Refused by point 21 | Fetched | Offline install | Offline build | Cause | Remedy and its result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| n1 | 305 | 0 (61 another platform's) | 244, 67.5 MB | pass | **fail** | the build fetches live data (`kickstarterStats.js`); 17 more fetches fail silently | the build's own cache filled online first: pass, 54 avatars still missing. Not within the rules |
| n2 | 2,202 | 0 (142 another platform's) | 2,060, 179 MB | pass | **fail** | gifsicle, jpegtran-bin, optipng-bin take their binary in an install script | the three allowed by name and rebuilt offline from the sources in their packages: pass, 115 images minified. Within the rules |
| n3 | 1,970 | **164 SHA-1 alone**, 1 undeclared host | 1,718, 481 MB | **fail** (`ENOTCACHED`, a SHA-1 entry) | -- | SHA-1 entries refused | fetched by SHA-1, the host allowed: pass, webpack built. Not within the rules; all 164 match the registry's SHA-512 |
| n4 | 1,240 | 0 (72 another platform's) | 1,168, 127 MB | pass | build pass; **the program fails**: no binding of better-sqlite3 | a native module, its script off | better-sqlite3 allowed by name, node-gyp with Node.js's headers offline: `select sqlite_version()` answers 3.53.2. Within the rules |
| n5 | 1,061 | **1 version control** (development); 143 bundled | 879, 82.7 MB | **fail** (`ENOTCACHED` of the git entry's codeload address) | **fail** | one git dependency, and `npm ci` installs all or nothing | `--omit=dev`: the program runs, the project's build does not. Not within the rules |
| p1 | 79 | 0 | 86 files, 115 MB | pass by export | **fail** | `flit-core>=3.11,<4` in no lock | flit-core 3.12.0 from PyPI: pass |
| p2 | 117 | 0 | 129, 137 MB | pass | pass | -- | -- |
| p3 | 98 | 0; pyperclip only as a source distribution | 109, 47.7 MB | **fail** (setuptools) | **fail** (hatchling) | backends in no lock | setuptools, hatchling and theirs from PyPI: pass |
| p4 | 167 | 0; jieba only as a source distribution | 184, 245 MB | **fail** (setuptools) | **fail** (pdm-backend) | as p3 | backends from PyPI: pass, 5,274 tests collected |
| p5 | 273 | **1 version control** (development); 9 wheels from 2 declared hosts | 283, 561 MB | **fail** (a direct address not served from the directory) | **fail** | as p3, and uv's direct addresses | declared hosts fetched, their addresses pointed at the laid files, setuptools added: `manage.py check` passes |
| c1 | 64 | 0 | 54, 9.5 MB | -- | pass, also from a local registry | -- | -- |
| c2 | 89 | 0 | 88, 21.3 MB | -- | pass | -- | -- |
| c3 | 300 | 0 | 299, 58.6 MB | -- | pass, also from a local registry | -- | -- |
| c4 | 333 | 0 | 319, 53.2 MB | -- | **fail** | `build.rs` clones 301 grammars by git | `HELIX_DISABLE_AUTO_GRAMMAR_BUILD=1`: pass, without grammars |
| c5 | 440 | **20 version control, no checksum** | 399, 71.5 MB | -- | **fail** | git dependencies | an online `cargo fetch` first: pass. Not within the rules |
| g1 | 54 lines | 0 | 13.1 MB | -- | pass | -- | -- |
| g2 | 611 lines | 0 | 234 MB | -- | pass | -- | -- |
| g3 | 881 lines | 0 | 191 MB | -- | pass | -- | -- |
| g4 | 588 lines | 0 | 214 MB | -- | pass | -- | -- |
| g5 | 190 lines | 0 | 31.6 MB | -- | pass | -- | -- |

Tamper trials, one byte or one file changed after laying:

| Form | Change | Result |
| --- | --- | --- |
| npm's content store | a byte appended to a content file | `npm ci --offline` refuses: `ENOTCACHED` (a file not its hash is absent to cacache) |
| uv, `--require-hashes` | a file added to a wheel | `Hash mismatch`, exit 1 |
| Cargo directory source, `"files":{}` | a line appended to a source file | **built, exit 0**: the form checks no extracted file |
| Cargo local registry | a byte appended to a `.crate` | `failed to verify the checksum` |
| Go file proxy | a `.go` file inside a zip changed | `SECURITY ERROR ... does NOT match ... go.sum`, also with `GOSUMDB=off` |

## Conclusion

- **npm** is realised offline from npm's content store alone: npm finds a
  package by the hash its lock names, and refuses a laid file that is not
  it. `hasInstallScript` marks every package that runs a script and more
  than need one: of 15 in uptime-kuma's lock, better-sqlite3 alone was
  needed. sharp 0.35 has no install script; its binaries are optional lock
  entries for each platform. node-gyp builds offline with Node.js's
  headers named by `npm_config_nodedir`, which npm 11 says it will stop
  reading in its next major version. What point 21 cannot realise: SHA-1
  entries, git dependencies, and a build that fetches data.
- **Python** needs build backends that no lock pins for almost every
  project, and `uv sync` reads no wheel directory: the offline form is an
  export and `uv pip install --require-hashes`.
- **Cargo**'s offline form is the local registry, whose `.crate` files cargo
  holds to their checksums on every use; the directory form does not hold
  the files it builds from. Git entries carry no checksum. (*Answered
  2026-12-27*, block ecosystemcargogo, roadmap M15.137: atomos keeps the
  directory form as its one way and makes a changed file impossible by
  construction -- each crate held to its lock's SHA-256 and unpacked by
  the builder, then mounted read-only for every build, so that a write
  into a laid crate is refused by the kernel.)
- **Go** is realised whole, from a file proxy built from `go.sum`. Its `h1:`
  is a SHA-256 over the module's files -- each file's SHA-256 and name, a
  line each, sorted -- not over the zip's bytes: all 2,324 lines of the five
  projects recomputed so, none differing. A Go module is held to `h1:` by
  reading its zip, and is kept by a hash of its bytes taken after that
  check.

The npm half of point 21 is built (roadmap M15.92, 2026-12-25); the answer
to items 1 to 4 goes to the owner with the coordinator's recommendation, and
decides point 21's next form.

Evidence, beside the lane's report: each project's classification, the
commands and each run's log, and the lab's reader of the locks
([0399-real-projects-built-without-a-network-from-their-own-locks/](0399-real-projects-built-without-a-network-from-their-own-locks/)).
Its scripts, in `scripts/` there (`setup.sh`, then `all.sh` and the
rounds `all2.sh` to `all8.sh`, each run from the repository's root), are
the lab's as they ran, with the paths made the repository's.
