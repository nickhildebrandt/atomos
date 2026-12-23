# The recipes of the base line

How atomos builds the base of its images from its projects' own releases,
instead of taking Debian's packages (decision 0300, roadmap M24). Each
library or program of the base is a **recipe**: one file of atomos's
configuration language ([decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)),
under `crates/atomos-recipe/data/recipes/`, read by the crate
`atomos-recipe`, which owns the format; `atomos_engine::release` is the one
verifier of a release. The three that prove the format are OpenSSL 3.5.10,
util-linux 2.42.4's libraries and zlib-rs 0.6.10's C library.

```text
recipe file ──read──▶ Recipe ──plan(line)──▶ Plan ──key(line, inputs)──▶ key
   │                    │                     │
   │ source, keys       │ outputs, licence    │ every variable, every command,
   ▼                    ▼                     ▼ every output
verify(source, …)   held to what the build   golden: tests/fixtures/plans/plans.txt
                    installed
```

## What a recipe says

| Field | What it is |
| --- | --- |
| `name`, `version`, `tag` | The recipe, the release, and the tag its project names it by; every citation of the recipe is read at that tag. |
| `licence` | An SPDX expression read from the release's own files, with where (`verified_in`); an output whose licence differs says its own. |
| `source` | The release: an HTTPS address, its SHA-256 and size, and how its project vouches for it (below). |
| `watch` | Where new releases are seen (`github`, `gitlab`, `listing`, `kernel`, `gnome`, `chromium`), how its fixes arrive -- `fixes_in: point`, `series` or `major` -- and, for the kernel, what bounds it (`limited_by: openzfs`, OpenZFS's `META` `Linux-Maximum`). |
| `build` | The build system's kind -- `autotools`, `meson`, `cmake`, `make`, `cargo` or `kernel` -- and its switches as typed data. |
| `profile` | Departures from the build profile and upstream constraints (below); usually nothing. |
| `check` | The project's own test command, run after the build, or `none` with the reason; a recipe that says neither does not parse. |
| `outputs` | Every file, link and directory it installs, each with its mode and, where it is not root's, its owner: `runtime` what an image ships, `development` what only other recipes build against. |

Every claim about the release -- a switch, the licence, a constraint, the
platform, the install's targets, a library's link -- carries `verified_in`:
one `file:lines` at least, read in the release itself and said as
`file:lines@tag` -- `configure.ac:1297-1301@v2.42.4`. An empty list does
not parse. A
switch is a value of its own kind (`enable`, `disable`, `with`, `without`,
`set`), and the build system's kind spells it:

| Kind | `enable: x` | `disable: x` | `set: x`, `value: v` |
| --- | --- | --- | --- |
| autotools | `--enable-x` | `--disable-x` | `--x=v` |
| meson | `-Dx=enabled` | `-Dx=disabled` | `-Dx=v` |
| cmake | `-Dx=ON` | `-Dx=OFF` | `-Dx=v` |
| make (OpenSSL's `Configure`) | `enable-x` | `no-x` | `--x=v` |
| cargo | feature `x` | `default` only: `--no-default-features` | -- |
| kernel | `CONFIG_X=y` | `# CONFIG_X is not set` | `CONFIG_X=v` |

## How a release is held to its project's word

`atomos_engine::release::verify` is the one verification of a release, whoever
fetched it: the build facility, the watch (M24.9), the security supplier's
intake, the bump of a pin (M24.12). It holds the file to its pinned SHA-256
and size first, then reads the project's key -- carried in
`crates/atomos-recipe/data/keys/`, and trusted only as the key whose key packet's SHA-256
the recipe pins, never by its fingerprint, which is SHA-1 and names a key
without vouching for it -- and then checks the one kind of evidence the
recipe names:

- **`signature`**: a detached OpenPGP signature over the file (OpenSSL), or
  over the file decompressed (`over: decompressed`: util-linux and every
  kernel.org release sign the uncompressed tar, and the `.tar.xz` is
  checked through it). Every stream of the file is decompressed, as tar's
  own decompression reads it: a stream appended after the signed one would
  otherwise be built unsigned;
- **`checksums`**: a clear-signed list naming the file's SHA-256
  (OpenZFS); `release::listed` checks it without the release, so a
  list that does not hold costs no download;
- **`tag`**: a signed git tag (zlib-rs). The tag object is carried in
  `crates/atomos-recipe/data/tags/` and pinned by its SHA-256; it must name the pinned
  commit, `type commit` and the recipe's tag, and its signature is checked
  over its payload as a detached one;
- **`unsigned`**: a project that publishes nothing to check, with the
  reason. Its pin is then atomos's own checksum, named as such: it says the
  file is the one atomos took, not that its project made it.

Every failing case is a test that refuses: a key that is not the pinned
one, a signature by another key, a file that is not the pinned one, a
signature missing, a list that does not name the file, a tag object that
names another commit or tag.

**What the tag proves, and what it does not.** A signed tag vouches for a
commit and, through the commit, for a tree -- not for the archive GitHub
generates from it. That the archive *is* the tag's tree is proven once,
when the source is pinned, and every bump of the pin (M24.12) proves it
again:

```text
mkdir unpacked && tar -xzf <archive> -C unpacked --strip-components=1
cd unpacked && git init -q && git add -A -f && git write-tree
# equals, in a clone with the tag verified:
git rev-parse <tag>^{tree}
```

For zlib-rs v0.6.10 both are `8bd94526…`; the release has no
`.gitattributes`, so nothing is exported differently from the tree.

## The build profile

One value for every recipe, `atomos_recipe::profile::PROFILE`; a recipe names no
flag of its own.

- **C and C++**: `-O2`; `-g`, separated after the install into a debug
  artefact that is never shipped; the OpenSSF compiler-hardening set --
  `-D_FORTIFY_SOURCE=3`, `-D_GLIBCXX_ASSERTIONS`,
  `-fstack-protector-strong`, `-fstack-clash-protection`,
  `-fcf-protection=full`, `-ftrivial-auto-var-init=zero`,
  `-fstrict-flex-arrays=3`; `-ffunction-sections -fdata-sections` and
  `-Wl,--gc-sections`; `-Wl,-z,relro,-z,now,-z,noexecstack` and
  `-Wl,--as-needed`. No LTO, no PGO.
- **Rust**: the workspace's own `[profile.release]`, set through cargo's
  `CARGO_PROFILE_RELEASE_*` variables; a test holds the two equal.
- **The processor's level** is atomos's one baseline, x86-64-v3
  (`atomos_hardware::level::BASELINE`, decision 0301): `-march=x86-64-v3`
  first on every compile line, `-C target-cpu=x86-64-v3` for Rust. A setting that chooses a processor
  (`-march`, `-mtune`, `-mcpu`, `target-cpu`) or its features (any `-m`
  machine option, `target-feature`) does not parse in a recipe.
  The kernel takes no level: Linux 7.3 has no Kconfig symbol for one, and
  its own Makefile compiles with `-march=x86-64 -mtune=generic`
  (`arch/x86/Makefile:172@v7.3.10`).
- **Position independence** is the toolchain's default, not a flag:
  M24.5's GCC is configured `--enable-default-pie`, as Debian's, Fedora's
  and Arch Linux's are. The OpenSSF guide's `-fPIE` and `-pie` are a
  program's flags, and one `CFLAGS`/`LDFLAGS` reaches libraries too:
  `-pie` beside `-shared` links a library as a program (GCC 14 refused
  OpenSSL's provider modules for want of a `main`), and `-fPIE` after a
  build system's own `-fPIC` compiles a library's objects for a program.

The kernel takes neither: a kernel recipe with a departure or a
constraint does not parse, since nothing of the profile reaches its build.
A Rust departure sets each key of cargo's profile once: it removes the
default before it adds another value.

A recipe changes the profile in two ways only. A **departure** removes or
adds settings and carries the number of the measurement that justifies it
(M24.55 writes them); one without a measurement does not parse. A
**constraint** removes a default the release cannot take, with where its
own build files say so. A test holds every compile line to exactly the
baseline, the profile, and the recipe's departures and constraints.

## The plan and its key

`atomos_recipe::plan::plan` turns a recipe and the line into its plan: every
variable its build sees, every command in order, run in the fixed places
`/source`, `/build`, `/crates` and `/destination`, and the outputs. Printed,
each command is what a POSIX shell runs: a word a shell would split or
unquote is single-quoted. The golden
`crates/atomos-recipe/tests/fixtures/plans/plans.txt` holds the three
recipes' plans; `ATOMOS_BLESS=1` rewrites it.

A plan runs in an environment of its own: nothing of the machine's leaks
in. The evidence build learned this from cargo, which followed an inherited
`CARGO_TARGET_DIR` out of the release's tree.

A recipe's **key** is the SHA-256 of its parts, each framed by its length:
the recipe's name, its source's SHA-256 and size, every pinned crate's
SHA-256, the plan printed, the baseline, the profile, the toolchain
recipe's key (M24.5) and the epoch. Changing any one of them changes the
key, which a property test checks for each -- the baseline excepted, of
which one is decided, so it has no second value to change to; what makes
no other bytes -- the watch, a citation, the release's licence -- does
not. An output's own licence is part of the outputs the plan declares, and
so of the key.

## What was built, and what was read back

Each of the three plans was run as printed on a build VM, with the host's
GCC 14 and Rust standing in for M24.5's toolchain: all three build, OpenSSL's
`make test` and util-linux's `make check` pass, and every declared output
is there. Read back by `atomos_image::elf::hardening`, held to readelf:

| Output | PIE | RELRO | BIND_NOW | Stack not executable | CET (IBT, SHSTK) |
| --- | --- | --- | --- | --- | --- |
| `/usr/bin/openssl` | yes (`DF_1_PIE`) | yes | yes | yes | no |
| `libcrypto.so.3`, `libssl.so.3`, `legacy.so` | yes | yes | yes | yes | no |
| util-linux's five libraries | yes | yes | yes | yes | no |
| zlib-rs's `libz.so.1` | yes | yes | yes | yes | no |

One binary of each recipe is kept as a header skeleton in
`crates/atomos-recipe/tests/fixtures/outputs/`, and a test holds it to the first four
columns.

**CET is not there yet, and why.** Every object the profile compiles
carries both features. The linker marks a library or a program only with
the features *every* object linked into it has, and Debian's glibc start
files -- `crti.o`, `crtn.o`, `libc_nonshared.a` -- carry no property note.
M24.5's glibc is built with them. Rust has no stable `-Z cf-protection`, so
zlib-rs's library will lack them even then.

Two more things the evidence build showed:

- A shared library is installed `0755` by libtool and OpenSSL; a recipe
  declares the mode it ships, `0644`, and the output is given it.
- zlib-rs's `libz.so.1` is 521 KB stripped -- the C zlib is about 110 KB --
  and 5.5 MB before its debug information is separated, which cargo's
  `strip` never reaches in a static archive. Every recipe but the kernel
  separates its debug information.

## The source store

A release verified once is kept for good: in the cache's `sources/`, by
its SHA-256, a retained place -- a collection keeps it whole, whatever
reaches it and outside both caps, which neither take nor count it; only
`atomos cache clean` empties it, deliberately ([decision
0091](../decisions/0091-the-cache-kept-by-reachability.md), amended
2026-12-23). A build asks it before any server -- a fresh one too, each
read held to the pin and the file fetched again where it does not hold
(Q-307) -- and a build never needs
the project's server again for a source it has: a project that takes a
release down, moves its files or goes away leaves every pinned build of
atomos buildable. It is also what the corresponding source of every (L)GPL
output is published from beside a release. There is no mirror service: the
store is the build machine's own directory, filled by the builds that need
it.

Its size on the build VMs, by an HTTP `HEAD` of every release the base
line names (2026-12-23, the 199 rows of the line's component list):

| What | Size |
| --- | --- |
| 128 releases that say their length | 4350.7 MiB, of which the firmware twice (648.8 MiB) and LLVM's prebuilt toolchain for the bootstrap (1.9 GiB) |
| 71 GitHub and GitLab archives that say none | about 0.1 GiB at the median of the others (1.4 MiB), at most 1.2 GiB at their 90th percentile (16.8 MiB) |
| Chromium, not pinned yet | its source tarball, several GiB |

So one state of the line is about 4 to 5 GiB without Chromium, and every
bump adds one release: the kernel's weekly point releases (about 150 MiB
each) and the firmware's monthly ones (650 MiB) make most of it -- some 20
to 40 GiB a year, Chromium's releases besides. A build VM's work disk has
3.5 TB, 2.0 TB of it free on build5 that day.

## Caveats

- The engine epoch's `digest::framed` will replace the recipe's own
  framing once that block lands.
- zlib-rs's own test suite needs crates.io crates this recipe does not pin
  (`libz-sys`, zlib-ng); its `check` is `none` until the core libraries'
  block (M24.18) pins them.
- zlib-rs ships no `zlib.pc`; a recipe that asks for zlib through
  pkg-config fails until one is declared.
